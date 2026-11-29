"""Turn existing Provex JSON files into small, display-only records."""
from __future__ import annotations

import json
import hashlib
import os
import stat
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
import subprocess
import time


MAX_DOCUMENT_BYTES = 16 * 1024 * 1024


def load_live_progress(root: Path):
    """Show observed capture activity without inventing a vulnerability verdict."""
    try:
        processes = subprocess.run(["ps", "-axo", "etime=,command="], capture_output=True,
                                   text=True, timeout=2, check=False).stdout.splitlines()
    except (OSError, subprocess.TimeoutExpired):
        processes = []
    starts = []
    for line in processes:
        try:
            elapsed, command = line.strip().split(maxsplit=1)
        except ValueError:
            continue
        if ("provex" not in command or " view" in command or
                not any(token in command for token in ("--targets", "--skip-", "--category", " exploit "))):
            continue
        try:
            day, separator, clock = elapsed.rpartition("-")
            fields = [int(value) for value in (clock if separator else elapsed).split(":")]
            seconds = (int(day) * 86400 if separator else 0) + sum(
                value * scale for value, scale in zip(reversed(fields), (1, 60, 3600)))
            starts.append(time.time() - seconds)
        except ValueError:
            starts.append(time.time())
    active = bool(starts)
    result = {"active": active, "apps": {}, "current_package": None,
              "latest_age_seconds": None, "capture_files": 0}
    if not active:
        return result
    started_at = max(starts)
    captures = root / "captures"
    if not captures.is_dir() or captures.is_symlink():
        return result
    latest = (None, 0.0)
    for directory, _, names in os.walk(captures, followlinks=False):
        for name in names:
            path = Path(directory) / name
            if path.is_symlink():
                continue
            try:
                modified = path.stat().st_mtime
            except OSError:
                continue
            if modified < started_at - 2:
                continue
            parts = path.relative_to(captures).parts
            if len(parts) < 2:
                continue
            package = parts[0]
            result["apps"][package] = result["apps"].get(package, 0) + 1
            result["capture_files"] += 1
            if modified > latest[1]:
                latest = (package, modified)
            if result["capture_files"] >= 10000:
                break
        if result["capture_files"] >= 10000:
            break
    if latest[0] is not None:
        result["current_package"] = latest[0]
        result["latest_age_seconds"] = max(0, round(time.time() - latest[1]))
    return result


def _dicts(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


@lru_cache(maxsize=2048)
def _apk_label(path: Path, modified_ns: int, tool: str | None):
    if tool is None:
        return None
    try:
        result = subprocess.run([tool, "dump", "badging", str(path)],
                                capture_output=True, text=True, timeout=8, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in result.stdout.splitlines():
        if line.startswith("application-label:"):
            value = line.partition(":")[2].strip()
            return value[1:-1].strip() if value.startswith("'") and value.endswith("'") else None
    return None


def _app_name(folder: Path, metadata: dict, aapt: str | None = None):
    attributes = metadata.get("application_attributes")
    label = metadata.get("app_name") or (attributes.get("label") if isinstance(attributes, dict) else None)
    if isinstance(label, str) and label.strip() and not label.startswith(("@", "?")):
        return label.strip()
    artifact = metadata.get("artifact")
    files = artifact.get("files") if isinstance(artifact, dict) else None
    bases = [folder / item["name"] for item in _dicts(files)
             if item.get("kind") == "base" and isinstance(item.get("name"), str)
             and Path(item["name"]).name == item["name"]]
    if not bases:
        bases = [path for path in folder.glob("*.apk") if "-config." not in path.name]
    if len(bases) != 1:
        return None
    try:
        info = bases[0].lstat()
        if not stat.S_ISREG(info.st_mode):
            return None
        return _apk_label(bases[0], info.st_mtime_ns, aapt)
    except OSError:
        return None


def _read(path: Path, warnings: list[str]):
    if not path.is_file() or path.is_symlink():
        return None
    try:
        if path.stat().st_size > MAX_DOCUMENT_BYTES:
            raise ValueError("파일이 16 MiB를 초과합니다")
        with path.open(encoding="utf-8") as stream:
            value = json.load(stream)
        if not isinstance(value, dict):
            raise ValueError("JSON 객체가 아닙니다")
        return value
    except (OSError, UnicodeError, ValueError) as error:
        warnings.append(f"{path.name}: {error}")
        return None


def _folders(root: Path):
    if (root / "metadata.json").is_file() or (root / "targets.json").is_file():
        return [root]
    parents = [root / "apks", *sorted(root.glob("apks.prev-*"), reverse=True)]
    parents = [path for path in parents if path.is_dir() and not path.is_symlink()]
    if not parents:
        parents = [root]
    return [folder for parent in parents for folder in sorted(parent.iterdir())
            if folder.is_dir() and not folder.is_symlink()]


def _record(candidate):
    result = candidate.get("result") or {}
    if not isinstance(result, dict):
        result = {}
    target_input = result.get("target_input") if isinstance(result.get("target_input"), dict) else {}
    return {key: candidate.get(key) for key in (
        "scanner", "operation", "target_index", "flow_index", "scenario_id", "authority", "uri",
        "execution_status", "finding_status", "reason", "request_count", "details"
    )} | {"input_location": target_input.get("location"), "input_index": target_input.get("index"),
         "input_key": target_input.get("key"),
         "engine": result.get("engine"), "enumeration_status": result.get("enumeration_status"),
         "observation_status": result.get("observation_status"),
         "state_restored": result.get("state_restored"),
         "proof": _proof(candidate.get("scanner"), result)}


def _request_view(raw):
    if not isinstance(raw, dict):
        return None
    parameters = raw.get("parameters")
    error = raw.get("stderr") if isinstance(raw.get("stderr"), str) else ""
    error = next((line.strip() for line in error.splitlines() if "SQLiteException:" in line),
                 error.splitlines()[0].strip() if error.splitlines() else "")
    stdout = raw.get("stdout") if isinstance(raw.get("stdout"), str) else ""
    return {"uri": raw.get("uri"), "operation": raw.get("operation"),
            "parameters": {key: parameters[key] for key in ("projection", "where", "sort", "values")
                           if isinstance(parameters, dict) and parameters.get(key) is not None},
            "status": raw.get("status"), "response_excerpt": (error or stdout.strip())[:500]}


def _proof(scanner, result):
    if not result:
        return None
    if scanner == "sqli":
        if result.get("engine") == "sqlmap":
            evidence = result.get("evidence") if isinstance(result.get("evidence"), dict) else {}
            tail = evidence.get("sqlmap_tail") if isinstance(evidence.get("sqlmap_tail"), str) else ""
            return {"kind": "sqlmap", "dbms": evidence.get("back_end_dbms"),
                    "messages": [line.strip()[:500] for line in tail.splitlines()
                                 if "appears to be" in line or
                                 "identified the following injection point(s)" in line or
                                 "back-end DBMS:" in line][:5],
                    "injection_points": [{key: point.get(key) for key in ("type", "title", "payload")}
                                         for point in _dicts(evidence.get("injection_points"))[:8]],
                    "requests": [{key: item.get(key) for key in
                                  ("value", "uri", "operation", "parameters", "status",
                                   "response_class", "response_excerpt")}
                                 for item in _dicts(evidence.get("provider_requests")) if item.get("issued")][:128]}
        return {"kind": "write", "baseline": _request_view(result.get("baseline_result")),
                "probe": _request_view(result.get("probe_result")),
                "observation": result.get("observation")}
    if scanner in ("path_traversal", "encoded_uri_query"):
        private = result.get("private_confirmation")
        proof = private.get("proof") if isinstance(private, dict) else None
        if (result.get("finding_status") == "confirmed"
                and isinstance(proof, dict) and private.get("finding_status") == "confirmed"):
            view = {"kind": "private_file", "path": proof.get("path"),
                    "sha256": proof.get("sha256"), "byte_length": proof.get("byte_length"),
                    "caller_uid": proof.get("caller_uid"),
                    "direct_read_denied": proof.get("direct_read_denied")}
            if proof.get("verification_scope") == "adb_shell":
                view["verification_scope"] = "adb_shell"
            return view
        references = ([result["reference"]] if isinstance(result.get("reference"), dict) else
                      _dicts(result.get("references")))
        attempts = []
        for case in _dicts(result.get("cases")) + _dicts(result.get("oracles")):
            matches = {item.get("request_id") for item in _dicts(case.get("known_byte_matches"))}
            for item in _dicts(case.get("attempts")):
                if item.get("response_received"):
                    observed = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
                    attempts.append({"uri": item.get("mutated_uri") or item.get("uri"),
                                     "status": item.get("response_status"),
                                     "sha256": observed.get("sha256"),
                                     "byte_length": observed.get("byte_length"),
                                     "matched": item.get("request_id") is not None and
                                                item.get("request_id") in matches})
        for item in _dicts(result.get("references")):
            if item.get("uri"):
                observed = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
                attempts.append({"uri": item["uri"], "status": item.get("response_status"),
                                 "sha256": observed.get("sha256"),
                                 "byte_length": observed.get("byte_length"),
                                 "matched": item.get("exact_byte_match") is True})
        return {"kind": "file", "references": [{"path": item.get("path"),
                "sha256": item.get("sha256") or item.get("reference_sha256"),
                "byte_length": item.get("byte_length") or item.get("reference_size"),
                "outside_declared_roots": item.get("outside_declared_roots")}
                for item in references],
                "requests": attempts[:128]}
    if scanner == "consumer_file_write":
        for attempt in _dicts(result.get("attempts")):
            if attempt.get("verified_path_change"):
                escape = next((item for item in _dicts(attempt.get("escapes"))
                               if item.get("verified_files")), {})
                return {"kind": "file_write", "component": result.get("component"),
                        "payload": str(escape.get("payload_prefix") or "") +
                                   str(escape.get("escape_name") or ""),
                        "baseline_files": attempt.get("verified_baseline_files") or [],
                        "observed_files": escape.get("verified_files") or []}
    evidence = result.get("evidence") if isinstance(result.get("evidence"), dict) else {}
    if scanner == "unauthorized_query":
        request = evidence.get("request") if isinstance(evidence.get("request"), dict) else None
        return {"kind": "provider_query", "uri": evidence.get("uri"),
                "issued": type(result.get("request_count")) is int and result["request_count"] > 0,
                "request": request, "caller_uid": evidence.get("caller_uid"),
                "transport": evidence.get("transport"),
                "status": evidence.get("query_status"),
                "columns": evidence.get("columns") if isinstance(evidence.get("columns"), list) else [],
                "sampled_rows": evidence.get("sampled_rows")}
    keys = ("uri", "component", "caller_uid", "transport", "columns", "sampled_rows",
            "rows_truncated", "result_code", "before_read", "before_write",
            "after_read", "after_write", "returned_read_flag", "returned_write_flag",
            "returned_uri_matches")
    facts = {key: evidence[key] for key in keys if key in evidence and evidence[key] is not None}
    return {"kind": "other", "facts": facts} if facts else None


def _input_point(candidate, index):
    target = candidate.get("target") or {}
    if not isinstance(target, dict):
        target = {}
    flow = target.get("flow_evidence") or candidate.get("flow_evidence") or {}
    if not isinstance(flow, dict):
        flow = {}
    source, sink = flow.get("source") or {}, flow.get("sink") or {}
    source = source if isinstance(source, dict) else {}
    sink = sink if isinstance(sink, dict) else {}
    return {"target_index": index, "scanner": candidate.get("scanner"),
            "operation": candidate.get("operation"), "status": candidate.get("status"),
            "reasons": candidate.get("reasons") or [], "uri": target.get("uri"),
            "location": target.get("location"), "index": target.get("index"),
            "key": target.get("key"), "sample_value": candidate.get("sample_value"),
            "projection": target.get("projection"), "where": target.get("where"),
            "sort": target.get("sort"), "source": source.get("code_location"),
            "sink": sink.get("code_location"), "sink_api": sink.get("api"),
            "confidence": flow.get("confidence")}


def _counts(records):
    counts = {status: sum(item.get("finding_status") == status and
                          item.get("execution_status") != "skipped" for item in records)
              for status in ("confirmed", "suspected", "not_found_in_tested_scope", "inconclusive")}
    seen_private = set()
    for item in records:
        proof = item.get("proof")
        if (item.get("finding_status") != "confirmed" or
                item.get("execution_status") == "skipped" or
                not isinstance(proof, dict) or proof.get("kind") != "private_file"):
            continue
        identity = (item.get("scanner"), item.get("authority"), "private_file_read")
        if identity in seen_private:
            counts["confirmed"] -= 1
        else:
            seen_private.add(identity)
    positives = [item for item in records if item.get("finding_status") == "suspected"
                 and item.get("execution_status") != "skipped"]
    counts["sqlmap_injectable"] = sum(item.get("scanner") == "sqli" and
                                       item.get("reason") == "sqlmap_confirmed_injection"
                                       for item in positives)
    counts["might_be_injectable"] = sum(item.get("scanner") == "sqli" and
                                        item.get("reason") != "sqlmap_confirmed_injection"
                                        for item in positives)
    counts["other_needs_validation"] = sum(item.get("scanner") != "sqli" for item in positives)
    return counts


def _folder_inputs(root, aggregate, represented, warnings):
    by_package = defaultdict(list)
    for index, app in enumerate(_dicts(aggregate.get("apps"))):
        if isinstance(app.get("package_name"), str):
            by_package[app["package_name"]].append((index, app))
    current_parent = root / "apks" if (root / "apks").is_dir() else root
    current_folders = Counter()
    pending = []
    for folder in _folders(root):
        metadata = _read(folder / "metadata.json", warnings) or {}
        targets = _read(folder / "targets.json", warnings) or {}
        report = aggregate if folder == root else _read(folder / "exploit-report.json", warnings) or {}
        if not metadata and not targets and not report:
            continue
        package = metadata.get("package_name") or targets.get("package_name") or folder.name
        if report.get("document_type") == "provex.exploit_report":
            local_apps = [app for app in _dicts(report.get("apps")) if app.get("package_name") == package]
            report = local_apps[0] if local_apps and (folder != root or len(local_apps) == 1) else {}
        is_current = folder == root or folder.parent == current_parent
        if is_current:
            current_folders[package] += 1
        entries = by_package.get(package, [])
        if entries and not report:
            pending.append((folder, metadata, targets, package, is_current))
            continue
        # A local copy follows its APK when archived. Its saved source path can still name the current folder.
        for index, app in entries:
            if index not in represented and app == report:
                represented.add(index)
                break
        yield folder, metadata, targets, package, report

    for folder, metadata, targets, package, is_current in pending:
        entries = by_package[package]
        target = (folder / "targets.json").absolute()
        matches = []
        for index, app in entries:
            if index in represented:
                continue
            source = app.get("source")
            if isinstance(source, str) and source:
                path = Path(source)
                if path.absolute() == target or (root / path).absolute() == target:
                    matches.append((index, app))
            elif source in (None, "") and len(entries) == 1 and is_current and current_folders[package] == 1:
                matches.append((index, app))
        report = {}
        if len(matches) == 1:
            index, report = matches[0]
            represented.add(index)
        yield folder, metadata, targets, package, report


def load_dashboard(root: Path):
    """Read current saved files; absence of a report never means a negative finding."""
    from provex.app_download.installer import find_aapt

    aapt = find_aapt()
    warnings: list[str] = []
    aggregate = _read(root / "exploit-report.json", warnings) or {}
    represented = set()
    apps = []
    for folder, metadata, targets, package, report in _folder_inputs(root, aggregate, represented, warnings):
        candidates = targets.get("targets") if isinstance(targets.get("targets"), list) else []
        records = [_record(item) for item in _dicts(report.get("candidates"))]
        by_index = {item["target_index"]: item for item in records
                    if type(item.get("target_index")) is int}
        by_scenario = {item["scenario_id"]: item for item in records if item.get("scenario_id")}
        providers = []
        for provider in _dicts(metadata.get("providers")):
            if not isinstance(provider.get("authority"), str):
                continue
            authority = provider.get("authority")
            points = [_input_point(candidate, index)
                      for index, candidate in enumerate(candidates)
                      if isinstance(candidate, dict) and candidate.get("authority") == authority]
            for point in points:
                point["result"] = by_index.get(point["target_index"])
            providers.append({"authority": authority, "name": provider.get("name"),
                              "has_metadata": True,
                              "exported": provider.get("exported"), "enabled": provider.get("enabled"),
                              "read_permission": provider.get("read_permission"),
                              "write_permission": provider.get("write_permission"),
                              "uri_candidates": provider.get("uri_candidates") if isinstance(provider.get("uri_candidates"), list) else [],
                              "uri_matchers": provider.get("uri_matchers") if isinstance(provider.get("uri_matchers"), list) else [],
                              "flow_count": len(_dicts((provider.get("input_analysis") or {}).get("flows")))
                              if isinstance(provider.get("input_analysis"), dict) else 0,
                              "points": points})
        # Targets can be supplied without a metadata file. Keep those points visible.
        known = {provider["authority"] for provider in providers}
        for authority in dict.fromkeys(candidate.get("authority") for candidate in candidates
                                       if isinstance(candidate, dict) and isinstance(candidate.get("authority"), str)):
            if authority in known:
                continue
            points = [_input_point(candidate, index)
                      for index, candidate in enumerate(candidates)
                      if isinstance(candidate, dict) and candidate.get("authority") == authority]
            for point in points:
                point["result"] = by_index.get(point["target_index"])
            providers.append({"authority": authority, "name": None, "has_metadata": False,
                              "exported": None,
                              "enabled": None, "read_permission": None, "write_permission": None,
                              "uri_candidates": list(dict.fromkeys(point["uri"] for point in points
                                                                     if point["uri"])),
                              "uri_matchers": [], "flow_count": 0,
                              "points": points})
        scenarios = [{"id": item.get("id"), "status": item.get("status"),
                      "authority": item.get("authority"),
                      "uri": next((step.get("uri") for step in item.get("steps", [])
                                   if isinstance(step, dict) and step.get("operation") == "insert"), None),
                      "input_location": item.get("input_location"),
                      "key": next((step.get("key") for step in item.get("steps", [])
                                   if isinstance(step, dict) and step.get("operation") == "update"), None),
                      "reasons": item.get("reasons") or [],
                      "operations": [step.get("operation") for step in item.get("steps", [])
                                     if isinstance(step, dict)],
                      "result": by_scenario.get(item.get("id"))}
                     for item in _dicts(targets.get("scenarios"))]
        known = {provider["authority"] for provider in providers}
        for authority in dict.fromkeys(item["authority"] for item in scenarios if item["authority"]):
            if authority in known:
                continue
            providers.append({"authority": authority, "name": None, "has_metadata": False,
                              "exported": None,
                              "enabled": None, "read_permission": None, "write_permission": None,
                              "uri_candidates": [], "uri_matchers": [], "flow_count": 0,
                              "points": []})
        for provider in providers:
            related = [item for item in scenarios if item["authority"] == provider["authority"]]
            provider["scenario_count"] = len(related)
            provider["record_count"] = sum(item.get("authority") == provider["authority"]
                                           for item in records)
            if not provider["uri_candidates"]:
                provider["uri_candidates"] = list(dict.fromkeys(item["uri"] for item in related
                                                                     if item["uri"]))
        counts = _counts(records)
        scanners = {point.get("scanner") for provider in providers for point in provider["points"]}
        scanners.update(item.get("scanner") for item in records)
        if scenarios:
            scanners.add("sqli")
        source = str(folder.relative_to(root))
        apps.append({"id": hashlib.sha256(source.encode()).hexdigest()[:12], "source": source,
                     "package_name": package, "app_name": _app_name(folder, metadata, aapt),
                     "report_only": False, "has_targets": bool(targets),
                     "version_name": metadata.get("version_name"),
                     "version_code": metadata.get("version_code"),
                     "apk_sha256": metadata.get("apk_sha256") or targets.get("source_apk_sha256"),
                     "collection_status": metadata.get("collection_status"),
                     "scan_status": report.get("execution_status") if report else None,
                     "provider_count": len(providers), "point_count": sum(len(p["points"]) for p in providers),
                     "scenario_count": len(scenarios),
                     "record_count": len(records),
                     "completed_count": sum(item.get("execution_status") == "completed" for item in records),
                     "scanners": sorted(item for item in scanners if isinstance(item, str) and item),
                     "counts": counts, "providers": providers, "scenarios": scenarios,
                     "results": records})
    known_names = {app["package_name"]: app["app_name"] for app in apps if app["app_name"]}
    for path in sorted(root.glob("*report*.json")):
        document = aggregate if path.name == "exploit-report.json" else _read(path, warnings)
        if not isinstance(document, dict) or document.get("document_type") != "provex.exploit_report":
            continue
        package_occurrences = Counter()
        for index, app in enumerate(_dicts(document.get("apps"))):
            if not isinstance(app.get("package_name"), str):
                continue
            package = app["package_name"]
            package_occurrences[package] += 1
            if path.name == "exploit-report.json" and index in represented:
                continue
            records = [_record(item) for item in _dicts(app.get("candidates"))]
            app_name = app.get("app_name") if isinstance(app.get("app_name"), str) else None
            app_name = app_name or known_names.get(package)
            if not app_name:
                for parent in (root / "apks", *sorted(root.glob("apks.prev-*"), reverse=True)):
                    folder = parent / package
                    if folder.is_dir() and not folder.is_symlink():
                        app_name = _app_name(folder, {}, aapt)
                        if app_name:
                            break
            authorities = dict.fromkeys(item.get("authority") for item in _dicts(app.get("candidates"))
                                         if isinstance(item.get("authority"), str))
            providers = []
            for authority in authorities:
                uris = list(dict.fromkeys(item["uri"] for item in records
                                               if item.get("authority") == authority and item.get("uri")))
                providers.append({"authority": authority, "name": None, "has_metadata": False,
                                  "exported": None,
                                  "enabled": None, "read_permission": None, "write_permission": None,
                                  "uri_candidates": uris, "uri_matchers": [], "flow_count": 0,
                                  "points": [], "scenario_count": 0,
                                  "record_count": sum(item.get("authority") == authority for item in records)})
            source = str(path.relative_to(root))
            record_id = f"{source} · {package}"
            if package_occurrences[package] > 1:
                record_id += f" · {package_occurrences[package]}"
            apps.append({"id": hashlib.sha256(record_id.encode()).hexdigest()[:12], "source": source,
                         "package_name": package, "app_name": app_name,
                         "report_only": True, "has_targets": False,
                         "version_name": None, "version_code": None,
                         "apk_sha256": None, "collection_status": None,
                         "scan_status": app.get("execution_status") or document.get("execution_status"),
                         "provider_count": len(providers), "point_count": 0, "scenario_count": 0,
                         "record_count": len(records),
                         "completed_count": sum(item.get("execution_status") == "completed" for item in records),
                         "scanners": sorted({item["scanner"] for item in records
                                             if isinstance(item.get("scanner"), str) and item["scanner"]}),
                         "counts": _counts(records), "providers": providers,
                         "scenarios": [], "results": records})
            if app_name:
                known_names[package] = app_name
    apps.sort(key=lambda app: (app["package_name"] or "", app["source"]))
    summary = {"apps": len(apps), "providers": sum(app["provider_count"] for app in apps),
               "points": sum(app["point_count"] for app in apps),
               "scanners": sorted({scanner for app in apps for scanner in app["scanners"]}),
               "confirmed": sum(app["counts"]["confirmed"] for app in apps),
               "suspected": sum(app["counts"]["suspected"] for app in apps),
               "inconclusive": sum(app["counts"]["inconclusive"] for app in apps),
               "sqlmap_injectable": sum(app["counts"]["sqlmap_injectable"] for app in apps),
               "might_be_injectable": sum(app["counts"]["might_be_injectable"] for app in apps),
               "other_needs_validation": sum(app["counts"]["other_needs_validation"] for app in apps)}
    return {"summary": summary, "apps": apps, "warnings": warnings}
