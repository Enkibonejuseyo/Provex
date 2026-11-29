"""Observe exported Activity entry without claiming a vulnerability was exercised.

The probe deliberately supplies no content URI or attacker-controlled Provider.
Android accepting ``am start`` establishes only that the shell caller could launch
the component. It does not validate any static finding's source-to-sink flow.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
import subprocess
from zipfile import ZipFile


NS = "{http://schemas.android.com/apk/res/android}"
PACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
ACTIONS = ("android.intent.action.VIEW", "android.intent.action.SEND")


def manifest_from_apk(path, *, expected_sha256=None):
    """Read the base APK manifest, optionally checking its metadata hash."""
    from androguard.core.axml import AXMLPrinter

    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256) is None:
            raise ValueError("invalid_expected_apk_sha256")
        digest = hashlib.sha256()
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected_sha256.lower():
            raise ValueError("apk_sha256_mismatch")
    with ZipFile(path) as archive:
        return AXMLPrinter(archive.read("AndroidManifest.xml")).get_xml_obj()


def _class_name(name, package):
    if not isinstance(name, str) or not name or name.startswith(("@", "?")):
        return None
    resolved = package + name if name.startswith(".") else (
        package + "." + name if "." not in name else name)
    return resolved if CLASS.fullmatch(resolved) else None


def _available(node):
    return node.get(NS + "enabled", "true") == "true"


def _unprotected(node):
    return not node.get(NS + "permission")


def _action(node, finding):
    declared = {item.get(NS + "name")
                for intent_filter in node.findall("intent-filter")
                for item in intent_filter.findall("action")}
    operation = finding.get("operation")
    preferred = "android.intent.action." + operation if operation in ("ACTION_VIEW", "ACTION_SEND") else None
    if preferred in declared:
        return preferred
    return next((action for action in ACTIONS if action in declared), None)


def build_activity_entry_candidates(metadata, manifest):
    """Match static findings to exactly declared, exported, unprotected entries.

    An alias is launched by its alias component name, and its target Activity
    must exist and be enabled. No implicit export defaults are inferred.
    """
    package = metadata.get("package_name")
    if not isinstance(package, str) or PACKAGE.fullmatch(package) is None:
        raise ValueError("invalid_package_name")
    if not all(hasattr(manifest, name) for name in ("get", "find", "findall")) or manifest.get("package") != package:
        raise ValueError("manifest_package_mismatch")
    app = manifest.find("application")
    if app is None or not _available(app) or not _unprotected(app):
        return []
    activities = {
        name: node for node in app.findall("activity")
        if (name := _class_name(node.get(NS + "name"), package)) is not None
    }
    declarations = {}
    for name, node in activities.items():
        if node.get(NS + "exported") == "true" and _available(node) and _unprotected(node):
            declarations[name] = (node, name, "activity")
    for alias in app.findall("activity-alias"):
        name = _class_name(alias.get(NS + "name"), package)
        target = _class_name(alias.get(NS + "targetActivity"), package)
        target_node = activities.get(target)
        if (name and target_node is not None and alias.get(NS + "exported") == "true"
                and _available(alias) and _unprotected(alias)
                and _available(target_node) and _unprotected(target_node)):
            declarations[name] = (alias, target, "activity_alias")

    grouped = {}
    for finding in metadata.get("static_findings", []):
        if (not isinstance(finding, dict) or finding.get("analysis_kind") != "apk_static"
                or finding.get("finding_status") != "suspected"):
            continue
        component = finding.get("component")
        if not isinstance(component, str) or component not in declarations:
            continue
        node, target, kind = declarations[component]
        item = grouped.setdefault(component, {"component": component, "target_activity": target,
                                              "kind": kind, "action": None, "finding_codes": []})
        code = finding.get("code")
        if isinstance(code, str) and code not in item["finding_codes"]:
            item["finding_codes"].append(code)
        item["action"] = item["action"] or _action(node, finding)
    return [grouped[name] for name in sorted(grouped)]


def _run(argv, timeout):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return {"returncode": result.returncode, "stdout": result.stdout[:8192],
            "stderr": result.stderr[:8192]}


def _invoke(runner, argv, timeout):
    try:
        result = runner(argv, timeout)
    except (OSError, subprocess.TimeoutExpired):
        return {"returncode": -1, "stdout": "", "stderr": "", "error": "adb_command_failed"}
    if not isinstance(result, dict) or not all(key in result for key in ("returncode", "stdout", "stderr")):
        return {"returncode": -1, "stdout": "", "stderr": "", "error": "invalid_runner_result"}
    return result


def _entry_status(result):
    stdout, stderr = result["stdout"], result["stderr"]
    combined = stdout + "\n" + stderr
    if result.get("error"):
        return "inconclusive", result["error"]
    if "Permission Denial" in combined or "SecurityException" in combined:
        return "permission_denied", "activity_permission_denied"
    if "does not exist" in combined or "unable to resolve Intent" in combined:
        return "not_resolved", "activity_not_resolved"
    if (result["returncode"] == 0 and re.search(r"(?m)^Status: ok\s*$", stdout)
            and not re.search(r"(?m)^Error:", combined)):
        # The Activity line may name the alias target or a redirect. The
        # explicit -n argument is the component whose launch was accepted.
        return "launch_accepted", None
    return "inconclusive", "launch_result_unverified"


def probe_activity_entries(metadata, manifest, *, serial, adb_path="adb", user_id=0,
                           timeout=15.0, runner=None):
    """Launch eligible components as shell UID 2000 and report entry only.

    The returned report never sets a dynamic vulnerability finding. A caller
    may attach it beside static findings, but must not count launch acceptance
    as source-to-sink or exploit confirmation.
    """
    if not isinstance(serial, str) or not serial or not re.fullmatch(r"[A-Za-z0-9_.:-]+", serial):
        raise ValueError("invalid_device_serial")
    if type(user_id) is not int or user_id < 0:
        raise ValueError("invalid_user_id")
    if type(timeout) not in (float, int) or timeout <= 0:
        raise ValueError("invalid_timeout")
    candidates = build_activity_entry_candidates(metadata, manifest)
    command = _run if runner is None else runner
    package = metadata["package_name"]
    report = {"document_type": "provex.activity_entry_report", "schema_version": 1,
              "package_name": package, "source_apk_sha256": metadata.get("apk_sha256"),
              "device_serial": serial, "user_id": user_id,
              "started_at": datetime.now(timezone.utc).isoformat(),
              "scope": "exported_activity_launch_only", "vulnerability_verdict": "not_evaluated",
              "installed_artifact_identity": "version_only",
              "results": [], "execution_status": "partial"}
    if not candidates:
        report["reason"] = "no_eligible_activity_findings"
        return report

    prefix = [str(adb_path), "-s", serial, "shell", "-T"]
    identity = _invoke(command, prefix + ["id", "-u"], timeout)
    if identity["returncode"] != 0 or identity["stdout"].strip() != "2000":
        report["reason"] = "shell_uid_not_2000"
        return report
    package_result = _invoke(command, prefix + ["cmd", "package", "list", "packages",
                                                "--show-versioncode", "--user", str(user_id), package], timeout)
    versions = re.findall(r"(?m)^package:" + re.escape(package) + r"\s+versionCode:(\d+)\s*$",
                          package_result["stdout"])
    if (package_result["returncode"] != 0 or len(versions) != 1
            or type(metadata.get("version_code")) is not int
            or int(versions[0]) != metadata["version_code"]):
        report["reason"] = "installed_package_version_unverified"
        return report

    for candidate in candidates:
        argv = prefix + ["am", "start", "-W", "--user", str(user_id),
                         "-n", package + "/" + candidate["component"]]
        if candidate["action"]:
            argv += ["-a", candidate["action"]]
        result = _invoke(command, argv, timeout)
        status, reason = _entry_status(result)
        report["results"].append({**candidate, "entry_status": status,
                                  "execution_status": "completed" if status == "launch_accepted" else "partial",
                                  "reason": reason, "command": argv,
                                  "returncode": result["returncode"],
                                  "stdout": result["stdout"][:8192],
                                  "stderr": result["stderr"][:8192],
                                  "vulnerability_verdict": "not_evaluated",
                                  "limitation": "Only shell launch acceptance was observed; no external URI, "
                                                "attacker-controlled Provider, file name, file bytes, or "
                                                "source-to-sink execution was tested. The installed APK "
                                                "hash was not verified by this probe."})
    report["execution_status"] = ("completed" if report["results"] and all(
        item["entry_status"] == "launch_accepted" for item in report["results"]) else "partial")
    return report
