"""Static APK collection. No installation, credentials, or device access."""
from copy import deepcopy
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from .contract import validate_metadata, validate_uri
from .dex_analysis import analyze_dex_files, guarded_provider_matchers, matcher_uri, class_lineage
from .resources import collect_file_paths, path_templates, file_provider_info, broad_path_signals, FILE_PATHS, resolve_provider_authorities, resolve_string_resource
from .permissions import protection_level, enrich_permissions
from .exposure import collect_query_methods, assess_exposure, assess_unprotected_uri_file_paths
from .query_guards import collect_query_guards
from .file_mode import collect_file_mode_methods, assess_file_mode_exposure
from .consumer import collect_consumer_file_flows
from .capability import collect_capability_queries, assess_capability_exposure
from .sqlite_exposure import assess_support_sqlite_selection
from .intent_result import collect_intent_result_flows, assess_intent_result_return
from .qp_stream import collect_qp_stream_methods, assess_qp_stream_exposure
from .intent_state import collect_intent_state_flows, assess_intent_state_exposure
from .activity_path_guard import collect_lexical_path_guards, assess_lexical_path_guards
from .settings_import import collect_settings_imports, assess_settings_imports
from .display_name_write import collect_display_name_write_flows, assess_display_name_write
from .list_import import collect_list_imports, assess_list_imports
from .track_import import collect_track_imports, assess_track_imports
from .fileprovider_chain_exposure import collect_fileprovider_chain_evidence, assess_fileprovider_chains
from .content_name_copy import collect_content_name_copies, assess_content_name_copies
from .import_name_write import collect_import_name_write_flows, assess_import_name_write
from .cloud_share import collect_cloud_share_flows, assess_cloud_share_flows
from .external_name_import import collect_external_name_import_evidence, assess_external_name_import
from .alias_cache_write import collect_alias_cache_write_flows, assess_alias_cache_write
from .jabber_share_exposure import collect_jabber_share_evidence, assess_jabber_share_exposure
from .clip_share_write import collect_clip_share_write_flows, assess_clip_share_write
from .comic_import_exposure import collect_comic_import_evidence, assess_comic_import_exposure
from .office_document_exposure import collect_office_document_evidence, assess_office_document_exposure
from .share_text_write import collect_share_text_writes, assess_share_text_writes
from provex.common import paths

NS = "{http://schemas.android.com/apk/res/android}"
DEFAULT_APK_ROOT = Path(paths.out("apks"))
PACKAGE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def class_name(name, package):
    return package + name if name.startswith(".") else package + "." + name if name and "." not in name else name


def default_reader(path):
    try:
        from androguard.core.apk import APK
        from androguard.core.dex import DEX
        from androguard.core.axml import AXMLPrinter
    except ImportError as exc:
        raise RuntimeError('Install APK support in the same Python environment: python -m pip install "androguard==4.1.4"') from exc
    # The full APK analysis loads localized AOSP permission descriptions using
    # the host's default encoding in Androguard 4.1.4. We need binary XML/DEX,
    # not that catalog; parse those directly so Windows CP949 also works.
    apk = APK(str(path), skip_analysis=True)
    manifest = AXMLPrinter(apk.get_file("AndroidManifest.xml")).get_xml_obj()
    if manifest is None:
        raise ValueError("APK has no readable Manifest")
    authority_errors = resolve_provider_authorities(apk, manifest)
    strings, errors, dex_files = [], [], []
    for dex_name in apk.get_dex_names():
        try:
            parsed_dex = DEX(apk.get_file(dex_name))
            strings.extend(parsed_dex.get_strings())
            dex_files.append((dex_name, parsed_dex))
        except Exception as exc:
            errors.append(f"DEX {dex_name}: {type(exc).__name__}")
    app = manifest.find("application")
    provider_classes = []
    for node in app.findall("provider") if app is not None else []:
        name = class_name(node.get(NS + "name", ""), manifest.get("package", ""))
        if name:
            provider_classes.append("L" + name.replace(".", "/") + ";")
    provider_authorities = {}
    for node in app.findall("provider") if app is not None else []:
        name = class_name(node.get(NS + "name", ""), manifest.get("package", ""))
        authorities = node.get(NS + "authorities", "").split(";")
        if name and len(authorities) == 1 and authorities[0] and not authorities[0].startswith(("@", "?")):
            provider_authorities["L" + name.replace(".", "/") + ";"] = authorities[0]
    from functools import lru_cache
    @lru_cache(maxsize=1024)
    def resource_string(identifier):
        try:
            return resolve_string_resource(apk, identifier)
        except (ValueError, KeyError, TypeError, OSError, RecursionError):
            return None
    analysis = analyze_dex_files(dex_files, provider_classes, resource_string=resource_string)
    recovered = guarded_provider_matchers(dex_files, provider_authorities, resource_string)
    existing = {(m["code_location"]["class_name"], m["path_pattern"], m["match_code"])
                for m in analysis["uri_matchers"]}
    analysis["uri_matchers"].extend(m for m in recovered
        if (m["code_location"]["class_name"], m["path_pattern"], m["match_code"]) not in existing)
    query_methods = collect_query_methods(dex_files, provider_classes)
    query_guards = collect_query_guards(dex_files, provider_classes)
    file_mode_methods = collect_file_mode_methods(dex_files, provider_classes)
    consumer_flows = collect_consumer_file_flows(manifest, dex_files)
    capability_queries = collect_capability_queries(dex_files, provider_classes)
    intent_result_flows = collect_intent_result_flows(manifest, dex_files)
    qp_stream_methods = collect_qp_stream_methods(dex_files, provider_classes)
    intent_state_flows = collect_intent_state_flows(manifest, dex_files)
    lexical_path_guards = collect_lexical_path_guards(manifest, dex_files)
    settings_import_flows = collect_settings_imports(manifest, dex_files)
    display_name_write_flows = collect_display_name_write_flows(manifest, dex_files)
    list_import_flows = collect_list_imports(manifest, dex_files)
    track_import_flows = collect_track_imports(manifest, dex_files)
    content_name_copy_flows = collect_content_name_copies(manifest, dex_files)
    import_name_write_flows = collect_import_name_write_flows(manifest, dex_files)
    cloud_share_flows = collect_cloud_share_flows(manifest, dex_files)
    external_name_import_evidence = collect_external_name_import_evidence(manifest, dex_files)
    alias_cache_write_flows = collect_alias_cache_write_flows(manifest, dex_files)
    jabber_share_evidence = collect_jabber_share_evidence(manifest, dex_files)
    clip_share_write_flows = collect_clip_share_write_flows(manifest, dex_files)
    comic_import_evidence = collect_comic_import_evidence(manifest, dex_files)
    office_document_evidence = collect_office_document_evidence(manifest, dex_files)
    share_text_writes = collect_share_text_writes(manifest, dex_files)
    file_paths, resource_errors = collect_file_paths(apk, manifest)
    fileprovider_chain_evidence = (collect_fileprovider_chain_evidence(manifest, dex_files)
                                   if any(path.get("tag") == "root-path" and path.get("path") in (".", "/")
                                          for declarations in file_paths.values() for path in declarations)
                                   else [])
    errors.extend(resource_errors)
    return {"manifest": manifest, "strings": strings, "errors": errors, "manifest_resource_errors": authority_errors,
            "uri_matchers": analysis["uri_matchers"], "code_uris": analysis["code_uris"],
            "analysis_issues": analysis["issues"], "file_methods": analysis["file_methods"],
            "query_methods": query_methods, "query_guards": query_guards,
            "file_mode_methods": file_mode_methods,
            "consumer_flows": consumer_flows,
            "capability_queries": capability_queries,
            "intent_result_flows": intent_result_flows,
            "qp_stream_methods": qp_stream_methods,
            "intent_state_flows": intent_state_flows,
            "lexical_path_guards": lexical_path_guards,
            "settings_import_flows": settings_import_flows,
            "display_name_write_flows": display_name_write_flows,
            "list_import_flows": list_import_flows,
            "track_import_flows": track_import_flows,
            "content_name_copy_flows": content_name_copy_flows,
            "import_name_write_flows": import_name_write_flows,
            "cloud_share_flows": cloud_share_flows,
            "external_name_import_evidence": external_name_import_evidence,
            "alias_cache_write_flows": alias_cache_write_flows,
            "jabber_share_evidence": jabber_share_evidence,
            "clip_share_write_flows": clip_share_write_flows,
            "comic_import_evidence": comic_import_evidence,
            "office_document_evidence": office_document_evidence,
            "share_text_writes": share_text_writes,
            "fileprovider_chain_evidence": fileprovider_chain_evidence,
            "class_parents": analysis["class_parents"], "file_provider_resources": file_paths,
            "provider_inputs": analysis.get("provider_inputs", {}), "normal_requests": analysis.get("normal_requests", [])}


def boolean(raw, default=None):
    if raw is None:
        return default
    if raw in ("true", "1"):
        return True
    if raw in ("false", "0"):
        return False
    return None


def permission(raw):
    if raw is None or raw == "":
        return None
    if raw.startswith(("@", "?")):
        raise ValueError("Unresolved permission resource")
    return raw


def providers_from_manifest(node, app, package, target):
    """Parse one declaration and expand its authority aliases."""
    providers = []
    authorities = node.get(NS + "authorities", "")
    if not authorities or authorities.startswith(("@", "?")) or "${" in authorities:
        raise ValueError("Unresolved/missing authority")
    name = class_name(node.get(NS + "name", ""), package)
    if not name or name.startswith(("@", "?")):
        raise ValueError("Unresolved/missing provider name")
    common = {"name": name, "uri_candidates": [], "uri_details": [], "uri_matchers": []}
    for out, raw, default in (
        ("enabled", node.get(NS + "enabled"), True),
        ("exported", node.get(NS + "exported"), target <= 16),
        ("grant_uri_permissions", node.get(NS + "grantUriPermissions"), False),
    ):
        value = boolean(raw, default)
        if out == "enabled":
            app_enabled = boolean(app.get(NS + "enabled"), True)
            value = False if value is False or app_enabled is False else True if value is True and app_enabled is True else None
        if value is not None:
            common[out] = value
    raw_export = node.get(NS + "exported")
    if raw_export is None or boolean(raw_export) is not None:
        common["exported_declared"] = boolean(raw_export)
    try:
        ap = permission(app.get(NS + "permission"))
        pp = permission(node.get(NS + "permission"))
        fallback = pp if pp is not None else ap
        common.update(application_permission=ap, permission=pp,
                      read_permission=permission(node.get(NS + "readPermission")) or fallback,
                      write_permission=permission(node.get(NS + "writePermission")) or fallback)
    except ValueError:
        common["permission_resolution"] = "unresolved"
    for tag, key in (("path-permission", "path_permissions"), ("grant-uri-permission", "grant_uri_permission_patterns")):
        rules = []
        for child in node.findall(tag):
            rule = {"path_attributes": {k.removeprefix(NS): v for k, v in child.attrib.items() if k.startswith(NS) and k.removeprefix(NS).startswith("path")}}
            if tag == "path-permission":
                for attr, field in (("permission", "permission"), ("readPermission", "read_permission"), ("writePermission", "write_permission")):
                    raw = child.get(NS + attr)
                    if raw and raw.startswith(("@", "?")):
                        common["permission_resolution"] = "unresolved"
                    rule[field] = raw or None
            rules.append(rule)
        common[key] = rules
    common["meta_data"] = [
        {k.removeprefix(NS): v for k, v in child.attrib.items()}
        for child in node.findall("meta-data")
    ]
    common["manifest_attributes"] = {k.removeprefix(NS): v for k, v in node.attrib.items() if k.startswith(NS)}
    for authority in authorities.split(";"):
        if authority.strip():
            providers.append({**deepcopy(common), "authority": authority.strip()})
    return providers


def _resolve_source(source, apk_root=None):
    """Resolve the package/APK/manifest input shared by the API and CLI."""
    original = str(source)
    path = Path(source)
    expected_package = None
    if path.suffix.lower() not in (".apk", ".json") and PACKAGE_NAME.fullmatch(original):
        expected_package = original
        root = Path(apk_root).resolve() if apk_root is not None else DEFAULT_APK_ROOT.resolve()
        folder = (root / original).resolve()
        if not folder.is_relative_to(root):
            raise ValueError("Package directory escapes APK root")
        manifest = folder / "download_manifest.json"
        if manifest.is_file():
            path = manifest
        else:
            apks = sorted(p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".apk")
            if not apks:
                raise FileNotFoundError(f"No APK in package directory: {folder}")
            if len(apks) > 1:
                raise ValueError("Multiple APKs in package directory require download_manifest.json")
            path = apks[0]
        if not path.resolve().is_relative_to(folder):
            raise ValueError("Package input escapes package directory")
    path = path.resolve()
    return path, expected_package


def collect_metadata(source, *, apk_root=None, apk_reader=None):
    """Return metadata from a package, APK or manifest; never writes outputs.

    Package folders contain one original-named APK or download_manifest.json.
    apk_reader is an optional callable for alternate parsers and testing.
    """
    path, expected_package = _resolve_source(source, apk_root)
    if path.suffix.lower() == ".apk":
        path = path.resolve(strict=True)
        download = {"files_detail": [{"name": path.name}]}
    else:
        download = json.loads(path.read_text(encoding="utf-8-sig"))
    if expected_package is not None:
        if not isinstance(download, dict):
            raise ValueError("Download manifest must be an object")
        if download.get("package") not in (None, expected_package):
            raise ValueError("Download manifest does not match requested package")
        download["package"] = expected_package
    return _collect(path.parent, download, default_reader if apk_reader is None else apk_reader)


def _collect(folder, download, reader):
    if not isinstance(download, dict):
        raise ValueError("Download manifest must be an object")
    entries = download.get("files_detail")
    if not isinstance(entries, list):
        raise ValueError("files_detail array required")
    parsed, files, errors, matcher_records = [], [], [], []
    code_uris, analysis_issues, file_methods, class_parents, resource_records = [], [], [], {}, {}
    input_records, normal_requests, query_methods, query_guards, file_mode_methods = {}, [], [], [], []
    consumer_flows, capability_queries, intent_result_flows, qp_stream_methods = [], [], [], []
    intent_state_flows = []
    lexical_path_guards = []
    settings_import_flows = []
    display_name_write_flows = []
    list_import_flows = []
    track_import_flows = []
    content_name_copy_flows = []
    import_name_write_flows = []
    cloud_share_flows = []
    external_name_import_evidence = []
    alias_cache_write_flows = []
    jabber_share_evidence = []
    clip_share_write_flows = []
    comic_import_evidence = []
    office_document_evidence = []
    share_text_writes = []
    fileprovider_chain_evidence = []
    def error(code, message):
        errors.append({"stage": "artifact_collection", "code": code, "message": message})
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("File entry must be an object")
        name = entry.get("name")
        if not isinstance(name, str):
            raise ValueError("File name required")
        file = (folder / name).resolve()
        if not file.is_relative_to(folder) or file in seen:
            raise ValueError("Duplicate file or path escapes artifact directory")
        seen.add(file)
        if file.suffix.lower() != ".apk":
            continue
        record = {"id": f"apk-{len(files)}", "name": name, "kind": "unknown", "analysis_status": "failed", "signature_status": "skipped"}
        files.append(record)
        try:
            record["sha256"] = sha256(file)
            if entry.get("sha256") and entry["sha256"] != record["sha256"]:
                raise ValueError("FILE_HASH_MISMATCH")
            result = reader(file)
            root = result["manifest"]
            package = root.get("package")
            version = int(root.get(NS + "versionCode"))
            major = int(root.get(NS + "versionCodeMajor", "0"))
            version = (major << 32) | version
            if not package or version < 0:
                raise ValueError("Invalid APK identity")
            split = root.get("split")
            record["kind"] = "split" if split else "base"
            record["analysis_status"] = "analyzed"
            # Download signature claims are provenance, not freshly verified results.
            record["download_signature_status"] = entry.get("sig_verified", "skipped")
            for issue in result.get("errors", []):
                error("DEX_ANALYSIS_FAILED", str(issue))
            for issue in result.get("manifest_resource_errors", []):
                error("MANIFEST_RESOURCE_FAILED", str(issue))
            parsed.append((record, root, package, version, result.get("strings", [])))
            matcher_records.extend({**match, "artifact_file_id": record["id"]} for match in result.get("uri_matchers", []))
            code_uris.extend({**uri, "artifact_file_id": record["id"]} for uri in result.get("code_uris", []))
            normal_requests.extend({**request, "artifact_file_id": record["id"]} for request in result.get("normal_requests", []))
            analysis_issues.extend({**issue, "artifact_file_id": record["id"]} for issue in result.get("analysis_issues", []))
            file_methods.extend({**method, "artifact_file_id": record["id"]} for method in result.get("file_methods", []))
            query_methods.extend({**method, "artifact_file_id": record["id"]} for method in result.get("query_methods", []))
            query_guards.extend({**guard, "artifact_file_id": record["id"]} for guard in result.get("query_guards", []))
            file_mode_methods.extend({**method, "artifact_file_id": record["id"]} for method in result.get("file_mode_methods", []))
            consumer_flows.extend({**flow, "artifact_file_id": record["id"]} for flow in result.get("consumer_flows", []))
            capability_queries.extend({**item, "artifact_file_id": record["id"]} for item in result.get("capability_queries", []))
            intent_result_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("intent_result_flows", []))
            qp_stream_methods.extend({**item, "artifact_file_id": record["id"]} for item in result.get("qp_stream_methods", []))
            intent_state_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("intent_state_flows", []))
            lexical_path_guards.extend({**item, "artifact_file_id": record["id"]} for item in result.get("lexical_path_guards", []))
            settings_import_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("settings_import_flows", []))
            display_name_write_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("display_name_write_flows", []))
            list_import_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("list_import_flows", []))
            track_import_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("track_import_flows", []))
            content_name_copy_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("content_name_copy_flows", []))
            import_name_write_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("import_name_write_flows", []))
            cloud_share_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("cloud_share_flows", []))
            external_name_import_evidence.extend({**item, "artifact_file_id": record["id"]} for item in result.get("external_name_import_evidence", []))
            alias_cache_write_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("alias_cache_write_flows", []))
            jabber_share_evidence.extend({**item, "artifact_file_id": record["id"]} for item in result.get("jabber_share_evidence", []))
            clip_share_write_flows.extend({**item, "artifact_file_id": record["id"]} for item in result.get("clip_share_write_flows", []))
            comic_import_evidence.extend({**item, "artifact_file_id": record["id"]} for item in result.get("comic_import_evidence", []))
            office_document_evidence.extend({**item, "artifact_file_id": record["id"]} for item in result.get("office_document_evidence", []))
            share_text_writes.extend({**item, "artifact_file_id": record["id"]} for item in result.get("share_text_writes", []))
            fileprovider_chain_evidence.extend({**item, "artifact_file_id": record["id"]} for item in result.get("fileprovider_chain_evidence", []))
            class_parents.update(result.get("class_parents", {}))
            resource_records[record["id"]] = result.get("file_provider_resources", {})
            for cls, report in result.get("provider_inputs", {}).items():
                input_records[(record["id"], cls)] = report
        except Exception as exc:
            if isinstance(exc, RuntimeError):
                raise
            error("APK_ANALYSIS_FAILED", f"{name}: {exc}")
    bases = [item for item in parsed if item[0]["kind"] == "base"]
    if len(bases) != 1:
        raise ValueError("Exactly one readable base APK required")
    base, root, package, version, _ = bases[0]
    if download.get("package") and download["package"] != package:
        raise ValueError("Requested package does not match APK")
    for _, _, pkg, vc, _ in parsed:
        if pkg != package or vc != version:
            raise ValueError("APK package/version mismatch")
    uses = root.find("uses-sdk")
    min_sdk = int(uses.get(NS + "minSdkVersion", "1")) if uses is not None else 1
    target = int(uses.get(NS + "targetSdkVersion", str(min_sdk))) if uses is not None else min_sdk
    document = {"document_type": "provex.collector", "schema_version": 2, "package_name": package,
                "version_code": version, "version_name": root.get(NS + "versionName"),
                "min_sdk": min_sdk, "target_sdk": target, "apk_sha256": base["sha256"],
                "providers": [], "collection_status": "complete", "errors": errors}
    document["requested_permissions"] = sorted({n.get(NS + "name") for _, m, _, _, _ in parsed
        for tag in ("uses-permission", "uses-permission-sdk-23") for n in m.findall(tag) if n.get(NS + "name")})
    document["permission_declarations"] = [
        {"artifact_file_id": record["id"], "attributes": {k.removeprefix(NS): v for k, v in n.attrib.items()},
         "protection": protection_level(n.get(NS + "protectionLevel"))}
        for record, m, _, _, _ in parsed for n in m.findall("permission")]
    app = root.find("application")
    document["application_attributes"] = {k.removeprefix(NS): v for k, v in app.attrib.items()} if app is not None else {}
    by_authority = {}
    for record, manifest, _, _, _ in parsed:
        # Parse declarations independently so one malformed provider cannot hide others.
        app = manifest.find("application")
        if app is None:
            continue
        for node in app.findall("provider"):
            try:
                for provider in providers_from_manifest(node, app, package, target):
                    provider["artifact_file_id"] = record["id"]
                    provider["application_attributes"] = {k.removeprefix(NS): v for k, v in app.attrib.items()}
                    authority = provider["authority"]
                    validate_uri("content://" + authority, authority)
                    if any(c.isspace() or c in ";/@?#:" for c in authority):
                        raise ValueError("Invalid provider authority")
                    if authority in by_authority:
                        # Some APKs repeat the same provider node verbatim in
                        # one manifest. Keep one copy when the complete parsed
                        # declaration and source artifact are identical; any
                        # changed setting or another artifact is a conflict.
                        if by_authority[authority] == provider:
                            continue
                        error("DUPLICATE_AUTHORITY", f"Conflicting declaration: {authority}")
                        continue
                    by_authority[authority] = provider
                    if any(key not in provider for key in ("enabled", "exported", "grant_uri_permissions")):
                        error("UNRESOLVED_PROVIDER_SETTING", f"{record['name']}: {authority}")
                    if provider.get("permission_resolution") == "unresolved":
                        error("UNRESOLVED_PERMISSION", f"{record['name']}: {authority}")
            except ValueError as exc:
                error("MANIFEST_PROVIDER_FAILED", f"{record['name']}: {exc}")
    def add_uri(provider, uri, detail, *, literal=False, strict=False):
        try:
            validate_uri(uri, provider["authority"])
        except ValueError:
            if strict: raise
            return
        new = uri not in provider["uri_candidates"]
        if new: provider["uri_candidates"].append(uri)
        if (new or not literal) and detail not in provider["uri_details"]:
            provider["uri_details"].append(detail)

    for record, _, _, _, strings in parsed:
        for uri in sorted(set(s for s in strings if isinstance(s, str) and s.startswith("content://"))):
            try:
                authority = urlsplit(uri).netloc
            except ValueError:
                continue
            if authority not in by_authority:
                continue
            add_uri(by_authority[authority], uri, {"uri": uri, "source": "code_literal", "confidence": "medium",
                    "artifact_file_id": record["id"]}, literal=True)
    for match in matcher_records:
        authority = match["authority"]
        if authority not in by_authority:
            continue
        provider = by_authority[authority]
        declared_class = "L" + provider["name"].replace(".", "/") + ";"
        match["provider_binding"] = ("class_match" if match["code_location"]["class_name"] == declared_class
                                     else "authority_only")
        provider["uri_matchers"].append(match)
        # Unregistered/dead classes may reuse the same authority. Preserve their
        # registrations without claiming the declared provider accepts the path.
        if match["provider_binding"] != "class_match":
            continue
        uri = matcher_uri(authority, match["path_pattern"])
        if uri is None:
            continue
        detail = {"uri": uri, "source": "uri_matcher", "confidence": "medium",
                  "artifact_file_id": match["artifact_file_id"],
                  "code_location": match["code_location"], "match_code": match["match_code"]}
        add_uri(provider, uri, detail)
    for evidence in code_uris:
        uri = evidence["uri"]
        try:
            authority = urlsplit(uri).netloc
        except ValueError:
            continue
        if authority not in by_authority:
            continue
        detail = {**evidence, "source": "code_constructed", "confidence": "medium"}
        add_uri(by_authority[authority], uri, detail)
    for provider in by_authority.values():
        provider["normal_requests"] = [deepcopy(r) for r in normal_requests if urlsplit(r["uri"]).netloc == provider["authority"]]
        for request in provider["normal_requests"]:
            detail = {"uri": request["uri"], "source": "code_constructed", "confidence": "medium",
                      "artifact_file_id": request["artifact_file_id"], "code_location": request["code_location"]}
            add_uri(provider, request["uri"], detail, strict=True)
        references = [m.get("resource") for m in provider["meta_data"] if m.get("name") == FILE_PATHS]
        provider["file_provider_paths"] = [path for ref in references
            for path in resource_records.get(provider["artifact_file_id"], {}).get(ref, [])]
        provider["uri_templates"] = path_templates(provider["authority"], provider["file_provider_paths"])
        lineage = class_lineage("L" + provider["name"].replace(".", "/") + ";", class_parents)
        provider["file_provider"] = file_provider_info(lineage, class_parents)
        provider["input_analysis"] = deepcopy(input_records.get((provider["artifact_file_id"], lineage[0]), {
            "status": "not_analyzed", "scope": "bounded_may_flow", "entry_points": [], "flows": [],
            "issues": [], "vulnerability_verdict": "not_evaluated"}))
        provider["input_analysis"]["artifact_file_id"] = provider["artifact_file_id"]
        provider["static_signals"] = enrich_permissions(provider, document["permission_declarations"])
        provider["static_signals"].extend(broad_path_signals(provider["file_provider"], provider["file_provider_paths"]))
        provider["file_access_methods"] = []
        provider["query_method_evidence"] = [deepcopy(method) for method in query_methods
            if method["artifact_file_id"] == provider["artifact_file_id"]
            and method["code_location"]["class_name"] == lineage[0]]
        provider["query_guard_evidence"] = [deepcopy(guard) for guard in query_guards
            if guard["artifact_file_id"] == provider["artifact_file_id"]
            and guard["provider_class"] == lineage[0]]
        provider["file_mode_method_evidence"] = [deepcopy(method) for method in file_mode_methods
            if method["artifact_file_id"] == provider["artifact_file_id"]
            and method["code_location"]["class_name"] == lineage[0]]
        provider["capability_query_evidence"] = [deepcopy(item) for item in capability_queries
            if item["artifact_file_id"] == provider["artifact_file_id"]
            and item["code_location"]["class_name"] == lineage[0]]
        provider["qp_stream_method_evidence"] = [deepcopy(item) for item in qp_stream_methods
            if item["artifact_file_id"] == provider["artifact_file_id"]
            and item["code_location"]["class_name"] == lineage[0]]
        provider["intent_state_flow_evidence"] = [deepcopy(item) for item in intent_state_flows
            if item["artifact_file_id"] == provider["artifact_file_id"]
            and item["provider_class"] == lineage[0]
            and item["authority"] == provider["authority"]]
        signatures = set()
        for ancestor in lineage:
            for method in file_methods:
                if method["code_location"]["class_name"] != ancestor:
                    continue
                signature = (method["code_location"]["method_name"], method["code_location"]["method_descriptor"])
                if signature not in signatures:
                    signatures.add(signature)
                    provider["file_access_methods"].append(method)
    document["analysis"] = {"scope": "bounded_static_analysis", "issues": analysis_issues,
                            "unresolved_count": len(analysis_issues)}
    document["providers"] = [by_authority[key] for key in sorted(by_authority)]
    document["consumer_flows"] = consumer_flows
    document["intent_result_flows"] = intent_result_flows
    document["lexical_path_guards"] = lexical_path_guards
    document["settings_import_flows"] = settings_import_flows
    document["display_name_write_flows"] = display_name_write_flows
    document["list_import_flows"] = list_import_flows
    document["track_import_flows"] = track_import_flows
    document["content_name_copy_flows"] = content_name_copy_flows
    document["import_name_write_flows"] = import_name_write_flows
    document["cloud_share_flows"] = cloud_share_flows
    document["external_name_import_evidence"] = external_name_import_evidence
    document["alias_cache_write_flows"] = alias_cache_write_flows
    document["jabber_share_evidence"] = jabber_share_evidence
    document["clip_share_write_flows"] = clip_share_write_flows
    document["comic_import_evidence"] = comic_import_evidence
    document["office_document_evidence"] = office_document_evidence
    document["share_text_writes"] = share_text_writes
    document["fileprovider_chain_evidence"] = fileprovider_chain_evidence
    for provider in document["providers"]:
        provider["uri_candidates"].sort()
        provider["uri_details"].sort(key=lambda d: d["uri"])
    if reader is default_reader:
        from .consumer_analysis import analyze_consumer_apks
        analyzed_paths = [folder / record["name"] for record in files
                          if record["analysis_status"] == "analyzed"]
        try:
            document["consumer_analysis"] = analyze_consumer_apks(analyzed_paths)
        except (OSError, ValueError, RuntimeError) as exc:
            error("CONSUMER_ANALYSIS_FAILED", f"{type(exc).__name__}: {exc}")
            document["consumer_analysis"] = {"document_type": "provex.consumer_targets",
                "schema_version": 1, "package_name": document["package_name"],
                "candidates": [], "analysis_status": "failed"}
        from .intent_grant_analysis import analyze_intent_grant_apks
        try:
            document["intent_grant_analysis"] = analyze_intent_grant_apks(analyzed_paths)
        except (OSError, ValueError, RuntimeError) as exc:
            error("INTENT_GRANT_ANALYSIS_FAILED", f"{type(exc).__name__}: {exc}")
            document["intent_grant_analysis"] = {
                "document_type": "provex.intent_grant_targets", "schema_version": 1,
                "package_name": document["package_name"], "candidates": [],
                "analysis_status": "failed"}
        from .encoded_uri_query import build_encoded_uri_query_targets
        base_paths = [folder / record["name"] for record in files
                      if record["analysis_status"] == "analyzed" and record["kind"] == "base"]
        if len(base_paths) == 1:
            try:
                document["encoded_uri_query_analysis"] = {
                    "document_type": "provex.encoded_uri_query_targets",
                    "schema_version": 1, "package_name": document["package_name"],
                    "candidates": build_encoded_uri_query_targets(base_paths[0], document)}
            except (OSError, ValueError, RuntimeError) as exc:
                error("ENCODED_URI_QUERY_ANALYSIS_FAILED", f"{type(exc).__name__}: {exc}")
                document["encoded_uri_query_analysis"] = {
                    "document_type": "provex.encoded_uri_query_targets",
                    "schema_version": 1, "package_name": document["package_name"],
                    "candidates": [], "analysis_status": "failed"}
    complete = not errors
    document["artifact"] = {"install_type": "split" if len(files) > 1 else "single", "analysis_scope": "base_and_splits" if len(files) > 1 else "base_only", "files": files,
                            "package_consistency": "matched" if complete else "unknown", "version_consistency": "matched" if complete else "unknown", "signer_consistency": "unknown"}
    document["collection_status"] = "partial" if errors else "complete"
    document["static_findings"] = (assess_exposure(document)
                                   + assess_file_mode_exposure(document)
                                   + assess_unprotected_uri_file_paths(document)
                                   + assess_capability_exposure(document)
                                   + assess_support_sqlite_selection(document)
                                   + assess_intent_result_return(document)
                                   + assess_qp_stream_exposure(document)
                                   + assess_intent_state_exposure(document))
    document["static_findings"].extend(assess_lexical_path_guards(document))
    document["static_findings"].extend(assess_settings_imports(document))
    document["static_findings"].extend(assess_display_name_write(document))
    document["static_findings"].extend(assess_list_imports(document))
    document["static_findings"].extend(assess_track_imports(document))
    document["static_findings"].extend(assess_content_name_copies(document))
    document["static_findings"].extend(assess_import_name_write(document))
    document["static_findings"].extend(assess_cloud_share_flows(document))
    document["static_findings"].extend(assess_external_name_import(document, external_name_import_evidence))
    document["static_findings"].extend(assess_alias_cache_write(document))
    document["static_findings"].extend(assess_jabber_share_exposure(document, jabber_share_evidence))
    document["static_findings"].extend(assess_clip_share_write(document))
    document["static_findings"].extend(assess_comic_import_exposure(document, comic_import_evidence))
    document["static_findings"].extend(assess_office_document_exposure(document, office_document_evidence))
    document["static_findings"].extend(assess_share_text_writes(document))
    document["static_findings"].extend(assess_fileprovider_chains(document, fileprovider_chain_evidence))
    for flow in consumer_flows:
        # Provider declaration conflicts do not invalidate an independently
        # resolved exported Activity and its intra-method DEX path.
        if flow["connection"] != "connected":
            continue
        name_kind = flow.get("name_source_kind", "display_name")
        finding_code = ("external_uri_path_file_write" if name_kind in
                        ("uri_segment", "decoded_uri_path") else
                        "external_data_column_file_write" if name_kind == "data_name" else
                        "external_display_name_file_write")
        document["static_findings"].append({
                "code": finding_code,
                "finding_status": "suspected", "analysis_kind": "apk_static",
                "package_name": package, "apk_sha256": base["sha256"],
                "component": flow["component"], "operation": "activity_intent",
                "code_location": {"dex_file": flow["dex_file"],
                                  "class_name": flow.get("entry_method_class", flow["target_activity"]),
                                  "method_name": flow["method"],
                                  "method_descriptor": flow["method_descriptor"],
                                  "offset": flow["source"]["offset"]},
                "dataflow_steps": flow["dataflow_steps"],
                "potential_effect": flow.get("potential_effect",
                                             "path_escape_if_display_name_contains_traversal"),
                "limitations": flow.get("limitations", []),
                "evidence": ["exported_activity", "external_intent_content_uri",
                             name_kind + "_to_file_output_stream"],
                "limitation": ("Static suspicion; the destination directory, actual file contents, "
                               "runtime Intent delivery and file change were not tested."),
        })
    validate_metadata(document)
    return document
