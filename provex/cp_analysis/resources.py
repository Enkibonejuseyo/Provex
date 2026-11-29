"""Provider authority resources and FileProvider XML path declarations."""
from urllib.parse import quote

FILE_PATHS = "android.support.FILE_PROVIDER_PATHS"
PATH_TAGS = {"root-path", "files-path", "cache-path", "external-path",
             "external-files-path", "external-cache-path", "external-media-path"}
NS = "{http://schemas.android.com/apk/res/android}"


def resolve_resource_configs(apk, identifier):
    from androguard.core.axml import ResParserError

    try:
        resources = apk.get_android_resources()
        if resources is None:
            raise ValueError("APK has no resource table")
        return resources.get_resolved_res_configs(identifier)
    except ResParserError as error:
        raise ValueError(f"Malformed resource table: {error}") from error


def resolve_string_resource(apk, identifier):
    values = [value for _, value in resolve_resource_configs(apk, identifier)]
    if not values or any(not isinstance(value, str) or not value or value.startswith(("@", "?")) or "${" in value for value in values):
        raise ValueError("Resource did not resolve to a literal string")
    if len(set(values)) != 1:
        raise ValueError("Resource differs across configurations")
    return values[0]


def resolve_provider_authorities(apk, manifest):
    """Resolve resource-backed authorities only when all configurations agree.

    Leave failed references intact so normal collection reports and excludes
    unresolved declarations rather than inventing an authority.
    """
    issues = []
    for provider in manifest.findall("application/provider"):
        reference = provider.get(NS + "authorities", "")
        if not reference.startswith("@"):
            continue
        try:
            identifier = int(reference[1:].removeprefix("0x"), 16)
            provider.set(NS + "authorities", resolve_string_resource(apk, identifier))
        except (ValueError, KeyError, TypeError, OSError, RecursionError) as exc:
            issues.append(f"Provider {provider.get(NS + 'name', '')} authority {reference}: {exc}")
    return issues


def parse_paths(root, resource_file, configuration=""):
    if root is None or root.tag != "paths":
        raise ValueError("FileProvider resource must contain a paths root")
    result = []
    for child in root:
        if child.tag not in PATH_TAGS:
            continue
        name, path = child.get("name"), child.get("path", "")
        if not name or name.startswith(("@", "?")) or path.startswith(("@", "?")):
            raise ValueError("Unresolved FileProvider path attribute")
        result.append({"tag": child.tag, "name": name, "path": path,
                       "resource_file": resource_file, "configuration": configuration})
    return result


def collect_file_paths(apk, manifest):
    from androguard.core.axml import AXMLPrinter
    paths, issues = {}, []
    app = manifest.find("application")
    if app is None:
        return paths, issues
    for provider in app.findall("provider"):
        for item in provider.findall("meta-data"):
            if item.get(NS + "name") != FILE_PATHS:
                continue
            reference = item.get(NS + "resource", "")
            try:
                if reference.startswith("@"):
                    identifier = int(reference[1:].removeprefix("0x"), 16)
                    configs = resolve_resource_configs(apk, identifier)
                else:
                    raise ValueError("FileProvider paths resource is missing")
                declarations = []
                if not configs:
                    raise ValueError("FileProvider paths resource was not resolved")
                for config, filename in configs:
                    root = AXMLPrinter(apk.get_file(filename)).get_xml_obj()
                    declarations.extend(parse_paths(root, filename, config.get_qualifier()))
                paths[reference] = declarations
            except (ValueError, KeyError, TypeError, OSError) as exc:
                issues.append(f"FileProvider {reference}: {exc}")
    return paths, issues


def path_templates(authority, declarations):
    return [{"uri_template": "content://" + authority + "/" + quote(item["name"], safe="") + "/{relative_path}",
             "source": "file_provider_paths", "requires_file_path": True,
             "root_name": item["name"], "root_tag": item["tag"], "root_path": item["path"],
             "resource_file": item["resource_file"], "configuration": item["configuration"]}
            for item in declarations]


def file_provider_info(lineage, parents):
    known = {"Landroidx/core/content/FileProvider;", "Landroid/support/v4/content/FileProvider;"}
    matched = next((name for name in lineage if name in known), None)
    complete = bool(lineage) and (lineage[-1] in ("Ljava/lang/Object;", "Landroid/content/ContentProvider;") or
                                parents.get(lineage[-1]) in (None, "") and lineage[-1] in parents)
    status = "confirmed" if matched else "not_file_provider" if complete else "unknown"
    return {"status": status, "is_file_provider": True if matched else False if complete else None,
            "basis": "manifest_class" if matched and lineage[0] == matched else "dex_inheritance" if matched else "class_hierarchy",
            "manifest_class": lineage[0], "matched_class": matched, "class_lineage": lineage}


def broad_path_signals(info, declarations):
    # Only attach FileProvider semantics after confirming the declared class.
    if info["status"] != "confirmed":
        return []
    signals = []
    for item in declarations:
        path = item["path"]
        normalized = [part for part in path.split("/") if part not in ("", ".")]
        codes = []
        if item["tag"] == "root-path":
            codes.append("root_directory_shared" if not normalized else "device_root_based_path")
        if not normalized:
            codes.append("broad_shared_path")
        if item["tag"] == "external-path":
            codes.append("external_storage_shared")
        if ".." in normalized:
            codes.append("parent_directory_in_shared_path")
        for code in codes:
            signals.append({"code": code, "basis": "file_provider_paths_xml",
                            "evidence": dict(item), "vulnerability_verdict": "not_evaluated"})
    return signals
