"""Detect a caller URI imported as JSON rows through an exported Activity."""

from .consumer import _activities, _reference


NS = "{http://schemas.android.com/apk/res/android}"


def _calls(method):
    if method.get_code() is None:
        return []
    return [(offset, ins.get_name(), _reference(ins)) for offset, ins in method.get_instructions_idx()]


def _manifest_mime(manifest, component, mime):
    app = manifest.find("application")
    if app is None:
        return False
    package = manifest.get("package", "")
    for node in app.findall("activity"):
        raw = node.get(NS + "name", "")
        name = package + raw if raw.startswith(".") else package + "." + raw if "." not in raw else raw
        if name == component:
            return any(data.get(NS + "mimeType") == mime
                       for filt in node.findall("intent-filter") for data in filt.findall("data"))
    return False


def collect_list_imports(manifest, dex_files):
    classes = {cls.get_name(): (dex_name, cls)
               for dex_name, dex in dex_files for cls in dex.get_classes()}
    results = []
    for activity in _activities(manifest):
        if activity["permission"] or "android.intent.action.SEND" not in activity["actions"]:
            continue
        if not _manifest_mime(manifest, activity["component"], "application/x-shoppinglist"):
            continue
        matched = classes.get(activity["target"])
        if matched is None:
            continue
        dex_name, cls = matched
        on_create = next((m for m in cls.get_methods() if m.get_name() == "onCreate"
                          and m.get_code() is not None), None)
        importer = next((m for m in cls.get_methods() if m.get_name() == "importList"
                         and "Landroid/net/Uri;" in m.get_descriptor() and m.get_code() is not None), None)
        if on_create is None or importer is None:
            continue
        refs = _calls(on_create)
        source = next((offset for offset, name, ref in refs if name.startswith("invoke-")
                       and (ref.startswith("Landroid/content/Intent;->getParcelableExtra(")
                            or ref == "Landroid/content/Intent;->getData()Landroid/net/Uri;")), None)
        if source is None or not any(ref == "android.intent.extra.STREAM" for _, _, ref in refs):
            continue
        import_ref = activity["target"] + "->importList(Landroid/net/Uri;)V"
        if not any(name.startswith("invoke-") and ref == import_ref for _, name, ref in refs):
            continue
        first_coroutines = [ref.split("->", 1)[0] for _, name, ref in _calls(importer)
                            if name.startswith("invoke-") and "-><init>(" in ref
                            and ref.startswith(activity["target"].removesuffix(";") + "$")]
        for first in first_coroutines:
            first_entry = classes.get(first)
            if first_entry is None:
                continue
            first_methods = first_entry[1].get_methods()
            second_coroutines = [ref.split("->", 1)[0] for m in first_methods
                                 for _, name, ref in _calls(m)
                                 if name.startswith("invoke-") and "-><init>(" in ref
                                 and ref.startswith(activity["target"].removesuffix(";") + "$")]
            for second in second_coroutines:
                second_entry = classes.get(second)
                if second_entry is None:
                    continue
                for method in second_entry[1].get_methods():
                    calls = _calls(method)
                    service_call = next(((offset, ref) for offset, name, ref in calls
                                         if name.startswith("invoke-")
                                         and "->importList(Landroid/net/Uri;" in ref), None)
                    repo_call = next(((offset, ref) for offset, name, ref in calls
                                      if name.startswith("invoke-")
                                      and "->importList(" in ref and "Landroid/net/Uri;" not in ref
                                      and service_call is not None and offset > service_call[0]), None)
                    if service_call is None or repo_call is None:
                        continue
                    service = classes.get(service_call[1].split("->", 1)[0])
                    repository = classes.get(repo_call[1].split("->", 1)[0])
                    if service is None or repository is None:
                        continue
                    service_method = next((m for m in service[1].get_methods()
                                           if m.get_name() == "importList" and m.get_code() is not None), None)
                    repo_method = next((m for m in repository[1].get_methods()
                                        if m.get_name() == "importList" and m.get_code() is not None), None)
                    if service_method is None or repo_method is None:
                        continue
                    service_refs = _calls(service_method)
                    repo_refs = _calls(repo_method)
                    stream = next((offset for offset, name, ref in service_refs
                                   if name.startswith("invoke-") and "ContentResolver;->openInputStream(" in ref), None)
                    parse = next((offset for offset, name, ref in service_refs
                                  if name.startswith("invoke-") and "Gson;->fromJson(" in ref
                                  and stream is not None and offset > stream), None)
                    list_write = next((offset for offset, name, ref in repo_refs
                                       if name.startswith("invoke-") and "->insertShoppingList(" in ref), None)
                    item_write = next((offset for offset, name, ref in repo_refs
                                       if name.startswith("invoke-") and "->insertShoppingItem(" in ref
                                       and list_write is not None and offset > list_write), None)
                    if None in (stream, parse, list_write, item_write):
                        continue
                    results.append({"component": activity["component"],
                                    "target_activity": activity["target"], "dex_file": dex_name,
                                    "activity_descriptor": on_create.get_descriptor(),
                                    "source_offset": source, "first_coroutine": first,
                                    "second_coroutine": second,
                                    "service_class": service_call[1].split("->", 1)[0],
                                    "repository_class": repo_call[1].split("->", 1)[0],
                                    "open_stream_offset": stream, "json_parse_offset": parse,
                                    "insert_list_offset": list_write, "insert_item_offset": item_write})
                    break
    return results


def assess_list_imports(document):
    if document.get("collection_status") != "complete":
        return []
    return [{"code": "exported_json_list_import",
             "finding_status": "suspected", "analysis_kind": "apk_static",
             "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
             "component": flow["component"], "operation": "activity_intent",
             "code_location": {"dex_file": flow["dex_file"], "class_name": flow["target_activity"],
                               "method_name": "onCreate", "method_descriptor": flow["activity_descriptor"],
                               "offset": flow["source_offset"]},
             "service_class": flow["service_class"],
             "repository_class": flow["repository_class"],
             "evidence": ["exported_send_activity", "external_stream_uri",
                          "uri_to_gson_json", "json_list_and_items_to_repository"],
             "limitation": ("Static suspicion: actual Intent delivery, payload parsing, database row "
                            "insertion, and UI navigation were not tested.")}
            for flow in document.get("list_import_flows", [])]
