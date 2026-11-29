"""Bounded APK check for unprotected JSON settings import Activities."""

from .consumer import _activities, _reference


NS = "{http://schemas.android.com/apk/res/android}"


def _imports_json(manifest, component):
    app = manifest.find("application")
    if app is None:
        return False
    package = manifest.get("package", "")
    for node in app.findall("activity"):
        raw = node.get(NS + "name", "")
        name = package + raw if raw.startswith(".") else package + "." + raw if "." not in raw else raw
        if name != component:
            continue
        return any(data.get(NS + "mimeType") == "application/json"
                   for filt in node.findall("intent-filter") for data in filt.findall("data"))
    return False


def _references(method):
    if method.get_code() is None:
        return []
    return [(offset, ins.get_name(), _reference(ins)) for offset, ins in method.get_instructions_idx()]


def collect_settings_imports(manifest, dex_files):
    classes = {}
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            classes[cls.get_name()] = (dex_name, cls)
    results = []
    for activity in _activities(manifest):
        if activity["permission"] or not _imports_json(manifest, activity["component"]):
            continue
        if not {"android.intent.action.SEND", "android.intent.action.VIEW"}.issubset(activity["actions"]):
            continue
        item = classes.get(activity["target"])
        if item is None:
            continue
        dex_name, cls = item
        on_create = next((method for method in cls.get_methods()
                          if method.get_name() == "onCreate" and method.get_code() is not None), None)
        if on_create is None:
            continue
        refs = _references(on_create)
        source_calls = [(offset, ref) for offset, name, ref in refs if name.startswith("invoke-")
                        and (ref == "Landroid/content/Intent;->getData()Landroid/net/Uri;"
                             or ref == "Landroid/content/Intent;->getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;")]
        if len(source_calls) < 2 or not any(ref == "android.intent.extra.STREAM" for _, _, ref in refs):
            continue
        uri_fields = [ref for _, name, ref in refs if name == "iput-object"
                      and ref.startswith(activity["target"] + "->") and "Uri;" in ref]
        if not uri_fields:
            continue
        viewmodels = [ref for activity_method in cls.get_methods()
                      for _, name, ref in _references(activity_method)
                      if name == "const-class" and "ViewModel;" in ref and ref in classes]
        for vm_name in viewmodels:
            factories = []
            for factory_name, (_, factory_cls) in classes.items():
                if not factory_name.startswith(activity["target"].removesuffix(";") + "$"):
                    continue
                for factory_method in factory_cls.get_methods():
                    factory_refs = _references(factory_method)
                    if (any(name == "iget-object" and ref in uri_fields
                            for _, name, ref in factory_refs)
                            and any(name.startswith("invoke-") and ref.startswith(vm_name + "-><init>(")
                                    for _, name, ref in factory_refs)):
                        factories.append(factory_name)
            if not factories:
                continue
            _, vm_class = classes[vm_name]
            vm_methods = list(vm_class.get_methods())
            constructors = [_references(method) for method in vm_methods
                            if method.get_name() == "<init>" and "Uri;" in method.get_descriptor()]
            if not any(any(name == "iput-object" and "Uri;" in ref and ref.startswith(vm_name + "->")
                           for _, name, ref in ctor) for ctor in constructors):
                continue
            # The constructor must schedule a coroutine owned by this ViewModel.
            coroutine_refs = [ref for method in vm_methods for _, name, ref in _references(method)
                              if name.startswith("invoke-") and "-><init>" in ref
                              and ref.startswith(vm_name.removesuffix(";") + "$")]
            for coroutine_name in sorted({ref.split("->", 1)[0] for ref in coroutine_refs}):
                coroutine = classes.get(coroutine_name)
                if coroutine is None:
                    continue
                coroutine_dex, coroutine_cls = coroutine
                for method in coroutine_cls.get_methods():
                    calls = _references(method)
                    uri_read = next((offset for offset, name, ref in calls
                                     if name == "iget-object" and ref.startswith(vm_name + "->")
                                     and "Uri;" in ref), None)
                    backend = next((offset for offset, name, ref in calls
                                    if name.startswith("invoke-") and "(L" in ref
                                    and "Uri;)" in ref and uri_read is not None and offset > uri_read), None)
                    parser = next((offset for offset, name, ref in calls
                                   if name.startswith("invoke-") and "JSONKt;->" in ref
                                   and "JSONObject;" in ref and backend is not None and offset > backend), None)
                    sink = next(((offset, ref) for offset, name, ref in calls
                                 if name.startswith("invoke-") and "Settings;->" in ref
                                 and "JSONObject;" in ref and parser is not None and offset > parser), None)
                    if sink is None:
                        continue
                    settings_name = sink[1].split("->", 1)[0]
                    settings = classes.get(settings_name)
                    if settings is None:
                        continue
                    marker = any(ref == "doExportImportmusthavesettingsandbuilder,orjson"
                                 for candidate in settings[1].get_methods()
                                 for _, _, ref in _references(candidate))
                    if not marker:
                        continue
                    results.append({"component": activity["component"],
                                    "target_activity": activity["target"],
                                    "dex_file": dex_name,
                                    "source_offset": source_calls[0][0],
                                    "activity_method": "onCreate",
                                    "activity_descriptor": on_create.get_descriptor(),
                                    "viewmodel_class": vm_name,
                                    "viewmodel_factory": factories[0],
                                    "coroutine_class": coroutine_name,
                                    "coroutine_dex_file": coroutine_dex,
                                    "coroutine_method": method.get_name(),
                                    "uri_read_offset": uri_read,
                                    "json_parse_offset": parser,
                                    "settings_apply_offset": sink[0],
                                    "settings_class": settings_name})
                    break
    return results


def assess_settings_imports(document):
    if document.get("collection_status") != "complete":
        return []
    findings = []
    for flow in document.get("settings_import_flows", []):
        findings.append({
            "code": "exported_json_settings_import",
            "finding_status": "suspected", "analysis_kind": "apk_static",
            "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
            "component": flow["component"], "operation": "activity_intent",
            "code_location": {"dex_file": flow["dex_file"],
                              "class_name": flow["target_activity"],
                              "method_name": flow["activity_method"],
                              "method_descriptor": flow["activity_descriptor"],
                              "offset": flow["source_offset"]},
            "viewmodel_class": flow["viewmodel_class"],
            "viewmodel_factory": flow["viewmodel_factory"],
            "coroutine_class": flow["coroutine_class"],
            "settings_class": flow["settings_class"],
            "json_parse_offset": flow["json_parse_offset"],
            "settings_apply_offset": flow["settings_apply_offset"],
            "evidence": ["exported_json_import_activity", "intent_uri_to_viewmodel",
                         "uri_stream_to_json_parser", "json_to_settings_apply"],
            "limitation": ("Static suspicion: runtime delivery, parsed JSON contents, exact "
                           "setting values, and persisted change were not tested."),
        })
    return findings
