"""Trace a content URI's display name into a private temporary file copy."""

from .consumer import _activities, _reference, _registers


def _ops(method):
    if method.get_code() is None:
        return []
    return [(offset, ins.get_name(), _reference(ins), _registers(ins))
            for offset, ins in method.get_instructions_idx()]


def _method(cls, name):
    return next((method for method in cls.get_methods()
                 if method.get_name() == name and method.get_code() is not None), None)


def _call(ops, marker, after=-1):
    return next((offset for offset, name, ref, _ in ops
                 if name.startswith("invoke-") and marker in ref and offset > after), None)


def collect_content_name_copies(manifest, dex_files):
    classes = {cls.get_name(): (dex_name, cls)
               for dex_name, dex in dex_files for cls in dex.get_classes()}
    if not any(not activity["permission"] and "android.intent.action.VIEW" in activity["actions"]
               for activity in _activities(manifest)):
        return []
    results = []
    for owner, (dex_name, cls) in classes.items():
        temp = _method(cls, "getTempFilePathFromContentUri")
        if temp is None or "Landroid/net/Uri;" not in temp.get_descriptor():
            continue
        ops = _ops(temp)
        source = _call(ops, "->getFileNameFromContentUri(")
        file_call = _call(ops, "Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V",
                          after=source if source is not None else -1)
        copy = _call(ops, "->copy(Landroid/content/Context;Landroid/net/Uri;Ljava/io/File;)V",
                     after=file_call if file_call is not None else -1)
        if None in (source, file_call, copy):
            continue
        if not any(ref == "contentUri" for _, name, ref, _ in ops if name.startswith("const-string")):
            continue
        if _call(ops, "->getCacheDir()Ljava/io/File;", after=source) is None:
            continue
        if any("sanitizeFilename" in ref or "getCanonicalPath" in ref
               for _, name, ref, _ in ops if name.startswith("invoke-")):
            continue
        by_offset = {offset: index for index, (offset, _, _, _) in enumerate(ops)}
        source_i, file_i = by_offset[source], by_offset[file_call]
        if source_i + 1 >= len(ops) or ops[source_i + 1][1] != "move-result-object":
            continue
        name_regs, file_regs = ops[source_i + 1][3], ops[file_i][3]
        if len(name_regs) != 1 or len(file_regs) != 3 or file_regs[2] != name_regs[0]:
            continue
        name_ref = ops[source_i][2]
        copy_ref = ops[by_offset[copy]][2]
        helper = classes.get(name_ref.split("->", 1)[0])
        copier = classes.get(copy_ref.split("->", 1)[0])
        if helper is None or copier is None:
            continue
        name_method = _method(helper[1], "getFileNameFromContentUri")
        copy_method = _method(copier[1], "copy")
        if name_method is None or copy_method is None:
            continue
        name_ops, copy_ops = _ops(name_method), _ops(copy_method)
        if (not any(ref == "_display_name" for _, name, ref, _ in name_ops
                    if name.startswith("const-string"))
                or _call(name_ops, "ContentResolver;->query(") is None
                or _call(name_ops, "Cursor;->getString(") is None
                or _call(copy_ops, "ContentResolver;->openInputStream(") is None
                or _call(copy_ops, "FileOutputStream;-><init>(Ljava/io/File;)V") is None):
            continue
        # Require the temporary-file helper to be reachable through an
        # IntentHelper event handler, rather than an unused utility method.
        bridge = None
        for bridge_owner, (_, bridge_cls) in classes.items():
            for candidate in bridge_cls.get_methods():
                candidate_ops = _ops(candidate)
                if _call(candidate_ops, owner + "->getTempFilePathFromContentUri(") is None:
                    continue
                bridge = bridge_owner
                break
            if bridge:
                break
        if bridge is None:
            continue
        event_owner = None
        for event_name, (_, event_cls) in classes.items():
            if not any(_call(_ops(method), bridge + "->resolveContentUri(") is not None
                       for method in event_cls.get_methods() if method.get_code() is not None):
                continue
            markers = {ref for method in event_cls.get_methods() for _, name, ref, _ in _ops(method)
                       if name.startswith("const-string")}
            if ("Intent:OpenNoHandler" in markers
                    and any(_call(_ops(method), "registerGeckoThreadListener(") is not None
                            or _call(_ops(method), "registerUiThreadListener(") is not None
                            for method in event_cls.get_methods() if method.get_code() is not None)):
                event_owner = event_name
                break
        if event_owner is None:
            continue
        results.append({"component": event_owner, "class_name": owner,
                        "dex_file": dex_name, "method_descriptor": temp.get_descriptor(),
                        "source_offset": source, "file_offset": file_call,
                        "copy_offset": copy, "name_helper_class": name_ref.split("->", 1)[0],
                        "copy_helper_class": copy_ref.split("->", 1)[0]})
    return results


def assess_content_name_copies(document):
    if document.get("collection_status") != "complete":
        return []
    return [{"code": "content_uri_display_name_temp_file_write",
             "finding_status": "suspected", "analysis_kind": "apk_static",
             "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
             "component": item["component"], "operation": "activity_intent",
             "code_location": {"dex_file": item["dex_file"], "class_name": item["class_name"],
                               "method_name": "getTempFilePathFromContentUri",
                               "method_descriptor": item["method_descriptor"],
                               "offset": item["source_offset"]},
             "name_helper_class": item["name_helper_class"],
             "copy_helper_class": item["copy_helper_class"],
             "file_offset": item["file_offset"], "copy_offset": item["copy_offset"],
             "evidence": ["exported_view_activity", "content_uri_intent_event",
                          "provider_display_name_to_private_cache_path", "input_stream_to_file_output"],
             "limitation": ("Static suspicion: crafted Intent delivery, Gecko event routing, "
                            "profile directory overwrite, and preference effects were not tested.")}
            for item in document.get("content_name_copy_flows", [])]
