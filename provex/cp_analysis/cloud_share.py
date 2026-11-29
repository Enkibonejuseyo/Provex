"""Detect caller-named shared files staged for a cloud upload."""

from .consumer import _activities, _reference, _registers


def _ops(method):
    if method is None or method.get_code() is None:
        return []
    return [(offset, ins.get_name(), _reference(ins), _registers(ins))
            for offset, ins in method.get_instructions_idx()]


def _method(cls, name):
    return next((m for m in cls.get_methods() if m.get_name() == name and m.get_code()), None)


def _call(ops, marker, after=-1):
    return next((offset for offset, name, ref, _ in ops
                 if name.startswith("invoke-") and marker in ref and offset > after), None)


def collect_cloud_share_flows(manifest, dex_files):
    classes = {cls.get_name(): (dex_name, cls)
               for dex_name, dex in dex_files for cls in dex.get_classes()}
    records = []
    for activity in _activities(manifest):
        if activity["permission"] or "android.intent.action.SEND" not in activity["actions"]:
            continue
        target = classes.get(activity["target"])
        if target is None:
            continue
        intake = _method(target[1], "prepareBeforeUpload")
        intake_ops = _ops(intake)
        if not intake_ops:
            continue
        extra = _call(intake_ops, "Intent;->getParcelableExtra(")
        if (extra is None or not any(name.startswith("const-string") and ref == "android.intent.extra.STREAM"
                                      for _, name, ref, _ in intake_ops)):
            continue
        sink_calls = [(offset, ref) for offset, name, ref, _ in intake_ops
                      if name.startswith("invoke-") and "(Landroid/net/Uri;Ljava/lang/String;" in ref
                      and offset > extra]
        for sink_offset, sink_ref in sink_calls:
            sink_name = sink_ref.split("->", 1)[0]
            sink_class = classes.get(sink_name)
            if sink_class is None:
                continue
            sink_method_name = sink_ref.split("->", 1)[1].split("(", 1)[0]
            sink_method = next((m for m in sink_class[1].get_methods()
                                if m.get_name() == sink_method_name
                                and (sink_name + "->" + m.get_name() + m.get_descriptor()).replace(" ", "") == sink_ref
                                and m.get_code()), None)
            sink_ops = _ops(sink_method)
            if not sink_ops:
                continue
            query = _call(sink_ops, "ContentResolver;->query(")
            get_string = _call(sink_ops, "Cursor;->getString(", after=query if query is not None else -1)
            file_ctor = _call(sink_ops, "Ljava/io/File;-><init>(Ljava/lang/String;)V",
                              after=get_string if get_string is not None else -1)
            output = _call(sink_ops, "FileOutputStream;-><init>(Ljava/io/File;)V",
                           after=file_ctor if file_ctor is not None else -1)
            if None in (query, get_string, file_ctor, output):
                continue
            if (not any(name.startswith("const-string") and ref == "_display_name"
                        for _, name, ref, _ in sink_ops)
                    or _call(sink_ops, "ContentResolver;->openInputStream(") is None
                    or _call(sink_ops, "Ljava/io/InputStream;Ljava/io/OutputStream;", after=output) is None):
                continue
            if any("sanitizeFilename" in ref or "getCanonicalPath" in ref
                   for _, name, ref, _ in sink_ops if name.startswith("invoke-")):
                continue
            # The cursor result register reaches a StringBuilder append before
            # the File constructor without a local overwrite.
            by_offset = {offset: i for i, (offset, _, _, _) in enumerate(sink_ops)}
            name_i = by_offset[get_string]
            if name_i + 1 >= len(sink_ops) or sink_ops[name_i + 1][1] != "move-result-object":
                continue
            name_regs = sink_ops[name_i + 1][3]
            if len(name_regs) != 1:
                continue
            append = next((offset for offset, name, ref, regs in sink_ops[name_i + 2:by_offset[file_ctor]]
                           if name.startswith("invoke-") and "StringBuilder;->append(" in ref
                           and name_regs[0] in regs[1:]), None)
            if append is None:
                continue
            if (_call(intake_ops, "->getTmpFolderPath()Ljava/lang/String;", after=extra) is None
                    or _call(intake_ops, "->createDescriptionItem(", after=sink_offset) is None
                    or _call(intake_ops, "->startFileUpload(", after=sink_offset) is None):
                continue
            records.append({"component": activity["component"],
                            "target_activity": activity["target"],
                            "intake_dex_file": target[0], "intake_descriptor": intake.get_descriptor(),
                            "extra_offset": extra, "sink_call_offset": sink_offset,
                            "sink_class": sink_name, "sink_dex_file": sink_class[0],
                            "sink_method": sink_method_name, "sink_descriptor": sink_method.get_descriptor(),
                            "name_offset": get_string, "file_offset": file_ctor,
                            "output_offset": output})
            break
    return records


def assess_cloud_share_flows(document):
    if document.get("collection_status") != "complete":
        return []
    return [{"code": "external_share_name_to_cloud_staging_file",
             "finding_status": "suspected", "analysis_kind": "apk_static",
             "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
             "component": flow["component"], "operation": "activity_intent",
             "code_location": {"dex_file": flow["sink_dex_file"],
                               "class_name": flow["sink_class"],
                               "method_name": flow["sink_method"],
                               "method_descriptor": flow["sink_descriptor"],
                               "offset": flow["name_offset"]},
             "intake_offset": flow["extra_offset"], "file_offset": flow["file_offset"],
             "output_offset": flow["output_offset"],
             "evidence": ["exported_send_activity", "external_stream_uri",
                          "provider_display_name_to_staging_file", "staged_file_to_upload_item"],
             "limitation": ("Static suspicion: actual Intent delivery, local file write, "
                            "account sign-in, Wi-Fi condition, and cloud upload were not tested.")}
            for flow in document.get("cloud_share_flows", [])]
