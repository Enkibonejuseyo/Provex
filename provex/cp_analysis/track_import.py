"""Bounded evidence for exported URI track imports reaching a local DB sink."""

from .consumer import _activities, _reference


def _ops(method):
    if method is None or method.get_code() is None:
        return []
    return [(offset, ins.get_name(), _reference(ins)) for offset, ins in method.get_instructions_idx()]


def _method(cls, name):
    return next((method for method in cls.get_methods()
                 if method.get_name() == name and method.get_code() is not None), None)


def _call(ops, fragment, *, after=-1):
    return next((offset for offset, name, ref in ops
                 if name.startswith("invoke-") and fragment in ref and offset > after), None)


def collect_track_imports(manifest, dex_files):
    classes = {cls.get_name(): (dex_name, cls)
               for dex_name, dex in dex_files for cls in dex.get_classes()}
    results = []
    for activity in _activities(manifest):
        if activity["permission"] or not any(action in activity["actions"] for action in
                                               ("android.intent.action.VIEW", "android.intent.action.SEND")):
            continue
        item = classes.get(activity["target"])
        if item is None:
            continue
        dex_name, cls = item
        on_create = _method(cls, "onCreate")
        ops = _ops(on_create)
        source = _call(ops, "Landroid/content/Intent;->getData()Landroid/net/Uri;")
        if source is None:
            source = _call(ops, "Landroid/content/ClipData$Item;->getUri()Landroid/net/Uri;")
        if source is None:
            continue
        importer_inits = [ref for _, name, ref in ops if name.startswith("invoke-")
                          and "-><init>(" in ref and "Ljava/util/List;" in ref]
        for init in importer_inits:
            importer_name = init.split("->", 1)[0]
            importer = classes.get(importer_name)
            if importer is None or _call(ops, importer_name + "->startImport()V", after=source) is None:
                continue
            start_ops = _ops(_method(importer[1], "startImport"))
            next_ops = _ops(_method(importer[1], "importNextFile"))
            if _call(start_ops, importer_name + "->importNextFile()V") is None:
                continue
            worker_names = [ref for _, name, ref in next_ops
                            if name == "const-class" and ref in classes]
            if _call(next_ops, "WorkManager;->enqueue(") is None or _call(next_ops, "WorkRequest$Builder;->setInputData(") is None:
                continue
            for worker_name in worker_names:
                worker = classes[worker_name]
                work_ops = _ops(_method(worker[1], "doWork"))
                if not work_ops:
                    continue
                track_names = [ref.split("->", 1)[0] for _, name, ref in work_ops
                               if name.startswith("invoke-") and "-><init>(" in ref
                               and "ContentProviderUtils;" in ref]
                xml_calls = [(offset, ref) for offset, name, ref in work_ops
                             if name.startswith("invoke-") and "->importFile(Landroid/content/Context;Landroid/net/Uri;)" in ref]
                if not xml_calls:
                    continue
                xml_name = xml_calls[0][1].split("->", 1)[0]
                xml = classes.get(xml_name)
                if xml is None:
                    continue
                xml_ops = _ops(next((m for m in xml[1].get_methods()
                                     if m.get_name() == "importFile" and "Landroid/net/Uri;" in m.get_descriptor()), None))
                if _call(xml_ops, "ContentResolver;->openInputStream(") is None:
                    continue
                for track_name in track_names:
                    track = classes.get(track_name)
                    if track is None:
                        continue
                    finish = _method(track[1], "finishTrack")
                    finish_ops = _ops(finish)
                    insert = _call(finish_ops, "ContentProviderUtils;->insertTrack(")
                    if insert is None:
                        continue
                    if not any(_call(_ops(m), track_name + "->finishTrack()V") is not None
                               for m in track[1].get_methods() if m.get_name() in ("finish", "newTrack")):
                        continue
                    results.append({"component": activity["component"],
                                    "target_activity": activity["target"], "dex_file": dex_name,
                                    "activity_descriptor": on_create.get_descriptor(),
                                    "source_offset": source, "importer_class": importer_name,
                                    "worker_class": worker_name, "xml_importer_class": xml_name,
                                    "track_importer_class": track_name, "track_insert_offset": insert})
                    break
    return results


def assess_track_imports(document):
    if document.get("collection_status") != "complete":
        return []
    return [{"code": "exported_uri_track_database_import",
             "finding_status": "suspected", "analysis_kind": "apk_static",
             "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
             "component": flow["component"], "operation": "activity_intent",
             "code_location": {"dex_file": flow["dex_file"],
                               "class_name": flow["target_activity"], "method_name": "onCreate",
                               "method_descriptor": flow["activity_descriptor"],
                               "offset": flow["source_offset"]},
             "importer_class": flow["importer_class"], "worker_class": flow["worker_class"],
             "xml_importer_class": flow["xml_importer_class"],
             "track_importer_class": flow["track_importer_class"],
             "track_insert_offset": flow["track_insert_offset"],
             "evidence": ["exported_import_activity", "external_uri_to_worker",
                          "worker_xml_import", "track_insert_database_sink"],
             "limitation": ("Static suspicion: runtime Intent routing, worker execution, "
                            "file parsing, and database insertion were not tested.")}
            for flow in document.get("track_import_flows", [])]
