"""APK-only evidence for external Provider names reaching an import write.

Two bounded shapes are recognized: a shared attachment copied under a
task-specific directory, and an imported document renamed from a temporary
file.  A queried _display_name alone is never a finding.
"""

from .consumer import NS, _class_name, _reference, _registers
from .fileprovider_chain_exposure import _Index, _has, _location, _result_register


def _called(record, index):
    for _, ins in record["instructions"]:
        if ins.get_name().startswith("invoke-"):
            target = index.get(_reference(ins))
            if target:
                yield target


def _all_methods(index, owner):
    return index.methods(owner)


def _entry_classes(manifest, action, scheme=None):
    app = manifest.find("application")
    if app is None or app.get(NS + "enabled") == "false":
        return []
    package, result = manifest.get("package", ""), []
    for node in app.findall("activity"):
        filters = node.findall("intent-filter")
        if (node.get(NS + "enabled") == "false" or node.get(NS + "permission")
                or app.get(NS + "permission")
                or (node.get(NS + "exported") != "true"
                    and not (node.get(NS + "exported") is None and filters))):
            continue
        if any(action in {item.get(NS + "name") for item in filt.findall("action")}
               and (scheme is None or scheme in
                    {item.get(NS + "scheme") for item in filt.findall("data")})
               for filt in filters):
            name = node.get(NS + "name")
            if name:
                result.append("L" + _class_name(name, package).replace(".", "/") + ";")
    return result


def _class_constants(record):
    return {_reference(ins) for _, ins in record["instructions"]
            if ins.get_name() == "const-class"}


def _fragment_share_path(index, owner, target):
    """Find onCreate → task context → URI list → attachment picker."""
    for entry in index.named(owner, "onCreate"):
        work = [(entry, 0, False, False)]
        seen = set()
        while work:
            method, depth, has_data, has_uri = work.pop()
            if depth > 6:
                continue
            key = method["signature"], has_data, has_uri
            if key in seen:
                continue
            seen.add(key)
            has_data |= _has(method, "TaskContext;->getData()")
            has_uri |= _has(method, "Landroid/net/Uri;")
            if method["signature"] == target["signature"] and has_data and has_uri:
                return True
            for called in _called(method, index):
                if called["class_name"] == owner:
                    work.append((called, depth + 1, has_data, has_uri))
    return False


def _has_name_getter(record):
    return (_has(record, "_display_name", "Landroid/content/ContentResolver;->query(",
                 "Landroid/database/Cursor;->getString(I)Ljava/lang/String;")
            and _raw_cursor_name_return(record)
            and not any(token in _reference(ins) for _, ins in record["instructions"]
                        for token in ("getCanonicalPath", "getCanonicalFile")))


def _raw_cursor_name_return(record):
    instructions = record["instructions"]
    marker = next((position for position, (_, ins) in enumerate(instructions)
                   if ins.get_name().startswith("const-string")
                   and _reference(ins) == "_display_name"), None)
    if marker is None:
        return False
    source = next((position for position in range(marker + 1, len(instructions))
                   if _reference(instructions[position][1])
                   == "Landroid/database/Cursor;->getString(I)Ljava/lang/String;"), None)
    if source is None:
        return False
    result = _result_register(instructions, source)
    if result is None:
        return False
    by_offset = {offset: position for position, (offset, _) in enumerate(instructions)}
    work, seen = [(source + 2, frozenset((result,)))], set()
    while work and len(seen) < 8000:
        position, tainted = work.pop()
        if position >= len(instructions) or (position, tainted) in seen:
            continue
        seen.add((position, tainted))
        _, ins = instructions[position]
        name, regs = ins.get_name(), _registers(ins)
        if name == "return-object" and regs and regs[0] in tainted:
            return True
        updated = set(tainted)
        if name.startswith("move-object") and len(regs) >= 2:
            if regs[1] in updated:
                updated.add(regs[0])
            else:
                updated.discard(regs[0])
        elif name.startswith(("const", "new-instance", "move-result", "sget", "iget")) and regs:
            updated.discard(regs[0])
        for next_position in _successors(instructions, by_offset, position):
            work.append((next_position, frozenset(updated)))
    return False


def _attachment_copy_sink(record):
    if ("Ljava/io/File;Ljava/lang/String;Ljava/io/InputStream;" not in
            record["method_descriptor"].replace(" ", "")):
        return False
    return (_has(record, "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V",
                 "Ljava/io/File;->exists()", "Ljava/io/FileOutputStream;")
            and not any(token in _reference(ins) for _, ins in record["instructions"]
                        for token in ("getCanonicalPath", "getCanonicalFile",
                                      "Ljava/io/File;->getName()")))


def _worker_name_to_copy(record, getter, sink):
    instructions = record["instructions"]
    for index, (_, ins) in enumerate(instructions):
        if _reference(ins) != getter["signature"]:
            continue
        name = _result_register(instructions, index)
        arguments = _registers(ins)
        if name is None or len(arguments) < 2:
            continue
        uri = arguments[-1]
        read_positions = [position for position, (_, candidate) in enumerate(instructions[index + 2:], index + 2)
                          if "Landroid/content/ContentResolver;->openFileDescriptor(" in _reference(candidate)
                          and uri in _registers(candidate)[1:]]
        if not read_positions:
            continue
        descriptor = _result_register(instructions, read_positions[0])
        stream = next(((_registers(candidate)[0], position)
                       for position, (_, candidate) in enumerate(instructions[read_positions[0] + 2:],
                                                                 read_positions[0] + 2)
                       if candidate.get_name() == "new-instance"
                       and "AutoCloseInputStream;" in _reference(candidate)), None)
        if descriptor is None or stream is None:
            continue
        if not any("AutoCloseInputStream;-><init>(" in _reference(candidate)
                   and descriptor in _registers(candidate)[1:]
                   and stream[0] == _registers(candidate)[0]
                   for _, candidate in instructions[stream[1] + 1:stream[1] + 5]):
            continue
        for position, (_, candidate) in enumerate(instructions[index + 2:], index + 2):
            if _reference(candidate) != sink["signature"] or position <= read_positions[0]:
                continue
            sink_args = _registers(candidate)
            if len(sink_args) >= 3 and sink_args[1] == name and sink_args[2] == stream[0]:
                return True
    return False


def _attachment_chain(manifest, index):
    findings = []
    for entry in set(_entry_classes(manifest, "android.intent.action.SEND")
                     + _entry_classes(manifest, "android.intent.action.SEND_MULTIPLE")):
        for start in index.named(entry, "onCreate"):
            if not _has(start, "android.intent.extra.STREAM", "Landroid/content/Intent;->putExtra(",
                        "Landroid/content/Intent;->getParcelableExtra(", "->startActivity("):
                continue
            for dispatch_class in _class_constants(start):
                for dispatch in index.named(dispatch_class, "onCreate"):
                    if not _has(dispatch, "android.intent.extra.STREAM",
                                "extra_task_context",
                                "Landroid/content/Intent;->getParcelableExtra(",
                                "Ljava/util/List;->add(",
                                "Landroid/content/Intent;->putExtra("):
                        continue
                    for task_class in _class_constants(dispatch):
                        for task in index.named(task_class, "onCreate"):
                            if not _has(task, "extra_task_context",
                                        "Landroid/content/Intent;->getParcelableExtra("):
                                continue
                            fragments = [method for method in _called(task, index)
                                         if method["method_name"] == "newInstance"
                                         and "Fragment;" in method["method_descriptor"]]
                            for fragment_factory in fragments:
                                owner = fragment_factory["class_name"]
                                picks = [method for method in _all_methods(index, owner)
                                         if any(called["method_name"] == "pickFiles"
                                                for called in _called(method, index))]
                                for pick in picks:
                                    if (not _has(pick, "Landroid/content/Context;")
                                            or not _fragment_share_path(index, owner, pick)):
                                        continue
                                    pick_file_methods = [called for called in _called(pick, index)
                                                         if called["method_name"] == "pickFiles"]
                                    for pick_files in pick_file_methods:
                                        worker_classes = {_reference(ins)
                                                          for _, ins in pick_files["instructions"]
                                                          if ins.get_name() == "new-instance"}
                                        for worker in worker_classes:
                                            for run in index.named(worker, "doInBackground"):
                                                getters = [called for called in _called(run, index)
                                                           if _has_name_getter(called)]
                                                sinks = [called for called in _called(run, index)
                                                         if _attachment_copy_sink(called)]
                                                for getter in getters:
                                                    for sink in sinks:
                                                        if not _worker_name_to_copy(run, getter, sink):
                                                            continue
                                                        findings.append({
                                                            "code": "external_attachment_display_name_write",
                                                            "component": entry,
                                                            "code_location": _location(sink, "Ljava/io/File;-><init>("),
                                                            "name_query_location": _location(getter, "ContentResolver;->query("),
                                                            "consumer_location": _location(run, sink["signature"]),
                                                            "entry_location": _location(start, "android.intent.extra.STREAM"),
                                                            "destination": "task_attachment_directory",
                                                        })
    return findings


def _rename_suffix(instructions, append_index, builder_register, index):
    """Require the tainted append to create the actual rename destination."""
    result, destination, deleted = None, None, False
    for position in range(append_index + 1, min(len(instructions), append_index + 32)):
        _, ins = instructions[position]
        ref, regs = _reference(ins), _registers(ins)
        if ("Ljava/lang/StringBuilder;->toString()" in ref
                and regs and regs[0] == builder_register):
            result = _result_register(instructions, position)
        elif ("Ljava/io/File;-><init>(Ljava/lang/String;)V" in ref
              and len(regs) >= 2 and regs[1] == result):
            destination = regs[0]
        elif destination is not None and "->f(Ljava/io/File;)V" in ref:
            helper = index.get(ref)
            deleted = bool(regs and regs[-1] == destination and helper
                           and _has(helper, "Ljava/io/File;->delete()Z"))
        elif ("Ljava/io/File;->renameTo(Ljava/io/File;)Z" in ref
              and len(regs) >= 2 and regs[1] == destination):
            return deleted
    return False


def _successors(instructions, by_offset, position):
    offset, ins = instructions[position]
    name = ins.get_name()
    if name.startswith(("return", "throw")):
        return []
    following = position + 1
    if name.startswith(("goto", "if-")) and hasattr(ins, "get_ref_off"):
        target = by_offset.get(offset + ins.get_ref_off() * 2)
        if target is None:
            return []
        if name.startswith("goto"):
            return [target]
        return [candidate for candidate in (following, target)
                if candidate < len(instructions)]
    return [following] if following < len(instructions) else []


def _name_reaches_rename(record, getter, index):
    """Follow one unsanitized name along real DEX branches to the final File."""
    instructions = record["instructions"]
    if not (_has(record, "Landroid/content/ContentResolver;->openInputStream(",
                 "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V",
                 "Ljava/io/File;->renameTo(Ljava/io/File;)Z")):
        return False
    by_offset = {offset: position for position, (offset, _) in enumerate(instructions)}
    for source, (_, ins) in enumerate(instructions):
        if _reference(ins) != getter["signature"]:
            continue
        result = _result_register(instructions, source)
        if result is None:
            continue
        work = [(source + 2, frozenset((result,)))]
        seen = set()
        while work and len(seen) < 25000:
            position, tainted = work.pop()
            if position >= len(instructions) or (position, tainted) in seen:
                continue
            seen.add((position, tainted))
            _, current = instructions[position]
            name, ref, regs = current.get_name(), _reference(current), _registers(current)
            if (name.startswith("invoke-") and "Ljava/lang/StringBuilder;->append(" in ref
                    and len(regs) >= 2 and regs[1] in tainted
                    and _rename_suffix(instructions, position, regs[0], index)):
                return True
            updated = set(tainted)
            if name.startswith("move-object") and len(regs) >= 2:
                if regs[1] in updated:
                    updated.add(regs[0])
                else:
                    updated.discard(regs[0])
            elif name.startswith(("const", "new-instance", "move-result", "sget", "iget")) and regs:
                updated.discard(regs[0])
            for next_position in _successors(instructions, by_offset, position):
                work.append((next_position, frozenset(updated)))
    return False


def _entry_uri_to_route(record, route):
    instructions = record["instructions"]
    results = {_result_register(instructions, position)
               for position, (_, ins) in enumerate(instructions)
               if _reference(ins) == "Landroid/content/Intent;->getData()Landroid/net/Uri;"}
    results.discard(None)
    return any(_reference(ins) == route["signature"]
               and any(register in _registers(ins)[1:] for register in results)
               for _, ins in instructions)


def _route_uri_to_coroutine(route, constructor):
    method = route["method"]
    code = method.get_code()
    if not (hasattr(code, "get_registers_size") and hasattr(code, "get_ins_size")):
        return False
    uri_register = code.get_registers_size() - 1
    return any(_reference(ins) == constructor["signature"]
               and uri_register in _registers(ins)[1:]
               for _, ins in route["instructions"])


def _coroutine_uri_to_source(run, constructor, getter):
    fields = {_reference(ins) for _, ins in constructor["instructions"]
              if ins.get_name() == "iput-object"
              and _reference(ins).endswith("Landroid/net/Uri;")}
    for position, (_, ins) in enumerate(run["instructions"]):
        if ins.get_name() != "iget-object" or _reference(ins) not in fields:
            continue
        registers = _registers(ins)
        if not registers:
            continue
        uri = registers[0]
        later = run["instructions"][position + 1:]
        if (any(_reference(candidate) == getter["signature"]
                and uri in _registers(candidate)[1:] for _, candidate in later)
                and any("Landroid/content/ContentResolver;->openInputStream(" in _reference(candidate)
                        and uri in _registers(candidate)[1:] for _, candidate in later)):
            return True
    return False


def _app_files_import_directory(run, index):
    """Require the final rename base to be rooted in this app's files dir."""
    for called in _called(run, index):
        if not called["method_descriptor"].replace(" ", "").endswith(")Ljava/io/File;"):
            continue
        if _has(called, "Landroid/content/Context;->getFilesDir()Ljava/io/File;"):
            return True
        if any(_has(next_method, "Landroid/content/Context;->getFilesDir()Ljava/io/File;")
               for next_method in _called(called, index)):
            return True
    return False


def _document_chain(manifest, index):
    findings = []
    for entry in _entry_classes(manifest, "android.intent.action.VIEW", "content"):
        for start in _all_methods(index, entry):
            if not _has(start, "Landroid/app/Activity;->getIntent()Landroid/content/Intent;",
                        "Landroid/content/Intent;->getData()Landroid/net/Uri;"):
                continue
            for route in _called(start, index):
                if ("Landroid/content/Context;Landroid/net/Uri;" not in
                        route["method_descriptor"].replace(" ", "")):
                    continue
                if not _entry_uri_to_route(start, route):
                    continue
                coroutine_classes = {_reference(ins) for _, ins in route["instructions"]
                                     if ins.get_name() == "new-instance"}
                for coroutine_class in coroutine_classes:
                    constructors = [ctor for ctor in index.named(coroutine_class, "<init>")
                                    if "Landroid/net/Uri;" in ctor["method_descriptor"]
                                    and any(ins.get_name() == "iput-object"
                                            and _reference(ins).endswith("Landroid/net/Uri;")
                                            for _, ins in ctor["instructions"])
                                    and _route_uri_to_coroutine(route, ctor)]
                    if not constructors:
                        continue
                    for run in index.named(coroutine_class, "invokeSuspend"):
                        if not _app_files_import_directory(run, index):
                            continue
                        getters = [called for called in _called(run, index)
                                   if _has_name_getter(called)]
                        for getter in getters:
                            if not any(_coroutine_uri_to_source(run, ctor, getter)
                                       for ctor in constructors):
                                continue
                            if not _name_reaches_rename(run, getter, index):
                                continue
                            if any(token in _reference(ins) for _, ins in run["instructions"]
                                   for token in ("getCanonicalPath", "getCanonicalFile",
                                                 "Ljava/io/File;->getName()")):
                                continue
                            findings.append({
                                "code": "external_display_name_import_rename",
                                "component": entry,
                                "code_location": _location(run, "Ljava/io/File;->renameTo("),
                                "name_query_location": _location(getter, "ContentResolver;->query("),
                                "consumer_location": _location(run, getter["signature"]),
                                "entry_location": _location(start, "getData()"),
                                "destination": "app_import_directory",
                            })
    return findings


def collect_external_name_import_evidence(manifest, dex_files):
    index = _Index(dex_files)
    return _attachment_chain(manifest, index) + _document_chain(manifest, index)


def assess_external_name_import(document, evidence):
    if document.get("collection_status") != "complete":
        return []
    findings, seen = [], set()
    for item in evidence:
        if item.get("code") not in ("external_attachment_display_name_write",
                                    "external_display_name_import_rename"):
            continue
        identity = item["code"], item["component"]
        if identity in seen:
            continue
        seen.add(identity)
        findings.append({
            "code": item["code"], "finding_status": "suspected",
            "analysis_kind": "apk_static",
            "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
            "component": item["component"], "operation": "activity_intent",
            "code_location": item["code_location"],
            "source_evidence": item,
            "evidence": ["exported_external_uri_activity", "queried_display_name",
                         "name_reaches_import_destination", "external_uri_stream_read"],
            "limitation": ("APK-only suspicion. Delivery of the malicious Provider URI, "
                           "final path escape, file overwrite and attacker impact "
                           "were not dynamically verified.")})
    return findings
