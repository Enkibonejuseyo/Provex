"""Bounded static evidence for caller-supplied display names used as file paths.

This extends the existing consumer register evaluator only for
``File(String directory, String child)``.  A finding also requires a reachable
exported ACTION_SEND Activity, a stream copy, and a directory field as the
first File argument.  No Intent is sent and no file is written.
"""

from .consumer import (_Interprocedural, _activities, _location, _name_in,
                       _name_origin, _reference, _registers, _token_kind,
                       _writes_first)

NS = "{http://schemas.android.com/apk/res/android}"
MANAGE_FILES = "android.permission.MANAGE_EXTERNAL_STORAGE"
SEND = "android.intent.action.SEND"
FILE_PAIR = "Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V"
EXECUTOR = "Ljava/util/concurrent/ExecutorService;->execute(Ljava/lang/Runnable;)V"
COPY_READ = ("Ljava/io/InputStream;->read([B)I", "Ljava/io/FileInputStream;->read([B)I")
COPY_WRITE = ("Ljava/io/OutputStream;->write([BII)V", "Ljava/io/FileOutputStream;->write([BII)V")
NAME_TRANSFORMS = ("->fixFileName(", "->sanitize(", "->getName(", "->getCanonicalPath(",
                   "->getCanonicalFile(", "->replace(", "->replaceAll(", "->split(",
                   "->normalize(", "->startsWith(", "->matches(")


class _StringBaseFileAnalyzer(_Interprocedural):
    """Carry a tainted child through File(String,String); leave other APIs alone."""

    def _transfer(self, info, offset, instruction, state, pending, depth, chain, active):
        variants = super()._transfer(info, offset, instruction, state, pending,
                                     depth, chain, active)
        if _reference(instruction) != FILE_PAIR:
            return variants
        regs = _registers(instruction)
        values = [state.get(reg) for reg in regs]
        if len(values) != 3 or _name_in(values[2]) is None:
            return variants
        for new, _ in variants:
            new[regs[0]] = ("file", _name_in(values[2]), _location(info, offset))
        return variants


def _class_index(dex_files):
    return {cls.get_name(): cls for _, dex in dex_files for cls in dex.get_classes()}


def _instructions(method):
    if method is None or method.get_code() is None:
        return []
    result = list(method.get_instructions_idx())
    return result if len(result) <= 12000 else []


def _method(classes, reference):
    owner = reference.split("->", 1)[0]
    cls = classes.get(owner)
    if cls is None:
        return None
    return next((m for m in cls.get_methods()
                 if (owner + "->" + m.get_name() + m.get_descriptor()).replace(" ", "") == reference), None)


def _calls(instructions):
    return [_reference(ins) for _, ins in instructions if ins.get_name().startswith("invoke-")]


def _ancestor_execute(classes, task_owner):
    seen = set()
    owner = task_owner
    for _ in range(6):
        if owner in seen or owner not in classes:
            break
        seen.add(owner)
        cls = classes[owner]
        method = next((m for m in cls.get_methods()
                       if m.get_name() == "execute" and m.get_descriptor().replace(" ", "")
                       == "([Ljava/lang/Object;)V"), None)
        if method is not None:
            return owner, method
        owner = cls.get_superclassname()
    return None


def _reaches_background(classes, owner, method, depth=0, seen=None):
    if depth > 5:
        return False
    seen = set() if seen is None else seen
    key = owner + "->" + method.get_name() + method.get_descriptor().replace(" ", "")
    if key in seen:
        return False
    seen.add(key)
    for call in _calls(_instructions(method)):
        if "->doInBackground([Ljava/lang/Object;)Ljava/lang/Object;" in call:
            return True
        callee = _method(classes, call)
        if callee is not None and _reaches_background(classes, call.split("->", 1)[0],
                                                      callee, depth + 1, seen):
            return True
    return False


def _execute_dispatches_background(classes, task_owner, execute_owner, execute):
    ins = _instructions(execute)
    if not ins or EXECUTOR not in _calls(ins):
        return False
    this_reg = execute.get_code().get_registers_size() - execute.get_code().get_ins_size()
    for index, (_, call) in enumerate(ins):
        if _reference(call) != EXECUTOR or len(_registers(call)) != 2:
            continue
        runnable_reg = _registers(call)[1]
        for prior_index in range(max(0, index - 12), index):
            new = ins[prior_index][1]
            if new.get_name() != "new-instance" or _registers(new) != [runnable_reg]:
                continue
            runnable_owner = _reference(new)
            runnable = classes.get(runnable_owner)
            if runnable is None or "Ljava/lang/Runnable;" not in runnable.get_interfaces():
                continue
            if not any(_reference(ctor).startswith(runnable_owner + "-><init>(")
                       and {runnable_reg, this_reg} <= set(_registers(ctor))
                       for _, ctor in ins[prior_index + 1:index]):
                continue
            run = next((m for m in runnable.get_methods()
                        if m.get_name() == "run" and m.get_descriptor() == "()V"), None)
            if run is not None and _reaches_background(classes, runnable_owner, run):
                return True
    return False


def _captured_activity_bridges(classes, task_owner, task_reg, activity_owner,
                               activity_reg, on_create_tail, background):
    """Bind the task callback to the same Activity that created the task."""
    constructor_ref = next((_reference(call) for _, call in on_create_tail
                            if call.get_name().startswith("invoke-")
                            and _reference(call).startswith(task_owner + "-><init>(")
                            and len(_registers(call)) == 2
                            and _registers(call) == [task_reg, activity_reg]), None)
    if constructor_ref is None:
        return []
    constructor = _method(classes, constructor_ref)
    ctor_ins = _instructions(constructor)
    if not ctor_ins or constructor.get_code().get_ins_size() != 2:
        return []
    ctor_this = constructor.get_code().get_registers_size() - 2
    activity_param = ctor_this + 1
    captured_field = next((_reference(item) for _, item in ctor_ins
                           if item.get_name() == "iput-object"
                           and _registers(item) == [activity_param, ctor_this]
                           and _reference(item).endswith(activity_owner)), None)
    if captured_field is None:
        return []
    bg_ins = _instructions(background)
    bridges = []
    for index, (_, read) in enumerate(bg_ins):
        if (read.get_name() != "iget-object" or _reference(read) != captured_field
                or not _registers(read)):
            continue
        captured_reg = _registers(read)[0]
        bridges.extend(_reference(call) for _, call in bg_ins[index + 1:index + 8]
                       if call.get_name().startswith("invoke-")
                       and _reference(call).startswith(activity_owner + "->")
                       and _registers(call) == [captured_reg])
    return bridges


def _copy_methods(classes, activity_owner):
    """Find Activity methods reached by onCreate through a scheduled task."""
    activity = classes.get(activity_owner)
    if activity is None:
        return []
    on_create = next((m for m in activity.get_methods()
                      if m.get_name() == "onCreate"
                      and m.get_descriptor().replace(" ", "") == "(Landroid/os/Bundle;)V"), None)
    ins = _instructions(on_create)
    if not ins:
        return []
    activity_reg = on_create.get_code().get_registers_size() - on_create.get_code().get_ins_size()
    methods = []
    for index, (_, new) in enumerate(ins):
        if new.get_name() != "new-instance" or not _registers(new):
            continue
        task_owner, task_reg = _reference(new), _registers(new)[0]
        task = classes.get(task_owner)
        if task is None:
            continue
        started = any(call.get_name().startswith("invoke-")
                      and _reference(call).startswith(task_owner + "->execute(")
                      and _registers(call)[:1] == [task_reg]
                      for _, call in ins[index + 1:index + 10])
        if not started:
            continue
        inherited = _ancestor_execute(classes, task_owner)
        if inherited is None or not _execute_dispatches_background(classes, task_owner,
                                                                    inherited[0], inherited[1]):
            continue
        background = next((m for m in task.get_methods()
                           if m.get_name() == "doInBackground"
                           and m.get_descriptor().replace(" ", "")
                           == "([Ljava/lang/Object;)Ljava/lang/Object;"), None)
        if background is None:
            continue
        for call in _captured_activity_bridges(classes, task_owner, task_reg,
                                               activity_owner, activity_reg,
                                               ins[index + 1:index + 10], background):
            bridge = _method(classes, call)
            if bridge is None:
                continue
            if bridge.get_name() not in ("onCreate", "onNewIntent", "<init>"):
                methods.append(bridge)
            for inner in _calls(_instructions(bridge)):
                if inner.startswith(activity_owner + "->"):
                    target = _method(classes, inner)
                    if target is not None and target.get_name() not in ("onCreate", "<init>"):
                        methods.append(target)
    return list({m.get_name() + m.get_descriptor(): m for m in methods}.values())


def _base_field(info, file_offset):
    ins = info["instructions"]
    index = next((i for i, (offset, _) in enumerate(ins) if offset == file_offset), None)
    if index is None or _reference(ins[index][1]) != FILE_PAIR or len(_registers(ins[index][1])) != 3:
        return None
    base_reg = _registers(ins[index][1])[1]
    for prior in range(index - 1, max(-1, index - 16), -1):
        item = ins[prior][1]
        if _registers(item) and _registers(item)[0] == base_reg and _writes_first(item):
            field = _reference(item)
            return field if item.get_name() == "iget-object" and field.endswith("Ljava/lang/String;") else None
    return None


def _copy_loop_and_no_name_transform(info, name_offset, file_offset, sink_offset,
                                     stream_offset):
    ins = info["instructions"]
    region = [(offset, item) for offset, item in ins if name_offset < offset < file_offset]
    if any(any(marker in _reference(item) for marker in NAME_TRANSFORMS)
           for _, item in region if item.get_name().startswith("invoke-")):
        return False
    by_offset = {offset: index for index, (offset, _) in enumerate(ins)}
    stream_index, sink_index = by_offset.get(stream_offset), by_offset.get(sink_offset)
    if (stream_index is None or sink_index is None or stream_index + 1 >= len(ins)
            or not ins[stream_index + 1][1].get_name().startswith("move-result")
            or not _registers(ins[stream_index + 1][1])):
        return False
    stream_reg = _registers(ins[stream_index + 1][1])[0]
    output_regs = _registers(ins[sink_index][1])
    if len(output_regs) != 2:
        return False
    output_reg = output_regs[0]
    for read_index in range(sink_index + 1, len(ins)):
        read_offset, read = ins[read_index]
        read_regs = _registers(read)
        if read_offset >= sink_offset + 90:
            break
        if (_reference(read) not in COPY_READ or len(read_regs) < 2
                or read_regs[0] != stream_reg):
            continue
        if any(_registers(item)[:1] == [stream_reg] and _writes_first(item)
               for _, item in ins[stream_index + 2:read_index]):
            continue
        buffer_reg = read_regs[1]
        for write_index in range(read_index + 1, len(ins)):
            write_offset, write = ins[write_index]
            if write_offset >= sink_offset + 90:
                break
            write_regs = _registers(write)
            if (_reference(write) in COPY_WRITE and len(write_regs) >= 2
                    and write_regs[:2] == [output_reg, buffer_reg]
                    and not any(_registers(item)[:1] == [output_reg] and _writes_first(item)
                                for _, item in ins[sink_index + 1:write_index])):
                return True
    return False


def collect_display_name_write_flows(manifest, dex_files):
    """Return suspected candidate evidence only for connected unsafe copy paths."""
    requested = {node.get(NS + "name") for tag in ("uses-permission", "uses-permission-sdk-23")
                 for node in manifest.findall(tag)}
    if MANAGE_FILES not in requested:
        return []
    activities = [activity for activity in _activities(manifest)
                  if SEND in activity["actions"] and not activity["permission"]]
    if not activities:
        return []
    dex_files = list(dex_files)
    classes = _class_index(dex_files)
    analyzer = _StringBaseFileAnalyzer(dex_files)
    records = []
    for activity in activities:
        for method in _copy_methods(classes, activity["target"]):
            key = activity["target"] + "->" + method.get_name() + method.get_descriptor().replace(" ", "")
            info = analyzer.methods.get(key)
            if info is None or info["inputs"] != 1:
                continue
            analyzer.findings = []
            analyzer.states = 0
            first = info["registers"] - info["inputs"]
            analyzer._eval(info, {first: ("activity", None)}, 0, [], frozenset())
            for file_token, sink, _, stream_location in analyzer.findings:
                name_token = file_token[1]
                if _token_kind(name_token) != "display_name" or stream_location is None:
                    continue
                origin = _name_origin(name_token)
                if origin is None or origin[0][3] != "extra_stream":
                    continue
                if origin[0][1]["class_name"] != activity["target"]:
                    continue
                base_field = _base_field(info, file_token[2]["offset"])
                if (base_field is None or not _copy_loop_and_no_name_transform(
                        info, name_token[2]["offset"], file_token[2]["offset"],
                        sink["offset"], stream_location["offset"])):
                    continue
                records.append({"component": activity["component"],
                                "target_activity": activity["target"],
                                "action": SEND, "source_kind": "extra_stream_display_name",
                                "base_field": base_field,
                                "source_location": origin[0][2],
                                "column_location": name_token[1][2],
                                "file_location": file_token[2], "code_location": sink,
                                "input_stream_location": stream_location,
                                "copy_observed": True, "requires_all_files_access": True,
                                "analysis": "bounded_apk_static_evidence", "runtime_verified": False})
    return list({(item["component"], item["file_location"]["offset"]): item
                 for item in records}.values())


def assess_display_name_write(document):
    """Format records as static suspected findings, without claiming a write."""
    if (document.get("collection_status") != "complete"
            or MANAGE_FILES not in document.get("requested_permissions", [])):
        return []
    findings = []
    for record in document.get("display_name_write_flows", []):
        if (record.get("source_kind") != "extra_stream_display_name"
                or not record.get("copy_observed") or not record.get("base_field")
                or not record.get("requires_all_files_access")):
            continue
        findings.append({"code": "exported_send_display_name_path_write",
                         "finding_status": "suspected", "analysis_kind": "apk_static",
                         "package_name": document["package_name"],
                         "apk_sha256": document["apk_sha256"],
                         "component": record["component"], "action": SEND,
                         "operation": "activity_file_write",
                         "code_location": record["code_location"],
                         "source_location": record["source_location"],
                         "file_location": record["file_location"],
                         "base_field": record["base_field"],
                         "evidence": ["exported_permissionless_send_activity",
                                      "extra_stream_provider_display_name_reaches_file_child",
                                      "file_output_stream_copies_source_bytes",
                                      "manage_external_storage_requested"],
                         "limitation": ("Static suspicion only. Intent delivery, attacker-controlled display "
                                        "name, actual file write and overwrite were not tested. Traversal "
                                        "outside public Downloads requires All files access to be granted "
                                        "at runtime; the APK request does not prove that grant.")})
    return findings
