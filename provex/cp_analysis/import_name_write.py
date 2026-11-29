"""Static evidence for imported provider names reaching private file writes.

Two bounded layouts are handled: an Rx Callable feeding a cursor and stream to
a file generator, and a launched Activity passing both through two Runnables.
The existing consumer evaluator supplies register-level name-to-file flow;
this module checks the otherwise missed scheduling and entry connections.
"""

import re

from .consumer import (_Interprocedural, _activities, _fields, _location,
                       _name_origin, _reference, _registers, _token_kind)

SEND = "android.intent.action.SEND"
VIEW = "android.intent.action.VIEW"
STREAM = "android.intent.extra.STREAM"
FOS = "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V"
READ = "Ljava/io/InputStream;->read([B)I"
WRITE = ("Ljava/io/FileOutputStream;->write([BII)V",
         "Ljava/io/OutputStream;->write([BII)V",
         "Ljava/io/BufferedOutputStream;->write([BII)V")
GUARDS = ("->getCanonicalPath(", "->getCanonicalFile(", "->normalize(",
          "->startsWith(", "->fixFileName(", "->sanitize(", "->getName(")


def _instructions(method):
    if method is None or method.get_code() is None:
        return []
    value = list(method.get_instructions_idx())
    return value if len(value) <= 12000 else []


def _calls(method):
    return [_reference(ins) for _, ins in _instructions(method)
            if ins.get_name().startswith("invoke-")]


def _classes(dex_files):
    return {cls.get_name(): cls for _, dex in dex_files for cls in dex.get_classes()}


def _method(classes, reference):
    owner = reference.split("->", 1)[0]
    cls = classes.get(owner)
    if cls is None:
        return None
    return next((m for m in cls.get_methods()
                 if (owner + "->" + m.get_name() + m.get_descriptor()).replace(" ", "") == reference), None)


def _named(cls, name):
    return next((m for m in cls.get_methods() if m.get_name() == name), None) if cls else None


def _params(reference):
    value = reference.split("(", 1)[1].split(")", 1)[0]
    return re.findall(r"\[*L[^;]+;|\[*[ZBSCIJFD]", value)


def _has_guard(method):
    return any(any(marker in ref for marker in GUARDS) for ref in _calls(method))


def _same_uri_lambda(lambda_method, generator_ref):
    """The same URI parameter must feed stream and query, then the generator."""
    ins = _instructions(lambda_method)
    if not ins or lambda_method.get_code().get_ins_size() < 2:
        return False
    uri_reg = lambda_method.get_code().get_registers_size() - lambda_method.get_code().get_ins_size() + 1
    aliases = {uri_reg}
    stream_reg = cursor_reg = None
    pending = None
    for _, item in ins:
        name, ref, regs = item.get_name(), _reference(item), _registers(item)
        if name.startswith("move-object") and len(regs) == 2:
            if regs[1] in aliases:
                aliases.add(regs[0])
            else:
                aliases.discard(regs[0])
        elif name.startswith("move-result") and regs:
            aliases.discard(regs[0])
            if pending == "stream":
                stream_reg = regs[0]
            elif pending == "cursor":
                cursor_reg = regs[0]
            pending = None
        elif name.startswith("invoke-"):
            if ref == "Landroid/content/ContentResolver;->openInputStream(Landroid/net/Uri;)Ljava/io/InputStream;" and len(regs) >= 2 and regs[1] in aliases:
                pending = "stream"
            elif ref.startswith("Landroid/content/ContentResolver;->query(") and len(regs) >= 2 and regs[1] in aliases:
                pending = "cursor"
            elif ref == generator_ref and stream_reg is not None and cursor_reg is not None:
                return len(regs) >= 3 and regs[1:3] == [stream_reg, cursor_reg]
        elif regs and regs[0] in aliases and name.startswith(("const", "iget", "sget", "new-instance")):
            aliases.discard(regs[0])
    return False


def _callable_chain(classes, parent, create_ref, generator_ref):
    create = _method(classes, create_ref)
    ins = _instructions(create)
    if not ins or not any("Lio/reactivex/rxjava3/core/Single;->fromCallable(" in ref
                          for ref in _calls(create)) or not any("->subscribe(" in ref for ref in _calls(create)):
        return False
    if create.get_code().get_ins_size() < 2:
        return False
    create_uri_reg = create.get_code().get_registers_size() - create.get_code().get_ins_size() + 1
    for index, (_, item) in enumerate(ins):
        if item.get_name() != "new-instance" or not _registers(item):
            continue
        callable_owner, callable_reg = _reference(item), _registers(item)[0]
        cls = classes.get(callable_owner)
        if cls is None or "Ljava/util/concurrent/Callable;" not in cls.get_interfaces():
            continue
        ctor_call = next((call for _, call in ins[index + 1:index + 8]
                          if call.get_name().startswith("invoke-")
                          and _reference(call).startswith(callable_owner + "-><init>(")
                          and "Landroid/net/Uri;" in _reference(call)
                          and _registers(call)[:1] == [callable_reg]
                          and create_uri_reg in _registers(call)), None)
        ctor_ref = _reference(ctor_call) if ctor_call is not None else None
        call = _named(cls, "call")
        if ctor_ref is None or call is None:
            continue
        if _params(ctor_ref).count("Landroid/net/Uri;") != 1:
            continue
        uri_index = _params(ctor_ref).index("Landroid/net/Uri;")
        if len(_registers(ctor_call)) <= uri_index + 1 or _registers(ctor_call)[uri_index + 1] != create_uri_reg:
            continue
        if not any(_reference(scheduled).startswith("Lio/reactivex/rxjava3/core/Single;->fromCallable(")
                   and callable_reg in _registers(scheduled)
                   for _, scheduled in ins[index + 1:index + 12]):
            continue
        ctor = _method(classes, ctor_ref)
        if ctor is None or ctor.get_code() is None:
            continue
        ctor_this = ctor.get_code().get_registers_size() - ctor.get_code().get_ins_size()
        ctor_uri_reg = ctor_this + 1 + uri_index
        uri_field = next((_reference(store) for _, store in _instructions(ctor)
                          if store.get_name() == "iput-object"
                          and _reference(store).endswith("Landroid/net/Uri;")
                          and _registers(store) == [ctor_uri_reg, ctor_this]), None)
        call_ins = _instructions(call)
        if uri_field is None:
            continue
        bridge_refs = []
        for read_index, (_, read) in enumerate(call_ins):
            if read.get_name() != "iget-object" or _reference(read) != uri_field or not _registers(read):
                continue
            value_reg = _registers(read)[0]
            bridge_refs.extend(_reference(candidate) for _, candidate in call_ins[read_index + 1:read_index + 8]
                               if candidate.get_name().startswith("invoke-")
                               and value_reg in _registers(candidate))
        for bridge_ref in bridge_refs:
            bridge = _method(classes, bridge_ref)
            if bridge is None:
                continue
            for lambda_ref in _calls(bridge):
                target = _method(classes, lambda_ref)
                if target is not None and _same_uri_lambda(target, generator_ref):
                    return True
    return False


def _intent_create_link(parent, create_ref):
    handler = _named(parent, "handleNewIntent")
    ins = _instructions(handler)
    if not ins or create_ref not in _calls(handler):
        return False
    stream_reg = next((_registers(item)[0] for _, item in ins
                       if item.get_name().startswith("const-string")
                       and _reference(item) == STREAM and _registers(item)), None)
    if stream_reg is None:
        return False
    for index, (_, item) in enumerate(ins[:-1]):
        if (not item.get_name().startswith("invoke-")
                or not _reference(item).startswith("Landroid/os/Bundle;->getParcelable(")
                or len(_registers(item)) != 2 or _registers(item)[1] != stream_reg):
            continue
        moved = ins[index + 1][1]
        if moved.get_name() != "move-result-object" or not _registers(moved):
            continue
        uri_reg = _registers(moved)[0]
        if any(_reference(call) == create_ref and uri_reg in _registers(call)
               for _, call in ins[index + 2:index + 10]):
            return ins[index][0]
    return None


def _private_base(parent, generator):
    base_field = next((_reference(item) for _, item in _instructions(generator)
                       if item.get_name() == "sget-object"
                       and _reference(item).endswith("Ljava/lang/String;")
                       and "DIR" in _reference(item).upper()), None)
    on_create = _named(parent, "onCreate")
    if base_field is None or on_create is None:
        return None
    ins = _instructions(on_create)
    for index, (_, store) in enumerate(ins):
        if (store.get_name() != "sput-object" or _reference(store) != base_field
                or not _registers(store) or index == 0):
            continue
        previous = ins[index - 1][1]
        if previous.get_name() != "move-result-object" or _registers(previous) != _registers(store):
            continue
        window = [_reference(item) for _, item in ins[max(0, index - 18):index]]
        if (any("->getFilesDir()Ljava/io/File;" in ref for ref in window)
                and "Ljava/io/File;->getAbsolutePath()Ljava/lang/String;" in window
                and "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;" in window):
            return base_field
    return None


def _kyo_entry(classes, activity, parent, create_ref):
    child = classes.get(activity["target"])
    if child is None or child.get_superclassname() != parent.get_name():
        return None
    child_create = _named(child, "onCreate")
    parent_create = _named(parent, "onCreate")
    if (child_create is None or parent_create is None
            or not any(ref.startswith(parent.get_name() + "->onCreate(") for ref in _calls(child_create))
            or not any(ref.startswith(parent.get_name() + "->handleNewIntent(") for ref in _calls(parent_create))):
        return None
    return _intent_create_link(parent, create_ref)


def _kyo_flow(activity, classes, analyzer):
    child = classes.get(activity["target"])
    parent = classes.get(child.get_superclassname()) if child else None
    if parent is None:
        return None
    generator = _named(parent, "generateFile")
    create = _named(parent, "createTempFileFromStream")
    if generator is None or create is None or _has_guard(generator):
        return None
    generator_ref = (parent.get_name() + "->" + generator.get_name() + generator.get_descriptor()).replace(" ", "")
    create_ref = (parent.get_name() + "->" + create.get_name() + create.get_descriptor()).replace(" ", "")
    base_field = _private_base(parent, generator)
    source_offset = _kyo_entry(classes, activity, parent, create_ref)
    if (base_field is None or source_offset is None
            or not _callable_chain(classes, parent, create_ref, generator_ref)):
        return None
    info = analyzer.methods.get(generator_ref)
    if info is None or info["inputs"] < 4:
        return None
    source = _location(info, 0)
    handler = _named(parent, "handleNewIntent")
    handler_ref = (parent.get_name() + "->" + handler.get_name() + handler.get_descriptor()).replace(" ", "")
    handler_info = analyzer.methods.get(handler_ref)
    if handler_info is None:
        return None
    uri = ("uri", source, source, "extra_stream")
    first = info["registers"] - info["inputs"]
    analyzer.findings = []
    analyzer.states = 0
    analyzer._eval(info, {first + 1: ("stream", uri, source),
                          first + 2: ("cursor", uri, source, None)}, 0, [], frozenset())
    for file_token, sink, _, stream_location in analyzer.findings:
        name = file_token[1]
        if (_token_kind(name) != "display_name" or stream_location is None
                or _name_origin(name) is None):
            continue
        if not any(_reference(item) == READ for _, item in info["instructions"]):
            continue
        if not any(_reference(item) in WRITE for _, item in info["instructions"]):
            continue
        return {"component": activity["component"], "target_activity": activity["target"],
                "source_kind": "extra_stream_display_name", "route": "rx_callable",
                "base_field": base_field,
                "source_location": _location(handler_info, source_offset),
                "column_location": name[1][2], "file_location": file_token[2],
                "code_location": sink, "stream_location": stream_location,
                "same_uri_stream_and_cursor": True, "runtime_verified": False}
    return None


class _ScheduledImportAnalyzer(_Interprocedural):
    def __init__(self, dex_files):
        super().__init__(dex_files)
        self.scheduled = []

    def _transfer(self, info, offset, instruction, state, pending, depth, chain, active):
        ref, regs = _reference(instruction), _registers(instruction)
        if ref.startswith("L") and "->" in ref and regs:
            callee = self.methods.get(ref)
            if callee is not None and callee["inputs"] >= 1:
                value = state.get(regs[0])
                if (_token_kind(value) == "object"
                        and any(_token_kind(field) == "display_name" for field in _fields(value).values())
                        and any(_token_kind(field) == "stream" for field in _fields(value).values())
                        and any("->submit(Ljava/lang/Runnable;)" in _reference(item)
                                for _, item in callee["instructions"])):
                    self.scheduled.append(value)
        variants = super()._transfer(info, offset, instruction, state, pending, depth, chain, active)
        if ref == FOS and len(regs) >= 2:
            file_token = state.get(regs[1])
            name = file_token[1] if _token_kind(file_token) == "file" else None
            origin = _name_origin(name)
            if _token_kind(name) == "display_name" and origin is not None:
                if any(_token_kind(value) == "object"
                       and any(_token_kind(field) == "stream" and field[1] == origin[0]
                               for field in _fields(value).values()) for value in state.values()):
                    self.findings.append((file_token, _location(info, offset), list(chain), None))
        return variants


def _image_entry(classes, activity):
    owner = activity["target"]
    cls = classes.get(owner)
    if cls is None:
        return None
    on_create = _named(cls, "onCreate")
    ins = _instructions(on_create)
    if not ins:
        return None
    intent_field = None
    for index, (_, item) in enumerate(ins[:-1]):
        if (not _reference(item).endswith("->getIntent()Landroid/content/Intent;")
                or ins[index + 1][1].get_name() != "move-result-object"):
            continue
        original = _registers(ins[index + 1][1])
        if not original:
            continue
        for clone_index in range(index + 2, min(index + 8, len(ins) - 1)):
            clone = ins[clone_index][1]
            if (_reference(clone) != "Landroid/content/Intent;->clone()Ljava/lang/Object;"
                    or _registers(clone) != original
                    or ins[clone_index + 1][1].get_name() != "move-result-object"):
                continue
            copied = _registers(ins[clone_index + 1][1])
            for _, store in ins[clone_index + 2:clone_index + 7]:
                if (store.get_name() == "iput-object" and _registers(store)[:1] == copied
                        and _reference(store).startswith(owner + "->")
                        and _reference(store).endswith("Landroid/content/Intent;")):
                    intent_field = _reference(store)
                    break
            if intent_field:
                break
        if intent_field:
            break
    if intent_field is None:
        return None
    dispatch_ref = next((ref for ref in _calls(on_create)
                         if ref.startswith(owner + "->") and "->getIntent(" not in ref), None)
    dispatch = _method(classes, dispatch_ref) if dispatch_ref else None
    dispatch_ins = _instructions(dispatch)
    if not dispatch_ins:
        return None
    setup_ref = None
    for index, (_, read) in enumerate(dispatch_ins):
        if (read.get_name() != "iget-object" or _reference(read) != intent_field
                or not _registers(read)):
            continue
        value_reg = _registers(read)[0]
        setup_ref = next((_reference(call) for _, call in dispatch_ins[index + 1:index + 6]
                          if call.get_name().startswith("invoke-")
                          and _reference(call).startswith(owner + "->")
                          and value_reg in _registers(call)), None)
        if setup_ref:
            break
    setup = _method(classes, setup_ref) if setup_ref else None
    if setup is None:
        return None
    setup_ins = _instructions(setup)
    if (not setup_ins or setup.get_code().get_ins_size() < 2
            or _params(setup_ref)[:1] != ["Landroid/content/Intent;"]):
        return None
    setup_intent_reg = setup.get_code().get_registers_size() - setup.get_code().get_ins_size() + 1
    for index, (_, item) in enumerate(setup_ins):
        if item.get_name() != "new-instance":
            continue
        task_owner, task_reg = _reference(item), _registers(item)[0] if _registers(item) else None
        task = classes.get(task_owner)
        if task is None or task_reg is None or "Ljava/lang/Runnable;" not in task.get_interfaces():
            continue
        ctor_call = next((call for _, call in setup_ins[index + 1:index + 8]
                          if call.get_name().startswith("invoke-")
                          and _reference(call).startswith(task_owner + "-><init>(")
                          and "Landroid/content/Intent;" in _reference(call)
                          and task_reg in _registers(call)
                          and setup_intent_reg in _registers(call)), None)
        ctor_ref = _reference(ctor_call) if ctor_call is not None else None
        ctor = _method(classes, ctor_ref) if ctor_ref else None
        run = _named(task, "run")
        if ctor is None or run is None or _params(ctor_ref).count("Landroid/content/Intent;") != 1:
            continue
        intent_index = _params(ctor_ref).index("Landroid/content/Intent;")
        if (len(_registers(ctor_call)) <= intent_index + 1
                or _registers(ctor_call)[intent_index + 1] != setup_intent_reg):
            continue
        ctor_this = ctor.get_code().get_registers_size() - ctor.get_code().get_ins_size()
        intent_arg = ctor_this + 1 + intent_index
        intent_capture = next((_reference(store) for _, store in _instructions(ctor)
                               if store.get_name() == "iput-object"
                               and _reference(store).endswith("Landroid/content/Intent;")
                               and _registers(store) == [intent_arg, ctor_this]), None)
        activity_capture = next((_reference(store) for _, store in _instructions(ctor)
                                 if store.get_name() == "iput-object"
                                 and _reference(store).endswith(owner)), None)
        run_ins = _instructions(run)
        if (intent_capture is None or activity_capture is None
                or not any(_reference(read) == intent_capture for _, read in run_ins)
                or not any(ref.endswith("->getData()Landroid/net/Uri;") for ref in _calls(run))):
            continue
        launch_ref = next((_reference(call) for _, call in setup_ins[index + 1:]
                           if call.get_name().startswith("invoke-")
                           and "Ljava/lang/Runnable;" in _reference(call)
                           and task_reg in _registers(call)), None)
        launcher = _method(classes, launch_ref) if launch_ref else None
        if launcher is None or not any("Landroid/os/AsyncTask;->execute(" in ref
                                        for ref in _calls(launcher)):
            continue
        source = next((ref for ref in _calls(run)
                       if ref.startswith(owner + "->") and "Landroid/net/Uri;" in ref), None)
        if source is not None:
            return task_owner, intent_capture, activity_capture, run, source
    return None


def _cache_copy(run_info, file_offset, sink_offset, stream_field):
    ins = run_info["instructions"]
    before = [(o, item) for o, item in ins if o < file_offset]
    refs = [_reference(item) for _, item in before]
    if (not any("->getCacheDir()Ljava/io/File;" in ref for ref in refs)
            or "Ljava/io/File;->separatorLjava/lang/String;" not in refs
            or any(any(marker in ref for marker in GUARDS) for ref in refs)):
        return False
    after = [(o, item) for o, item in ins if o > sink_offset and o < sink_offset + 180]
    return (any(_reference(item) == stream_field and item.get_name() == "iget-object"
                for _, item in after)
            and any(_reference(item) == READ for _, item in after)
            and any(_reference(item) in WRITE for _, item in after))


def _image_flow(activity, classes, analyzer):
    entry = _image_entry(classes, activity)
    if entry is None:
        return None
    task_owner, intent_field, activity_field, run, source_ref = entry
    run_ref = task_owner + "->run()V"
    run_info = analyzer.methods.get(run_ref)
    if run_info is None:
        return None
    root = _location(run_info, 0)
    task = ("object", task_owner, tuple(sorted({intent_field: ("intent", root),
                                                activity_field: ("activity", root)}.items())))
    analyzer.scheduled = []
    analyzer.findings = []
    analyzer.states = 0
    first = run_info["registers"] - run_info["inputs"]
    analyzer._eval(run_info, {first: task}, 0, [], frozenset())
    for item in analyzer.scheduled:
        fields = _fields(item)
        names = [field for field in fields.values() if _token_kind(field) == "display_name"]
        streams = [field for field in fields.values() if _token_kind(field) == "stream"]
        if not names or not streams:
            continue
        origin = _name_origin(names[0])
        if origin is None or not any(stream[1] == origin[0] for stream in streams):
            continue
        copy_ref = item[1] + "->run()V"
        copy_info = analyzer.methods.get(copy_ref)
        if copy_info is None:
            continue
        analyzer.findings = []
        analyzer.states = 0
        copy_first = copy_info["registers"] - copy_info["inputs"]
        analyzer._eval(copy_info, {copy_first: item}, 0, [], frozenset())
        stream_field = next((field for field, value in fields.items()
                             if _token_kind(value) == "stream" and value[1] == origin[0]), None)
        for file_token, sink, _, _ in analyzer.findings:
            if (_token_kind(file_token[1]) != "display_name"
                    or stream_field is None
                    or not _cache_copy(copy_info, file_token[2]["offset"],
                                       sink["offset"], stream_field)):
                continue
            return {"component": activity["component"], "target_activity": activity["target"],
                    "source_kind": "intent_uri_display_name", "route": "runnable_cache",
                    "source_location": origin[0][2],
                    "column_location": names[0][1][2],
                    "file_location": file_token[2], "code_location": sink,
                    "cache_dir_proven": True, "same_uri_stream_and_cursor": True,
                    "runtime_verified": False}
    return None


def collect_import_name_write_flows(manifest, dex_files):
    """Return at most one connected candidate per exported Activity."""
    activities = [activity for activity in _activities(manifest)
                  if not activity["permission"] and (SEND in activity["actions"] or VIEW in activity["actions"])]
    if not activities:
        return []
    dex_files = list(dex_files)
    if not any("_display_name" in dex.get_strings() for _, dex in dex_files):
        return []
    classes = _classes(dex_files)
    if not any((_named(classes.get(activity["target"]), "onCreate") is not None
                and (classes.get(activity["target"]).get_superclassname() in classes
                     or _image_entry(classes, activity) is not None)) for activity in activities):
        return []
    analyzer = _ScheduledImportAnalyzer(dex_files)
    result = []
    for activity in activities:
        evidence = _kyo_flow(activity, classes, analyzer)
        if evidence is None:
            evidence = _image_flow(activity, classes, analyzer)
        if evidence is not None:
            result.append(evidence)
    return result


def assess_import_name_write(document):
    if document.get("collection_status") != "complete":
        return []
    findings = []
    for record in document.get("import_name_write_flows", []):
        if (record.get("source_kind") not in ("extra_stream_display_name", "intent_uri_display_name")
                or not record.get("same_uri_stream_and_cursor") or record.get("runtime_verified") is not False):
            continue
        findings.append({"code": "imported_display_name_private_file_write",
                         "finding_status": "suspected", "analysis_kind": "apk_static",
                         "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                         "component": record["component"], "operation": "activity_file_write",
                         "code_location": record["code_location"],
                         "file_location": record["file_location"],
                         "source_location": record["source_location"],
                         "route": record["route"],
                         "evidence": ["exported_unprotected_import_activity",
                                      "same_uri_supplies_stream_and_display_name",
                                      "display_name_reaches_private_file_output_stream"],
                         "limitation": ("Static suspicion only. A malicious provider name, Activity "
                                        "execution, file creation and overwrite were not tested. "
                                        "Caller control of a concrete target path remains unverified.")})
    return findings
