"""Conservative evidence for exported Activities consuming content URIs.

The analyzer follows register flow within a method and through a bounded set
of APK method calls, from an Activity Intent URI through a provider name or
decoded URI path to ``FileOutputStream(File)``. It does not execute an Intent
or verify a file change.
"""

from collections import defaultdict


NS = "{http://schemas.android.com/apk/res/android}"
STREAM = "android.intent.extra.STREAM"
DISPLAY_NAME = "_display_name"
DATA_NAME = "_data"
MAX_METHOD_INSTRUCTIONS = 12000
MAX_STATES_PER_SOURCE = 20000
MAX_CALL_DEPTH = 9
MAX_INTERPROC_STATES = 12000
RUNNABLE_EXECUTORS = {
    "Ljava/util/concurrent/Executor;->execute(Ljava/lang/Runnable;)V",
    "Ljava/util/concurrent/ExecutorService;->execute(Ljava/lang/Runnable;)V",
    "Ljava/util/concurrent/ThreadPoolExecutor;->execute(Ljava/lang/Runnable;)V",
    "Landroid/os/Handler;->post(Ljava/lang/Runnable;)Z",
    "Landroid/app/Activity;->runOnUiThread(Ljava/lang/Runnable;)V",
}
ASYNC_TASK_EXECUTORS = {
    "Landroid/os/AsyncTask;->execute([Ljava/lang/Object;)Landroid/os/AsyncTask;",
    "Landroid/os/AsyncTask;->executeOnExecutor(Ljava/util/concurrent/Executor;[Ljava/lang/Object;)Landroid/os/AsyncTask;",
}
PATH_CHECK_CALLS = {
    "Ljava/io/File;->getCanonicalPath()Ljava/lang/String;",
    "Ljava/io/File;->getCanonicalFile()Ljava/io/File;",
    "Ljava/nio/file/Path;->normalize()Ljava/nio/file/Path;",
}


def _class_name(name, package):
    if name.startswith("."):
        return package + name
    if "." not in name:
        return package + "." + name
    return name


def _activities(manifest):
    app = manifest.find("application")
    if app is None or app.get(NS + "enabled") == "false":
        return []
    package = manifest.get("package", "")
    result = []
    for node in list(app.findall("activity")) + list(app.findall("activity-alias")):
        if node.get(NS + "enabled") == "false":
            continue
        exported = node.get(NS + "exported")
        if exported != "true" and not (exported is None and node.findall("intent-filter")):
            continue
        name = node.get(NS + "name", "")
        target = node.get(NS + "targetActivity", name)
        if not name or not target:
            continue
        actions = sorted({action.get(NS + "name") for filt in node.findall("intent-filter")
                          for action in filt.findall("action") if action.get(NS + "name")})
        result.append({
            "component": _class_name(name, package),
            "target": "L" + _class_name(target, package).replace(".", "/") + ";",
            "actions": actions,
            "permission": node.get(NS + "permission") or app.get(NS + "permission"),
        })
    return result


def _reference(instruction):
    for operand in reversed(instruction.get_operands() or ()):
        if len(operand) > 2 and isinstance(operand[2], str):
            return operand[2].replace(" ", "")
    return ""


def _registers(instruction):
    return [operand[1] for operand in instruction.get_operands() or () if operand[0] == 0]


def _has_wide_parameter(reference):
    """Wide call words need typed register mapping, which this evaluator lacks."""
    if "(" not in reference or ")" not in reference:
        return True
    parameters = reference.split("(", 1)[1].split(")", 1)[0]
    index = 0
    while index < len(parameters):
        char = parameters[index]
        if char == "[":
            while index < len(parameters) and parameters[index] == "[":
                index += 1
            if index >= len(parameters):
                return True
            char = parameters[index]
            if char == "L":
                end = parameters.find(";", index)
                if end < 0:
                    return True
                index = end + 1
            else:
                index += 1
            continue
        if char in "JD":
            return True
        if char == "L":
            end = parameters.find(";", index)
            if end < 0:
                return True
            index = end + 1
        else:
            index += 1
    return False


def _parameter_types(reference):
    if "(" not in reference or ")" not in reference:
        return ()
    parameters = reference.split("(", 1)[1].split(")", 1)[0]
    result, index = [], 0
    while index < len(parameters):
        start = index
        while index < len(parameters) and parameters[index] == "[":
            index += 1
        if index >= len(parameters):
            return ()
        if parameters[index] == "L":
            end = parameters.find(";", index)
            if end < 0:
                return ()
            index = end + 1
        else:
            index += 1
        result.append(parameters[start:index])
    return tuple(result)


def _writes_first(instruction):
    name = instruction.get_name()
    return name.startswith(("const", "move", "new-instance", "new-array", "iget", "sget", "aget",
                            "array-length", "instance-of", "cmp", "neg", "not", "int-to", "long-to",
                            "float-to", "double-to", "add-", "sub-", "mul-", "div-", "rem-",
                            "and-", "or-", "xor-", "shl-", "shr-", "ushr-", "check-cast"))


def _prior_string(instructions, index, register):
    """Only accept a local, unambiguous constant reaching this register."""
    for prior in range(index - 1, max(-1, index - 12), -1):
        _, instruction = instructions[prior]
        regs = _registers(instruction)
        if regs and regs[0] == register and _writes_first(instruction):
            if instruction.get_name().startswith("const-string"):
                return _reference(instruction) if _straight_line(instructions, prior, index) else None
            return None
    return None


def _straight_line(instructions, definition, use):
    """Reject a local definition if another control-flow path can enter its use."""
    start, end = instructions[definition][0], instructions[use][0]
    for index, (offset, instruction) in enumerate(instructions):
        name = instruction.get_name()
        if definition < index < use and name.startswith(("if-", "goto", "return", "throw", "packed-switch", "sparse-switch")):
            return False
        if name.startswith(("if-", "goto")):
            target = offset + instruction.get_ref_off() * 2
            if start < target <= end:
                return False
    return True


def _intent_receiver(instructions, index, register):
    """Require this Intent to be returned by the Activity's own getIntent()."""
    for prior in range(index - 1, max(-1, index - 24), -1):
        _, instruction = instructions[prior]
        regs = _registers(instruction)
        if not regs or regs[0] != register or not _writes_first(instruction):
            continue
        if instruction.get_name() != "move-result-object" or prior == 0:
            return False
        call = instructions[prior - 1][1]
        return (call.get_name().startswith("invoke-")
                and _reference(call).endswith("->getIntent()Landroid/content/Intent;")
                and _straight_line(instructions, prior, index))
    return False


def _source_calls(instructions):
    for index, (offset, instruction) in enumerate(instructions[:-1]):
        if not instruction.get_name().startswith("invoke-"):
            continue
        reference, regs = _reference(instruction), _registers(instruction)
        if not regs or not instructions[index + 1][1].get_name().startswith("move-result"):
            continue
        if reference.startswith("Landroid/content/Intent;->getParcelableExtra(") and len(regs) > 1:
            if _prior_string(instructions, index, regs[1]) != STREAM:
                continue
            kind = "extra_stream"
        elif reference == "Landroid/content/Intent;->getData()Landroid/net/Uri;":
            kind = "intent_data"
        else:
            continue
        receiver_proven = _intent_receiver(instructions, index, regs[0])
        yield index + 1, {"kind": kind, "offset": offset,
                          "receiver_proven": receiver_proven}


def _branch_targets(instructions, index):
    offset, instruction = instructions[index]
    name = instruction.get_name()
    target = offset + instruction.get_ref_off() * 2 if name.startswith(("if-", "goto")) else None
    next_offset = instructions[index + 1][0] if index + 1 < len(instructions) else None
    if name.startswith("goto"):
        return [target]
    if name.startswith("if-"):
        return [next_offset, target]
    if name.startswith(("return", "throw")):
        return []
    if name in ("packed-switch", "sparse-switch"):
        return []
    return [next_offset] if next_offset is not None else []


def _step(offset, instruction, registers, pending, source):
    """Transfer only the Android APIs needed for this specific evidence path."""
    regs = _registers(instruction)
    name = instruction.get_name()
    ref = _reference(instruction)
    state = dict(registers)
    output = None
    finding = None
    if name.startswith("const-string") and regs:
        state[regs[0]] = ("const", ref)
    elif name.startswith("const") and regs:
        state.pop(regs[0], None)
    elif name.startswith("move-result") and regs:
        if pending is None:
            state.pop(regs[0], None)
        else:
            state[regs[0]] = pending
    elif name.startswith("move") and regs:
        if len(regs) >= 2 and regs[1] in state:
            state[regs[0]] = state[regs[1]]
        else:
            state.pop(regs[0], None)
    elif _writes_first(instruction) and not name.startswith("check-cast") and regs:
        state.pop(regs[0], None)
    elif name.startswith("invoke-"):
        values = [state.get(reg) for reg in regs]
        if ref.startswith("Landroid/content/ContentResolver;->query(") and len(values) > 1 and values[1] == source:
            output = ("cursor", source[1], offset)
        elif ref.startswith("Landroid/database/Cursor;->getColumnIndex(") and len(values) > 1:
            if values[0] is not None and values[0][0] == "cursor" and values[0][1] == source[1] and values[1] == ("const", DISPLAY_NAME):
                output = ("column", values[0], offset)
        elif ref.startswith("Landroid/database/Cursor;->getString(") and len(values) > 1:
            if values[1] is not None and values[1][0] == "column" and values[1][1] == values[0]:
                output = ("display_name", values[1], offset)
        elif ref in ("Ljava/lang/String;->toString()Ljava/lang/String;",
                     "Ljava/lang/String;->trim()Ljava/lang/String;") and values:
            if values[0] is not None and values[0][0] == "display_name":
                output = values[0]
        elif ref == "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V" and len(values) >= 3:
            if values[2] is not None and values[2][0] == "display_name":
                state[regs[0]] = ("file", values[2], offset)
        elif ref == "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V" and len(values) >= 2:
            if values[1] is not None and values[1][0] == "file":
                finding = values[1]
    return state, output, finding


def _trace_source(instructions, source_index):
    offsets = {offset: index for index, (offset, _) in enumerate(instructions)}
    source_offset, source_instruction = instructions[source_index]
    result_regs = _registers(source_instruction)
    if not result_regs:
        return None, "source_result_missing"
    source = ("uri", source_offset)
    todo = [(source_index + 1, {result_regs[0]: source}, None)]
    seen = set()
    while todo and len(seen) < MAX_STATES_PER_SOURCE:
        index, state, pending = todo.pop()
        if index >= len(instructions):
            continue
        offset, instruction = instructions[index]
        identity = (index, tuple(sorted(state.items())), pending)
        if identity in seen:
            continue
        seen.add(identity)
        if instruction.get_name() in ("packed-switch", "sparse-switch"):
            continue
        new_state, new_pending, finding = _step(offset, instruction, state, pending, source)
        if finding:
            name = finding[1]
            column = name[1]
            cursor = column[1]
            return {"query": cursor[2], "display_name_column": column[2],
                    "cursor_get_string": name[2], "file_constructor": finding[2],
                    "file_output_stream": offset}, None
        for next_offset in _branch_targets(instructions, index):
            if next_offset in offsets:
                todo.append((offsets[next_offset], new_state, new_pending))
    return None, "state_limit" if len(seen) >= MAX_STATES_PER_SOURCE else "connection_not_proven"


def collect_consumer_file_flows(manifest, dex_files):
    """Return serializable static evidence; never infer a completed exploit.

    ``dex_files`` is an iterable of ``(dex_name, androguard DEX)`` pairs.
    Connected evidence may span one method or a bounded APK call chain;
    ``partial`` means the observed calls did not prove the complete path.
    """
    dex_files = list(dex_files)
    activities = _activities(manifest)
    by_class = defaultdict(list)
    for activity in activities:
        by_class[activity["target"]].append(activity)
    records = []
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            matches = by_class.get(cls.get_name(), ())
            if not matches:
                continue
            for method in cls.get_methods():
                try:
                    instructions = list(method.get_instructions_idx())
                except (AttributeError, ValueError):
                    continue
                if not instructions or len(instructions) > MAX_METHOD_INSTRUCTIONS:
                    continue
                for source_index, source_detail in _source_calls(instructions):
                    steps, reason = _trace_source(instructions, source_index)
                    for activity in matches:
                        # An Activity with a declared permission is a useful
                        # code observation, but not an unprotected finding.
                        connected = steps is not None and source_detail["receiver_proven"]
                        if activity["permission"]:
                            connected = False
                            reason = "activity_permission_declared"
                        evidence = {
                            "component": activity["component"],
                            "target_activity": cls.get_name(),
                            "dex_file": dex_name,
                            "method": method.get_name(),
                            "method_descriptor": method.get_descriptor(),
                            "actions": activity["actions"],
                            "source": {"kind": source_detail["kind"], "offset": source_detail["offset"],
                                       "receiver_proven": source_detail["receiver_proven"]},
                            "dataflow_steps": steps,
                            "sink": {"api": "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V",
                                     "offset": steps["file_output_stream"]} if steps is not None else None,
                            "connection": "connected" if connected else "partial",
                            "finding_status": "suspected" if connected else "not_evaluated",
                            "name_source_kind": "display_name" if connected else None,
                            "potential_effect": ("path_escape_if_display_name_contains_traversal"
                                                 if connected else None),
                            "evidence_scope": "intra_method_register_flow",
                            "reason": None if connected else reason or "intent_receiver_not_proven",
                            "limitations": ["dynamic_file_change_not_verified", "base_directory_not_verified",
                                            "file_content_copy_not_verified", "content_uri_runtime_not_verified",
                                            "branch_conditions_not_proven",
                                            "existing_file_overwrite_not_verified"],
                        }
                        records.append(evidence)
    connected = {(item["component"], item["method"], item["name_source_kind"]) for item in records
                 if item["connection"] == "connected"}
    priority = {"display_name": 0, "data_name": 1, "decoded_uri_path": 2,
                "uri_segment": 3}
    interprocedural = sorted(_collect_interprocedural(activities, dex_files),
                             key=lambda item: (item["component"], item["method"],
                                               priority.get(item["name_source_kind"], 9),
                                               item["dataflow_steps"]["file_constructor"]["offset"]
                                               if item["dataflow_steps"] else -1))
    for item in interprocedural:
        if item["connection"] == "partial":
            if not any(existing["component"] == item["component"]
                       and existing["method"] == item["method"]
                       and existing["source"]["offset"] == item["source"]["offset"]
                       for existing in records):
                records.append(item)
            continue
        key = (item["component"], item["method"], item["name_source_kind"])
        if key in connected:
            continue
        records.append(item)
        connected.add(key)
    return records


def _location(info, offset):
    return {"dex_file": info["dex_file"], "class_name": info["class_name"],
            "method_name": info["name"], "method_descriptor": info["descriptor"], "offset": offset}


def _token_kind(value):
    return value[0] if isinstance(value, tuple) and value else None


def _name_in(value):
    kind = _token_kind(value)
    if kind in ("display_name", "data_name", "uri_segment", "decoded_uri_path"):
        return value
    if kind in ("file", "path_string", "builder"):
        return value[1]
    return None


def _name_origin(name):
    """Return the exact URI and source steps for a tainted file name."""
    kind = _token_kind(name)
    if kind in ("display_name", "data_name"):
        column, cursor = name[1], name[1][1]
        return cursor[1], {"query": cursor[2], "display_name_column" if kind == "display_name"
                           else "data_column": column[2], "cursor_get_string": name[2]}
    if kind == "uri_segment":
        return name[1], {"uri_path_source": name[2]}
    if kind == "decoded_uri_path" and _token_kind(name[1]) == "encoded_uri_path":
        return name[1][1], {"uri_path_source": name[1][2], "uri_decode": name[2]}
    return None


def _fields(value):
    return (dict(value[2]) if _token_kind(value) in ("object", "activity")
            and len(value) > 2 else {})


def _replace_alias(value, old, updated):
    if value == old:
        return updated
    if _token_kind(value) not in ("object", "activity") or len(value) <= 2:
        return value
    fields = _fields(value)
    replacement = {field: _replace_alias(item, old, updated)
                   for field, item in fields.items()}
    if replacement == fields:
        return value
    return value[:2] + (tuple(sorted(replacement.items())),) + value[3:]


def _object_tainted(value):
    if _token_kind(value) != "object":
        return False
    return any(_token_kind(field) in ("uri", "uri_string", "cursor", "column", "data_column",
                                      "display_name", "data_name", "uri_segment",
                                      "decoded_uri_path", "file", "path_string",
                                      "stream") or _object_tainted(field)
               for field in _fields(value).values())


def _object_captures_external_input(value):
    return _object_tainted(value) or (_token_kind(value) == "object" and any(
        _token_kind(field) == "intent" or _object_captures_external_input(field)
        for field in _fields(value).values() if _token_kind(field) == "object" or
        _token_kind(field) == "intent"))


def _signature(info):
    return info["class_name"] + "->" + info["name"] + info["descriptor"]


def _freeze(value):
    if isinstance(value, dict):
        return tuple(sorted((key, _freeze(item)) for key, item in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


class _Interprocedural:
    """Bounded path-sensitive call evaluator for URI/name/file evidence."""

    def __init__(self, dex_files):
        self.methods = {}
        self.parents = {}
        for dex_name, dex in dex_files:
            for cls in dex.get_classes():
                self.parents[cls.get_name()] = (cls.get_superclassname()
                                                if hasattr(cls, "get_superclassname") else None)
                for method in cls.get_methods():
                    try:
                        code = method.get_code()
                        if code is None:
                            continue
                        instructions = list(method.get_instructions_idx())
                        if not instructions or len(instructions) > MAX_METHOD_INSTRUCTIONS:
                            continue
                        info = {"dex_file": dex_name, "class_name": cls.get_name(),
                                "name": method.get_name(),
                                "descriptor": method.get_descriptor().replace(" ", ""),
                                "instructions": instructions,
                                "registers": code.get_registers_size(),
                                "inputs": code.get_ins_size()}
                        self.methods[_signature(info)] = info
                    except (AttributeError, ValueError):
                        continue
        self.constructible = {info["class_name"] for info in self.methods.values()
                              if info["name"] == "<init>"}
        self.findings = []
        self.callback_invocations = []
        self.states = 0
        self.max_depth = MAX_CALL_DEPTH
        self.max_states = MAX_INTERPROC_STATES

    def _is_async_task(self, class_name):
        seen = set()
        while class_name and class_name not in seen:
            if class_name == "Landroid/os/AsyncTask;":
                return True
            seen.add(class_name)
            class_name = self.parents.get(class_name)
        return False

    def _entry_method(self, class_name, name):
        seen = set()
        while class_name and class_name not in seen:
            seen.add(class_name)
            signature = class_name + "->" + name + (
                "(Landroid/os/Bundle;)V" if name == "onCreate" else
                "(Landroid/content/Intent;)V")
            if signature in self.methods:
                return self.methods[signature]
            class_name = self.parents.get(class_name)
        return None

    def _eval(self, info, initial, depth, call_chain, active):
        if depth > self.max_depth or _signature(info) in active:
            return [None]
        instructions = info["instructions"]
        offsets = {offset: index for index, (offset, _) in enumerate(instructions)}
        todo = [(0, dict(initial), None)]
        seen = set()
        returned = []
        active = active | {_signature(info)}
        while todo and self.states < self.max_states:
            index, state, pending = todo.pop()
            if index >= len(instructions):
                continue
            offset, instruction = instructions[index]
            identity = (index, _freeze(state), _freeze(pending))
            if identity in seen:
                continue
            seen.add(identity)
            self.states += 1
            name, regs = instruction.get_name(), _registers(instruction)
            if name in ("packed-switch", "sparse-switch"):
                continue
            if name.startswith("return"):
                returned.append(state.get(regs[0]) if regs else None)
                continue
            if name.startswith("throw"):
                continue
            variants = self._transfer(info, offset, instruction, state, pending,
                                      depth, call_chain, active)
            for next_offset in _branch_targets(instructions, index):
                if next_offset not in offsets:
                    continue
                for next_state, next_pending in variants:
                    todo.append((offsets[next_offset], next_state, next_pending))
        return returned or [None]

    def _captured_object(self, callee, values):
        """Bind captured constructor arguments to the object's exact fields."""
        if len(values) != callee["inputs"]:
            return None
        if any(instruction.get_name().startswith(("if-", "goto", "packed-switch", "sparse-switch"))
               for _, instruction in callee["instructions"]):
            return None
        start = callee["registers"] - callee["inputs"]
        fields = {}
        for _, instruction in callee["instructions"]:
            if instruction.get_name() != "iput-object":
                continue
            operands = instruction.get_operands() or ()
            regs = _registers(instruction)
            if len(regs) < 2 or regs[1] != start:
                continue
            position = regs[0] - start
            if position < 0 or position >= len(values):
                continue
            if any(_registers(previous)[:1] == [regs[0]] and _writes_first(previous)
                   for _, previous in callee["instructions"]
                   if previous is not instruction):
                continue
            field = _reference(instruction)
            if field and values[position] is not None:
                fields[field] = values[position]
        return ("object", callee["class_name"], tuple(sorted(fields.items())))

    def _schedules_argument(self, callee, position):
        """Accept wrappers only when they pass the same argument to a known executor."""
        return self._reaches_executor(callee, position, RUNNABLE_EXECUTORS, -1)

    def _schedules_async_task(self, callee, position):
        """Accept an AsyncTask wrapper only when it executes the same receiver."""
        return self._reaches_executor(callee, position, ASYNC_TASK_EXECUTORS, 0)

    @staticmethod
    def _reaches_executor(callee, position, references, register_index):
        if callee is None or position >= callee["inputs"]:
            return False
        parameter = callee["registers"] - callee["inputs"] + position
        instructions = callee["instructions"]
        offsets = {offset: index for index, (offset, _) in enumerate(instructions)}
        todo, seen = [0], set()
        while todo:
            index = todo.pop()
            if index in seen:
                continue
            seen.add(index)
            _, instruction = instructions[index]
            name = instruction.get_name()
            regs = _registers(instruction)
            if regs[:1] == [parameter] and _writes_first(instruction):
                continue
            if name.startswith("invoke-") and _reference(instruction) in references:
                if regs and regs[register_index] == parameter:
                    return True
            todo.extend(offsets[target] for target in _branch_targets(instructions, index)
                        if target in offsets)
        return False

    def _transfer(self, info, offset, instruction, state, pending, depth, chain, active):
        name, regs, ref = instruction.get_name(), _registers(instruction), _reference(instruction)
        values = [state.get(reg) for reg in regs]
        new = dict(state)
        output = None
        safe_replacement = False
        here = _location(info, offset)
        if name.startswith("const-string") and regs:
            new[regs[0]] = ("const", ref)
        elif name == "const-class" and regs:
            new[regs[0]] = ("class", ref)
        elif name.startswith("const") and regs:
            operands = instruction.get_operands() or ()
            value = next((x[1] for x in operands[1:] if len(x) == 2 and isinstance(x[1], int)), None)
            new[regs[0]] = ("number", value) if value is not None else ("number", 0)
        elif name.startswith("move-result") and regs:
            if pending is None:
                new.pop(regs[0], None)
            else:
                new[regs[0]] = pending
        elif name.startswith("move") and regs:
            if len(regs) > 1 and values[1] is not None:
                new[regs[0]] = values[1]
            else:
                new.pop(regs[0], None)
        elif name == "new-instance" and regs:
            if ref in ("Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;"):
                new[regs[0]] = ("builder", None)
            elif ref == "Landroid/content/Intent;":
                new[regs[0]] = ("new_intent", None, None)
            elif ref in self.constructible:
                new[regs[0]] = ("object", ref, ())
            else:
                new.pop(regs[0], None)
        elif name.startswith("iget-object") and regs:
            field = _reference(instruction)
            value = _fields(values[1]).get(field) if len(values) > 1 else None
            if value is not None:
                new[regs[0]] = value
            else:
                new.pop(regs[0], None)
        elif name == "iput-object" and len(values) > 1:
            owner, field = values[1], _reference(instruction)
            if _token_kind(owner) in ("object", "activity") and field:
                fields = _fields(owner)
                if values[0] is None:
                    fields.pop(field, None)
                else:
                    fields[field] = values[0]
                updated = owner[:2] + (tuple(sorted(fields.items())),) + owner[3:]
                for alias, token in list(new.items()):
                    if token == owner:
                        new[alias] = updated
        elif name == "filled-new-array":
            if all(_token_kind(value) == "const" for value in values):
                output = ("projection", tuple(value[1] for value in values), here)
        elif _writes_first(instruction) and not name.startswith("check-cast") and regs:
            new.pop(regs[0], None)
        elif name.startswith("invoke-"):
            if ref.endswith("->getIntent()Landroid/content/Intent;") and values and _token_kind(values[0]) == "activity":
                output = (("forwarded_intent", values[0][1], values[0][3])
                          if len(values[0]) > 3 and _token_kind(values[0][3]) == "uri"
                          else ("intent", values[0][1] or here))
            elif ref == "Landroid/content/Intent;->getData()Landroid/net/Uri;" and values and _token_kind(values[0]) == "intent":
                output = ("uri", values[0][1], here, "intent_data")
            elif ref == "Landroid/content/Intent;->getData()Landroid/net/Uri;" and values and _token_kind(values[0]) == "forwarded_intent":
                output = values[0][2]
            elif (ref == "Landroid/content/Intent;-><init>(Landroid/content/Context;Ljava/lang/Class;)V"
                  and len(values) >= 3 and _token_kind(values[0]) == "new_intent"
                  and _token_kind(values[2]) == "class"):
                intent = ("explicit_intent", values[2][1], None)
                new = {register: _replace_alias(token, values[0], intent)
                       for register, token in new.items()}
            elif (ref == "Landroid/content/Intent;->setData(Landroid/net/Uri;)Landroid/content/Intent;"
                  and len(values) >= 2 and _token_kind(values[0]) == "explicit_intent"
                  and _token_kind(values[1]) == "uri"):
                intent = ("explicit_intent", values[0][1], values[1])
                new = {register: _replace_alias(token, values[0], intent)
                       for register, token in new.items()}
                output = intent
            elif ref.startswith("Landroid/content/Intent;->getParcelableExtra(") and len(values) > 1:
                if _token_kind(values[0]) == "intent" and values[1] == ("const", STREAM):
                    output = ("uri", values[0][1], here, "extra_stream")
            elif ref == "Landroid/content/Intent;->getExtras()Landroid/os/Bundle;" and values and _token_kind(values[0]) == "intent":
                output = ("extras", values[0])
            elif ref.startswith("Landroid/os/BaseBundle;->get(") and len(values) > 1:
                if _token_kind(values[0]) == "extras" and values[1] == ("const", STREAM):
                    output = ("uri", values[0][1][1], here, "extra_stream")
            elif ref.startswith("Landroid/os/Bundle;->get(") and len(values) > 1:
                if _token_kind(values[0]) == "extras" and values[1] == ("const", STREAM):
                    output = ("uri", values[0][1][1], here, "extra_stream")
            elif (ref == "Lkotlin/jvm/functions/Function1;->invoke(Ljava/lang/Object;)Ljava/lang/Object;"
                  and len(values) == 2 and _token_kind(values[0]) == "callback"
                  and _token_kind(values[1]) == "uri"):
                self.callback_invocations.append((values[0][1], values[1], here))
            elif ref == "Landroid/net/Uri;->getLastPathSegment()Ljava/lang/String;" and values:
                if _token_kind(values[0]) == "uri":
                    output = ("uri_segment", values[0], here)
            elif ref == "Landroid/net/Uri;->toString()Ljava/lang/String;" and values:
                if _token_kind(values[0]) == "uri":
                    output = ("uri_string", values[0], here)
            elif ref == "Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;" and values:
                if _token_kind(values[0]) == "uri_string":
                    output = values[0][1]
            elif ref == "Landroid/net/Uri;->getEncodedPath()Ljava/lang/String;" and values:
                if _token_kind(values[0]) == "uri":
                    output = ("encoded_uri_path", values[0], here)
            elif ref == "Landroid/net/Uri;->decode(Ljava/lang/String;)Ljava/lang/String;" and values:
                if _token_kind(values[0]) == "encoded_uri_path":
                    output = ("decoded_uri_path", values[0], here)
            elif ref.startswith("Landroid/content/ContentResolver;->query(") and len(values) > 1:
                if _token_kind(values[1]) == "uri":
                    projection = values[2] if len(values) > 2 and _token_kind(values[2]) == "projection" else None
                    output = ("cursor", values[1], here, projection)
            elif (ref.startswith("Landroid/database/Cursor;->getColumnIndex(") or
                  ref.startswith("Landroid/database/Cursor;->getColumnIndexOrThrow(")) and len(values) > 1:
                if _token_kind(values[0]) == "cursor" and values[1] in (("const", DISPLAY_NAME),
                                                                            ("const", DATA_NAME)):
                    output = ("column" if values[1][1] == DISPLAY_NAME else "data_column",
                              values[0], here)
            elif ref.startswith("Landroid/database/Cursor;->getString(") and len(values) > 1:
                if _token_kind(values[1]) in ("column", "data_column") and values[1][1] == values[0]:
                    output = ("display_name" if values[1][0] == "column" else "data_name",
                              values[1], here)
                elif (_token_kind(values[0]) == "cursor" and _token_kind(values[1]) == "number"
                      and values[0][3] is not None and isinstance(values[1][1], int)
                      and 0 <= values[1][1] < len(values[0][3][1])
                      and values[0][3][1][values[1][1]] in (DISPLAY_NAME, DATA_NAME)):
                    is_display = values[0][3][1][values[1][1]] == DISPLAY_NAME
                    output = ("display_name" if is_display else "data_name",
                              ("column" if is_display else "data_column",
                               values[0], values[0][3][2]), here)
            elif ref in ("Ljava/lang/String;->toString()Ljava/lang/String;",
                         "Ljava/lang/String;->trim()Ljava/lang/String;") and values:
                if _name_in(values[0]) is not None:
                    output = values[0]
            elif (name.startswith("invoke-static") and ref.startswith("Lkotlin/text/")
                  and len(values) == 3 and _name_in(values[0]) is not None
                  and _parameter_types(ref) in (("Ljava/lang/String;", "C", "C"),
                                                ("Ljava/lang/String;", "Ljava/lang/String;",
                                                 "Ljava/lang/String;"))):
                old = values[1]
                if (_token_kind(old) == "number" and old[1] not in (46, 47, 92)
                        or _token_kind(old) == "const" and not any(
                            char in old[1] for char in ".\\/")):
                    output = values[0]
                    safe_replacement = True
            elif ref.startswith(("Ljava/lang/StringBuilder;->append(", "Ljava/lang/StringBuffer;->append(")) and len(values) > 1:
                if _token_kind(values[0]) == "builder":
                    token = ("builder", values[0][1] or _name_in(values[1]))
                    new[regs[0]] = token
                    output = token
            elif ref.startswith(("Ljava/lang/StringBuilder;->toString()", "Ljava/lang/StringBuffer;->toString()")) and values:
                if _token_kind(values[0]) == "builder" and values[0][1] is not None:
                    output = ("path_string", values[0][1], here)
            elif ref == "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V" and len(values) >= 3:
                if _name_in(values[2]) is not None:
                    new[regs[0]] = ("file", _name_in(values[2]), here)
            elif ref == "Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V" and len(values) >= 3:
                if _name_in(values[2]) is not None:
                    new[regs[0]] = ("file", _name_in(values[2]), here)
            elif ref == "Ljava/io/File;-><init>(Ljava/lang/String;)V" and len(values) >= 2:
                if _name_in(values[1]) is not None:
                    new[regs[0]] = ("file", _name_in(values[1]), here)
            elif ref == "Ljava/io/File;->getAbsolutePath()Ljava/lang/String;" and values:
                if _token_kind(values[0]) == "file":
                    output = ("path_string", values[0][1], here)
            elif ref == "Ljava/io/File;->getPath()Ljava/lang/String;" and values:
                if _token_kind(values[0]) == "file":
                    output = ("path_string", values[0][1], here)
            elif ref == "Ljava/io/File;->getName()Ljava/lang/String;" and values:
                if _token_kind(values[0]) == "file":
                    # Basename extraction removes path separators; do not
                    # promote this branch to a path escape finding.
                    output = ("basename", values[0][1], here)
            elif ref == "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V" and len(values) >= 2:
                if _token_kind(values[1]) == "file":
                    origin = _name_origin(values[1][1])
                    stream = next((value for value in new.values()
                                   if _token_kind(value) == "stream" and origin is not None
                                   and value[1] == origin[0]), None)
                    path_name = values[1][1][0] in ("uri_segment", "decoded_uri_path")
                    if not path_name or stream is not None:
                        self.findings.append((values[1], here, list(chain),
                                              stream[2] if stream is not None else None))
            elif ref.startswith("Landroid/content/ContentResolver;->openInputStream(") and len(values) > 1:
                if _token_kind(values[1]) == "uri":
                    output = ("stream", values[1], here)
            if values and _name_in(values[0]) is not None and (
                    ref in PATH_CHECK_CALLS or ref.startswith((
                        "Ljava/lang/String;->startsWith(",
                        "Ljava/lang/String;->contains(",
                        "Ljava/lang/String;->matches("))):
                # A constraint check can reject traversal. Without modeling
                # its predicate, do not carry this path into a finding.
                guarded = _name_in(values[0])
                for register, token in list(new.items()):
                    if _name_in(token) == guarded:
                        new.pop(register, None)
            if (ref.endswith("->startActivity(Landroid/content/Intent;)V")
                    and len(values) >= 2 and _token_kind(values[0]) == "activity"
                    and _token_kind(values[1]) == "explicit_intent"
                    and _token_kind(values[1][2]) == "uri"):
                destination = self._entry_method(values[1][1], "onCreate")
                if destination is not None:
                    first = destination["registers"] - destination["inputs"]
                    forwarded = ("activity", values[0][1], (), values[1][2])
                    self._eval(destination, {first: forwarded}, depth + 1,
                               chain + [here], active)
            callee = self.methods.get(ref)
            if (callee is not None and not _has_wide_parameter(ref)
                    and ref.split("->", 1)[1].startswith("<init>(") and values):
                if _token_kind(values[0]) == "object" and values[0][1] == callee["class_name"]:
                    captured = self._captured_object(callee, values)
                    if captured is not None:
                        for alias, token in list(new.items()):
                            if token == values[0]:
                                new[alias] = captured
            scheduled_position = len(values) - 1 if ref in RUNNABLE_EXECUTORS else None
            if (scheduled_position is None and callee is not None and len(regs) == callee["inputs"]
                    and not _has_wide_parameter(ref)):
                scheduled_position = next((position for position, value in enumerate(values)
                                           if _object_tainted(value)
                                           and self._schedules_argument(callee, position)), None)
            if scheduled_position is not None and values:
                runnable = values[scheduled_position]
                if _object_tainted(runnable):
                    run = self.methods.get(runnable[1] + "->run()V")
                    if run is not None:
                        first = run["registers"] - run["inputs"]
                        self._eval(run, {first: runnable}, depth + 1, chain + [here], active)
            if (callee is not None and len(regs) == callee["inputs"] and values
                    and _object_tainted(values[0])
                    and self._is_async_task(values[0][1])
                    and self._schedules_async_task(callee, 0)):
                task = self.methods.get(values[0][1] +
                                        "->doInBackground([Ljava/lang/Object;)Ljava/lang/Object;")
                if task is not None:
                    first = task["registers"] - task["inputs"]
                    self._eval(task, {first: values[0]}, depth + 1,
                               chain + [here], active)
            coroutine_parameters = _parameter_types(ref)
            if (name.startswith("invoke-static") and ref.startswith("Lkotlinx/coroutines/")
                    and len(coroutine_parameters) == 5
                    and coroutine_parameters[0].startswith("Lkotlinx/coroutines/")
                    and coroutine_parameters[3:] ==
                        ("Lkotlin/jvm/functions/Function2;", "I")
                    and len(values) == 5 and _object_captures_external_input(values[3])):
                coroutine = self.methods.get(values[3][1] +
                                             "->invokeSuspend(Ljava/lang/Object;)Ljava/lang/Object;")
                if coroutine is not None:
                    first = coroutine["registers"] - coroutine["inputs"]
                    self._eval(coroutine, {first: values[3]}, depth + 1,
                               chain + [here], active)
            if (callee is not None and not safe_replacement and len(regs) == callee["inputs"]
                    and not _has_wide_parameter(ref) and any(_token_kind(v) in
                    ("activity", "intent", "uri", "uri_string", "cursor", "column", "data_column",
                     "display_name", "data_name", "uri_segment", "decoded_uri_path",
                     "file", "path_string", "stream")
                    or _object_tainted(v)
                    or _name_in(v) is not None for v in values)):
                start = callee["registers"] - callee["inputs"]
                parameters = {start + i: (("activity", here) + v[2:] if depth == 0 and
                              _token_kind(v) == "activity" and v[1] is None else v)
                              for i, v in enumerate(values) if v is not None}
                returns = self._eval(callee, parameters, depth + 1,
                                     chain + [here], active)
                return [(new, value) for value in returns]
        return [(new, output)]


def _collect_interprocedural(activities, dex_files):
    analyzer = _Interprocedural(dex_files)
    result = []
    lifecycle = defaultdict(list)
    for info in analyzer.methods.values():
        if info["name"] in ("onCreate", "onNewIntent"):
            lifecycle[(info["class_name"], info["name"])].append(info)
    for activity in activities:
        entries = []
        for method_name in ("onCreate", "onNewIntent"):
            owner, seen = activity["target"], set()
            while owner and owner not in seen:
                seen.add(owner)
                matching = lifecycle.get((owner, method_name), ())
                if matching:
                    entries.extend(matching)
                    break
                owner = analyzer.parents.get(owner)
        for info in entries:
            start = info["registers"] - info["inputs"]
            initial = {start: ("activity", None)}
            if info["name"] == "onNewIntent":
                initial[start + 1] = ("intent", _location(info, 0))
            analyzer.findings = []
            analyzer.states = 0
            analyzer._eval(info, initial, 0, [], frozenset())
            before = len(result)
            for file_token, sink, chain, stream in analyzer.findings:
                name_token = file_token[1]
                origin = _name_origin(name_token)
                if origin is None:
                    continue
                uri, source_steps = origin
                root_source = uri[1]
                if activity["permission"]:
                    continue
                if root_source["class_name"] != info["class_name"] or root_source["method_name"] != info["name"]:
                    continue
                effect = ("path_escape_if_decoded_uri_path_contains_traversal"
                          if name_token[0] in ("uri_segment", "decoded_uri_path")
                          else "path_escape_if_provider_data_contains_traversal"
                          if name_token[0] == "data_name" else
                          "path_escape_if_display_name_contains_traversal")
                result.append({
                    "component": activity["component"],
                    "target_activity": activity["target"],
                    "entry_method_class": info["class_name"],
                    "dex_file": info["dex_file"], "method": info["name"],
                    "method_descriptor": info["descriptor"],
                    "actions": activity["actions"],
                    "source": {"kind": uri[3], "offset": root_source["offset"],
                               "receiver_proven": True,
                               "code_location": uri[2]},
                    "dataflow_steps": {**source_steps,
                                       **({"input_stream": stream} if stream is not None else {}),
                                       "file_constructor": file_token[2],
                                       "file_output_stream": sink,
                                       "call_chain": chain},
                    "sink": {"api": "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V",
                             "offset": sink["offset"], "code_location": sink},
                    "connection": "connected", "finding_status": "suspected",
                    "potential_effect": effect,
                    "name_source_kind": name_token[0],
                    "evidence_scope": "bounded_interprocedural_register_flow",
                    "reason": None,
                    "limitations": ["dynamic_file_change_not_verified", "base_directory_not_verified",
                                    "file_content_copy_not_verified", "branch_conditions_not_proven",
                                    "existing_file_overwrite_not_verified"],
                })
            if len(result) == before:
                source = next((detail for _, detail in _source_calls(info["instructions"])
                               if detail["receiver_proven"]), None)
                if source is not None:
                    result.append({
                        "component": activity["component"],
                        "target_activity": activity["target"],
                        "entry_method_class": info["class_name"],
                        "dex_file": info["dex_file"], "method": info["name"],
                        "method_descriptor": info["descriptor"],
                        "actions": activity["actions"],
                        "source": {"kind": source["kind"], "offset": source["offset"],
                                   "receiver_proven": True,
                                   "code_location": _location(info, source["offset"])},
                        "dataflow_steps": None, "sink": None,
                        "connection": "partial", "finding_status": "not_evaluated",
                        "name_source_kind": None, "potential_effect": None,
                        "evidence_scope": "inherited_lifecycle_source_only",
                        "reason": "external_uri_to_file_sink_not_proven",
                        "limitations": ["cross_activity_dispatch_not_proven",
                                        "file_write_not_connected"],
                    })
    result.extend(_collect_registered_intent_callbacks(activities, analyzer))
    result.extend(_collect_callback_navigation_flows(activities, analyzer))
    return result


def _registered_new_intent_callbacks(analyzer):
    """Find callbacks placed in an ON_NEW_INTENT event listener map."""
    for info in analyzer.methods.values():
        instructions = info["instructions"]
        for index, (offset, instruction) in enumerate(instructions):
            event_field = _reference(instruction)
            if not ("->ON_NEW_INTENT" in event_field and
                    instruction.get_name().startswith("sget")):
                continue
            window_end = min(index + 19, len(instructions))

            def event_register(register, before):
                for prior in range(before - 1, index - 1, -1):
                    prior_instruction = instructions[prior][1]
                    if (_registers(prior_instruction)[:1] == [register]
                            and _writes_first(prior_instruction)):
                        return (prior_instruction.get_name().startswith("sget")
                                and _reference(prior_instruction) == event_field)
                return False

            for candidate_index in range(index + 1, window_end):
                candidate = instructions[candidate_index][1]
                callback_class = _reference(candidate)
                if candidate.get_name() != "new-instance" or not callback_class:
                    continue
                if not callback_class.startswith(info["class_name"][:-1] + "$"):
                    continue
                callback = next((method for method in analyzer.methods.values()
                                 if method["class_name"] == callback_class
                                 and method["descriptor"] == "(Landroid/content/Intent;)V"), None)
                if callback is None:
                    continue
                callback_register = _registers(candidate)[0]
                listener = next(((listener_index, call)
                                 for listener_index in range(candidate_index + 1, window_end)
                                 for call in [instructions[listener_index][1]]
                                 if call.get_name().startswith("invoke-direct")
                                 and "Lkotlin/jvm/functions/Function1;)V" in _reference(call)
                                 and _registers(call)[-1:] == [callback_register]
                                 and len(_registers(call)) >= 3
                                 and event_register(_registers(call)[1], listener_index)), None)
                if listener is None:
                    continue
                listener_register = _registers(listener[1])[0]
                if not any(call.get_name().startswith("invoke-interface")
                           and _reference(call) == "Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"
                           and len(_registers(call)) == 3
                           and _registers(call)[2] == listener_register
                           and event_register(_registers(call)[1], put_index)
                           and _straight_line(instructions, index, put_index)
                           for put_index in range(listener[0] + 1, window_end)
                           for call in [instructions[put_index][1]]):
                    continue
                yield info, callback, _location(info, offset)


def _collect_registered_intent_callbacks(activities, analyzer):
    """Bridge an exported React Activity's Intent to a registered Expo callback.

    The framework dispatch is inferred only when the APK contains both its
    ON_NEW_INTENT post and the callback registration. URI-to-file flow inside
    the callback is still evaluated by the ordinary bounded register tracer.
    """
    dispatch = None
    for info in analyzer.methods.values():
        if info["descriptor"] != "(Landroid/content/Intent;)V":
            continue
        parameter = info["registers"] - info["inputs"] + 1
        instructions = info["instructions"]
        if any(event_ins.get_name().startswith("sget")
               and "->ON_NEW_INTENT" in _reference(event_ins)
               and any(call_ins.get_name().startswith("invoke-")
                       and len(_registers(call_ins)) >= 3
                       and _registers(call_ins)[-2:] == [
                           _registers(event_ins)[0], parameter]
                       and _straight_line(instructions, event_index, call_index)
                       for call_index in range(event_index + 1, len(instructions))
                       for call_ins in [instructions[call_index][1]])
               for event_index, (_, event_ins) in enumerate(instructions)):
            dispatch = info
            break
    if dispatch is None:
        return []
    loaded = {ref for info in analyzer.methods.values()
              for _, instruction in info["instructions"]
              if instruction.get_name() == "const-class"
              for ref in [_reference(instruction)]}
    callbacks = [(module, callback, registration)
                 for module, callback, registration in _registered_new_intent_callbacks(analyzer)
                 if module["class_name"] in loaded]
    if not callbacks:
        return []
    result = []
    for activity in activities:
        if activity["permission"] or not set(activity["actions"]) & {
                "android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE"}:
            continue
        lineage, owner = set(), activity["target"]
        while owner and owner not in lineage:
            lineage.add(owner)
            owner = analyzer.parents.get(owner)
        if not any(name.startswith("Lcom/facebook/react/") for name in lineage):
            continue
        entry = analyzer._entry_method(activity["target"], "onNewIntent")
        if entry is None:
            continue
        input_register = entry["registers"] - entry["inputs"] + 1
        if not any(ins.get_name().startswith("invoke-")
                   and "->onNewIntent(Landroid/content/Intent;)" in _reference(ins)
                   and _registers(ins)[-1:] == [input_register]
                   for _, ins in entry["instructions"]):
            continue
        root = _location(entry, 0)
        for module, callback, registration in callbacks:
            analyzer.findings = []
            analyzer.states = 0
            first = callback["registers"] - callback["inputs"]
            analyzer._eval(callback, {first + 1: ("intent", root)}, 0,
                           [registration], frozenset())
            for file_token, sink, chain, stream in analyzer.findings:
                origin = _name_origin(file_token[1])
                if origin is None or file_token[1][0] != "display_name" or stream is None:
                    continue
                uri, source_steps = origin
                if uri[1] != root or uri[3] != "extra_stream":
                    continue
                result.append({
                    "component": activity["component"],
                    "target_activity": activity["target"],
                    "entry_method_class": entry["class_name"],
                    "dex_file": entry["dex_file"], "method": entry["name"],
                    "method_descriptor": entry["descriptor"],
                    "actions": activity["actions"],
                    "source": {"kind": "extra_stream", "offset": 0,
                               "receiver_proven": True, "code_location": root},
                    "dataflow_steps": {**source_steps,
                                       "input_stream": stream,
                                       "file_constructor": file_token[2],
                                       "file_output_stream": sink,
                                       "call_chain": chain,
                                       "callback_registration": registration,
                                       "framework_dispatch": _location(dispatch, 0),
                                       "callback_entry": _location(callback, 0)},
                    "sink": {"api": "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V",
                             "offset": sink["offset"], "code_location": sink},
                    "connection": "connected", "finding_status": "suspected",
                    "potential_effect": "path_escape_if_display_name_contains_traversal",
                    "name_source_kind": "display_name",
                    "evidence_scope": "registered_intent_callback_bounded_register_flow",
                    "reason": None,
                    "limitations": ["dynamic_file_change_not_verified",
                                    "framework_dispatch_runtime_not_verified",
                                    "branch_conditions_not_proven",
                                    "existing_file_overwrite_not_verified"],
                })
                break
    return result


def _last_definition(instructions, before, register):
    for index in range(before - 1, -1, -1):
        ins = instructions[index][1]
        if _registers(ins)[:1] == [register] and _writes_first(ins):
            return index
    return None


def _callback_entry_calls(info):
    """Find an Activity Intent and its own Function1 field passed together."""
    instructions = info["instructions"]
    first = info["registers"] - info["inputs"]
    for index, (offset, ins) in enumerate(instructions):
        ref, regs = _reference(ins), _registers(ins)
        if (not ins.get_name().startswith("invoke-") or len(regs) != 3
                or "(Landroid/content/Intent;Lkotlin/jvm/functions/Function1;)" not in ref):
            continue
        callback_def = _last_definition(instructions, index, regs[2])
        if callback_def is None:
            continue
        callback_ins = instructions[callback_def][1]
        callback_regs = _registers(callback_ins)
        if (callback_ins.get_name() != "iget-object" or len(callback_regs) < 2
                or callback_regs[1] != first
                or not _straight_line(instructions, callback_def, index)):
            continue
        field = _reference(callback_ins)
        if not field.endswith("Lkotlin/jvm/functions/Function1;"):
            continue
        if info["name"] == "onNewIntent" and regs[1] == first + 1:
            if not any(_registers(previous)[:1] == [first + 1]
                       and _writes_first(previous)
                       for _, previous in instructions[:index]):
                yield ref, field, 0
            continue
        intent_def = _last_definition(instructions, index, regs[1])
        if intent_def is None or instructions[intent_def][1].get_name() != "move-result-object":
            continue
        previous = intent_def - 1
        if previous < 0:
            continue
        call = instructions[previous][1]
        if (not _reference(call).endswith("->getIntent()Landroid/content/Intent;")
                or _registers(call) != [first]
                or not _straight_line(instructions, previous, index)):
            continue
        yield ref, field, instructions[previous][0]


def _callback_object_for_field(analyzer, activity_class, field):
    """Bind a Function1 Activity field to the constructor's exact class/tag."""
    constructor = analyzer.methods.get(activity_class + "-><init>()V")
    if constructor is None:
        return None
    instructions = constructor["instructions"]
    first = constructor["registers"] - constructor["inputs"]
    for index, (offset, ins) in enumerate(instructions):
        regs = _registers(ins)
        if (ins.get_name() != "iput-object" or _reference(ins) != field
                or len(regs) != 2 or regs[1] != first):
            continue
        created = next(((new_index, candidate)
                        for new_index in range(index - 1, max(-1, index - 16), -1)
                        for candidate in [instructions[new_index][1]]
                        if candidate.get_name() == "new-instance"
                        and _registers(candidate) == [regs[0]]
                        and _straight_line(instructions, new_index, index)), None)
        if created is None:
            continue
        if any(_registers(previous)[:1] == [regs[0]] and _writes_first(previous)
               for _, previous in instructions[created[0] + 1:index]):
            continue
        callback_class = _reference(created[1])
        invoke = next(((call_index, call)
                       for call_index in range(created[0] + 1, index)
                       for call in [instructions[call_index][1]]
                       if call.get_name().startswith("invoke-direct")
                       and _reference(call).startswith(callback_class + "-><init>(")
                       and _registers(call)[:1] == [regs[0]]), None)
        if invoke is None:
            continue
        call_regs = _registers(invoke[1])
        parameters = _parameter_types(_reference(invoke[1]))
        if len(call_regs) != len(parameters) + 1:
            continue
        if not any(parameter == activity_class and call_regs[position + 1] == first
                   for position, parameter in enumerate(parameters)):
            continue
        selector_index = next((position for position, parameter in enumerate(parameters)
                               if parameter == "I"), None)
        if selector_index is None:
            continue
        selector_reg = call_regs[selector_index + 1]
        selector_def = _last_definition(instructions, invoke[0], selector_reg)
        if selector_def is None:
            continue
        selector_ins = instructions[selector_def][1]
        operands = selector_ins.get_operands() or ()
        selector = next((operand[1] for operand in operands[1:]
                         if len(operand) >= 2 and isinstance(operand[1], int)), None)
        if (not selector_ins.get_name().startswith("const") or selector is None
                or not _straight_line(instructions, selector_def, invoke[0])):
            continue
        return callback_class, selector, _reference(invoke[1]), _location(constructor, offset)
    return None


def _callback_uri_target(analyzer, callback_class, selector, constructor_ref):
    """Resolve a tagged Function1 branch that forwards its URI argument."""
    callback = analyzer.methods.get(callback_class + "->invoke(Ljava/lang/Object;)Ljava/lang/Object;")
    if callback is None:
        return None
    instructions = callback["instructions"]
    first = callback["registers"] - callback["inputs"]
    constructor = analyzer.methods.get(constructor_ref)
    if constructor is None:
        return None
    selector_parameter = constructor["registers"] - constructor["inputs"] + 1 + next(
        position for position, item in enumerate(_parameter_types(_signature(constructor)))
        if item == "I")
    selector_field = next((_reference(ins) for _, ins in constructor["instructions"]
                           if ins.get_name() == "iput" and _registers(ins)[:2] ==
                           [selector_parameter, constructor["registers"] - constructor["inputs"]]), None)
    if not selector_field:
        return None
    branch_offset = None
    for index, (offset, ins) in enumerate(instructions):
        if ins.get_name() != "packed-switch":
            continue
        switch_reg = _registers(ins)[0]
        definition = _last_definition(instructions, index, switch_reg)
        if definition is None or _reference(instructions[definition][1]) != selector_field:
            continue
        payload_offset = offset + ins.get_ref_off() * 2
        payload = next((candidate for candidate_offset, candidate in instructions
                        if candidate_offset == payload_offset), None)
        if payload is None or not hasattr(payload, "get_targets"):
            continue
        keys, targets = payload.get_keys(), payload.get_targets()
        if selector not in keys:
            continue
        branch_offset = offset + targets[keys.index(selector)] * 2
        break
    if branch_offset is None:
        return None
    start_index = next((index for index, (offset, _) in enumerate(instructions)
                        if offset == branch_offset), None)
    if start_index is None:
        return None
    for index in range(start_index, len(instructions)):
        offset, ins = instructions[index]
        if ins.get_name().startswith("return"):
            break
        if (ins.get_name() != "check-cast" or _reference(ins) != "Landroid/net/Uri;"
                or _registers(ins) != [first + 1]):
            continue
        for call_index in range(index + 1, min(index + 8, len(instructions))):
            call_offset, call = instructions[call_index]
            ref = _reference(call)
            parameters = _parameter_types(ref)
            registers = _registers(call)
            uri_position = next((position for position, parameter in enumerate(parameters)
                                 if parameter == "Landroid/net/Uri;"
                                 and len(registers) == len(parameters)
                                 and registers[position] == first + 1), None)
            if (call.get_name().startswith("invoke-static") and uri_position is not None
                    and ref in analyzer.methods
                    and _last_definition(instructions, call_index, first + 1) == index
                    and _straight_line(instructions, index, call_index)):
                return analyzer.methods[ref], _location(callback, call_offset), uri_position
    return None


def _collect_callback_navigation_flows(activities, analyzer):
    """Follow an Activity's tagged URI callback through a bounded file path."""
    result = []
    for activity in activities:
        if activity["permission"] or not set(activity["actions"]) & {
                "android.intent.action.VIEW", "android.intent.action.SEND"}:
            continue
        for method_name in ("onCreate", "onNewIntent"):
            entry = analyzer._entry_method(activity["target"], method_name)
            if entry is None or entry["class_name"] != activity["target"]:
                continue
            for helper_ref, field, source_offset in _callback_entry_calls(entry):
                helper = analyzer.methods.get(helper_ref)
                binding = _callback_object_for_field(analyzer, activity["target"], field)
                if helper is None or binding is None:
                    continue
                callback_class, selector, constructor_ref, binding_location = binding
                target = _callback_uri_target(analyzer, callback_class, selector, constructor_ref)
                if target is None:
                    continue
                target_method, callback_call, uri_position = target
                root = _location(entry, source_offset)
                first = helper["registers"] - helper["inputs"]
                analyzer.callback_invocations = []
                analyzer.states = 0
                analyzer._eval(helper, {first + 1: ("intent", root),
                                        first + 2: ("callback", field)},
                               0, [_location(entry, source_offset)], frozenset())
                ordered_invocations = sorted(analyzer.callback_invocations,
                                             key=lambda item: 0 if item[1][3] == "intent_data" else 1)
                for observed_field, uri, invoke_location in ordered_invocations:
                    if observed_field != field or uri[1] != root:
                        continue
                    if (uri[3] == "intent_data" and
                            "android.intent.action.VIEW" not in activity["actions"]):
                        continue
                    if (uri[3] == "extra_stream" and
                            "android.intent.action.SEND" not in activity["actions"]):
                        continue
                    analyzer.findings = []
                    analyzer.states = 0
                    old_depth, old_states = analyzer.max_depth, analyzer.max_states
                    analyzer.max_depth, analyzer.max_states = 16, 30000
                    start = target_method["registers"] - target_method["inputs"]
                    analyzer._eval(target_method, {start + uri_position: uri}, 0,
                                   [invoke_location, callback_call], frozenset())
                    analyzer.max_depth, analyzer.max_states = old_depth, old_states
                    connected = False
                    for file_token, sink, chain, stream in analyzer.findings:
                        origin = _name_origin(file_token[1])
                        if (origin is None or file_token[1][0] != "display_name"
                                or stream is None or origin[0] != uri):
                            continue
                        result.append({
                            "component": activity["component"],
                            "target_activity": activity["target"],
                            "entry_method_class": entry["class_name"],
                            "dex_file": entry["dex_file"], "method": entry["name"],
                            "method_descriptor": entry["descriptor"],
                            "actions": activity["actions"],
                            "source": {"kind": uri[3], "offset": source_offset,
                                       "receiver_proven": True, "code_location": uri[2]},
                            "dataflow_steps": {**origin[1], "input_stream": stream,
                                               "file_constructor": file_token[2],
                                               "file_output_stream": sink,
                                               "call_chain": chain,
                                               "callback_binding": binding_location,
                                               "callback_invoke": invoke_location,
                                               "callback_dispatch": callback_call},
                            "sink": {"api": "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V",
                                     "offset": sink["offset"], "code_location": sink},
                            "connection": "connected", "finding_status": "suspected",
                            "potential_effect": "path_escape_if_display_name_contains_traversal",
                            "name_source_kind": "display_name",
                            "evidence_scope": "tagged_uri_callback_bounded_register_flow",
                            "reason": None,
                            "limitations": ["dynamic_file_change_not_verified",
                                            "branch_conditions_not_proven",
                                            "existing_file_overwrite_not_verified",
                                            "existing_name_collision_can_change_destination"],
                        })
                        connected = True
                        break
                    if connected:
                        break
    return result
