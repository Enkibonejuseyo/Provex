"""Bounded static evaluation of URI constants and UriMatcher registrations."""
from collections import deque
from urllib.parse import quote
from copy import deepcopy
from .contract import QUERY_FIELDS, SQL_BUNDLE_KEYS, FILE_MODE_OPERATIONS

ADD_URI = "Landroid/content/UriMatcher;->addURI(Ljava/lang/String;Ljava/lang/String;I)V"
UNKNOWN = object()
MAX_STRING = 16384
MAX_MATCHER_PATH_STATES = 8000
CONTENT_VALUES_TYPES = {
    "Ljava/lang/String;": {"type": "s", "value": "provex"},
    "Ljava/lang/CharSequence;": {"type": "s", "value": "provex"},
    "Ljava/lang/Byte;": {"type": "i", "value": 0},
    "Ljava/lang/Short;": {"type": "i", "value": 0},
    "Ljava/lang/Integer;": {"type": "i", "value": 0},
    "Ljava/lang/Long;": {"type": "l", "value": 0},
    "Ljava/lang/Float;": {"type": "f", "value": 0.0},
    "Ljava/lang/Double;": {"type": "d", "value": 0.0},
    "Ljava/lang/Boolean;": {"type": "b", "value": False},
}


def class_lineage(name, parents):
    result = []
    while name and name not in result:
        result.append(name)
        name = parents.get(name)
    return result


def matcher_uri(authority, path):
    if path is None or path == "":
        return "content://" + authority
    path = path.removeprefix("/")
    if any(segment in ("*", "#") for segment in path.split("/")):
        return None
    return "content://" + authority + "/" + quote(path, safe="/")


def _reference(instruction):
    operands = instruction.get_operands()
    if operands is None:
        return ""
    return next((op[2].replace(" ", "") for op in reversed(operands)
                 if len(op) > 2 and isinstance(op[2], str)), "")


def _branch_taken(name, regs, registers):
    """Evaluate simple Dalvik branches; unknown conditions stay conservative."""
    values = [registers.get(register, UNKNOWN) for register in regs]
    if any(value is UNKNOWN for value in values):
        return None
    if name.endswith("z") and len(values) == 1:
        value = values[0]
        if type(value) is int:
            other = 0
        elif isinstance(value, (str, dict, list)):
            other = None
        else:
            return None
        return {
            "if-eqz": value == other,
            "if-nez": value != other,
            "if-ltz": type(value) is int and value < 0,
            "if-gez": type(value) is int and value >= 0,
            "if-gtz": type(value) is int and value > 0,
            "if-lez": type(value) is int and value <= 0,
        }.get(name)
    if len(values) == 2 and name in ("if-eq", "if-ne"):
        equal = values[0] == values[1]
        return equal if name == "if-eq" else not equal
    if len(values) == 2 and all(type(value) is int for value in values):
        left, right = values
        return {"if-lt": left < right, "if-ge": left >= right,
                "if-gt": left > right, "if-le": left <= right}.get(name)
    return None


def _invoke(target, values, summaries, resource_string=None):
    """Return (result, modeled); shared builder dictionaries preserve aliases."""
    receiver = values[0] if values else UNKNOWN
    argument = values[1] if len(values) > 1 else UNKNOWN
    owner, _, method = target.partition("->")
    if target in ("Landroid/content/res/Resources;->getString(I)Ljava/lang/String;", "Landroid/content/Context;->getString(I)Ljava/lang/String;"):
        value = resource_string(argument) if resource_string is not None and type(argument) is int else None
        return (value if isinstance(value, str) else UNKNOWN), True
    if target in summaries:
        return deepcopy(summaries[target]), True
    if target == "Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;":
        return (receiver + argument if isinstance(receiver, str) and isinstance(argument, str) else UNKNOWN), True
    if target == "Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;":
        return (receiver if isinstance(receiver, str) else UNKNOWN), True
    if isinstance(receiver, dict) and receiver.get("kind") == "bundle" and owner == "Landroid/os/Bundle;":
        function = method.split("(", 1)[0]
        if function == "<init>":
            if len(values) > 1:
                if isinstance(argument, dict) and argument.get("kind") == "bundle":
                    receiver.update(argument)
                    receiver["items"] = dict(argument["items"])
                else: receiver["invalid"] = True
        elif function in ("putString", "putStringArray", "putInt", "putLong", "putBoolean") and len(values) > 2:
            if isinstance(argument, str): receiver["items"][argument] = values[2]
            else: receiver["invalid"] = True
        elif function == "remove":
            if isinstance(argument, str): receiver["items"].pop(argument, None)
            else: receiver["invalid"] = True
        elif function in ("getString", "getStringArray", "getInt", "getLong", "getBoolean"):
            return receiver["items"].get(argument, values[2] if len(values) > 2 else 0) if isinstance(argument, str) and not receiver.get("invalid") else UNKNOWN, True
        else: return UNKNOWN, False
        return UNKNOWN, True
    if (isinstance(receiver, dict) and receiver.get("kind") == "content_values"
            and owner == "Landroid/content/ContentValues;"):
        function = method.split("(", 1)[0]
        if function == "<init>":
            if method == "<init>()V":
                receiver.update(items={}, invalid=False)
            elif method == "<init>(I)V" and type(argument) is int and argument >= 0:
                receiver.update(items={}, invalid=False)
            elif method == "<init>(Landroid/content/ContentValues;)V":
                if isinstance(argument, dict) and argument.get("kind") == "content_values":
                    receiver["items"] = deepcopy(argument["items"])
                    receiver["invalid"] = argument.get("invalid", False)
                else:
                    receiver["invalid"] = True
            else:
                receiver["invalid"] = True
            return UNKNOWN, True
        if function == "put" and len(values) > 2:
            prefix = "put(Ljava/lang/String;"
            value_type = method[len(prefix):-2] if method.startswith(prefix) and method.endswith(")V") else None
            binding = CONTENT_VALUES_TYPES.get(value_type)
            if isinstance(argument, str) and binding is not None:
                receiver["items"][argument] = deepcopy(binding)
            else:
                receiver["invalid"] = True
            return UNKNOWN, True
        if function == "putAll":
            if (isinstance(argument, dict) and argument.get("kind") == "content_values"
                    and not argument.get("invalid")):
                receiver["items"].update(deepcopy(argument["items"]))
            else:
                receiver["invalid"] = True
            return UNKNOWN, True
        if function == "remove":
            if isinstance(argument, str):
                receiver["items"].pop(argument, None)
            else:
                receiver["invalid"] = True
            return UNKNOWN, True
        if function == "clear":
            receiver["items"].clear()
            return UNKNOWN, True
        return UNKNOWN, False
    if isinstance(receiver, dict) and receiver.get("kind") == "string_builder" and owner in ("Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;"):
        value = receiver["value"]
        if method in ("<init>()V", "<init>(Ljava/lang/String;)V"):
            receiver["value"] = "" if method == "<init>()V" else argument if isinstance(argument, str) else UNKNOWN
            return UNKNOWN, True
        if method.startswith("append("):
            if "(Ljava/lang/String;)" in method:
                piece = argument if isinstance(argument, str) else "null" if argument == 0 else UNKNOWN
            elif "(I)" in method and type(argument) is int:
                piece = str(argument)
            else:
                piece = UNKNOWN
            receiver["value"] = value + piece if isinstance(value, str) and isinstance(piece, str) and len(value) + len(piece) <= MAX_STRING else UNKNOWN
            return receiver, True
        if method == "toString()Ljava/lang/String;":
            return receiver["value"], True
    if isinstance(receiver, dict) and receiver.get("kind") == "uri_builder" and owner == "Landroid/net/Uri$Builder;":
        if method == "<init>()V":
            return UNKNOWN, True
        for key in ("scheme", "authority", "path"):
            if method == f"{key}(Ljava/lang/String;)Landroid/net/Uri$Builder;":
                receiver[key] = (quote(argument, safe="/") if key == "path" else argument) if isinstance(argument, str) else UNKNOWN
                return receiver, True
        if method == "appendPath(Ljava/lang/String;)Landroid/net/Uri$Builder;":
            path = receiver["path"]
            receiver["path"] = path + ("" if path.endswith("/") else "/") + quote(argument, safe="") if isinstance(path, str) and isinstance(argument, str) else UNKNOWN
            return receiver, True
        if method in ("build()Landroid/net/Uri;", "toString()Ljava/lang/String;"):
            if receiver.get("invalid") or not all(isinstance(receiver[k], str) for k in ("scheme", "authority", "path")):
                return UNKNOWN, True
            path = receiver["path"]
            return receiver["scheme"] + "://" + receiver["authority"] + (("" if path.startswith("/") else "/") + path if path else ""), True
    return UNKNOWN, False


def _trace(instructions, location, fields=None, summaries=None, issues=None, requests=None, *, initial_registers=None, evaluator=None, matcher_fields=None, resource_string=None):
    instructions = list(instructions)
    fields, summaries = fields or {}, summaries or {}
    matches, uris, returns, stores = [], [], [], {}
    matcher_aliases = {}
    def issue(code, offset):
        if issues is not None:
            issues.append({"code": code, "code_location": {**location, "offset": offset}})
    if len(instructions) > 10000:
        issue("METHOD_INSTRUCTION_LIMIT", 0)
        return matches, uris, returns, stores
    if any(i.get_name() in ("packed-switch", "sparse-switch") for _, i in instructions):
        issue("SWITCH_CONTROL_FLOW_UNSUPPORTED", 0)
        return matches, uris, returns, stores
    targets = {offset + instruction.get_ref_off() * 2 for offset, instruction in instructions
               if instruction.get_name().startswith(("if-", "goto"))}
    registers, pending = dict(initial_registers or {}), UNKNOWN
    for offset, instruction in instructions:
        if offset in targets:
            registers.clear()
            pending = UNKNOWN
        name = instruction.get_name()
        operands = instruction.get_operands() or ()
        regs = [op[1] for op in operands if op[0] == 0]
        reference = _reference(instruction)
        previous, pending = pending, UNKNOWN
        if name.startswith("invoke-"):
            values = [registers.get(reg, UNKNOWN) for reg in regs]
            if requests is not None and reference.startswith("Landroid/content/ContentResolver;->"):
                operation = reference.split("->", 1)[1].split("(", 1)[0]
                uri = values[1] if len(values) > 1 else UNKNOWN
                if isinstance(uri, str) and uri.startswith("content://") and operation in ("query", "openInputStream", "openFileDescriptor", "openAssetFileDescriptor", "openTypedAssetFileDescriptor"):
                    options, unknown = {}, []
                    bundle_evidence = {}
                    if operation == "query":
                        classic = reference.startswith("Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;")
                        bundled = reference.startswith("Landroid/content/ContentResolver;->query(Landroid/net/Uri;[Ljava/lang/String;Landroid/os/Bundle;")
                        bundle = values[3] if bundled and len(values) > 3 else UNKNOWN
                        def resolved(value):
                            if isinstance(value, dict) and value.get("kind") == "constant_array" and not value.get("invalid"):
                                value = list(value["items"])
                            if isinstance(value, list) and not all(isinstance(v, str) for v in value): return UNKNOWN
                            return value
                        if isinstance(bundle, dict) and bundle.get("kind") == "bundle":
                            snapshot, unresolved = {}, []
                            for key, value in bundle["items"].items():
                                value = resolved(value)
                                if value is None or type(value) in (str, int, list): snapshot[key] = value
                                else: unresolved.append(key)
                            bundle_evidence = {"query_bundle": snapshot, "unknown_bundle_fields": unresolved, "bundle_keys_complete": not bundle.get("invalid", False)}
                        for position, key in enumerate(QUERY_FIELDS, 2):
                            value = values[position] if classic and position < len(values) else UNKNOWN
                            if bundled:
                                if key == "projection": value = values[2] if len(values) > 2 else UNKNOWN
                                elif isinstance(bundle, dict) and bundle.get("kind") == "bundle" and not bundle.get("invalid"):
                                    value = bundle["items"].get(SQL_BUNDLE_KEYS[key], 0)
                                elif bundle == 0: value = 0
                            value = resolved(value)
                            if type(value) is int and value == 0: value = None
                            valid = value is None or (isinstance(value, list) if key in ("projection", "selection_args") else isinstance(value, str))
                            if valid: options[key] = value
                            else: unknown.append(key)
                    access, mode_evidence = "query" if operation == "query" else "read", {}
                    if operation in ("openFileDescriptor", "openAssetFileDescriptor"):
                        mode = values[2] if len(values) > 2 and isinstance(values[2], str) else None
                        access, mode_evidence = FILE_MODE_OPERATIONS.get(mode, "unknown"), {"file_mode": mode}
                    requests.append({"uri": uri, "operation": access, "api": reference, **mode_evidence,
                                     "query_options": options, "unknown_fields": unknown,
                                     **bundle_evidence, "verification": "static_call_observation", "code_location": {**location, "offset": offset}})
            write_owners = ("Landroid/content/ContentResolver;->", "Landroid/content/ContentProviderClient;->")
            classic_update = any(reference.startswith(
                owner + "update(Landroid/net/Uri;Landroid/content/ContentValues;Ljava/lang/String;[Ljava/lang/String;)I")
                for owner in write_owners)
            classic_insert = any(reference.startswith(
                owner + "insert(Landroid/net/Uri;Landroid/content/ContentValues;)")
                for owner in write_owners)
            if requests is not None and classic_insert:
                uri = values[1] if len(values) > 1 else UNKNOWN
                if isinstance(uri, str) and uri.startswith("content://"):
                    content_values = values[2] if len(values) > 2 else UNKNOWN
                    complete = (isinstance(content_values, dict)
                                and content_values.get("kind") == "content_values"
                                and not content_values.get("invalid"))
                    bindings = deepcopy(content_values["items"]) if complete else {}
                    requests.append({"uri": uri, "operation": "insert", "api": reference,
                                     "query_options": {}, "unknown_fields": [],
                                     "write_options": {"values": bindings,
                                                       "values_keys_complete": complete,
                                                       "value_source": "generated_type_placeholder"},
                                     "verification": "static_call_observation",
                                     "code_location": {**location, "offset": offset}})
            if requests is not None and classic_update:
                uri = values[1] if len(values) > 1 else UNKNOWN
                if isinstance(uri, str) and uri.startswith("content://"):
                    content_values = values[2] if len(values) > 2 else UNKNOWN
                    where = values[3] if len(values) > 3 else UNKNOWN
                    selection_args = values[4] if len(values) > 4 else UNKNOWN
                    options, unknown = {}, []
                    if where == 0:
                        where = None
                    if selection_args == 0:
                        selection_args = None
                    elif (isinstance(selection_args, dict)
                          and selection_args.get("kind") == "constant_array"
                          and not selection_args.get("invalid")):
                        selection_args = list(selection_args["items"])
                    for key, value in (("where", where), ("selection_args", selection_args)):
                        valid = value is None or (isinstance(value, list)
                                                  and all(isinstance(item, str) for item in value)
                                                  if key == "selection_args" else isinstance(value, str))
                        if valid:
                            options[key] = value
                        else:
                            unknown.append(key)
                    complete = (isinstance(content_values, dict)
                                and content_values.get("kind") == "content_values"
                                and not content_values.get("invalid"))
                    bindings = deepcopy(content_values["items"]) if complete else {}
                    requests.append({"uri": uri, "operation": "update", "api": reference,
                                     "query_options": options, "unknown_fields": unknown,
                                     "write_options": {"values": bindings,
                                                       "values_keys_complete": complete,
                                                       "value_source": "generated_type_placeholder"},
                                     "verification": "static_call_observation",
                                     "code_location": {**location, "offset": offset}})
            if reference == ADD_URI and len(regs) == 4:
                authority, path, code = values[1:]
                if isinstance(authority, str) and (isinstance(path, str) or path == 0) and not (type(code) is int and code < 0):
                    matches.append({"authority": authority, "path_pattern": None if path == 0 else path,
                                    "matcher_id": values[0].get("id") if isinstance(values[0], dict) and values[0].get("kind") == "matcher" else None,
                                    "match_code": code if type(code) is int else None,
                                    "code_location": {**location, "offset": offset}})
                else:
                    issue("UNRESOLVED_MATCHER_ARGUMENTS", offset)
            pending, modeled = _invoke(reference, values, summaries, resource_string)
            if not modeled and evaluator is not None:
                pending, modeled = evaluator.invoke(reference, values, dispatch=name)
            if pending is UNKNOWN and reference in (
                    "Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;",
                    "Landroid/net/Uri$Builder;->build()Landroid/net/Uri;"):
                issue("UNRESOLVED_URI_CONSTRUCTION", offset)
            if not modeled and not reference.startswith(("Landroid/content/UriMatcher;->",
                                                          "Landroid/content/ContentResolver;->",
                                                          "Landroid/content/ContentProviderClient;->")):
                # Unknown calls may mutate a passed builder. Poison aliases too.
                for value in values:
                    if isinstance(value, dict):
                        value["value"] = UNKNOWN
                        value["invalid"] = True
            if isinstance(pending, str):
                if len(pending) > MAX_STRING:
                    pending = UNKNOWN
                    issue("STRING_LENGTH_LIMIT", offset)
                elif pending.startswith("content://"):
                    uris.append({"uri": pending, "code_location": {**location, "offset": offset}})
        elif name in ("const-string", "const-string/jumbo") and regs:
            registers[regs[0]] = operands[-1][2]
        elif name in ("const/4", "const/16", "const", "const/high16") and regs:
            registers[regs[0]] = operands[1][1]
        elif name == "new-instance" and regs:
            if reference == "Landroid/os/Bundle;":
                registers[regs[0]] = {"kind": "bundle", "items": {}}
            elif reference == "Landroid/content/ContentValues;":
                registers[regs[0]] = {"kind": "content_values", "items": {}, "invalid": False}
            elif reference == "Landroid/content/UriMatcher;":
                registers[regs[0]] = {"kind": "matcher", "id": str(location) + ":" + str(offset)}
            elif reference in ("Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;"):
                registers[regs[0]] = {"kind": "string_builder", "value": UNKNOWN}
            elif reference == "Landroid/net/Uri$Builder;":
                registers[regs[0]] = {"kind": "uri_builder", "scheme": UNKNOWN, "authority": UNKNOWN,
                                      "path": "", "encoded": False}
            else:
                registers.pop(regs[0], None)
        elif name == "new-array" and len(regs) == 2:
            size = registers.get(regs[1], UNKNOWN)
            registers[regs[0]] = {"kind": "constant_array", "items": [None] * size} if type(size) is int and 0 <= size <= 256 else UNKNOWN
        elif name.startswith("filled-new-array"):
            pending = {"kind": "constant_array", "items": [registers.get(reg, UNKNOWN) for reg in regs]}
        elif name.startswith("aput-object") and len(regs) == 3:
            array, index = registers.get(regs[1]), registers.get(regs[2])
            if isinstance(array, dict) and array.get("kind") == "constant_array":
                if type(index) is int and 0 <= index < len(array["items"]): array["items"][index] = registers.get(regs[0], UNKNOWN)
                else: array["invalid"] = True
        elif name.startswith("aget-object") and len(regs) == 3:
            array, index = registers.get(regs[1]), registers.get(regs[2])
            registers[regs[0]] = array["items"][index] if isinstance(array, dict) and array.get("kind") == "constant_array" and not array.get("invalid") and type(index) is int and 0 <= index < len(array["items"]) else UNKNOWN
        elif name.startswith("move-result") and regs:
            registers[regs[0]] = previous
        elif (name.startswith("move-object") or name in ("move", "move/from16", "move/16")) and len(regs) == 2:
            registers[regs[0]] = registers.get(regs[1], UNKNOWN)
        elif name.startswith(("sget", "iget")) and regs:
            static = name.startswith("sget")
            known = reference.endswith("Landroid/content/UriMatcher;") and (reference in matcher_fields if matcher_fields is not None else static)
            value = fields.get(reference, UNKNOWN) if static else UNKNOWN
            registers[regs[0]] = {"kind": "matcher", "id": reference} if known else value
        elif name.startswith(("sput", "iput")) and regs:
            value = registers.get(regs[0], UNKNOWN)
            static = name.startswith("sput")
            if static: stores[reference] = value
            if isinstance(value, dict) and value.get("kind") == "matcher" and (reference in matcher_fields if matcher_fields is not None else static):
                matcher_aliases[value["id"]] = reference
                value["id"] = reference
        elif name in ("return-object", "return") and regs:
            returns.append(registers.get(regs[0], UNKNOWN))
            registers.clear()
        elif name.startswith(("goto", "return", "throw")) or name == "move-exception":
            registers.clear()
        elif name.startswith("if-"):
            # Continue the lexical fall-through path.  Registers are cleared
            # separately when a branch target is reached, so keeping them here
            # does not merge values across the alternate edge.
            if _branch_taken(name, regs, registers) is True:
                registers.clear()
        elif name == "check-cast":
            pass
        elif regs and not name.startswith(("iput", "aput", "monitor-", "filled-new-array", "fill-array-data")):
            registers.pop(regs[0], None)
            if "wide" in name:
                registers.pop(regs[0] + 1, None)
    for match in matches:
        match["matcher_id"] = matcher_aliases.get(match["matcher_id"], match["matcher_id"])
    return matches, uris, returns, stores


def _trace_matcher_paths(instructions, location, matcher_fields, resource_string, issues):
    """Follow concrete registration paths when branches join before addURI.

    Only a matcher stored in a proven single-write field can get an identity.
    Unknown branch conditions explore both paths; unresolved authorities never
    become registrations. This interpreter deliberately handles no other DEX
    side effects or ContentResolver requests.
    """
    if not matcher_fields:
        return []
    instructions = dict(instructions)
    if (not instructions or len(instructions) > 10000
            or any(i.get_name() in ("packed-switch", "sparse-switch") for i in instructions.values())):
        return []
    offsets = list(instructions)
    following = dict(zip(offsets, offsets[1:]))
    queue = deque([(offsets[0], {}, UNKNOWN, {})])
    seen, matches = set(), []
    while queue:
        offset, registers, pending, stored = queue.popleft()
        signature = (offset, tuple(sorted(registers.items())), pending, tuple(sorted(stored.items())))
        if signature in seen:
            continue
        seen.add(signature)
        if len(seen) > MAX_MATCHER_PATH_STATES:
            issues.append({"code": "MATCHER_PATH_STATE_LIMIT", "code_location": {**location, "offset": offset}})
            break
        instruction = instructions[offset]
        name, operands = instruction.get_name(), instruction.get_operands() or ()
        regs = [op[1] for op in operands if op[0] == 0]
        ref = _reference(instruction)
        values = [registers.get(reg, UNKNOWN) for reg in regs]
        out, previous = dict(registers), pending
        pending = UNKNOWN
        if name in ("const-string", "const-string/jumbo") and regs:
            out[regs[0]] = operands[-1][2]
        elif name in ("const/4", "const/16", "const", "const/high16") and regs:
            out[regs[0]] = operands[1][1]
        elif name == "new-instance" and regs:
            out[regs[0]] = ("matcher_allocation", offset) if ref == "Landroid/content/UriMatcher;" else UNKNOWN
        elif name.startswith("move-result") and regs:
            out[regs[0]] = previous
        elif (name.startswith("move-object") or name in ("move", "move/from16", "move/16")) and len(regs) == 2:
            out[regs[0]] = values[1]
        elif name.startswith(("sget", "iget")) and regs:
            out[regs[0]] = stored.get(ref, UNKNOWN) if ref in matcher_fields else UNKNOWN
        elif name.startswith(("sput", "iput")) and regs:
            if ref in matcher_fields:
                value = values[0]
                if isinstance(value, tuple) and value[0] == "matcher_allocation":
                    value = ("matcher_field", ref)
                    out[regs[0]] = value
                stored = dict(stored)
                stored[ref] = value if isinstance(value, tuple) and value[0] == "matcher_field" else UNKNOWN
        elif name.startswith("invoke-"):
            if ref == ADD_URI and len(values) == 4:
                matcher, authority, path, code = values
                if (isinstance(matcher, tuple) and matcher[0] == "matcher_field"
                        and isinstance(authority, str) and len(authority) <= MAX_STRING
                        and (isinstance(path, str) or path == 0)
                        and type(code) is int and code >= 0):
                    match = {"authority": authority, "path_pattern": None if path == 0 else path,
                             "matcher_id": matcher[1], "match_code": code,
                             "code_location": {**location, "offset": offset}}
                    if match not in matches:
                        matches.append(match)
            pending, modeled = _invoke(ref, values, {}, resource_string)
            if not modeled and any(isinstance(v, tuple) and v[0] == "matcher_field" for v in values):
                if not ref.startswith("Landroid/content/UriMatcher;->"):
                    for reg, value in zip(regs, values):
                        if isinstance(value, tuple) and value[0] == "matcher_field":
                            out[reg] = UNKNOWN
            if isinstance(pending, str) and len(pending) > MAX_STRING:
                pending = UNKNOWN
        elif name == "check-cast":
            pass
        elif name.startswith(("if-", "goto", "return", "throw")):
            pass
        elif regs and not name.startswith(("iput", "aput", "monitor-", "filled-new-array", "fill-array-data")):
            out[regs[0]] = UNKNOWN
        if name.startswith(("return", "throw")):
            continue
        if name.startswith("goto"):
            successors = [offset + instruction.get_ref_off() * 2]
        elif name.startswith("if-"):
            target = offset + instruction.get_ref_off() * 2
            if len(values) == 1 and isinstance(values[0], tuple) and values[0][0] in ("matcher_allocation", "matcher_field") and name in ("if-eqz", "if-nez"):
                taken = name == "if-nez"
            else:
                taken = _branch_taken(name, regs, registers)
            successors = [target] if taken is True else [following[offset]] if taken is False and offset in following else [target, following[offset]] if offset in following else [target]
        else:
            successors = [following[offset]] if offset in following else []
        for successor in successors:
            if successor in instructions:
                queue.append((successor, out, pending, stored))
    return matches


class ConstantEvaluator:
    """Bounded exact-target helper evaluation; unsupported branches stay unknown."""
    def __init__(self, methods, fields, summaries, issues, requests, matches, uris, matcher_fields=None, resource_string=None):
        self.methods, self.fields, self.summaries = methods, fields, summaries
        self.issues, self.requests, self.matches, self.uris = issues, requests, matches, uris
        self.stack, self.calls = [], 0
        self.matcher_fields = matcher_fields
        self.resource_string = resource_string

    def invoke(self, key, values, *, dispatch="invoke-static"):
        if key not in self.methods: return UNKNOWN, False
        result_type = key.rsplit(")", 1)[-1]
        if result_type not in ("Ljava/lang/String;", "Landroid/net/Uri;", "[Ljava/lang/String;",
                               "Landroid/os/Bundle;", "Landroid/content/ContentValues;",
                               "Landroid/content/UriMatcher;", "I", "J", "Z") and not (
                                   result_type == "V" and any(isinstance(v, dict) for v in values)):
            return UNKNOWN, False
        method, instructions, location = self.methods[key]
        code = method.get_code()
        if code is None: return UNKNOWN, False
        if not dispatch.startswith(("invoke-static", "invoke-direct")) and not method.get_access_flags() & 0x12:
            return UNKNOWN, False
        if key in self.stack or len(self.stack) >= 3 or self.calls >= 64:
            self.issues.append({"code": "CONSTANT_HELPER_LIMIT", "code_location": {**location, "offset": 0}})
            return UNKNOWN, False
        # Mutable argument effects are only trusted for straight-line helpers.
        if any(i.get_name().startswith(("if-", "goto", "throw")) or i.get_name() in ("packed-switch", "sparse-switch") for _, i in instructions) or code.get_tries_size():
            return UNKNOWN, False
        start = code.get_registers_size() - code.get_ins_size()
        self.stack.append(key)
        self.calls += 1
        try:
            matches, uris, returned, _ = _trace(instructions, location, self.fields, self.summaries, self.issues, self.requests,
                initial_registers=dict(enumerate(values, start)), evaluator=self, matcher_fields=self.matcher_fields, resource_string=self.resource_string)
            self.matches.extend(m for m in matches if m not in self.matches)
            self.uris.extend(u for u in uris if u not in self.uris)
            return (returned[0] if len(returned) == 1 else UNKNOWN), True
        finally:
            self.stack.pop()


def method_registrations(instructions, location, *, fields=None, summaries=None, issues=None):
    return _trace(instructions, location, fields, summaries, issues)[0]


def guarded_provider_matchers(dex_files, provider_authorities, resource_string):
    """Recover UriMatcher registrations behind Kotlin null-check guards.

    The ordinary constant evaluator drops registers at branch joins.  A common
    onCreate shape repeatedly reads a matcher field, checks it for null, then
    calls addURI.  Here we only accept a unique matcher allocation/store and a
    resource-resolved authority equal to the declared provider authority.
    Literal path and code arguments must have local constant definitions.
    """
    recovered = []
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            authority = provider_authorities.get(cls.get_name())
            if not authority:
                continue
            methods = [m for m in cls.get_methods() if m.get_name() == "onCreate" and m.get_code()]
            for method in methods:
                instructions = list(method.get_instructions_idx())
                if len(instructions) > 1000:
                    continue
                matcher_allocations = [(offset, i) for offset, i in instructions
                                       if i.get_name() == "new-instance" and _reference(i) == "Landroid/content/UriMatcher;"]
                matcher_stores = [(offset, _reference(i)) for offset, i in instructions
                                  if i.get_name() == "iput-object" and _reference(i).endswith("Landroid/content/UriMatcher;")]
                if len(matcher_allocations) != 1 or len(matcher_stores) != 1 or matcher_stores[0][0] <= matcher_allocations[0][0]:
                    continue
                matcher_field = matcher_stores[0][1]
                constants, authority_regs = {}, set()
                pending = UNKNOWN
                for offset, instruction in instructions:
                    name = instruction.get_name()
                    operands = instruction.get_operands() or ()
                    regs = [op[1] for op in operands if op[0] == 0]
                    ref = _reference(instruction)
                    if name in ("const-string", "const-string/jumbo") and regs:
                        constants[regs[0]] = operands[-1][2]
                    elif name in ("const/4", "const/16", "const", "const/high16") and regs:
                        constants[regs[0]] = operands[1][1]
                    elif name.startswith("move-result") and regs:
                        constants[regs[0]] = pending
                        if pending == authority:
                            authority_regs.add(regs[0])
                    elif name.startswith("move-object") and len(regs) == 2:
                        # A null fallback after a guarded getString/field read
                        # does not describe the successful registration path.
                        if not (regs[0] in authority_regs and constants.get(regs[1]) == 0):
                            constants[regs[0]] = constants.get(regs[1], UNKNOWN)
                    elif name.startswith("invoke-"):
                        if ref == ADD_URI and len(regs) == 4 and regs[1] in authority_regs:
                            path, code = constants.get(regs[2]), constants.get(regs[3])
                            if (path is None or path == 0 or isinstance(path, str)) and type(code) is int:
                                recovered.append({"authority": authority, "path_pattern": path if isinstance(path, str) else "",
                                    "match_code": code, "matcher_id": matcher_field,
                                    "code_location": {"dex_file": dex_name, "class_name": cls.get_name(),
                                                      "method_name": "onCreate", "method_descriptor": method.get_descriptor(),
                                                      "offset": offset}, "recovery": "guarded_oncreate_registration"})
                        pending = UNKNOWN
                        if ref == "Landroid/content/res/Resources;->getString(I)Ljava/lang/String;" and len(regs) >= 2:
                            identifier = constants.get(regs[1])
                            pending = resource_string(identifier) if type(identifier) is int else UNKNOWN
                    elif regs and name.startswith(("iget", "sget")):
                        constants[regs[0]] = UNKNOWN
                    elif regs and name.startswith("new-instance"):
                        constants[regs[0]] = UNKNOWN
    return recovered


def analyze_dex_files(dex_files, provider_classes=(), *, resource_string=None):
    methods, fields, parents, final_fields, writes = {}, {}, {}, set(), {}
    matcher_writes = {}
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            parents[cls.get_name()] = cls.get_superclassname()
            for field in cls.get_fields():
                key = (cls.get_name() + "->" + field.get_name() + field.get_descriptor()).replace(" ", "")
                if field.get_access_flags() & 0x18 == 0x18:  # static final
                    final_fields.add(key)
                    initial = field.get_init_value()
                    if initial is not None and type(initial.get_value()) in (str, int):
                        fields[key] = initial.get_value()
            for method in cls.get_methods():
                key = (cls.get_name() + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")
                instructions = list(method.get_instructions_idx())
                location = {"dex_file": dex_name, "class_name": cls.get_name(),
                            "method_name": method.get_name(), "method_descriptor": method.get_descriptor()}
                methods[key] = (method, instructions, location)
                for _, instruction in instructions:
                    if instruction.get_name().startswith(("sput", "iput")) and _reference(instruction).endswith("Landroid/content/UriMatcher;"):
                        matcher_writes.setdefault(_reference(instruction), []).append(key)
                    if instruction.get_name().startswith("sput"):
                        writes.setdefault(_reference(instruction), []).append(key)
    for field in writes:
        fields.pop(field, None)
    matcher_fields = set()
    for field, writers in matcher_writes.items():
        if len(writers) != 1: continue
        method, instructions, _ = methods[writers[0]]
        lifecycle = method.get_name() == "onCreate" and "Landroid/content/ContentProvider;" in class_lineage(writers[0].split("->")[0], parents)
        if method.get_name() not in ("<init>", "<clinit>") and not lifecycle: continue
        allocations = [n for n, (_, i) in enumerate(instructions) if i.get_name() == "new-instance" and _reference(i) == "Landroid/content/UriMatcher;"]
        if lifecycle:
            # Only a straight-line initialization suffix is trusted. Early
            # guards may return before allocation; conditional assignment cannot.
            if len(allocations) != 1 or method.get_code().get_tries_size(): continue
            allocation = allocations[0]
            register = instructions[allocation][1].get_operands()[0][1]
            stores = [(n, i) for n, (_, i) in enumerate(instructions) if i.get_name().startswith(("iput", "sput")) and _reference(i) == field]
            if len(stores) != 1: continue
            store_index, store = stores[0]
            store_regs = [op[1] for op in store.get_operands() if op[0] == 0]
            this_register = method.get_code().get_registers_size() - method.get_code().get_ins_size()
            if store_index <= allocation or store_regs != [register, this_register]: continue
            if any((i.get_operands() or [(None, None)])[0][:2] == (0, register) and not i.get_name().startswith(("invoke-", "iput", "sput", "check-cast"))
                   for _, i in instructions[allocation + 1:store_index]): continue
            # Later null guards do not change the identity already stored in
            # this field. Only control flow into the allocation-to-store span
            # could make the stored object differ from this allocation.
            checked = instructions[allocation:store_index + 1]
            interior = {offset for offset, _ in checked[1:]}
            if any((offset + instruction.get_ref_off() * 2) in interior
                   for offset, instruction in instructions
                   if instruction.get_name().startswith(("if-", "goto"))
                   and not allocation <= offset <= instructions[store_index][0]): continue
        else:
            checked = instructions
        if any(i.get_name().startswith(("if-", "goto")) or i.get_name() in ("packed-switch", "sparse-switch") for _, i in checked): continue
        if any(i.get_name() == "new-instance" and _reference(i) == "Landroid/content/UriMatcher;" for _, i in instructions): matcher_fields.add(field)
    summaries = {}
    # Bounded fixed point for static final initializers and no-argument helpers.
    for _ in range(3):
        for key, (method, instructions, location) in methods.items():
            if any(i.get_name().startswith(("if-", "goto")) or i.get_name() in ("packed-switch", "sparse-switch") for _, i in instructions):
                continue
            is_initializer = method.get_name() == "<clinit>"
            if not is_initializer and not (method.get_access_flags() & 8 and method.get_descriptor().replace(" ", "").startswith("()Ljava/lang/String;")):
                continue
            _, _, returned, stores = _trace(instructions, location, fields, summaries, resource_string=resource_string)
            if is_initializer:
                for field, value in stores.items():
                    if field in final_fields and writes.get(field) == [key] and type(value) in (str, int):
                        fields[field] = value
            elif len(returned) == 1 and isinstance(returned[0], str):
                summaries[key] = returned[0]
    result = {"uri_matchers": [], "code_uris": [], "normal_requests": [], "issues": [], "file_methods": [], "class_parents": parents}
    for method, instructions, location in methods.values():
        references = [_reference(i) for _, i in instructions if i.get_name().startswith("invoke-")]
        interesting = ADD_URI in references or any("StringBuilder;" in r or "StringBuffer;" in r or "Landroid/net/Uri" in r or "Landroid/content/ContentResolver;" in r or "->concat(" in r for r in references)
        if interesting:
            evaluator = ConstantEvaluator(methods, fields, summaries, result["issues"], result["normal_requests"], result["uri_matchers"], result["code_uris"], matcher_fields, resource_string)
            matches, uris, _, _ = _trace(instructions, location, fields, summaries, result["issues"], result["normal_requests"], evaluator=evaluator, matcher_fields=matcher_fields, resource_string=resource_string)
            result["uri_matchers"].extend(matches)
            result["code_uris"].extend(uris)
            if (method.get_name() == "onCreate" and not method.get_code().get_tries_size()
                    and "Landroid/content/ContentProvider;" in class_lineage(location["class_name"], parents)
                    and ADD_URI in references):
                for match in _trace_matcher_paths(instructions, location, matcher_fields, resource_string, result["issues"]):
                    if match not in result["uri_matchers"]:
                        result["uri_matchers"].append(match)
        if method.get_name() in ("openFile", "openAssetFile", "openTypedAssetFile"):
            result["file_methods"].append({"code_location": {**location, "offset": 0},
                "invoked_apis": sorted(set(references)), "analysis": "declared_method_and_call_evidence_only"})
    if provider_classes:
        from .input_analysis import analyze_provider_inputs
        result["provider_inputs"] = analyze_provider_inputs(methods, parents, provider_classes, fields, matcher_fields=matcher_fields)
    return result


def collect_uri_matchers(dex, dex_file):
    return analyze_dex_files([(dex_file, dex)])["uri_matchers"]
