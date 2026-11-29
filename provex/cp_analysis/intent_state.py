"""Bounded static evidence for an Intent extra exposed through a Provider query.

The rule follows one named state value through a delayed Runnable and a
shared static field.  It is deliberately narrow: permission level alone, an
action literal alone, or a similarly named getter does not produce a finding.
"""

import re

from .permissions import protection_level

NS = "{http://schemas.android.com/apk/res/android}"
GET_ACTION = "Landroid/content/Intent;->getAction()Ljava/lang/String;"
GET_STRING_EXTRA = "Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;"
URI_ADD = "Landroid/content/UriMatcher;->addURI(Ljava/lang/String;Ljava/lang/String;I)V"
URI_MATCH = "Landroid/content/UriMatcher;->match(Landroid/net/Uri;)I"
MATRIX = "Landroid/database/MatrixCursor;"
ADD_ROW = "Landroid/database/MatrixCursor;->addRow([Ljava/lang/Object;)V"
POST_DELAYED = "Landroid/os/Handler;->postDelayed(Ljava/lang/Runnable;J)Z"
PUT_STRING = "Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;"
GUARDS = ("->checkCallingPermission(", "->enforceCallingPermission(",
          "->checkCallingOrSelfPermission(", "->enforceCallingOrSelfPermission(",
          "->getCallingPackage(", "Landroid/os/Binder;->getCallingUid(")


def _ref(ins):
    return next((part[2].replace(" ", "") for part in reversed(ins.get_operands() or ())
                 if len(part) > 2 and isinstance(part[2], str)), "")


def _regs(ins):
    return [part[1] for part in ins.get_operands() or () if part[0] == 0]


def _value(ins):
    return next((part[1] for part in reversed(ins.get_operands() or ())
                 if part[0] == 1), None)


def _offset(ins):
    return next((part[1] for part in ins.get_operands() or () if part[0] == 3), None)


def _string(ins):
    return _ref(ins) if ins.get_name().startswith("const-string") else None


def _key(owner, method):
    return (owner + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")


def _location(dex_name, owner, method, offset=0):
    return {"dex_file": dex_name, "class_name": owner, "method_name": method.get_name(),
            "method_descriptor": method.get_descriptor(), "offset": offset}


def _instructions(method):
    if method is None or method.get_code() is None:
        return []
    instructions = list(method.get_instructions_idx())
    return instructions if len(instructions) <= 10000 else []


def _method(classes, reference):
    owner = reference.split("->", 1)[0]
    cls = classes.get(owner)
    if cls is None:
        return None
    return next((m for m in cls.get_methods() if _key(owner, m) == reference), None)


def _has_guard(instructions):
    return any(any(marker in _ref(ins) for marker in GUARDS)
               for _, ins in instructions if ins.get_name().startswith("invoke-"))


def _overwritten_between(instructions, producer, consumer, reg):
    no_dest = ("invoke-", "if-", "goto", "return", "iput", "sput", "aput",
               "throw", "monitor", "nop", "packed-switch", "sparse-switch")
    return any(_regs(item) and _regs(item)[0] == reg
               and not item.get_name().startswith(no_dest)
               for _, item in instructions[producer + 1:consumer])


def _params(reference):
    descriptor = reference.split("->", 1)[1]
    value = descriptor[descriptor.index("(") + 1:descriptor.index(")")]
    return re.findall(r"\[*L[^;]+;|\[*[ZBSCIJFD]", value)


def _last_assignment(instructions, before, reg):
    for index in range(before - 1, -1, -1):
        ins = instructions[index][1]
        if _regs(ins) and _regs(ins)[0] == reg and ins.get_name().startswith(("const", "move", "sget", "iget")):
            return index, ins
    return None, None


def _camel(path):
    if not path or "/" in path or "*" in path or "#" in path:
        return None
    parts = path.split("_")
    if not all(part.isalpha() for part in parts):
        return None
    return "".join(part[:1].upper() + part[1:].lower() for part in parts)


def _manifest_candidates(manifest):
    app = manifest.find("application")
    if app is None or app.get(NS + "enabled") == "false":
        return []
    package = manifest.get("package", "")
    declarations = {node.get(NS + "name"): protection_level(node.get(NS + "protectionLevel"))
                    for node in manifest.findall("permission")}
    services = []
    for node in app.findall("service"):
        if node.get(NS + "exported") != "true" or node.get(NS + "enabled") == "false":
            continue
        perm = node.get(NS + "permission") or app.get(NS + "permission")
        level = declarations.get(perm)
        if not perm or not level or level["status"] != "resolved" or level["base"] != "normal" or level["flags"]:
            continue
        name = node.get(NS + "name", "")
        if name.startswith("."):
            name = package + name
        elif "." not in name:
            name = package + "." + name
        services.append(("L" + name.replace(".", "/") + ";", perm))
    candidates = []
    for node in app.findall("provider"):
        if (node.get(NS + "exported") != "true" or node.get(NS + "enabled") == "false"
                or node.findall("path-permission")):
            continue
        provider_perm = node.get(NS + "readPermission") or node.get(NS + "permission") or app.get(NS + "permission")
        if not provider_perm:
            continue
        name = node.get(NS + "name", "")
        if name.startswith("."):
            name = package + name
        elif "." not in name:
            name = package + "." + name
        authorities = node.get(NS + "authorities", "")
        for service, service_perm in services:
            if service_perm == provider_perm:
                for authority in authorities.split(";"):
                    if authority and not authority.startswith(("@", "?")):
                        candidates.append((service, "L" + name.replace(".", "/") + ";",
                                           authority, service_perm))
    return candidates


def _uri_route(provider, authority):
    init = next((m for m in provider.get_methods() if m.get_name() == "<clinit>"), None)
    instructions = _instructions(init)
    for index, (offset, ins) in enumerate(instructions):
        if _ref(ins) != URI_ADD or len(_regs(ins)) != 4:
            continue
        _, authority_reg, path_reg, code_reg = _regs(ins)
        _, authority_ins = _last_assignment(instructions, index, authority_reg)
        _, path_ins = _last_assignment(instructions, index, path_reg)
        _, code_ins = _last_assignment(instructions, index, code_reg)
        path, code = _string(path_ins) if path_ins else None, _value(code_ins) if code_ins else None
        if (authority_ins is not None and _string(authority_ins) == authority
                and path is not None and _camel(path) is not None and isinstance(code, int)):
            return path, code, offset
    return None


def _query_value(classes, provider_owner, route_code, getter_name):
    provider = classes[provider_owner]
    query = next((m for m in provider.get_methods() if m.get_name() == "query"), None)
    ins = _instructions(query)
    if not ins or _has_guard(ins):
        return None
    matches = [(index, _regs(ins[index + 1][1])[0])
               for index, (_, item) in enumerate(ins[:-1])
               if _ref(item) == URI_MATCH and ins[index + 1][1].get_name().startswith("move-result")
               and _regs(ins[index + 1][1])]
    for match_index, match_reg in matches:
        for branch_index, (offset, branch) in enumerate(ins[match_index + 2:match_index + 35],
                                                        start=match_index + 2):
            regs = _regs(branch)
            if branch.get_name() != "if-eq" or match_reg not in regs or len(regs) != 2:
                continue
            code_reg = next(reg for reg in regs if reg != match_reg)
            _, code_ins = _last_assignment(ins, branch_index, code_reg)
            if code_ins is None or _value(code_ins) != route_code or _offset(branch) is None:
                continue
            target = offset + 2 * _offset(branch)
            start = next((i for i, (o, _) in enumerate(ins) if o == target), None)
            if start is None or _ref(ins[start][1]) != MATRIX or not _regs(ins[start][1]):
                continue
            cursor_reg = _regs(ins[start][1])[0]
            segment = ins[start:start + 70]
            for getter_index, (get_offset, item) in enumerate(segment[:-1]):
                getter_ref = _ref(item)
                if (not item.get_name().startswith("invoke-") or "->" + getter_name + "()" not in getter_ref
                        or not getter_ref.endswith(";")):
                    continue
                moved = segment[getter_index + 1][1]
                if moved.get_name() != "move-result-object" or not _regs(moved):
                    continue
                state_reg = _regs(moved)[0]
                for field_index in range(getter_index + 2,
                                         min(getter_index + 15, len(segment))):
                    field_ins = segment[field_index][1]
                    field_ref, field_regs = _ref(field_ins), _regs(field_ins)
                    if (field_ins.get_name() != "iget-object" or len(field_regs) != 2
                            or field_regs[1] != state_reg or not field_ref.endswith("Ljava/lang/String;")
                            or _overwritten_between(segment, getter_index + 1,
                                                    field_index, state_reg)):
                        continue
                    value_reg = field_regs[0]
                    for row_index in range(field_index + 1, len(segment)):
                        row = segment[row_index][1]
                        if (row.get_name() != "aput-object" or not _regs(row)
                                or _regs(row)[0] != value_reg
                                or _overwritten_between(segment, field_index,
                                                        row_index, value_reg)):
                            continue
                        row_array = _regs(row)[1] if len(_regs(row)) > 1 else None
                        if not any(_ref(add) == ADD_ROW and len(_regs(add)) == 2
                                   and _regs(add) == [cursor_reg, row_array]
                                   for _, add in segment[row_index + 1:]):
                            continue
                        if not any(returned.get_name() == "return-object"
                                   and _regs(returned) == [cursor_reg]
                                   for _, returned in segment[row_index + 1:]):
                            continue
                        return getter_ref, field_ref, get_offset, query
    return None


def _action_extra(service, action, setter_name):
    handler = next((m for m in service.get_methods() if m.get_name() == "onHandleIntent"
                    and "Landroid/content/Intent;" in m.get_descriptor()), None)
    ins = _instructions(handler)
    if not ins or _has_guard(ins):
        return None
    action_source = next(((i + 1, _regs(ins[i + 1][1])[0])
                          for i, (_, item) in enumerate(ins[:-1])
                          if _ref(item) == GET_ACTION
                          and ins[i + 1][1].get_name() == "move-result-object"
                          and _regs(ins[i + 1][1])), None)
    if action_source is None:
        return None
    action_source_index, action_reg = action_source
    for action_index, (action_offset, item) in enumerate(ins):
        if _string(item) != action or not _regs(item):
            continue
        action_literal_reg = _regs(item)[0]
        equals = next((i for i in range(action_index + 1, min(action_index + 5, len(ins)))
                       if _ref(ins[i][1]) == "Ljava/lang/String;->equals(Ljava/lang/Object;)Z"
                       and _regs(ins[i][1]) == [action_reg, action_literal_reg]
                       and not _overwritten_between(ins, action_source_index, i, action_reg)
                       and not _overwritten_between(ins, action_index, i,
                                                    action_literal_reg)), None)
        if equals is None:
            continue
        if (equals + 3 >= len(ins) or not ins[equals + 1][1].get_name().startswith("move-result")
                or ins[equals + 2][1].get_name() != "if-nez"
                or _regs(ins[equals + 1][1]) != _regs(ins[equals + 2][1])):
            continue
        case = next(((i, _regs(ins[i][1])[0], _value(ins[i][1]))
                     for i in range(equals + 3, min(equals + 7, len(ins)))
                     if ins[i][1].get_name().startswith("const") and _regs(ins[i][1])
                     and isinstance(_value(ins[i][1]), int)), None)
        if case is None:
            continue
        _, case_reg, case_value = case
        for switch_offset, switch in ins:
            if switch.get_name() != "packed-switch" or _regs(switch) != [case_reg]:
                continue
            payload_at = switch_offset + 2 * _offset(switch) if _offset(switch) is not None else None
            payload = next((p for o, p in ins if o == payload_at), None)
            if payload is None or not hasattr(payload, "targets") or not hasattr(payload, "first_key"):
                continue
            slot = case_value - payload.first_key
            if not 0 <= slot < len(payload.targets):
                continue
            target = switch_offset + 2 * payload.targets[slot]
            start = next((i for i, (o, _) in enumerate(ins) if o == target), None)
            if start is None:
                continue
            segment = ins[start:start + 20]
            for extra_index, (extra_offset, extra) in enumerate(segment[:-1]):
                if _ref(extra) != GET_STRING_EXTRA or len(_regs(extra)) != 2:
                    continue
                moved = segment[extra_index + 1][1]
                if moved.get_name() != "move-result-object" or not _regs(moved):
                    continue
                value_reg = _regs(moved)[0]
                for setter_index, (_, setter) in enumerate(segment[extra_index + 2:],
                                                            start=extra_index + 2):
                    setter_ref, setter_regs = _ref(setter), _regs(setter)
                    if (setter.get_name().startswith("invoke-")
                            and "->" + setter_name + "(Ljava/lang/String;" in setter_ref
                            and len(setter_regs) >= 2 and setter_regs[1] == value_reg
                            and not _overwritten_between(segment, extra_index + 1,
                                                         setter_index, value_reg)):
                        return setter_ref, extra_offset, handler
    return None


def _settings_persistence(classes, run_ins, state_field, static_field):
    """Confirm that the same state field reaches a SharedPreferences write."""
    state_owner = state_field.split("->", 1)[0]
    for index, (_, call) in enumerate(run_ins):
        setter_ref = _ref(call)
        if (not call.get_name().startswith("invoke-") or "->" not in setter_ref
                or _params(setter_ref) != [state_owner]):
            continue
        if "->set" not in setter_ref or len(_regs(call)) != 2:
            continue
        state_reg = _regs(call)[1]
        earlier = run_ins[max(0, index - 8):index]
        if not any(previous.get_name() == "move-result-object" and _regs(previous) == [state_reg]
                   and previous_index > 0
                   and _getter_field(classes, _ref(earlier[previous_index - 1][1]), static_field)
                   for previous_index, (_, previous) in enumerate(earlier)):
            continue
        setter = _method(classes, setter_ref)
        instructions = _instructions(setter)
        if not instructions or _has_guard(instructions) or setter.get_code().get_ins_size() != 2:
            continue
        state_arg = setter.get_code().get_registers_size() - 1
        for field_index, (_, field_read) in enumerate(instructions):
            regs = _regs(field_read)
            if (field_read.get_name() != "iget-object" or _ref(field_read) != state_field
                    or len(regs) != 2 or regs[1] != state_arg):
                continue
            value_reg = regs[0]
            if any(_ref(write) == PUT_STRING and value_reg in _regs(write)
                   and not _overwritten_between(instructions, field_index, write_index, value_reg)
                   for write_index, (_, write) in enumerate(instructions[field_index + 1:],
                                                            start=field_index + 1)):
                if any(_ref(item) == "Landroid/content/SharedPreferences$Editor;->apply()V"
                       for _, item in instructions):
                    return True
    return False


def _runnable_storage(classes, setter_ref, state_field):
    setter = _method(classes, setter_ref)
    ins = _instructions(setter)
    if not ins or _has_guard(ins):
        return None
    code = setter.get_code()
    if code.get_ins_size() < 3:
        return None
    string_reg = code.get_registers_size() - code.get_ins_size() + 1
    for index, (_, item) in enumerate(ins):
        if item.get_name() != "new-instance" or not _regs(item):
            continue
        runnable_owner, runnable_reg = _ref(item), _regs(item)[0]
        runnable = classes.get(runnable_owner)
        if runnable is None or "Ljava/lang/Runnable;" not in runnable.get_interfaces():
            continue
        ctor_call = next(((_ref(call), _regs(call)) for _, call in ins[index + 1:index + 8]
                          if call.get_name().startswith("invoke-")
                          and _ref(call).startswith(runnable_owner + "-><init>(")
                          and runnable_reg in _regs(call) and string_reg in _regs(call)), None)
        if ctor_call is None or _params(ctor_call[0]).count("Ljava/lang/String;") != 1:
            continue
        string_index = _params(ctor_call[0]).index("Ljava/lang/String;")
        if len(ctor_call[1]) <= string_index + 1 or ctor_call[1][string_index + 1] != string_reg:
            continue
        if not any(_ref(call) == POST_DELAYED and runnable_reg in _regs(call)
                   for _, call in ins[index + 1:index + 18]):
            continue
        ctor = _method(classes, ctor_call[0])
        ctor_ins = _instructions(ctor)
        if ctor is None or ctor.get_code() is None:
            continue
        ctor_string_reg = (ctor.get_code().get_registers_size()
                           - ctor.get_code().get_ins_size() + 1 + string_index)
        ctor_this_reg = ctor.get_code().get_registers_size() - ctor.get_code().get_ins_size()
        string_field = next((_ref(call) for _, call in ctor_ins
                             if call.get_name() == "iput-object"
                             and _ref(call).startswith(runnable_owner + "->")
                             and _ref(call).endswith("Ljava/lang/String;")
                             and _regs(call) == [ctor_string_reg, ctor_this_reg]), None)
        if string_field is None:
            continue
        run = next((m for m in runnable.get_methods() if m.get_name() == "run" and m.get_descriptor() == "()V"), None)
        run_ins = _instructions(run)
        if not run_ins or _has_guard(run_ins):
            continue
        for field_index, (_, field_read) in enumerate(run_ins):
            if _ref(field_read) != string_field or field_read.get_name() != "iget-object":
                continue
            value_reg = _regs(field_read)[0]
            for new_index in range(max(0, field_index - 8), min(field_index + 10, len(run_ins))):
                new = run_ins[new_index][1]
                if new.get_name() != "new-instance" or not _regs(new):
                    continue
                state_owner, state_reg = _ref(new), _regs(new)[0]
                if not state_field.startswith(state_owner + "->"):
                    continue
                ctor_start = max(new_index, field_index) + 1
                constructor = next((_ref(call) for _, call in run_ins[ctor_start:ctor_start + 7]
                                    if call.get_name().startswith("invoke-")
                                    and _ref(call).startswith(state_owner + "-><init>(Ljava/lang/String;")
                                    and len(_regs(call)) >= 2 and _regs(call)[:2] == [state_reg, value_reg]), None)
                if constructor is None:
                    continue
                state_ctor = _method(classes, constructor)
                if not any(_ref(call) == state_field and call.get_name() == "iput-object"
                           for _, call in _instructions(state_ctor)):
                    continue
                for _, store in run_ins[ctor_start:ctor_start + 12]:
                    store_ref = _ref(store)
                    if (not store.get_name().startswith("invoke-")
                            or _regs(store) != [state_reg]
                            or "->" not in store_ref
                            or _params(store_ref) != [state_owner]):
                        continue
                    helper = _method(classes, store_ref)
                    helper_ins = _instructions(helper)
                    helper_arg = (helper.get_code().get_registers_size()
                                  - helper.get_code().get_ins_size()) if helper is not None else None
                    static_field = next((_ref(call) for _, call in helper_ins
                                         if call.get_name() == "sput-object"
                                         and _ref(call).endswith(state_owner)
                                         and _regs(call) == [helper_arg]), None)
                    if static_field is None:
                        continue
                    persisted = _settings_persistence(classes, run_ins, state_field, static_field)
                    return static_field, runnable_owner, persisted
    return None


def _getter_field(classes, getter_ref, static_field):
    getter = _method(classes, getter_ref)
    ins = _instructions(getter)
    for index, (_, item) in enumerate(ins):
        if item.get_name() != "sget-object" or _ref(item) != static_field or not _regs(item):
            continue
        reg = _regs(item)[0]
        if any(returned.get_name() == "return-object" and _regs(returned) == [reg]
               and not _overwritten_between(ins, index, return_index, reg)
               for return_index, (_, returned) in enumerate(ins[index + 1:], start=index + 1)):
            return True
    return False


def collect_intent_state_flows(manifest, dex_files):
    """Return static state identity evidence for matched service/Provider pairs."""
    candidates = _manifest_candidates(manifest)
    if not candidates:
        return []
    classes = {cls.get_name(): cls for _, dex in dex_files for cls in dex.get_classes()}
    dex_names = {cls.get_name(): name for name, dex in dex_files for cls in dex.get_classes()}
    records = []
    for service_owner, provider_owner, authority, permission in candidates:
        service, provider = classes.get(service_owner), classes.get(provider_owner)
        if service is None or provider is None:
            continue
        route = _uri_route(provider, authority)
        if route is None:
            continue
        path, code, route_offset = route
        stem = _camel(path)
        query = _query_value(classes, provider_owner, code, "get" + stem)
        action = manifest.get("package", "") + ".SET_" + path.upper()
        extra = _action_extra(service, action, "set" + stem)
        if query is None or extra is None:
            continue
        getter_ref, state_field, query_offset, query_method = query
        setter_ref, extra_offset, handler = extra
        storage = _runnable_storage(classes, setter_ref, state_field)
        if storage is None or not _getter_field(classes, getter_ref, storage[0]):
            continue
        static_field, runnable_owner, persisted = storage
        records.append({"provider_class": provider_owner, "service_class": service_owner,
                        "authority": authority, "path": path, "action": action,
                        "permission": permission, "extra_to_cursor_linked": True,
                        "settings_persistence_observed": persisted,
                        "runnable_class": runnable_owner,
                        "state_field": state_field, "static_field": static_field,
                        "service_location": _location(dex_names[service_owner], service_owner,
                                                      handler, extra_offset),
                        "code_location": _location(dex_names[provider_owner], provider_owner,
                                                   query_method, query_offset),
                        "route_offset": route_offset,
                        "analysis": "bounded_apk_static_evidence", "runtime_verified": False})
    return records


def assess_intent_state_exposure(document):
    """Report only linked state flow with a resolved normal Provider permission."""
    if document.get("collection_status") != "complete":
        return []
    findings = []
    for provider in document.get("providers", []):
        if (provider.get("enabled") is not True or provider.get("exported") is not True
                or provider.get("path_permissions") or provider.get("permission_resolution") == "unresolved"):
            continue
        read = provider.get("permission_requirements", {}).get("read", {})
        level = read.get("protection") or {}
        if (read.get("resolution") != "resolved" or level.get("base") != "normal"
                or level.get("flags") or level.get("status") != "resolved"):
            continue
        for record in provider.get("intent_state_flow_evidence", []):
            if (not record.get("extra_to_cursor_linked")
                    or provider.get("authority") != record.get("authority")
                    or "L" + provider.get("name", "").replace(".", "/") + ";" != record.get("provider_class")
                    or read.get("name") != record.get("permission")):
                continue
            findings.append({"code": "normal_permission_intent_state_query",
                             "finding_status": "suspected", "analysis_kind": "apk_static",
                             "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                             "authority": provider["authority"], "provider": provider["name"],
                             "operation": "query", "columns": [],
                             "candidate_uri": "content://" + provider["authority"] + "/" + record["path"],
                             "code_location": record["code_location"],
                             "service_location": record["service_location"],
                             "action": record["action"], "permission_name": record["permission"],
                             "settings_persistence_observed": record["settings_persistence_observed"],
                             "evidence": ["exported_service_and_provider_share_normal_permission",
                                          "intent_string_extra_reaches_delayed_state_object",
                                          "same_state_field_reaches_provider_cursor"],
                             "limitation": ("Static suspicion only. Service delivery, caller permission grant, "
                                            "the delayed task and the returned row were not exercised; "
                                            "concurrent state changes may affect the returned value.")})
    return findings
