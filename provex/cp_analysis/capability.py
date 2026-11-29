"""Conservative evidence for exposed Provider queries of device identifiers.

This intentionally requires a URI-independent query, a sensitive column in a
projection map, and the same SQLiteQueryBuilder's cursor returned directly.
The APK-only result does not assert that a database row exists or was read.
"""

import re

QUERY_DESCRIPTOR = ("(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;"
                    "[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;")
SET_TABLES = "Landroid/database/sqlite/SQLiteQueryBuilder;->setTables(Ljava/lang/String;)V"
SET_PROJECTION = "Landroid/database/sqlite/SQLiteQueryBuilder;->setProjectionMap(Ljava/util/Map;)V"
SQLITE_QUERY = "Landroid/database/sqlite/SQLiteQueryBuilder;->query("
MAP_PUT = "Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"
SENSITIVE = re.compile(r"(?:^|[_-])m?(?:macaddress|deviceid|serialnumber|password|passwd|secret|token)(?:$|[_-])", re.I)
ACCESS_CHECKS = ("->checkCallingPermission(", "->enforceCallingPermission(",
                 "->checkCallingOrSelfPermission(", "->enforceCallingOrSelfPermission(",
                 "->getCallingPackage(", "Landroid/os/Binder;->getCallingUid(")


def _reference(instruction):
    return next((part[2].replace(" ", "") for part in reversed(instruction.get_operands() or ())
                 if len(part) > 2 and isinstance(part[2], str)), "")


def _registers(instruction):
    return [part[1] for part in instruction.get_operands() or () if part[0] == 0]


def _literal(instruction):
    return next((part[2] for part in instruction.get_operands() or ()
                 if len(part) > 2 and isinstance(part[2], str)), None)


def _enum_columns(dex_files, owners):
    """Resolve enum-like static objects constructed with a column-name string."""
    columns = {}
    for _, dex in dex_files:
        for cls in dex.get_classes():
            if cls.get_name() not in owners:
                continue
            for method in cls.get_methods():
                if method.get_name() != "<clinit>" or method.get_code() is None:
                    continue
                instructions = list(method.get_instructions_idx())
                if len(instructions) > 10000 or any(ins.get_name().startswith(("if-", "goto"))
                                                   for _, ins in instructions):
                    continue
                strings, allocated, initialized = {}, set(), {}
                for _, instruction in instructions:
                    name, regs = instruction.get_name(), _registers(instruction)
                    if name.startswith("const-string") and regs:
                        allocated.discard(regs[0])
                        initialized.pop(regs[0], None)
                        strings[regs[0]] = _literal(instruction)
                    elif name == "new-instance" and regs:
                        strings.pop(regs[0], None)
                        allocated.add(regs[0])
                        initialized.pop(regs[0], None)
                    elif name == "invoke-direct" and len(regs) >= 3 and regs[0] in allocated:
                        reference = _reference(instruction)
                        if reference.endswith("<init>(Ljava/lang/String;Ljava/lang/String;)V"):
                            column = strings.get(regs[-1])
                            if isinstance(column, str):
                                initialized[regs[0]] = column
                    elif name.startswith("sput-object") and regs:
                        column = initialized.get(regs[0])
                        if column:
                            columns[_reference(instruction)] = column
                    elif (regs and not name.startswith(("invoke-", "if-", "goto", "return", "throw",
                                                       "iput", "sput", "aput", "monitor",
                                                       "filled-new-array"))):
                        strings.pop(regs[0], None)
                        allocated.discard(regs[0])
                        initialized.pop(regs[0], None)
    return columns


def _query_method(method, location, enum_columns):
    code = method.get_code()
    if code is None or code.get_ins_size() != 6:
        return None
    instructions = list(method.get_instructions_idx())
    if (len(instructions) > 10000 or code.get_tries_size()
            or any(ins.get_name().startswith(("if-", "goto")) or
                   ins.get_name() in ("packed-switch", "sparse-switch")
                   for _, ins in instructions)
            or any(marker in _reference(ins) for _, ins in instructions
                   if ins.get_name().startswith("invoke-") for marker in ACCESS_CHECKS)):
        return None
    uri_register = code.get_registers_size() - code.get_ins_size() + 1
    if any(uri_register in _registers(ins) for _, ins in instructions):
        return None
    values, builders, maps, map_columns = {}, set(), set(), {}
    builder_tables, builder_projection = {}, {}
    def forget(register):
        values.pop(register, None)
        builders.discard(register)
        builder_tables.pop(register, None)
        builder_projection.pop(register, None)
        maps.discard(register)
        map_columns.pop(register, None)
    for index, (offset, instruction) in enumerate(instructions):
        name, regs, reference = instruction.get_name(), _registers(instruction), _reference(instruction)
        if name.startswith("const-string") and regs:
            forget(regs[0])
            values[regs[0]] = _literal(instruction)
        elif name == "new-instance" and regs:
            forget(regs[0])
            if reference == "Landroid/database/sqlite/SQLiteQueryBuilder;":
                builders.add(regs[0])
            elif reference in ("Ljava/util/HashMap;", "Ljava/util/ArrayMap;"):
                maps.add(regs[0])
                map_columns[regs[0]] = set()
        elif name.startswith("sget-object") and regs:
            forget(regs[0])
            values[regs[0]] = enum_columns.get(reference)
        elif name.startswith("iget-object") and len(regs) >= 2:
            value = values.get(regs[1]) if reference.endswith("Ljava/lang/String;") else None
            forget(regs[0])
            values[regs[0]] = value
        elif name.startswith("move-object") and len(regs) >= 2:
            value = values.get(regs[1])
            forget(regs[0])
            values[regs[0]] = value
        elif name.startswith("invoke-"):
            if reference == MAP_PUT and len(regs) >= 3 and regs[0] in maps:
                key, value = values.get(regs[1]), values.get(regs[2])
                if isinstance(key, str) and key == value:
                    map_columns[regs[0]].add(key)
            elif reference == SET_TABLES and len(regs) >= 2 and regs[0] in builders:
                table = values.get(regs[1])
                if isinstance(table, str) and table:
                    builder_tables[regs[0]] = table
            elif reference == SET_PROJECTION and len(regs) >= 2 and regs[0] in builders and regs[1] in maps:
                builder_projection[regs[0]] = set(map_columns[regs[1]])
            elif reference.startswith(SQLITE_QUERY) and regs and regs[0] in builders:
                builder = regs[0]
                sensitive = sorted(column for column in builder_projection.get(builder, ())
                                   if SENSITIVE.search(column))
                if not builder_tables.get(builder) or not sensitive or index + 2 >= len(instructions):
                    continue
                next_instruction = instructions[index + 1][1]
                returned = instructions[index + 2][1]
                if (next_instruction.get_name() != "move-result-object"
                        or returned.get_name() != "return-object"
                        or _registers(next_instruction) != _registers(returned)
                        or len([1 for _, ins in instructions if ins.get_name() == "return-object"]) != 1):
                    continue
                return {"code_location": {**location, "offset": offset},
                        "table": builder_tables[builder], "sensitive_columns": sensitive,
                        "root_uri_reachable": True, "database_cursor_returned": True,
                        "projection_map_connected": True,
                        "analysis": "bounded_apk_static_evidence", "runtime_verified": False}
        elif (regs and not name.startswith(("if-", "goto", "return", "throw", "iput", "sput",
                                             "aput", "monitor", "filled-new-array"))):
            # Unknown register-writing instruction invalidates any earlier
            # literal, enum column, map, or builder associated with its output.
            forget(regs[0])
    return None


def collect_capability_queries(dex_files, provider_classes):
    """Find query methods with a direct root URI to sensitive DB cursor path."""
    declared = set(provider_classes)
    query_methods = []
    field_owners = set()
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            if cls.get_name() not in declared:
                continue
            for method in cls.get_methods():
                if (method.get_name() != "query" or
                        method.get_descriptor().replace(" ", "") != QUERY_DESCRIPTOR or
                        method.get_code() is None):
                    continue
                query_methods.append((dex_name, cls.get_name(), method))
                field_owners.update(reference.split("->", 1)[0]
                                    for _, instruction in method.get_instructions_idx()
                                    if instruction.get_name().startswith("sget-object")
                                    for reference in (_reference(instruction),)
                                    if "->" in reference)
    enum_columns = _enum_columns(dex_files, field_owners)
    records = []
    for dex_name, owner, method in query_methods:
        location = {"dex_file": dex_name, "class_name": owner,
                    "method_name": "query", "method_descriptor": method.get_descriptor()}
        record = _query_method(method, location, enum_columns)
        if record:
            records.append(record)
    return records


def assess_capability_exposure(document):
    """Require a public, unprotected Provider and complete APK query evidence."""
    if document.get("collection_status") != "complete":
        return []
    findings = []
    for provider in document.get("providers", []):
        if (provider.get("enabled") is not True or provider.get("exported") is not True
                or provider.get("read_permission") is not None
                or provider.get("permission_resolution") == "unresolved"
                or provider.get("path_permissions")):
            continue
        for evidence in provider.get("capability_query_evidence", []):
            if not (evidence.get("root_uri_reachable") and evidence.get("database_cursor_returned")
                    and evidence.get("projection_map_connected")
                    and evidence.get("sensitive_columns")):
                continue
            findings.append({
                "code": "unprotected_device_identifier_query",
                "finding_status": "suspected", "analysis_kind": "apk_static",
                "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                "authority": provider["authority"], "provider": provider["name"],
                "operation": "query", "candidate_uri": "content://" + provider["authority"] + "/",
                "code_location": evidence["code_location"], "table": evidence["table"],
                "columns": evidence["sensitive_columns"],
                "evidence": ["exported_provider", "no_manifest_read_permission",
                             "root_uri_independent_query", "sensitive_projection_map",
                             "same_sqlite_builder_cursor_returned"],
                "limitation": ("Static suspicion only; rows, URI access from an ordinary app, "
                               "and disclosure were not tested. A projected device identifier "
                               "does not establish disclosure of passwords."),
            })
    return findings
