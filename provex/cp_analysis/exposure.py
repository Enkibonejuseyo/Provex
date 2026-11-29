"""Evidence for public Provider queries that return sensitive cursor data.

This is an APK-only suspicion. It does not claim that a caller obtained rows.
"""
from urllib.parse import urlsplit

SENSITIVE_COLUMNS = frozenset({
    "phone", "phone_number", "phone_numbers", "email", "emails",
    "email_address", "email_addresses", "birthdays", "anniversaries",
})
IDENTITY_COLUMNS = frozenset({"name", "display_name", "contact_name"})
DEVICE_IDENTIFIERS = frozenset({"device_id", "server_device_id", "device_token"})
SENSITIVE_TABLES = frozenset({"tasks", "notes", "contacts", "messages", "accounts"})
ACCESS_APIS = (
    "->checkCallingPermission(", "->enforceCallingPermission(",
    "->checkCallingOrSelfPermission(", "->enforceCallingOrSelfPermission(",
    "->getCallingPackage(", "Landroid/os/Binder;->getCallingUid(",
)


def _reference(instruction):
    return next((operand[2].replace(" ", "") for operand in reversed(instruction.get_operands() or ())
                 if len(operand) > 2 and isinstance(operand[2], str)), "")


def _registers(instruction):
    return [operand[1] for operand in instruction.get_operands() or () if operand[0] == 0]


def collect_query_methods(dex_files, provider_classes):
    """Record only direct query implementations in manifest-declared classes."""
    declared = set(provider_classes)
    records = []
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            if cls.get_name() not in declared:
                continue
            for method in cls.get_methods():
                if method.get_name() != "query" or method.get_code() is None:
                    continue
                descriptor = method.get_descriptor().replace(" ", "")
                if not descriptor.endswith(")Landroid/database/Cursor;"):
                    continue
                instructions = list(method.get_instructions_idx())
                if len(instructions) > 10000:
                    continue
                calls = [_reference(instruction) for _, instruction in instructions
                         if instruction.get_name().startswith("invoke-")]
                returned = {_registers(instruction)[0] for _, instruction in instructions
                            if instruction.get_name() == "return-object" and _registers(instruction)}
                cursor_registers = set()
                database_registers = set()
                for index, (_, instruction) in enumerate(instructions):
                    if not instruction.get_name().startswith("invoke-"):
                        continue
                    reference = _reference(instruction)
                    if reference.startswith("Landroid/database/MatrixCursor;-><init>("):
                        registers = _registers(instruction)
                        if registers:
                            cursor_registers.add(registers[0])
                    if reference.startswith(("Landroid/database/sqlite/SQLiteQueryBuilder;->query(",
                                             "Landroid/database/sqlite/SQLiteDatabase;->query(")):
                        if index + 1 < len(instructions):
                            next_instruction = instructions[index + 1][1]
                            if next_instruction.get_name() == "move-result-object":
                                registers = _registers(next_instruction)
                                if registers:
                                    database_registers.add(registers[0])
                strings = sorted({value.lower() for _, instruction in instructions
                                  if instruction.get_name().startswith("const-string")
                                  for operand in (instruction.get_operands() or ())
                                  for value in (operand[2:] if len(operand) > 2 else ())
                                  if isinstance(value, str) and value.lower() in
                                  SENSITIVE_COLUMNS | IDENTITY_COLUMNS | DEVICE_IDENTIFIERS |
                                  SENSITIVE_TABLES})
                records.append({
                    "code_location": {"dex_file": dex_name, "class_name": cls.get_name(),
                                      "method_name": "query", "method_descriptor": method.get_descriptor(),
                                      "offset": 0},
                    "cursor_created": any(call.startswith("Landroid/database/MatrixCursor;-><init>(")
                                          for call in calls),
                    "row_populated": any(call.startswith(("Landroid/database/MatrixCursor;->addRow(",
                                                               "Landroid/database/MatrixCursor$RowBuilder;->add("))
                                         for call in calls),
                    "cursor_returned": bool(cursor_registers & returned),
                    "direct_access_check": any(marker in call for marker in ACCESS_APIS for call in calls),
                    "sensitive_columns": strings,
                    "database_query": any(call.startswith((
                        "Landroid/database/sqlite/SQLiteQueryBuilder;->query(",
                        "Landroid/database/sqlite/SQLiteDatabase;->query(")) for call in calls),
                    "database_cursor_returned": bool(database_registers & returned),
                })
    return records


def assess_exposure(document):
    """Use manifest access and direct cursor construction as a suspicion gate."""
    findings = []
    if document.get("collection_status") != "complete":
        return findings
    for provider in document["providers"]:
        if (provider.get("enabled") is not True or provider.get("exported") is not True
                or provider.get("read_permission") is not None
                or provider.get("permission_resolution") == "unresolved"
                or provider.get("path_permissions")):
            continue
        for method in provider.get("query_method_evidence", []):
            columns = {column.lower() for column in method["sensitive_columns"]}
            if method["direct_access_check"]:
                continue
            personal_cursor = (method["cursor_created"] and method["row_populated"]
                               and method["cursor_returned"]
                               and bool(columns & IDENTITY_COLUMNS)
                               and bool(columns & SENSITIVE_COLUMNS))
            identifier_cursor = (method["cursor_created"] and method["row_populated"]
                                 and method["cursor_returned"]
                                 and bool(columns & DEVICE_IDENTIFIERS))
            table_uris = {urlsplit(uri).path.strip("/").rsplit("/", 1)[-1].lower(): uri
                          for uri in provider.get("uri_candidates", [])}
            database_cursor = (method.get("database_query") is True
                               and method.get("database_cursor_returned") is True
                               and bool(columns & SENSITIVE_TABLES & table_uris.keys()))
            if not (personal_cursor or identifier_cursor or database_cursor):
                continue
            kind = ("sensitive_database_query" if database_cursor else
                    "sensitive_identifier_cursor" if identifier_cursor and not personal_cursor else
                    "sensitive_personal_cursor")
            matched = columns & table_uris.keys()
            uri = (table_uris[sorted(matched)[0]] if matched else
                   "content://" + provider["authority"])
            findings.append({
                "code": "unprotected_" + kind,
                "finding_status": "suspected", "analysis_kind": "apk_static",
                "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                "authority": provider["authority"], "provider": provider["name"],
                "operation": "query", "candidate_uri": uri,
                "candidate_uri_source": ("apk_code_or_matcher" if matched else
                                         "authority_root_inferred"),
                "code_location": method["code_location"],
                "columns": sorted(columns),
                "evidence": ["exported_provider", "no_manifest_read_permission",
                             "sensitive_query_method"] + (["sqlite_query_and_matching_uri"] if database_cursor
                                                          else ["matrix_cursor_rows_populated"]),
                "limitation": ("Static suspicion; URI reachability, helper access checks, "
                               "caller access and returned rows were not tested."),
            })
    return findings


def assess_unprotected_uri_file_paths(document):
    """Flag an unprotected Provider's URI path reaching a file open sink."""
    findings = []
    if document.get("collection_status") != "complete":
        return findings
    for provider in document["providers"]:
        if (provider.get("enabled") is not True or provider.get("exported") is not True
                or provider.get("read_permission") is not None
                or provider.get("write_permission") is not None
                or provider.get("permission_resolution") == "unresolved"
                or provider.get("path_permissions")):
            continue
        if any(marker in api for method in provider.get("file_access_methods", [])
               for api in method.get("invoked_apis", []) for marker in ACCESS_APIS):
            continue
        for flow in provider.get("input_analysis", {}).get("flows", []):
            source, sink = flow.get("source", {}), flow.get("sink", {})
            if (flow.get("category") != "file" or flow.get("operation") != "read"
                    or source.get("location") != "uri_path"
                    or source.get("source_api") != "Landroid/net/Uri;->getPath()Ljava/lang/String;"
                    or sink.get("api") != "Landroid/os/ParcelFileDescriptor;->open(Ljava/io/File;I)Landroid/os/ParcelFileDescriptor;"
                    or sink.get("role") != "file_path"
                    or flow.get("confidence") != "medium"
                    or flow.get("transformations") != ["file_construction"]
                    or flow.get("path_conditions")):
                continue
            findings.append({
                "code": "unprotected_uri_path_file_open",
                "finding_status": "suspected", "analysis_kind": "apk_static",
                "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                "authority": provider["authority"], "provider": provider["name"],
                "operation": "openFile", "candidate_uri": "content://" + provider["authority"],
                "code_location": sink["code_location"],
                "source_code_location": source.get("code_location"),
                "evidence": ["exported_provider", "no_manifest_permissions",
                             "uri_path_to_file_open"],
                "limitation": ("Static may-flow; reachable file paths, helper access checks, "
                               "caller access and returned bytes were not tested."),
            })
    return findings
