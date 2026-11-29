"""Bounded static evidence for decoded URI proxy streams in a Provider.

This detects a specific connected structure: QP URI query data is decoded
into an item URI, routed by its ``file`` scheme to a filesystem adapter, and
read through a proxy file descriptor.  It does not execute the APK.
"""

QP = "QP"
URI_KEY = "URI"
FILE_HASH = 3143036  # Java String.hashCode("file")
OPEN_FILE_PREFIX = "(Landroid/net/Uri;Ljava/lang/String;"
PFD_RETURN = ")Landroid/os/ParcelFileDescriptor;"
GET_QUERY = "Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;"
BASE64_DECODE = "Landroid/util/Base64;->decode(Ljava/lang/String;I)[B"
STRING_BYTES = "Ljava/lang/String;-><init>([B)V"
URI_PARSE = "Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;"
URI_PATH = "Landroid/net/Uri;->getPath()Ljava/lang/String;"
FILE_NEW = "Ljava/io/File;-><init>(Ljava/lang/String;)V"
READ_FILE = "Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V"
WRITE_FILE = "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V"
BLOCKING_APIS = ("->checkCallingPermission(", "->enforceCallingPermission(",
                 "->checkCallingOrSelfPermission(", "->enforceCallingOrSelfPermission(",
                 "->getCallingPackage(", "Landroid/os/Binder;->getCallingUid(",
                 "->checkUriPermission(", "->enforceUriPermission(",
                 "Landroid/net/Uri;->getAuthority(", "Landroid/net/Uri;->getHost(",
                 "Landroid/content/UriMatcher;->match(",
                 "Ljava/io/File;->getCanonicalPath(", "Ljava/io/File;->getCanonicalFile(",
                 "Ljava/io/File;->getAbsolutePath(", "Ljava/lang/String;->startsWith(",
                 "Ljava/nio/file/Path;->startsWith(")


def _reference(instruction):
    return next((part[2].replace(" ", "") for part in reversed(instruction.get_operands() or ())
                 if len(part) > 2 and isinstance(part[2], str)), "")


def _registers(instruction):
    return [part[1] for part in instruction.get_operands() or () if part[0] == 0]


def _literal(instruction):
    return next((part[2] for part in instruction.get_operands() or ()
                 if len(part) > 2 and isinstance(part[2], str)), None)


def _overwritten_between(instructions, producer, consumer, register):
    """Reject a local value if an intervening instruction replaces it."""
    no_destination = ("invoke-", "if-", "goto", "return", "iput", "sput", "aput",
                      "throw", "monitor", "nop", "filled-new-array")
    for _, instruction in instructions[producer + 1:consumer]:
        regs = _registers(instruction)
        if regs and regs[0] == register and not instruction.get_name().startswith(no_destination):
            return True
    return False


def _calls(instructions):
    return [_reference(ins) for _, ins in instructions if ins.get_name().startswith("invoke-")]


def _has_guard(instructions):
    return any(any(marker in call for marker in BLOCKING_APIS) for call in _calls(instructions))


def _method_key(owner, method):
    return (owner + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")


def _location(dex_name, owner, method, offset=0):
    return {"dex_file": dex_name, "class_name": owner, "method_name": method.get_name(),
            "method_descriptor": method.get_descriptor(), "offset": offset}


def _qp_item_field(method, instructions):
    """Match a QP arm whose URI argument reaches an item Uri field."""
    code = method.get_code()
    if (code is None or code.get_ins_size() != 1 or len(instructions) > 10000
            or _has_guard(instructions)
            or any("Landroid/net/Uri;->getScheme(" in call for call in _calls(instructions))):
        return None
    uri_reg = code.get_registers_size() - 1
    for index, (offset, instruction) in enumerate(instructions):
        if _reference(instruction) != GET_QUERY:
            continue
        regs = _registers(instruction)
        if len(regs) != 2 or regs[0] != uri_reg or index + 1 >= len(instructions):
            continue
        key_reg = regs[1]
        before = instructions[max(0, index - 64):index]
        keys = [(pos, _registers(ins)) for pos, (_, ins) in enumerate(before)
                if ins.get_name().startswith("const-string") and _literal(ins) == URI_KEY]
        if (not keys or key_reg not in keys[-1][1]
                or _overwritten_between(before, keys[-1][0], len(before), key_reg)):
            continue
        if not any(ins.get_name().startswith("const-string") and _literal(ins) == QP
                   for _, ins in before[:keys[-1][0]]):
            continue
        # The QP literal must be used to compare a URI path segment.  A stray
        # string constant in the method is insufficient evidence of this arm.
        qp_index = next((pos for pos, (_, ins) in enumerate(before[:keys[-1][0]])
                         if ins.get_name().startswith("const-string") and _literal(ins) == QP), None)
        if qp_index is None:
            continue
        path_calls = _calls(before[:qp_index + 1])
        qp_regs = _registers(before[qp_index][1])
        qp_equals = any(_reference(ins) == "Ljava/lang/String;->equals(Ljava/lang/Object;)Z"
                        and qp_regs and _registers(ins) and _registers(ins)[0] == qp_regs[0]
                        and not _overwritten_between(before, qp_index, pos, qp_regs[0])
                        for pos, (_, ins) in enumerate(before[qp_index + 1:keys[-1][0]],
                                                      start=qp_index + 1))
        if ("Landroid/net/Uri;->getPathSegments()Ljava/util/List;" not in path_calls
                or "Ljava/util/List;->get(I)Ljava/lang/Object;" not in _calls(before[:keys[-1][0]])
                or not qp_equals):
            continue
        result = instructions[index + 1][1]
        if result.get_name() != "move-result-object" or not _registers(result):
            continue
        encoded = _registers(result)[0]
        for decode_index in range(index + 2, min(index + 14, len(instructions) - 5)):
            decode = instructions[decode_index][1]
            if _reference(decode) != BASE64_DECODE or not _registers(decode) or _registers(decode)[0] != encoded:
                continue
            if _overwritten_between(instructions, index + 1, decode_index, encoded):
                continue
            binary = instructions[decode_index + 1][1]
            if binary.get_name() != "move-result-object" or not _registers(binary):
                continue
            byte_reg = _registers(binary)[0]
            for ctor_index in range(decode_index + 2, min(decode_index + 8, len(instructions) - 3)):
                ctor = instructions[ctor_index][1]
                ctor_regs = _registers(ctor)
                if _reference(ctor) != STRING_BYTES or len(ctor_regs) != 2 or ctor_regs[1] != byte_reg:
                    continue
                if _overwritten_between(instructions, decode_index + 1, ctor_index, byte_reg):
                    continue
                string_reg = ctor_regs[0]
                for parse_index in range(ctor_index + 1, min(ctor_index + 7, len(instructions) - 2)):
                    parse = instructions[parse_index][1]
                    if _reference(parse) != URI_PARSE or _registers(parse) != [string_reg]:
                        continue
                    if _overwritten_between(instructions, ctor_index, parse_index, string_reg):
                        continue
                    parsed = instructions[parse_index + 1][1]
                    if parsed.get_name() != "move-result-object" or not _registers(parsed):
                        continue
                    uri_value = _registers(parsed)[0]
                    for field_index in range(parse_index + 2, min(parse_index + 7, len(instructions))):
                        field = instructions[field_index][1]
                        field_ref = _reference(field)
                        if (field.get_name() == "iput-object" and _registers(field)
                                and _registers(field)[0] == uri_value
                                and not _overwritten_between(instructions, parse_index + 1,
                                                             field_index, uri_value)
                                and field_ref.endswith("Landroid/net/Uri;")):
                            return {"field": field_ref, "offset": offset}
    return None


def _returned_call(instructions, reference):
    for index, (offset, ins) in enumerate(instructions):
        if _reference(ins) != reference or index + 2 >= len(instructions):
            continue
        moved, returned = instructions[index + 1][1], instructions[index + 2][1]
        if (moved.get_name() == "move-result-object" and returned.get_name() == "return-object"
                and _registers(moved) == _registers(returned)):
            return offset
    return None


def _proxy_chain(instructions, owner, methods, classes):
    """Require the parsed Item and its URI to reach the proxy callback."""
    for item_index, (_, item_call) in enumerate(instructions[:-1]):
        item_ref = _reference(item_call)
        if (not item_call.get_name().startswith("invoke-") or not item_ref.startswith(owner + "->")
                or item_ref not in methods or item_index + 1 >= len(instructions)):
            continue
        moved_item = instructions[item_index + 1][1]
        if moved_item.get_name() != "move-result-object" or not _registers(moved_item):
            continue
        item_reg = _registers(moved_item)[0]
        for field_index in range(item_index + 2, min(item_index + 12, len(instructions))):
            field = instructions[field_index][1]
            field_regs, field_ref = _registers(field), _reference(field)
            if (field.get_name() != "iget-object" or len(field_regs) != 2
                    or field_regs[1] != item_reg or not field_ref.endswith("Landroid/net/Uri;")):
                continue
            uri_reg = field_regs[0]
            for factory_index in range(field_index + 1, min(field_index + 12, len(instructions) - 1)):
                factory = instructions[factory_index][1]
                factory_ref = _reference(factory)
                if (not factory.get_name().startswith("invoke-")
                        or not factory_ref.startswith(owner + "->")
                        or factory_ref not in methods or uri_reg not in _registers(factory)):
                    continue
                moved_adapter = instructions[factory_index + 1][1]
                if moved_adapter.get_name() != "move-result-object" or not _registers(moved_adapter):
                    continue
                adapter_reg = _registers(moved_adapter)[0]
                for callback_index in range(factory_index + 2, min(factory_index + 40, len(instructions))):
                    callback_new = instructions[callback_index][1]
                    callback_owner = _reference(callback_new)
                    callback_regs = _registers(callback_new)
                    if (callback_new.get_name() != "new-instance" or not callback_regs
                            or callback_owner not in classes
                            or classes[callback_owner].get_superclassname()
                            != "Landroid/os/ProxyFileDescriptorCallback;"):
                        continue
                    callback_reg = callback_regs[0]
                    ctor_ref = callback_owner + "-><init>("
                    ctor = next((ins for _, ins in instructions[callback_index + 1:callback_index + 8]
                                 if (ins.get_name().startswith("invoke-")
                                     and _reference(ins).startswith(ctor_ref)
                                     and {callback_reg, item_reg, adapter_reg}
                                     <= set(_registers(ins)))), None)
                    if ctor is None:
                        continue
                    for descriptor_index in range(callback_index + 1,
                                                  min(callback_index + 18, len(instructions) - 2)):
                        descriptor_call = instructions[descriptor_index][1]
                        descriptor_ref = _reference(descriptor_call)
                        if (not descriptor_call.get_name().startswith("invoke-")
                                or "Landroid/os/ProxyFileDescriptorCallback;" not in descriptor_ref
                                or not descriptor_ref.endswith(PFD_RETURN)
                                or callback_reg not in _registers(descriptor_call)):
                            continue
                        moved = instructions[descriptor_index + 1][1]
                        returned = instructions[descriptor_index + 2][1]
                        if (moved.get_name() == "move-result-object"
                                and returned.get_name() == "return-object"
                                and _registers(moved) == _registers(returned)):
                            return item_ref, field_ref, factory_ref, callback_owner
    return None


def _file_adapter(classes, adapter_factory):
    """Resolve the file-scheme hash branch to its filesystem adapter class."""
    owner = adapter_factory.split("->", 1)[0]
    cls = classes.get(owner)
    if cls is None:
        return None
    file_fields = set()
    for field in cls.get_fields():
        value = field.get_init_value()
        if (field.get_access_flags() & 0x18 == 0x18 and value is not None
                and type(value.get_value()) is int and value.get_value() == FILE_HASH):
            file_fields.add((owner + "->" + field.get_name() + field.get_descriptor()).replace(" ", ""))
    if not file_fields:
        return None
    method = next((m for m in cls.get_methods() if _method_key(owner, m) == adapter_factory), None)
    if method is None or method.get_code() is None:
        return None
    ins = list(method.get_instructions_idx())
    if len(ins) > 10000 or _has_guard(ins):
        return None
    refs = [_reference(item) for _, item in ins]
    if ("Landroid/net/Uri;->getScheme()Ljava/lang/String;" not in refs
            or "Ljava/lang/String;->hashCode()I" not in refs):
        return None
    for index, (_, item) in enumerate(ins):
        if item.get_name().startswith("sget") and _reference(item) in file_fields:
            tail = ins[index + 1:index + 8]
            if not any(j.get_name().startswith("if-") for _, j in tail):
                continue
            for _, candidate in tail:
                if candidate.get_name() == "new-instance":
                    adapter = _reference(candidate)
                    if adapter in classes and any(j.get_name() == "return-object"
                                                  for _, j in tail):
                        return adapter
    return None


def _adapter_file_operations(cls, callback_methods):
    operations = []
    for method in cls.get_methods():
        if method.get_code() is None:
            continue
        signature = method.get_name() + method.get_descriptor().replace(" ", "")
        if signature not in callback_methods:
            continue
        ins = list(method.get_instructions_idx())
        if len(ins) > 10000 or _has_guard(ins):
            continue
        for index, (_, item) in enumerate(ins):
            if _reference(item) != URI_PATH or index + 1 >= len(ins):
                continue
            result = ins[index + 1][1]
            if result.get_name() != "move-result-object" or not _registers(result):
                continue
            path_reg = _registers(result)[0]
            for file_index in range(index + 2, min(index + 10, len(ins))):
                file_ctor = ins[file_index][1]
                regs = _registers(file_ctor)
                if (_reference(file_ctor) != FILE_NEW or len(regs) != 2
                        or regs[1] != path_reg
                        or _overwritten_between(ins, index + 1, file_index, path_reg)):
                    continue
                file_reg = regs[0]
                for stream_index in range(file_index + 1, min(file_index + 20, len(ins))):
                    stream_ctor = ins[stream_index][1]
                    stream_regs = _registers(stream_ctor)
                    if (len(stream_regs) != 2 or stream_regs[1] != file_reg
                            or _overwritten_between(ins, file_index, stream_index, file_reg)):
                        continue
                    if _reference(stream_ctor) == READ_FILE:
                        operations.append("read")
                    if _reference(stream_ctor) == WRITE_FILE:
                        operations.append("write")
    return sorted(set(operations))


def collect_qp_stream_methods(dex_files, provider_classes):
    """Find a connected decoded-URI-to-local-file proxy path in APK DEX."""
    declared = set(provider_classes)
    classes = {cls.get_name(): cls for _, dex in dex_files for cls in dex.get_classes()}
    # Most APKs have no such Provider.  Only index every method after a
    # declared Provider itself exposes openFile and contains a QP path arm.
    candidate_owners = []
    for owner in declared:
        cls = classes.get(owner)
        if cls is None:
            continue
        has_entry = any(method.get_name() == "openFile"
                        and method.get_descriptor().replace(" ", "").startswith(OPEN_FILE_PREFIX)
                        and method.get_code() is not None for method in cls.get_methods())
        has_qp = any(method.get_code() is not None
                     and any(ins.get_name().startswith("const-string") and _literal(ins) == QP
                             for _, ins in method.get_instructions_idx())
                     for method in cls.get_methods()) if has_entry else False
        if has_entry and has_qp:
            candidate_owners.append(owner)
    if not candidate_owners:
        return []
    methods = {_method_key(owner, method): (dex_name, method, list(method.get_instructions_idx()))
               for dex_name, dex in dex_files for cls in dex.get_classes()
               for owner in (cls.get_name(),) for method in cls.get_methods()
               if method.get_code() is not None}
    records = []
    for owner in candidate_owners:
        cls = classes.get(owner)
        if cls is None:
            continue
        found = False
        for entry in cls.get_methods():
            descriptor = entry.get_descriptor().replace(" ", "")
            if (entry.get_name() != "openFile" or not descriptor.startswith(OPEN_FILE_PREFIX)
                    or not descriptor.endswith(PFD_RETURN) or entry.get_code() is None):
                continue
            entry_key = _method_key(owner, entry)
            dex_name, _, entry_ins = methods[entry_key]
            if len(entry_ins) > 10000 or _has_guard(entry_ins):
                continue
            for proxy_ref in _calls(entry_ins):
                if not proxy_ref.startswith(owner + "->") or proxy_ref not in methods:
                    continue
                if _returned_call(entry_ins, proxy_ref) is None:
                    continue
                _, _, proxy_ins = methods[proxy_ref]
                if _has_guard(proxy_ins):
                    continue
                chain = _proxy_chain(proxy_ins, owner, methods, classes)
                if chain is None:
                    continue
                item_ref, item_field, factory_ref, callback_owner = chain
                item_method = next(((key, evidence) for key, (_, method, ins) in methods.items()
                                    if key == item_ref
                                    for evidence in (_qp_item_field(method, ins),)
                                    if evidence is not None), None)
                if item_method is None or item_method[1]["field"] != item_field:
                    continue
                if _has_guard(methods[factory_ref][2]):
                    continue
                adapter_factory = next((call for call in _calls(methods[factory_ref][2])
                                        if "CreateAdapterInstance(" in call and call in methods), None)
                if adapter_factory is None:
                    continue
                adapter_owner = _file_adapter(classes, adapter_factory)
                if adapter_owner is None:
                    continue
                callback_instructions = [list(method.get_instructions_idx())
                                         for method in classes[callback_owner].get_methods()
                                         if method.get_code() is not None]
                if any(_has_guard(ins) for ins in callback_instructions):
                    continue
                callback_calls = [call for ins in callback_instructions for call in _calls(ins)]
                callback_methods = {call.split("->", 1)[1] for call in callback_calls
                                    if "->" in call and call.split("->", 1)[1].startswith(("getContent(", "saveContent("))}
                operations = _adapter_file_operations(classes[adapter_owner], callback_methods)
                if "read" not in operations:
                    continue
                records.append({"code_location": _location(dex_name, owner, entry),
                                "decoded_item_location": _location(methods[item_method[0]][0], owner,
                                                                    methods[item_method[0]][1],
                                                                    item_method[1]["offset"]),
                                "item_uri_field": item_field, "adapter_class": adapter_owner,
                                "operations": operations, "qp_base64_uri_to_file_adapter": True,
                                "analysis": "bounded_apk_static_evidence", "runtime_verified": False})
                found = True
                break
            if found:
                break
    return records


def assess_qp_stream_exposure(document):
    """Gate the connected DEX path on the exact Provider's manifest access."""
    if document.get("collection_status") != "complete":
        return []
    findings = []
    for provider in document.get("providers", []):
        if (provider.get("enabled") is not True or provider.get("exported") is not True
                or provider.get("read_permission") is not None
                or provider.get("write_permission") is not None
                or provider.get("permission_resolution") == "unresolved"
                or provider.get("path_permissions")):
            continue
        for record in provider.get("qp_stream_method_evidence", []):
            if not record.get("qp_base64_uri_to_file_adapter") or "read" not in record.get("operations", []):
                continue
            findings.append({"code": "unprotected_decoded_file_uri_stream",
                             "finding_status": "suspected", "analysis_kind": "apk_static",
                             "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                             "authority": provider["authority"], "provider": provider["name"],
                             "operation": "read", "candidate_uri": "content://" + provider["authority"] + "/QP",
                             "required_query_parameter": URI_KEY,
                             "code_location": record["code_location"],
                             "decoded_item_location": record["decoded_item_location"],
                             "adapter_class": record["adapter_class"], "operations": record["operations"],
                             "evidence": ["exported_provider", "no_manifest_read_or_write_permission",
                                          "qp_uri_parameter_base64_decoded", "decoded_uri_routed_to_file_adapter",
                                          "file_adapter_reads_uri_path"],
                             "limitation": ("Static suspicion only; a concrete URI, runtime caller access, "
                                            "file existence and readable bytes were not tested. Write success "
                                            "or new-file creation is not established.")})
    return findings
