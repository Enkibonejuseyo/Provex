"""APK-only evidence for linked FileProvider read/copy paths.

Neither a broad FileProvider root nor a content Intent alone is reported.
The detector requires the URI consumer and the copy path in the same APK.
"""

from .consumer import NS, _class_name, _reference, _registers


MAX_INSTRUCTIONS = 12000
FILE_PROVIDERS = ("Landroidx/core/content/FileProvider;",
                  "Landroid/support/v4/content/FileProvider;")


def _signature(owner, method):
    return (owner + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")


class _Index:
    """Index class metadata and retain bytecode only for relevant methods."""

    def __init__(self, dex_files):
        self.dex = {dex_name: dex for dex_name, dex in dex_files}
        self.classes = {cls.get_name(): (dex_name, cls)
                        for dex_name, dex in dex_files for cls in dex.get_classes()}
        self.cache, self.hits = {}, {}

    def get(self, signature):
        if signature in self.cache:
            return self.cache[signature]
        owner = signature.split("->", 1)[0]
        entry = self.classes.get(owner)
        if not entry:
            return None
        dex_name, cls = entry
        for method in cls.get_methods():
            if _signature(owner, method) == signature and method.get_code():
                instructions = list(method.get_instructions_idx())
                if len(instructions) > MAX_INSTRUCTIONS:
                    return None
                record = {"signature": signature, "class_name": owner, "dex_file": dex_name,
                          "method_name": method.get_name(),
                          "method_descriptor": method.get_descriptor(),
                          "instructions": instructions, "method": method}
                self.cache[signature] = record
                return record
        return None

    def named(self, owner, name):
        entry = self.classes.get(owner)
        if not entry:
            return []
        return [record for method in entry[1].get_methods()
                if method.get_name() == name
                for record in [self.get(_signature(owner, method))] if record]

    def methods(self, owner):
        entry = self.classes.get(owner)
        if not entry:
            return []
        return [record for method in entry[1].get_methods()
                for record in [self.get(_signature(owner, method))] if record]

    def containing(self, marker):
        """Scan one API marker at a time without retaining unrelated methods."""
        if marker in self.hits:
            yield from self.hits[marker]
            return
        matches = []
        for owner, (_, cls) in self.classes.items():
            for method in cls.get_methods():
                if method.get_code() is None:
                    continue
                if any(marker in _reference(ins) for _, ins in method.get_instructions_idx()):
                    record = self.get(_signature(owner, method))
                    if record:
                        matches.append(record)
        self.hits[marker] = matches
        yield from matches

    def callers_of(self, signatures):
        """Find callers of a small method set in one bytecode pass."""
        targets = set(signatures)
        found = {signature: [] for signature in targets}
        if not targets:
            return found
        for owner, (_, cls) in self.classes.items():
            for method in cls.get_methods():
                if method.get_code() is None:
                    continue
                called = {ref for _, ins in method.get_instructions_idx()
                          if ins.get_name().startswith("invoke-")
                          for ref in [_reference(ins)] if ref in targets}
                if called:
                    record = self.get(_signature(owner, method))
                    if record:
                        for target in called:
                            found[target].append(record)
        return found


def _refs(record):
    return [_reference(ins) for _, ins in record["instructions"]]


def _has(record, *markers):
    refs = _refs(record)
    return all(any(marker in ref for ref in refs) for marker in markers)


def _calls(record, signature):
    return any(ins.get_name().startswith("invoke-") and _reference(ins) == signature
               for _, ins in record["instructions"])


def _called(record, index):
    for _, ins in record["instructions"]:
        if ins.get_name().startswith("invoke-"):
            target = index.get(_reference(ins))
            if target:
                yield target


def _location(record, marker):
    for offset, ins in record["instructions"]:
        if marker in _reference(ins):
            return {"dex_file": record["dex_file"], "class_name": record["class_name"],
                    "method_name": record["method_name"],
                    "method_descriptor": record["method_descriptor"], "offset": offset}
    return None


def _result_register(instructions, index):
    if index + 1 < len(instructions) and instructions[index + 1][1].get_name().startswith("move-result"):
        registers = _registers(instructions[index + 1][1])
        if registers:
            return registers[0]
    return None


def _last_field_load(instructions, index, register, field_type):
    for _, ins in reversed(instructions[:index]):
        registers = _registers(ins)
        if registers and registers[0] == register and not ins.get_name().startswith("invoke-"):
            return (ins.get_name() == "iget-object"
                    and _reference(ins).endswith(field_type))
    return False


def _stored_fields(record, field_type):
    return {_reference(ins) for _, ins in record["instructions"]
            if ins.get_name() == "iput-object" and _reference(ins).endswith(field_type)}


def _worker_passes_uri(worker_ctor, run, middle_ctor):
    fields = _stored_fields(worker_ctor, "Landroid/net/Uri;")
    if not fields:
        return False
    instructions = run["instructions"]
    for position, (_, ins) in enumerate(instructions):
        if ins.get_name() != "iget-object" or _reference(ins) not in fields:
            continue
        register = _registers(ins)[0]
        if any(_reference(later) == middle_ctor["signature"]
               and register in _registers(later)[1:]
               for _, later in instructions[position + 1:]):
            return True
    return False


def _data_to_set_data(record):
    instructions = record["instructions"]
    for index, (_, ins) in enumerate(instructions):
        if _reference(ins) != "Landroid/content/Intent;->getData()Landroid/net/Uri;":
            continue
        result = _result_register(instructions, index)
        if result is None:
            continue
        for _, later in instructions[index + 2:index + 20]:
            if (_reference(later) == "Landroid/content/Intent;->setData(Landroid/net/Uri;)Landroid/content/Intent;"
                    and result in _registers(later)[1:]):
                return True
    return False


def _data_to_constructor(record, index):
    instructions = record["instructions"]
    data_registers = []
    for position, (_, ins) in enumerate(instructions):
        if _reference(ins) == "Landroid/content/Intent;->getData()Landroid/net/Uri;":
            result = _result_register(instructions, position)
            if result is not None:
                data_registers.append(result)
    for target in _called(record, index):
        if target["method_name"] != "<init>" or "Landroid/net/Uri;" not in target["method_descriptor"]:
            continue
        if any(_reference(ins) == target["signature"]
               and any(register in _registers(ins)[1:] for register in data_registers)
               for _, ins in instructions):
            yield target


def _name_to_copy(record, middle_ctor, name, copy, index):
    instructions = record["instructions"]
    middle_uri_fields = _stored_fields(middle_ctor, "Landroid/net/Uri;")
    if not middle_uri_fields:
        return False
    constructors = [ctor for ctor in index.named(copy["class_name"], "<init>")
                    if "Landroid/net/Uri;" in ctor["method_descriptor"]
                    and "Ljava/lang/String;" in ctor["method_descriptor"]
                    and (_stored_fields(ctor, "Landroid/net/Uri;")
                         & {_reference(ins) for _, ins in copy["instructions"]
                            if ins.get_name() == "iget-object"
                            and _reference(ins).endswith("Landroid/net/Uri;")})
                    and (_stored_fields(ctor, "Ljava/lang/String;")
                         & {_reference(ins) for _, ins in copy["instructions"]
                            if ins.get_name() == "iget-object"
                            and _reference(ins).endswith("Ljava/lang/String;")})]
    for position, (_, ins) in enumerate(instructions):
        if _reference(ins) != name["signature"]:
            continue
        arguments = _registers(ins)
        name_register = _result_register(instructions, position)
        if name_register is None or len(arguments) < 2:
            continue
        uri_register = arguments[-1]
        if not _last_field_load(instructions, position, uri_register, "Landroid/net/Uri;"):
            continue
        if not any(ins.get_name() == "iget-object"
                   and _reference(ins) in middle_uri_fields
                   and _registers(ins)[0] == uri_register
                   for _, ins in instructions[:position]):
            continue
        for _, later in instructions[position + 2:position + 30]:
            if (later.get_name().startswith("invoke-direct")
                    and _reference(later) in {ctor["signature"] for ctor in constructors}
                    and {name_register, uri_register} <= set(_registers(later)[1:])):
                return True
    return False


def _prior_coroutine_has_exception_fallback(run, middle_ctor, index):
    """An earlier failed file-path coroutine must be caught before copy.

    The AndroidX FileProvider does not expose a conventional _data column.
    If a worker tries that conversion first, an uncaught exception would
    prevent its later content-stream copy path from running.
    """
    instructions = run["instructions"]
    middle_offset = next((offset for offset, ins in instructions
                          if _reference(ins) == middle_ctor["signature"]), None)
    if middle_offset is None:
        return False
    earlier = [offset for offset, ins in instructions
               if offset < middle_offset and ins.get_name().startswith("invoke-")
               and "->N(" in _reference(ins)]
    if not earlier:
        return True
    code = run["method"].get_code()
    if not hasattr(code, "get_tries") or not hasattr(code, "get_handlers"):
        return False
    handlers = code.get_handlers()
    if handlers is None:
        return False
    by_offset = {handler.get_off() - handlers.get_off(): handler
                 for handler in handlers.get_list()}
    dex = index.dex[run["dex_file"]]
    for trial in code.get_tries():
        if not any(trial.get_start_addr() * 2 <= offset
                   < (trial.get_start_addr() + trial.get_insn_count()) * 2
                   for offset in earlier):
            continue
        handler = by_offset.get(trial.get_handler_off())
        if handler is None:
            continue
        for clause in handler.get_handlers():
            if (dex.get_cm_type(clause.get_type_idx()) == "Ljava/lang/Exception;"
                    and clause.get_addr() * 2 <= middle_offset
                    <= clause.get_addr() * 2 + 16):
                return True
    return False


def _entries(manifest, browsable):
    app = manifest.find("application")
    if app is None or app.get(NS + "enabled") == "false":
        return []
    result, package = [], manifest.get("package", "")
    for node in list(app.findall("activity")) + list(app.findall("activity-alias")):
        filters = node.findall("intent-filter")
        if (node.get(NS + "enabled") == "false"
                or node.get(NS + "permission") or app.get(NS + "permission")
                or (node.get(NS + "exported") != "true"
                    and not (node.get(NS + "exported") is None and filters))):
            continue
        for filt in filters:
            actions = {child.get(NS + "name") for child in filt.findall("action")}
            schemes = {child.get(NS + "scheme") for child in filt.findall("data")}
            categories = {child.get(NS + "name") for child in filt.findall("category")}
            if ("android.intent.action.VIEW" in actions and "content" in schemes
                    and (not browsable or "android.intent.category.BROWSABLE" in categories)):
                name = node.get(NS + "targetActivity") or node.get(NS + "name")
                if name:
                    result.append("L" + _class_name(name, package).replace(".", "/") + ";")
                break
    return result


def _web_chain(manifest, index):
    entries = _entries(manifest, browsable=True)
    if not entries:
        return []
    # A browser entry must forward a URL Intent to its browser Activity.
    dispatches = [method for entry in entries for method in index.methods(entry)
                  if _has(method, "Landroid/content/Intent;->setData(",
                          "->startActivity(")]
    if not dispatches:
        return []
    findings = []
    for cache in index.containing("Landroid/content/Context;->getCacheDir()Ljava/io/File;"):
        if not _has(cache, "Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V",
                    "Ljava/io/File;->getAbsolutePath()Ljava/lang/String;"):
            continue
        if any("Ljava/util/UUID;" in ref or "Ljava/io/File;->createTempFile(" in ref
               for ref in _refs(cache)):
            continue
        called = list(_called(cache, index))
        names = [method for method in called
                 if _has(method, "_display_name", "Landroid/content/ContentResolver;->query(")
                 and any(_has(helper, "Ljava/io/File;->getName()Ljava/lang/String;")
                         for helper in _called(method, index))]
        copies = [method for method in called
                  if _has(method, "Landroid/content/ContentResolver;->openInputStream(",
                          "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V")]
        if not names or not copies:
            continue
        for resolver in index.containing(cache["signature"]):
            for bridge in index.containing(resolver["signature"]):
                if not _has(bridge, "Landroid/content/Intent;->parseUri("):
                    continue
                if not any("isContentUri" in ref for ref in _refs(bridge)):
                    continue
                findings.append({
                    "kind": "web_content_fileprovider", "entry_class": entries[0],
                    "code_location": _location(cache, "getCacheDir"),
                    "name_query_location": _location(names[0], "ContentResolver;->query("),
                    "copy_location": _location(copies[0], "openInputStream"),
                    "bridge_location": _location(bridge, "Intent;->parseUri(")})
                break
            if findings:
                break
    return findings


def _fileprovider_query(index):
    for owner in FILE_PROVIDERS:
        for method in index.named(owner, "query"):
            if _has(method, "displayName", "Landroid/net/Uri;->getQueryParameter(",
                    "_display_name", "Landroid/database/MatrixCursor;->addRow("):
                return method
    return None


def _raw_names(index):
    queries = [query for query in index.containing("Landroid/content/ContentResolver;->query(")
               if _has(query, "_display_name", "Landroid/database/Cursor;->getString(I)Ljava/lang/String;")
               and not any(token in ref for ref in _refs(query)
                           for token in ("Ljava/io/File;->getName()", "getCanonicalPath", "getCanonicalFile"))]
    callers = index.callers_of(query["signature"] for query in queries)
    for query in queries:
        for caller in callers[query["signature"]]:
            if _returns_raw_result(caller, query["signature"]):
                yield caller, query


def _returns_raw_result(record, called_signature):
    instructions = record["instructions"]
    by_offset = {offset: ins for offset, ins in instructions}
    for position, (_, ins) in enumerate(instructions):
        if _reference(ins) != called_signature:
            continue
        result = _result_register(instructions, position)
        if result is None:
            continue
        # Direct return or a non-null branch to a direct return.  This keeps
        # filename sanitizers in the caller from masquerading as raw names.
        for offset, candidate in instructions[position + 2:position + 5]:
            registers = _registers(candidate)
            if candidate.get_name() == "return-object" and registers == [result]:
                return True
            if candidate.get_name() == "if-nez" and registers == [result]:
                target = offset + candidate.get_ref_off() * 2
                returned = by_offset.get(target)
                if returned and returned.get_name() == "return-object" and _registers(returned) == [result]:
                    return True
    return False


def _read_copies(index):
    for method in index.containing("Landroid/content/ContentResolver;->openInputStream("):
        if not _has(method, "Landroid/content/Context;->getCacheDir()Ljava/io/File;",
                    "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V",
                    "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V"):
            continue
        if any(token in ref for ref in _refs(method)
               for token in ("Ljava/io/File;->getName()", "getCanonicalPath", "getCanonicalFile")):
            continue
        instructions = method["instructions"]
        filename = next(((_registers(ins)[0], position)
                         for position, (_, ins) in enumerate(instructions)
                         if ins.get_name() == "iget-object" and _reference(ins).endswith("Ljava/lang/String;")
                         and _registers(ins)), None)
        uri = next(((_registers(ins)[0], position)
                    for position, (_, ins) in enumerate(instructions)
                    if ins.get_name() == "iget-object" and _reference(ins).endswith("Landroid/net/Uri;")
                    and _registers(ins)), None)
        if filename is None or uri is None:
            continue
        file_constructor = next(((position, _registers(ins)) for position, (_, ins) in enumerate(instructions)
                                 if _reference(ins) == "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V"
                                 and len(_registers(ins)) == 3
                                 and _registers(ins)[-1] == filename[0]
                                 and position > filename[1]), None)
        if file_constructor is None:
            continue
        source_read = next((position for position, (_, ins) in enumerate(instructions)
                            if "Landroid/content/ContentResolver;->openInputStream(" in _reference(ins)
                            and uri[0] in _registers(ins)[1:] and position > uri[1]), None)
        destination_write = next((position for position, (_, ins) in enumerate(instructions)
                                  if "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V" in _reference(ins)
                                  and file_constructor[1][0] in _registers(ins)[1:]
                                  and position > file_constructor[0]), None)
        if source_read is None or destination_write is None:
            continue
        yield method


def _activity_chain(manifest, index):
    entries = _entries(manifest, browsable=False)
    file_provider_query = _fileprovider_query(index)
    if not entries or not file_provider_query:
        return []
    names, copies = list(_raw_names(index)), list(_read_copies(index))
    findings = []
    for entry in entries:
        callback_classes = {ref for method in index.methods(entry)
                            for _, ins in method["instructions"]
                            for ref in [_reference(ins)]
                            if ins.get_name() == "new-instance" and ref.startswith("L")}
        for callback in callback_classes:
            for bridge in index.named(callback, "call") + index.named(callback, "run"):
                if not _has(bridge, "Landroid/app/Activity;->getIntent()Landroid/content/Intent;",
                            "Landroid/content/Intent;->getData()Landroid/net/Uri;",
                            "Landroid/content/Intent;->setData(Landroid/net/Uri;)",
                            "Landroid/content/Context;->startActivity("):
                    continue
                if not _data_to_set_data(bridge):
                    continue
                if entry not in _refs(bridge):
                    continue
                main_classes = {ref for _, ins in bridge["instructions"]
                                for ref in [_reference(ins)]
                                if ins.get_name() == "const-class" and ref.startswith("L")}
                for main in main_classes:
                    for on_create in index.named(main, "onCreate"):
                        if not _has(on_create, "Landroid/app/Activity;->getIntent()Landroid/content/Intent;",
                                    "Landroid/content/Intent;->getData()Landroid/net/Uri;"):
                            continue
                        for worker_ctor in _data_to_constructor(on_create, index):
                            for run in index.named(worker_ctor["class_name"], "invokeSuspend"):
                                for middle_ctor in _called(run, index):
                                    if (middle_ctor["method_name"] != "<init>"
                                            or "Landroid/net/Uri;" not in middle_ctor["method_descriptor"]):
                                        continue
                                    if not _worker_passes_uri(worker_ctor, run, middle_ctor):
                                        continue
                                    if not _prior_coroutine_has_exception_fallback(run, middle_ctor, index):
                                        continue
                                    for middle in index.named(middle_ctor["class_name"], "invokeSuspend"):
                                        for name, query in names:
                                            for copy in copies:
                                                if not _name_to_copy(middle, middle_ctor, name, copy, index):
                                                    continue
                                                findings.append({
                                                    "kind": "activity_fileprovider_read_copy",
                                                    "file_provider_class": file_provider_query["class_name"],
                                                    "entry_class": entry, "consumer_class": main,
                                                    "code_location": _location(copy, "openInputStream"),
                                                    "name_query_location": _location(query, "ContentResolver;->query("),
                                                    "bridge_location": _location(bridge, "Intent;->setData("),
                                                    "worker_location": _location(run, middle_ctor["signature"])})
    return findings


def collect_fileprovider_chain_evidence(manifest, dex_files):
    """Collect linked consumer evidence; call only for APKs with a broad root."""
    index = _Index(dex_files)
    return _web_chain(manifest, index) + _activity_chain(manifest, index)


def assess_fileprovider_chains(document, evidence):
    """Emit an APK-only suspicion for a broad root with a connected consumer."""
    if document.get("collection_status") != "complete":
        return []
    findings, seen = [], set()
    for provider in document.get("providers", []):
        declared_class = "L" + provider.get("name", "").replace(".", "/") + ";"
        if (provider.get("enabled") is not True
                or declared_class not in FILE_PROVIDERS
                or provider.get("file_provider", {}).get("is_file_provider") is not True
                or not any(path.get("tag") == "root-path" and path.get("path") in (".", "/")
                           for path in provider.get("file_provider_paths", []))):
            continue
        for item in evidence:
            if item.get("kind") not in ("web_content_fileprovider", "activity_fileprovider_read_copy"):
                continue
            if (item["kind"] == "activity_fileprovider_read_copy"
                    and item.get("file_provider_class") != declared_class):
                continue
            identity = provider["authority"], item["kind"], item["entry_class"]
            if identity in seen:
                continue
            seen.add(identity)
            web = item["kind"] == "web_content_fileprovider"
            findings.append({
                "code": ("web_content_fileprovider_cache_reuse" if web
                         else "activity_fileprovider_read_copy"),
                "finding_status": "suspected", "analysis_kind": "apk_static",
                "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                "authority": provider["authority"], "provider": provider["name"],
                "operation": "read", "component": item["entry_class"],
                "code_location": item["code_location"],
                "evidence": ["broad_fileprovider_root", "exported_content_view_entry",
                             "linked_content_uri_consumer", "name_based_file_copy"],
                "source_evidence": item,
                "limitation": ("APK-only suspicion. Web navigation and same-origin behavior were not tested."
                               if web else
                               "APK-only suspicion. Intent delivery, file presence, traversal to shared "
                               "storage, and attacker access to the copied file were not tested.")})
    return findings
