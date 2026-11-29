"""APK-only evidence for an exported share alias copying a Provider named file.

The signal requires the share entry, URI handoff, name query, private-files
destination and file write to form one reachable path. It does not infer that
an attacker has successfully delivered an Intent or overwritten a file.
"""

from .consumer import NS, _class_name, _reference, _registers
from .fileprovider_chain_exposure import _Index, _has, _location, _result_register


SEND = {"android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE"}
GUARDS = ("getCanonicalPath", "getCanonicalFile", "Ljava/io/File;->getName()")


def _calls(record, index):
    for _, ins in record["instructions"]:
        if ins.get_name().startswith("invoke-"):
            called = index.get(_reference(ins))
            if called:
                yield called


def _share_entries(manifest):
    app = manifest.find("application")
    if app is None or app.get(NS + "enabled") == "false":
        return []
    package, result = manifest.get("package", ""), []
    activities = {node.get(NS + "name"): node for node in app.findall("activity")}
    for alias in app.findall("activity-alias"):
        if alias.get(NS + "exported") != "true" or alias.get(NS + "enabled") == "false":
            continue
        if alias.get(NS + "permission") or app.get(NS + "permission"):
            continue
        target = alias.get(NS + "targetActivity")
        activity = activities.get(target)
        if activity is None or activity.get(NS + "enabled") == "false" or activity.get(NS + "permission"):
            continue
        actions = {item.get(NS + "name") for filt in alias.findall("intent-filter")
                   for item in filt.findall("action")}
        if actions & SEND:
            result.append((alias.get(NS + "name"),
                           "L" + _class_name(target, package).replace(".", "/") + ";"))
    return result


def _entry_dispatch(index, owner):
    """Follow the Activity only to an action router selecting a share handler."""
    for start in index.named(owner, "onCreate"):
        stack, seen = [(start, 0, False)], set()
        while stack:
            method, depth, action_seen = stack.pop()
            if depth > 4 or method["signature"] in seen:
                continue
            seen.add(method["signature"])
            action_seen |= _has(method, "Landroid/app/Activity;->getIntent()") or _has(
                method, "Landroid/content/Intent;->getAction()")
            for called in _calls(method, index):
                if called["class_name"] == owner:
                    stack.append((called, depth + 1, action_seen))
                elif action_seen and "Landroid/content/Intent;" in called["method_descriptor"]:
                    yield start, called


def _share_handler(index, dispatch):
    """Require SEND action routing to a handler which extracts EXTRA_STREAM."""
    for call in _calls(dispatch, index):
        routes = [call] + list(_calls(call, index))
        for route in routes:
            if not _has(route, "android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE"):
                continue
            handlers = {_reference(ins).split("->", 1)[0]
                        for _, ins in route["instructions"] if ins.get_name() == "sget-object"
                        and "->" in _reference(ins)}
            for handler in handlers:
                if handler not in index.classes:
                    continue
                for entry in index.named(handler, "p"):
                    for extract in _calls(entry, index):
                        if extract["class_name"] != handler:
                            continue
                        if _has(extract, "android.intent.extra.STREAM",
                                "Landroid/content/Intent;->getParcelableExtra(",
                                "Ljava/util/List;->add("):
                            yield route, extract


def _uri_list_to_import(extract, index):
    """The list receiving EXTRA_STREAM must be passed to the copy helper."""
    insns = extract["instructions"]
    for pos, (_, ins) in enumerate(insns):
        if "Landroid/content/Intent;->getParcelableExtra(" not in _reference(ins):
            continue
        key_args = _registers(ins)
        if len(key_args) < 2 or not _recent_const(insns, pos, key_args[-1],
                                                   "android.intent.extra.STREAM"):
            continue
        uri = _result_register(insns, pos)
        if uri is None:
            continue
        for add_pos in range(pos + 2, len(insns)):
            add = insns[add_pos][1]
            regs = _registers(add)
            if "Ljava/util/List;->add(" not in _reference(add) or len(regs) < 2 or regs[-1] != uri:
                continue
            collection = regs[0]
            for _, later in insns[add_pos + 1:]:
                ref, arguments = _reference(later), _registers(later)
                if (later.get_name().startswith("invoke-") and len(arguments) >= 2
                        and arguments[1] == collection and "Ljava/util/List;" in ref):
                    importer = index.get(ref)
                    if importer:
                        return importer
    return None


def _recent_const(instructions, before, register, value):
    for _, ins in reversed(instructions[:before]):
        regs = _registers(ins)
        if regs and regs[0] == register and not ins.get_name().startswith("invoke-"):
            return ins.get_name() == "const-string" and _reference(ins) == value
    return False


def _coroutine_reaches_copy(importer, index):
    """Check the passed URI list is iterated into a copy call."""
    for _, ins in importer["instructions"]:
        if ins.get_name() != "new-instance":
            continue
        worker = _reference(ins)
        constructors = index.named(worker, "<init>")
        runs = index.named(worker, "invokeSuspend")
        if not any(_reference(i).startswith(worker + "-><init>(")
                   and "Ljava/util/List;" in _reference(i)
                   for _, i in importer["instructions"]):
            continue
        if not constructors or not any(any("Ljava/util/List;" in _reference(i)
                                               and i.get_name() == "iput-object"
                                               for _, i in ctor["instructions"])
                                       for ctor in constructors):
            continue
        for run in runs:
            list_loads = [(_registers(i)[0], pos) for pos, (_, i) in enumerate(run["instructions"])
                          if i.get_name() == "iget-object" and "Ljava/util/List;" in _reference(i)
                          and _registers(i)]
            if not list_loads:
                continue
            for _, new in run["instructions"]:
                if new.get_name() != "new-instance":
                    continue
                nested = _reference(new)
                nested_ctors = index.named(nested, "<init>")
                if not any(_reference(i).startswith(nested + "-><init>(")
                           and any(reg in _registers(i)[1:] for reg, _ in list_loads)
                           for _, i in run["instructions"]):
                    continue
                if not any(any(i.get_name() == "iput-object" and "Ljava/util/List;" in _reference(i)
                               for _, i in ctor["instructions"]) for ctor in nested_ctors):
                    continue
                for nested_run in index.named(nested, "invokeSuspend"):
                    if not _has(nested_run, "Ljava/lang/Iterable;->iterator()",
                                "Ljava/util/Iterator;->next()"):
                        continue
                    for called in _iterator_uri_calls(nested_run, index):
                        for copy in [called] + list(_calls(called, index)):
                            if _name_to_private_write(copy, index):
                                return copy
    return None


def _iterator_uri_calls(run, index):
    instructions = run["instructions"]
    for pos, (_, ins) in enumerate(instructions):
        if "Ljava/util/Iterator;->next()" not in _reference(ins):
            continue
        uri = _result_register(instructions, pos)
        if uri is None:
            continue
        if not any(i.get_name() == "check-cast" and _reference(i) == "Landroid/net/Uri;"
                   and _registers(i)[:1] == [uri] for _, i in instructions[pos + 2:pos + 6]):
            continue
        for _, later in instructions[pos + 2:]:
            if not later.get_name().startswith("invoke-") or uri not in _registers(later)[1:]:
                continue
            called = index.get(_reference(later))
            if called and "Landroid/net/Uri;" in called["method_descriptor"]:
                yield called


def _name_to_private_write(copy, index):
    """Require raw _display_name and the same URI to reach an app-files write."""
    insns = copy["instructions"]
    if any(token in _reference(ins) for _, ins in insns for token in GUARDS):
        return False
    for pos, (_, ins) in enumerate(insns):
        getter = index.get(_reference(ins)) if ins.get_name().startswith("invoke-") else None
        if not getter or not _has(getter, "Landroid/content/ContentResolver;->query(",
                                   "Landroid/database/Cursor;->getString(") or not _raw_cursor_return(getter):
            continue
        args, name = _registers(ins), _result_register(insns, pos)
        if len(args) < 4 or name is None:
            continue
        uri = args[2]
        projection = args[3]
        field = next((_reference(i) for _, i in reversed(insns[:pos])
                      if i.get_name() == "sget-object" and _registers(i)
                      and _registers(i)[0] == projection), None)
        if field is None or not _display_name_field(index, copy["class_name"], field):
            continue
        if not any("Landroid/content/ContentResolver;->openInputStream(" in _reference(i)
                   and uri in _registers(i)[1:] for _, i in insns[pos + 1:]):
            continue
        for helper in _calls(copy, index):
            if not _safe_to_join_raw_name(helper):
                continue
            if not _name_reaches_join_and_write(insns, pos, name, helper, index):
                continue
            return True
    return False


def _raw_cursor_return(getter):
    instructions = getter["instructions"]
    for pos, (_, ins) in enumerate(instructions):
        if "Landroid/database/Cursor;->getString(" not in _reference(ins):
            continue
        value = _result_register(instructions, pos)
        if value is None:
            continue
        for _, later in instructions[pos + 2:]:
            regs = _registers(later)
            if later.get_name() == "return-object" and regs and regs[0] == value:
                return True
            if regs and regs[0] == value and not later.get_name().startswith("invoke-"):
                break
    return False


def _display_name_field(index, owner, field):
    for initializer in index.named(owner, "<clinit>"):
        instructions = initializer["instructions"]
        for pos, (_, ins) in enumerate(instructions):
            if ins.get_name() != "const-string" or _reference(ins) != "_display_name":
                continue
            registers = _registers(ins)
            if not registers:
                continue
            value = registers[0]
            if any(next_ins.get_name() == "sput-object"
                   and _reference(next_ins) == field
                   and _registers(next_ins)[0] == value
                   for _, next_ins in instructions[pos + 1:pos + 8]):
                return True
    return False


def _safe_to_join_raw_name(helper):
    """Return true only for the unsafe File(base, rawName) shape."""
    if any(token in _reference(i) for _, i in helper["instructions"] for token in GUARDS):
        return False
    instructions = helper["instructions"]
    for pos, (_, ins) in enumerate(instructions):
        if "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V" not in _reference(ins):
            continue
        regs = _registers(ins)
        if len(regs) < 3:
            continue
        file_register = regs[0]
        if any("Ljava/io/File;->getPath()" in _reference(later)
               and _registers(later)[:1] == [file_register]
               for _, later in instructions[pos + 1:]):
            return True
    return False


def _private_base(index, insns, before, base_register):
    for pos, (_, ins) in enumerate(insns[:before]):
        called = index.get(_reference(ins)) if ins.get_name().startswith("invoke-") else None
        if not called or not called["method_descriptor"].replace(" ", "").endswith(")Ljava/io/File;"):
            continue
        if _result_register(insns, pos) != base_register:
            continue
        for base in [called] + list(_calls(called, index)):
            if _has(base, "Landroid/content/Context;->getFilesDir()",
                    "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V"):
                return True
            if any(_has(next_method, "Landroid/content/Context;->getFilesDir()",
                        "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V")
                   for next_method in _calls(base, index)):
                return True
    return False


def _name_reaches_join_and_write(insns, getter_pos, name, helper, index):
    for pos in range(getter_pos + 2, len(insns)):
        ins = insns[pos][1]
        if _reference(ins) != helper["signature"]:
            continue
        args = _registers(ins)
        if len(args) < 2 or args[-1] != name:
            continue
        base = args[-2]
        if not _private_base(index, insns, pos, base):
            continue
        path = _result_register(insns, pos)
        if path is None:
            continue
        file_register = None
        for _, later in insns[pos + 2:]:
            ref, regs = _reference(later), _registers(later)
            if "Ljava/io/File;-><init>(Ljava/lang/String;)V" in ref and len(regs) >= 2 and regs[1] == path:
                file_register = regs[0]
            if (file_register is not None and "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V" in ref
                    and len(regs) >= 2 and regs[1] == file_register):
                return True
    return False


def collect_jabber_share_evidence(manifest, dex_files):
    index, findings = _Index(dex_files), []
    for alias, owner in _share_entries(manifest):
        for start, dispatch in _entry_dispatch(index, owner):
            for route, extract in _share_handler(index, dispatch):
                importer = _uri_list_to_import(extract, index)
                copy = _coroutine_reaches_copy(importer, index) if importer else None
                if not copy:
                    continue
                getter = next((called for called in _calls(copy, index)
                               if _has(called, "Landroid/content/ContentResolver;->query(",
                                       "Landroid/database/Cursor;->getString(")), None)
                findings.append({
                    "code": "share_provider_display_name_private_write",
                    "component": alias,
                    "entry_location": _location(start, owner + "->"),
                    "stream_location": _location(extract, "getParcelableExtra("),
                    "name_query_location": _location(getter, "Landroid/content/ContentResolver;->query(")
                    if getter else None,
                    "code_location": _location(copy, "Ljava/io/FileOutputStream;-><init>"),
                    "destination": "app_private_files_directory",
                })
    return findings


def assess_jabber_share_exposure(document, evidence):
    if document.get("collection_status") != "complete":
        return []
    result, seen = [], set()
    for item in evidence:
        if item.get("code") != "share_provider_display_name_private_write":
            continue
        key = item["component"], item["code"]
        if key in seen:
            continue
        seen.add(key)
        result.append({
            "code": item["code"], "finding_status": "suspected", "analysis_kind": "apk_static",
            "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
            "component": item["component"], "operation": "activity_intent",
            "code_location": item["code_location"], "source_evidence": item,
            "evidence": ["exported_share_alias", "external_stream_uri", "queried_display_name",
                         "name_reaches_private_file_write"],
            "limitation": ("APK-only suspicion. Malicious Provider delivery, path escape, "
                           "file overwrite and attacker impact were not dynamically verified."),
        })
    return result
