"""APK-only evidence for an external document name reaching an import write.

This recognizes an exported content VIEW activity whose URI is queried for
_display_name and whose imported stream is written to a path built with that
name. All stages must be linked through the same helper and worker object.
"""

from .consumer import NS, _class_name, _reference, _registers
from .fileprovider_chain_exposure import _Index, _has, _location, _result_register


GUARDS = ("getCanonicalPath", "getCanonicalFile", "Ljava/io/File;->getName()")


def _called(record, index):
    for _, ins in record["instructions"]:
        if ins.get_name().startswith("invoke-"):
            method = index.get(_reference(ins))
            if method:
                yield method


def _view_activities(manifest):
    app = manifest.find("application")
    if app is None or app.get(NS + "enabled") == "false":
        return []
    package, result = manifest.get("package", ""), []
    for node in app.findall("activity"):
        if (node.get(NS + "exported") != "true" or node.get(NS + "enabled") == "false"
                or node.get(NS + "permission") or app.get(NS + "permission")):
            continue
        for filt in node.findall("intent-filter"):
            actions = {action.get(NS + "name") for action in filt.findall("action")}
            schemes = {data.get(NS + "scheme") for data in filt.findall("data")}
            if "android.intent.action.VIEW" in actions and "content" in schemes:
                result.append("L" + _class_name(node.get(NS + "name"), package).replace(".", "/") + ";")
                break
    return result


def _reachable_imports(index, owner):
    for entry_name in ("onCreate", "onNewIntent"):
        for start in index.named(owner, entry_name):
            stack, seen = [(start, 0)], set()
            while stack:
                method, depth = stack.pop()
                if depth > 4 or method["signature"] in seen:
                    continue
                seen.add(method["signature"])
                insns = method["instructions"]
                for pos, (_, ins) in enumerate(insns):
                    if "Landroid/content/Intent;->getData()Landroid/net/Uri;" not in _reference(ins):
                        continue
                    uri = _result_register(insns, pos)
                    if uri is None:
                        continue
                    for _, later in insns[pos + 2:]:
                        target = index.get(_reference(later)) if later.get_name().startswith("invoke-") else None
                        if (target and target["class_name"] != owner and uri in _registers(later)[1:]
                                and "Landroid/net/Uri;" in target["method_descriptor"]):
                            yield start, method, target
                for called in _called(method, index):
                    if called["class_name"] == owner:
                        stack.append((called, depth + 1))


def _queried_name_to_task(helper, index):
    insns = helper["instructions"]
    query_positions = [pos for pos, (_, ins) in enumerate(insns)
                       if "Landroid/content/ContentResolver;->query(" in _reference(ins)]
    for query_pos in query_positions:
        query_args = _registers(insns[query_pos][1])
        if len(query_args) < 2:
            continue
        uri = query_args[1]
        for pos in range(query_pos + 1, len(insns)):
            ins = insns[pos][1]
            if ins.get_name() != "const-string" or _reference(ins) != "_display_name":
                continue
            column = _registers(ins)[0]
            if not any("Landroid/database/Cursor;->getColumnIndex(" in _reference(i)
                       and column in _registers(i)[1:]
                       for _, i in insns[pos + 1:pos + 8]):
                continue
            for read_pos in range(pos + 1, len(insns)):
                if "Landroid/database/Cursor;->getString(" not in _reference(insns[read_pos][1]):
                    continue
                name = _result_register(insns, read_pos)
                if name is None:
                    continue
                for transfer_pos in range(read_pos + 2, len(insns)):
                    later = insns[transfer_pos][1]
                    target = index.get(_reference(later)) if later.get_name().startswith("invoke-") else None
                    args = _registers(later)
                    if (target and target["class_name"] == helper["class_name"]
                            and len(args) >= 5 and args[2] == uri and args[-1] == name):
                        sink = _task_dispatch(target, index)
                        if sink:
                            return target, sink, query_pos, read_pos, transfer_pos
    return None


def _task_dispatch(transfer, index):
    if any(token in _reference(ins) for _, ins in transfer["instructions"] for token in GUARDS):
        return False
    insns = transfer["instructions"]
    code = transfer["method"].get_code()
    if not (hasattr(code, "get_registers_size") and hasattr(code, "get_ins_size")):
        return False
    incoming = code.get_registers_size() - code.get_ins_size()
    uri_parameter, name_parameter = incoming + 2, code.get_registers_size() - 1
    for _, ins in insns:
        if ins.get_name() != "new-instance":
            continue
        task = _reference(ins)
        task_register = _registers(ins)[0] if _registers(ins) else None
        name_fields = {_reference(i) for _, i in insns if i.get_name() == "iput-object"
                       and _reference(i).startswith(task + "->")
                       and _registers(i)[:2] == [name_parameter, task_register]
                       and _reference(i).endswith("Ljava/lang/Object;")}
        uri_fields = {_reference(i) for _, i in insns if i.get_name() == "iput-object"
                      and _reference(i).startswith(task + "->")
                      and _registers(i)[:2] == [uri_parameter, task_register]
                      and (_reference(i).endswith("Ljava/lang/Comparable;")
                           or _reference(i).endswith("Landroid/net/Uri;"))}
        if not name_fields or not uri_fields or not any(
                i.get_name() == "new-instance" and _reference(i) != task
                for _, i in insns):
            continue
        for _, worker_new in insns:
            if worker_new.get_name() != "new-instance" or _reference(worker_new) == task:
                continue
            worker = _reference(worker_new)
            worker_register = _registers(worker_new)[0] if _registers(worker_new) else None
            if not any(task in _reference(i) and "-><init>" in _reference(i)
                       and _registers(i)[:2] == [worker_register, task_register]
                       for _, i in insns):
                continue
            if not any("Ljava/util/concurrent/Executor;->execute(" in _reference(i)
                       and worker_register in _registers(i)[1:]
                       for _, i in insns):
                continue
            for run in index.named(worker, "run"):
                sink = _worker_write(run, task, name_fields, uri_fields, index)
                if sink:
                    return sink
    return False


def _worker_write(run, task, name_fields, uri_fields, index):
    insns = run["instructions"]
    if (not _has(run, "Landroid/os/Environment;->getExternalStoragePublicDirectory(")
            or any(token in _reference(ins) for _, ins in insns for token in GUARDS)):
        return False
    destination_files = set()
    base_registers = set()
    for pos, (_, ins) in enumerate(insns):
        if "Landroid/os/Environment;->getExternalStoragePublicDirectory(" in _reference(ins):
            base = _result_register(insns, pos)
            if base is not None:
                base_registers.add(base)
    for pos, (_, ins) in enumerate(insns):
        if ins.get_name() != "iget-object" or _reference(ins) not in name_fields:
            continue
        name = _registers(ins)[0]
        for append_pos in range(pos + 1, min(pos + 16, len(insns))):
            append = insns[append_pos][1]
            args = _registers(append)
            if ("Ljava/lang/StringBuilder;->append(Ljava/lang/String;)" not in _reference(append)
                    or len(args) < 2 or args[-1] != name):
                continue
            builder = args[0]
            if not any("Ljava/lang/StringBuilder;->append(Ljava/lang/Object;)" in _reference(i)
                       and _registers(i)[:1] == [builder]
                       and _registers(i)[-1:] in ([base] for base in base_registers)
                       for _, i in insns[:append_pos]):
                continue
            for str_pos in range(append_pos + 1, min(append_pos + 16, len(insns))):
                stringify = insns[str_pos][1]
                if ("Ljava/lang/StringBuilder;->toString()" not in _reference(stringify)
                        or _registers(stringify)[:1] != [builder]):
                    continue
                path = _result_register(insns, str_pos)
                for _, make in insns[str_pos + 2:str_pos + 8]:
                    regs = _registers(make)
                    if ("Ljava/io/File;-><init>(Ljava/lang/String;)V" in _reference(make)
                            and len(regs) >= 2 and regs[1] == path):
                        destination_files.add(regs[0])
    if not destination_files:
        return False
    for pos, (_, ins) in enumerate(insns):
        if ins.get_name() != "iget-object" or _reference(ins) not in uri_fields:
            continue
        uri = _registers(ins)[0]
        for open_pos in range(pos + 1, min(pos + 12, len(insns))):
            open_call = insns[open_pos][1]
            if ("Landroid/content/ContentResolver;->openInputStream(" not in _reference(open_call)
                    or uri not in _registers(open_call)[1:]):
                continue
            stream = _result_register(insns, open_pos)
            if stream is None:
                continue
            for _, later in insns[open_pos + 2:]:
                target = index.get(_reference(later)) if later.get_name().startswith("invoke-") else None
                args = _registers(later)
                if (target and len(args) >= 3 and args[1] == stream
                        and args[2] in destination_files
                        and _has(target, "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V",
                                 "Ljava/io/FileOutputStream;->write(")):
                    return target
    return False


def collect_comic_import_evidence(manifest, dex_files):
    index, findings, seen = _Index(dex_files), [], set()
    for owner in _view_activities(manifest):
        for start, route, helper in _reachable_imports(index, owner):
            link = _queried_name_to_task(helper, index)
            if not link or owner in seen:
                continue
            seen.add(owner)
            transfer, sink, query_pos, read_pos, transfer_pos = link
            findings.append({
                "code": "view_provider_display_name_import_overwrite",
                "component": owner,
                "entry_location": _location(route, "Landroid/content/Intent;->getData()"),
                "name_query_location": _location(helper, "Landroid/content/ContentResolver;->query("),
                "name_read_location": {"dex_file": helper["dex_file"], "class_name": helper["class_name"],
                                       "method_name": helper["method_name"],
                                       "method_descriptor": helper["method_descriptor"],
                                       "offset": helper["instructions"][read_pos][0]},
                "transfer_location": {"dex_file": helper["dex_file"], "class_name": helper["class_name"],
                                      "method_name": helper["method_name"],
                                      "method_descriptor": helper["method_descriptor"],
                                      "offset": helper["instructions"][transfer_pos][0]},
                "code_location": _location(sink, "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V"),
                "destination": "external_downloads_path_with_untrusted_name",
            })
    return findings


def assess_comic_import_exposure(document, evidence):
    if document.get("collection_status") != "complete":
        return []
    result, seen = [], set()
    for item in evidence:
        if item.get("code") != "view_provider_display_name_import_overwrite":
            continue
        if item["component"] in seen:
            continue
        seen.add(item["component"])
        result.append({
            "code": item["code"], "finding_status": "suspected", "analysis_kind": "apk_static",
            "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
            "component": item["component"], "operation": "activity_intent",
            "code_location": item["code_location"], "source_evidence": item,
            "evidence": ["exported_content_view", "queried_display_name",
                         "name_reaches_import_file", "same_uri_stream_reaches_file_write"],
            "limitation": ("APK-only suspicion. Delivery of a malicious Provider URI, "
                           "path escape into private storage, overwrite and attacker impact "
                           "were not dynamically verified."),
        })
    return result
