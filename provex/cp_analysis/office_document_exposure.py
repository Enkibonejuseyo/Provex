"""APK-only evidence for a document VIEW import using a Provider filename.

The signal follows the Activity callback into its import task and requires
the same external URI's _display_name to construct a file before the stream
is copied. A canonical path computed after opening the file is not a guard.
"""

import re

from .comic_import_exposure import _view_activities
from .consumer import _reference, _registers
from .fileprovider_chain_exposure import _Index, _has, _location, _result_register


GUARDS = ("Ljava/io/File;->getName()", "getCanonicalFile", "getCanonicalPath")


def _called(record, index):
    for _, ins in record["instructions"]:
        if ins.get_name().startswith("invoke-"):
            method = index.get(_reference(ins))
            if method:
                yield method


def _start_task(index, owner):
    """onCreate → callback → Activity method → Intent-carrying AsyncTask."""
    for on_create in index.named(owner, "onCreate"):
        for setup in _called(on_create, index):
            if setup["class_name"] != owner:
                continue
            instructions = setup["instructions"]
            for _, new in instructions:
                if new.get_name() != "new-instance":
                    continue
                callback_owner = _reference(new)
                callback_register = _registers(new)[0] if _registers(new) else None
                if not callback_owner.startswith(owner[:-1] + "$"):
                    continue
                callback_methods = index.named(callback_owner, "a")
                if not callback_methods:
                    continue
                for _, build in instructions:
                    if not build.get_name().startswith("invoke-") or "-><init>" not in _reference(build):
                        continue
                    builder = _reference(build).split("->", 1)[0]
                    constructor_types = re.findall(r"L[^;]+;", _reference(build).split("(", 1)[1].split(")", 1)[0])
                    callback_type = constructor_types[-1] if constructor_types else None
                    if (builder == callback_owner or callback_owner not in index.classes
                            or callback_register not in _registers(build)[1:]
                            or not any(callback_owner + "-><init>" in _reference(i)
                                       for _, i in instructions)):
                        continue
                    if not callback_type or not _builder_invokes_callback(index, builder, callback_type):
                        continue
                    for callback in callback_methods:
                        stack, seen = [(callback, 0)], set()
                        while stack:
                            method, depth = stack.pop()
                            if depth > 5 or method["signature"] in seen:
                                continue
                            seen.add(method["signature"])
                            if method["class_name"] == owner:
                                task = _intent_task(method, index)
                                if task:
                                    yield on_create, setup, callback, method, task
                            for called in _called(method, index):
                                if called["class_name"] == owner:
                                    stack.append((called, depth + 1))


def _builder_invokes_callback(index, builder, callback_type):
    constructors = index.named(builder, "<init>")
    callback_fields = {_reference(i) for ctor in constructors for _, i in ctor["instructions"]
                       if i.get_name() == "iput-object" and _reference(i).startswith(builder + "->")
                       and _reference(i).endswith(callback_type)}
    if not callback_fields:
        return False
    for nested in index.classes:
        if not nested.startswith(builder[:-1] + "$"):
            continue
        for success in index.named(nested, "onSuccess"):
            if (any(_reference(i) in callback_fields and i.get_name() == "iget-object"
                    for _, i in success["instructions"])
                    and any(_reference(i) == callback_type + "->a()V"
                            and i.get_name().startswith("invoke-interface")
                            for _, i in success["instructions"])):
                return True
    return False


def _intent_task(method, index):
    instructions = method["instructions"]
    for pos, (_, ins) in enumerate(instructions):
        if "Landroid/app/Activity;->getIntent()" not in _reference(ins):
            continue
        intent = _result_register(instructions, pos)
        if intent is None:
            continue
        for _, ctor in instructions[pos + 2:]:
            target = index.get(_reference(ctor)) if ctor.get_name().startswith("invoke-") else None
            args = _registers(ctor)
            if (not target or target["method_name"] != "<init>"
                    or "Landroid/content/Intent;" not in target["method_descriptor"]
                    or intent not in args[1:]):
                continue
            task_register = args[0]
            if not any("Landroid/os/AsyncTask;->execute(" in _reference(later)
                       and _registers(later)[:1] == [task_register]
                       for _, later in instructions[pos + 2:]):
                continue
            if not any(i.get_name() == "iput-object" and "Landroid/content/Intent;" in _reference(i)
                       for _, i in target["instructions"]):
                continue
            for worker in index.named(target["class_name"], "a"):
                if _worker_to_import(worker, index):
                    return worker
    return None


def _worker_to_import(worker, index):
    instructions = worker["instructions"]
    intent_fields = {_reference(ins) for ctor in index.named(worker["class_name"], "<init>")
                     for _, ins in ctor["instructions"]
                     if ins.get_name() == "iput-object"
                     and _reference(ins).endswith("Landroid/content/Intent;")}
    if not intent_fields:
        return None
    for pos, (_, ins) in enumerate(instructions):
        if "Landroid/content/Intent;->getData()" not in _reference(ins):
            continue
        receiver = _registers(ins)[:1]
        if not any(prior.get_name() == "iget-object" and _reference(prior) in intent_fields
                   and _registers(prior)[:1] == receiver
                   for _, prior in instructions[max(0, pos - 6):pos]):
            continue
        uri = _result_register(instructions, pos)
        if uri is None:
            continue
        for _, later in instructions[pos + 2:]:
            target = index.get(_reference(later)) if later.get_name().startswith("invoke-") else None
            if (target and uri in _registers(later)[1:]
                    and "Landroid/net/Uri;" in target["method_descriptor"]):
                sink = _import_to_name_write(target, index)
                if sink:
                    return target, sink
    return None


def _import_to_name_write(importer, index):
    code = importer["method"].get_code()
    if not (hasattr(code, "get_registers_size") and hasattr(code, "get_ins_size")):
        return None
    uri_parameter = code.get_registers_size() - code.get_ins_size() + 2
    for _, ins in importer["instructions"]:
        target = index.get(_reference(ins)) if ins.get_name().startswith("invoke-") else None
        if not target or uri_parameter not in _registers(ins)[1:]:
            continue
        sink = _raw_name_write(target, index)
        if sink:
            return sink
    return None


def _raw_name_getter(getter):
    if not _has(getter, "_display_name", "Landroid/content/ContentResolver;->query(",
                "Landroid/database/Cursor;->getString("):
        return False
    instructions = getter["instructions"]
    for pos, (_, ins) in enumerate(instructions):
        if "Landroid/database/Cursor;->getString(" not in _reference(ins):
            continue
        name = _result_register(instructions, pos)
        if name is None:
            continue
        for _, later in instructions[pos + 2:]:
            regs = _registers(later)
            if later.get_name() == "return-object" and regs[:1] == [name]:
                return True
            if regs and regs[0] == name and not later.get_name().startswith("invoke-"):
                break
    return False


def _raw_name_write(copy, index):
    """Name from same URI reaches File(base,name), FOS, then stream copy."""
    insns = copy["instructions"]
    for pos, (_, ins) in enumerate(insns):
        getter = index.get(_reference(ins)) if ins.get_name().startswith("invoke-") else None
        if not getter or not _raw_name_getter(getter):
            continue
        args = _registers(ins)
        if len(args) < 2:
            continue
        uri = args[-1]
        name = _result_register(insns, pos)
        if name is None:
            continue
        for join_pos in range(pos + 2, len(insns)):
            join = insns[join_pos][1]
            join_args = _registers(join)
            if ("Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V" not in _reference(join)
                    or len(join_args) < 3 or join_args[-1] != name):
                continue
            if any(_registers(i)[:1] == [name] and not i.get_name().startswith("invoke-")
                   for _, i in insns[pos + 2:join_pos]):
                continue
            destination, base = join_args[0], join_args[1]
            if not _app_cache_base(insns, join_pos, base):
                continue
            if any(token in _reference(i) for _, i in insns[pos + 2:join_pos]
                   for token in GUARDS):
                continue
            fos_pos = next((place for place in range(join_pos + 1, len(insns))
                            if "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V"
                            in _reference(insns[place][1])
                            and _registers(insns[place][1])[-1:] == [destination]), None)
            if fos_pos is None:
                continue
            if any(token in _reference(i) for _, i in insns[join_pos + 1:fos_pos]
                   for token in GUARDS):
                continue
            if not any("Landroid/content/ContentResolver;->openFileDescriptor(" in _reference(i)
                       and uri in _registers(i)[1:] for _, i in insns[pos + 2:fos_pos]):
                continue
            if not any("Ljava/io/InputStream;Ljava/io/OutputStream;" in _reference(i)
                       and i.get_name().startswith("invoke-")
                       for _, i in insns[fos_pos + 1:fos_pos + 12]):
                continue
            return copy, getter, insns[fos_pos][0]
    return None


def _app_cache_base(instructions, before, register):
    for pos, (_, ins) in enumerate(instructions[:before]):
        if "Landroid/content/Context;->getExternalCacheDir()" in _reference(ins):
            if _result_register(instructions, pos) == register:
                return True
    return False


def collect_office_document_evidence(manifest, dex_files):
    index, findings, seen = _Index(dex_files), [], set()
    for owner in _view_activities(manifest):
        for start, setup, callback, starter, worker in _start_task(index, owner):
            connection = _worker_to_import(worker, index)
            if not connection or owner in seen:
                continue
            importer, (copy, getter, fos_offset) = connection
            seen.add(owner)
            findings.append({
                "code": "view_provider_display_name_cache_write",
                "component": owner,
                "entry_location": _location(start, owner + "->"),
                "callback_location": _location(callback, owner + "->"),
                "uri_location": _location(worker, "Landroid/content/Intent;->getData()"),
                "name_query_location": _location(getter, "Landroid/content/ContentResolver;->query("),
                "code_location": {"dex_file": copy["dex_file"], "class_name": copy["class_name"],
                                  "method_name": copy["method_name"],
                                  "method_descriptor": copy["method_descriptor"],
                                  "offset": fos_offset},
                "destination": "app_external_cache_path_with_untrusted_name",
            })
    return findings


def assess_office_document_exposure(document, evidence):
    if document.get("collection_status") != "complete":
        return []
    findings, seen = [], set()
    for item in evidence:
        if item.get("code") != "view_provider_display_name_cache_write":
            continue
        if item["component"] in seen:
            continue
        seen.add(item["component"])
        findings.append({
            "code": item["code"], "finding_status": "suspected", "analysis_kind": "apk_static",
            "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
            "component": item["component"], "operation": "activity_intent",
            "code_location": item["code_location"], "source_evidence": item,
            "evidence": ["exported_content_view", "activity_import_callback",
                         "queried_display_name", "name_reaches_cache_file_write",
                         "same_uri_stream_copy"],
            "limitation": ("APK-only suspicion. The conditional import path, malicious "
                           "Provider delivery, escape into private storage and overwrite "
                           "were not dynamically verified."),
        })
    return findings
