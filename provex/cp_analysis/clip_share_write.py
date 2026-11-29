"""Static evidence for SEND ClipData names reaching a cache file write.

The analyzer follows the exact ClipData item URI through a name-query helper
and an import helper.  It does not assume that EXTRA_STREAM is converted to
ClipData by Android, and it does not execute the external provider.
"""

from .consumer import NS, _class_name, _reference, _registers, _writes_first

SEND = "android.intent.action.SEND"
DISPLAY_NAME = "_display_name"
INTENT = "Landroid/content/Intent;->getAction()Ljava/lang/String;"
GUARDS = ("->getCanonicalPath(", "->getCanonicalFile(", "->normalize(",
          "->getName(", "->sanitize(")


def _ins(method):
    if method is None or method.get_code() is None:
        return []
    result = list(method.get_instructions_idx())
    return result if len(result) <= 12000 else []


def _methods(dex_files):
    methods, dex_for = {}, {}
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            for method in cls.get_methods():
                ref = (cls.get_name() + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")
                methods[ref] = method
                dex_for[ref] = dex_name
    return methods, dex_for


def _location(ref, offset):
    owner, method = ref.split("->", 1)
    return {"class_name": owner, "method": method, "offset": offset}


def _standard_location(location, dex_for):
    ref = location["class_name"] + "->" + location["method"]
    method_name, descriptor = location["method"].split("(", 1)
    return {"dex_file": dex_for[ref], "class_name": location["class_name"],
            "method_name": method_name, "method_descriptor": "(" + descriptor,
            "offset": location["offset"]}


def _activities(manifest):
    app = manifest.find("application")
    if app is None or app.get(NS + "enabled") == "false":
        return []
    package = manifest.get("package", "")
    result = []
    for node in app.findall("activity"):
        if (node.get(NS + "exported") != "true" or node.get(NS + "enabled") == "false"
                or node.get(NS + "permission") or app.get(NS + "permission")):
            continue
        if not any(any(action.get(NS + "name") == SEND for action in filt.findall("action"))
                   for filt in node.findall("intent-filter")):
            continue
        name = node.get(NS + "name")
        if name:
            component = _class_name(name, package)
            result.append({"component": component, "target": "L" + component.replace(".", "/") + ";"})
    return result


def _readable_name(method, method_ref):
    """Require a queried `_display_name` projection and returned getString(0)."""
    code = method.get_code()
    if code is None or code.get_ins_size() != 2:
        return None
    first = code.get_registers_size() - 2
    state = {first: ("context",), first + 1: ("uri",)}
    pending, query_at, name_at, moved = None, None, None, False
    for offset, item in _ins(method):
        name, ref, regs = item.get_name(), _reference(item), _registers(item)
        values = [state.get(reg) for reg in regs]
        if name.startswith("move-result") and regs:
            if pending is None:
                state.pop(regs[0], None)
            else:
                state[regs[0]] = pending
            pending = None
            continue
        if name.startswith("move") and len(regs) >= 2:
            if regs[1] in state:
                state[regs[0]] = state[regs[1]]
            else:
                state.pop(regs[0], None)
            continue
        if name.startswith("const-string") and regs:
            state[regs[0]] = ("const", ref)
            continue
        if name.startswith("const") and regs:
            state[regs[0]] = ("number", 0) if name.startswith("const/4") and "0" in item.get_output() else None
            continue
        if name == "return-object" and values == [("display_name",)]:
            return {"query_location": _location(method_ref, query_at),
                    "display_name_location": _location(method_ref, name_at)} if query_at is not None and name_at is not None else None
        if name == "filled-new-array" and values == [("const", DISPLAY_NAME)]:
            pending = ("projection",)
        elif name.startswith("invoke-"):
            pending = None
            if ref.endswith("->getContentResolver()Landroid/content/ContentResolver;") and values == [("context",)]:
                pending = ("resolver",)
            elif ref.startswith("Landroid/content/ContentResolver;->query(") and len(values) >= 3 and values[:3] == [("resolver",), ("uri",), ("projection",)]:
                pending = ("cursor",)
                query_at = offset
            elif ref == "Landroid/database/Cursor;->moveToFirst()Z" and values == [("cursor",)]:
                moved = True
            elif ref == "Landroid/database/Cursor;->getString(I)Ljava/lang/String;" and moved and values == [("cursor",), ("number", 0)]:
                pending = ("display_name",)
                name_at = offset
        elif regs and _writes_first(item) and name != "check-cast":
            state.pop(regs[0], None)
    return None


def _cache_base(method):
    state, pending, returns, calls = {}, False, 0, set()
    for _, item in _ins(method):
        name, ref, regs = item.get_name(), _reference(item), _registers(item)
        if name.startswith("move-result") and regs:
            if pending:
                state[regs[0]] = True
            else:
                state.pop(regs[0], None)
            pending = False
        elif name.startswith("move") and len(regs) >= 2:
            if state.get(regs[1]):
                state[regs[0]] = True
            else:
                state.pop(regs[0], None)
        elif name.startswith("invoke-"):
            pending = ref.endswith(("->getCacheDir()Ljava/io/File;",
                                    "->getExternalCacheDir()Ljava/io/File;"))
            if pending:
                calls.add(ref)
        elif name == "return-object":
            returns += 1
            if not regs or not state.get(regs[0]):
                return False
        elif regs and _writes_first(item) and name != "check-cast":
            state.pop(regs[0], None)
    return returns > 0 and any("->getCacheDir()" in ref for ref in calls) and any("->getExternalCacheDir()" in ref for ref in calls)


def _writer(method, method_ref, methods):
    """Require name-to-File plus same-URI stream read and file write."""
    code = method.get_code()
    if code is None or code.get_ins_size() != 3:
        return None
    first = code.get_registers_size() - 3
    state = {first: ("context",), first + 1: ("uri",), first + 2: ("name",)}
    pending = None
    evidence = {}
    buffer_reg = None
    for offset, item in _ins(method):
        name, ref, regs = item.get_name(), _reference(item), _registers(item)
        values = [state.get(reg) for reg in regs]
        if name.startswith("move-result") and regs:
            if pending is None:
                state.pop(regs[0], None)
            else:
                state[regs[0]] = pending
            pending = None
            continue
        if name.startswith("move") and len(regs) >= 2:
            if regs[1] in state:
                state[regs[0]] = state[regs[1]]
            else:
                state.pop(regs[0], None)
            continue
        if name.startswith("const-string") and regs:
            state[regs[0]] = ("const", ref)
            continue
        if name.startswith("new-instance") and regs:
            state[regs[0]] = ("new", ref)
            continue
        if not name.startswith("invoke-"):
            if regs and _writes_first(item) and name != "check-cast":
                state.pop(regs[0], None)
            continue
        pending = None
        if (ref in methods and ref.endswith(")Ljava/io/File;")
                and values == [("context",)] and _cache_base(methods[ref])):
            pending = ("cache_base",)
        elif ref == "Ljava/io/File;->getPath()Ljava/lang/String;" and values == [("cache_base",)]:
            pending = ("cache_path",)
        elif ref.startswith("Ljava/lang/StringBuilder;->append(") and len(values) == 2:
            if values[1] == ("cache_path",):
                state[regs[0]] = ("cache_builder",)
                pending = ("cache_builder",)
            elif values[0] == ("cache_builder",):
                pending = ("cache_builder",)
        elif ref == "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;" and values == [("cache_builder",)]:
            pending = ("cache_path",)
        elif ref == "Ljava/io/File;-><init>(Ljava/lang/String;)V" and len(values) == 2 and values[1] == ("cache_path",):
            state[regs[0]] = ("base_dir",)
        elif (ref == "Ljava/lang/String;->replaceAll(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"
              and values == [("name",), ("const", "\\s"), ("const", "")]):
            pending = ("space_stripped_name",)
        elif ref == "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V" and len(values) == 3 and values[1:] == [("base_dir",), ("space_stripped_name",)]:
            state[regs[0]] = ("target_file",)
            evidence["file_location"] = _location(method_ref, offset)
        elif ref == "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V" and len(values) == 2 and values[1] == ("target_file",):
            state[regs[0]] = ("output_stream",)
            evidence["code_location"] = _location(method_ref, offset)
        elif ref.endswith("->getContentResolver()Landroid/content/ContentResolver;") and values == [("context",)]:
            pending = ("resolver",)
        elif ref == "Landroid/content/ContentResolver;->openInputStream(Landroid/net/Uri;)Ljava/io/InputStream;" and values == [("resolver",), ("uri",)]:
            pending = ("input_stream",)
            evidence["stream_location"] = _location(method_ref, offset)
        elif ref == "Ljava/io/InputStream;->read([B)I" and len(values) == 2 and values[0] == ("input_stream",):
            buffer_reg = regs[1]
        elif ref in ("Ljava/io/OutputStream;->write([BII)V", "Ljava/io/FileOutputStream;->write([BII)V") and len(values) == 4 and values[0] == ("output_stream",) and regs[1] == buffer_reg:
            evidence["write_location"] = _location(method_ref, offset)
            if all(key in evidence for key in ("file_location", "code_location", "stream_location")):
                return evidence
        elif any(marker in ref for marker in GUARDS) and any(v in (("name",), ("space_stripped_name",), ("target_file",)) for v in values):
            return None
    return None


def _entry(method, method_ref, methods):
    """Tie a single ClipData item to both the name query and import helper."""
    instructions = _ins(method)
    if not any(_reference(item) == SEND for _, item in instructions):
        return []
    code = method.get_code()
    first = code.get_registers_size() - code.get_ins_size()
    state = {first: ("activity",)}
    pending = None
    findings = []
    for offset, item in instructions:
        name, ref, regs = item.get_name(), _reference(item), _registers(item)
        values = [state.get(reg) for reg in regs]
        if name.startswith("move-result") and regs:
            if pending is None:
                state.pop(regs[0], None)
            else:
                state[regs[0]] = pending
            pending = None
            continue
        if name.startswith("move") and len(regs) >= 2:
            if regs[1] in state:
                state[regs[0]] = state[regs[1]]
            else:
                state.pop(regs[0], None)
            continue
        if name.startswith("const-string") and regs:
            state[regs[0]] = ("const", ref)
            continue
        if not name.startswith("invoke-"):
            if regs and _writes_first(item) and name != "check-cast":
                state.pop(regs[0], None)
            continue
        pending = None
        if ref.endswith("->getIntent()Landroid/content/Intent;") and values == [("activity",)]:
            pending = ("intent",)
        elif ref == INTENT and values == [("intent",)]:
            pending = ("action",)
        elif ref == "Ljava/lang/String;->equals(Ljava/lang/Object;)Z" and values == [("action",), ("const", SEND)]:
            state["send_checked"] = True
        elif ref == "Landroid/content/Intent;->getClipData()Landroid/content/ClipData;" and values == [("intent",)]:
            pending = ("clip",)
        elif ref == "Landroid/content/ClipData;->getItemAt(I)Landroid/content/ClipData$Item;" and len(values) == 2 and values[0] == ("clip",):
            pending = ("item", offset)
        elif ref == "Landroid/content/ClipData$Item;->getUri()Landroid/net/Uri;" and values and values[0] and values[0][0] == "item":
            pending = ("uri", values[0][1], offset)
        elif (ref in methods and ref.endswith("Landroid/net/Uri;)Ljava/lang/String;")
              and len(values) == 2 and values[0] == ("activity",) and values[1] and values[1][0] == "uri"):
            info = _readable_name(methods[ref], ref)
            if info is not None:
                pending = ("name", values[1][1], ref, info)
        elif (ref in methods and len(values) == 3 and values[0] == ("activity",)
              and values[1] and values[1][0] == "uri" and values[2] and values[2][0] == "name"
              and values[1][1] == values[2][1] and state.get("send_checked")):
            writer = _writer(methods[ref], ref, methods)
            if writer is not None:
                findings.append({"source_location": _location(method_ref, values[1][2]),
                                 "name_helper": values[2][2], "write_helper": ref,
                                 **values[2][3], **writer})
    return findings


def collect_clip_share_write_flows(manifest, dex_files):
    """Return static evidence for a SEND Activity's ClipData import path."""
    activities = _activities(manifest)
    if not activities or not any(DISPLAY_NAME in dex.get_strings() for _, dex in dex_files):
        return []
    methods, dex_for = _methods(dex_files)
    result = []
    for activity in activities:
        for method_name in ("onResume()V", "onCreate(Landroid/os/Bundle;)V"):
            method_ref = activity["target"] + "->" + method_name
            method = methods.get(method_ref)
            if method is None:
                continue
            for flow in _entry(method, method_ref, methods):
                for key in ("source_location", "query_location", "display_name_location",
                            "file_location", "code_location", "stream_location", "write_location"):
                    flow[key] = _standard_location(flow[key], dex_for)
                result.append({**activity, "route": "send_clip_data_import", **flow})
    return result


def assess_clip_share_write(document):
    package, sha = document.get("package_name"), document.get("apk_sha256")
    if not package or not sha:
        return []
    return [{"code": "shared_clip_display_name_file_write",
             "finding_status": "suspected", "analysis_kind": "apk_static",
             "package_name": package, "apk_sha256": sha,
             "component": flow["component"], "operation": "ACTION_SEND",
             "columns": [DISPLAY_NAME], "candidate_uri": None,
             "code_location": flow["code_location"], "source_location": flow["source_location"],
             "evidence": {key: flow[key] for key in ("name_helper", "write_helper", "query_location",
                                                  "display_name_location", "file_location", "stream_location", "write_location")},
             "limitation": "APK reads ClipData, not EXTRA_STREAM directly. Android documents EXTRA_STREAM-to-ClipData copying at Context.startActivity; the external provider response and actual overwrite were not executed or verified."}
            for flow in document.get("clip_share_write_flows", [])]
