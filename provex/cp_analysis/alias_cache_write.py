"""Static evidence for an exported VIEW alias importing a provider-named file.

This deliberately follows only a short Activity -> Intent helper -> copy helper
chain.  It requires the same content URI at query and openInputStream, a cursor
``_display_name`` reaching a File below externalCacheDir, and a stream copy to
that file.  Conditional reachability and the actual file overwrite remain
unverified until an Android execution.
"""

from .consumer import (NS, _class_name, _reference, _registers, _writes_first)

VIEW = "android.intent.action.VIEW"
DISPLAY_NAME = "_display_name"
GUARDS = ("->getCanonicalPath(", "->getCanonicalFile(", "->normalize(",
          "->getName(", "->sanitize(", "->startsWith(", "->contains(")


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
    return {"class_name": ref.split("->", 1)[0], "method": ref.split("->", 1)[1],
            "offset": offset}


def _standard_location(location, dex_for):
    ref = location["class_name"] + "->" + location["method"]
    method_name, descriptor = location["method"].split("(", 1)
    return {"dex_file": dex_for[ref], "class_name": location["class_name"],
            "method_name": method_name, "method_descriptor": "(" + descriptor,
            "offset": location["offset"]}


def _aliases(manifest):
    app = manifest.find("application")
    if app is None or app.get(NS + "enabled") == "false":
        return []
    package = manifest.get("package", "")
    targets = {_class_name(node.get(NS + "name", ""), package): node
               for node in app.findall("activity") if node.get(NS + "name")}
    result = []
    for node in app.findall("activity-alias"):
        name, target = node.get(NS + "name"), node.get(NS + "targetActivity")
        if (not name or not target or node.get(NS + "exported") != "true"
                or node.get(NS + "enabled") == "false"
                or node.get(NS + "permission") or app.get(NS + "permission")):
            continue
        actual_target = _class_name(target, package)
        target_node = targets.get(actual_target)
        if target_node is None or target_node.get(NS + "permission"):
            continue
        if not any(
                any(action.get(NS + "name") == VIEW for action in filt.findall("action"))
                and any(data.get(NS + "scheme") == "content" for data in filt.findall("data"))
                and any((data.get(NS + "mimeType") or "").startswith("image/")
                        for data in filt.findall("data"))
                for filt in node.findall("intent-filter")):
            continue
        result.append({"component": _class_name(name, package),
                       "target": "L" + actual_target.replace(".", "/") + ";"})
    return result


def _recent_result(instructions, index, call_ref):
    if index < 1 or instructions[index][1].get_name() != "move-result-object":
        return False
    previous = instructions[index - 1][1]
    return previous.get_name().startswith("invoke-") and _reference(previous) == call_ref


def _entry_helpers(target, methods):
    """Yield helpers receiving the Activity's getIntent() result."""
    seen = set()
    for lifecycle in ("onCreate", "onNewIntent", "onInitViews"):
        prefix = target + "->" + lifecycle + "("
        for lifecycle_ref, lifecycle_method in methods.items():
            if not lifecycle_ref.startswith(prefix):
                continue
            called = {_reference(item) for _, item in _ins(lifecycle_method)
                      if item.get_name().startswith("invoke-")}
            candidates = [(lifecycle_ref, lifecycle_method)] + [
                (ref, methods[ref]) for ref in called if ref in methods and ref.startswith(target + "->")]
            for entry_ref, entry in candidates:
                instructions = _ins(entry)
                this_reg = entry.get_code().get_registers_size() - entry.get_code().get_ins_size()
                for index, (offset, item) in enumerate(instructions):
                    ref, regs = _reference(item), _registers(item)
                    if (not item.get_name().startswith("invoke-") or not ref.endswith("(Landroid/content/Intent;)Ljava/lang/String;")
                            or len(regs) != 1 or ref not in methods):
                        continue
                    intent_reg = regs[0]
                    if any(_registers(prior)[0] == intent_reg and _recent_result(instructions, pos,
                           "Landroid/app/Activity;->getIntent()Landroid/content/Intent;")
                           and _registers(instructions[pos - 1][1]) == [this_reg]
                           for pos, (_, prior) in enumerate(instructions[max(0, index - 8):index],
                                                             max(0, index - 8))
                           if _registers(prior)):
                        key = (entry_ref, offset, ref)
                        if key not in seen:
                            seen.add(key)
                            yield key


def _helper_copiers(helper, methods):
    instructions = _ins(helper)
    if not instructions or helper.get_code().get_ins_size() != 1:
        return []
    first = helper.get_code().get_registers_size() - helper.get_code().get_ins_size()
    intent_reg, uri_regs, pending = first, set(), False
    results = []
    for offset, item in instructions:
        name, ref, regs = item.get_name(), _reference(item), _registers(item)
        if name.startswith("move-result") and regs:
            uri_regs.discard(regs[0])
            if pending:
                uri_regs.add(regs[0])
            pending = False
        elif name.startswith("move-object") and len(regs) == 2:
            if regs[1] in uri_regs:
                uri_regs.add(regs[0])
            else:
                uri_regs.discard(regs[0])
        elif name.startswith("invoke-"):
            if ref == "Landroid/content/Intent;->getData()Landroid/net/Uri;" and regs == [intent_reg]:
                pending = True
            elif (ref in methods and ref.endswith("Landroid/net/Uri;)Ljava/lang/String;")
                  and any(reg in uri_regs for reg in regs[1:])):
                results.append(ref)
            else:
                pending = False
        elif regs and _writes_first(item):
            uri_regs.discard(regs[0])
    return results


def _copies_bytes(ref, methods):
    direct = {"Landroid/os/FileUtils;->copy(Ljava/io/InputStream;Ljava/io/OutputStream;)J",
              "Ljava/io/InputStream;->transferTo(Ljava/io/OutputStream;)J"}
    if ref in direct:
        return True
    wrapper = methods.get(ref)
    if wrapper is None or wrapper.get_code() is None or wrapper.get_code().get_ins_size() != 2:
        return False
    first = wrapper.get_code().get_registers_size() - 2
    return any(item.get_name().startswith("invoke-")
               and _reference(item) == "Landroid/os/FileUtils;->copy(Ljava/io/InputStream;Ljava/io/OutputStream;)J"
               and _registers(item) == [first, first + 1]
               for _, item in _ins(wrapper))


def _copy_flow(method, method_ref, methods):
    """Track the URI, name, base, file and stream through one copy helper."""
    instructions = _ins(method)
    if not instructions:
        return None
    code = method.get_code()
    first = code.get_registers_size() - code.get_ins_size()
    # The supported helper shape has (Context, Uri) as its last two inputs.
    if (code.get_ins_size() != 2
            or not method_ref.split("(", 1)[1].split(")", 1)[0].endswith("Landroid/net/Uri;")):
        return None
    starts = [index for index, (_, item) in enumerate(instructions)
              if item.get_name().startswith("invoke-")
              and _reference(item).endswith("->getContentResolver()Landroid/content/ContentResolver;")
              and _registers(item) == [first]
              and any(_reference(prior) == "content" for _, prior in instructions[max(0, index - 45):index])
              and any("->getScheme()Ljava/lang/String;" in _reference(prior)
                      for _, prior in instructions[max(0, index - 45):index])]
    for start in starts:
        evidence = _copy_window(instructions[start:], method_ref, first, methods)
        if evidence is not None:
            return evidence
    return None


def _copy_window(instructions, method_ref, first, methods):
    state = {first: ("context",), first + 1: ("uri",)}
    pending = None
    evidence = {}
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
        if ref.endswith("->getContentResolver()Landroid/content/ContentResolver;") and values == [("context",)]:
            pending = ("resolver",)
        elif ref.endswith("->getExternalCacheDir()Ljava/io/File;") and values == [("context",)]:
            pending = ("cache",)
        elif ref == "Ljava/io/File;->getAbsolutePath()Ljava/lang/String;" and values == [("cache",)]:
            pending = ("cache_path",)
        elif ref.startswith("Landroid/content/ContentResolver;->query(") and len(values) >= 2 and values[:2] == [("resolver",), ("uri",)]:
            pending = ("cursor",)
            evidence["query"] = _location(method_ref, offset)
        elif ref == "Landroid/database/Cursor;->moveToFirst()Z" and values == [("cursor",)]:
            pending = ("boolean",)
        elif ref.startswith("Landroid/database/Cursor;->getColumnIndex(") and values == [("cursor",), ("const", DISPLAY_NAME)]:
            pending = ("column",)
            evidence["display_name_column"] = _location(method_ref, offset)
        elif ref == "Landroid/database/Cursor;->getString(I)Ljava/lang/String;" and values == [("cursor",), ("column",)]:
            pending = ("display_name",)
            evidence["display_name"] = _location(method_ref, offset)
        elif ref == "Landroid/content/ContentResolver;->openInputStream(Landroid/net/Uri;)Ljava/io/InputStream;" and values == [("resolver",), ("uri",)]:
            pending = ("input_stream",)
            evidence["open_input_stream"] = _location(method_ref, offset)
        elif ref == "Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V" and len(values) == 3 and values[1:] == [("cache_path",), ("display_name",)]:
            state[regs[0]] = ("file",)
            evidence["file"] = _location(method_ref, offset)
        elif ref == "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V" and len(values) == 2 and values[1] == ("file",):
            state[regs[0]] = ("output_stream",)
            evidence["file_output_stream"] = _location(method_ref, offset)
        elif (_copies_bytes(ref, methods) and len(values) >= 2
              and values[-2:] == [("input_stream",), ("output_stream",)]):
            evidence["stream_copy"] = _location(method_ref, offset)
            if all(key in evidence for key in ("query", "display_name_column", "display_name", "open_input_stream", "file", "file_output_stream")):
                return evidence
        elif any(marker in ref for marker in GUARDS) and any(value in (("display_name",), ("file",)) for value in values):
            return None
    return None


def collect_alias_cache_write_flows(manifest, dex_files):
    """Return APK-only evidence; no Intent or provider is executed."""
    aliases = _aliases(manifest)
    if not aliases or not any(DISPLAY_NAME in dex.get_strings() for _, dex in dex_files):
        return []
    methods, dex_for = _methods(dex_files)
    result = []
    for alias in aliases:
        for entry_ref, source_offset, helper_ref in _entry_helpers(alias["target"], methods):
            for copier_ref in _helper_copiers(methods[helper_ref], methods):
                evidence = _copy_flow(methods[copier_ref], copier_ref, methods)
                if evidence is None:
                    continue
                result.append({**alias, "route": "activity_alias_cache_copy",
                               "source_location": _standard_location(_location(entry_ref, source_offset), dex_for),
                               "intent_helper": helper_ref, "copy_helper": copier_ref,
                               "query_location": _standard_location(evidence["query"], dex_for),
                               "display_name_location": _standard_location(evidence["display_name"], dex_for),
                               "file_location": _standard_location(evidence["file"], dex_for),
                               "code_location": _standard_location(evidence["file_output_stream"], dex_for),
                               "copy_location": _standard_location(evidence["stream_copy"], dex_for)})
    return result


def assess_alias_cache_write(document):
    package = document.get("package_name")
    sha = document.get("apk_sha256")
    if not package or not sha:
        return []
    return [{"code": "imported_display_name_external_cache_file_write",
             "finding_status": "suspected", "analysis_kind": "apk_static",
             "package_name": package, "apk_sha256": sha,
             "component": flow["component"], "operation": "ACTION_VIEW",
             "columns": [DISPLAY_NAME],
             "candidate_uri": None, "code_location": flow["code_location"],
             "source_location": flow["source_location"],
             "evidence": {key: flow[key] for key in ("target", "intent_helper", "copy_helper",
                                                  "query_location", "display_name_location", "file_location", "copy_location")},
             "limitation": "APK static path only; native-decoded branch condition, provider MIME response, URI grant, and actual overwrite were not executed or verified."}
            for flow in document.get("alias_cache_write_flows", [])]
