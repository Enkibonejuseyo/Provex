"""Find exported share Activities with a bypassable lexical private-path guard.

This pass reports APK evidence only. It does not infer that an upload succeeded.
"""

from .consumer import _activities, _reference, _registers


def _candidate(method):
    if method.get_code() is None:
        return None
    pairs = list(method.get_instructions_idx())
    if len(pairs) > 10000:
        return None
    refs = [_reference(ins) for _, ins in pairs]
    strings = {_reference(ins) for _, ins in pairs if ins.get_name().startswith("const-string")}
    if not {"android.intent.extra.STREAM", "/data"}.issubset(strings):
        return None
    required = (
        "->getIntent()Landroid/content/Intent;",
        "Landroid/content/Intent;->getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;",
        "Landroid/net/Uri;->toString()Ljava/lang/String;",
        "->getPackageName()Ljava/lang/String;",
        "->getCacheDir()Ljava/io/File;",
        "Ljava/io/File;->getPath()Ljava/lang/String;",
        "Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z",
        "->finish()V",
    )
    if not all(any(reference.endswith(needle) for reference in refs) for needle in required):
        return None
    if any("->getCanonicalPath()" in ref or "->getCanonicalFile()" in ref
           or "->normalize()" in ref for ref in refs):
        return None
    uri_index = next(i for i, ref in enumerate(refs)
                     if ref == "Landroid/net/Uri;->toString()Ljava/lang/String;")
    cache_index = next((i for i in range(uri_index + 1, len(pairs))
                        if refs[i].endswith("->getCacheDir()Ljava/io/File;")), None)
    if cache_index is None:
        return None
    path_index = next((i for i in range(cache_index + 1, min(cache_index + 5, len(pairs)))
                       if refs[i] == "Ljava/io/File;->getPath()Ljava/lang/String;"), None)
    if path_index is None or path_index + 1 >= len(pairs):
        return None
    path_result = pairs[path_index + 1][1]
    if path_result.get_name() != "move-result-object":
        return None
    path_regs = _registers(path_result)
    if len(path_regs) != 1:
        return None
    cache_contains = next((i for i in range(path_index + 2, min(path_index + 7, len(pairs)))
                           if refs[i] == "Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z"
                           and len(_registers(pairs[i][1])) >= 2
                           and _registers(pairs[i][1])[1] == path_regs[0]), None)
    if cache_contains is None or cache_contains + 2 >= len(pairs):
        return None
    result = pairs[cache_contains + 1][1]
    branch = pairs[cache_contains + 2][1]
    flag = _registers(result)
    if result.get_name() != "move-result" or len(flag) != 1:
        return None
    if branch.get_name() != "if-nez" or _registers(branch) != flag:
        return None
    branch_offset = pairs[cache_contains + 2][0]
    bypass_target = branch_offset + branch.get_ref_off() * 2
    if bypass_target >= pairs[cache_contains][0]:
        return None
    finish = next((i for i in range(cache_contains + 3, len(pairs))
                   if refs[i].endswith("->finish()V")), None)
    if finish is None:
        return None
    # The positive cache substring test jumps back to the next item, bypassing
    # finish(). A path such as cache/../ remains lexically inside the cache.
    return {"guard_offset": pairs[cache_contains][0],
            "bypass_branch_offset": branch_offset,
            "bypass_target_offset": bypass_target,
            "finish_offset": pairs[finish][0],
            "method": method.get_name(),
            "method_descriptor": method.get_descriptor()}


def collect_lexical_path_guards(manifest, dex_files):
    classes = {}
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            classes[cls.get_name()] = (dex_name, cls)
    results = []
    for activity in _activities(manifest):
        if activity["permission"] or not any(action in activity["actions"] for action in
                                               ("android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE")):
            continue
        item = classes.get(activity["target"])
        if not item:
            continue
        dex_name, cls = item
        for method in cls.get_methods():
            match = _candidate(method)
            if match is not None:
                results.append({"component": activity["component"],
                                "target_activity": activity["target"],
                                "dex_file": dex_name, **match})
    return results


def assess_lexical_path_guards(document):
    if document.get("collection_status") != "complete":
        return []
    findings = []
    for flow in document.get("lexical_path_guards", []):
        findings.append({
            "code": "external_stream_lexical_private_path_guard",
            "finding_status": "suspected", "analysis_kind": "apk_static",
            "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
            "component": flow["component"], "operation": "activity_intent",
            "code_location": {"dex_file": flow["dex_file"],
                              "class_name": flow["target_activity"],
                              "method_name": flow["method"],
                              "method_descriptor": flow["method_descriptor"],
                              "offset": flow["guard_offset"]},
            "bypass_branch_offset": flow["bypass_branch_offset"],
            "bypass_target_offset": flow["bypass_target_offset"],
            "finish_offset": flow["finish_offset"],
            "evidence": ["exported_send_activity", "external_stream_uri",
                         "cache_path_substring_bypasses_finish"],
            "potential_effect": "private_file_path_escape_if_cache_dotdot_is_supplied",
            "limitation": ("Static suspicion: Intent delivery, URI resolution, upload, and "
                           "private-file access were not tested."),
        })
    return findings
