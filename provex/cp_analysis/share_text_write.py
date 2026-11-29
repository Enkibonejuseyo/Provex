"""Evidence for an exported text-share Activity writing a caller-named file.

The pass requires the title-to-dialog-to-click path and the text-to-file path
in one Activity. It does not assume that an account exists or that the user
pressed the upload button; those are dynamic preconditions.
"""

from .consumer import _activities, _reference, _registers


TITLE = "android.intent.extra.TITLE"
TEXT = "android.intent.extra.TEXT"


def _ops(method):
    if method is None or method.get_code() is None:
        return []
    items = list(method.get_instructions_idx())
    if len(items) > 12000:
        return []
    return [(offset, ins.get_name(), _reference(ins), _registers(ins), ins)
            for offset, ins in items]


def _result(ops, index, kind="move-result-object"):
    if index + 1 < len(ops) and ops[index + 1][1] == kind and len(ops[index + 1][3]) == 1:
        return ops[index + 1][3][0]
    return None


def _call_ref(cls_name, method):
    return (cls_name + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")


def _has_ref(ops, reference):
    return any(name.startswith("invoke-") and ref == reference for _, name, ref, _, _ in ops)


def _title_candidate(method):
    ops = _ops(method)
    for i, (offset, name, ref, regs, _) in enumerate(ops):
        if name != "const-string" or ref != TITLE or len(regs) != 1:
            continue
        for j in range(i + 1, min(i + 9, len(ops))):
            _, call_name, call_ref, call_regs, _ = ops[j]
            if (not call_name.startswith("invoke-") or call_ref !=
                    "Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;"
                    or len(call_regs) != 2 or call_regs[1] != regs[0]):
                continue
            title_reg = _result(ops, j)
            if title_reg is None:
                continue
            # The title is copied as a fallback when SUBJECT is absent. This
            # requires the actual branch target, not just textual proximity.
            for k in range(j + 2, min(j + 12, len(ops) - 1)):
                move = ops[k]
                if (move[1] != "move-object" or len(move[3]) != 2
                        or move[3][1] != title_reg):
                    continue
                if not any(
                    branch[1] == "if-eqz" and branch[0] + branch[4].get_ref_off() * 2 == move[0]
                    for branch in ops[j + 2:k]
                ):
                    continue
                next_op = ops[k + 1]
                if (next_op[2].endswith("Landroid/widget/EditText;->setText(Ljava/lang/CharSequence;)V")
                        or next_op[2].endswith("Lcom/google/android/material/textfield/TextInputEditText;->setText(Ljava/lang/CharSequence;)V")) \
                        and len(next_op[3]) == 2 and next_op[3][1] == move[3][0]:
                    return {"title_offset": offset, "set_text_offset": next_op[0]}
    return None


def _sink_candidate(method):
    ops = _ops(method)
    code = method.get_code()
    if (not ops or method.get_descriptor().replace(" ", "") !=
            "(Ljava/lang/String;)Landroid/net/Uri;" or code.get_ins_size() != 2):
        return None
    filename_reg = code.get_registers_size() - 1
    text_reg = cache_reg = file_reg = stream_reg = data_reg = None
    offsets = {}
    for i, (offset, name, ref, regs, _) in enumerate(ops):
        if name == "const-string" and ref == TEXT and len(regs) == 1:
            text_key = regs[0]
            for j in range(i + 1, min(i + 6, len(ops))):
                if (ops[j][2] == "Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;"
                        and len(ops[j][3]) == 2 and ops[j][3][1] == text_key):
                    text_reg = _result(ops, j)
                    offsets["text_offset"] = offset
                    break
        if ref.endswith("->getCacheDir()Ljava/io/File;") and name.startswith("invoke-"):
            cache_reg = _result(ops, i)
        if (ref == "Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V"
                and len(regs) == 3 and regs[1] == cache_reg and regs[2] == filename_reg):
            file_reg = regs[0]
            offsets["file_offset"] = offset
        if (ref == "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V"
                and len(regs) == 2 and regs[1] == file_reg):
            stream_reg = regs[0]
            offsets["stream_offset"] = offset
        if (ref == "Ljava/lang/String;->getBytes()[B" and len(regs) == 1
                and regs[0] == text_reg):
            data_reg = _result(ops, i)
        if (ref == "Ljava/io/FileOutputStream;->write([B)V"
                and len(regs) == 2 and regs == [stream_reg, data_reg]
                and None not in (text_reg, cache_reg, file_reg, stream_reg, data_reg)
                and all(key in offsets for key in ("text_offset", "file_offset", "stream_offset"))
                and offsets["text_offset"] < offsets["file_offset"] < offsets["stream_offset"] < offset):
            offsets["write_offset"] = offset
            return offsets
    return None


def _click_candidate(method, sink_ref):
    ops = _ops(method)
    text_reg = name_reg = builder_reg = string_reg = None
    offsets = {}
    for i, (offset, name, ref, regs, _) in enumerate(ops):
        if ref.endswith("TextInputEditText;->getText()Landroid/text/Editable;") and name.startswith("invoke-"):
            text_reg = _result(ops, i)
        if ref == "Ljava/lang/Object;->toString()Ljava/lang/String;" and regs == [text_reg]:
            name_reg = _result(ops, i)
            offsets["dialog_name_offset"] = offset
        if (ref == "Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;"
                and len(regs) == 2 and regs[1] == name_reg and name_reg is not None
                and "suffix_offset" not in offsets):
            builder_reg = regs[0]
            offsets["append_name_offset"] = offset
        if (name == "const-string" and ref == ".txt" and len(regs) == 1
                and builder_reg is not None):
            suffix_reg = regs[0]
            if any(later[2] == "Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;"
                   and later[3] == [builder_reg, suffix_reg]
                   for later in ops[i + 1:min(i + 5, len(ops))]):
                offsets["suffix_offset"] = offset
        if (ref == "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;"
                and regs == [builder_reg] and "suffix_offset" in offsets):
            string_reg = _result(ops, i)
        if (ref == sink_ref and len(regs) == 2 and regs[1] == string_reg
                and all(key in offsets for key in
                        ("dialog_name_offset", "append_name_offset", "suffix_offset"))
                and offsets["dialog_name_offset"] < offsets["append_name_offset"] < offsets["suffix_offset"] < offset):
            offsets["sink_call_offset"] = offset
            return offsets
    return None


def _wired(cls, classes, title_ref, click_ref):
    """Require the shown dialog's onShow/onClick listeners to reach click_ref."""
    methods = [m for m in cls.get_methods() if m.get_code()]
    for shown in methods:
        shown_ops = _ops(shown)
        if not (_has_ref(shown_ops, title_ref) and
                any(ref.endswith("AlertDialog;->setOnShowListener(Landroid/content/DialogInterface$OnShowListener;)V")
                    for _, name, ref, _, _ in shown_ops if name.startswith("invoke-"))):
            continue
        onshow_classes = {ref.split("->", 1)[0] for _, name, ref, _, _ in shown_ops
                          if name.startswith("invoke-") and
                          "-><init>(" in ref and ref.split("->", 1)[0] in classes}
        for onshow_name in onshow_classes:
            onshow = next((m for m in classes[onshow_name][1].get_methods()
                           if m.get_name() == "onShow" and m.get_code()), None)
            if onshow is None:
                continue
            for _, name, wire_ref, _, _ in _ops(onshow):
                if not name.startswith("invoke-") or not wire_ref.startswith(cls.get_name() + "->"):
                    continue
                wire = next((m for m in methods if _call_ref(cls.get_name(), m) == wire_ref), None)
                if wire is None:
                    continue
                wire_ops = _ops(wire)
                if not any(ref.endswith("->setOnClickListener(Landroid/view/View$OnClickListener;)V")
                           for _, op, ref, _, _ in wire_ops if op.startswith("invoke-")):
                    continue
                onclick_classes = {ref.split("->", 1)[0] for _, op, ref, _, _ in wire_ops
                                   if op.startswith("invoke-") and "-><init>(" in ref
                                   and ref.split("->", 1)[0] in classes}
                for onclick_name in onclick_classes:
                    onclick = next((m for m in classes[onclick_name][1].get_methods()
                                    if m.get_name() == "onClick" and m.get_code()), None)
                    if onclick is not None and _has_ref(_ops(onclick), click_ref):
                        return {"dialog_method": shown.get_name(),
                                "dialog_descriptor": shown.get_descriptor(),
                                "onshow_class": onshow_name,
                                "onclick_class": onclick_name}
    return None


def collect_share_text_writes(manifest, dex_files):
    classes = {cls.get_name(): (dex_name, cls)
               for dex_name, dex in dex_files for cls in dex.get_classes()}
    records = []
    for activity in _activities(manifest):
        if activity["permission"] or "android.intent.action.SEND" not in activity["actions"]:
            continue
        item = classes.get(activity["target"])
        if item is None:
            continue
        dex_name, cls = item
        methods = [m for m in cls.get_methods() if m.get_code()]
        titles = [(m, _title_candidate(m)) for m in methods]
        sinks = [(m, _sink_candidate(m)) for m in methods]
        for title, title_flow in titles:
            if title_flow is None:
                continue
            title_ref = _call_ref(cls.get_name(), title)
            for sink, sink_flow in sinks:
                if sink_flow is None:
                    continue
                sink_ref = _call_ref(cls.get_name(), sink)
                for click in methods:
                    click_flow = _click_candidate(click, sink_ref)
                    if click_flow is None:
                        continue
                    click_ref = _call_ref(cls.get_name(), click)
                    wiring = _wired(cls, classes, title_ref, click_ref)
                    if wiring is None:
                        continue
                    records.append({"component": activity["component"],
                                    "activity_class": activity["target"], "dex_file": dex_name,
                                    "title_method": title.get_name(),
                                    "title_descriptor": title.get_descriptor(), **title_flow,
                                    "click_method": click.get_name(),
                                    "click_descriptor": click.get_descriptor(), **click_flow,
                                    "sink_method": sink.get_name(),
                                    "sink_descriptor": sink.get_descriptor(), **sink_flow,
                                    **wiring})
                    break
    return records


def assess_share_text_writes(document):
    if document.get("collection_status") != "complete":
        return []
    return [{"code": "exported_send_text_title_private_file_write",
             "finding_status": "suspected", "analysis_kind": "apk_static",
             "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
             "component": item["component"], "operation": "activity_file_write",
             "code_location": {"dex_file": item["dex_file"],
                               "class_name": item["activity_class"],
                               "method_name": item["sink_method"],
                               "method_descriptor": item["sink_descriptor"],
                               "offset": item["file_offset"]},
             "title_location": {"dex_file": item["dex_file"],
                                "class_name": item["activity_class"],
                                "method_name": item["title_method"],
                                "method_descriptor": item["title_descriptor"],
                                "offset": item["title_offset"]},
             "click_location": {"dex_file": item["dex_file"],
                                "class_name": item["activity_class"],
                                "method_name": item["click_method"],
                                "method_descriptor": item["click_descriptor"],
                                "offset": item["sink_call_offset"]},
             "evidence": ["exported_unprotected_send_activity", "title_extra_prefills_dialog",
                          "dialog_click_adds_txt_suffix", "text_extra_reaches_file_output_stream",
                          "dialog_click_listener_reaches_sink"],
             "potential_effect": "private_file_path_escape_if_title_contains_traversal",
             "limitation": ("Static suspicion: a signed-in account, user confirmation, "
                            "actual Intent delivery, and private-file overwrite were not tested.")}
            for item in document.get("share_text_writes", [])]
