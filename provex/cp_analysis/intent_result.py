"""APK evidence that an exported Activity returns its incoming Intent unchanged.

The result Intent can retain URI grant flags. This pass follows an actual DEX
register path and records suspicion; it does not test delivery or permissions.
"""

from .consumer import _activities, _branch_targets, _reference, _registers, _writes_first


CALLBACKS = {"onStart": "()V", "onBackPressed": "()V"}
GET_INTENT = "->getIntent()Landroid/content/Intent;"
SET_RESULT = "Landroid/app/Activity;->setResult(ILandroid/content/Intent;)V"
MAX_STATES = 8000


def _trace(method):
    code = method.get_code()
    if code is None:
        return []
    pairs = list(method.get_instructions_idx())
    if not pairs or len(pairs) > 10000:
        return []
    this_register = code.get_registers_size() - code.get_ins_size()
    offsets = {offset: index for index, (offset, _) in enumerate(pairs)}
    results = []
    for index, (offset, instruction) in enumerate(pairs[:-1]):
        if (not instruction.get_name().startswith("invoke-")
                or not _reference(instruction).endswith(GET_INTENT)
                or _registers(instruction) != [this_register]
                or pairs[index + 1][1].get_name() != "move-result-object"):
            continue
        source_register = _registers(pairs[index + 1][1])
        if len(source_register) != 1:
            continue
        todo, seen = [(index + 2, frozenset(source_register), False)], set()
        while todo and len(seen) < MAX_STATES:
            position, tainted, pending = todo.pop()
            if position >= len(pairs):
                continue
            signature = (position, tainted, pending)
            if signature in seen:
                continue
            seen.add(signature)
            sink_offset, current = pairs[position]
            name, regs, ref = current.get_name(), _registers(current), _reference(current)
            if name in ("packed-switch", "sparse-switch"):
                continue
            if name.startswith("invoke-") and ref == SET_RESULT and len(regs) >= 3:
                if regs[0] == this_register and regs[2] in tainted:
                    results.append({"source_offset": offset, "sink_offset": sink_offset,
                                    "callback": method.get_name()})
                    break
            changed = set(tainted)
            new_pending = False
            if name.startswith("move-result-object") and regs:
                if pending:
                    changed.add(regs[0])
                else:
                    changed.discard(regs[0])
            elif name.startswith("move-object") and len(regs) >= 2:
                if regs[1] in changed:
                    changed.add(regs[0])
                else:
                    changed.discard(regs[0])
            elif _writes_first(current) and regs:
                changed.discard(regs[0])
            if name.startswith("invoke-") and regs and regs[0] in changed:
                if ref.startswith("Landroid/content/Intent;->putExtra("):
                    new_pending = True
                elif ref != SET_RESULT:
                    # An unknown Intent mutator might replace data or flags.
                    changed.clear()
            for next_offset in _branch_targets(pairs, position):
                if next_offset in offsets:
                    todo.append((offsets[next_offset], frozenset(changed), new_pending))
    return results


def collect_intent_result_flows(manifest, dex_files):
    """Trace exported Activity callbacks, including inherited implementations."""
    classes = {}
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            classes[cls.get_name()] = (dex_name, cls)
    records = []
    for activity in _activities(manifest):
        if activity["permission"]:
            continue
        lineage, owner = [], activity["target"]
        while owner in classes and owner not in lineage and len(lineage) < 24:
            lineage.append(owner)
            owner = classes[owner][1].get_superclassname()
        for callback, descriptor in CALLBACKS.items():
            for name in lineage:
                dex_name, cls = classes[name]
                methods = [method for method in cls.get_methods()
                           if method.get_name() == callback
                           and method.get_descriptor().replace(" ", "") == descriptor]
                if not methods:
                    continue
                for method in methods:
                    for flow in _trace(method):
                        records.append({
                            "component": activity["component"],
                            "target_activity": activity["target"],
                            "callback_owner": name, "callback": callback,
                            "dex_file": dex_name, "method_descriptor": method.get_descriptor(),
                            "source_offset": flow["source_offset"],
                            "sink_offset": flow["sink_offset"],
                            "evidence_scope": "bounded_apk_register_flow",
                            "finding_status": "suspected", "analysis_kind": "apk_static",
                            "limitations": ["runtime_intent_result_not_verified",
                                            "uri_grant_delivery_not_verified",
                                            "branch_conditions_not_proven"],
                        })
                break  # The first override in the lineage determines this callback.
    return records


def assess_intent_result_return(document):
    if document.get("collection_status") not in ("complete", "partial"):
        return []
    grantable = sorted({provider["authority"] for provider in document.get("providers", [])
                        if provider.get("enabled") is True
                        and provider.get("exported") is False
                        and provider.get("grant_uri_permissions") is True})
    if not grantable:
        return []
    findings = []
    for flow in document.get("intent_result_flows", []):
        findings.append({
            "code": "exported_activity_returns_incoming_intent",
            "finding_status": "suspected", "analysis_kind": "apk_static",
            "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
            "component": flow["component"], "operation": "activity_result",
            "grantable_authorities": grantable,
            "code_location": {"dex_file": flow["dex_file"],
                              "class_name": flow["callback_owner"],
                              "method_name": flow["callback"],
                              "method_descriptor": flow["method_descriptor"],
                              "offset": flow["sink_offset"]},
            "source_code_location": {"dex_file": flow["dex_file"],
                                     "class_name": flow["callback_owner"],
                                     "method_name": flow["callback"],
                                     "method_descriptor": flow["method_descriptor"],
                                     "offset": flow["source_offset"]},
            "evidence": ["exported_activity", "get_intent_returned_by_set_result",
                         "nonexported_grantable_provider"],
            "limitation": ("Static suspicion; incoming URI grant flags, callback reachability, "
                           "result delivery and caller access were not tested."),
        })
    return findings
