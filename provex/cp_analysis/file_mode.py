"""Bounded APK evidence for a Provider that ignores the requested file mode.

The collector only inspects bytecode.  Neither a reachable URI nor an actual
permission bypass is established by these records.
"""

OPEN_FILE = "(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;"
DESCRIPTOR_OPEN = "Landroid/os/ParcelFileDescriptor;->open(Ljava/io/File;I)Landroid/os/ParcelFileDescriptor;"
READ_ONLY = 0x10000000
ACCESS_CHECKS = (
    "->checkCallingPermission(", "->enforceCallingPermission(",
    "->checkCallingOrSelfPermission(", "->enforceCallingOrSelfPermission(",
    "->getCallingPackage(", "Landroid/os/Binder;->getCallingUid(",
)


def _reference(instruction):
    return next((part[2].replace(" ", "") for part in reversed(instruction.get_operands() or ())
                 if len(part) > 2 and isinstance(part[2], str)), "")


def _registers(instruction):
    return [part[1] for part in instruction.get_operands() or () if part[0] == 0]


def _method_key(owner, method):
    return (owner + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")


def _branch_targets(instructions):
    targets = set()
    for offset, instruction in instructions:
        name = instruction.get_name()
        if name in ("packed-switch", "sparse-switch"):
            return None
        if name.startswith(("if-", "goto")):
            jump = instruction.get_ref_off()
            if jump is None:
                return None
            targets.add(offset + jump * 2)
    return targets


def _returned_descriptor(methods, key, visited=()):
    """Prove every object return comes directly from read-only PFD.open.

    At most two same-class helper calls are followed.  Branches and exception
    handlers are accepted only when they cannot jump into the final
    invoke/move-result/return sequence; this intentionally misses many cases.
    """
    if key in visited or len(visited) >= 3 or key not in methods:
        return None
    method, instructions, location = methods[key]
    if len(instructions) > 10000 or method.get_code() is None:
        return None
    targets = _branch_targets(instructions)
    if targets is None:
        return None
    if any(_reference(ins).find(marker) >= 0 for _, ins in instructions
           if ins.get_name().startswith("invoke-") for marker in ACCESS_CHECKS):
        return None
    owner = key.split("->", 1)[0]
    returns = [(idx, offset, ins) for idx, (offset, ins) in enumerate(instructions)
               if ins.get_name() == "return-object"]
    if not returns or any(ins.get_name().startswith("return") and ins.get_name() != "return-object"
                          for _, ins in instructions):
        return None
    proofs = []
    for idx, offset, ret in returns:
        if idx < 2:
            return None
        invoke_offset, invoke = instructions[idx - 2]
        move_offset, move = instructions[idx - 1]
        if (not invoke.get_name().startswith("invoke-")
                or move.get_name() != "move-result-object"
                or _registers(move) != _registers(ret)
                or {invoke_offset, move_offset, offset} & targets):
            return None
        reference = _reference(invoke)
        if reference == DESCRIPTOR_OPEN:
            args = _registers(invoke)
            if len(args) != 2 or idx < 3:
                return None
            _, constant = instructions[idx - 3]
            operands = constant.get_operands() or ()
            if (not constant.get_name().startswith("const") or not operands
                    or operands[0][:2] != (0, args[1])
                    or not any(len(part) >= 2 and part[0] != 0 and part[1] == READ_ONLY
                               for part in operands[1:])):
                return None
            proofs.append({"code_location": {**location, "offset": invoke_offset},
                           "descriptor_mode": "read_only", "descriptor_mode_value": READ_ONLY})
        elif reference.startswith(owner + "->") and reference in methods:
            nested = _returned_descriptor(methods, reference, (*visited, key))
            if nested is None:
                return None
            proofs.extend(nested)
        else:
            return None
    return proofs


def collect_file_mode_methods(dex_files, provider_classes):
    """Collect conservative mode handling evidence from declared Providers."""
    declared = set(provider_classes)
    records = []
    for dex_name, dex in dex_files:
        for cls in dex.get_classes():
            owner = cls.get_name()
            if owner not in declared:
                continue
            methods = {}
            for method in cls.get_methods():
                if method.get_code() is None:
                    continue
                key = _method_key(owner, method)
                methods[key] = (method, list(method.get_instructions_idx()),
                                {"dex_file": dex_name, "class_name": owner,
                                 "method_name": method.get_name(),
                                 "method_descriptor": method.get_descriptor()})
            for key, (method, instructions, location) in methods.items():
                if method.get_name() != "openFile" or method.get_descriptor().replace(" ", "") != OPEN_FILE:
                    continue
                code = method.get_code()
                if len(instructions) > 10000 or code.get_ins_size() != 3:
                    continue
                mode_register = code.get_registers_size() - code.get_ins_size() + 2
                mode_unused = not any(mode_register in _registers(ins) for _, ins in instructions)
                proof = _returned_descriptor(methods, key) if mode_unused else None
                records.append({
                    "code_location": {**location, "offset": 0},
                    "requested_mode_register_unused": mode_unused,
                    "read_only_descriptor_returned": bool(proof),
                    "descriptor_open_locations": [item["code_location"] for item in proof or ()],
                    "descriptor_mode_value": READ_ONLY if proof else None,
                    "analysis": "bounded_apk_static_evidence",
                    "runtime_verified": False,
                })
    return records


def assess_file_mode_exposure(document):
    """Flag the specific read-permission/write-mode mismatch as suspicion."""
    if document.get("collection_status") != "complete":
        return []
    findings = []
    for provider in document.get("providers", []):
        if (provider.get("enabled") is not True or provider.get("exported") is not True
                or not provider.get("read_permission") or provider.get("write_permission") is not None
                or provider.get("permission_resolution") == "unresolved"
                or provider.get("path_permissions")):
            continue
        for method in provider.get("file_mode_method_evidence", []):
            if (not method.get("requested_mode_register_unused")
                    or not method.get("read_only_descriptor_returned")):
                continue
            findings.append({
                "code": "read_permission_bypass_via_write_mode",
                "finding_status": "suspected", "analysis_kind": "apk_static",
                "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                "authority": provider["authority"], "provider": provider["name"],
                "operation": "openFile", "candidate_uri": "content://" + provider["authority"],
                "code_location": method["code_location"],
                "evidence": ["exported_provider", "read_permission_without_write_permission",
                             "open_file_mode_parameter_unused", "read_only_descriptor_returned"],
                "descriptor_open_locations": method["descriptor_open_locations"],
                "limitation": ("Static suspicion only; a reachable file URI, caller permission "
                               "behavior, actual openFile call and readable bytes were not tested."),
            })
    return findings
