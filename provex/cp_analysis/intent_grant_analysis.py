"""Find exported Activities that return their incoming Intent with a URI grant.

This produces test candidates, never a vulnerability verdict. A caller-owned
nonce URI grant acquisition in the ordinary-UID probe is recorded for review;
the grant alone does not establish access to a protected resource.
"""
from pathlib import Path
import re

from .dex_analysis import _reference

NS = "{http://schemas.android.com/apk/res/android}"
GET_INTENT = "Landroid/app/Activity;->getIntent()Landroid/content/Intent;"
SET_RESULT = "Landroid/app/Activity;->setResult(ILandroid/content/Intent;)V"
MAX_LINEAGE = 24


def _qualified(name, package):
    if not name or name.startswith(("@", "?")):
        return None
    return package + name if name.startswith(".") else package + "." + name if "." not in name else name


def _registers(instruction):
    return [op[1] for op in (instruction.get_operands() or ()) if op[0] == 0]


def _returned_intent(method):
    """Track direct register aliases from getIntent() into setResult()."""
    tainted, pending, source = set(), False, None
    for offset, instruction in method.get_instructions_idx():
        name = instruction.get_name()
        registers = _registers(instruction)
        reference = _reference(instruction) if name.startswith("invoke-") else ""
        if name.startswith("move-result"):
            if registers:
                tainted.discard(registers[0])
                if pending:
                    tainted.add(registers[0])
            pending = False
            continue
        if name.startswith("move-object") and len(registers) >= 2:
            tainted.discard(registers[0])
            if registers[1] in tainted:
                tainted.add(registers[0])
            continue
        if name.startswith("invoke-"):
            if reference.replace(" ", "") == GET_INTENT:
                pending, source = True, offset
                continue
            if (reference.startswith("Landroid/content/Intent;->") and
                    reference.endswith("Landroid/content/Intent;") and
                    registers and registers[0] in tainted):
                # Intent setters and putExtra return the same receiver.
                pending = True
                continue
            if (reference.replace(" ", "") == SET_RESULT and len(registers) >= 3
                    and registers[2] in tainted):
                return {"source_offset": source, "sink_offset": offset,
                        "source_api": GET_INTENT, "sink_api": SET_RESULT}
            pending = False
            continue
        if registers and name.startswith(("const", "new-instance", "iget", "sget", "aget")):
            tainted.discard(registers[0])
    return None


def _exported_activities(manifest):
    package = manifest.get("package", "")
    application = manifest.find("application")
    if application is None or application.get(NS + "enabled") == "false":
        return []
    result = []
    for node in application:
        if node.tag not in ("activity", "activity-alias") or node.get(NS + "enabled") == "false":
            continue
        name = _qualified(node.get(NS + "name"), package)
        target = _qualified(node.get(NS + "targetActivity"), package) if node.tag == "activity-alias" else name
        exported = node.get(NS + "exported")
        if not name or not target or exported == "false" or (exported is None and not node.findall("intent-filter")):
            continue
        actions = sorted({item.get(NS + "name") for filt in node.findall("intent-filter")
                          for item in filt.findall("action") if item.get(NS + "name")})
        result.append({"component": name, "target_class": target,
                       "activity_permission": node.get(NS + "permission"),
                       "actions": actions, "exported": True})
    return result


def _grant_providers(manifest):
    application = manifest.find("application")
    if application is None:
        return []
    result = []
    for node in application.findall("provider"):
        if node.get(NS + "enabled") == "false" or node.get(NS + "exported") != "false":
            continue
        authority = node.get(NS + "authorities")
        grants = node.get(NS + "grantUriPermissions") == "true"
        patterns = node.findall("grant-uri-permission")
        # A path-specific grant rule may reject a random nonce path. Only a
        # provider that grants arbitrary URI paths is runnable by this probe.
        if not authority or not grants:
            continue
        for item in authority.split(";"):
            if item and not item.startswith(("@", "?")):
                result.append({"authority": item, "provider_name": node.get(NS + "name"),
                               "grant_uri_permissions": grants,
                               "grant_pattern_count": len(patterns),
                               "exported": False})
    return result


def analyze_intent_grant_apks(apk_paths):
    """Analyze a base APK and optional splits for reflected Intent candidates."""
    from androguard.core.apk import APK
    from androguard.core.axml import AXMLPrinter
    from androguard.core.dex import DEX

    paths = [Path(path) for path in apk_paths]
    if not paths:
        raise ValueError("at_least_one_apk_required")
    apks = [APK(str(path), skip_analysis=True) for path in paths]
    bases = [(path, apk) for path, apk in zip(paths, apks)
             if not AXMLPrinter(apk.get_file("AndroidManifest.xml")).get_xml_obj().get("split")]
    if len(bases) != 1:
        raise ValueError("exactly_one_base_apk_required")
    manifest = AXMLPrinter(bases[0][1].get_file("AndroidManifest.xml")).get_xml_obj()
    package = manifest.get("package")
    if not package or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+", package):
        raise ValueError("invalid_apk_package")
    activities, providers = _exported_activities(manifest), _grant_providers(manifest)
    result = {"document_type": "provex.intent_grant_targets", "schema_version": 1,
              "package_name": package, "apk_files": [path.name for path in paths],
              "candidates": [], "vulnerability_verdict": "not_evaluated"}
    if not activities or not providers:
        return result
    classes = {}
    for path, apk in zip(paths, apks):
        for dex_name in apk.get_dex_names():
            for cls in DEX(apk.get_file(dex_name)).get_classes():
                signals = []
                for method in cls.get_methods():
                    if method.get_code() is None:
                        continue
                    found = _returned_intent(method)
                    if found:
                        signals.append({"method": method.get_name() + method.get_descriptor(),
                                        "apk_file": path.name, "dex_file": dex_name, **found})
                classes[cls.get_name()] = {"super": cls.get_superclassname(), "signals": signals}
    candidates = []
    for activity in activities:
        current = "L" + activity["target_class"].replace(".", "/") + ";"
        seen, matches = set(), []
        while current in classes and current not in seen and len(seen) < MAX_LINEAGE:
            seen.add(current)
            for signal in classes[current]["signals"]:
                matches.append({"declaring_class": current, **signal})
            current = classes[current]["super"]
        if not matches:
            continue
        for provider in providers:
            candidates.append({"kind": "reflected_intent_uri_grant", "analysis_status": "candidate",
                               "verdict": "not_evaluated", "package_name": package,
                               **activity, "provider": provider, "return_paths": matches})
    result["candidates"] = candidates
    return result
