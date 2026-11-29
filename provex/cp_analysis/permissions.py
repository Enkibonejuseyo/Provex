"""Normalize declared protection levels and link local permission definitions."""
from copy import deepcopy

BASES = {0: "normal", 1: "dangerous", 2: "signature", 4: "internal"}
FLAGS = {0x10: "privileged", 0x20: "development", 0x40: "appop", 0x80: "pre23"}


def protection_level(raw):
    result = {"raw": raw, "source": "default" if raw is None else "declared",
              "status": "unknown", "value": None, "base": "unknown", "flags": [], "unknown_flags": 0}
    if raw is None:
        value = 0
    elif isinstance(raw, str):
        text = raw.strip()
        try:
            value = int(text, 16 if text.lower().startswith("0x") else 10)
        except ValueError:
            names = {name: code for code, name in BASES.items()}
            names.update({name: code for code, name in FLAGS.items()})
            names["signatureOrSystem"] = 3
            tokens = [token.strip() for token in text.split("|")]
            if not tokens or any(token not in names for token in tokens):
                return result
            if len(set(tokens) & ({*BASES.values()} | {"signatureOrSystem"})) > 1:
                return result
            value = 0
            for token in tokens:
                value |= names[token]
    else:
        return result
    if not 0 <= value <= 0xffffffff:
        return result
    result["declared_value"] = value
    if value & 0xf == 3:  # Android's legacy signatureOrSystem normalization.
        value = (value & ~0xf) | 2 | 0x10
    unknown = value & ~(0xf | sum(FLAGS))
    result.update(value=value, base=BASES.get(value & 0xf, "unknown"),
                  flags=[name for flag, name in FLAGS.items() if value & flag], unknown_flags=unknown)
    result["status"] = "resolved" if result["base"] != "unknown" and not unknown else "partial"
    return result


def link_permission(name, declarations, *, known=True):
    result = {"name": name, "resolution": "unresolved", "protection": None, "declarations": []}
    if not known or isinstance(name, str) and name.startswith(("@", "?")):
        return result
    if name is None:
        result["resolution"] = "not_declared"
        return result
    definitions = [d for d in declarations if d["attributes"].get("name") == name]
    if not definitions:
        result["resolution"] = "external_or_undeclared"
        return result
    result["declarations"] = [{"artifact_file_id": d["artifact_file_id"]} for d in definitions]
    protections = [d["protection"] for d in definitions]
    if len({(p["status"], p["value"], p["raw"] if p["status"] == "unknown" else None) for p in protections}) != 1:
        result["resolution"] = "conflicting_declarations"
        return result
    result["protection"] = deepcopy(protections[0])
    result["resolution"] = "resolved" if protections[0]["status"] == "resolved" else "unresolved_protection"
    return result


def enrich_permissions(provider, declarations):
    provider["permission_requirements"] = {
        operation: link_permission(provider.get(key), declarations, known=key in provider)
        for operation, key in (("read", "read_permission"), ("write", "write_permission"))
    }
    for rule in provider.get("path_permissions", []):
        rule["permission_requirements"] = {
            operation: link_permission(rule.get(key) or rule.get("permission"), declarations)
            for operation, key in (("read", "read_permission"), ("write", "write_permission"))
        }
    signals = []
    for operation, requirement in provider["permission_requirements"].items():
        level = requirement["protection"]
        if (provider.get("exported") is True and requirement["resolution"] == "resolved" and
                level["base"] == "normal" and not level["flags"]):
            signals.append({"code": "normal_permission_on_exported_provider", "operation": operation,
                            "permission_name": requirement["name"], "basis": "manifest_permission_definition",
                            "vulnerability_verdict": "not_evaluated"})
    return signals
