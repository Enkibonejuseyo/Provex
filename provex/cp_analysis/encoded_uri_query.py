"""DEX-backed candidates for Providers that decode a file URI from a query.

This is structural discovery, not a vulnerability verdict. It deliberately
requires the exported Provider's openFile entry to reach the decoder and
records the instructions used to derive the URI template. No package, CVE,
authority, route, or query-key name is built into the detector.
"""
from __future__ import annotations

from collections import deque
from copy import deepcopy
import hashlib
from pathlib import Path
import re
import zipfile

from androguard.core.dex import DEX

from .dex_analysis import _reference


_DEX_NAME = re.compile(r"classes(?:\d+)?\.dex\Z")
_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
_BASE64_DECODE = "Landroid/util/Base64;->decode(Ljava/lang/String;I)[B"
_GET_QUERY = "Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;"
_URI_PARSE = "Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;"
_PATH_SEGMENTS = "Landroid/net/Uri;->getPathSegments()Ljava/util/List;"
_LIST_GET = "Ljava/util/List;->get(I)Ljava/lang/Object;"
_STRING_EQUALS = "Ljava/lang/String;->equals(Ljava/lang/Object;)Z"
_STRING_FROM_BYTES = "Ljava/lang/String;-><init>([B)V"


def _registers(instruction):
    return [operand[1] for operand in instruction.get_operands() or () if operand[0] == 0]


def _method_key(cls, method):
    return (cls + "->" + method.get_name() + method.get_descriptor()).replace(" ", "")


def _sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parsed_uri_offset(instructions, decode_position):
    """Require the decoded bytes to construct the String passed to Uri.parse."""
    tail = instructions[decode_position + 1:decode_position + 14]
    if not tail or not tail[0][1].get_name().startswith("move-result"):
        return None
    decoded_registers = _registers(tail[0][1])
    if len(decoded_registers) != 1:
        return None
    decoded = decoded_registers[0]
    text_register = None
    for offset, insn in tail[1:]:
        ref, regs = _reference(insn), _registers(insn)
        if ref == _STRING_FROM_BYTES and len(regs) >= 2 and regs[1] == decoded:
            text_register = regs[0]
        elif ref == _URI_PARSE and text_register is not None and regs and regs[0] == text_register:
            return offset
    return None


def _decode_method(method, location):
    """Find a guarded query value that is Base64 URL decoded into Uri.parse."""
    instructions = list(method.get_instructions_idx())
    constants, query_result = {}, {}
    queries, route_checks, decodes = [], [], []
    path_segments_at = None
    list_get_at = None
    pending_query = None
    for position, (offset, insn) in enumerate(instructions):
        name, ref, regs = insn.get_name(), _reference(insn), _registers(insn)
        if name in ("const-string", "const-string/jumbo") and regs:
            constants[regs[0]] = insn.get_operands()[-1][2]
            query_result.pop(regs[0], None)
        elif name.startswith("const") and regs and len(insn.get_operands() or ()) > 1:
            constants[regs[0]] = insn.get_operands()[1][1]
            query_result.pop(regs[0], None)
        elif name.startswith("move-result") and regs:
            constants.pop(regs[0], None)
            query_result.pop(regs[0], None)
            if pending_query:
                query_result[regs[0]] = pending_query
            pending_query = None
        elif name.startswith(("move-object", "move/from16", "move/16")) and len(regs) == 2:
            constants[regs[0]] = constants.get(regs[1])
            if regs[1] in query_result:
                query_result[regs[0]] = query_result[regs[1]]
            else:
                query_result.pop(regs[0], None)
        if not name.startswith("invoke-"):
            continue
        if ref == _PATH_SEGMENTS:
            path_segments_at = offset
        elif ref == _LIST_GET and path_segments_at is not None:
            list_get_at = offset
        elif ref == _STRING_EQUALS and list_get_at is not None and len(regs) >= 2:
            route = constants.get(regs[0])
            if isinstance(route, str) and _IDENTIFIER.fullmatch(route):
                route_checks.append((offset, route))
        elif ref == _GET_QUERY and len(regs) >= 2:
            key = constants.get(regs[1])
            if isinstance(key, str) and _IDENTIFIER.fullmatch(key):
                pending_query = (offset, key)
                queries.append((offset, key))
            else:
                pending_query = None
        elif ref == _BASE64_DECODE and len(regs) >= 2 and regs[0] in query_result:
            flags = constants.get(regs[1])
            if type(flags) is int and flags & 8:  # android.util.Base64.URL_SAFE
                decodes.append((offset, query_result[regs[0]], flags, position))

    templates = []
    for decode_at, (query_at, query_key), flags, position in decodes:
        parse_at = _parsed_uri_offset(instructions, position)
        routes = [(off, route) for off, route in route_checks if off < query_at]
        if parse_at is None or not routes or path_segments_at is None or list_get_at is None:
            continue
        route_at, route = max(routes)
        # The required extra values are read by the same decoder method.
        # Unknown keys have no safe generic value and therefore block automation.
        extras = []
        unsupported = False
        for query_index, (extra_at, extra_key) in enumerate(queries):
            if extra_at == query_at:
                continue
            following = [(off, insn) for off, insn in instructions
                         if extra_at < off < (queries[query_index + 1][0]
                                              if query_index + 1 < len(queries) else extra_at + 64)]
            refs = [_reference(insn) for _, insn in following]
            if any(ref.startswith(("Ljava/lang/Integer;->parseInt(",
                                   "Ljava/lang/Long;->parseLong(")) for ref in refs):
                value_kind = "byte_length"
            elif extra_key.lower() in ("mime", "mimetype", "contenttype", "content_type"):
                value_kind = "mime_type"
            elif extra_key.lower() in ("name", "filename", "displayname", "display_name"):
                value_kind = "basename"
            else:
                unsupported = True
                break
            extras.append({"key": extra_key, "value_kind": value_kind,
                           "code_location": {**location, "offset": extra_at}})
        if unsupported:
            continue
        templates.append({
            "route_segment": route, "encoded_query_key": query_key,
            "encoding": "base64_urlsafe", "base64_flags": flags,
            "extra_query_fields": extras,
            "evidence": {
                "decoder_method": location,
                "path_segments_offset": path_segments_at,
                "list_get_offset": list_get_at,
                "route_check_offset": route_at,
                "query_offset": query_at,
                "base64_decode_offset": decode_at,
                "uri_parse_offset": parse_at,
            },
        })
    return templates


def _reachable(methods, entry):
    """Bounded call graph within the Provider class and its direct helpers."""
    seen, queue = set(), deque([(entry, 0)])
    while queue:
        key, depth = queue.popleft()
        if key in seen or key not in methods:
            continue
        seen.add(key)
        if depth >= 4:
            continue
        method, _ = methods[key]
        for insn in method.get_instructions():
            if insn.get_name().startswith("invoke-"):
                callee = _reference(insn)
                if callee in methods and callee not in seen:
                    queue.append((callee, depth + 1))
    return seen


def build_encoded_uri_query_targets(apk_path, metadata):
    """Return ready read-only candidates supported by this exact APK's DEX.

    Caller may append the returned candidates to a targets document. An APK
    hash mismatch fails closed instead of pairing a decoder with stale metadata.
    """
    apk_path = Path(apk_path)
    providers = [p for p in metadata.get("providers", [])
                 if p.get("enabled") is True and p.get("exported") is True
                 and p.get("read_permission") is None and not p.get("path_permissions")
                 and p.get("permission_requirements", {}).get("read", {}).get("resolution") == "not_declared"
                 and any(entry.get("operation") == "read" and
                         entry.get("code_location", {}).get("method_name") == "openFile"
                         for entry in p.get("input_analysis", {}).get("entry_points", []))]
    if not providers:
        return []
    if _sha256_file(apk_path) != metadata.get("apk_sha256"):
        raise ValueError("apk_metadata_hash_mismatch")
    methods = {}
    with zipfile.ZipFile(apk_path) as archive:
        dex_bytes = [(dex_name, archive.read(dex_name)) for dex_name in archive.namelist()
                     if _DEX_NAME.fullmatch(dex_name)]
        # Every supported decoder performs all three calls in one method, so
        # its DEX must contain all three symbol strings. This cheap negative
        # gate avoids reparsing large APKs that cannot match the model.
        if not any(all(symbol in data for symbol in (
                b"getPathSegments", b"getQueryParameter", b"Landroid/util/Base64;"))
                for _, data in dex_bytes):
            return []
        for dex_name, data in dex_bytes:
            dex = DEX(data)
            for cls in dex.get_classes():
                for method in cls.get_methods():
                    if method.get_code() is not None:
                        methods[_method_key(cls.get_name(), method)] = (
                            method, {"dex_file": dex_name, "class_name": cls.get_name(),
                                     "method_name": method.get_name(),
                                     "method_descriptor": method.get_descriptor()})
    candidates = []
    for provider in providers:
        class_name = "L" + provider["name"].replace(".", "/") + ";"
        entries = [key for key in methods if key.startswith(class_name + "->openFile(")]
        visited = set().union(*(_reachable(methods, entry) for entry in entries)) if entries else set()
        for key in sorted(visited):
            method, location = methods[key]
            for template in _decode_method(method, location):
                authority = provider["authority"]
                evidence = {**template.pop("evidence"), "provider_entry_methods": [
                    methods[entry][1] for entry in entries],
                    "reachable_decoder": location,
                    "manifest_exported": True,
                    "manifest_read_permission": None}
                target = {"uri": f"content://{authority}/{template['route_segment']}",
                          "location": "encoded_uri_query", **template,
                          "metadata": {"package_name": metadata["package_name"],
                                       "version_code": metadata["version_code"],
                                       "authority": authority,
                                       "source_apk_sha256": metadata["apk_sha256"],
                                       "provider_name": provider["name"],
                                       "provider_record": {"raw": deepcopy(provider),
                                                           "source": {"apk_sha256": metadata["apk_sha256"]}}}}
                candidates.append({"scanner": "encoded_uri_query", "operation": "read",
                                   "authority": authority, "status": "ready_for_baseline_check",
                                   "reasons": [], "flow_index": None, "target": target,
                                   "flow_evidence": evidence})
    # One route may be decoded in both old and new OS branches. Keep the
    # candidate with the richer auxiliary field evidence for the scanner.
    unique = {}
    for item in candidates:
        target = item["target"]
        identity = (item["authority"], target["route_segment"], target["encoded_query_key"])
        if identity not in unique or len(target["extra_query_fields"]) > len(unique[identity]["target"]["extra_query_fields"]):
            unique[identity] = item
    return list(unique.values())
