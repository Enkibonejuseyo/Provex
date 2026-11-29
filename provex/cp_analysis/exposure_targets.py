"""Prepare read-only, ordinary-caller probes for exported Provider queries.

The manifest tells us whether a third-party application can request a query;
it does not tell us whether useful data is returned. These candidates remain
unverified until the dynamic scanner observes a response from an app UID.
"""
from copy import deepcopy
from urllib.parse import urlsplit

from .contract import validate_metadata, validate_uri

MAX_URIS_PER_PROVIDER = 32


def _read_barrier(provider):
    if provider.get("path_permissions"):
        return None
    requirement = provider.get("permission_requirements", {}).get("read", {})
    if requirement.get("resolution") == "not_declared" and provider.get("read_permission") is None:
        return "none"
    protection = requirement.get("protection") or {}
    if (requirement.get("resolution") == "resolved" and
            protection.get("status") == "resolved" and
            protection.get("base") == "normal" and
            not protection.get("flags") and protection.get("unknown_flags") == 0):
        return "normal"
    return None


def _query_entry(provider):
    return next((entry for entry in provider.get("input_analysis", {}).get("entry_points", [])
                 if entry.get("operation") == "query"), None)


def build_exposure_targets(metadata, *, baseline_options=None):
    """Return query candidates with their actual permission and URI provenance.

    An authority-root URI is generated only when an exported query Provider
    has no concrete URI evidence. It is a hypothesis, never static proof that
    the Provider accepts that URI or leaks information.
    """
    validate_metadata(metadata)
    candidates = []
    for provider in metadata["providers"]:
        if provider.get("enabled") is not True or provider.get("exported") is not True:
            continue
        barrier = _read_barrier(provider)
        entry = _query_entry(provider)
        if barrier is None or entry is None:
            continue
        authority = provider["authority"]
        supplied = [uri for uri in provider["uri_candidates"]
                    if urlsplit(uri).netloc == authority]
        uris = supplied or ["content://" + authority]
        # Exact matcher registrations and calls made by the app are useful
        # route evidence, but we still run the same dynamic check for each URI.
        ranked = sorted(uris, key=lambda uri: (
            not any(detail.get("uri") == uri and detail.get("source") == "uri_matcher"
                    for detail in provider.get("uri_details", [])),
            len(uri), uri))[:MAX_URIS_PER_PROVIDER]
        for uri in ranked:
            validate_uri(uri, authority)
            provenance = [deepcopy(detail) for detail in provider.get("uri_details", [])
                          if detail.get("uri") == uri]
            target = {"uri": uri, "location": "provider_query",
                      "metadata": {"package_name": metadata["package_name"],
                                   "version_code": metadata["version_code"],
                                   "authority": authority,
                                   "source_apk_sha256": metadata["apk_sha256"],
                                   "provider_name": provider["name"]},
                      "read_barrier": barrier,
                      "read_permission": provider.get("read_permission"),
                      "uri_provenance": provenance or [{"source": "manifest_authority_root",
                                                        "confidence": "hypothesis"}],
                      "entry_point": deepcopy(entry)}
            supplied_options = (baseline_options or {}).get(uri)
            recipes = {(guard["where"], tuple(guard["selection_args"]))
                       for guard in provider.get("query_guard_evidence", [])}
            if supplied_options:
                target["query_options"] = deepcopy(supplied_options)
                target["query_options_source"] = "provided_baseline"
            candidate = {"scanner": "unauthorized_query", "operation": "query",
                         "authority": authority, "status": "ready_for_baseline_check",
                         "reasons": [], "target": target, "flow_index": None,
                         "sample_value": None,
                         "baseline_source": "read_only_permission_probe",
                         "flow_evidence": {"provider_query_entry": deepcopy(entry),
                                           "read_barrier": barrier,
                                           "uri_provenance": deepcopy(target["uri_provenance"])}}
            candidates.append(candidate)
            if not supplied_options and len(recipes) == 1:
                where, args = next(iter(recipes))
                guarded = deepcopy(candidate)
                guarded["target"]["query_options"] = {"where": where, "selection_args": list(args)}
                guarded["target"]["query_options_source"] = "provider_literal_equality_guard"
                guarded["target"]["query_guard_evidence"] = deepcopy(
                    provider["query_guard_evidence"])
                guarded["baseline_source"] = "provider_literal_equality_guard"
                candidates.append(guarded)
    return candidates
