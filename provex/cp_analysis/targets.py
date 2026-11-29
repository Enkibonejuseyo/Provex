"""Translate static flow candidates into explicit, gated scanner targets."""
from copy import deepcopy
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from .contract import require, validate_metadata, validate_handoff, legacy_limitations, QUERY_FIELDS, SQL_BUNDLE_KEYS, SCANNER_OPERATIONS
from .exposure_targets import build_exposure_targets
from .scenarios import build_sqli_scenarios


RUNTIME_PROVIDER_FIELDS = (
    "artifact_file_id", "authority", "name", "enabled", "exported",
    "grant_uri_permissions", "permission", "application_permission",
    "read_permission", "write_permission", "path_permissions",
    "file_provider_paths", "file_provider",
)


def _runtime_provider_record(provider, flow):
    """Keep only evidence required by scanners in detection-target documents."""
    record = {key: deepcopy(provider[key]) for key in RUNTIME_PROVIDER_FIELDS if key in provider}
    record["input_analysis"] = {"flows": [deepcopy(flow)]}
    return record


def matches_pattern(uri, pattern):
    # Android UriMatcher treats a terminal slash as the same path segment.
    path = urlsplit(uri).path.rstrip("/")
    actual = [unquote(part) for part in path.removeprefix("/").split("/")] if path else []
    normalized = pattern.strip("/") if isinstance(pattern, str) else ""
    expected = normalized.split("/") if normalized else []
    return len(actual) == len(expected) and all(wanted == "*" or wanted == "#" and re.fullmatch(r"[0-9]+", value) or wanted == value
                                               for value, wanted in zip(actual, expected))


def route_inputs(provider, flow):
    codes = flow.get("routing", {}).get("match_codes")
    excluded = flow.get("routing", {}).get("excluded_match_codes", [])
    matcher = flow.get("routing", {}).get("matcher_id")
    patterns = [p for p in provider.get("uri_matchers", []) if p.get("provider_binding") == "class_match" and (matcher is None or p.get("matcher_id") == matcher) and (codes is None or p.get("match_code") in codes) and p.get("match_code") not in excluded]
    if matcher is None and len({p.get("matcher_id") for p in patterns if p.get("matcher_id") is not None}) > 1:
        patterns = []
    if not patterns and (codes is not None or excluded):
        return [(None, [])]
    if codes is None and not excluded or not patterns:
        return [(uri, patterns) for uri in provider["uri_candidates"] or [None]]
    result = [(uri, [p for p in patterns if matches_pattern(uri, p["path_pattern"])]) for uri in provider["uri_candidates"]]
    result = [(uri, relevant) for uri, relevant in result if relevant]
    for pattern in patterns:
        if not any(matches_pattern(uri, pattern["path_pattern"]) for uri, _ in result if uri):
            result.append((None, [pattern]))
    return result


def _selection_guard_flow(analysis, flow):
    """Return the matching selection flow that makes a false write guard meaningful."""
    for index, candidate in enumerate(analysis.get("flows", [])):
        if (candidate.get("operation") == "update"
                and candidate.get("source", {}).get("location") == "where"
                and candidate.get("handling") == "sql_expression_input"
                and candidate.get("sink", {}).get("role") == "selection"
                and not candidate.get("transformations")
                and candidate.get("entry_point") == flow.get("entry_point")
                and candidate.get("routing") == flow.get("routing")
                and candidate.get("sink", {}).get("code_location")
                == flow.get("sink", {}).get("code_location")):
            return index
    return None


def _automatic_write_baseline(observations, analysis, flow, route_proven):
    """Choose one intact normal update call and add a generated no-match guard."""
    source, sink = flow.get("source", {}), flow.get("sink", {})
    if (not route_proven or flow.get("category") != "sql"
            or flow.get("operation") != "update"
            or flow.get("handling") != "sql_expression_input"
            or source.get("location") != "values_key"
            or sink.get("role") != "column_names" or flow.get("transformations")):
        return None
    selection_flow_index = _selection_guard_flow(analysis, flow)
    if selection_flow_index is None:
        return None
    for observation in observations:
        write = observation.get("write_options", {})
        values = write.get("values")
        if (write.get("values_keys_complete") is not True
                or write.get("value_source") != "generated_type_placeholder"
                or not isinstance(values, dict) or not values):
            continue
        requested_key = flow.get("source", {}).get("key")
        keys = [requested_key] if requested_key in values else sorted(values) if requested_key is None else []
        if not keys:
            continue
        key = keys[0]
        return {
            "key": key,
            "values": {key: deepcopy(values[key])},
            "where": "1=0",
            "selection_flow_index": selection_flow_index,
            "observation": observation,
        }
    return None


def _automatic_parameterized_query(analysis, flow, route_proven):
    """Supply a no-match-free read baseline where a bound argument is required."""
    if (not route_proven or flow.get("operation") != "query"
            or flow.get("source", {}).get("location") != "where"
            or flow.get("sink", {}).get("role") != "selection"
            or flow.get("transformations")):
        return False
    for other in analysis.get("flows", []):
        if (other.get("source", {}).get("location") == "selection_args"
                and other.get("handling") == "bound_parameter"
                and other.get("entry_point") == flow.get("entry_point")
                and other.get("routing") == flow.get("routing")
                and other.get("sink", {}).get("code_location") == flow.get("sink", {}).get("code_location")):
            return True
    return False


def build_detection_targets(metadata, *, baseline_options=None, fixture_recipes=None,
                            private_files=None):
    """Build targets without requests, payloads, invented values or mutations.

    baseline_options optionally maps concrete URI -> projection/where/sort.
    private_files optionally maps a Provider authority -> list of known
    victim-private absolute paths (each under /data/data/<package>/). They are
    analyst/fixture knowledge, never guessed here: a file-read target carries
    them as ``private_file_candidates`` so the exploit oracle can confirm an
    arbitrary private-file read across the app sandbox boundary.
    Ready statuses mean structurally usable, never accessible or vulnerable.
    Consumers must recognize the exact status before calling a scanner.
    """
    validate_metadata(metadata)
    require(baseline_options is None or isinstance(baseline_options, dict), "baseline_options must be an object")
    options = baseline_options or {}
    require(private_files is None or isinstance(private_files, dict), "private_files must be an object")
    private_root = f"/data/data/{metadata['package_name']}/"
    for authority, paths in (private_files or {}).items():
        require(isinstance(authority, str) and authority, "Invalid private_files authority")
        require(isinstance(paths, list) and paths and all(
            isinstance(p, str) and p.startswith(private_root) and "\0" not in p
            and not any(c in p for c in "?#") for p in paths),
            "private_files paths must be non-empty absolute paths under the app data dir")
    for uri, entry in options.items():
        require(isinstance(uri, str) and isinstance(entry, dict) and not set(entry) - set(QUERY_FIELDS), "Invalid baseline options")
        projection = entry.get("projection")
        require(projection is None or isinstance(projection, list) and bool(projection) and all(isinstance(p, str) and p and ":" not in p and "\0" not in p for p in projection), "Invalid baseline projection")
        require(all(entry.get(k) is None or isinstance(entry[k], str) and "\0" not in entry[k] for k in ("where", "sort")), "Invalid baseline text")
        require(entry.get("selection_args") is None or isinstance(entry["selection_args"], list) and all(isinstance(a, str) and "\0" not in a for a in entry["selection_args"]), "Invalid selection arguments")
    report = {"document_type": "provex.detection_targets", "schema_version": 1,
              "package_name": metadata["package_name"], "source_apk_sha256": metadata["apk_sha256"],
              "targets": [], "skipped_flows": [], "vulnerability_verdict": "not_evaluated"}
    for provider in metadata["providers"]:
        analysis = provider.get("input_analysis", {})
        for index, flow in enumerate(analysis.get("flows", [])):
            if flow["handling"] == "bound_parameter":
                report["skipped_flows"].append({"authority": provider["authority"], "flow_index": index,
                                                "reason": "bound_parameter_observed"})
                continue
            scanner = "sqli" if flow["category"] == "sql" else "path_traversal"
            provenance = {"document_type": metadata["document_type"], "schema_version": metadata["schema_version"],
                          "apk_sha256": metadata["apk_sha256"]}
            source = flow["source"]
            for uri, patterns in route_inputs(provider, flow):
                observations = [r for r in provider.get("normal_requests", []) if r["uri"] == uri and r["operation"] == flow["operation"]]
                observed = {}
                # Keep each observed request intact; conflicting calls need a caller decision.
                variants = []
                if flow["operation"] == "query":
                    for observation in observations:
                        variant = deepcopy(observation["query_options"])
                        if "query_bundle" in observation:
                            variant["query_bundle"] = deepcopy(observation["query_bundle"])
                        if (not observation["unknown_fields"]
                                and not observation.get("unknown_bundle_fields")
                                and observation.get("bundle_keys_complete", True)
                                and variant not in variants):
                            variants.append(variant)
                if len(variants) == 1: observed = variants[0]
                baseline = {**deepcopy(observed), **deepcopy(options.get(uri, {}))}
                query = dict.fromkeys(QUERY_FIELDS) | baseline
                target = {"uri": uri, "location": source["location"], "index": source["index"],
                          "key": source["key"], "occurrence": 0, **query,
                          "metadata": {"package_name": metadata["package_name"], "version_code": metadata["version_code"],
                                       "authority": provider["authority"], "source": provenance,
                                       "provider_record": {"raw": _runtime_provider_record(provider, flow),
                                                           "source": provenance}}}
                routing = flow.get("routing", {})
                has_route_constraint = (routing.get("match_codes") is not None
                                        or bool(routing.get("excluded_match_codes")))
                route_proven = not has_route_constraint or bool(patterns)
                automatic_write = (_automatic_write_baseline(
                    observations, analysis, flow, route_proven)
                                   if flow["operation"] == "update"
                                   and source["location"] == "values_key" else None)
                automatic_query = (_automatic_parameterized_query(analysis, flow, route_proven)
                                   and uri is not None and not observations and uri not in options)
                if automatic_write is not None:
                    target.update(key=automatic_write["key"], where=automatic_write["where"],
                                  selection_args=None, values=deepcopy(automatic_write["values"]),
                                  write_guard={
                                      "strategy": "generated_no_match_guard",
                                      "predicate": automatic_write["where"],
                                      "selection_flow_index": automatic_write["selection_flow_index"],
                                  })
                if automatic_query:
                    target.update(where="1=?", selection_args=["1"],
                                  request_transport="android_probe_query")
                reasons, sample = [], None
                if flow["operation"] not in SCANNER_OPERATIONS[scanner]:
                    reasons.append("scanner_operation_unsupported")
                if flow["operation"] not in ("query", "read"):
                    target["operation"] = flow["operation"]
                    if automatic_write is None:
                        reasons.append("provider_operation_requires_review")
                if baseline.get("selection_args") and not automatic_query: reasons.append("selection_args_transport_requires_review")
                if set(baseline.get("query_bundle", {})) - set(SQL_BUNDLE_KEYS.values()):
                    reasons.append("bundle_options_transport_requires_review")
                parsed = urlsplit(uri) if uri else None
                parts = parsed.path.removeprefix("/").split("/") if parsed and parsed.path else []
                location = source["location"]
                if location == "file_relative_path":
                    target["location"] = "path"
                    if len(parts) == 2 and parts[0] in {p["name"] for p in provider.get("file_provider_paths", [])}:
                        target["index"] = 1
                    else:
                        target["index"] = None
                        reasons.append("concrete_file_uri_required")
                elif location == "path" and source["index"] == "last":
                    target["index"] = len(parts) - 1 if parts else None
                if not uri:
                    reasons.append("concrete_file_uri_required" if scanner == "path_traversal" else "concrete_uri_required")
                    if patterns: reasons.append("uri_pattern_requires_concrete_sample")
                if (flow.get("routing", {}).get("match_codes") is not None or flow.get("routing", {}).get("excluded_match_codes")) and not patterns:
                    reasons.append("matcher_code_mapping_unresolved")
                if (flow.get("routing", {}).get("match_codes") is not None
                        and flow.get("routing", {}).get("matcher_id") is None
                        and not (patterns and all(p.get("matcher_id") for p in patterns))
                        and any(i["code"] == "MATCHER_FIELD_IDENTITY_UNRESOLVED" for i in analysis.get("issues", []))):
                    reasons.append("matcher_field_identity_requires_review")
                if target["location"] == "path":
                    position = target["index"]
                    if type(position) is not int or not 0 <= position < len(parts):
                        reasons.append("path_index_or_sample_unresolved")
                    elif any(not p for p in parts):
                        reasons.append("scanner_does_not_support_empty_path_segments")
                    else: sample = unquote(parts[position])
                elif scanner == "path_traversal" and location == "uri_path":
                    if parsed is None or parsed.path not in ("", "/") or parsed.query:
                        reasons.append("authority_root_uri_required")
                    elif (provider.get("enabled") is not True or provider.get("exported") is not True
                          or provider.get("read_permission") is not None
                          or provider.get("path_permissions")):
                        reasons.append("provider_access_requires_review")
                    else:
                        sample = uri
                elif location == "query":
                    found = [v for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k == source["key"]] if parsed else []
                    if source["key"] is None or not found: reasons.append("query_parameter_sample_required")
                    else: sample = found[0]
                elif location == "projection":
                    position = source["index"]
                    if query["projection"] is None or type(position) is not int or not 0 <= position < len(query["projection"]):
                        reasons.append("projection_index_and_baseline_required")
                    else: sample = query["projection"][position]
                elif location in ("where", "sort"):
                    if location not in baseline and not automatic_query: reasons.append("query_option_baseline_required")
                    else: sample = target[location]
                elif scanner == "sqli" and flow["operation"] == "update" and location == "values_key":
                    if automatic_write is None:
                        reasons.append("content_values_key_and_baseline_required")
                    else:
                        sample = automatic_write["key"]
                else: reasons.append("scanner_input_location_unsupported")
                if scanner == "sqli" and target["location"] == "path" and target["key"] is not None:
                    reasons.append("inconsistent_input_position")
                if set(flow["transformations"]) & {"unmodeled_call", "unmodeled_instruction"}:
                    reasons.append("unmodeled_data_flow_requires_review")
                if scanner == "path_traversal" and target["location"] not in ("path", "uri_path"):
                    reasons.append("file_scanner_requires_path_segment")
                if scanner == "path_traversal" and flow["operation"] != "read":
                    reasons.append("file_sink_is_not_in_read_entry_point")
                if scanner == "path_traversal" and target["location"] == "uri_path":
                    supplied = (private_files or {}).get(provider["authority"])
                    if supplied:
                        target["private_file_candidates"] = list(dict.fromkeys(supplied))
                report["targets"].append({"scanner": scanner, "operation": flow["operation"],
                    "authority": provider["authority"], "flow_index": index,
                    "status": "needs_baseline_or_review" if reasons else
                              "ready_for_write_probe" if automatic_write is not None else
                              "ready_for_baseline_check",
                    "reasons": sorted(set(reasons)), "sample_value": sample, "mutation_mode": "replace",
                    "target": target, "uri_templates": deepcopy(provider.get("uri_templates", [])),
                    "baseline_source": "generated_parameterized_query" if automatic_query else
                                       "generated_no_match_guard" if automatic_write is not None else
                                       "explicit_options" if uri in options else
                                       "static_call_observation" if observed else "unresolved",
                    "query_option_states": {
                        key: "not_applicable" if scanner != "sqli" else
                             "generated" if (automatic_write is not None or automatic_query) and key == "where" else
                             "provided" if key in options.get(uri, {}) else
                             "observed" if key in observed else "unknown"
                        for key in QUERY_FIELDS
                    },
                    "normal_request_evidence": deepcopy(observations),
                    "uri_patterns": deepcopy(patterns), "flow_evidence": deepcopy(flow),
                    "route_association": "match_code_candidate" if patterns else
                                         "unconstrained_entry" if not has_route_constraint else
                                         "not_proven"})
    report["targets"].extend(build_exposure_targets(metadata, baseline_options=options))
    consumer = metadata.get("consumer_analysis", {})
    if (consumer.get("document_type") == "provex.consumer_targets"
            and consumer.get("package_name") == metadata["package_name"]):
        for entry in consumer.get("candidates", []):
            supported_actions = [action for action in entry.get("actions", [])
                                 if action in ("android.intent.action.SEND", "android.intent.action.VIEW")]
            if (entry.get("analysis_status") != "candidate" or
                    entry.get("exported") is not True or not supported_actions):
                continue
            entry = deepcopy(entry)
            entry["actions"] = supported_actions
            report["targets"].append({
                "scanner": "consumer_file_write", "operation": "write",
                "authority": None, "flow_index": None,
                "status": "ready_for_baseline_check", "reasons": [],
                "sample_value": None, "baseline_source": "generated_external_uri_probe",
                "target": {"uri": None, "location": "intent_stream",
                           "metadata": {"package_name": metadata["package_name"],
                                        "version_code": metadata["version_code"],
                                        "source_apk_sha256": metadata["apk_sha256"]},
                           "consumer_candidate": deepcopy(entry)},
                "flow_evidence": {"consumer_candidate": deepcopy(entry)},
            })
    grant_analysis = metadata.get("intent_grant_analysis", {})
    if (grant_analysis.get("document_type") == "provex.intent_grant_targets"
            and grant_analysis.get("package_name") == metadata["package_name"]):
        for entry in grant_analysis.get("candidates", []):
            provider = entry.get("provider") or {}
            if (entry.get("analysis_status") != "candidate" or
                    provider.get("grant_uri_permissions") is not True or
                    provider.get("exported") is not False):
                continue
            report["targets"].append({
                "scanner": "intent_grant", "operation": "grant",
                "authority": provider.get("authority"), "flow_index": None,
                "status": "ready_for_baseline_check", "reasons": [],
                "sample_value": None, "baseline_source": "generated_nonce_uri",
                "target": {"uri": None, "location": "activity_result_uri_grant",
                           "metadata": {"package_name": metadata["package_name"],
                                        "version_code": metadata["version_code"],
                                        "source_apk_sha256": metadata["apk_sha256"]},
                           "grant_candidate": deepcopy(entry)},
                "flow_evidence": {"grant_candidate": deepcopy(entry)},
            })
    encoded = metadata.get("encoded_uri_query_analysis", {})
    if (encoded.get("document_type") == "provex.encoded_uri_query_targets"
            and encoded.get("package_name") == metadata["package_name"]):
        report["targets"].extend(deepcopy(encoded.get("candidates", [])))
    for provider in metadata["providers"]:
        if provider.get("enabled") is not True or provider.get("exported") is not True:
            continue
        record = {key: deepcopy(provider[key]) for key in RUNTIME_PROVIDER_FIELDS if key in provider}
        for scanner, operation, location in (("path_traversal", "read", "uri_path"),
                                             ("sqli", "query", "where")):
            report["targets"].append({
                "scanner": scanner, "operation": operation, "authority": provider["authority"],
                "flow_index": None, "dynamic_fallback": True,
                "status": "needs_baseline_or_review", "reasons": ["dynamic_probe_without_static_route"],
                "uri_templates": deepcopy(provider.get("uri_templates", [])),
                "target": {"uri": None, "location": location,
                           "uri_candidates": deepcopy(provider.get("uri_candidates", [])),
                           "uri_matchers": deepcopy(provider.get("uri_matchers", [])),
                           "metadata": {"package_name": metadata["package_name"],
                                        "version_code": metadata["version_code"],
                                        "authority": provider["authority"],
                                        "provider_record": {"raw": record}}},
            })
    report["scenarios"] = build_sqli_scenarios(metadata, report, fixture_recipes)
    return report


def build_handoff(metadata, *, baseline_options=None, fixture_recipes=None):
    """Keep unresolved candidates and options, and describe legacy compatibility.

    Legacy ZIP scanners accept projection/where/sort but drop selection_args.
    A consumer must inspect status and compatibility before using an item.
    """
    targets = build_detection_targets(metadata, baseline_options=baseline_options,
                                     fixture_recipes=fixture_recipes)
    report = {"document_type": "provex.provider_handoff", "schema_version": 1,
              "package_name": metadata["package_name"], "source_apk_sha256": metadata["apk_sha256"],
              "metadata": deepcopy(metadata),
              "candidates": [candidate for candidate in targets["targets"]
                             if not candidate.get("dynamic_fallback") and candidate["scanner"] not in ("unauthorized_query", "consumer_file_write", "intent_grant", "encoded_uri_query")],
              "scenarios": targets.get("scenarios", []),
              "skipped_flows": targets["skipped_flows"], "vulnerability_verdict": "not_evaluated"}
    providers = {provider["authority"]: provider for provider in metadata["providers"]}
    for candidate in report["candidates"]:
        candidate["target"]["metadata"]["provider_record"]["raw"] = deepcopy(
            providers[candidate["authority"]])
    for candidate in report["candidates"]:
        target = candidate["target"]
        limitations = legacy_limitations(target, candidate["operation"], candidate["scanner"])
        candidate["legacy_scanner_compatibility"] = {"compatible": not limitations, "limitations": limitations}
        if limitations:
            candidate["status"] = "needs_baseline_or_review"
            candidate["reasons"] = sorted(set(candidate["reasons"] + limitations))
    validate_handoff(report)
    return report
