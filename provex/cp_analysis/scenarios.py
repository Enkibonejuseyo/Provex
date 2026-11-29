"""Build stateful ContentProvider probe plans from static flow evidence.

The plans are descriptive and are never executed by collection.  In particular,
an insert/update plan is not marked ready until a complete, statically observed
insert fixture and cleanup path are both available.
"""
from copy import deepcopy
from urllib.parse import urlsplit


def _route_patterns(provider, flow):
    routing = flow.get("routing", {})
    codes = routing.get("match_codes")
    excluded = set(routing.get("excluded_match_codes", []))
    matcher = routing.get("matcher_id")
    return [item for item in provider.get("uri_matchers", [])
            if item.get("provider_binding") == "class_match"
            and (matcher is None or item.get("matcher_id") == matcher)
            and (codes is None or item.get("match_code") in codes)
            and item.get("match_code") not in excluded]


def _route_stems(provider, flow):
    stems = set()
    for item in _route_patterns(provider, flow):
        pattern = (item.get("path_pattern") or "").strip("/")
        parts = pattern.split("/") if pattern else []
        if parts and parts[-1] in ("#", "*"):
            parts.pop()
        if parts:
            stems.add("/".join(parts))
    return stems


def _uri_for_stem(provider, stem):
    authority = provider["authority"]
    expected = "/" + stem.strip("/")
    candidates = []
    for uri in provider.get("uri_candidates", []):
        parsed = urlsplit(uri)
        if parsed.netloc == authority and parsed.path.rstrip("/") == expected.rstrip("/"):
            candidates.append(uri)
    if not candidates:
        return None
    return sorted(candidates, key=lambda uri: (urlsplit(uri).path.endswith("/"), len(uri)))[0]


def _operation_flows(provider, operation, stem):
    result = []
    for index, flow in enumerate(provider.get("input_analysis", {}).get("flows", [])):
        if flow.get("category") != "sql" or flow.get("operation") != operation:
            continue
        stems = _route_stems(provider, flow)
        if not stems or stem in stems:
            result.append(index)
    return result


def _insert_fixture(provider, uri, fixture_recipes=None):
    for request in provider.get("normal_requests", []):
        write = request.get("write_options", {})
        if (request.get("operation") == "insert" and request.get("uri") == uri
                and write.get("values_keys_complete") is True
                and isinstance(write.get("values"), dict) and write["values"]):
            return request
    if isinstance(fixture_recipes, dict) and uri:
        recipe = fixture_recipes.get(uri)
        if isinstance(recipe, dict) and isinstance(recipe.get("values"), dict) and recipe["values"]:
            return {"uri": uri, "operation": "insert", "api": "fixture_recipe",
                    "query_options": {}, "unknown_fields": [],
                    "write_options": {"values": deepcopy(recipe["values"]),
                                      "values_keys_complete": True,
                                      "value_source": "fixture_recipe"},
                    "verification": "static_fixture_recipe"}
    return None


def _path_restriction_applies(provider, uri):
    if not provider.get("path_permissions") or not uri:
        return False
    path = urlsplit(uri).path.rstrip("/") or "/"
    for rule in provider.get("path_permissions", []):
        attributes = rule.get("path_attributes", {}) if isinstance(rule, dict) else {}
        prefix = attributes.get("pathPrefix") or attributes.get("path")
        if isinstance(prefix, str) and (path == prefix.rstrip("/")
                                        or path.startswith(prefix.rstrip("/") + "/")):
            return True
    return False


def build_sqli_scenarios(metadata, targets, fixture_recipes=None):
    """Return deduplicated insert/update/query/delete plans for values-key SQLi."""
    scenarios = []
    candidates = targets.get("targets", [])
    for provider in metadata.get("providers", []):
        flows = provider.get("input_analysis", {}).get("flows", [])
        by_stem = {}
        for candidate in candidates:
            if (candidate.get("authority") != provider.get("authority")
                    or candidate.get("scanner") != "sqli"
                    or candidate.get("operation") != "update"
                    or candidate.get("target", {}).get("location") != "values_key"):
                continue
            index = candidate.get("flow_index")
            if type(index) is not int or not 0 <= index < len(flows):
                continue
            flow = flows[index]
            stems = _route_stems(provider, flow)
            uri = candidate["target"].get("uri")
            if uri:
                path = urlsplit(uri).path.strip("/")
                if path:
                    stems.add(path)
            elif "matcher_code_mapping_unresolved" in candidate.get("reasons", []):
                # Kotlin/instance matcher initialization can preserve concrete
                # provider URIs while losing the matcher-field identity.  Keep
                # those routes as review-only scenario candidates instead of
                # dropping the CVE-relevant surface completely.
                stems.update(urlsplit(item).path.strip("/")
                             for item in provider.get("uri_candidates", [])
                             if urlsplit(item).path.strip("/"))
            for stem in stems:
                current = by_stem.get(stem)
                score = (len(candidate.get("reasons", [])), index)
                if current is None or score < current[0]:
                    by_stem[stem] = (score, candidate)

        for stem, (_, candidate) in sorted(by_stem.items()):
            uri = _uri_for_stem(provider, stem)
            insert_flows = _operation_flows(provider, "insert", stem)
            query_flows = _operation_flows(provider, "query", stem)
            delete_flows = _operation_flows(provider, "delete", stem)
            fixture = _insert_fixture(provider, uri, fixture_recipes) if uri else None
            reasons = []
            if uri is None:
                reasons.append("concrete_insert_uri_required")
            if not insert_flows:
                reasons.append("insert_flow_required")
            if fixture is None:
                reasons.append("insert_values_fixture_required")
            if not query_flows:
                reasons.append("query_flow_required")
            if not delete_flows:
                reasons.append("cleanup_flow_required")
            if (provider.get("enabled") is not True or provider.get("exported") is not True
                    or provider.get("write_permission") is not None
                    or _path_restriction_applies(provider, uri)):
                reasons.append("provider_access_requires_review")
            flow = flows[candidate["flow_index"]]
            if set(flow.get("transformations", [])) & {"unmodeled_call", "unmodeled_instruction"}:
                reasons.append("unmodeled_data_flow_requires_review")

            values = deepcopy(fixture.get("write_options", {}).get("values", {})) if fixture else None
            key = sorted(values)[0] if values else None
            scenario_id = f"{provider['authority']}:{stem}:values-key-update"
            scenarios.append({
                "id": scenario_id,
                "scanner": "sqli",
                "authority": provider["authority"],
                "status": "ready_for_scenario_probe" if not reasons else "needs_scenario_fixture",
                "reasons": sorted(set(reasons)),
                "input_location": "values_key",
                "mutation_mode": "append",
                "steps": [
                    {"operation": "insert", "uri": uri, "values": values,
                     "capture": "inserted_uri"},
                    {"operation": "update", "uri": "${inserted_uri}",
                     "location": "values_key", "key": key,
                     "values": {key: values[key]} if key else None},
                    {"operation": "query", "uri": "${inserted_uri}",
                     "purpose": "compare_mutated_row"},
                    {"operation": "delete", "uri": "${inserted_uri}",
                     "purpose": "cleanup", "required": True},
                ],
                "evidence": {
                    "update_flow_index": candidate["flow_index"],
                    "insert_flow_indices": insert_flows,
                    "query_flow_indices": query_flows,
                    "delete_flow_indices": delete_flows,
                    "insert_observation": deepcopy(fixture),
                },
                "vulnerability_verdict": "not_evaluated",
            })
    return scenarios


def evaluate_scenario_contracts(targets, contracts):
    """Compare one APK's detection output with machine-readable CVE contracts."""
    if (not isinstance(targets, dict)
            or targets.get("document_type") != "provex.detection_targets"):
        raise ValueError("invalid_detection_targets")
    if not isinstance(contracts, dict) or contracts.get("schema_version") != 1:
        raise ValueError("invalid_regression_contracts")
    cases = contracts.get("cases")
    if not isinstance(cases, list):
        raise ValueError("invalid_regression_contracts")
    rows = []
    scenarios = targets.get("scenarios", [])
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("invalid_regression_contract")
        if (case.get("package_name") != targets.get("package_name")
                or case.get("apk_sha256") != targets.get("source_apk_sha256")):
            continue
        required = case.get("scenario")
        if (not isinstance(required, list) or not required
                or not all(isinstance(item, str) for item in required)):
            raise ValueError("invalid_regression_scenario")
        template = case.get("uri_template")
        if not isinstance(template, str):
            raise ValueError("invalid_regression_uri_template")
        template_parts = urlsplit(template).path.strip("/").split("/")
        if template_parts and template_parts[-1].startswith("{") and template_parts[-1].endswith("}"):
            template_parts.pop()
        expected_insert_path = "/" + "/".join(template_parts)
        matches = []
        for scenario in scenarios:
            operations = [step.get("operation") for step in scenario.get("steps", [])]
            steps = scenario.get("steps", [])
            insert_uri = steps[0].get("uri") if steps else None
            if (scenario.get("authority") == case.get("authority")
                    and scenario.get("input_location") == case.get("input_location")
                    and operations == required
                    and isinstance(insert_uri, str)
                    and urlsplit(insert_uri).path.rstrip("/") == expected_insert_path.rstrip("/")):
                matches.append(scenario)
        rows.append({
            "cve": case.get("cve"),
            "status": "passed" if matches else "missing",
            "expected_static_result": case.get("expected_static_result"),
            "matched_scenario_ids": [item["id"] for item in matches],
            "ready_scenario_ids": [item["id"] for item in matches
                                   if item.get("status") == "ready_for_scenario_probe"],
        })
    return {
        "document_type": "provex.regression_report",
        "schema_version": 1,
        "package_name": targets.get("package_name"),
        "source_apk_sha256": targets.get("source_apk_sha256"),
        "cases": rows,
        "summary": {
            "applicable": len(rows),
            "passed": sum(row["status"] == "passed" for row in rows),
            "missing": sum(row["status"] == "missing" for row in rows),
        },
    }
