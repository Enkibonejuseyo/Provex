"""Conservative APK-only signal for exported SupportSQLite selection input."""
from urllib.parse import urlsplit

from .targets import route_inputs


QUERY_API = ("Landroidx/sqlite/db/SupportSQLiteDatabase;->query("
             "Landroidx/sqlite/db/SupportSQLiteQuery;)Landroid/database/Cursor;")


def _canonical_uri(uri):
    parsed = urlsplit(uri)
    return parsed._replace(path=parsed.path.rstrip("/")).geturl()


def _eligible_flow(flow):
    source, sink = flow.get("source", {}), flow.get("sink", {})
    routing = flow.get("routing", {})
    return (flow.get("operation") == "query" and flow.get("category") == "sql"
            and flow.get("handling") == "sql_expression_input"
            and flow.get("confidence") == "medium"
            and not flow.get("transformations") and not flow.get("path_conditions")
            and source.get("location") == "where"
            and sink.get("role") == "selection" and sink.get("api") == QUERY_API
            and isinstance(sink.get("code_location"), dict)
            and sink["code_location"].get("method_name") == "query"
            and routing.get("association") == "match_code_candidate"
            and isinstance(routing.get("matcher_id"), str)
            and bool(routing.get("match_codes")))


def assess_support_sqlite_selection(document):
    """Return a static suspicion only for a proven class-bound query route.

    A may-flow is not an exploit proof. The caller still needs a usable
    baseline and transport for selection arguments before dynamic testing.
    """
    if document.get("collection_status") != "complete":
        return []
    findings, seen = [], set()
    for provider in document.get("providers", []):
        if (provider.get("enabled") is not True or provider.get("exported") is not True
                or provider.get("read_permission") is not None
                or provider.get("permission_resolution") == "unresolved"
                or provider.get("path_permissions")):
            continue
        declared_class = "L" + provider["name"].replace(".", "/") + ";"
        for index, flow in enumerate(provider.get("input_analysis", {}).get("flows", [])):
            if not _eligible_flow(flow):
                continue
            sink_location = flow["sink"]["code_location"]
            if any(method.get("direct_access_check") is True
                   and method.get("code_location", {}).get("class_name") == sink_location.get("class_name")
                   and method.get("code_location", {}).get("method_descriptor") == sink_location.get("method_descriptor")
                   for method in provider.get("query_method_evidence", [])):
                continue
            candidates = []
            for uri, patterns in route_inputs(provider, flow):
                if uri is None:
                    continue
                if urlsplit(uri).netloc != provider["authority"]:
                    continue
                for pattern in patterns:
                    code_location = pattern.get("code_location", {})
                    if (pattern.get("provider_binding") != "class_match"
                            or pattern.get("matcher_id") != flow["routing"]["matcher_id"]
                            or pattern.get("match_code") not in flow["routing"]["match_codes"]
                            or code_location.get("class_name") != declared_class):
                        continue
                    candidates.append((_canonical_uri(uri), pattern))
            for uri, pattern in sorted(candidates, key=lambda item: (item[0], item[1]["match_code"])):
                identity = (provider["authority"], uri, sink_location["dex_file"],
                            sink_location["class_name"], sink_location["offset"])
                if identity in seen:
                    continue
                seen.add(identity)
                findings.append({
                    "code": "exported_support_sqlite_selection_sqli",
                    "finding_status": "suspected", "analysis_kind": "apk_static",
                    "package_name": document["package_name"], "apk_sha256": document["apk_sha256"],
                    "authority": provider["authority"], "provider": provider["name"],
                    "operation": "query", "candidate_uri": uri,
                    "candidate_uri_source": "class_bound_uri_matcher",
                    "code_location": sink_location,
                    "source_code_location": flow["source"].get("code_location"),
                    "flow_index": index, "matcher_id": pattern["matcher_id"],
                    "match_code": pattern["match_code"], "columns": [],
                    "evidence": ["exported_provider", "no_manifest_read_permission",
                                 "where_to_support_sqlite_selection",
                                 "executed_support_sqlite_query", "class_bound_matcher_route"],
                    "limitation": ("APK-only may-flow suspicion. Caller access, a usable query baseline, "
                                   "selectionArgs transport, and SQL injection behavior were not tested."),
                })
    return findings
