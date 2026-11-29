"""Validation of the metadata boundary shared with downstream modules."""
import re
from urllib.parse import urlsplit
from .permissions import protection_level

QUERY_FIELDS = ("projection", "where", "selection_args", "sort")
SQL_BUNDLE_KEYS = dict(zip(QUERY_FIELDS[1:], ("android:query-arg-sql-selection", "android:query-arg-sql-selection-args", "android:query-arg-sql-sort-order")))
FILE_MODE_OPERATIONS = {"r": "read", "w": "write", "wt": "write", "wa": "write", "rw": "read_write", "rwt": "read_write"}
ENTRY_OPERATIONS = {"query": "query", "openFile": "read", "openAssetFile": "read", "openTypedAssetFile": "read",
                    "insert": "insert", "bulkInsert": "bulk_insert", "update": "update", "delete": "delete", "call": "call"}
PROVIDER_OPERATIONS = frozenset(ENTRY_OPERATIONS.values())
SCANNER_OPERATIONS = {"sqli": frozenset({"query", "update", "delete"}),
                      "path_traversal": frozenset({"read"})}

def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_uri(uri, authority):
    require(isinstance(uri, str) and uri.startswith("content://"), "Expected content URI")
    require(not any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in uri), "Invalid URI characters")
    parsed = urlsplit(uri)
    require(parsed.netloc == authority and "#" not in uri, "URI authority/fragment invalid")
    require(not re.search(r"%(?![0-9A-Fa-f]{2})", uri), "Invalid percent encoding")


def validate_metadata(document):
    """Raise ValueError on invalid schema v2 metadata; return None on success."""
    require(isinstance(document, dict), "Metadata must be an object")
    require(document.get("document_type") == "provex.collector", "Wrong document_type")
    require(type(document.get("schema_version")) is int and document["schema_version"] == 2, "Unsupported schema_version")
    require(isinstance(document.get("package_name"), str) and bool(document["package_name"].strip()), "Package name required")
    require(isinstance(document.get("apk_sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", document["apk_sha256"]), "Invalid/missing apk_sha256")
    for key in ("version_code", "min_sdk", "target_sdk"):
        require(type(document.get(key)) is int and document[key] >= 0, f"Invalid {key}")
    require(document.get("collection_status") in ("complete", "partial"), "Invalid collection_status")
    errors = document.get("errors")
    require(isinstance(errors, list), "errors must be an array")
    for error in errors:
        require(isinstance(error, dict) and all(isinstance(error.get(k), str) and error[k] for k in ("stage", "code", "message")), "Invalid collection error")
    require((document["collection_status"] == "partial") == bool(errors), "Status/errors mismatch")
    artifact = document.get("artifact")
    require(isinstance(artifact, dict) and isinstance(artifact.get("files"), list), "Artifact files required")
    ids = set()
    bases = []
    for file in artifact["files"]:
        require(isinstance(file, dict) and isinstance(file.get("id"), str) and file["id"] not in ids, "Invalid file id")
        ids.add(file["id"])
        require(file.get("analysis_status") in ("analyzed", "failed"), "Invalid analysis status")
        require(isinstance(file.get("name"), str) and bool(file["name"]), "File name required")
        require(file.get("kind") in ("base", "split", "unknown"), "Invalid APK kind")
        if file["analysis_status"] == "analyzed":
            require(isinstance(file.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", file["sha256"]), "Invalid APK sha256")
            if file["kind"] == "base":
                bases.append(file)
    require(len(bases) == 1 and bases[0]["sha256"] == document["apk_sha256"], "Base APK/hash mismatch")
    require(isinstance(document.get("requested_permissions"), list) and all(isinstance(p, str) for p in document["requested_permissions"]), "Permissions required")
    require(isinstance(document.get("permission_declarations"), list), "Permission declarations required")
    for declaration in document["permission_declarations"]:
        require(isinstance(declaration, dict) and declaration.get("artifact_file_id") in ids and isinstance(declaration.get("attributes"), dict), "Invalid permission declaration")
        if "protection" in declaration:
            validate_protection(declaration["protection"])
    require(isinstance(document.get("application_attributes"), dict), "Application attributes required")
    require(isinstance(document.get("providers"), list), "Providers required")
    authorities = set()
    for provider in document["providers"]:
        require(isinstance(provider, dict), "Provider must be an object")
        authority = provider.get("authority")
        require(isinstance(authority, str) and bool(authority) and not any(c.isspace() or c in ";/@?#:" for c in authority) and authority not in authorities, "Duplicate/invalid authority")
        authorities.add(authority)
        require(provider.get("artifact_file_id") in ids, "Unknown provider artifact")
        require(isinstance(provider.get("name"), str) and bool(provider["name"].strip()), "Provider name required")
        for key in ("enabled", "exported", "grant_uri_permissions"):
            if key in provider:
                require(type(provider[key]) is bool, f"Invalid {key}")
        for key in ("permission", "application_permission", "read_permission", "write_permission"):
            if key in provider:
                require(provider[key] is None or isinstance(provider[key], str) and bool(provider[key].strip()), f"Invalid {key}")
        for key in ("file_access_methods", "file_provider_paths", "uri_templates"):
            require(isinstance(provider.get(key, []), list), f"{key} must be an array")
        if "permission_requirements" in provider:
            validate_requirements(provider["permission_requirements"], ids)
        if "input_analysis" in provider:
            validate_input_analysis(provider["input_analysis"], ids)
        for rule in provider.get("path_permissions", []):
            if "permission_requirements" in rule:
                validate_requirements(rule["permission_requirements"], ids)
        if "file_provider" in provider:
            info = provider["file_provider"]
            require(isinstance(info, dict) and info.get("status") in ("confirmed", "not_file_provider", "unknown"), "Invalid FileProvider classification")
            expected = {"confirmed": True, "not_file_provider": False, "unknown": None}[info["status"]]
            require(info.get("is_file_provider") is expected, "Inconsistent FileProvider classification")
            require(isinstance(info.get("class_lineage"), list) and bool(info["class_lineage"]), "FileProvider lineage required")
        signals = provider.get("static_signals", [])
        require(isinstance(signals, list), "static_signals must be an array")
        for signal in signals:
            require(isinstance(signal, dict) and isinstance(signal.get("code"), str) and isinstance(signal.get("basis"), str) and signal.get("vulnerability_verdict") == "not_evaluated", "Invalid static signal")
        uris = provider.get("uri_candidates")
        require(isinstance(uris, list) and all(isinstance(u, str) for u in uris), "URI array required")
        require(len(set(uris)) == len(uris), "Duplicate URI")
        for uri in uris:
            validate_uri(uri, authority)
        details = provider.get("uri_details")
        require(isinstance(details, list), "URI details required")
        referenced = []
        for detail in details:
            require(isinstance(detail, dict) and detail.get("uri") in uris and detail.get("artifact_file_id") in ids, "Invalid URI evidence")
            require(detail.get("source") in ("code_literal", "uri_matcher", "code_constructed") and detail.get("confidence") == "medium", "Invalid URI provenance")
            if detail["source"] in ("uri_matcher", "code_constructed"):
                validate_code_location(detail.get("code_location"))
            referenced.append(detail["uri"])
        require(set(referenced) == set(uris), "URI evidence mismatch")
        matchers = provider.get("uri_matchers", [])
        require(isinstance(matchers, list), "UriMatcher registrations must be an array")
        for match in matchers:
            require(isinstance(match, dict) and match.get("authority") == authority, "Invalid matcher authority")
            require(match.get("artifact_file_id") in ids, "Unknown matcher artifact")
            require(match.get("provider_binding") in ("class_match", "authority_only"), "Invalid provider binding")
            require("path_pattern" in match and (match["path_pattern"] is None or isinstance(match["path_pattern"], str)), "Invalid matcher path")
            require("match_code" in match and (match["match_code"] is None or type(match["match_code"]) is int and match["match_code"] >= 0), "Invalid matcher code")
            validate_code_location(match.get("code_location"))
            require(match.get("matcher_id") is None or isinstance(match["matcher_id"], str), "Invalid matcher identity")
        requests = provider.get("normal_requests", [])
        require(isinstance(requests, list), "Normal requests must be an array")
        for request in requests:
            require(isinstance(request, dict), "Invalid normal request")
            validate_uri(request.get("uri"), authority)
            require(request.get("artifact_file_id") in ids, "Unknown request artifact")
            require(request.get("operation") in (
                "query", "read", "insert", "update", "write", "read_write", "unknown"
            ) and isinstance(request.get("api"), str), "Invalid request API")
            if "file_mode" in request:
                mode = request["file_mode"]
                require(mode is None or isinstance(mode, str), "Invalid file mode")
                require(request["operation"] == FILE_MODE_OPERATIONS.get(mode, "unknown"), "File mode/operation mismatch")
            require(request.get("verification") == "static_call_observation", "Invalid request verification")
            validate_code_location(request.get("code_location"))
            options, unknown = request.get("query_options"), request.get("unknown_fields")
            if "query_bundle" in request:
                require(isinstance(request["query_bundle"], dict) and all(isinstance(k, str) and (v is None or type(v) in (str, int) or isinstance(v, list) and all(isinstance(s, str) for s in v)) for k, v in request["query_bundle"].items()), "Invalid observed Bundle")
                require(isinstance(request.get("unknown_bundle_fields"), list) and all(isinstance(k, str) for k in request["unknown_bundle_fields"]), "Invalid unresolved Bundle fields")
                require(type(request.get("bundle_keys_complete")) is bool, "Invalid Bundle key completeness")
            keys = set(QUERY_FIELDS)
            require(isinstance(options, dict) and not set(options) - keys, "Invalid observed query options")
            require(isinstance(unknown, list) and all(k in keys for k in unknown) and not set(unknown) & options.keys(), "Invalid unknown query fields")
            if request["operation"] == "query": require(set(options) | set(unknown) == keys, "Incomplete query fields")
            for key, value in options.items():
                require(value is None or (isinstance(value, list) and all(isinstance(v, str) for v in value) if key in ("projection", "selection_args") else isinstance(value, str)), "Invalid observed query value")
            if request["operation"] in ("insert", "update"):
                write = request.get("write_options")
                require(isinstance(write, dict) and set(write) == {
                    "values", "values_keys_complete", "value_source"
                }, "Invalid observed write options")
                require(type(write["values_keys_complete"]) is bool
                        and isinstance(write["values"], dict)
                        and write["value_source"] == "generated_type_placeholder",
                        "Invalid observed ContentValues")
                for column, binding in write["values"].items():
                    require(isinstance(column, str) and bool(column) and ":" not in column
                            and all(ord(char) >= 32 and ord(char) != 127 for char in column),
                            "Invalid observed ContentValues key")
                    require(isinstance(binding, dict) and set(binding) == {"type", "value"},
                            "Invalid observed ContentValues binding")
                    kind, value = binding["type"], binding["value"]
                    valid = ((kind == "s" and isinstance(value, str))
                             or (kind == "b" and type(value) is bool)
                             or (kind in ("i", "l") and type(value) is int)
                             or (kind in ("f", "d") and type(value) in (int, float)))
                    require(valid, "Invalid observed ContentValues binding type")
        for entry in provider.get("file_access_methods", []):
            require(isinstance(entry, dict) and entry.get("artifact_file_id") in ids, "Invalid file method evidence")
            validate_code_location(entry.get("code_location"))
            require(isinstance(entry.get("invoked_apis"), list) and all(isinstance(api, str) for api in entry["invoked_apis"]), "Invalid file method APIs")
        for entry in provider.get("query_method_evidence", []):
            require(isinstance(entry, dict) and entry.get("artifact_file_id") in ids,
                    "Invalid query method evidence")
            validate_code_location(entry.get("code_location"))
            require(entry["code_location"]["class_name"] == "L" + provider["name"].replace(".", "/") + ";"
                    and entry["code_location"]["method_name"] == "query", "Invalid query method binding")
            require(all(type(entry.get(key)) is bool for key in
                        ("cursor_created", "row_populated", "cursor_returned", "direct_access_check",
                         "database_query", "database_cursor_returned")),
                    "Invalid query method flags")
            require(isinstance(entry.get("sensitive_columns"), list)
                    and all(isinstance(column, str) for column in entry["sensitive_columns"]),
                    "Invalid query method columns")
        for entry in provider.get("file_mode_method_evidence", []):
            require(isinstance(entry, dict) and entry.get("artifact_file_id") in ids,
                    "Invalid file mode method evidence")
            validate_code_location(entry.get("code_location"))
            require(entry["code_location"]["class_name"] == "L" + provider["name"].replace(".", "/") + ";"
                    and entry["code_location"]["method_name"] == "openFile", "Invalid file mode binding")
            require(type(entry.get("requested_mode_register_unused")) is bool
                    and type(entry.get("read_only_descriptor_returned")) is bool
                    and isinstance(entry.get("descriptor_open_locations"), list),
                    "Invalid file mode flags")
            for location in entry["descriptor_open_locations"]:
                validate_code_location(location)
        for entry in provider.get("capability_query_evidence", []):
            require(isinstance(entry, dict) and entry.get("artifact_file_id") in ids,
                    "Invalid capability query evidence")
            validate_code_location(entry.get("code_location"))
            require(entry["code_location"]["class_name"] == "L" + provider["name"].replace(".", "/") + ";"
                    and entry["code_location"]["method_name"] == "query"
                    and isinstance(entry.get("table"), str)
                    and isinstance(entry.get("sensitive_columns"), list)
                    and entry.get("root_uri_reachable") is True
                    and entry.get("database_cursor_returned") is True
                    and entry.get("projection_map_connected") is True,
                    "Invalid capability query binding")
        for entry in provider.get("qp_stream_method_evidence", []):
            require(isinstance(entry, dict) and entry.get("artifact_file_id") in ids,
                    "Invalid decoded URI stream evidence")
            validate_code_location(entry.get("code_location"))
            validate_code_location(entry.get("decoded_item_location"))
            require(entry["code_location"]["class_name"] == "L" + provider["name"].replace(".", "/") + ";"
                    and entry["code_location"]["method_name"] == "openFile"
                    and entry.get("qp_base64_uri_to_file_adapter") is True
                    and isinstance(entry.get("adapter_class"), str)
                    and isinstance(entry.get("operations"), list)
                    and "read" in entry["operations"],
                    "Invalid decoded URI stream binding")
        for entry in provider.get("event_tags_evidence", []):
            require(isinstance(entry, dict) and entry.get("artifact_file_id") in ids,
                    "Invalid event tags evidence")
            validate_code_location(entry.get("code_location"))
            require(entry["code_location"]["class_name"] == "L" + provider["name"].replace(".", "/") + ";"
                    and entry["code_location"]["method_name"] == "query"
                    and type(entry.get("match_code")) is int
                    and isinstance(entry.get("matcher_id"), str)
                    and entry.get("query_parameter") == "event_id"
                    and entry.get("auth_check_on_path") is False
                    and all(isinstance(entry.get(key), str) for key in
                            ("helper_api", "dao_api", "tags_api", "cursor_api"))
                    and all(type(entry.get(key)) is int for key in
                            ("source_offset", "tags_offset", "cursor_add_row_offset")),
                    "Invalid event tags binding")
        for entry in provider.get("intent_state_flow_evidence", []):
            require(isinstance(entry, dict) and entry.get("artifact_file_id") in ids,
                    "Invalid Intent state evidence")
            validate_code_location(entry.get("code_location"))
            validate_code_location(entry.get("service_location"))
            require(entry.get("provider_class") == "L" + provider["name"].replace(".", "/") + ";"
                    and entry.get("authority") == provider["authority"]
                    and entry.get("extra_to_cursor_linked") is True
                    and type(entry.get("settings_persistence_observed")) is bool
                    and isinstance(entry.get("state_field"), str)
                    and isinstance(entry.get("static_field"), str)
                    and isinstance(entry.get("action"), str)
                    and isinstance(entry.get("permission"), str),
                    "Invalid Intent state binding")
        for entry in provider.get("file_provider_paths", []):
            require(isinstance(entry, dict) and all(isinstance(entry.get(k), str) for k in ("tag", "name", "path", "resource_file", "configuration")), "Invalid FileProvider path")
        for entry in provider.get("uri_templates", []):
            require(isinstance(entry, dict) and entry.get("source") == "file_provider_paths" and entry.get("requires_file_path") is True, "Invalid file URI template")
    consumer_flows = document.get("consumer_flows", [])
    require(isinstance(consumer_flows, list), "Consumer flows must be an array")
    for flow in consumer_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and isinstance(flow.get("component"), str)
                and isinstance(flow.get("target_activity"), str)
                and isinstance(flow.get("dex_file"), str)
                and isinstance(flow.get("method"), str)
                and isinstance(flow.get("method_descriptor"), str)
                and isinstance(flow.get("source"), dict)
                and type(flow["source"].get("offset")) is int
                and flow.get("connection") in ("connected", "partial")
                and flow.get("finding_status") == (
                    "suspected" if flow.get("connection") == "connected" else "not_evaluated"),
                "Invalid consumer flow")
    intent_flows = document.get("intent_result_flows", [])
    require(isinstance(intent_flows, list), "Intent result flows must be an array")
    for flow in intent_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and isinstance(flow.get("component"), str)
                and isinstance(flow.get("target_activity"), str)
                and isinstance(flow.get("callback_owner"), str)
                and flow.get("callback") in ("onStart", "onBackPressed")
                and isinstance(flow.get("dex_file"), str)
                and type(flow.get("source_offset")) is int
                and type(flow.get("sink_offset")) is int
                and flow.get("finding_status") == "suspected",
                "Invalid Intent result flow")
    lexical_flows = document.get("lexical_path_guards", [])
    require(isinstance(lexical_flows, list), "Lexical path guards must be an array")
    for flow in lexical_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target_activity", "dex_file", "method", "method_descriptor"))
                and all(type(flow.get(key)) is int for key in
                        ("guard_offset", "bypass_branch_offset", "bypass_target_offset", "finish_offset")),
                "Invalid lexical path guard")
    settings_flows = document.get("settings_import_flows", [])
    require(isinstance(settings_flows, list), "Settings import flows must be an array")
    for flow in settings_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target_activity", "dex_file", "activity_method",
                         "activity_descriptor", "viewmodel_class", "viewmodel_factory",
                         "coroutine_class", "settings_class"))
                and all(type(flow.get(key)) is int for key in
                        ("source_offset", "uri_read_offset", "json_parse_offset", "settings_apply_offset")),
                "Invalid settings import flow")
    name_write_flows = document.get("display_name_write_flows", [])
    require(isinstance(name_write_flows, list), "Display name write flows must be an array")
    for flow in name_write_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target_activity", "source_kind", "base_field"))
                and flow.get("copy_observed") is True
                and flow.get("requires_all_files_access") is True,
                "Invalid display name write flow")
        for key in ("source_location", "column_location", "file_location",
                    "code_location", "input_stream_location"):
            validate_code_location(flow.get(key))
    list_flows = document.get("list_import_flows", [])
    require(isinstance(list_flows, list), "List import flows must be an array")
    for flow in list_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target_activity", "dex_file", "activity_descriptor",
                         "first_coroutine", "second_coroutine", "service_class", "repository_class"))
                and all(type(flow.get(key)) is int for key in
                        ("source_offset", "open_stream_offset", "json_parse_offset",
                         "insert_list_offset", "insert_item_offset")),
                "Invalid list import flow")
    track_flows = document.get("track_import_flows", [])
    require(isinstance(track_flows, list), "Track import flows must be an array")
    for flow in track_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target_activity", "dex_file", "activity_descriptor",
                         "importer_class", "worker_class", "xml_importer_class", "track_importer_class"))
                and type(flow.get("source_offset")) is int
                and type(flow.get("track_insert_offset")) is int,
                "Invalid track import flow")
    attachment_flows = document.get("shared_attachment_flows", [])
    require(isinstance(attachment_flows, list), "Shared attachment flows must be an array")
    for flow in attachment_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target_activity", "base_activity", "dex_file", "method_descriptor"))
                and all(type(flow.get(key)) is int for key in
                        ("source_offset", "file_offset", "output_offset", "copy_offset")),
                "Invalid shared attachment flow")
    content_copies = document.get("content_name_copy_flows", [])
    require(isinstance(content_copies, list), "Content name copy flows must be an array")
    for flow in content_copies:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "class_name", "dex_file", "method_descriptor",
                         "name_helper_class", "copy_helper_class"))
                and all(type(flow.get(key)) is int for key in
                        ("source_offset", "file_offset", "copy_offset")),
                "Invalid content name copy flow")
    import_name_flows = document.get("import_name_write_flows", [])
    require(isinstance(import_name_flows, list), "Import name write flows must be an array")
    for flow in import_name_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and flow.get("source_kind") in ("extra_stream_display_name", "intent_uri_display_name")
                and flow.get("route") in ("rx_callable", "runnable_cache")
                and flow.get("same_uri_stream_and_cursor") is True
                and flow.get("runtime_verified") is False
                and isinstance(flow.get("component"), str),
                "Invalid import name write flow")
        for key in ("source_location", "column_location", "file_location", "code_location"):
            validate_code_location(flow.get(key))
    cloud_flows = document.get("cloud_share_flows", [])
    require(isinstance(cloud_flows, list), "Cloud share flows must be an array")
    for flow in cloud_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target_activity", "intake_dex_file", "intake_descriptor",
                         "sink_class", "sink_dex_file", "sink_method", "sink_descriptor"))
                and all(type(flow.get(key)) is int for key in
                        ("extra_offset", "sink_call_offset", "name_offset", "file_offset", "output_offset")),
                "Invalid cloud share flow")
    name_import = document.get("external_name_import_evidence", [])
    require(isinstance(name_import, list), "External name import evidence must be an array")
    for item in name_import:
        require(isinstance(item, dict) and item.get("artifact_file_id") in ids
                and item.get("code") in ("external_attachment_display_name_write",
                                         "external_display_name_import_rename")
                and isinstance(item.get("component"), str)
                and item.get("destination") in ("task_attachment_directory", "app_import_directory"),
                "Invalid external name import evidence")
        for key in ("code_location", "name_query_location", "consumer_location", "entry_location"):
            validate_code_location(item.get(key))
    alias_flows = document.get("alias_cache_write_flows", [])
    require(isinstance(alias_flows, list), "Alias cache write flows must be an array")
    for flow in alias_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and flow.get("route") == "activity_alias_cache_copy"
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target", "intent_helper", "copy_helper")),
                "Invalid alias cache write flow")
        for key in ("source_location", "query_location", "display_name_location",
                    "file_location", "code_location", "copy_location"):
            validate_code_location(flow.get(key))
    jabber_evidence = document.get("jabber_share_evidence", [])
    require(isinstance(jabber_evidence, list), "Jabber share evidence must be an array")
    for item in jabber_evidence:
        require(isinstance(item, dict) and item.get("artifact_file_id") in ids
                and item.get("code") == "share_provider_display_name_private_write"
                and item.get("destination") == "app_private_files_directory"
                and isinstance(item.get("component"), str),
                "Invalid Jabber share evidence")
        for key in ("entry_location", "stream_location", "name_query_location", "code_location"):
            validate_code_location(item.get(key))
    clip_flows = document.get("clip_share_write_flows", [])
    require(isinstance(clip_flows, list), "Clip share write flows must be an array")
    for flow in clip_flows:
        require(isinstance(flow, dict) and flow.get("artifact_file_id") in ids
                and flow.get("route") == "send_clip_data_import"
                and all(isinstance(flow.get(key), str) for key in
                        ("component", "target", "name_helper", "write_helper")),
                "Invalid clip share write flow")
        for key in ("source_location", "query_location", "display_name_location",
                    "file_location", "code_location", "stream_location", "write_location"):
            validate_code_location(flow.get(key))
    comic_evidence = document.get("comic_import_evidence", [])
    require(isinstance(comic_evidence, list), "Comic import evidence must be an array")
    for item in comic_evidence:
        require(isinstance(item, dict) and item.get("artifact_file_id") in ids
                and item.get("code") == "view_provider_display_name_import_overwrite"
                and item.get("destination") == "external_downloads_path_with_untrusted_name"
                and isinstance(item.get("component"), str),
                "Invalid comic import evidence")
        for key in ("entry_location", "name_query_location", "name_read_location",
                    "transfer_location", "code_location"):
            validate_code_location(item.get(key))
    office_evidence = document.get("office_document_evidence", [])
    require(isinstance(office_evidence, list), "Office document evidence must be an array")
    for item in office_evidence:
        require(isinstance(item, dict) and item.get("artifact_file_id") in ids
                and item.get("code") == "view_provider_display_name_cache_write"
                and item.get("destination") == "app_external_cache_path_with_untrusted_name"
                and isinstance(item.get("component"), str),
                "Invalid Office document evidence")
        for key in ("entry_location", "callback_location", "uri_location",
                    "name_query_location", "code_location"):
            validate_code_location(item.get(key))
    viewtxt_evidence = document.get("viewtxt_evidence", [])
    require(isinstance(viewtxt_evidence, list), "ViewTxt evidence must be an array")
    for item in viewtxt_evidence:
        require(isinstance(item, dict) and item.get("artifact_file_id") in ids
                and item.get("code") == "view_alias_obfuscated_display_name_write"
                and item.get("destination") == "app_import_directory_with_untrusted_name"
                and isinstance(item.get("component"), str)
                and isinstance(item.get("obfuscated_column_inference"), str),
                "Invalid ViewTxt evidence")
        for key in ("entry_location", "callback_location", "name_query_location", "code_location"):
            validate_code_location(item.get(key))
    share_text_writes = document.get("share_text_writes", [])
    require(isinstance(share_text_writes, list), "Share text writes must be an array")
    for item in share_text_writes:
        require(isinstance(item, dict) and item.get("artifact_file_id") in ids
                and isinstance(item.get("component"), str)
                and isinstance(item.get("activity_class"), str)
                and isinstance(item.get("dex_file"), str),
                "Invalid share text write")
        for method, descriptor, offset in (("title_method", "title_descriptor", "title_offset"),
                                           ("click_method", "click_descriptor", "sink_call_offset"),
                                           ("sink_method", "sink_descriptor", "file_offset")):
            validate_code_location({"dex_file": item["dex_file"],
                                    "class_name": item["activity_class"],
                                    "method_name": item.get(method),
                                    "method_descriptor": item.get(descriptor),
                                    "offset": item.get(offset)})
    fileprovider_chain = document.get("fileprovider_chain_evidence", [])
    require(isinstance(fileprovider_chain, list), "FileProvider chain evidence must be an array")
    for item in fileprovider_chain:
        require(isinstance(item, dict) and item.get("artifact_file_id") in ids
                and item.get("kind") in ("web_content_fileprovider", "activity_fileprovider_read_copy")
                and isinstance(item.get("entry_class"), str),
                "Invalid FileProvider chain evidence")
        validate_code_location(item.get("code_location"))
    pdfreader_copy = document.get("pdfreader_private_copy_evidence", [])
    require(isinstance(pdfreader_copy, list), "PDF Reader copy evidence must be an array")
    for item in pdfreader_copy:
        require(isinstance(item, dict) and item.get("artifact_file_id") in ids
                and item.get("kind") == "pdfreader_private_to_shared_copy"
                and isinstance(item.get("component"), str)
                and isinstance(item.get("authority"), str)
                and isinstance(item.get("provider"), str),
                "Invalid PDF Reader copy evidence")
        for key in ("entry_location", "forward_location", "reader_location",
                    "worker_location", "provider_name_location", "name_query_location",
                    "input_location", "output_location", "collision_location"):
            validate_code_location(item.get(key))
    findings = document.get("static_findings", [])
    require(isinstance(findings, list), "Static findings must be an array")
    for finding in findings:
        if isinstance(finding, dict) and finding.get("code") == "victim_fileprovider_private_to_shared_copy":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "read"
                    and finding.get("authority") in authorities
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("dataflow_steps"), dict)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid PDF Reader private copy finding")
            validate_code_location(finding.get("source_location"))
            validate_code_location(finding.get("code_location"))
            for location in finding["dataflow_steps"].values():
                validate_code_location(location)
            continue
        if isinstance(finding, dict) and finding.get("code") == "view_alias_obfuscated_display_name_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("source_evidence"), dict)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid ViewTxt finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "view_provider_display_name_cache_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("source_evidence"), dict)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid Office document finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "view_provider_display_name_import_overwrite":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("source_evidence"), dict)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid comic import finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "shared_clip_display_name_file_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "ACTION_SEND"
                    and finding.get("columns") == ["_display_name"]
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("evidence"), dict)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid clip share write finding")
            validate_code_location(finding.get("source_location"))
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "share_provider_display_name_private_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("source_evidence"), dict)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid Jabber share finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "imported_display_name_external_cache_file_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "ACTION_VIEW"
                    and finding.get("columns") == ["_display_name"]
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("evidence"), dict)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid alias cache write finding")
            validate_code_location(finding.get("source_location"))
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") in (
                "external_attachment_display_name_write", "external_display_name_import_rename"):
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("source_evidence"), dict)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid external name import finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "external_share_name_to_cloud_staging_file":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and all(type(finding.get(key)) is int for key in
                            ("intake_offset", "file_offset", "output_offset"))
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid cloud share finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "imported_display_name_private_file_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_file_write"
                    and finding.get("route") in ("rx_callable", "runnable_cache")
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid import name write finding")
            for key in ("code_location", "source_location", "file_location"):
                validate_code_location(finding.get(key))
            continue
        if isinstance(finding, dict) and finding.get("code") == "content_uri_display_name_temp_file_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and all(isinstance(finding.get(key), str) for key in
                            ("component", "name_helper_class", "copy_helper_class", "limitation"))
                    and type(finding.get("file_offset")) is int
                    and type(finding.get("copy_offset")) is int
                    and isinstance(finding.get("evidence"), list),
                    "Invalid content name copy finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "shared_attachment_display_name_path_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and type(finding.get("file_offset")) is int
                    and type(finding.get("output_offset")) is int
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid shared attachment finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") in (
                "web_content_fileprovider_cache_reuse", "activity_fileprovider_read_copy"):
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "read"
                    and finding.get("authority") in authorities
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid FileProvider chain finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "exported_uri_track_database_import":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and all(isinstance(finding.get(key), str) for key in
                            ("component", "importer_class", "worker_class", "xml_importer_class",
                             "track_importer_class", "limitation"))
                    and type(finding.get("track_insert_offset")) is int
                    and isinstance(finding.get("evidence"), list),
                    "Invalid track import static finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "exported_json_list_import":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and all(isinstance(finding.get(key), str) for key in
                            ("component", "service_class", "repository_class", "limitation"))
                    and isinstance(finding.get("evidence"), list),
                    "Invalid list import static finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "exported_send_display_name_path_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_file_write"
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("base_field"), str)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid display name write static finding")
            for key in ("code_location", "source_location", "file_location"):
                validate_code_location(finding.get(key))
            continue
        if isinstance(finding, dict) and finding.get("code") == "exported_json_settings_import":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and all(isinstance(finding.get(key), str) for key in
                            ("component", "viewmodel_class", "viewmodel_factory",
                             "coroutine_class", "settings_class", "limitation"))
                    and type(finding.get("json_parse_offset")) is int
                    and type(finding.get("settings_apply_offset")) is int
                    and isinstance(finding.get("evidence"), list),
                    "Invalid settings import static finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "external_stream_lexical_private_path_guard":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and all(type(finding.get(key)) is int for key in
                            ("bypass_branch_offset", "bypass_target_offset", "finish_offset"))
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid lexical path guard static finding")
            validate_code_location(finding.get("code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "exported_activity_returns_incoming_intent":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_result"
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("grantable_authorities"), list)
                    and bool(finding["grantable_authorities"])
                    and all(authority in authorities for authority in finding["grantable_authorities"])
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid Intent result static finding")
            validate_code_location(finding.get("code_location"))
            validate_code_location(finding.get("source_code_location"))
            continue
        if isinstance(finding, dict) and finding.get("code") == "exported_send_text_title_private_file_write":
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_file_write"
                    and isinstance(finding.get("component"), str)
                    and finding.get("potential_effect") ==
                        "private_file_path_escape_if_title_contains_traversal"
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid share text static finding")
            for key in ("title_location", "click_location", "code_location"):
                validate_code_location(finding.get(key))
            continue
        if isinstance(finding, dict) and finding.get("code") in (
                "external_display_name_file_write", "external_uri_path_file_write",
                "external_data_column_file_write"):
            expected_effect = {
                "external_display_name_file_write": "path_escape_if_display_name_contains_traversal",
                "external_uri_path_file_write": "path_escape_if_decoded_uri_path_contains_traversal",
                "external_data_column_file_write": "path_escape_if_provider_data_contains_traversal",
            }[finding["code"]]
            require(finding.get("finding_status") == "suspected"
                    and finding.get("analysis_kind") == "apk_static"
                    and finding.get("package_name") == document["package_name"]
                    and finding.get("apk_sha256") == document["apk_sha256"]
                    and finding.get("operation") == "activity_intent"
                    and isinstance(finding.get("component"), str)
                    and isinstance(finding.get("dataflow_steps"), dict)
                    and finding.get("potential_effect") == expected_effect
                    and isinstance(finding.get("limitations"), list)
                    and isinstance(finding.get("evidence"), list)
                    and isinstance(finding.get("limitation"), str),
                    "Invalid consumer static finding")
            validate_code_location(finding.get("code_location"))
            continue
        require(isinstance(finding, dict)
                and finding.get("code") in (
                    "unprotected_sensitive_personal_cursor",
                    "unprotected_sensitive_identifier_cursor",
                    "unprotected_sensitive_database_query",
                    "unprotected_device_identifier_query",
                    "exported_support_sqlite_selection_sqli",
                    "unprotected_decoded_file_uri_stream",
                    "normal_permission_event_tags_disclosure",
                    "normal_permission_intent_state_query",
                    "read_permission_bypass_via_write_mode",
                    "unprotected_uri_path_file_open")
                and finding.get("finding_status") == "suspected"
                and finding.get("analysis_kind") == "apk_static"
                and finding.get("package_name") == document["package_name"]
                and finding.get("apk_sha256") == document["apk_sha256"]
                and finding.get("authority") in authorities
                and finding.get("operation") == (
                    "openFile" if finding.get("code") in (
                        "read_permission_bypass_via_write_mode", "unprotected_uri_path_file_open")
                    else "read" if finding.get("code") == "unprotected_decoded_file_uri_stream"
                    else "query"),
                "Invalid static finding")
        validate_uri(finding.get("candidate_uri"), finding["authority"])
        validate_code_location(finding.get("code_location"))
        require((isinstance(finding.get("columns"), list)
                 if finding["operation"] == "query" else
                 isinstance(finding.get("operations"), list)
                 if finding["code"] == "unprotected_decoded_file_uri_stream" else
                 isinstance(finding.get("descriptor_open_locations"), list)
                 if finding["code"] == "read_permission_bypass_via_write_mode" else
                 isinstance(finding.get("source_code_location"), dict))
                and isinstance(finding.get("evidence"), list)
                and isinstance(finding.get("limitation"), str), "Invalid static finding evidence")
        if finding["code"] == "unprotected_uri_path_file_open":
            validate_code_location(finding["source_code_location"])
        if finding["code"] == "unprotected_decoded_file_uri_stream":
            validate_code_location(finding.get("decoded_item_location"))
            require(finding.get("required_query_parameter") == "URI",
                    "Invalid decoded URI stream input")
        if finding["code"] == "exported_support_sqlite_selection_sqli":
            validate_code_location(finding.get("source_code_location"))
            require(type(finding.get("flow_index")) is int and finding["flow_index"] >= 0
                    and isinstance(finding.get("matcher_id"), str)
                    and type(finding.get("match_code")) is int,
                    "Invalid SQL selection evidence")
        if finding["code"] == "normal_permission_event_tags_disclosure":
            require(finding.get("required_query_parameter") == "event_id"
                    and type(finding.get("match_code")) is int
                    and isinstance(finding.get("matcher_id"), str),
                    "Invalid event tags finding")
        if finding["code"] == "normal_permission_intent_state_query":
            validate_code_location(finding.get("service_location"))
            require(isinstance(finding.get("action"), str)
                    and isinstance(finding.get("permission_name"), str)
                    and type(finding.get("settings_persistence_observed")) is bool,
                    "Invalid Intent state finding")
    analysis = document.get("analysis")
    if analysis is not None:
        require(isinstance(analysis, dict) and isinstance(analysis.get("issues"), list), "Invalid analysis coverage")
        require(type(analysis.get("unresolved_count")) is int and analysis["unresolved_count"] == len(analysis["issues"]), "Invalid unresolved count")
        for issue in analysis["issues"]:
            require(isinstance(issue, dict) and isinstance(issue.get("code"), str) and issue.get("artifact_file_id") in ids, "Invalid analysis issue")
            validate_code_location(issue.get("code_location"))


def validate_code_location(location):
    require(isinstance(location, dict), "Code location required")
    require(all(isinstance(location.get(key), str) and location[key] for key in
                ("dex_file", "class_name", "method_name", "method_descriptor")), "Invalid code location")
    require(type(location.get("offset")) is int and location["offset"] >= 0, "Invalid code offset")


def validate_protection(level):
    require(isinstance(level, dict) and "raw" in level and level == protection_level(level["raw"]), "Invalid normalized protectionLevel")


def validate_requirements(requirements, ids):
    require(isinstance(requirements, dict) and set(requirements) == {"read", "write"}, "Read/write permission requirements required")
    for link in requirements.values():
        require(isinstance(link, dict) and link.get("resolution") in ("resolved", "unresolved", "not_declared", "external_or_undeclared", "conflicting_declarations", "unresolved_protection"), "Invalid permission resolution")
        require(link.get("name") is None or isinstance(link["name"], str), "Invalid linked permission name")
        require(isinstance(link.get("declarations"), list) and all(isinstance(d, dict) and d.get("artifact_file_id") in ids for d in link["declarations"]), "Invalid permission declaration references")
        level = link.get("protection")
        if level is not None:
            validate_protection(level)
        if link["resolution"] == "resolved":
            require(level is not None and level["status"] == "resolved" and bool(link["declarations"]), "Resolved permission must reference known protection")


def validate_input_analysis(analysis, ids):
    require(isinstance(analysis, dict) and analysis.get("status") in ("analyzed", "partial", "not_analyzed"), "Invalid input analysis status")
    require(analysis.get("scope") == "bounded_may_flow" and analysis.get("vulnerability_verdict") == "not_evaluated", "Invalid input analysis scope")
    require(analysis.get("artifact_file_id") in ids, "Unknown input analysis artifact")
    require(isinstance(analysis.get("flows"), list) and isinstance(analysis.get("issues"), list) and isinstance(analysis.get("entry_points"), list), "Input analysis arrays required")
    inventory = analysis.get("method_inventory", [])
    require(isinstance(inventory, list), "Invalid Provider method inventory")
    for entry in inventory:
        require(isinstance(entry, dict) and type(entry.get("input_flow_supported")) is bool and entry.get("scope") in ("query_and_file_read", "provider_entry_inputs", "metadata_only"), "Invalid method coverage")
        validate_code_location(entry.get("code_location"))
    for entry in analysis["entry_points"]:
        require(isinstance(entry, dict) and entry.get("operation") in PROVIDER_OPERATIONS, "Invalid input entry point")
        validate_code_location(entry.get("code_location"))
    for issue in analysis["issues"]:
        require(isinstance(issue, dict) and isinstance(issue.get("code"), str), "Invalid input analysis issue")
        validate_code_location(issue.get("code_location"))
    for flow in analysis["flows"]:
        require(isinstance(flow, dict) and flow.get("category") in ("sql", "file") and flow.get("operation") in PROVIDER_OPERATIONS, "Invalid input flow")
        require(flow.get("handling") in ("sql_expression_input", "bound_parameter", "file_path_input"), "Invalid input handling")
        require(flow.get("flow_semantics") == "may_flow" and flow.get("vulnerability_verdict") == "not_evaluated" and flow.get("confidence") in ("medium", "low"), "Invalid input flow claim")
        require(isinstance(flow.get("transformations"), list) and all(isinstance(s, str) for s in flow["transformations"]), "Invalid transformations")
        source, sink = flow.get("source"), flow.get("sink")
        require(isinstance(source, dict) and source.get("location") in ("uri", "uri_path", "path_segments", "path", "query", "projection", "where", "selection_args", "sort", "query_bundle", "file_relative_path", "values", "values_key", "call_method", "call_arg", "extras"), "Invalid input source")
        require(source.get("index") is None or source["index"] == "last" or type(source["index"]) is int and source["index"] >= 0, "Invalid input source index")
        require(source.get("key") is None or isinstance(source["key"], str), "Invalid input query key")
        require(isinstance(source.get("source_api"), str), "Input source API required")
        if source.get("code_location") is not None:
            validate_code_location(source["code_location"])
        require(isinstance(sink, dict) and isinstance(sink.get("api"), str) and isinstance(sink.get("role"), str) and type(sink.get("argument_index")) is int and sink["argument_index"] >= 0, "Invalid input sink")
        validate_code_location(sink.get("code_location"))
        validate_code_location(flow.get("entry_point"))
        conditions = flow.get("path_conditions", [])
        require(isinstance(conditions, list), "Invalid path conditions")
        for condition in conditions:
            require(isinstance(condition, dict) and isinstance(condition.get("api"), str) and type(condition.get("expected_result")) is bool and condition.get("interpretation") == "observed_guard_not_proven_sanitizer", "Invalid path guard claim")
            validate_code_location(condition.get("code_location"))
        if "routing" in flow:
            routing = flow["routing"]
            require(isinstance(routing, dict) and routing.get("association") in ("match_code_candidate", "unconstrained"), "Invalid flow routing")
            codes = routing.get("match_codes")
            excluded = routing.get("excluded_match_codes", [])
            require(routing.get("matcher_id") is None or isinstance(routing["matcher_id"], str), "Invalid route matcher identity")
            require(codes is None or isinstance(codes, list) and all(type(c) is int for c in codes), "Invalid matcher code constraints")
            require(isinstance(excluded, list) and all(type(c) is int for c in excluded) and (codes is None or not set(codes) & set(excluded)), "Invalid excluded matcher codes")


def legacy_limitations(target, operation, scanner=None):
    """Derive compatibility from values, never from a supplied compatibility flag."""
    limitations = []
    if scanner is not None and operation not in SCANNER_OPERATIONS.get(scanner, ()):
        limitations.append("scanner_operation_unsupported")
    if operation not in ("query", "read") and not guarded_write_target(target, operation):
        limitations.append("provider_operation_requires_review")
    if target.get("selection_args"): limitations.append("selection_args_not_supported")
    if operation == "read" and any(target.get(k) is not None for k in QUERY_FIELDS):
        limitations.append("query_options_not_supported_for_read")
    if set(target.get("query_bundle", {})) - set(SQL_BUNDLE_KEYS.values()):
        limitations.append("structured_bundle_options_not_supported")
    projection = target.get("projection")
    if projection is not None and (not projection or any(not p or ":" in p or "\0" in p for p in projection)):
        limitations.append("projection_not_representable_by_adb_content")
    if any(isinstance(target.get(k), str) and "\0" in target[k] for k in ("where", "sort")):
        limitations.append("query_option_contains_nul")
    return limitations


def guarded_write_target(target, operation):
    """Recognize the narrow generated update shape admitted by the static handoff."""
    guard = target.get("write_guard") if isinstance(target, dict) else None
    values = target.get("values") if isinstance(target, dict) else None
    key = target.get("key") if isinstance(target, dict) else None
    return (operation == "update" and target.get("operation") == "update"
            and target.get("location") == "values_key" and isinstance(key, str) and bool(key)
            and isinstance(values, dict) and set(values) == {key}
            and target.get("where") == "1=0" and target.get("selection_args") is None
            and target.get("projection") is None and target.get("sort") is None
            and isinstance(guard, dict) and guard.get("strategy") == "generated_no_match_guard"
            and guard.get("predicate") == "1=0"
            and type(guard.get("selection_flow_index")) is int)


def validate_handoff(report):
    require(isinstance(report, dict) and report.get("document_type") == "provex.provider_handoff" and report.get("schema_version") == 1, "Invalid handoff document")
    metadata = report.get("metadata")
    validate_metadata(metadata)
    require(report.get("package_name") == metadata["package_name"] and report.get("source_apk_sha256") == metadata["apk_sha256"], "Handoff APK identity mismatch")
    require(report.get("vulnerability_verdict") == "not_evaluated", "Handoff cannot claim a vulnerability")
    require(isinstance(report.get("candidates"), list) and isinstance(report.get("skipped_flows"), list), "Invalid handoff candidates")
    providers = {p["authority"]: p for p in metadata["providers"]}
    for item in report["candidates"]:
        require(isinstance(item, dict) and item.get("authority") in providers, "Unknown candidate provider")
        provider = providers[item["authority"]]
        index = item.get("flow_index")
        flows = provider["input_analysis"]["flows"]
        require(type(index) is int and 0 <= index < len(flows) and item.get("flow_evidence") == flows[index], "Handoff flow evidence mismatch")
        target = item.get("target")
        require(isinstance(target, dict), "Invalid handoff target")
        require(target.get("metadata", {}).get("provider_record", {}).get("raw") == provider, "Provider evidence lost in handoff")
        source = flows[index]["source"]
        expected_location = "path" if source["location"] == "file_relative_path" else source["location"]
        generated_write = guarded_write_target(target, item.get("operation"))
        key_matches = (target.get("key") == source["key"] or generated_write
                       and source["location"] == "values_key" and source["key"] is None)
        require(target.get("location") == expected_location and key_matches
                and target.get("occurrence") == 0, "Handoff input position mismatch")
        uri = target.get("uri")
        if uri is not None:
            validate_uri(uri, provider["authority"])
            require(uri in provider["uri_candidates"], "Candidate URI has no source evidence")
        if source["location"] != "file_relative_path" and source["index"] != "last":
            require(target.get("index") == source["index"], "Handoff input index mismatch")
        if source["index"] == "last":
            segments = urlsplit(uri).path.removeprefix("/").split("/") if uri and urlsplit(uri).path else []
            require(target.get("index") == (len(segments) - 1 if segments else None), "Handoff last path index mismatch")
        require(item.get("scanner") == ("sqli" if flows[index]["category"] == "sql" else "path_traversal"), "Handoff scanner/flow mismatch")
        require(target["metadata"].get("source", {}).get("apk_sha256") == metadata["apk_sha256"], "Target APK provenance mismatch")
        require(item.get("scanner") in ("sqli", "path_traversal") and item.get("operation") == flows[index]["operation"] and target.get("operation", item["operation"]) == item["operation"], "Invalid candidate operation")
        ready_statuses = ("ready_for_baseline_check", "ready_for_write_probe")
        require(item.get("status") in (*ready_statuses, "needs_baseline_or_review")
                and isinstance(item.get("reasons"), list)
                and all(isinstance(r, str) for r in item["reasons"]), "Invalid candidate status")
        require((item["status"] in ready_statuses) == (not item["reasons"]),
                "Candidate status contradicts reasons")
        require("selection_args" in target and (target["selection_args"] is None or isinstance(target["selection_args"], list) and all(isinstance(a, str) for a in target["selection_args"])), "Selection arguments lost or invalid")
        require(target.get("projection") is None or isinstance(target["projection"], list) and all(isinstance(p, str) for p in target["projection"]), "Invalid target projection")
        require(all(target.get(k) is None or isinstance(target[k], str) for k in ("where", "sort")), "Invalid target query text")
        require(isinstance(target.get("query_bundle", {}), dict), "Invalid target Bundle")
        limitations = legacy_limitations(target, item["operation"], item["scanner"])
        require(item.get("legacy_scanner_compatibility") == {"compatible": not limitations, "limitations": limitations}, "Target compatibility mismatch")
        require(set(limitations) <= set(item["reasons"]), "Missing compatibility reasons")
        states = item.get("query_option_states")
        require(isinstance(states, dict) and set(states) == set(QUERY_FIELDS)
                and all(s in ("provided", "observed", "generated", "unknown", "not_applicable")
                        for s in states.values()), "Query option knowledge states required")
        if item["scanner"] == "path_traversal": require(all(s == "not_applicable" for s in states.values()), "File candidate has query state")
        else: require("not_applicable" not in states.values(), "Query candidate has inapplicable state")
        if item["status"] in ready_statuses:
            require(target.get("uri") in provider["uri_candidates"], "Ready candidate requires observed concrete URI")
            require(item.get("legacy_scanner_compatibility", {}).get("compatible") is True and not target["selection_args"], "Unsupported legacy options marked ready")
        if generated_write:
            require(item["status"] == ("needs_baseline_or_review" if item["reasons"] else
                                        "ready_for_write_probe"),
                    "Generated write status mismatch")
            primary_flow = flows[index]
            require(primary_flow.get("category") == "sql"
                    and primary_flow.get("operation") == "update"
                    and primary_flow.get("handling") == "sql_expression_input"
                    and primary_flow.get("source", {}).get("location") == "values_key"
                    and primary_flow.get("sink", {}).get("role") == "column_names"
                    and not primary_flow.get("transformations"),
                    "Generated write flow evidence mismatch")
            require(item.get("route_association") in (
                "match_code_candidate", "unconstrained_entry"
            ), "Generated write route is not proven")
            guard_index = target["write_guard"]["selection_flow_index"]
            require(0 <= guard_index < len(flows), "Write guard flow index out of range")
            guard_flow = flows[guard_index]
            require(guard_flow.get("operation") == "update"
                    and guard_flow.get("source", {}).get("location") == "where"
                    and guard_flow.get("handling") == "sql_expression_input"
                    and guard_flow.get("sink", {}).get("role") == "selection"
                    and guard_flow.get("entry_point") == flows[index].get("entry_point")
                    and guard_flow.get("routing") == flows[index].get("routing")
                    and guard_flow.get("sink", {}).get("code_location")
                    == flows[index].get("sink", {}).get("code_location"),
                    "Write guard flow evidence mismatch")
            evidence = item.get("normal_request_evidence")
            require(isinstance(evidence, list) and any(
                request.get("operation") == "update" and request.get("uri") == target.get("uri")
                and request.get("write_options", {}).get("values_keys_complete") is True
                and request.get("write_options", {}).get("values", {}).get(target["key"])
                == target["values"][target["key"]]
                and request in provider.get("normal_requests", [])
                for request in evidence), "Write observation evidence mismatch")
            require(item.get("baseline_source") == "generated_no_match_guard"
                    and states.get("where") == "generated",
                    "Write guard provenance mismatch")
        else:
            require(item["status"] != "ready_for_write_probe", "Write status lacks generated guard")
    return report
