"""Consolidate scan, installation, and dynamic results without promoting static hints."""

import json
from collections import Counter
from pathlib import Path


def _read(path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


def _finding_result(confirmed, suspected, *, is_not_found):
    if confirmed or suspected:
        parts = [f"{label} {count}건" for label, count in (("확인", confirmed), ("의심", suspected)) if count]
        return {"finding_status": "confirmed" if confirmed else "suspected", "finding_summary": ", ".join(parts)}
    if is_not_found:
        return {"finding_status": "not_found_in_tested_scope", "finding_summary": "미발견"}
    return {"finding_status": "inconclusive", "finding_summary": "판단 불가"}


def _app_report(entry, folder, dynamic, *, install_attempted, exploit_attempted):
    install = _read(folder / "install_report.json") if install_attempted else {}
    activity = _read(folder / "activity-entry-report.json") if install_attempted else {}
    candidates = dynamic.get("candidates", [])
    counts = Counter(candidate.get("finding_status") for candidate in candidates
                     if candidate.get("execution_status") == "completed")
    is_not_found = (bool(candidates) and counts["not_found_in_tested_scope"] == len(candidates)
                    and dynamic.get("execution_status", "completed") == "completed")
    return {
        "package_name": entry.get("package_name", folder.name),
        "apk_sha256": entry.get("apk_sha256"),
        "scan_status": entry.get("status"),
        "static_findings": entry.get("static_findings", []),
        "install_status": install.get("install_status") if install_attempted else "not_requested",
        "install_error": install.get("error") if install_attempted else None,
        "activity_entry_status": activity.get("execution_status"),
        "activity_entries": activity.get("results", []),
        "dynamic_execution_status": (dynamic.get("execution_status", "stopped")
                                     if exploit_attempted else "not_requested"),
        "dynamic_candidates": candidates,
        "dynamic_confirmed_count": counts["confirmed"],
        "dynamic_suspected_count": counts["suspected"],
        **_finding_result(counts["confirmed"], counts["suspected"], is_not_found=is_not_found),
    }


def _summarize_apps(apps):
    confirmed = sum(app["dynamic_confirmed_count"] for app in apps)
    suspected = sum(app["dynamic_suspected_count"] for app in apps)
    is_not_found = bool(apps) and all(app["finding_status"] == "not_found_in_tested_scope" for app in apps)
    return {
        "apps": len(apps),
        "static_suspected": sum(len(app["static_findings"]) for app in apps),
        "dynamic_executed": sum(candidate.get("execution_status") == "completed"
                                for app in apps for candidate in app["dynamic_candidates"]),
        "dynamic_confirmed": confirmed,
        "dynamic_suspected": suspected,
        "apps_with_dynamic_suspected": sum(app["dynamic_suspected_count"] > 0 for app in apps),
        **_finding_result(confirmed, suspected, is_not_found=is_not_found),
    }


def build_pipeline_report(apks_dir, output_dir, *, install_attempted, exploit_attempted,
                          exploit_report_current=True):
    """Return a report based only on artifacts emitted by this pipeline run.

    A candidate counts as dynamically suspected when execution completed and
    the scanner recorded a suspected finding.
    """
    apks_dir, output_dir = Path(apks_dir), Path(output_dir)
    batch = _read(apks_dir / "batch-summary.json")
    exploit = (_read(output_dir / "exploit-summary.json")
               if exploit_attempted and exploit_report_current else {})
    by_source = {str(Path(app.get("source", "")).resolve()): app
                 for app in exploit.get("apps", []) if app.get("source")}
    apps = []
    for entry in batch.get("results", []):
        folder = Path(entry["directory"])
        dynamic = by_source.get(str((folder / "targets.json").resolve()), {})
        apps.append(_app_report(entry, folder, dynamic, install_attempted=install_attempted,
                                exploit_attempted=exploit_attempted))
    return {
        "document_type": "provex.pipeline_report",
        "schema_version": 2,
        "apps": apps,
        "summary": _summarize_apps(apps),
    }


def save_pipeline_report(apks_dir, output_dir, *, install_attempted, exploit_attempted,
                         exploit_report_current=True):
    report = build_pipeline_report(apks_dir, output_dir,
                                   install_attempted=install_attempted,
                                   exploit_attempted=exploit_attempted,
                                   exploit_report_current=exploit_report_current)
    destination = Path(output_dir) / "pipeline-summary.json"
    destination.write_text(json.dumps(report, ensure_ascii=False, indent=2,
                                      allow_nan=False) + "\n", encoding="utf-8")
    return report
