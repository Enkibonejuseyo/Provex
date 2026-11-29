"""Run bounded, app-free Activity entry observations after installation."""

import json
from pathlib import Path

from provex.cp_analysis.activity_entry_probe import manifest_from_apk, probe_activity_entries


def run_activity_followups(apks_dir, *, serial, adb_path):
    apks_dir = Path(apks_dir)
    batch = json.loads((apks_dir / "batch-summary.json").read_text(encoding="utf-8"))
    summary = {"document_type": "provex.activity_entry_summary", "schema_version": 1,
               "apps": [], "summary": {"completed": 0, "partial": 0, "not_requested": 0}}
    for entry in batch.get("results", []):
        folder = Path(entry["directory"])
        report = {"document_type": "provex.activity_entry_report", "schema_version": 1,
                  "package_name": entry.get("package_name", folder.name),
                  "source_apk_sha256": entry.get("apk_sha256"),
                  "execution_status": "not_requested", "vulnerability_verdict": "not_evaluated",
                  "results": []}
        try:
            metadata = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
            install = json.loads((folder / "install_report.json").read_text(encoding="utf-8"))
            if metadata.get("apk_sha256") != entry.get("apk_sha256"):
                report.update(execution_status="partial", reason="metadata_apk_mismatch")
            elif not any(item.get("component") for item in metadata.get("static_findings", [])):
                report["reason"] = "no_activity_static_finding"
            elif install.get("install_status") != "success":
                report.update(execution_status="partial", reason="package_not_installed")
            else:
                base = next((item for item in metadata.get("artifact", {}).get("files", [])
                             if item.get("kind") == "base"), None)
                if base is None:
                    report.update(execution_status="partial", reason="base_apk_unavailable")
                else:
                    manifest = manifest_from_apk(folder / base["name"],
                                                 expected_sha256=base["sha256"])
                    report = probe_activity_entries(metadata, manifest, serial=serial,
                                                    adb_path=adb_path)
        except Exception as error:
            report.update(execution_status="partial", reason="activity_probe_unavailable",
                          error=f"{type(error).__name__}: {error}")
        (folder / "activity-entry-report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
            encoding="utf-8")
        summary["apps"].append({"package_name": report["package_name"],
                                "execution_status": report["execution_status"],
                                "report": str(folder / "activity-entry-report.json")})
        summary["summary"][report["execution_status"]] += 1
    (apks_dir.parent / "activity-entry-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8")
    return summary
