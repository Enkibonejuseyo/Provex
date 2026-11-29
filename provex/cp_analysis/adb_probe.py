"""Read-only URI probes under Android shell UID 2000; no vulnerability verdicts."""
import base64
from collections import Counter
import math
import re
import shlex
import subprocess
import threading
import time
from datetime import datetime, timezone

from .contract import require, validate_metadata


def _run_command(argv, timeout, max_output):
    """Bound both time and captured bytes, including binary file responses."""
    started = time.monotonic()
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    limited = threading.Event()

    def consume(stream, name):
        try:
            while chunk := stream.read(4096):
                remaining = max_output - len(buffers[name])
                buffers[name].extend(chunk[:remaining])
                if len(chunk) > remaining:
                    limited.set()
                    process.kill()
                    break
        finally:
            stream.close()

    threads = [threading.Thread(target=consume, args=(getattr(process, name), name), daemon=True)
               for name in buffers]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        process.wait()
    for thread in threads:
        thread.join()
    return {"stdout": bytes(buffers["stdout"]), "stderr": bytes(buffers["stderr"]),
            "returncode": process.returncode, "timed_out": timed_out,
            "output_limited": limited.is_set(), "elapsed_ms": round((time.monotonic() - started) * 1000)}


def _text(result, stream="stdout"):
    return result[stream].decode("utf-8", errors="replace")


def _checked(result, label):
    if result["timed_out"] or result["output_limited"] or result["returncode"] != 0:
        raise RuntimeError(f"{label} failed: {_text(result, 'stderr') or _text(result)}")
    return _text(result)


def _status(result, operation):
    """Do not infer success from exit code alone: content catches exceptions."""
    stdout, stderr = _text(result), _text(result, "stderr")
    # Query values and binary file bytes are untrusted data, not diagnostics.
    diagnostics = stderr
    if "PROVEX_UID_NOT_SHELL" in stderr:
        return "caller_changed"
    if result["timed_out"]:
        return "timeout"
    if result["output_limited"]:
        return "output_limit"
    if re.search(r"(?m)^(?:Caused by:\s*)?(?:java\.lang\.)?SecurityException(?::|$)", diagnostics) or "Permission Denial" in diagnostics:
        return "permission_denied"
    if "Could not find provider" in diagnostics or "No content provider" in diagnostics:
        return "provider_not_found"
    if "UnsupportedOperationException" in diagnostics:
        return "unsupported"
    if "FileNotFoundException" in diagnostics:
        return "file_not_found"
    if ("Error while accessing provider" in diagnostics or
            re.search(r"(?:[\w.]+(?:Exception|Error)):", diagnostics) or result["returncode"] != 0):
        return "error"
    if operation == "query":
        if re.search(r"(?m)^Row: \d+ ", stdout):
            return "query_succeeded"
        if stdout.strip() == "No result found.":
            # AOSP prints this for BOTH a null cursor and an empty cursor.
            return "no_result"
        return "unknown"
    if stderr.strip():
        return "unknown"
    return "read_succeeded"


def probe_access(metadata, *, serial=None, adb_path="adb", user_id=0,
                 operations=("query", "read"), timeout=10.0, max_output=65536,
                 requests=None):
    """Probe collected URI candidates on an installed app using shell UID only.

    Returns a separate JSON report. Never installs apps, changes permissions,
    writes provider data, invokes root, or modifies the supplied metadata.
    """
    validate_metadata(metadata)
    require(not isinstance(operations, str) and isinstance(operations, (tuple, list)) and
            bool(operations) and all(op in ("query", "read") for op in operations), "Invalid operations")
    require(type(user_id) is int and user_id >= 0, "user_id must be a non-negative integer")
    require(type(timeout) in (int, float) and math.isfinite(timeout) and timeout > 0, "Invalid timeout")
    require(type(max_output) is int and max_output > 0, "Invalid output limit")
    require(requests is None or isinstance(requests, list), "requests must be an array")
    available = {(provider["authority"], uri) for provider in metadata["providers"]
                 for uri in provider["uri_candidates"]}
    if requests is not None:
        selected = set()
        for item in requests:
            require(isinstance(item, dict) and set(item) == {"authority", "uri", "operation"},
                    "Invalid selected Provider request")
            require(all(isinstance(item[key], str) for key in ("authority", "uri", "operation")),
                    "Invalid selected Provider request")
            key = (item["authority"], item["uri"], item["operation"])
            require(item["operation"] in operations and key[:2] in available and key not in selected,
                    "Selected request lacks APK URI evidence or is duplicated")
            selected.add(key)
    else:
        selected = None
    package = metadata["package_name"]
    require(re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+", package), "Invalid Android package name")
    require(serial is None or isinstance(serial, str) and bool(serial.strip()), "Invalid device serial")

    def run(args):
        return _run_command([str(adb_path), *args], timeout, max_output)

    devices = _checked(run(["devices"]), "ADB device listing")
    states = {}
    for line in devices.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] in ("device", "offline", "unauthorized", "recovery", "sideload"):
            states[parts[0]] = parts[1]
    if serial is None:
        ready = [name for name, state in states.items() if state == "device"]
        if not ready:
            raise RuntimeError("No authorized ADB device connected")
        if len(ready) != 1:
            raise RuntimeError("Multiple ADB devices connected; specify serial")
        serial = ready[0]
    if states.get(serial) != "device":
        raise RuntimeError(f"ADB device is not ready: {serial} ({states.get(serial, 'not found')})")

    def shell(tokens):
        return run(["-s", serial, "shell", "-T", shlex.join(tokens)])

    identity = _checked(shell(["id"]), "Shell identity").strip()
    uid = re.search(r"\buid=(\d+)", identity)
    if not uid or int(uid[1]) != 2000:
        raise RuntimeError(f"Shell UID 2000 required; refusing provider requests: {identity}")
    installed = _checked(shell(["cmd", "package", "list", "packages", "--show-versioncode",
                                "--user", str(user_id), package]), "Installed package lookup")
    versions = re.findall(r"(?m)^package:" + re.escape(package) + r"\s+versionCode:(\d+)\s*$", installed)
    if len(versions) != 1:
        raise RuntimeError(f"Installed package/version not found for user {user_id}: {package}")
    if int(versions[0]) != metadata["version_code"]:
        raise RuntimeError("Installed package version does not match collected APK")

    paths_output = _checked(shell(["pm", "path", "--user", str(user_id), package]), "Installed APK paths")
    paths = [line.removeprefix("package:").strip() for line in paths_output.splitlines() if line.startswith("package:")]
    if not paths or any(not path.startswith("/") or not path.endswith(".apk") for path in paths):
        raise RuntimeError("Installed APK paths could not be verified")
    hashed = _checked(shell(["sha256sum", *paths]), "Installed APK hashes")
    installed_hashes = {}
    for line in hashed.splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(/.+)", line.strip())
        if match:
            installed_hashes[match[2]] = match[1].lower()
    if set(installed_hashes) != set(paths):
        raise RuntimeError("Could not hash every installed APK")
    source_files = metadata["artifact"]["files"]
    if any(file["analysis_status"] != "analyzed" for file in source_files):
        raise RuntimeError("Every supplied APK must be analyzed before verifying installed APK identity")
    expected = Counter(file["sha256"] for file in source_files)
    if Counter(installed_hashes.values()) != expected:
        raise RuntimeError("Installed APK SHA-256 set does not match collected APKs (including splits)")

    report = {"document_type": "provex.access_report", "schema_version": 1,
              "started_at": datetime.now(timezone.utc).isoformat(),
              "package_name": package, "version_code": metadata["version_code"],
              "source_apk_sha256": metadata["apk_sha256"],
              "source_collection_status": metadata["collection_status"],
              "device": {"serial": serial, "user_id": user_id, "caller_uid": 2000,
                         "identity": identity, "installed_version_code": int(versions[0]),
                         "artifact_match": "apk_sha256_matched", "installed_apk_sha256": installed_hashes},
              "scope": "adb_shell_access_only", "results": [], "report_status": "complete"}
    for provider in metadata["providers"]:
        for uri in provider["uri_candidates"]:
            for operation in dict.fromkeys(operations):
                if selected is not None and (provider["authority"], uri, operation) not in selected:
                    continue
                # Check identity in the SAME shell that executes each request.
                command = ('if [ "$(id -u)" != 2000 ]; then '
                           'echo PROVEX_UID_NOT_SHELL >&2; exit 77; fi; exec ' +
                           shlex.join(["content", operation, "--user", str(user_id), "--uri", uri]))
                argv = ["-s", serial, "shell", "-T", command]
                result = run(argv)
                status = _status(result, operation)
                report["results"].append({
                    "authority": provider["authority"], "uri": uri, "operation": operation,
                    "status": status, "returncode": result["returncode"],
                    "elapsed_ms": result["elapsed_ms"], "timed_out": result["timed_out"],
                    "output_limited": result["output_limited"],
                    "stdout_base64": base64.b64encode(result["stdout"]).decode("ascii"),
                    "stderr_base64": base64.b64encode(result["stderr"]).decode("ascii"),
                    "stdout_text": _text(result) if operation == "query" else None,
                    "stderr_text": _text(result, "stderr"),
                    "command": [str(adb_path), *argv],
                })
                if status == "caller_changed":
                    report["report_status"] = "interrupted"
                    break
            if report["report_status"] == "interrupted":
                break
        if report["report_status"] == "interrupted":
            break
    report["summary"] = {"attempted_count": len(report["results"]),
                         "status_counts": dict(Counter(r["status"] for r in report["results"]))}
    return report
