"""Continue a reviewed app list without repeating a recorded device attempt."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from provex.common.cli_help import ArgumentParser
from provex.exploit.runner import PACKAGE_NAME


def _plan(root: Path, manifest_path: Path):
    document = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (document.get("schema_version") != 1 or
            not isinstance(document.get("apps"), list) or
            not isinstance(document.get("cutoff_package"), str)):
        raise ValueError("continue_manifest_invalid")
    pending, excluded, seen = [], [], set()
    for entry in document["apps"]:
        package = entry.get("package_name") if isinstance(entry, dict) else None
        if (not isinstance(package, str) or PACKAGE_NAME.fullmatch(package) is None or
                package in seen or package <= document["cutoff_package"]):
            raise ValueError("continue_package_invalid")
        seen.add(package)
        targets = root / "apks" / package / "targets.json"
        if (not targets.is_file() or targets.is_symlink() or
                hashlib.sha256(targets.read_bytes()).hexdigest() != entry.get("targets_sha256")):
            raise ValueError("continue_target_changed:" + package)
        if (targets.parent / "exploit-report.json").exists():
            excluded.append((package, "report_exists"))
        elif (root / "continue-started" / (package + ".json")).exists():
            excluded.append((package, "already_started"))
        elif (root / "resume-started" / (package + ".started.json")).exists():
            excluded.append((package, "earlier_resume_started"))
        elif (root / "captures" / package).exists():
            excluded.append((package, "prior_capture_exists"))
        else:
            pending.append((package, targets, entry["targets_sha256"]))
    return document, pending, excluded


def _device(adb_path: str, serial: str | None):
    if serial is not None:
        result = subprocess.run([adb_path, "-s", serial, "get-state"], capture_output=True,
                                text=True, timeout=10, check=False)
        if result.returncode or result.stdout.strip() != "device":
            raise ValueError("adb_device_unavailable")
        return serial
    result = subprocess.run([adb_path, "devices"], capture_output=True,
                            text=True, timeout=10, check=False)
    devices = [line.split()[0] for line in result.stdout.splitlines()[1:]
               if len(line.split()) >= 2 and line.split()[1] == "device"]
    if result.returncode or len(devices) != 1:
        raise ValueError("one_ready_adb_device_required")
    return devices[0]


def _installed(adb_path: str, serial: str, package: str):
    result = subprocess.run([adb_path, "-s", serial, "shell", "pm", "path", package],
                            capture_output=True, text=True, timeout=15, check=False)
    if result.returncode:
        raise ValueError("package_check_failed:" + package)
    return any(line.startswith("package:") for line in result.stdout.splitlines())


def _prepare_agents(root: Path, adb_path: str, serial: str):
    from provex.run import _prepare_probes

    return bool(_prepare_probes(str(root / "apks"), None, adb_path, serial))


def main(argv=None):
    parser = ArgumentParser(prog="provex continue", description="검토된 앱 목록의 미시도 앱만 검사")
    parser.add_argument("--root", type=Path, default=Path("output"), help="결과 디렉터리 (기본 output)")
    parser.add_argument("--manifest", type=Path, default=None,
                        help="재개할 앱 목록 JSON (기본 ROOT/resume-after-inshot.json)")
    parser.add_argument("--serial", default=None, help="사용할 Android 기기의 시리얼")
    parser.add_argument("--dry-run", action="store_true", help="검사를 실행하지 않고 대기·제외된 앱 수만 표시")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    manifest = args.manifest or root / "resume-after-inshot.json"
    try:
        document, pending, excluded = _plan(root, manifest)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
        print(f"[continue] 계획을 읽지 못했습니다: {error}", file=sys.stderr)
        return 2
    print(f"[continue] 대기 {len(pending)}개 · 이미 시도/완료 {len(excluded)}개")
    print(f"[continue] 경계: {document['cutoff_package']} 이후 · 과거 무캡처 요청은 확인 불가")
    if args.dry_run or not pending:
        return 0
    adb_path = shutil.which("adb")
    if adb_path is None:
        print("[continue] adb를 찾지 못했습니다", file=sys.stderr)
        return 2
    try:
        serial = _device(adb_path, args.serial)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"[continue] 기기를 확인하지 못했습니다: {error}", file=sys.stderr)
        return 2
    if not _prepare_agents(root, adb_path, serial):
        print("[continue] 검사 Agent를 준비하지 못했습니다 · 기기 요청 없음", file=sys.stderr)
        return 1
    markers = root / "continue-started"
    summaries = root / "continue-summaries"
    markers.mkdir(exist_ok=True)
    summaries.mkdir(exist_ok=True)
    failed = 0
    for package, targets, digest in pending:
        try:
            _device(adb_path, serial)
            if not _installed(adb_path, serial, package):
                print(f"[continue] 미설치: {package} · 기기 요청 없음", flush=True)
                continue
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            print(f"[continue] 기기 상태 확인 실패: {error}", file=sys.stderr)
            return 1
        marker = markers / (package + ".json")
        try:
            descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            print(f"[continue] 이미 시작됨: {package}", flush=True)
            continue
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump({"package_name": package, "targets_sha256": digest,
                       "started_at": datetime.now(timezone.utc).isoformat()}, stream)
            stream.write("\n")
        command = [sys.executable, "-m", "provex.cli", "exploit", "--targets", str(targets),
                   "--serial", serial, "--output", str(summaries / (package + ".json"))]
        print(f"[continue] 검사 시작: {package}", flush=True)
        result = subprocess.run(command, cwd=root.parent, check=False)
        print(f"[continue] 검사 종료: {package} · 코드 {result.returncode}", flush=True)
        failed += result.returncode != 0
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
