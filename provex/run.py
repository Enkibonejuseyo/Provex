#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""provex — 전체 파이프라인 통합 실행 (그룹 없이 최상위 옵션으로 실행).

  collect → download → install → scan → exploit  (순차)

사전 검증(preflight)으로 환경을 먼저 확인하고, 치명적 문제가 있으면 '시작 직후'
멈춘다(Fail Fast). 통과하면 순차 실행하며, 각 단계는 해당 역할 cli 를 호출한다.
개별 항목 실패(특정 앱 지역제한/파싱실패)는 각 단계가 알아서 스킵하고 계속한다.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from datetime import datetime
from provex.common.cli_help import ArgumentParser
from provex.app_download import collector as col

from provex.common import paths
from provex.app_download import cli as app_cli
from provex.app_download import downloader as dl
from provex.cp_analysis import cli as scan_cli
from provex.exploit import cli as exploit_cli
from provex.exploit.runner import validate_targets_document
from provex.app_download import installer as inst_mod
from provex.pipeline_report import save_pipeline_report
from provex.activity_followup import run_activity_followups
from provex.exploit import unified_probe
from provex.exploit.helper_identity import installed_apk_matches


# ───────────── 사전 검증 헬퍼 ─────────────
def _adb_devices(adb_path, want_serial=None):
    """(기기목록, 실패사유). adb_path 는 이미 해결된 경로. want_serial 지정 시 그 기기 확인."""
    try:
        r = subprocess.run([adb_path, "devices"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=10)
    except Exception:
        return [], "adb_error"
    devices = [ln.split("\t")[0] for ln in r.stdout.splitlines()[1:]
               if "\tdevice" in ln]
    if want_serial:
        return ([want_serial], None) if want_serial in devices else ([], "serial_not_found")
    return devices, (None if devices else "no_device")


def _has_androguard():
    try:
        import androguard  # noqa: F401
        return True
    except Exception:
        return False


def preflight(args, adb_path):
    """단계별 전제조건 확인 → (치명 여부, 메시지 리스트)."""
    lines, fatal = [], False

    if not args.skip_download:
        if shutil.which("goopdl"):
            lines.append("  [OK] goopdl 발견 (download)")
        else:
            lines.append("  [!!] goopdl 없음 → download 불가  (pip install goopdl)")
            fatal = True

    if not args.skip_scan:
        if _has_androguard():
            lines.append("  [OK] androguard 발견 (scan)")
        else:
            lines.append('  [!!] androguard 없음 → scan 불가  (python -m pip install -e .)')
            fatal = True

    if not args.skip_install or not args.skip_exploit:
        if not adb_path:
            lines.append("  [!!] adb 없음 → install/exploit 불가  (Android SDK platform-tools)")
            fatal = True
        else:
            devices, reason = _adb_devices(adb_path, args.serial)
            if devices:
                tag = f"지정 기기 {args.serial}" if args.serial else "기기"
                lines.append(f"  [OK] adb {tag} 연결됨: {', '.join(devices)}  (adb: {adb_path})")
            elif reason == "serial_not_found":
                lines.append(f"  [!!] 지정한 기기 {args.serial!r} 가 연결 목록에 없음 → install/exploit 불가")
                lines.append("       --serial 확인, 기기 연결, 또는 --skip-install --skip-exploit")
                fatal = True
            else:
                lines.append("  [!!] adb 기기 연결 안 됨 → install/exploit 불가")
                lines.append("       기기 연결 후 재실행, 또는 --skip-install --skip-exploit 로 정적까지만")
                fatal = True

    if shutil.which("apksigner"):
        lines.append("  [OK] apksigner 발견 (서명검증)")
    else:
        lines.append("  [--] apksigner 없음 → 서명검증 건너뜀(해시는 기록). 치명 아님")

    try:
        paths.ensure()
        lines.append(f"  [OK] 출력 폴더 준비됨 ({paths.OUTPUT_DIR}/)")
    except OSError:
        lines.append(f"  [!!] 출력 폴더 생성 불가 ({paths.OUTPUT_DIR}/)")
        fatal = True

    return fatal, lines


# ───────────── 이전 결과 보관 ─────────────
def archive_apks(apks_dir):
    """기존 apks/ 를 apks.prev-<시각>/ 으로 옮긴다(삭제 안 함). 옮긴 경로 또는 None.

    apks/ 에는 APK뿐 아니라 scan/exploit 결과(targets.json, exploit-report.json 등)도
    들어 있으므로 지우지 않고 보관한다. 이번 실행은 빈 폴더에서 시작 →
    이번에 받은 앱만 install/scan/exploit 로 넘어간다.
    """
    if not os.path.lexists(apks_dir):
        return None
    if os.path.isdir(apks_dir) and not os.path.islink(apks_dir) and not os.listdir(apks_dir):
        return None                                  # 비어 있으면 옮길 필요 없음
    base = f"{apks_dir.rstrip(os.sep)}.prev-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    dest, n = base, 1
    while os.path.lexists(dest):                     # 같은 초에 두 번 실행한 경우
        dest, n = f"{base}-{n}", n + 1
    os.rename(apks_dir, dest)
    return dest


# ───────────── 단계 실행 ─────────────
def _stage(name, func, argv, *, is_final=False, continue_on_failure=False):
    """한 단계 실행. 0/None 이 아닌 종료코드나 예외면 False."""
    print(f"\n{'=' * 52}\n[{name}]  provex {name} {' '.join(argv)}\n{'=' * 52}")
    try:
        code = func(argv)
    except SystemExit as exc:
        code = exc.code
    except Exception as exc:
        print(f"[{name}] 예외: {type(exc).__name__}: {exc}")
        return False
    if code not in (None, 0):
        message = ("파이프라인 종료 — 검사 결과 확인" if is_final else
                   "일부 실패 — 설치된 앱의 검사를 계속합니다" if continue_on_failure else
                   "실패 → 파이프라인 중단")
        print(f"[{name}] {message}")
        return False
    return True


def _prepare_probes(apks_dir, package, adb_path, serial):
    """Install the fixed unified helper once for ready generic targets."""
    root = Path(apks_dir)
    target_files = ([root / package / "targets.json"] if package else
                    sorted(root.glob("*/targets.json")))
    documents = []
    try:
        for target_file in target_files:
            document = json.loads(target_file.read_text(encoding="utf-8"))
            validate_targets_document(document)
            documents.append(document)
    except (OSError, ValueError) as error:
        print(f"[probe] 대상 문서 읽기 실패: {error}")
        return False
    needed = any(
        candidate.get("status") in ("ready_for_baseline_check", "ready_for_write_probe")
        and (candidate.get("scanner") in ("unauthorized_query", "consumer_file_write", "intent_grant")
             or (candidate.get("scanner") == "sqli" and
                 candidate.get("target", {}).get("request_transport") == "android_probe_query"))
        for document in documents for candidate in document.get("targets", []))
    if not needed:
        return "not_needed"
    if not serial:
        devices, _ = _adb_devices(adb_path)
        serial = devices[0] if len(devices) == 1 else None
    if not serial:
        print("[probe] Provex Agent 설치 대상 기기를 지정해야 합니다")
        return False
    apk = unified_probe.DEFAULT_HELPER_APK
    if not apk.is_file():
        print(f"[probe] Provex Agent APK가 없습니다: {apk}")
        return False
    if hashlib.sha256(apk.read_bytes()).hexdigest() != unified_probe.EXPECTED_HELPER_SHA256:
        print("[probe] Provex Agent APK 해시가 일치하지 않습니다")
        return False
    if installed_apk_matches(adb_path, serial, unified_probe.HELPER_PACKAGE,
                             unified_probe.EXPECTED_HELPER_SHA256):
        print("[probe] 동일한 Provex Agent가 이미 설치돼 있습니다")
        return "already_installed"
    command = [adb_path, "-s", serial, "install", "-r", str(apk)]
    try:
        installed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=90, check=False)
        if installed.returncode and "INSTALL_FAILED_UPDATE_INCOMPATIBLE" in (
                (installed.stdout or "") + (installed.stderr or "")):
            removed = subprocess.run([adb_path, "-s", serial, "uninstall",
                                      unified_probe.HELPER_PACKAGE], capture_output=True,
                                     text=True, timeout=30, check=False)
            if removed.returncode == 0:
                installed = subprocess.run(command, capture_output=True, text=True,
                                           timeout=90, check=False)
        if installed.returncode:
            print(f"[probe] Provex Agent 설치 실패: {(installed.stderr or installed.stdout)[-500:]}")
            return False
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"[probe] Provex Agent 준비 실패: {error}")
        return False
    print("[probe] Provex Agent 설치 완료")
    return "installed"


def _release_prepared_probe(adb_path, serial):
    """Release the generic scanner's Agent before case-specific follow-ups."""
    if not serial:
        devices, _ = _adb_devices(adb_path)
        serial = devices[0] if len(devices) == 1 else None
    if not serial:
        print("[probe] Provex Agent 정리 대상 기기를 확인할 수 없습니다")
        return False
    try:
        removed = subprocess.run([adb_path, "-s", serial, "uninstall",
                                  unified_probe.HELPER_PACKAGE], capture_output=True,
                                 text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"[probe] Provex Agent 정리 실패: {error}")
        return False
    if removed.returncode or "Success" not in (removed.stdout or ""):
        print(f"[probe] Provex Agent 정리 실패: {(removed.stderr or removed.stdout)[-500:]}")
        return False
    print("[probe] 일반 검사 종료 후 Provex Agent 정리 완료")
    return True

def main(argv=None):
    p = ArgumentParser(
        prog="provex", description="전체 파이프라인 통합 실행 (수집→다운→설치→정적→동적)")
    # collect
    app_source = p.add_mutually_exclusive_group()
    app_source.add_argument("-s", "--source", choices=["bb", "ps"], default="ps",
                   help="수집 소스 (기본 ps)")
    app_source.add_argument("-p", "--package", type=dl.validate_package,
                            help="앱 패키지 하나를 다운로드부터 동적 검사까지 실행")
    p.add_argument("-c", "--count", type=int, default=50,
                   help="[ps] 카테고리별 수집 개수 (기본 50)")
    p.add_argument("-C", "--country", default="KR", help="[ps] 국가 (기본 KR)")
    p.add_argument("--category", nargs="+", metavar="CAT", type=str.upper,
                   choices=col.PS_ALL_CATEGORIES, help="[ps] 수집할 카테고리 (여러 개 가능, 대소문자 무관, 생략 시 기본 소수)")
    # 워커
    p.add_argument("--dl-workers", type=int, default=2, help="다운로드 워커 수 (기본 2)")
    p.add_argument("--scan-workers", type=int, default=2, help="정적분석 워커 수 (기본 2)")
    # 기기
    p.add_argument("--serial", default=None, help="대상 기기 시리얼")
    p.add_argument("--adb", default=None, help="adb 실행 경로 (기본: 자동 탐색)")
    # skip
    p.add_argument("--skip-collect", action="store_true", help="수집 건너뜀")
    p.add_argument("--skip-download", action="store_true", help="다운로드 건너뜀")
    p.add_argument("--skip-install", action="store_true", help="설치 건너뜀")
    p.add_argument("--skip-scan", action="store_true", help="정적분석 건너뜀")
    p.add_argument("--skip-exploit", action="store_true", help="동적분석 건너뜀")
    p.add_argument("-y", "--yes", action="store_true", help="사전검증 경고 무시하고 진행")
    args = p.parse_args(argv)
    if args.package and any((args.skip_collect, args.skip_download, args.skip_install,
                             args.skip_scan, args.skip_exploit)):
        p.error("--package는 --skip-* 옵션과 함께 사용할 수 없습니다")
    for name in ("count", "dl_workers", "scan_workers"):
        if getattr(args, name) < 1:
            p.error(f"--{name.replace('_', '-')} must be a positive integer")

    # adb 경로 한 번 해결(자동탐색) → 모든 단계가 동일 adb 사용 (통일)
    adb_path = args.adb or inst_mod.find_adb()

    # ── 사전 검증 ──
    print("[preflight] 환경 점검...")
    fatal, lines = preflight(args, adb_path)
    for ln in lines:
        print(ln)
    if fatal and not args.yes:
        print("\n사전 검증 실패 — 위 [!!] 문제를 해결하거나 --skip-* 로 해당 단계를 건너뛰세요.")
        print("(경고를 무시하고 진행하려면 -y)")
        return 2
    if args.package and not args.serial:
        devices, _ = _adb_devices(adb_path)
        if len(devices) != 1:
            print("[preflight] --package 실행에는 기기 한 대 또는 --serial 지정이 필요합니다")
            return 2
        args.serial = devices[0]

    apks_dir = paths.out("apks")

    # ── 순차 실행 ──
    if not args.skip_collect and not args.package:
        cargv = ["collect", "-s", args.source]
        if args.source == "ps":
            cargv += ["-c", str(args.count), "-C", args.country]
            if args.category:
                cargv += ["--category", *args.category]
        if not _stage("collect", app_cli.main, cargv):
            return 1

    if not args.skip_download:
        try:
            archived = archive_apks(apks_dir)
        except OSError as exc:
            print(f"[download] 기존 {apks_dir} 보관 실패: {type(exc).__name__}: {exc} → 파이프라인 중단")
            return 1
        if archived:
            print(f"\n[download] 이전 결과 보관: {apks_dir} → {archived}")
        download = ["download", "-w", str(args.dl_workers)]
        if args.package:
            download += ["--package", args.package]
        if not _stage("download", app_cli.main, download):
            return 1

    install_ok = True
    if not args.skip_install:
        iargv = ["install"] + (["-s", args.serial] if args.serial else []) \
                          + (["--adb", adb_path] if adb_path else [])
        install_ok = _stage("install", app_cli.main, iargv, continue_on_failure=True)

    if not args.skip_scan:
        if not _stage("scan", scan_cli.main, ["batch", apks_dir, "-w", str(args.scan_workers)]):
            return 1

    if not args.skip_install and not args.skip_scan:
        # Observe exported Activity entry after installation. This is an
        # independent reachability observation, never an exploit verdict.
        devices, _ = _adb_devices(adb_path, args.serial)
        probe_serial = args.serial or (devices[0] if len(devices) == 1 else None)
        if probe_serial:
            try:
                activity = run_activity_followups(apks_dir, serial=probe_serial,
                                                  adb_path=adb_path)
                print(f"[activity-entry] 진입 관찰 완료 "
                      f"{activity['summary']['completed']}건; "
                      f"결과: {paths.out('activity-entry-summary.json')}")
            except Exception as exc:
                print(f"[activity-entry] 진입 관찰 실패: {type(exc).__name__}: {exc}")

    exploit_report_path = os.path.join(paths.OUTPUT_DIR, "exploit-summary.json")
    try:
        previous_exploit_mtime = os.stat(exploit_report_path).st_mtime_ns
    except OSError:
        previous_exploit_mtime = None
    exploit_ok = True
    if not args.skip_exploit:
        probe_state = _prepare_probes(apks_dir, args.package, adb_path, args.serial)
        if not probe_state:
            return 1
        eargv = ["--targets", apks_dir] + (["--serial", args.serial] if args.serial else []) \
                                   + (["--adb", adb_path] if adb_path else [])
        def _exploit(argv):
            options = {"suppress_json_summary": True}
            if probe_state == "installed":
                options["before_followups"] = lambda: _release_prepared_probe(adb_path, args.serial)
            return exploit_cli.main(argv, **options)

        exploit_ok = _stage("exploit", _exploit, eargv, is_final=True)

    try:
        current_exploit_mtime = os.stat(exploit_report_path).st_mtime_ns
    except OSError:
        current_exploit_mtime = None
    exploit_report_current = (not args.skip_exploit and current_exploit_mtime is not None
                              and current_exploit_mtime != previous_exploit_mtime)
    pipeline = save_pipeline_report(
        apks_dir, paths.OUTPUT_DIR, install_attempted=not args.skip_install,
        exploit_attempted=not args.skip_exploit,
        exploit_report_current=exploit_report_current)
    finding_summary = pipeline["summary"]["finding_summary"]
    dynamic_executed = pipeline["summary"]["dynamic_executed"]

    if not install_ok or not exploit_ok:
        print(f"\n파이프라인 부분 완료 — {finding_summary} "
              f"(실행 {dynamic_executed}건); "
              f"결과물은 {paths.OUTPUT_DIR}/ 에 있습니다.")
        return 1

    print(f"\n{'=' * 52}\n파이프라인 완료 — {finding_summary} "
          f"(실행 {dynamic_executed}건); "
          f"결과물은 {paths.OUTPUT_DIR}/ 에 있습니다.\n{'=' * 52}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
