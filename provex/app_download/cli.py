#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""앱 수집·검증·다운로드·설치·제거 CLI.

    provex app download -w 2
    provex app download -w 3 -f output/packages.txt

병렬 실행은 provex.common.multithread.run_parallel이 담당한다.
"""

import os
import math
import sys

from provex.common.cli_help import ArgumentParser
from provex.common import multithread as mt
from provex.common import paths
from provex.app_download import downloader as dl
from provex.app_download import verifier as pv
from provex.app_download import installer as inst
from provex.app_download import uninstaller as uninst
from provex.app_download import collector as col

# ===================== verify 서브커맨드 =====================
def cmd_verify(args):
    report = pv.run_verify(
        input_path=args.input, out_path=args.out,
        workers=args.workers, stagger=args.stagger,
        is_prune=not args.no_prune,
    )
    # 미확인 후보는 입력 파일에 남아 다음에 재검증되므로 정상 종료로 본다.
    return 0

# ===================== download 서브커맨드 =====================
def cmd_download(args):
    goopdl = dl.find_goopdl()
    apksigner = dl.find_apksigner() if dl.IS_VERIFY_SIGNATURE else None
    print(f"apksigner: {apksigner or '못 찾음 → 서명검증 건너뜀(해시는 기록)'}")

    pkgs = [args.package] if args.package else dl.load_packages(args.file or dl.PACKAGE_LIST_FILE)
    os.makedirs(dl.OUTPUT_ROOT, exist_ok=True)

    was_verbose = dl.VERBOSE
    print(f"워커 {args.workers}개로 {len(pkgs)}개 다운로드 "
          f"(stagger {args.stagger}s)\n")

    def task(pkg):
        try:
            return dl.process_one(pkg, goopdl, apksigner)
        except Exception as error:
            return dl.failed_result(pkg, error)

    def on_result(done, total, pkg, row):
        row = dl.normalize_result(pkg, row)
        print(f"[{done}/{total}] {pkg} => {row.get('status','?')} "
              f"| {row.get('install_type') or '-'} | 서명 {row.get('sig_verified') or '-'}")
        if row.get("status") in ("failed", "not_found", "unavailable", "incompatible"):
            detail = row.get("error") or ""
            print(f"       ↳ 사유: {dl.reason_text(row.get('status'))}"
                  + (f" — {detail}" if detail else ""))
            if row.get("log_path"):
                print(f"       ↳ 로그: {row['log_path']}")

    dl.VERBOSE = False
    try:
        rows = mt.run_parallel(pkgs, task, workers=args.workers,
                               stagger=args.stagger, mode="thread", on_result=on_result)
    finally:
        dl.VERBOSE = was_verbose

    rows = [dl.normalize_result(row.get("item", "unknown") if isinstance(row, dict) else "unknown", row)
            for row in rows]
    dl.write_results_csv(rows)
    counts = dl.summarize(rows)
    received = counts.get("tier1", 0) + counts.get("tier2", 0)
    print(f"\n완료: 성공 {received} / 없음 {counts.get('not_found', 0)} "
          f"/ 지역제한 {counts.get('unavailable', 0)} "
          f"/ 비호환 {counts.get('incompatible', 0)} "
          f"/ 실패 {counts.get('failed', 0)} / 전체 {len(rows)}. 요약 {dl.RESULTS_CSV}")
    if any(row.get("has_cleanup_failure") for row in rows):
        print("[오류] 실패한 다운로드 파일을 정리하지 못해 다음 단계를 중단합니다.", file=sys.stderr)
        return 1
    # 앱별 스킵/실패는 CSV에 기록하고 넘어간다. 1개라도 받았으면 다음 단계 진행.
    return 0 if received else 1

# ===================== collect 서브커맨드 =====================
def cmd_collect(args):
    if args.list_categories:
        print("선택 가능한 카테고리:")
        for cat in col.PS_ALL_CATEGORIES:
            print(f"  {cat.lower()}")
        return 0
    if not args.source:
        print("[오류] -s/--source 는 필수입니다 (bb 또는 ps)", file=sys.stderr)
        return 2
    col.run_collect(source=args.source, out_path=args.out, platforms=args.platforms,
                    count=args.count, country=args.country,
                    categories=args.category,
                    is_verify=args.verify, throttle=args.throttle)

# ===================== install 서브커맨드 (순차: adb는 동시설치 위험) =====================
def cmd_install(args):
    result = inst.run_install(serial_override=args.serial, adb_path=args.adb)
    # 버전/ABI 비호환 등 스킵은 정상. 실패가 0이면 계속 진행.
    return 0 if result["total"] and not result["failed"] else 1

# ===================== uninstall 서브커맨드 (순차) =====================
def cmd_uninstall(args):
    targets = uninst.resolve_targets(args.packages, args.file)
    result = uninst.run_uninstall(targets, is_yes=args.yes, serial_override=args.serial, adb_path=args.adb)
    return 0 if result["total"] and not result["failed"] else 1

# ===================== 파서 구성 =====================
def build_parser():
    p = ArgumentParser(
        prog="provex app", description="앱 수집·다운로드·설치·제거")
    sub = p.add_subparsers(dest="command", required=True)

    # --- verify ---
    v = sub.add_parser(
        "verify", help="unparsed 후보를 Play 존재 검증해 packages.txt에 합류")
    v.add_argument("-w", "-t", "--workers", type=int, default=2,
                   help="동시 워커 수 (기본 2, verify는 429 민감 — 작게)")
    v.add_argument("-i", "--input", default=paths.out("unparsed.txt"), help="후보 파일")
    v.add_argument("-o", "--out", default=paths.out("packages.txt"), help="합류 대상")
    v.add_argument("--stagger", type=float, default=1.0,
                   help="각 작업 시작 시차(초), 429 완화")
    v.add_argument("--no-prune", action="store_true",
                   help="통과분을 입력에서 지우지 않음")
    v.set_defaults(func=cmd_verify)

    # --- download ---
    d = sub.add_parser("download", help="packages.txt의 앱들을 병렬 다운로드")
    d.add_argument("-w", "-t", "--workers", type=int, default=2,
                   help="동시 워커 수 (기본 2, 작게 권장 — 429 위험)")
    package_source = d.add_mutually_exclusive_group()
    package_source.add_argument("-f", "--file",
                   help=f"패키지 목록 파일 (기본 {dl.PACKAGE_LIST_FILE})")
    package_source.add_argument("--package", type=dl.validate_package,
                                help="앱 패키지 하나를 직접 다운로드")
    d.add_argument("--stagger", type=float, default=1.0,
                   help="각 작업 시작 시차(초), 429 완화 (기본 1)")
    d.set_defaults(func=cmd_download)

    # --- collect ---
    c = sub.add_parser("collect", help="패키지 수집 (bb=버그바운티 / ps=PlayStore-CP카테고리)")
    c.add_argument("-s", "--source", choices=["bb", "ps"],
                   help="수집 소스 (필수, --list-categories 쓸 땐 생략 가능)")
    c.add_argument("-o", "--out", default=paths.out("packages.txt"), help="출력 파일")
    c.add_argument("-p", "--platforms", nargs="+", default=list(col.PLATFORMS),
                   choices=list(col.PLATFORMS), help="[bb] 플랫폼 (기본 전부)")
    c.add_argument("-c", "--count", type=int, default=col.DEFAULT_COUNT,
                   help="[ps] 카테고리별 개수 (기본 100)")
    c.add_argument("-C", "--country", default=col.DEFAULT_COUNTRY, help="[ps] 국가 (기본 KR)")
    c.add_argument("--category", nargs="+", metavar="CAT", type=str.upper,
                   choices=col.PS_ALL_CATEGORIES,
                   help="[ps] 수집할 카테고리 (여러 개 가능, 대소문자 무관, 생략 시 기본 소수)")
    c.add_argument("--list-categories", action="store_true",
                   help="[ps] 선택 가능한 카테고리를 출력하고 종료")
    c.add_argument("--verify", action="store_true", help="[bb] 수집 후 존재검증")
    c.add_argument("--throttle", type=float, default=2.0, help="[bb --verify] 시작 시차(초)")
    c.set_defaults(func=cmd_collect)

    # --- install (순차) ---
    i = sub.add_parser("install", help="apks/ 의 앱들을 기기에 설치")
    i.add_argument("-s", "--serial", default=None, help="대상 기기 시리얼 (여러 대일 때)")
    i.add_argument("--adb", default=None, help="adb 실행 경로 (기본: 자동 탐색)")
    i.set_defaults(func=cmd_install)

    # --- uninstall (순차) ---
    u = sub.add_parser("uninstall", help="설치된 앱 제거")
    u.add_argument("packages", nargs="*", help="제거할 패키지명 직접 지정")
    u.add_argument("-f", "--file", help="패키지 목록 파일")
    u.add_argument("-y", "--yes", action="store_true", help="확인 없이 바로 제거")
    u.add_argument("-s", "--serial", default=None, help="대상 기기 시리얼 (여러 대일 때)")
    u.add_argument("--adb", default=None, help="adb 실행 경로 (기본: 자동 탐색)")
    u.set_defaults(func=cmd_uninstall)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if hasattr(args, "workers") and args.workers < 1:
        parser.error("workers must be a positive integer")
    if hasattr(args, "count") and args.count < 1:
        parser.error("count must be a positive integer")
    for name in ("stagger", "throttle"):
        value = getattr(args, name, 0)
        if not math.isfinite(value) or value < 0:
            parser.error(f"{name} must be finite and non-negative")
    try:
        result = args.func(args)
        return 0 if result is None else result
    except (col.CollectionError, col.CollectionWriteError, pv.VerificationError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Operation failed: {type(error).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
