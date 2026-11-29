#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
APK 제거기 (adb uninstall 래퍼) — 설치기의 짝

하는 일:
  - 대상 패키지들을 기기/에뮬레이터에서 제거 (adb uninstall)
  - 대상 선정: (A) apks/ 폴더의 패키지명들, 또는 (B) packages.txt 목록
  - 기기 여러 대면 번호로 선택
  - 실제 설치돼 있는지 먼저 확인 → 없으면 'not_installed'로 스킵
  - 제거 상태/오류 + 기기 식별자 캡처 → uninstall_results.csv

사용법:
  python -m provex.app_download.uninstaller                 # apks/ 폴더의 패키지들을 제거
  python -m provex.app_download.uninstaller -f packages.txt # 목록 파일 기준
  python -m provex.app_download.uninstaller com.whatsapp com.discord   # 직접 지정
"""

import argparse
import csv
import os
import re
import sys
from datetime import datetime

from provex.app_download.android_sdk import find_adb, run_adb
from provex.common import paths

# ===================== 설정 =====================
APKS_ROOT      = paths.out("apks")
UNINSTALL_CSV  = paths.out("uninstall_results.csv")
DEVICE_SERIAL  = ""        # 여러 대일 때만 지정. 비우면 번호 선택.
IS_KEEP_DATA      = False     # True 면 'adb uninstall -k' (앱만 지우고 데이터/캐시 보존)
# ================================================


def adb(adb_path, serial, args, timeout=120):
    return run_adb(adb_path, serial, args, timeout)


def list_devices(adb_path):
    _, out = adb(adb_path, None, ["devices", "-l"])
    devs = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            extras = dict(p.split(":", 1) for p in parts[2:] if ":" in p)
            devs.append({"serial": parts[0], **extras})
    return devs


def getprop(adb_path, serial, prop):
    _, out = adb(adb_path, serial, ["shell", "getprop", prop])
    return out.strip()


def choose_device(adb_path, devs):
    print("연결된 기기가 여러 대야. 제거할 기기를 골라줘:\n")
    for i, d in enumerate(devs, 1):
        model = d.get("model") or getprop(adb_path, d["serial"], "ro.product.model")
        rel = getprop(adb_path, d["serial"], "ro.build.version.release")
        print(f"  [{i}] {d['serial']:22} {model}  (Android {rel})")
    print("  [q] 취소")
    while True:
        sel = input("\n번호 선택> ").strip().lower()
        if sel == "q":
            sys.exit("취소함.")
        if sel.isdigit() and 1 <= int(sel) <= len(devs):
            return devs[int(sel) - 1]["serial"]
        print("잘못된 입력. 다시 입력해줘.")


def device_info(adb_path, serial):
    return {
        "device_serial":   serial,
        "device_model":    getprop(adb_path, serial, "ro.product.model"),
        "android_release": getprop(adb_path, serial, "ro.build.version.release"),
    }


def is_installed(adb_path, serial, pkg):
    code, out = adb(adb_path, serial, ["shell", "pm", "list", "packages", pkg])
    if code != 0:
        raise RuntimeError("package_lookup_failed")
    # 'package:com.foo' 로 정확히 일치하는 줄이 있는지
    return any(line.strip() == f"package:{pkg}" for line in out.splitlines())


def uninstall(adb_path, serial, pkg):
    try:
        has_package = is_installed(adb_path, serial, pkg)
    except RuntimeError:
        return "failed", "package_lookup_failed"
    if not has_package:
        return "not_installed", ""
    args = ["uninstall"] + (["-k"] if IS_KEEP_DATA else []) + [pkg]
    code, out = adb(adb_path, serial, args)
    if code == 0 and "Success" in out:
        return "removed", ""
    m = re.search(r"(Failure \[[^\]]*\]|DELETE_FAILED_\w+|Unknown package[^\n]*)", out)
    err = m.group(0) if m else (out.strip().splitlines()[-1] if out.strip() else "unknown")
    return "failed", err


def resolve_targets(packages=None, file_path=None):
    """대상 패키지 목록 결정: 직접 지정 > -f 파일 > apks/ 폴더. provex·main 공유."""
    if packages:
        return packages
    if file_path:
        if not os.path.exists(file_path):
            sys.exit(f"[오류] 목록 파일 없음: {file_path}")
        with open(file_path, encoding="utf-8") as stream:
            return [line.strip() for line in stream
                    if line.strip() and not line.strip().startswith("#")]
    if os.path.isdir(APKS_ROOT):
        return sorted(n for n in os.listdir(APKS_ROOT)
                      if os.path.isdir(os.path.join(APKS_ROOT, n)))
    sys.exit(f"[오류] 대상이 없음. 패키지명을 직접 주거나, -f 파일, 또는 {APKS_ROOT}/ 폴더가 필요해.")


def run_uninstall(targets, is_yes=False, serial_override=None, adb_path=None):
    """targets 를 기기에서 제거. provex 와 main() 이 공유. 요약 dict 반환."""
    adb_path = adb_path or find_adb()
    if not adb_path:
        sys.exit("[오류] adb 를 찾을 수 없음. platform-tools 설치/PATH 확인.")

    devs = list_devices(adb_path)
    if not devs:
        sys.exit("[오류] 연결된 기기/에뮬레이터 없음.")
    serials = [d["serial"] for d in devs]
    target_dev = serial_override or DEVICE_SERIAL
    if target_dev:
        if target_dev not in serials:
            sys.exit(f"[오류] 지정 기기 {target_dev} 안 보임. 연결됨: {serials}")
        serial = target_dev
    elif len(devs) == 1:
        serial = devs[0]["serial"]
    else:
        serial = choose_device(adb_path, devs)

    info = device_info(adb_path, serial)

    print(f"대상 기기: {info['device_serial']} / {info['device_model']} "
          f"(Android {info['android_release']})")
    print(f"제거 대상 {len(targets)}개: {', '.join(targets)}\n")

    # 안전장치: 삭제는 되돌릴 수 없으니 한 번 확인 (-y 로 생략)
    if not is_yes:
        if input("정말 제거할까? (y/N) > ").strip().lower() != "y":
            sys.exit("취소함.")
        print()

    rows = []
    for i, pkg in enumerate(targets, 1):
        print(f"[{i}/{len(targets)}] {pkg}")
        status, err = uninstall(adb_path, serial, pkg)
        print(f"    => {status} {('('+err+')') if err else ''}\n")
        rows.append({"package": pkg, "status": status, "error": err,
                     **info, "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})

    cols = ["package", "status", "error", "device_serial", "device_model",
            "android_release", "time"]
    paths.ensure()
    with open(UNINSTALL_CSV, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in cols})

    n_rm   = sum(1 for r in rows if r["status"] == "removed")
    n_skip = sum(1 for r in rows if r["status"] == "not_installed")
    n_fail = sum(1 for r in rows if r["status"] == "failed")
    print(f"완료: 제거 {n_rm} / 미설치 {n_skip} / 실패 {n_fail} / 전체 {len(rows)}. "
          f"요약은 {UNINSTALL_CSV}.")
    return {"removed": n_rm, "not_installed": n_skip, "failed": n_fail, "total": len(rows)}


def main():
    ap = argparse.ArgumentParser(description="설치된 앱 제거기")
    ap.add_argument("packages", nargs="*", help="제거할 패키지명 직접 지정")
    ap.add_argument("-f", "--file", help="패키지 목록 파일(한 줄에 하나)")
    ap.add_argument("-y", "--yes", dest="is_yes", action="store_true", help="확인 없이 바로 제거")
    args = ap.parse_args()

    targets = resolve_targets(args.packages, args.file)
    result = run_uninstall(targets, is_yes=args.is_yes)
    return 0 if result["total"] and not result["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
