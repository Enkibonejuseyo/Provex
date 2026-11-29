#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
APK 설치기 (adb 래퍼) — 다운로더(provex app download) 2단계

하는 일:
  - apks/<패키지>/ 폴더와 download_manifest.json 을 읽어서 기기/에뮬레이터에 설치
  - [사전체크] 설치 전에 APK의 minSdk 를 읽어(aapt) 기기 sdk 와 비교.
      minSdk > 기기sdk 면 설치 시도 없이 'skipped' + 이유 표시 (시간 절약)
  - APK 1개 -> adb install / 여러 개 -> adb install-multiple
  - 설치 실패 시 플래그 줄여 1회 재시도
  - OBB(.obb) 있으면 기기로 push
  - 설치 상태/오류 + 설치된 버전 + 기기 식별자 캡처
  - install_results.csv(요약) + 각 폴더 install_report.json(상세) 기록

사전조건:
  - 에뮬레이터/실기기가 'adb devices' 에 'device' 상태로 떠야 함 (여러 대면 번호로 선택)

사용법:  python -m provex.app_download.installer
"""

import csv
import glob
import json
import os
import re
import subprocess
import sys
from datetime import datetime

from provex.app_download.android_sdk import find_adb, find_build_tool, run_adb
from provex.common import paths

# ===================== 설정 =====================
APKS_ROOT    = paths.out("apks")
INSTALL_CSV  = paths.out("install_results.csv")

DEVICE_SERIAL = ""                    # 여러 대일 때만 지정 (예: "emulator-5554"). 비우면 번호 선택.
INSTALL_FLAGS  = ["-r", "-g"]         # -r 재설치, -g 런타임권한 자동부여
FALLBACK_FLAGS = ["-r"]              # 1차 실패 시 재시도용
LOW_TARGET_FLAG = "--bypass-low-target-sdk-block"
IS_PUSH_OBB = True
IS_PRECHECK_MINSDK = True                # minSdk 사전체크로 비호환 앱 스킵
# 기기/버전이 안 맞아서 나는 설치 오류 → 'failed' 대신 'skipped' 로 분류
INCOMPATIBLE_ERRORS = (
    "INSTALL_FAILED_OLDER_SDK",              # minSdk > 기기 sdk (aapt 없어 사전체크 못 한 경우)
    "INSTALL_FAILED_NO_MATCHING_ABIS",       # 기기 CPU ABI 미지원
    "INSTALL_FAILED_DEPRECATED_SDK_VERSION", # targetSdk 가 너무 낮음 (Android 14+)
    "INSTALL_FAILED_MISSING_SHARED_LIBRARY", # 기기에 없는 공유 라이브러리 필요
    "INSTALL_FAILED_MISSING_FEATURE",        # 기기에 없는 하드웨어 기능 필요
)
# ================================================


# ---------- 외부 도구 찾기 ----------
def find_aapt():
    """build-tools 에서 aapt(우선) 또는 aapt2 를 찾는다. minSdk 읽는 용도."""
    return find_build_tool(
        ("aapt", "aapt.exe", "aapt2", "aapt2.exe"),
        ("aapt.exe", "aapt", "aapt2.exe", "aapt2"),
    )


# ---------- adb ----------
def adb(adb_path, serial, args, timeout=600):
    return run_adb(adb_path, serial, args, timeout)


def list_devices(adb_path):
    """'device' 상태인 기기 목록을 dict(serial + model 등)으로 반환 (adb devices -l)."""
    _, out = adb(adb_path, None, ["devices", "-l"])
    devs = []
    for line in out.splitlines()[1:]:          # 첫 줄은 헤더
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":   # offline/unauthorized 제외
            extras = dict(p.split(":", 1) for p in parts[2:] if ":" in p)
            devs.append({"serial": parts[0], **extras})
    return devs


def choose_device(adb_path, devs):
    """기기 여러 대일 때 번호로 선택."""
    print("연결된 기기가 여러 대야. 설치할 기기를 골라줘:\n")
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


def getprop(adb_path, serial, prop):
    _, out = adb(adb_path, serial, ["shell", "getprop", prop])
    return out.strip()


def device_info(adb_path, serial):
    _, aid = adb(adb_path, serial, ["shell", "settings", "get", "secure", "android_id"])
    return {
        "device_serial":   serial,
        "device_model":    getprop(adb_path, serial, "ro.product.model"),
        "android_release": getprop(adb_path, serial, "ro.build.version.release"),
        "android_sdk":     getprop(adb_path, serial, "ro.build.version.sdk"),
        "android_id":      aid.strip(),
    }


# ---------- minSdk 읽기 ----------
def pick_base(pkg, apks):
    """base APK 추정: '<패키지>-<숫자>.apk', 못 찾으면 가장 큰 apk."""
    pat = re.compile(r"^" + re.escape(pkg) + r"-\d+\.apk$", re.I)
    for f in apks:
        if pat.match(os.path.basename(f)):
            return f
    return max(apks, key=lambda f: os.path.getsize(f))


def get_min_sdk(aapt, apk):
    """aapt dump badging 에서 minSdk 추출. 실패 시 None(=사전체크 생략, 설치 시도)."""
    if not aapt:
        return None
    try:
        r = subprocess.run([aapt, "dump", "badging", apk],
                           capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120)
        out = (r.stdout or "") + (r.stderr or "")
        for line in out.splitlines():
            if line.strip().startswith("sdkVersion:"):   # 'targetSdkVersion' 과 구분됨
                m = re.search(r"sdkVersion:'(\d+)'", line)
                if m:
                    return int(m.group(1))
    except Exception:
        pass
    return None


# ---------- 설치 ----------
def parse_install(out):
    if "Success" in out:
        return True, ""
    m = re.search(r"(INSTALL_FAILED_\w+|Failure \[[^\]]*\])", out)
    if m:
        return False, m.group(0)
    last = [l for l in out.strip().splitlines() if l.strip()]
    return False, (last[-1] if last else "unknown error")


def do_install(adb_path, serial, apks, flags):
    args = (["install"] if len(apks) == 1 else ["install-multiple"]) + flags + apks
    code, out = adb(adb_path, serial, args)
    is_ok, error = parse_install(out)
    return code == 0 and is_ok, error or ("adb_install_failed" if code != 0 else ""), out


def _windows_adb_stat_failure(output):
    """Recognize a Windows adb host-path failure, not an Android install error."""
    return ("INSTALL_FAILED_" not in output and
            re.search(r"(?im)^\s*adb\.exe:\s*failed to stat\b", output) is not None)


def _windows_extended_install_paths(apks):
    """Map existing WSL files to extended Windows paths for a Windows adb retry.

    The first adb attempt must have identified the Windows binary. Never guess
    a Windows path or pass a path through a shell when conversion is unavailable.
    """
    if not apks or not all(os.path.isfile(apk) for apk in apks):
        return None
    converted = []
    for apk in apks:
        try:
            result = subprocess.run(["wslpath", "-w", os.path.realpath(apk)],
                                    capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        windows_path = result.stdout.rstrip("\r\n")
        if not windows_path or any(ch in windows_path for ch in "\r\n\0"):
            return None
        if windows_path.startswith("\\\\?\\UNC\\"):
            extended = windows_path
        elif windows_path.startswith("\\\\?\\") and re.match(r"^[A-Za-z]:\\", windows_path[4:]):
            extended = windows_path
        elif windows_path.startswith("\\\\"):
            parts = windows_path[2:].split("\\")
            if len(parts) < 3 or not parts[0] or not parts[1]:
                return None
            extended = "\\\\?\\UNC\\" + windows_path[2:]
        elif re.match(r"^[A-Za-z]:\\", windows_path):
            extended = "\\\\?\\" + windows_path
        else:
            return None
        converted.append(extended)
    return converted


def installed_version(adb_path, serial, pkg):
    _, out = adb(adb_path, serial, ["shell", "dumpsys", "package", pkg])
    vc = re.search(r"versionCode=(\d+)", out)
    vn = re.search(r"versionName=(\S+)", out)
    return (vc.group(1) if vc else ""), (vn.group(1) if vn else "")


def package_absent_before_install(adb_path, serial, pkg):
    """Record a fresh-install fact only when Package Manager answers cleanly."""
    code, out = adb(adb_path, serial,
                    ["shell", "pm", "list", "packages", "--user", "0", pkg],
                    timeout=15)
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return (code == 0
            and all(re.fullmatch(r"package:[A-Za-z0-9_.]+", line) for line in lines)
            and f"package:{pkg}" not in lines)


def push_obb(adb_path, serial, pkg, obb_files):
    if not obb_files:
        return "none"
    code, _ = adb(adb_path, serial, ["shell", "mkdir", "-p", f"/sdcard/Android/obb/{pkg}"])
    if code != 0:
        return "failed"
    is_ok = True
    for o in obb_files:
        rc, _ = adb(adb_path, serial, ["push", o, f"/sdcard/Android/obb/{pkg}/"])
        if rc != 0:
            is_ok = False
    return "ok" if is_ok else "failed"


def install_one(adb_path, serial, device_sdk, aapt, pkg, folder):
    apks = sorted(glob.glob(os.path.join(folder, "*.apk")))
    obbs = sorted(glob.glob(os.path.join(folder, "*.obb")))
    blank = {"install_status": "skipped", "error": "", "installed_via": "",
             "apk_count": len(apks), "obb": "skip", "installed_vc": "",
             "installed_vn": "", "min_sdk": ""}
    if os.path.isfile(os.path.join(folder, "goopdl_error.log")):
        return {**blank, "error": "다운로드 실패 패키지"}
    if not apks:
        return {**blank, "error": "apk 없음"}

    # --- 사전 호환성 체크 (설치 시도 전) ---
    min_sdk = get_min_sdk(aapt, pick_base(pkg, apks)) if IS_PRECHECK_MINSDK else None
    if min_sdk is not None and device_sdk is not None and min_sdk > device_sdk:
        reason = f"minSdk {min_sdk} > 기기 sdk {device_sdk} (예상 에러: INSTALL_FAILED_OLDER_SDK)"
        return {**blank, "error": reason, "min_sdk": min_sdk}

    fresh_install_verified = package_absent_before_install(adb_path, serial, pkg)

    # --- 설치 진행 ---
    is_ok, err, output = do_install(adb_path, serial, apks, INSTALL_FLAGS)
    attempt_errors = [err]
    via = " ".join(INSTALL_FLAGS)
    adb_apks = apks
    windows_path_retry = False
    if not is_ok and _windows_adb_stat_failure(output):
        extended_apks = _windows_extended_install_paths(apks)
        if extended_apks is not None:
            adb_apks = extended_apks
            windows_path_retry = True
            retried_ok, retried_err, _ = do_install(adb_path, serial, adb_apks, INSTALL_FLAGS)
            if retried_ok:
                is_ok, err = True, ""
                via += " (windows-long-path retry)"
                attempt_errors = []
            else:
                # The original stat error was a host transport error. Classify
                # Android compatibility using only attempts with valid paths.
                attempt_errors = [retried_err]
                err = f"{err} / windows-long-path retry: {retried_err}"
    if not is_ok and FALLBACK_FLAGS != INSTALL_FLAGS:
        is_ok2, err2, _ = do_install(adb_path, serial, adb_apks, FALLBACK_FLAGS)
        if is_ok2:
            is_ok, err, via = True, "", " ".join(FALLBACK_FLAGS) + " (fallback)"
            if windows_path_retry:
                via += " (windows-long-path retry)"
        else:
            attempt_errors.append(err2)
            err = f"{err} / fallback: {err2}"

    # Only a single-APK install rejected solely for an old target SDK gets
    # this platform bypass. Keep the ordinary retries and all other failures
    # unchanged; a multi-APK command may not support the same option.
    if (not is_ok and len(apks) == 1 and attempt_errors
            and all("INSTALL_FAILED_DEPRECATED_SDK_VERSION" in error
                    for error in attempt_errors)):
        low_target_flags = [LOW_TARGET_FLAG, *INSTALL_FLAGS]
        is_ok3, err3, _ = do_install(adb_path, serial, adb_apks, low_target_flags)
        if is_ok3:
            is_ok, err, via = True, "", " ".join(low_target_flags) + " (low-target retry)"
            if windows_path_retry:
                via += " (windows-long-path retry)"
        else:
            attempt_errors.append(err3)
            err = f"{err} / low-target retry: {err3}"

    obb_state = push_obb(adb_path, serial, pkg, obbs) if (is_ok and IS_PUSH_OBB) else "skip"
    vc, vn = installed_version(adb_path, serial, pkg) if is_ok else ("", "")

    if is_ok and obb_state == "failed":
        status = "failed"
        err = "obb_push_failed"
    elif is_ok:
        status = "success"
    elif all(any(code in e for code in INCOMPATIBLE_ERRORS) for e in attempt_errors):
        # 모든 시도가 기기 비호환일 때만 스킵. 하나라도 기기·통신 오류면 실패 유지.
        status = "skipped"
    else:
        status = "failed"
    return {"install_status": status, "error": err,
            "fresh_install_verified": fresh_install_verified,
            "installed_via": via, "apk_count": len(apks), "obb": obb_state,
            "installed_vc": vc, "installed_vn": vn,
            "min_sdk": min_sdk if min_sdk is not None else ""}


def iter_app_folders():
    if not os.path.isdir(APKS_ROOT):
        sys.exit(f"[오류] {APKS_ROOT} 폴더가 없음. 먼저 provex app download로 받아줘.")
    for name in sorted(os.listdir(APKS_ROOT)):
        folder = os.path.join(APKS_ROOT, name)
        if os.path.isdir(folder):
            yield name, folder


def run_install(serial_override=None, adb_path=None):
    """apks/ 의 앱들을 기기에 설치. provex 와 main() 이 공유. 요약 dict 반환."""
    adb_path = adb_path or find_adb()
    if not adb_path:
        sys.exit("[오류] adb 를 찾을 수 없음. Android SDK platform-tools 설치/PATH 확인.")
    print(f"adb: {adb_path}")

    aapt = find_aapt() if IS_PRECHECK_MINSDK else None
    print(f"aapt: {aapt or '못 찾음 → minSdk 사전체크 생략(설치 시도 후 비호환이면 스킵)'}")

    devs = list_devices(adb_path)
    if not devs:
        sys.exit("[오류] 연결된 기기/에뮬레이터 없음. 에뮬을 켜고 'adb devices' 로 확인해줘.")
    serials = [d["serial"] for d in devs]
    target = serial_override or DEVICE_SERIAL
    if target:
        if target not in serials:
            sys.exit(f"[오류] 지정한 기기 {target} 가 안 보임. 연결된 기기: {serials}")
        serial = target
    elif len(devs) == 1:
        serial = devs[0]["serial"]
    else:
        serial = choose_device(adb_path, devs)

    info = device_info(adb_path, serial)
    try:
        device_sdk = int(info["android_sdk"])
    except (ValueError, TypeError):
        device_sdk = None
    print(f"대상 기기: {info['device_serial']} / {info['device_model']} / "
          f"Android {info['android_release']} (sdk {info['android_sdk']})\n")

    rows = []
    for pkg, folder in iter_app_folders():
        install_type = ""
        mpath = os.path.join(folder, "download_manifest.json")
        if os.path.isfile(mpath):
            try:
                with open(mpath, encoding="utf-8") as stream:
                    manifest = json.load(stream)
                if isinstance(manifest, dict):
                    install_type = manifest.get("install_type", "")
            except (OSError, ValueError, RecursionError):
                pass

        print(f"[설치] {pkg}")
        res = install_one(adb_path, serial, device_sdk, aapt, pkg, folder)
        row = {"package": pkg, "install_type": install_type, **res, **info,
               "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        rows.append(row)
        tail = f"({res['error']})" if res["error"] else ""
        print(f"    => {res['install_status']} {tail} | via {res['installed_via'] or '-'}\n")

        with open(os.path.join(folder, "install_report.json"), "w", encoding="utf-8") as rf:
            json.dump(row, rf, ensure_ascii=False, indent=2)

    cols = ["package", "install_status", "error", "install_type", "min_sdk",
            "apk_count", "installed_via", "installed_vc", "installed_vn", "obb",
            "device_serial", "device_model", "android_release", "android_sdk",
            "android_id", "time"]
    with open(INSTALL_CSV, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in cols})

    n_ok   = sum(1 for r in rows if r["install_status"] == "success")
    n_skip = sum(1 for r in rows if r["install_status"] == "skipped")
    n_fail = sum(1 for r in rows if r["install_status"] == "failed")
    print(f"완료: 성공 {n_ok} / 스킵 {n_skip} / 실패 {n_fail} / 전체 {len(rows)}.  "
          f"요약은 {INSTALL_CSV}, 상세는 각 폴더 install_report.json.")
    return {"success": n_ok, "skipped": n_skip, "failed": n_fail, "total": len(rows)}


def main():
    result = run_install()
    return 0 if result["total"] and not result["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
