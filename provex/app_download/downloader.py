#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
APK 대량 다운로더 (goopdl 래퍼) — 보강판

하는 일:
  - Tier 1: 익명 디스펜서로 다운로드 (goopdl 기본, 구글 계정 불필요)
  - Tier 2: Tier 1 실패 시 계정 AAS 토큰으로 재시도 (선택 — 값 채워야 작동)
  - 429/일시 실패 대비 재시도 + 앱 사이 간격(throttle)
  - [보강] 받은 '모든' 파일 기록 (base + split + obb 등)
  - [보강] single/split 판정 + 조각 수 플래그 (설치 단계가 install-multiple 쓸지 판단용)
  - [보강] 각 APK의 SHA-256 파일해시 + apksigner 서명검증 (변조 아님 증거화)
  - 앱별 download_manifest.json(상세) + 전체 results.csv(요약) 기록

사용법:
  1) packages.txt 에 받을 패키지명을 한 줄에 하나씩 적는다. (예: com.whatsapp)
  2) 터미널에서:  python -m provex.app_download.downloader
  3) 결과물:  apks/<패키지명>/ 폴더에 APK + download_manifest.json,  results.csv 에 요약
"""

import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from collections import Counter
from provex.app_download.android_sdk import find_build_tool
from provex.common import paths

# ===================== 설정 (여기만 고치면 됨) =====================
PACKAGE_LIST_FILE = paths.out("packages.txt")
OUTPUT_ROOT       = paths.out("apks")
RESULTS_CSV       = paths.out("results.csv")

THROTTLE_SECONDS  = 12    # 앱 사이 대기(초). 429 방지.
TIER1_RETRIES     = 2     # Tier1(익명) 재시도 횟수
RETRY_BACKOFF     = 15    # 재시도 전 대기(초), 시도마다 누적 증가
DOWNLOAD_TIMEOUT  = 900   # 한 앱 다운로드 제한 시간(초)

# 매 실행마다 해당 앱 폴더를 비우고 새로 받음.
#   True 권장: 예전 버전 apk가 남아있으면 파일 집계/‘split 판정’이 틀어지기 때문.
IS_CLEAN_BEFORE_DOWNLOAD = True

IS_VERIFY_SIGNATURE  = True  # apksigner 로 서명검증 시도. 없으면 자동 skip(해시는 항상 기록).

# Tier 2 (계정 AAS) — '버리는' 계정의 값으로 채움. 비우면 Tier2 건너뜀.
#   AAS 얻기: goopdl aastoken --oauth   (토큰은 반드시 'aas_et/' 로 시작)
TIER2_CREDENTIALS_FILE = Path("aas_credentials.txt")
# ================================================================

APK_EXT    = ".apk"
EXTRA_EXTS = (".obb",)                                   # OBB/확장 파일
META_FILES = ("download_manifest.json", "goopdl_error.log")  # 우리가 만든 파일(집계 제외)

VERBOSE = True   # 단독 실행은 True(진행 출력). 병렬 CLI에선 False로 꺼 줄 섞임 방지.


def _log(msg):
    if VERBOSE:
        print(msg)


# ---------- 외부 도구 찾기 ----------
def find_goopdl():
    p = shutil.which("goopdl")
    if not p:
        sys.exit("[오류] goopdl 을 찾을 수 없음. 'pip install goopdl' 확인.")
    return p


def find_apksigner():
    """PATH 또는 Android SDK build-tools 에서 apksigner 를 찾는다. 없으면 None."""
    return find_build_tool(("apksigner", "apksigner.bat"), ("apksigner.bat", "apksigner"))


# ---------- goopdl 실행 (티어별 env 제어) ----------
def env_tier1():
    e = dict(os.environ)
    e.pop("GOOPDL_ACCOUNT_EMAIL", None)
    e.pop("GOOPDL_AAS_TOKEN", None)
    return e


def read_tier2_credentials():
    if TIER2_CREDENTIALS_FILE.is_file():
        lines = TIER2_CREDENTIALS_FILE.read_text(encoding="utf-8").splitlines()
        if len(lines) >= 2:
            return lines[0].strip(), lines[1].strip()
    return "", ""


def env_tier2(email, aas):
    e = dict(os.environ)
    e["GOOPDL_ACCOUNT_EMAIL"] = email
    e["GOOPDL_AAS_TOKEN"] = aas
    return e


def run_goopdl(goopdl, pkg, outdir, env):
    try:
        r = subprocess.run(
            [goopdl, "download", pkg, "-o", outdir, "--splits", "--extras"],
            env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=DOWNLOAD_TIMEOUT,
        )
        return r.returncode == 0, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        return False, "[timeout] 다운로드 시간 초과"
    except Exception as ex:
        return False, f"[예외] {ex}"


PACKAGE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")


def validate_package(package):
    if not isinstance(package, str) or PACKAGE_NAME.fullmatch(package) is None:
        raise ValueError("Invalid Android package name")
    return package


def package_directory(package):
    """Resolve only a direct, non-symlink package directory under OUTPUT_ROOT."""
    validate_package(package)
    root = Path(OUTPUT_ROOT).absolute()
    folder = root / package
    if any(path.is_symlink() for path in (folder, root, *root.parents)):
        raise ValueError("Download directory must not traverse a symlink")
    if folder.resolve().parent != root.resolve():
        raise ValueError("Download directory escapes output root")
    return folder


def clean_folder(folder):
    """Clear a checked package directory, unlinking child symlinks themselves."""
    path = Path(folder).absolute()
    expected = package_directory(path.name)
    if path != expected:
        raise ValueError("Refusing cleanup outside the package directory")
    if path.exists():
        for child in path.iterdir():
            if child.is_symlink() or not child.is_dir():
                child.unlink()
            else:
                shutil.rmtree(child)


# ---------- 분석: 인벤토리 + 해시 + 서명 ----------
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_signature(apksigner, apk_path):
    """apksigner verify --print-certs 결과에서 검증여부 + 서명 인증서 SHA-256 추출."""
    if not (IS_VERIFY_SIGNATURE and apksigner):
        return {"verified": "skipped", "signer_sha256": ""}
    try:
        r = subprocess.run([apksigner, "verify", "--print-certs", apk_path],
                           capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120)
        out = (r.stdout or "") + (r.stderr or "")
        m = re.search(r"SHA-256 digest:\s*([0-9a-fA-F]{64})", out)  # 서명 인증서 지문
        return {"verified": "yes" if r.returncode == 0 else "no",
                "signer_sha256": m.group(1).lower() if m else ""}
    except Exception as ex:
        return {"verified": "error", "signer_sha256": "", "error": str(ex)}


def inventory(folder):
    """폴더 내 모든 파일 분류: (apk목록, extra목록, 기타목록)."""
    apks, extras, others = [], [], []
    for f in sorted(Path(folder).rglob("*")):
        if not f.is_file() or f.name in META_FILES:
            continue
        low = f.name.lower()
        if low.endswith(APK_EXT):
            apks.append(f)
        elif low.endswith(EXTRA_EXTS):
            extras.append(f)
        else:
            others.append(f)
    return apks, extras, others


def pick_base(package, apks):
    """base APK 추정: '<패키지>-<숫자>.apk' 패턴, 못 찾으면 가장 큰 apk."""
    pat = re.compile(r"^" + re.escape(package) + r"-\d+\.apk$", re.I)
    for f in apks:
        if pat.match(f.name):
            return f
    return max(apks, key=lambda f: f.stat().st_size) if apks else None


def analyze(package, folder, apksigner):
    """다운로드된 폴더를 분석해 요약 dict 반환 + download_manifest.json 작성."""
    apks, extras, others = inventory(folder)
    base = pick_base(package, apks)

    files_detail = []
    sig_results = []
    for f in apks:
        sig = verify_signature(apksigner, str(f))
        sig_results.append(sig["verified"])
        files_detail.append({
            "name": f.name, "kind": "base" if f == base else "split",
            "size": f.stat().st_size, "sha256": sha256_file(str(f)),
            "sig_verified": sig["verified"], "signer_sha256": sig.get("signer_sha256", ""),
        })
    for f in extras + others:
        files_detail.append({
            "name": f.name, "kind": "extra" if f in extras else "other",
            "size": f.stat().st_size, "sha256": sha256_file(str(f)),
        })

    # 전체 서명검증 집계
    if not (IS_VERIFY_SIGNATURE and apksigner):
        sig_overall = "skipped"
    elif not sig_results:
        sig_overall = ""
    elif all(s == "yes" for s in sig_results):
        sig_overall = "yes"
    else:
        sig_overall = "no"

    install_type = "single" if len(apks) == 1 else ("split" if len(apks) > 1 else "")
    base_name = base.name if base else ""
    version = ""
    if base_name:
        m = re.search(r"-(\d+)\.apk$", base_name)
        if m:
            version = m.group(1)

    base_detail = next((d for d in files_detail if d["name"] == base_name), None)

    summary = {
        "package": package,
        "version_code": version,
        "install_type": install_type,       # single -> adb install / split -> adb install-multiple
        "apk_count": len(apks),
        "split_count": max(len(apks) - 1, 0),
        "extra_count": len(extras),
        "sig_verified": sig_overall,
        "signer_sha256": base_detail["signer_sha256"] if base_detail else "",
        "base_sha256": base_detail["sha256"] if base_detail else "",
        "files": ";".join(d["name"] for d in files_detail),
    }

    # 상세 증거: 앱 폴더에 manifest 기록
    manifest = dict(summary)
    manifest["downloaded_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    manifest["files_detail"] = files_detail
    with open(os.path.join(folder, "download_manifest.json"), "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, ensure_ascii=False, indent=2)

    return summary

def classify_fail(log):
    """goopdl 로그로 '확정 실패' 상태를 판정. 해당 없으면 None."""
    if "App not found" in log:			# Play에 아예 없음
        return "not_found"
    if "has not acquired" in log:		# 지역제한/유료
        return "unavailable"
    if "does not serve version" in log:	# 앱이 지원하지 않는 기기
        return "incompatible"
    return None

# ---------- 다운로드 오케스트레이션 ----------
def _fetch_apks(goopdl, pkg, folder, env):
    is_ok, log = run_goopdl(goopdl, pkg, str(folder), env)
    has_apk = is_ok and any(path.is_file() and not path.is_symlink() for path in folder.rglob("*.apk"))
    return has_apk, log


def _publish_retained_download(folder, staged):
    if any(path.is_symlink() for path in folder.rglob("*")):
        raise ValueError("Download directory contains a symlink")
    sources = sorted(staged.rglob("*"))
    for source in sources:
        destination = folder / source.relative_to(staged)
        if destination.is_relative_to(staged) or (destination.exists() and source.is_dir() != destination.is_dir()):
            raise ValueError("Download artifact conflicts with an existing path")
    with TemporaryDirectory(dir=staged) as backup, ExitStack() as rollback:
        for index, source in enumerate(sources):
            destination = folder / source.relative_to(staged)
            if source.is_dir():
                if not destination.exists():
                    destination.mkdir()
                    rollback.callback(destination.rmdir)
                continue
            if destination.exists():
                previous = Path(backup) / str(index)
                os.link(destination, previous)
                rollback.callback(os.replace, previous, destination)
            else:
                rollback.callback(destination.unlink, missing_ok=True)
            source.replace(destination)
        (folder / "goopdl_error.log").unlink(missing_ok=True)
        rollback.pop_all()


def _download_attempt(goopdl, pkg, folder, env):
    if IS_CLEAN_BEFORE_DOWNLOAD:
        clean_folder(folder)
        return _fetch_apks(goopdl, pkg, folder, env)

    # Keep pre-existing files, but never use them to decide whether this attempt succeeded.
    with TemporaryDirectory(prefix=".provex-attempt-", dir=folder) as temporary:
        staged = Path(temporary)
        is_ok, log = _fetch_apks(goopdl, pkg, staged, env)
        if is_ok:
            _publish_retained_download(folder, staged)
        return is_ok, log


def download_one(goopdl, pkg):
    outdir = package_directory(pkg)
    outdir.mkdir(parents=True, exist_ok=True)
    log = ""

    # Tier 1: 익명 (재시도)
    for attempt in range(1, TIER1_RETRIES + 1):
        _log(f"    Tier1 다운로드 중... (시도 {attempt}/{TIER1_RETRIES})")
        is_ok, log = _download_attempt(goopdl, pkg, outdir, env_tier1())
        if is_ok:
            return "tier1", log

        # 재시도·Tier2가 무의미한 '확정 실패'는 즉시 포기 (다운 시간 절약)
        fail_status = classify_fail(log)
        if fail_status:
            return fail_status, log

        if attempt < TIER1_RETRIES:
            wait = RETRY_BACKOFF * attempt
            _log(f"      실패. {wait}초 후 재시도...")
            time.sleep(wait)

    # Tier 2: 계정 AAS (설정된 경우만)
    email, aas = read_tier2_credentials()
    if email and aas:
        _log("    Tier1 포기 -> Tier2(계정 AAS) 시도")
        is_ok, log = _download_attempt(goopdl, pkg, outdir, env_tier2(email, aas))
        if is_ok:
            return "tier2", log

        # Tier2에서도 확정 실패면 그대로 구분
        fail_status = classify_fail(log)
        if fail_status:
            return fail_status, log

    return "failed", log

def load_packages(path):
    if not os.path.exists(path):
        sys.exit(f"[오류] 목록 파일이 없음: {path}")
    pkgs, invalid = [], []
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            name = line.strip()
            if not name or name.startswith("#"):
                continue
            try:
                pkgs.append(validate_package(name))
            except ValueError:
                invalid.append(name)
    pkgs = list(dict.fromkeys(pkgs))
    if invalid:
        print(f"[경고] 패키지명 형식이 아닌 {len(invalid)}줄 건너뜀: "
              f"{', '.join(invalid[:5])}{' ...' if len(invalid) > 5 else ''}")
    if not pkgs:
        sys.exit(f"[오류] {path} 에 패키지명이 없음.")
    return pkgs


def empty_row(pkg):
    """실패/없음 등 분석 못 한 경우의 빈 결과 row."""
    return {"package": pkg, "version_code": "", "install_type": "",
            "apk_count": 0, "split_count": 0, "extra_count": 0,
            "sig_verified": "", "signer_sha256": "", "base_sha256": "", "files": ""}


# 실패 상태별 사람이 읽을 사유 (디버깅용 콘솔 출력). status 컬럼과 1:1.
FAIL_REASON = {
    "not_found": "Play에 해당 패키지 없음 (이름 오타이거나 비공개/삭제된 앱)",
    "unavailable": "지역 제한 또는 유료 — 익명 계정으로 받을 수 없음 (Tier2 AAS 필요)",
    "incompatible": "이 기기/프로필이 지원하지 않는 앱 버전",
    "failed": "다운로드 실패 — goopdl 로그 확인",
}

# AAS 토큰('aas_et/...')·이메일이 로그에 섞여도 콘솔·CSV로 새지 않게 가린다.
_SECRET_IN_LOG = re.compile(r"aas_et/\S+|[\w.+-]+@[\w-]+\.[\w.-]+", re.IGNORECASE)


def reason_text(status):
    """실패 status를 사람이 읽을 한글 사유로. 모르는 값은 그대로 돌려준다."""
    return FAIL_REASON.get(status, status)


def safe_log_line(log):
    """goopdl 로그에서 가장 정보성 높은 한 줄을 레다크션해 돌려준다 (없으면 '')."""
    lines = [line.strip() for line in (log or "").splitlines() if line.strip()]
    if not lines:
        return ""
    keys = ("not found", "has not acquired", "does not serve", "error", "exception", "timeout")
    chosen = next((line for key in keys for line in lines if key in line.lower()), lines[-1])
    return _SECRET_IN_LOG.sub("[redacted]", chosen)[:200]


def mark_failed(pkg, log=""):
    """실패한 패키지 폴더에서 부분 다운로드된 APK를 지우고 실패 로그만 남긴다.
    설치·정적분석 단계는 apks/ 폴더를 순회하므로 실패분이 넘어가지 않게 한다.
    기록한 goopdl_error.log 경로를 돌려준다(호출측이 디버깅 안내에 사용)."""
    folder = package_directory(pkg)
    os.makedirs(folder, exist_ok=True)
    clean_folder(folder)
    log_path = folder / "goopdl_error.log"
    with open(log_path, "w", encoding="utf-8") as ef:
        ef.write(_SECRET_IN_LOG.sub("[redacted]", log or ""))
    return log_path


def failed_result(pkg, error):
    """Record any ordinary task failure and prevent incomplete APKs from advancing."""
    error_type = type(error).__name__
    row = normalize_result(pkg, {"error": error_type})
    try:
        mark_failed(pkg, error_type)
    except Exception:
        row["has_cleanup_failure"] = True
    return row


def process_one(pkg, goopdl, apksigner):
    """한 패키지: 다운로드 + (성공 시)분석 → 결과 row 반환.
    순차(main)와 병렬 CLI 둘 다 이 함수를 공유한다. 폴더 분리라 스레드 안전.
    진행 출력은 하지 않음(호출측이 담당) — 병렬에서 줄 섞임 방지."""
    try:
        status, log = download_one(goopdl, pkg)
        outdir = os.path.join(OUTPUT_ROOT, pkg)
        if status in ("failed", "not_found", "unavailable", "incompatible"):
            log_path = mark_failed(pkg, log)
            row = empty_row(pkg)
            # 디버깅 근거를 row에 실어 콘솔/CSV가 '왜 실패했는지' 보이게 한다.
            row["error"] = safe_log_line(log)
            row["log_path"] = str(log_path)
        else:
            row = analyze(pkg, outdir, apksigner)
        row["status"] = status
        row["time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return row
    except Exception as error:
        return failed_result(pkg, error)


def normalize_result(package, result):
    """Keep generic worker failures in the same CSV and summary contract."""
    if isinstance(result, dict) and isinstance(result.get("status"), str):
        return result
    row = empty_row(package)
    # Raw exception text may contain command credentials; preserve its class only.
    error = result.get("error", "worker_error") if isinstance(result, dict) else "invalid_worker_result"
    error_type = str(error).split("(", 1)[0]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", error_type):
        error_type = "worker_error"
    row.update(status="failed", error=error_type, time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    return row


CSV_COLS = ["package", "status", "error", "version_code", "install_type", "apk_count",
            "split_count", "extra_count", "sig_verified", "signer_sha256",
            "base_sha256", "files", "time"]


def write_results_csv(rows, path=None):
    path = RESULTS_CSV if path is None else path
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLS)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in CSV_COLS})


def summarize(rows):
    """상태별 개수를 Counter(dict)로 반환. 상태가 늘어도 호출부 안 고쳐도 됨."""
    return Counter(r["status"] for r in rows)


def main():
    goopdl = find_goopdl()
    apksigner = find_apksigner() if IS_VERIFY_SIGNATURE else None
    print(f"apksigner: {apksigner or '못 찾음 → 서명검증 건너뜀(파일해시는 기록됨)'}\n")

    pkgs = load_packages(PACKAGE_LIST_FILE)
    os.makedirs(OUTPUT_ROOT, exist_ok=True)

    print(f"총 {len(pkgs)}개 패키지 다운로드 시작 (순차)\n")
    rows = []
    for i, pkg in enumerate(pkgs, 1):
        print(f"[{i}/{len(pkgs)}] {pkg}")
        row = process_one(pkg, goopdl, apksigner)       # 순차·병렬 공유 함수
        rows.append(row)
        print(f"    => {row['status']} | {row['install_type'] or '-'} | "
              f"apk {row['apk_count']}(+extra {row['extra_count']}) | "
              f"서명 {row['sig_verified'] or '-'}\n")
        if i < len(pkgs):
            time.sleep(THROTTLE_SECONDS)

    write_results_csv(rows)
    counts = summarize(rows)
    received = counts.get("tier1", 0) + counts.get("tier2", 0)
    print(f"완료: 성공 {received} / 없음 {counts.get('not_found', 0)} "
          f"/ 지역제한 {counts.get('unavailable', 0)} "
          f"/ 비호환 {counts.get('incompatible', 0)} "
          f"/ 실패 {counts.get('failed', 0)} / 전체 {len(rows)}.  "
          f"요약은 {RESULTS_CSV}, 상세는 각 폴더의 download_manifest.json.")
    return 0 if received and not any(row.get("has_cleanup_failure") for row in rows) else 1

if __name__ == "__main__":
    raise SystemExit(main())
