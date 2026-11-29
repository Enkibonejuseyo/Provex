#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verifier — 후보 목록(기본 unparsed.txt)을 goopdl latest로 검증해서
Play에 실제 존재하는 패키지만 packages.txt 에 합류시키는 '독립 실행기'.

검증은 multithread.run_parallel 로 병렬 실행한다(워커 수 지정 가능).
provex app collect가 '--verify'로 실행되면 수집 후 이 스크립트를 자동 실행하고,
앱 CLI는 run_verify() 를 직접 호출한다.

!! 주의 — goopdl latest 도 네트워크 호출이라, 워커가 많으면 디스펜서 429 위험.
   verify 는 호출당 프로브가 많아 다운로드보다 더 보수적으로(워커 1~2) 써라.
   확인된 앱만 기존 목록에 합류시키고, 미확인 후보는 입력에 남겨 재검증한다.

사용법:
  python -m provex.app_download.verifier                        # unparsed.txt -> packages.txt 합류
  python -m provex.app_download.verifier -i cands.txt -t 2 --throttle 2
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from provex.common import multithread as mt
from provex.common import paths

# '패키지처럼 생긴 토큰'(설명 속 패키지·도메인 의심 모두 포함) 추출용 상수
CANDIDATE_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+")

DEFAULT_INPUT = paths.out("unparsed.txt")
DEFAULT_OUTPUT = paths.out("packages.txt")
DEFAULT_WORKERS = 2
DEFAULT_STAGGER = 2.0


def find_goopdl():
    return shutil.which("goopdl") or shutil.which("goopdl.exe")


class VerificationError(RuntimeError):
    """An incomplete lookup must not be interpreted as package absence."""

    def __init__(self, failed_count=1, completed_count=0):
        self.execution_status = "partial" if completed_count else "failed"
        super().__init__(f"Verification {self.execution_status}: {failed_count} candidate(s) unverified")


def latest_exists(goopdl, pkg, timeout=180):
    """Accept positive evidence only; ambiguous/failed lookups remain errors."""
    try:
        result = subprocess.run(
            [goopdl, "latest", pkg], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise VerificationError() from None
    if result.returncode != 0 or "Latest:" not in (result.stdout or ""):
        raise VerificationError()
    return True


def load_list(path):
    """# 주석/빈 줄 제외하고 줄 단위로 읽기."""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as stream:
        return [line.strip() for line in stream
                if line.strip() and not line.strip().startswith("#")]


def extract_candidates(input_path, skip_set):
    """입력 각 줄에서 후보 토큰 추출(중복·이미있음 제외)."""
    candidates, seen = [], set(skip_set)
    for line in load_list(input_path):
        for token in CANDIDATE_PATTERN.findall(line):
            if token not in seen:
                candidates.append(token)
                seen.add(token)
    return candidates


def verify_candidates(goopdl, candidates, workers, stagger):
    """Return confirmed packages and unresolved candidates without inferring absence."""
    def verify_task(token):
        return {"pkg": token, "is_exists": latest_exists(goopdl, token)}

    def on_result(done, total, token, res):
        mark = "OK(존재)" if res.get("is_exists") else "검증 미완료"
        print(f"  [{done}/{total}] {token} -> {mark}")

    results = mt.run_parallel(
        candidates, verify_task, workers=workers, stagger=stagger,
        mode="thread", on_result=on_result)
    exists_set = {result["pkg"] for result in results if isinstance(result, dict)
                  and result.get("is_exists") is True and result.get("pkg") in candidates}
    return {"exists": exists_set, "unverified": [token for token in candidates if token not in exists_set]}


def write_packages(out_path, existing_set, exists_set):
    """기존 + 신규통과를 중복 없이 정렬해 out_path 에 다시 쓴다."""
    merged = sorted(existing_set | exists_set)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("# 버그바운티 인스코프 안드로이드 패키지\n")
        f.write("# !! 테스트 전 각 프로그램의 현재 스코프를 반드시 직접 확인 !!\n")
        for pkg in merged:
            f.write(pkg + "\n")
    return merged


def prune_input(input_path, exists_set):
    """Remove only lines whose every candidate is confirmed; keep mixed lines."""
    kept, pruned = [], 0
    with open(input_path, encoding="utf-8") as f:
        for line in f:
            stripped = line.rstrip("\n")
            if stripped.strip().startswith("#"):
                kept.append(stripped)
            elif (tokens := set(CANDIDATE_PATTERN.findall(stripped))) and tokens <= exists_set:
                pruned += 1
            else:
                kept.append(stripped)
    with open(input_path, "w", encoding="utf-8") as f:
        f.write("\n".join(kept) + ("\n" if kept else ""))
    return pruned


def run_verify(input_path=DEFAULT_INPUT, out_path=DEFAULT_OUTPUT,
               workers=DEFAULT_WORKERS, stagger=DEFAULT_STAGGER, is_prune=True):
    """검증 전체 흐름. 앱 CLI와 main() 이 공유. 요약 dict 반환."""
    paths.validate_distinct_files([input_path, out_path])
    paths.ensure()
    goopdl = find_goopdl()
    if not goopdl:
        sys.exit("[오류] goopdl 못 찾음. 'pip install goopdl' 확인.")
    if not os.path.exists(input_path):
        sys.exit(f"[오류] 입력 파일 없음: {input_path}")

    existing_set = set(load_list(out_path))            # 이미 있는 건 재검증 안 함
    candidates = extract_candidates(input_path, existing_set)
    if not candidates:
        print("검증할 새 후보가 없음 (이미 다 있거나 추출 실패).")
        return {"exists": 0, "merged": len(existing_set), "pruned": 0,
                "failed_count": 0, "unverified": [], "execution_status": "completed"}

    print(f"후보 {len(candidates)}개 병렬 검증 중 "
          f"(워커 {workers}, 느릴 수 있음 — Ctrl+C 가능)...")
    verification = verify_candidates(goopdl, candidates, workers, stagger)
    exists_set = verification["exists"]
    merged = write_packages(out_path, existing_set, exists_set) if exists_set else sorted(existing_set)

    # 자동 정리: 기본 입력(unparsed.txt)일 때만, 통과분 줄 제거
    is_default_input = Path(input_path).resolve() == Path(DEFAULT_INPUT).resolve()
    pruned = 0
    if exists_set and is_prune and is_default_input:
        pruned = prune_input(input_path, existing_set | exists_set)

    n_fail = len(candidates) - len(exists_set)
    print(f"\n완료: {len(exists_set)}개 합류 → {out_path} (총 {len(merged)}개). "
          f"통과 못한 {n_fail}개는 {input_path}에 남음.")
    if pruned:
        print(f"      {input_path}에서 통과분 {pruned}줄 정리함")
    elif exists_set and (not is_prune or not is_default_input):
        reason = "--no-prune" if not is_prune else "기본 입력 아님"
        print(f"      (정리 안 함: {reason})")
    status = "completed" if not n_fail else "partial" if exists_set else "failed"
    return {"exists": len(exists_set), "merged": len(merged), "pruned": pruned,
            "failed_count": n_fail, "unverified": verification["unverified"], "execution_status": status}


def main():
    ap = argparse.ArgumentParser(description="unparsed 후보 Play 존재 검증기 (병렬)")
    ap.add_argument("-i", "--input", default=DEFAULT_INPUT,
                    help="후보 파일 (기본 unparsed.txt). 탭구분/일반 목록 모두 가능")
    ap.add_argument("-o", "--out", default=DEFAULT_OUTPUT,
                    help="합류 대상 (존재하면 중복 없이 추가·정렬해 다시 씀)")
    ap.add_argument("-t", "--workers", type=int, default=DEFAULT_WORKERS,
                    help="동시 워커 수 (기본 2, verify는 429 민감 — 작게 권장)")
    ap.add_argument("--throttle", type=float, default=DEFAULT_STAGGER,
                    help="각 작업 시작 시차(초), 429 완화 (기본 2)")
    ap.add_argument("--no-prune", action="store_true",
                    help="검증 통과분을 입력 파일에서 지우지 않음 (기본은 정리함)")
    args = ap.parse_args()

    report = run_verify(input_path=args.input, out_path=args.out, workers=args.workers,
                        stagger=args.throttle, is_prune=not args.no_prune)
    return 1 if report["failed_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
