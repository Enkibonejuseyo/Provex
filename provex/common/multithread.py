#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
multithread — 범용 병렬 실행 엔진

items 각각에 task_fn(item) 을 병렬로 돌리고 결과 리스트를 돌려준다.
다운로드·verify·CP정적분석 등 '작업'이 바뀌어도 이 엔진 하나를 공유한다.
(병렬로 '돌리는 방법'은 같고, '무엇을 하는지'만 task_fn 으로 주입)

모드:
  - "thread"  : 네트워크/외부 프로세스 호출처럼 '대기' 위주 작업 (예: goopdl 다운로드·verify)
  - "process" : 순수 파이썬 CPU 연산이 무거운 작업 (예: 파싱/디컴파일). GIL 우회.

주의:
  - thread 모드의 stagger(시작 시차)는 429/폭주 완화용. process 모드엔 적용 안 함
    (CPU 작업은 보통 네트워크를 안 써서 429와 무관).
  - process 모드에서 task_fn 은 '최상위 함수'여야 함(피클 가능). 람다/중첩함수 불가.
  - 공유 자원(파일·리스트)에 '워커가 직접' 쓰지 말 것. 결과는 반환만 하고,
    모으는 건 이 엔진이 메인에서 하므로 락이 필요 없다.
"""

import math
import time
from concurrent.futures import (ThreadPoolExecutor, ProcessPoolExecutor,
                                FIRST_COMPLETED, wait)


def _staggered(task_fn, stagger):
    """thread 모드 전용: 각 작업 시작 전 stagger초 쉬게 감싼다."""
    def wrapped(item):
        if stagger:
            time.sleep(stagger)
        return task_fn(item)
    return wrapped


def run_parallel(items, task_fn, workers=3, stagger=1.0, mode="thread", on_result=None):
    """
    items 각각에 task_fn(item) 병렬 실행 → 결과 리스트(완료 순서) 반환.

    on_result(done, total, item, result) 콜백으로 진행상황 출력 가능(메인에서 호출).
    task_fn 안에서 예외가 나도 전체가 안 죽고, 그 항목 결과는 {"error": ...} 로 담긴다.
    Ctrl+C 중단 시 깔끔하게 종료(traceback 없이).
    """
    if type(workers) is not int or workers < 1:
        raise ValueError("workers must be a positive integer")
    if mode not in ("thread", "process"):
        raise ValueError("mode must be thread or process")
    if type(stagger) not in (int, float) or not math.isfinite(stagger) or stagger < 0:
        raise ValueError("stagger must be a finite non-negative number")
    items = list(items)
    results = []
    if not items:
        return results

    executor_type = ProcessPoolExecutor if mode == "process" else ThreadPoolExecutor
    fn = task_fn if mode == "process" else _staggered(task_fn, stagger)
    executor = executor_type(max_workers=workers)
    pending = {}
    remaining = iter(items)

    def record(item, result):
        results.append(result)
        if on_result is not None:
            on_result(len(results), len(items), item, result)

    def submit_next():
        while True:
            try:
                item = next(remaining)
            except StopIteration:
                return False
            try:
                pending[executor.submit(fn, item)] = item
                return True
            except Exception as exc:
                record(item, {"item": item, "error": repr(exc)})

    try:
        # Keep at most workers tasks submitted: cancellation must not leave a
        # ProcessPoolExecutor's pre-dispatched queue starting extra work.
        for _ in range(workers):
            if not submit_next():
                break
        while pending:
            completed, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in completed:
                item = pending.pop(future)
                try:
                    result = future.result()
                except Exception as exc:
                    result = {"item": item, "error": repr(exc)}
                record(item, result)
            for _ in range(workers - len(pending)):
                if not submit_next():
                    break
    except KeyboardInterrupt:
        for future in pending:
            future.cancel()
        print("\n[중단] 대기 작업을 취소했습니다. 실행 중인 작업이 끝나면 종료합니다.")
        executor.shutdown(wait=True, cancel_futures=True)
        raise SystemExit(130) from None
    except BaseException:
        for future in pending:
            future.cancel()
        executor.shutdown(wait=True, cancel_futures=True)
        raise
    else:
        executor.shutdown(wait=True)
    return results

# ---------- 자체 점검용 데모 (python multithread.py 로 실행 시) ----------
def _demo_task(n):
    time.sleep(0.05)
    return {"n": n, "square": n * n}


if __name__ == "__main__":
    def _show(done, total, item, res):
        print(f"  [{done}/{total}] item={item} -> {res}")
    out = run_parallel(range(8), _demo_task, workers=3, stagger=0, mode="thread",
                       on_result=_show)
    print("결과 개수:", len(out), "| 합:", sum(r["square"] for r in out))
