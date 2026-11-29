#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""provex — 역할별 그룹 디스패처 (app / scan / exploit).

  provex app download -t 3       # app_download 하위 명령
  provex scan collect com.xxx    # cp_analysis(정적분석) 하위 명령
  provex exploit sqli            # SQLi 후보만 검사
"""

from importlib.metadata import PackageNotFoundError, version
import os
from pathlib import Path
import random
import re
import sys

from provex.app_download import cli as app_cli
from provex.cp_analysis import cli as scan_cli
from provex.exploit import cli as exploit_cli
from provex.exploit.runner import SCANNERS
from provex.view import cli as view_cli
from provex import run as run_module
from provex import continue_run


def _exploit_main(argv):
    # shortcut: human output recognizes only leading "sqli", parse alternate ordering if supported.
    return exploit_cli.main(argv, human=bool(argv and argv[0] == "sqli"))

# 그룹 이름 -> 해당 역할 cli.main (여기 한 줄만 고치면 약칭 변경)
GROUPS = {
    "app": app_cli.main,    # app_download
    "scan": scan_cli.main,  # cp_analysis
    "exploit": _exploit_main,  # exploit detectors
    "continue": continue_run.main,  # reviewed app-level continuation
    "view": view_cli.main,  # local results dashboard
}

USAGE = """Provex — 모바일 버그헌팅 파이프라인
Android 앱의 Content Provider를 분석하는 Linux용 CLI 도구입니다.

사용법:
  provex                              도움말 표시
  provex [옵션]                       전체 파이프라인 실행
  provex --category PHOTOGRAPHY -c 100  사진 카테고리만 전체 실행
  provex exploit --package PACKAGE    앱 하나를 받아 전체 검사
  provex continue                   이전 시도가 없는 앱만 순서대로 검사
  provex <그룹> <명령> [옵션]          개별 기능 실행

그룹:
  app         앱 목록 수집·다운로드·설치·제거
  scan        Content Provider 정적 분석·결과 검증
  exploit     준비된 후보의 동적 검사
  continue    검토된 재개 목록에서 이전 시도를 건너뜀
  view        저장된 분석·검사 결과를 로컬 웹에서 열람

전체 처리 흐름:
  환경 점검 → 앱 수집 → 다운로드 → 설치 → 정적 분석 → 동적 검사

전체 파이프라인 옵션:

  앱 수집:
    -p, --package PACKAGE      지정한 앱 하나를 다운로드부터 검사까지 실행
    -s, --source {ps,bb}       목록 출처: Play Store 또는 버그바운티 (기본: ps)
    -c, --count N              ps 카테고리별 최대 수집 개수 (기본: 50)
    -C, --country CODE         ps 목록 조회 국가 코드 (기본: KR)
        --category CAT ...     ps 카테고리 지정 (예: PHOTOGRAPHY, 생략 시 기본 카테고리)

  동시 작업:
        --dl-workers N         동시 다운로드 작업 수 (기본: 2)
        --scan-workers N       동시 정적 분석 작업 수 (기본: 2)

  기기:
        --serial SERIAL        사용할 Android 기기 시리얼
        --adb PATH             adb 실행 파일 경로 (기본: 자동 탐색)

  단계 생략:
        --skip-collect         앱 목록 수집 생략
        --skip-download        APK 다운로드 생략
        --skip-install         기기 설치 생략
        --skip-scan            정적 분석 생략
        --skip-exploit         동적 검사 생략

  기타:
    -y, --yes                  사전 환경 점검에서 문제가 감지돼도 진행 시도
    -h, --help                 배너 없이 도움말 표시 후 종료

그룹별 상세 도움말:
  provex app --help
  provex scan --help
  provex exploit --help
  provex continue --help
  provex view --help

결과:
  output/ 아래에 앱별 분석 자료와 실행 결과를 저장합니다.
  단계를 생략하면 다음 단계에 필요한 기존 입력이 있어야 합니다.
"""


_ART = Path(__file__).with_name("assets")
TEXT_LOGO = _ART / "banner_text.txt"
LOGO_PATHS = (TEXT_LOGO, _ART / "banner_montage.ans", _ART / "banner_block.ans")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _usage_text():
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ or os.environ.get("TERM") == "dumb":
        return USAGE
    lines = []
    for line in USAGE.splitlines():
        label = line.lstrip()
        if line.endswith(":") or line.startswith("Provex — "):
            line = f"\033[1;34m{line}\033[0m"
        elif label:
            # Style command syntax in the left column, leaving the explanation plain.
            syntax, gap, description = label.partition("  ")
            if syntax.startswith(("provex", "-")) or syntax in GROUPS:
                indent = line[:len(line) - len(label)]
                syntax = re.sub(r"^provex(?: [a-z]+)?\b", r"\033[1;35m\g<0>\033[0m", syntax)
                syntax = re.sub(r"(?<!\S)--[a-z][a-z-]*", r"\033[1;36m\g<0>\033[0m", syntax)
                syntax = re.sub(r"(?<!\S)-[a-zA-Z]\b", r"\033[1;32m\g<0>\033[0m", syntax)
                syntax = re.sub(r"(?<!\S)(?:[A-Z]+\b|\d+\b|\{[^}]+\}|<[^>]+>|\[옵션\])",
                                r"\033[1;33m\g<0>\033[0m", syntax)
                if syntax in GROUPS:
                    syntax = f"\033[1;32m{syntax}\033[0m"
                line = indent + syntax + gap + description
        lines.append(line)
    return "\n".join(lines) + "\n"


def _banner():
    try:
        current = version("provex")
    except PackageNotFoundError:
        current = "dev"
    operations = list(dict.fromkeys(operation for name in SCANNERS
                                    for operation in sorted(SCANNERS[name])))
    rows = [("       =[ ", f"provex v{current}"),
            ("+ -- --=[ ", f"{len(operations)} operations - " + " - ".join(operations)),
            ("+ -- --=[ ", "by Enkibonejuseyo")]
    width = max(len(text) for _, text in rows) + 6
    # Color only a real terminal; logs and pipes must not receive escape codes.
    color = sys.stderr.isatty() and "NO_COLOR" not in os.environ
    logo_path = random.choice(LOGO_PATHS)
    logo = logo_path.read_text(encoding="utf-8").rstrip("\n")
    if color:
        logo = "\033[31m" + logo + "\033[0m" if logo_path == TEXT_LOGO else logo
        bold, reset = "\033[1m", "\033[0m"
    else:
        logo = _ANSI.sub("", logo)
        bold = reset = ""
    lines = [logo]
    lines += [f"{prefix}{bold}{text}{reset}{' ' * (width - len(text))}]" for prefix, text in rows]
    # stderr keeps stdout clean for the JSON that subcommands print.
    print("\n".join(lines) + "\n", file=sys.stderr)


def main():
    argv = sys.argv[1:]
    option_end = argv.index("--") if "--" in argv else len(argv)
    options = argv[:option_end]
    # argparse accepts unique long-option prefixes by default.
    for option in options:
        if option in ("--h", "--he", "--hel"):
            print(f"알 수 없는 옵션: {option}. 도움말은 -h 또는 --help를 사용하세요.", file=sys.stderr)
            return 2
    has_help = "-h" in options or "--help" in options
    if not has_help:
        _banner()
    if not argv or (argv[0].startswith("-") and has_help):
        print("\n" + _usage_text(), end="")
        return 0
    # 도움말이 아닌 최상위 옵션은 기존 전체 파이프라인으로 전달한다.
    if argv[0].startswith("-"):
        return run_module.main(argv)
    group, rest = argv[0], argv[1:]
    if group not in GROUPS:
        print(f"알 수 없는 그룹: {group}\n\n{_usage_text()}", end="")
        sys.exit(2)
    return GROUPS[group](rest)  # Preserve the role CLI's failure/partial exit status.


if __name__ == "__main__":
    sys.exit(main())
