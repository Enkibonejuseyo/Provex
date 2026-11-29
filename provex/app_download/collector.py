#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
collect — 수집기(통합). 받을 패키지 목록(packages.txt)을 만든다.

  python -m provex.app_download.collector --source bb        # 버그바운티 인스코프 안드로이드 앱
  python -m provex.app_download.collector --source ps     # 플레이스토어 CP 유력 카테고리 top100(KR)

--source 는 필수(안 주면 에러). 출력은 packages.txt 하나로 통일.

소스:
  bb     : arkadiyt/bounty-targets-data(공개)에서 HackerOne/Bugcrowd/Intigriti/
           YesWeHack 의 인스코프 안드로이드 자산 → 패키지명 추출.
  ps  : Content Provider 를 많이 쓰는 카테고리(PRODUCTIVITY/BUSINESS/TOOLS)의
           TOP_FREE top100 을 gplay-scraper 로 수집(기본 국가 KR).

!! 중요 — 이건 "출발점"이지 "허가 확정"이 아니다 !!
  특히 bb 는 테스트 전 각 프로그램의 현재 스코프를 반드시 직접 확인할 것.
  ps 는 '테스트용 풀'이지 허가된 타깃이 아님(바운티 범위 아님).
"""

import argparse
import csv
import json
import re
import sys
import urllib.request
from collections import defaultdict
from io import StringIO
from provex.common import paths
from provex.app_download.collection_output import CollectionWriteError, write_snapshot

RAW_BASE = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/master/data"

# 구글 플레이 앱(비게임) 카테고리 전체. 값은 플레이 공식 enum 과 정확히 일치해야 함.
# (게임은 GAME_* 로 따로 있음. 없는 카테고리를 넣으면 Play가 0개를 돌려줄 뿐 안 죽음)
PS_ALL_CATEGORIES = [
    "ART_AND_DESIGN", "AUTO_AND_VEHICLES", "BEAUTY", "BOOKS_AND_REFERENCE",
    "BUSINESS", "COMICS", "COMMUNICATION", "DATING", "EDUCATION", "ENTERTAINMENT",
    "EVENTS", "FINANCE", "FOOD_AND_DRINK", "HEALTH_AND_FITNESS", "HOUSE_AND_HOME",
    "LIBRARIES_AND_DEMO", "LIFESTYLE", "MAPS_AND_NAVIGATION", "MEDICAL",
    "MUSIC_AND_AUDIO", "NEWS_AND_MAGAZINES", "PARENTING", "PERSONALIZATION",
    "PHOTOGRAPHY", "PRODUCTIVITY", "SHOPPING", "SOCIAL", "SPORTS", "TOOLS",
    "TRAVEL_AND_LOCAL", "VIDEO_PLAYERS", "WEATHER",
]
# --category 를 안 주면 쓸 기본값 (CP 유력 소수 — 429/용량 폭주 방지).
DEFAULT_PS_CATEGORIES = ["PRODUCTIVITY", "BUSINESS", "TOOLS"]
DEFAULT_COUNTRY = "KR"
DEFAULT_COUNT = 100

# 버그바운티 플랫폼별: 파일명, 안드로이드 자산 판별, 값 꺼내는 법
PLATFORMS = {
    "hackerone": {
        "file": "hackerone_data.json",
        "is_android": lambda a: a.get("asset_type") in ("GOOGLE_PLAY_APP_ID", "OTHER_APK")
                                and a.get("eligible_for_submission"),
        "value": lambda a: a.get("asset_identifier", ""),
    },
    "bugcrowd": {
        "file": "bugcrowd_data.json",
        "is_android": lambda a: (a.get("type") or "").lower() == "android",
        "value": lambda a: a.get("target") or a.get("uri") or a.get("name") or "",
    },
    "intigriti": {
        "file": "intigriti_data.json",
        "is_android": lambda a: (a.get("type") or "").lower() == "android",
        "value": lambda a: a.get("endpoint", ""),
    },
    "yeswehack": {
        "file": "yeswehack_data.json",
        "is_android": lambda a: (a.get("type") or "").lower()
                                in ("mobile-application-android", "mobile-application"),
        "value": lambda a: a.get("target", ""),
    },
}

PLAY_ID = re.compile(r"[?&]id=([A-Za-z0-9._]+)")                     # Play URL 안의 id=
PKG = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")      # 깔끔한 패키지명

# 끝 세그먼트가 이것 중 하나면 '도메인 의심' → 수동검토로.
DOMAIN_TLDS = {"com", "net", "org", "fr", "de", "nl", "be", "uk", "es", "it",
               "br", "ru", "pl", "se", "jp", "cn", "au", "ca", "nz", "ch",
               "at", "pt", "gov", "edu"}


def looks_like_domain(pkg):
    return pkg.rsplit(".", 1)[-1].lower() in DOMAIN_TLDS


def extract_package(text):
    """문자열에서 안드로이드 패키지명 추출. 못 뽑으면 None."""
    text = (text or "").strip()
    if not text:
        return None
    m = PLAY_ID.search(text)
    cand = m.group(1) if m else (text[:-4] if text.lower().endswith(".apk") else text)
    cand = cand.strip()
    if PKG.match(cand):
        return cand
    return None


def prog_name(program):
    return program.get("name") or program.get("handle") or program.get("url") or "?"


def fetch_json(fname):
    url = f"{RAW_BASE}/{fname}"
    req = urllib.request.Request(url, headers={"User-Agent": "proscan-collect"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


class CollectionError(RuntimeError):
    """A failed source must not replace the previous collection snapshot."""

    def __init__(self, failed_sources, completed_sources):
        self.failed_sources = tuple(failed_sources)
        self.execution_status = "partial" if completed_sources else "failed"
        super().__init__(f"Collection {self.execution_status}: "
                         f"{len(failed_sources)} source(s) failed; previous outputs preserved")


def _check_sources(failed_sources, completed_sources):
    """전부 실패면 오류(이전 결과 보존). 일부만 실패면 경고하고 받은 것으로 진행."""
    if not failed_sources:
        return
    if not completed_sources:
        raise CollectionError(failed_sources, completed_sources)
    print(f"[경고] 일부 소스 실패({', '.join(failed_sources)}) → 성공한 소스 결과로 진행")


# ---------- 소스: 버그바운티(bb) ----------
def collect_bb(platforms):
    """반환: (found: pkg->[(source, detail, url, raw)], unparsed: [(source, detail, url, raw)])"""
    found = defaultdict(list)
    unparsed = []
    failed_sources = []
    completed_sources = 0
    for plat in platforms:
        cfg = PLATFORMS[plat]
        print(f"[{plat}] {cfg['file']} 받는 중...", end=" ", flush=True)
        try:
            data = fetch_json(cfg["file"])
            if not isinstance(data, list) or any(not isinstance(program, dict) for program in data):
                raise ValueError("Invalid collection response")
        except Exception as ex:
            print(f"실패: {type(ex).__name__}")
            failed_sources.append(plat)
            continue

        src_found, src_unparsed = defaultdict(list), []   # 이 소스 임시 결과
        try:
            n_android = n_pkg = 0
            for program in data:
                pname, purl = prog_name(program), program.get("url", "")
                for asset in program.get("targets", {}).get("in_scope", []):
                    if not cfg["is_android"](asset):
                        continue
                    n_android += 1
                    raw = cfg["value"](asset)
                    pkg = extract_package(raw)
                    if pkg and not looks_like_domain(pkg):
                        src_found[pkg].append((plat, pname, purl, raw))
                        n_pkg += 1
                    else:
                        note = "  [도메인 의심]" if (pkg and looks_like_domain(pkg)) else ""
                        src_unparsed.append((plat, pname, purl, raw + note))
        except (AttributeError, KeyError, TypeError, ValueError):
            failed_sources.append(plat)
            print("실패: invalid_source_response")
            continue
        for pkg, rows in src_found.items():        # 정상 완료한 소스만 합침
            found[pkg].extend(rows)
        unparsed.extend(src_unparsed)
        completed_sources += 1
        print(f"안드로이드 자산 {n_android}개 → 패키지 {n_pkg}개 추출")
    _check_sources(failed_sources, completed_sources)
    return found, unparsed


# ---------- 소스: 플레이 CP 카테고리(ps) ----------
def collect_ps_cp(count, country, categories=None):
    """고른 카테고리의 TOP_FREE top-N 패키지명 수집. categories=플레이 enum 리스트.
    None 이면 DEFAULT_PS_CATEGORIES(CP 유력 소수) 사용. 반환: (found, [])"""
    try:
        from gplay_scraper import GPlayScraper
    except ImportError:
        sys.exit("[오류] gplay-scraper 필요: pip install gplay-scraper")

    categories = categories or DEFAULT_PS_CATEGORIES
    scraper = GPlayScraper()
    found = defaultdict(list)
    failed_sources = []
    completed_sources = 0
    for category in categories:
        print(f"[ps] {category} TOP_FREE {count}개 ({country}) 수집 중...",
              end=" ", flush=True)
        try:
            app_ids = scraper.list_get_field(
                "TOP_FREE", "appId", category=category, count=count, country=country)
            if not isinstance(app_ids, list) or any(not isinstance(item, str) for item in app_ids):
                raise ValueError("Invalid collection response")
        except Exception as ex:
            print(f"실패: {type(ex).__name__}")
            failed_sources.append(category)
            continue
        completed_sources += 1
        n_pkg = 0
        for app_id in app_ids:
            if app_id and PKG.match(app_id):
                play_url = f"https://play.google.com/store/apps/details?id={app_id}"
                found[app_id].append(("ps", category, play_url, app_id))
                n_pkg += 1
        print(f"{n_pkg}개")
    _check_sources(failed_sources, completed_sources)
    return found, []


# ---------- 출력 ----------
def write_outputs(found, unparsed, out_path):
    paths.validate_distinct_files([out_path, paths.out("targets.csv"), paths.out("unparsed.txt")])
    pkgs = sorted(found)
    packages = ("# 수집된 안드로이드 패키지 (provex app collect)\n"
                "# !! bb 소스는 테스트 전 각 프로그램의 현재 스코프를 직접 확인 !!\n"
                + "".join(pkg + "\n" for pkg in pkgs))
    targets = StringIO(newline="")
    writer = csv.writer(targets)
    writer.writerow(["package", "sources", "details", "urls"])
    for pkg in pkgs:
        rows = found[pkg]
        sources = ";".join(sorted({row[0] for row in rows}))
        details = ";".join(sorted({row[1] for row in rows}))
        urls = ";".join(sorted({row[2] for row in rows if row[2]}))
        writer.writerow([pkg, sources, details, urls])
    candidates = ("# 패키지명 자동추출 실패 — 수동검토용 (설명/비공개/파일명 등)\n"
                  + "".join(f"{source}\t{detail}\t{raw}\n" for source, detail, url, raw in unparsed))
    write_snapshot({out_path: packages.encode("utf-8"),
                    paths.out("targets.csv"): targets.getvalue().encode("utf-8-sig"),
                    paths.out("unparsed.txt"): candidates.encode("utf-8")})
    return len(pkgs)


def run_collect(source, out_path=None, platforms=None,
                count=DEFAULT_COUNT, country=DEFAULT_COUNTRY,
                categories=None,
                is_verify=False, throttle=2.0):
    """수집 전체 흐름. provex 와 main() 이 공유. 패키지 수 반환."""
    out_path = out_path or paths.out("packages.txt")
    paths.ensure()
    if source == "bb":
        found, unparsed = collect_bb(platforms or list(PLATFORMS))
    else:
        found, unparsed = collect_ps_cp(count, country, categories)

    n_pkgs = write_outputs(found, unparsed, out_path)
    print(f"\n완료: 패키지 {n_pkgs}개 (중복 제거) → {out_path}")
    print(f"      출처는 targets.csv, 수동검토 {len(unparsed)}개는 unparsed.txt")

    if is_verify:
        from provex.app_download import verifier
        print("\n[verify] 존재 검증 시작...\n")
        verification = verifier.run_verify(input_path=paths.out("unparsed.txt"), out_path=out_path,
                                           stagger=throttle)
        if verification["failed_count"]:
            print(f"[verify] 미확인 {verification['failed_count']}개는 unparsed.txt 에 남김 (수집은 계속)")
    return n_pkgs


def main():
    ap = argparse.ArgumentParser(description="통합 수집기 (버그바운티 / 플레이 CP 카테고리)")
    ap.add_argument("--source", choices=["bb", "ps"],
                    help="수집 소스 (필수, --list-categories 쓸 땐 생략 가능): "
                         "bb=버그바운티, ps=CP유력 카테고리 top100")
    ap.add_argument("-o", "--out", default=paths.out("packages.txt"), help="패키지명 출력 파일")
    ap.add_argument("-p", "--platforms", nargs="+", default=list(PLATFORMS),
                    choices=list(PLATFORMS), help="[bb] 수집할 플랫폼 (기본: 전부)")
    ap.add_argument("--count", type=int, default=DEFAULT_COUNT,
                    help="[ps] 카테고리별 수집 개수 (기본 100)")
    ap.add_argument("--country", default=DEFAULT_COUNTRY,
                    help="[ps] 국가 코드 (기본 KR)")
    ap.add_argument("--category", nargs="+", metavar="CAT", type=str.upper,
                    choices=PS_ALL_CATEGORIES,
                    help="[ps] 수집할 카테고리 (여러 개 가능, 대소문자 무관, "
                         "생략 시 기본 소수)")
    ap.add_argument("--list-categories", action="store_true",
                    help="[ps] 선택 가능한 카테고리를 출력하고 종료")
    ap.add_argument("--verify", action="store_true",
                    help="[bb] 수집 후 verifier로 unparsed Play 존재 검증")
    ap.add_argument("--throttle", type=float, default=2.0,
                    help="[bb --verify] 검증 시작 시차(초)")
    args = ap.parse_args()

    if args.list_categories:
        print("선택 가능한 카테고리:")
        for cat in PS_ALL_CATEGORIES:
            print(f"  {cat.lower()}")
        return
    if not args.source:
        ap.error("--source 는 필수입니다 (bb 또는 ps)")

    run_collect(source=args.source, out_path=args.out, platforms=args.platforms,
                count=args.count, country=args.country, categories=args.category,
                is_verify=args.verify, throttle=args.throttle)


if __name__ == "__main__":
    main()
