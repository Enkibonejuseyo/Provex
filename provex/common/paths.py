#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
paths — 출력 경로 공용 관리. 모든 결과물을 output/ 한 곳에 모은다.

각 모듈이 out("results.csv") 처럼 써서 경로를 통일한다.
(import 부작용 방지를 위해 out()은 경로만 반환하고, 폴더 생성은 ensure()가 담당)
"""

import os
from pathlib import Path

OUTPUT_DIR = "output"


def out(name):
    """output/ 안의 경로 반환 (디렉터리 생성 X)."""
    return os.path.join(OUTPUT_DIR, name)


def ensure():
    """output/ 디렉터리 생성 (쓰기 전에 호출)."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)


def validate_distinct_files(file_paths):
    """Reject path aliases and existing hard links before callers write files."""
    resolved_paths, identities = set(), set()
    for file_path in file_paths:
        path = Path(file_path).resolve()
        if path in resolved_paths:
            raise ValueError("Input and output paths must refer to different files")
        resolved_paths.add(path)
        try:
            file_stat = path.stat()
        except FileNotFoundError:
            continue
        identity = (file_stat.st_dev, file_stat.st_ino)
        if identity in identities:
            raise ValueError("Input and output paths must refer to different files")
        identities.add(identity)
