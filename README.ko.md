# Provex

[English](README.md) | [한국어](README.ko.md)

Provex는 Android APK의 Content Provider와 외부 URI를 받는 Activity를 분석하는 CLI입니다. APK에서 공개 설정, 권한, URI 및 입력 흐름을 찾고, 연결된 기기에서 검사 후보를 실행합니다. 결과와 요청 근거는 JSON으로 저장합니다.

## 설치

Python 3.10 이상이 필요합니다. 저장소 루트에서 설치합니다.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .          # MCP 서버까지: '.[mcp]'
```

앱 다운로드에는 네트워크가 필요합니다. 설치와 동적 검사에는 Android SDK Platform-Tools의 `adb`와 연결된 기기 또는 에뮬레이터가 필요합니다.

## 시작하기

### 앱 하나 검사

```bash
provex exploit --package com.example.app --serial emulator-5554
```

패키지명과 기기 시리얼을 실제 값으로 바꾸세요. Provex가 APK를 다운로드하고 기기에 설치한 뒤, 정적 분석과 동적 검사를 실행합니다. 기기가 한 대라면 `--serial`은 생략할 수 있습니다.

### 여러 앱 검사

```bash
provex --source ps --category PHOTOGRAPHY --count 10 --serial emulator-5554
```

Play Store 사진 카테고리에서 최대 10개 앱을 수집합니다. 전체 파이프라인은 **수집 → 다운로드 → 설치 → 정적 분석 → 동적 검사** 순서로 진행합니다. 각 단계는 선택한 앱 전체를 처리한 뒤 다음 단계로 넘어갑니다. 카테고리 목록은 `provex app collect --list-categories`에서 확인합니다.

### 보유한 APK만 정적 분석

```bash
mkdir -p output
provex scan collect ./my-app.apk -o output/metadata.json
provex scan targets output/metadata.json
```

이 경로에는 기기가 필요하지 않습니다. Provider와 입력 흐름은 `metadata.json`, 동적 검사 후보는 `targets.json`에 저장합니다.

### 결과 보기

```bash
provex view
```

로컬 웹뷰에서 앱별 후보와 실행 결과를 볼 수 있습니다. 다른 결과 폴더는 `provex view --root PATH`로 지정합니다.

## 명령

| 명령 | 용도 |
| --- | --- |
| `provex [옵션]` | 수집부터 동적 검사까지 전체 파이프라인 실행 |
| `provex app` | 앱 수집, 다운로드, 설치, 제거 |
| `provex scan` | APK 정적 분석과 후보 생성 |
| `provex exploit` | 준비된 후보의 기기 검사 |
| `provex continue` | 검토한 재개 목록의 앱 검사 |
| `provex view` | 저장된 결과 열람 |

`provex --help`와 각 명령의 `--help`에서 옵션을 확인할 수 있습니다. `--skip-install --skip-exploit`를 지정하면 기기 단계 없이 다운로드와 정적 분석을 실행합니다. SQLi 검사와 DB 열람 옵션은 `provex exploit sqli --help`에서 확인합니다.

## 검사와 결과

정적 분석은 Manifest, 리소스, DEX에서 Content Provider와 Activity의 입력 경로를 찾습니다. 동적 검사는 SQLi, 파일 경로 이탈, 무권한 조회, URI 권한 전달 등의 후보를 검사합니다. 준비된 SQLi 입력점의 검사에는 sqlmap을 사용합니다.

| 파일 | 내용 |
| --- | --- |
| `output/apks/<package>/metadata.json` | 앱 구성요소와 정적 분석 결과 |
| `output/apks/<package>/targets.json` | 동적 검사 후보와 준비 상태 |
| `output/apks/<package>/exploit-report.json` | 실행한 요청, 응답 및 판정 근거 |
| `output/pipeline-summary.json` | 앱별 전체 실행 요약 |

`confirmed`는 재현된 결과, `suspected`는 추가 검토가 필요한 결과, `inconclusive`는 현재 근거로 판정할 수 없는 결과입니다. 정적 분석 후보는 동적 검사 결과와 구분합니다.
전체 파이프라인은 앱을 기기에 설치하고, 동적 검사는 기기에 요청을 보냅니다. 허가된 대상과 전용 테스트 기기에서 실행하세요.

## Discord 알림

`output/webhook.txt`에 Discord 웹훅 URL을 한 줄로 저장하면 새 동적 검사 결과 중 `confirmed`와 `suspected`를 채널에 보냅니다. 알림에는 취약점 유형, 패키지명, URI·입력 위치 벡터, 정적 분석이 찾은 입력·사용 코드 위치와 식별자가 들어갑니다. 코드 위치를 찾지 못한 경우에는 그 상태를 표시합니다.

같은 결과와 판정의 로컬 재전송은 `output/discord-alerts.sent`로 막습니다. 여러 실행자는 알림의 식별자를 비교해 중복을 확인할 수 있습니다. 웹훅만으로 서로 다른 기기의 게시를 자동 차단하지는 못합니다. `output/webhook.txt`는 시크릿이므로 `.gitignore`로 추적에서 제외되어 있습니다. 직접 파일을 만들어 URL을 넣고, 커밋하지 마세요.

## 자세한 내용

- [결과 파일과 웹뷰](provex/view/README.md)
- [정적 분석과 일괄 처리](provex/cp_analysis/README.md)
- [SQLi 검사](provex/exploit/sqli/README.md)
- [파일 경로 검사](provex/exploit/path_traversal/README.md)
- [MCP 연동](provex/mcp_server/README.md)

## 제보한 CVE

- [CVE-2026-155810](https://www.cve.org/CVERecord?id=CVE-2026-155810) · Ghost Commander

## 라이선스

이 프로젝트는 [GPL-3.0-only](LICENSE)를 따릅니다.

## 기여자

- 탁승현 [@txxtuser](https://github.com/txxtuser)
- 김민규 [@minnggyuu](https://github.com/minnggyuu)
- 반승진 [@b4nd4l](https://github.com/b4nd4l)
- PM: 조우빈 [@shable00](https://github.com/shable00)
- 멘토: 김주원 [@arrester](https://github.com/arrester)
