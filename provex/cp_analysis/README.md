# cp_analysis

APK의 Manifest·리소스·DEX에서 Provider 정보와 query·update·delete·insert·bulkInsert·call 및
파일 읽기 입력 흐름을 추출하고, 그 정적 자료로 스캐너 후보(`targets`)·handoff·상태형 SQLi
시나리오를 준비합니다. 수집·후보 준비·handoff·시나리오 생성은 기기에 요청하지 않으며 취약점
판정은 `not_evaluated`로 유지합니다. 모듈에는 이 외에 읽기 전용 기기 접근 확인(`probe`)과
탐지 결과를 CVE 계약과 대조하는 회귀 평가(`regress`)도 포함됩니다. 기기를 건드리는 것은
`probe`뿐이며, shell UID로만 질의하고 앱 설치·권한 변경·쓰기·root를 하지 않습니다. 실제 APK
분석에는 Androguard 4.1.4가 필요하며, 프로젝트 루트에서 `python -m pip install -e .`로 함께
설치됩니다(`provex` 실행과 같은 가상환경에서).

## 사용

```python
from provex.cp_analysis import (collect_metadata, build_detection_targets,
                                build_handoff, validate_handoff, probe_access,
                                evaluate_scenario_contracts)

metadata = collect_metadata("com.cp_vuln")
targets = build_detection_targets(metadata)        # scanner 후보 + scenarios
handoff = build_handoff(metadata)
validate_handoff(handoff)
report = probe_access(metadata, serial="emulator-5554")   # 기기 접근 확인(읽기 전용)
```

Python API는 dict만 반환하고 자동 저장하지 않습니다. CLI는 파일을 생성합니다.

```bash
provex scan collect  com.cp_vuln                              # metadata.json
provex scan targets  output/apks/com.cp_vuln/metadata.json    # targets.json
provex scan handoff  output/apks/com.cp_vuln/metadata.json    # handoff.json
provex scan validate output/apks/com.cp_vuln/metadata.json    # 형식 검사만
provex scan probe    output/apks/com.cp_vuln/metadata.json    # access-report.json
provex scan regress  output/apks/com.cp_vuln/targets.json --contracts cases.json  # regression-report.json
```

전체 하위 명령·옵션(`--baseline-options`·`--fixture-recipes`·`--private-files`·`--serial`
등)은 프로젝트 루트 README의 `provex scan` 절을 참고하세요.

APK는 `output/apks/<패키지명>/<원본 파일명>.apk`에 두고, 여러 개이면
`download_manifest.json`으로 파일 목록을 명시합니다. CLI는 `-o`를 생략하면 입력 파일 옆에
저장하고(`-o`가 우선), `--stdout`은 파일 없이 JSON을 출력합니다. validate는 검증 결과만
출력하며 입력 파일 자체를 출력 경로로 지정하면 거부합니다. 같은 이름의 기존 결과는 갱신합니다.

## 디렉터리 일괄 분석

```bash
provex scan batch output/apks                 # 기본 -w 2 --mode process
provex scan batch output/apks -t 3 --mode thread
provex scan batch output/apks --resume        # 결과가 이미 있는 폴더는 건너뜀
```

지정 디렉터리 아래 앱 폴더를 재귀로 찾아 공용 `run_parallel()`로 병렬 분석합니다(`-t`는 `-w`
별칭). `--mode process`는 DEX 분석의 GIL을 피하는 선택지이고, 스레드를 늘려도 속도 향상이
보장되지는 않으며 동시 APK 수만큼 메모리가 늘어납니다. 각 앱은 완료 시 상태를 출력하고 폴더에
metadata/targets/handoff.json을 저장하며, 전체 요약은 루트의 `batch-summary.json`에 기록합니다.
한 앱의 실패는 요약에 남기고 다음 앱으로 진행하며, 실패 앱의 이전 결과는 숨김 이력 파일과
`.provex-batch-state.json`에 보관합니다.

각 앱 폴더는 APK 1개 또는 `download_manifest.json`으로 지정한 split 묶음이어야 합니다(같은
폴더의 여러 APK를 임의 판단하지 않고, 심볼릭 링크는 순회하지 않음). `-o`는 요약 파일 위치만,
`--stdout`은 개별 저장 없이 요약만 바꿉니다. `--resume`은 metadata/targets/handoff.json이 이미
있는 폴더를 재분석 없이 이전 결과(`resumed`)로 보고해 중단된 실행을 이어가며, 입력이 그대로라고
가정합니다. 종료 코드: 실패 없음 0 / 실패 앱 있음 1 / 잘못된 입력·요약 저장 실패 2. `partial`은
수집 자료와 제한을 반환한 상태이지 완전한 분석이 아닙니다.

```python
from provex.cp_analysis import collect_directory

for result in collect_directory("output/apks"):
    print(result["directory"], result["status"])
    metadata = result["metadata"]  # 실패 시 None, 원인은 result["error"]
```

## 결과 해석

- **URI 복원:** DEX의 `getString(int)`에서 리소스 문자열을 복원해 URI 조립·UriMatcher 등록에
  씁니다. Manifest authority가 숫자 리소스 참조(`@7F120065`)이면 `resources.arsc`에서 해석하되
  모든 설정의 값이 같을 때만 사용하고, 해석 실패·설정 충돌은 `MANIFEST_RESOURCE_FAILED`로 두어
  해당 Provider를 미해결 선언 처리로 제외합니다.
- **입력 흐름:** query/update/delete는 URI·where·selectionArgs·Bundle overload를 추적하고
  SQLiteDatabase·SQLiteQueryBuilder(및 Room의 `SupportSQLiteQueryBuilder`) 호출을 구분합니다.
  `ContentValues`는 데이터(`bound_values`)와 키(`column_names`)를 나누고, 바인딩된 값·
  selectionArgs는 `bound_parameter`로 공격 후보에서 제외하되 getAsString 등으로 SQL 문자열에
  전달되면 입력으로 기록합니다. insert·bulkInsert·call도 SQL/파일 sink까지 흐름을 수집합니다.
- **검사기×연산 준비 상태:** SQLi는 query/update/delete, Path Traversal은 read를 지원합니다.
  미지원 조합(예: `openFile`의 입력이 SQL로 가는 `sqli`+`read`)은 연산명을 보존한 채
  `scanner_operation_unsupported`로 검토 상태를 유지하며, handoff 검증도 이를 준비 완료로
  승격하지 않습니다.
- **쓰기 후보:** update의 `values_key`는 입력 위치로 기록하고, 정상 `update()`에서 완전한
  `ContentValues` 열과 같은 route·sink에 where가 전달되는 흐름까지 확인해야 `where="1=0"`
  no-match 기준 요청을 생성합니다. 조건이 하나라도 없으면
  `content_values_key_and_baseline_required`(또는 `provider_operation_requires_review`)로 검토를
  요청합니다. 정적 분석은 변경·삭제를 실행하지 않습니다.
- **파일 모드:** `normal_requests`의 파일 열기는 `file_mode` 원문을 보존합니다(`r`=read,
  `w/wt/wa`=write, `rw/rwt`=read_write, 미해결=unknown). 쓰기·읽기/쓰기·미해결 호출은 읽기 기준
  요청 근거로 선택하지 않습니다.
- **비공개 파일 후보:** `targets`에 `--private-files`(authority→피해 앱 데이터 디렉터리 하위
  절대 경로)를 주면 `path_traversal`·`uri_path` 대상에 `private_file_candidates`를 덧붙여, 익스플로잇
  오라클이 앱 샌드박스 경계를 넘는 임의 비공개 파일 읽기를 확정할 수 있게 합니다. 경로는 비어 있지
  않은 절대 경로여야 하며, 후보를 더할 뿐 접근 성공이나 취약점을 뜻하지 않습니다.
- **제한:** 미지원 명령에 입력 출처가 있으면 `UNMODELED_TAINTED_INSTRUCTION`으로 보존하고 낮은
  신뢰도로 검토 대상에 남깁니다. 런타임 값·reflection·분석 깊이 밖 호출은 여전히 제한입니다.
- **계약:** handoff 생성·검증은 같은 `legacy_limitations()`로 조회 옵션 호환성을 계산하므로
  옵션 변경 후 `validate_handoff()`를 다시 호출해야 합니다(표시만 바꿔 우회 불가).
  `ready_for_baseline_check`(조회 기준 준비)와 `ready_for_write_probe`(no-match guard+쓰기 흐름
  근거)는 모두 접근 성공이나 취약점을 뜻하지 않습니다.

## 상태형 SQLi 시나리오

`targets` 결과에는 독립 요청 후보(`targets`)와 별도로 `scenarios`가 있습니다. `ContentValues`
열이 SQL 식에 도달하고 같은 route에서 insert/query/delete 흐름이 관찰되면
`insert → update(values_key) → query → delete(cleanup)` 계획을 만듭니다. 정상 insert에서 완전한
`ContentValues`가 복원되지 않으면 `needs_scenario_fixture`/`insert_values_fixture_required`로
남기며(정적 후보일 뿐 기기 쓰기나 취약점 판정 아님), 모든 fixture·cleanup 근거가 확보돼야
`ready_for_scenario_probe`가 됩니다. matcher field identity를 복원하지 못했지만 동일 authority의
concrete URI가 남으면 실행 가능으로 승격하지 않고 review-only로 보존합니다.

`targets.json`은 scanner에 필요한 접근 제어·flow만 담은 compact record이고, 전체 Provider 원문이
필요한 `handoff.json`은 schema v1 호환을 위해 완전한 record를 유지합니다.

## 회귀 평가 (`regress`)

`evaluate_scenario_contracts(targets, contracts)`는 한 APK의 `targets.json`을 기계가 읽는 CVE
계약(`schema_version` 1, `cases` 배열)과 대조합니다. 각 case의 `package_name`·`apk_sha256`이
대상과 같을 때만 평가하고, authority·input_location·연산 시퀀스·insert URI 경로가 일치하는
시나리오를 찾아 기대한 탐지가 유지되는지 확인합니다. CLI는 `provex scan regress targets.json
--contracts cases.json`으로 `regression-report.json`을 만들며, 탐지 로직 변경이 알려진 사례를
놓치지 않는지 점검하는 용도입니다(기기를 건드리지 않고 취약점을 새로 판정하지도 않습니다).
