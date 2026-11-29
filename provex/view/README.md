# 저장된 결과 열람

분석을 실행한 폴더에서 다음 명령을 실행하면 로컬 브라우저에 결과 목록이 열립니다.

```bash
provex view
```

기본 결과 폴더는 `output/`입니다. 다른 곳에 결과를 보관했다면 `provex view --root ./saved-output`처럼 경로를 지정합니다. 브라우저가 자동으로 열리지 않으면 터미널에 표시된 주소를 여세요. 열람을 마치면 터미널에서 `Ctrl+C`로 종료합니다.

| 확인할 내용 | 파일 |
| --- | --- |
| 전체 실행에서 앱별로 어떤 결과가 나왔는지 | `output/pipeline-summary.json` |
| 앱에서 어떤 구성요소가 발견됐는지 | `output/apks/<패키지명>/metadata.json` |
| 실행된 검사에서 어떤 결과와 근거가 기록됐는지 | `output/apks/<패키지명>/exploit-report.json` |

실행한 단계에 따라 생성되는 파일이 다릅니다. `suspected`는 추가 검토가 필요한 결과이고, `inconclusive`는 확보한 근거로 결론을 내리기 어려웠다는 뜻입니다.
