"use strict";

const content = document.getElementById("content");
const notice = document.getElementById("notice");
const scanProgress = document.getElementById("scan-progress");
const params = new URLSearchParams(location.search);
const selectedTarget = params.get("target");
const onTargets = location.pathname === "/targets";
const languageKey = "provex.view.language";
let language;
try { language = localStorage.getItem(languageKey); } catch (_) { /* Continue with browser language. */ }
if (language !== "ko" && language !== "en") language = navigator.language.toLowerCase().startsWith("ko") ? "ko" : "en";
let searchTerm = "";
let liveProgress = {active:false, apps:{}};
let overviewData = null;
function tr(en, ko) { return language === "ko" ? ko : en; }
function applyLanguage() {
  document.documentElement.lang = language;
  document.title = `Provex · ${tr("Findings", "조사 결과")}`;
  document.querySelector(".skip").textContent = tr("Skip to main content", "본문으로 이동");
  document.querySelector(".sidebar").setAttribute("aria-label", tr("Main navigation", "주 메뉴"));
  document.getElementById("nav-home").textContent = tr("Dashboard", "대시보드");
  document.getElementById("nav-targets").textContent = tr("Targets", "대상 목록");
  document.getElementById("refresh").textContent = tr("Refresh", "새로고침");
  const languageSelect = document.getElementById("languageSelect");
  languageSelect.value = language;
  languageSelect.setAttribute("aria-label", tr("Language", "언어"));
  const loading = content.querySelector(".loading");
  if (loading) loading.textContent = tr("Loading results…", "결과를 불러오는 중…");
}
document.getElementById(onTargets || selectedTarget ? "nav-targets" : "nav-home").setAttribute("aria-current", "page");
document.getElementById("refresh").addEventListener("click", () => location.reload());
document.getElementById("languageSelect").addEventListener("change", event => {
  language = event.target.value;
  try { localStorage.setItem(languageKey, language); } catch (_) { /* Keep this tab's choice. */ }
  applyLanguage();
  load();
});
applyLanguage();

function node(tag, className, value) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (value !== undefined && value !== null) element.textContent = String(value);
  return element;
}
function link(label, href, className) {
  const element = node("a", className);
  element.append(label);
  element.href = href;
  return element;
}
function add(parent, ...children) { children.forEach(child => parent.append(child)); return parent; }
function text(value, fallback = tr("Unknown", "미확인")) { return value === null || value === undefined || value === "" ? fallback : String(value); }
function targetName(app) {
  const name = document.createDocumentFragment();
  if (app.app_name && app.app_name !== app.package_name)
    add(name, node("span", "app-name", `[${app.app_name}]`), ` ${app.package_name}`);
  else name.append(node("span", "app-name", app.package_name));
  return name;
}
function appContext(app) {
  const parts = [];
  if (app.version_name) parts.push(`${tr("Version", "앱 버전")} ${app.version_name}`);
  if (app.scanners.length) parts.push(app.scanners.map(scanner =>
    `${scannerName(scanner)} ${app.record_count ? tr("scan", "검사") : tr("candidate", "후보")}`).join(" · "));
  return parts;
}
function appCounts(app) {
  const parts = [app.report_only ?
    tr(`${app.provider_count} Provider${app.provider_count === 1 ? "" : "s"} in scan records`, `검사 기록의 Provider ${app.provider_count}개`) :
    tr(`${app.provider_count} Provider${app.provider_count === 1 ? "" : "s"}`, `Provider ${app.provider_count}개`)];
  const candidates = app.point_count + app.scenario_count;
  if (app.has_targets) parts.push(tr(`${candidates} candidate${candidates === 1 ? "" : "s"}`,
    `후보 ${app.point_count + app.scenario_count}건`));
  if (app.record_count) parts.push(tr(`${app.record_count} execution record${app.record_count === 1 ? "" : "s"}`,
    `실행 기록 ${app.record_count}건`));
  return parts.join(" · ");
}
function executionSummary(app) {
  if (!app.record_count) {
    if (liveProgress.apps?.[app.package_name])
      return tr("ADB capture in this run · vulnerability verdict pending", "이번 실행의 ADB 캡처 있음 · 취약점 판정 전");
    if (liveProgress.active)
      return tr("Dynamic scan batch running · app result pending", "동적 검사 배치 진행 중 · 앱 결과 대기");
    return app.report_only || app.scan_status ?
      tr("No execution records", "실행 기록 없음") : tr("Before dynamic scan", "동적 검사 전");
  }
  return tr(`${app.completed_count} of ${app.record_count} scan${app.record_count === 1 ? "" : "s"} completed`,
    `${app.record_count}건 중 ${app.completed_count}건 완료`);
}
function scannerName(value) {
  return ({sqli:"SQLi", path_traversal:"Path Traversal", unauthorized_query:"Unauthorized Query",
    consumer_file_write:"Consumer File Write", intent_grant:"Intent Grant",
    encoded_uri_query:"Encoded URI Query"})[value] || value;
}
function badge(value, kind) { return node("span", `chip ${kind || "quiet"}`, value); }
function verdict(value, scanner, reason, observationStatus) {
  if (scanner === "sqli") {
    if (value === "confirmed") return [tr("is vulnerable", "SQLi 취약점 확인"), "danger"];
    if (value === "suspected" && reason === "sqlmap_confirmed_injection")
      return [tr("is injectable (sqlmap)", "sqlmap이 SQLi 지점 탐지"), "warn"];
    if (value === "suspected") return [tr("might be injectable", "SQLi 가능성 있음"), "warn"];
    if (value === "not_found_in_tested_scope")
      return [tr("does not appear to be injectable", "검사 범위에서 SQLi 미발견"), "neutral"];
  }
  if (value === "inconclusive" && observationStatus)
    return [tr("Observed; impact unverified", "동작 관찰됨 · 영향 미확인"), "neutral"];
  return ({confirmed:[tr("Confirmed vulnerability", "확정 취약점"), "danger"],
    suspected:[tr("Needs review", "검토 대상"), "warn"],
    not_found_in_tested_scope:[tr("Not found in tested scope", "검사 범위 내 미발견"), "neutral"],
    inconclusive:[tr("Insufficient evidence", "근거 부족"), "quiet"]})[value] || [tr("Not run", "미실행"), "quiet"];
}
function status(value) {
  return ({ready_for_baseline_check:tr("Ready for baseline check", "기준 응답 확인 준비"),
    ready_for_write_probe:tr("Ready for write probe", "쓰기 검사 준비"),
    ready_for_scenario_probe:tr("Ready for scenario probe", "시나리오 검사 준비"),
    needs_baseline_or_review:tr("Needs baseline or review", "기준 응답 또는 검토 필요"),
    needs_scenario_fixture:tr("Needs scenario fixture", "시나리오 구성 필요")})[value] || text(value);
}
function executionState(value) {
  return ({completed:tr("completed", "완료"), partial:tr("partial", "일부 완료"),
    stopped:tr("stopped", "중단"), skipped:tr("skipped", "건너뜀"),
    not_requested:tr("not requested", "요청하지 않음"),
    provider_error:tr("Provider error", "Provider 오류"),
    adb_error:tr("ADB error", "ADB 오류"), timeout:tr("timeout", "시간 초과")})[value] || text(value);
}
function locationName(value) {
  return ({uri_path:tr("URI path", "URI 경로"), path:tr("URI path", "URI 경로"),
    uri:tr("full URI", "전체 URI"), query:tr("URI query parameter", "URI query 인자"),
    values_key:"ContentValues key"})[value] ||
    text(value, tr("location unknown", "입력 위치 미확인"));
}
function heading(kicker, title, lead) {
  const wrap = node("div", "page-head");
  const block = node("div");
  add(block, node("span", "section-label", kicker), add(node("h1"), title), node("p", "page-lead", lead));
  return add(wrap, block);
}
function panel(title) {
  const body = node("section", "panel");
  const head = node("div", "panel-head");
  add(head, node("h2", "", title)); add(body, head);
  return body;
}
function stat(value, label, hint, kind) {
  const item = node("div", `stat ${kind || ""}`);
  add(item, node("span", "label", label), node("strong", "value", value), node("span", "hint", hint));
  return item;
}
function appRow(app) {
  const row = node("div", "list-row");
  const left = node("div");
  add(left, link(targetName(app), `/?target=${encodeURIComponent(app.id)}`, "list-title"),
    node("span", "list-sub", [...appContext(app), appCounts(app), executionSummary(app)].join(" · ")));
  const chips = node("div", "chips");
  if (app.counts.confirmed) chips.append(badge(`${tr("Confirmed vulnerabilities", "확정 취약점")} ${app.counts.confirmed}`, "danger"));
  if (app.counts.suspected) chips.append(badge(`${tr("Needs review", "검토 대상")} ${app.counts.suspected}`, "warn"));
  if (app.counts.inconclusive) chips.append(badge(`${tr("Insufficient evidence", "근거 부족")} ${app.counts.inconclusive}`));
  if (!app.counts.confirmed && !app.counts.suspected && app.counts.not_found_in_tested_scope)
    chips.append(badge(tr("Not found in tested scope", "검사 범위 내 미발견"), "neutral"));
  return add(row, left, chips);
}
function showWarnings(warnings) {
  if (!warnings.length) return;
  notice.hidden = false;
  notice.textContent = `${tr("Some result files could not be read", "일부 결과 파일을 읽지 못했습니다")}: ${warnings.slice(0, 3).join(" · ")}`;
}
function home(data) {
  document.getElementById("breadcrumb").textContent = tr("Dashboard", "대시보드");
  content.replaceChildren(heading(tr("OVERVIEW", "개요"), tr("Investigation results", "조사 결과"),
    tr("Review saved static analysis and dynamic scan results by target.", "대상별 정적 분석과 동적 검사 결과를 확인합니다.")));
  const stats = node("section", "stats", undefined); stats.setAttribute("aria-label", tr("Investigation summary", "조사 요약"));
  add(stats, stat(data.summary.apps, tr("Investigation records", "조사 기록"), tr("Saved targets", "저장된 대상")),
    stat(data.summary.scanners.length, tr("Scan modules", "검사 모듈"),
      data.summary.scanners.map(scannerName).join(" · ") || tr("No scan modules", "검사 모듈 없음")),
    stat(data.summary.confirmed, tr("Confirmed vulnerabilities", "확정 취약점"),
      tr("Confirmed findings", "확인된 취약점"), "danger"),
    stat(data.summary.suspected, tr("Needs review", "검토 대상"),
      tr("Positive signals to check", "추가 확인이 필요한 결과"), "warn"),
    stat(data.summary.inconclusive, tr("Insufficient evidence", "근거 부족"),
      tr("Scan results without enough evidence", "판정 근거가 부족한 검사")));
  content.append(stats);
  const title = node("div", "section-title");
  add(title, node("h2", "", tr("Target overview", "대상 현황")), link(tr("View all targets →", "전체 대상 보기 →"), "/targets")); content.append(title);
  const apps = panel(tr("Saved Targets", "저장된 대상"));
  if (data.apps.length) data.apps.slice(0, 8).forEach(app => apps.append(appRow(app)));
  else apps.append(node("p", "empty", tr("No results yet. Run provex scan to create metadata.json.",
    "표시할 결과가 없습니다. provex scan으로 metadata.json을 생성하세요.")));
  content.append(apps);
}
function table(headers) {
  const wrap = node("div", "panel table-wrap"); const table = node("table");
  const thead = node("thead"); const row = node("tr");
  headers.forEach(title => row.append(node("th", "", title)));
  thead.append(row); table.append(thead, node("tbody")); wrap.append(table);
  return [wrap, table.querySelector("tbody")];
}
function targetList(data) {
  document.getElementById("breadcrumb").textContent = tr("Targets", "대상 목록");
  content.replaceChildren(heading(tr("TARGET INVENTORY", "대상 현황"), tr("Targets", "대상 목록"),
    tr("Explore Content Providers, injection points, and dynamic scan findings by app.",
      "앱별 Content Provider, 입력 위치와 동적 검사 결과를 확인합니다.")));
  const header = node("div", "page-head");
  const search = node("input", "search"); search.type = "search";
  search.placeholder = tr("Search package name", "패키지명 검색");
  search.setAttribute("aria-label", tr("Search package name", "패키지명 검색"));
  search.value = searchTerm; header.append(search); content.append(header);
  const [wrap, body] = table([tr("Target", "대상"), tr("Analysis summary", "분석 정보"),
    tr("Scan verdict", "검사 판정"), tr("Execution status", "실행 상태")]); content.append(wrap);
  function render() {
    body.replaceChildren(); searchTerm = search.value; const needle = searchTerm.trim().toLowerCase();
    const found = data.apps.filter(app => app.package_name.toLowerCase().includes(needle));
    for (const app of found) {
      const row = node("tr"); const name = node("td");
      add(name, link(targetName(app), `/?target=${encodeURIComponent(app.id)}`, "list-title"),
        node("span", "list-sub", appContext(app).join(" · ")));
      const result = node("td");
      if (app.counts.confirmed) result.append(badge(`${tr("Confirmed vulnerabilities", "확정 취약점")} ${app.counts.confirmed}`, "danger"));
      if (app.counts.suspected) result.append(badge(`${tr("Needs review", "검토 대상")} ${app.counts.suspected}`, "warn"));
      if (app.counts.inconclusive) result.append(badge(`${tr("Insufficient evidence", "근거 부족")} ${app.counts.inconclusive}`));
      if (!app.counts.confirmed && !app.counts.suspected && app.counts.not_found_in_tested_scope)
        result.append(badge(tr("Not found in tested scope", "검사 범위 내 미발견")));
      const execution = node("td", "", executionSummary(app));
      execution.dataset.livePackage = app.package_name;
      add(row, name, node("td", "", appCounts(app)), result, execution);
      body.append(row);
    }
    if (!found.length) { const row = node("tr"); const cell = node("td", "empty",
      tr("No matching Targets.", "일치하는 대상이 없습니다.")); cell.colSpan = 4; row.append(cell); body.append(row); }
  }
  search.addEventListener("input", render); render();
}
function meta(label, value, mono) {
  const item = node("div", "meta-item");
  add(item, node("span", "", label), node("strong", mono ? "mono" : "", text(value))); return item;
}
function proofRequest(request, label) {
  const item = node("div", "proof-request");
  item.append(node("strong", "", label));
  if (request.uri) item.append(node("code", "", `${text(request.operation, "query")} ${request.uri}`));
  if (request.value !== undefined && request.value !== null)
    item.append(node("p", "small", `${tr("Injected value", "주입 값")}: ${request.value}`));
  if (request.parameters && Object.keys(request.parameters).length)
    item.append(node("pre", "", JSON.stringify(request.parameters, null, 2)));
  if (request.status || request.response_class)
    item.append(node("p", "small", `${tr("Response", "응답")}: ${executionState(request.status)}${request.response_class ?
      ` · ${({rows:tr("rows returned", "행 반환"), empty:tr("empty", "빈 응답"),
        sql_error:tr("SQL error", "SQL 오류")})[request.response_class] || request.response_class}` : ""}`));
  if (request.response_excerpt) item.append(node("pre", "", request.response_excerpt));
  if (request.sha256) item.append(node("code", "", `SHA-256 ${request.sha256}`));
  if (request.byte_length !== null && request.byte_length !== undefined)
    item.append(node("p", "small", tr(`${request.byte_length} bytes`, `${request.byte_length}바이트`)));
  if (request.matched === true) item.append(node("p", "small", tr("Reference bytes matched", "기준 파일의 바이트와 일치")));
  return item;
}
function proofCard(record, embedded = false) {
  const proof = record?.proof;
  if (!proof) return null;
  const box = node(embedded ? "div" : "details", "proof");
  if (embedded) box.append(node("h4", "", tr("Request and response evidence", "검사 요청과 응답")));
  else {
    box.open = record.finding_status === "suspected" || record.finding_status === "confirmed";
    box.append(node("summary", "", tr("Request and response evidence", "검사 요청과 응답")));
  }
  if (proof.kind === "sqlmap") {
    for (const point of proof.injection_points || []) {
      if (point.type || point.title) box.append(node("p", "small", [point.type, point.title].filter(Boolean).join(" · ")));
      if (point.payload) box.append(node("pre", "", `${tr("sqlmap payload", "sqlmap payload")}: ${point.payload}`));
    }
    if (proof.dbms) box.append(node("p", "small", `DBMS: ${proof.dbms}`));
    for (const message of proof.messages || []) box.append(node("p", "small", message));
    const requests = proof.requests || [];
    if ((proof.injection_points || []).some(point => point.payload?.startsWith("inj=")))
      box.append(node("p", "small muted", tr("inj is the local sqlmap adapter parameter. It is not a Content Provider parameter.",
        "inj는 sqlmap 연결용 내부 인자이며 Content Provider 인자가 아닙니다.")));
    if (requests.length) {
      const values = (proof.injection_points || []).map(point => point.payload?.startsWith("inj=") ?
        point.payload.slice(4) : null).filter(Boolean);
      const selected = requests.filter(request => values.includes(request.value));
      for (const request of (selected.length ? selected : requests.slice(0, 2)).slice(0, 4))
        box.append(proofRequest(request, tr("Relevant Provider request", "관련 Provider 요청")));
      const all = node("details", "proof-all");
      all.append(node("summary", "", tr(`Show all ${requests.length} Provider requests`,
        `Provider 요청 ${requests.length}건 모두 보기`)));
      requests.forEach((request, index) => all.append(proofRequest(request, `#${index + 1}`)));
      box.append(all);
    } else box.append(node("p", "small muted", tr("Per-request Provider responses were not saved in this report.",
      "이 보고서에는 요청별 Provider 응답 기록이 없습니다.")));
  } else if (proof.kind === "write") {
    if (proof.baseline) box.append(proofRequest(proof.baseline, tr("Baseline request", "기준 요청")));
    if (proof.probe) box.append(proofRequest(proof.probe, tr("Mutated request", "변형 요청")));
    if (!proof.baseline && !proof.probe) return null;
  } else if (proof.kind === "file") {
    for (const reference of proof.references || [])
      box.append(node("p", "small", `${tr("Reference file", "비교 기준 파일")}: ${text(reference.path)}${reference.sha256 ?
        ` · SHA-256 ${reference.sha256}` : ""}${reference.outside_declared_roots === true ?
        tr(" · outside declared roots", " · 선언된 경로 범위 밖") : ""}`));
    const requests = proof.requests || [];
    const matched = requests.filter(request => request.matched);
    for (const request of (matched.length ? matched : requests.slice(0, 2)))
      box.append(proofRequest(request, tr("Provider read", "Provider 파일 읽기")));
    if (requests.length > 2) {
      const all = node("details", "proof-all");
      all.append(node("summary", "", tr(`Show all ${requests.length} reads`, `파일 읽기 ${requests.length}건 모두 보기`)));
      requests.forEach((request, index) => all.append(proofRequest(request, `#${index + 1}`)));
      box.append(all);
    }
    if (!requests.length && !(proof.references || []).length) return null;
  } else if (proof.kind === "private_file") {
    box.append(node("p", "small", proof.verification_scope === "adb_shell" ?
      tr("ADB shell could not read the file directly; the Provider returned matching bytes. Ordinary-app access was not tested.",
        "ADB shell의 직접 읽기는 거부됐고 Provider가 원본과 일치하는 바이트를 반환했습니다. 일반 앱 접근은 확인하지 않았습니다.") :
      tr("Ordinary app could not read the file directly; the Provider returned matching bytes.",
        "일반 앱의 직접 읽기는 거부됐고, Provider가 원본과 일치하는 바이트를 반환했습니다.")));
    box.append(node("p", "small mono", `${text(proof.path)} · ${text(proof.byte_length)} bytes · SHA-256 ${text(proof.sha256)}`));
    box.append(node("p", "small", `${tr("Caller UID", "호출 UID")}: ${text(proof.caller_uid)}`));
  } else if (proof.kind === "file_write") {
    if (proof.component) box.append(node("p", "small", `${tr("Component", "Component")}: ${proof.component}`));
    if (proof.payload) box.append(node("pre", "", `${tr("Payload", "Payload")}: ${proof.payload}`));
    box.append(node("p", "small", `${tr("Baseline files", "기준 파일")}: ${(proof.baseline_files || []).join(", ")}`));
    box.append(node("p", "small", `${tr("Observed files", "확인된 파일")}: ${(proof.observed_files || []).join(", ")}`));
  } else if (proof.kind === "provider_query") {
    box.append(node("p", "small", proof.issued ?
      `${tr("Method", "호출")}: ContentResolver.query(${text(proof.uri)})` :
      tr("Provider query was not started", "Provider query 요청이 시작되지 않았습니다.")));
    box.append(node("p", "small", `${tr("Check", "검사 방식")}: ${tr("ordinary-app URI query", "일반 앱의 URI 조회")}`));
    if (proof.request?.parameters)
      box.append(node("pre", "", JSON.stringify(proof.request.parameters, null, 2)));
    else box.append(node("p", "small muted", tr("Request arguments were not saved in this report.",
      "이 보고서에는 요청 인자가 저장되지 않았습니다.")));
    if (proof.caller_uid !== null && proof.caller_uid !== undefined)
      box.append(node("p", "small", `${tr("Caller UID", "호출 UID")}: ${proof.caller_uid}`));
    if (proof.sampled_rows !== null && proof.sampled_rows !== undefined)
      box.append(node("p", "small", `${tr("Response", "응답")}: ${tr(`${proof.sampled_rows} rows`, `${proof.sampled_rows}행`)} · ${tr("columns", "열")}: ${(proof.columns || []).join(", ") || tr("none", "없음")}`));
    box.append(node("p", "small muted", tr("Only the row count and column names were saved. A returned row does not confirm unauthorized data exposure.",
      "행 수와 열 이름만 저장했습니다. 행 반환만으로 무단 정보 노출을 확정할 수 없습니다.")));
  } else {
    if (!Object.keys(proof.facts || {}).length) return null;
    const labels = {uri:"URI", component:"Component", caller_uid:"caller UID",
      transport:tr("Transport", "요청 방식"), columns:tr("Columns", "열"),
      sampled_rows:tr("Returned rows", "반환 행"), rows_truncated:tr("Rows truncated", "행 일부만 수집"),
      result_code:tr("Result code", "결과 코드"), before_read:tr("Read access before", "요청 전 읽기 권한"),
      before_write:tr("Write access before", "요청 전 쓰기 권한"),
      after_read:tr("Read access after", "요청 후 읽기 권한"),
      after_write:tr("Write access after", "요청 후 쓰기 권한"),
      returned_read_flag:tr("Returned read flag", "반환된 읽기 플래그"),
      returned_write_flag:tr("Returned write flag", "반환된 쓰기 플래그"),
      returned_uri_matches:tr("Returned URI matches", "반환된 URI 일치")};
    for (const [key, value] of Object.entries(proof.facts))
      box.append(node("p", "small", `${labels[key] || key}: ${typeof value === "object" ?
        JSON.stringify(value) : String(value)}`));
  }
  return box;
}
function inputDescription(record) {
  if (record.scanner === "unauthorized_query")
    return tr("Content Provider URI access check", "Content Provider URI 접근 검사");
  if (record.input_location) {
    const position = Number.isInteger(record.input_index) ? `[${record.input_index}]` : "";
    return `${locationName(record.input_location)}${position}${record.input_key ? ` · ${record.input_key}` : ""}`;
  }
  const baseline = record.proof?.baseline?.parameters || {};
  const probe = record.proof?.probe?.parameters || {};
  const before = Object.keys(baseline.values || {});
  const after = Object.keys(probe.values || {});
  if (before.join() !== after.join() && before.length && after.length)
    return `ContentValues key: ${before.join(", ")} → ${after.join(", ")}`;
  for (const field of ["where", "sort", "projection"])
    if (baseline[field] !== undefined && JSON.stringify(baseline[field]) !== JSON.stringify(probe[field]))
      return `${field}: ${JSON.stringify(baseline[field])} → ${JSON.stringify(probe[field])}`;
  return tr("Not saved in this report", "이 보고서에 입력 위치가 기록되지 않음");
}
function pointCard(point) {
  const item = node("article", "point"); const top = node("div", "point-top");
  const name = `${scannerName(point.scanner)} · ${text(point.operation)} · ${locationName(point.location)}`;
  add(top, node("span", "point-title", name), badge(status(point.status), point.status && point.status.startsWith("ready") ? "neutral" : "warn"));
  add(item, top, node("p", "uri", text(point.uri, tr("URI unknown", "URI 정보 없음"))));
  const grid = node("dl", "point-grid");
  for (const [label, value] of [["index", point.index], ["key", point.key],
    ["sample_value", point.sample_value], ["projection", point.projection],
    ["where", point.where], ["sort", point.sort]]) {
    if (value === null || value === undefined || value === "") continue;
    const block = node("div"); add(block, node("dt", "", label === "sample_value" ?
      tr("sample value", "예시값") : label), node("dd", "mono", text(value))); grid.append(block);
  }
  if (grid.childElementCount) item.append(grid);
  if (point.source || point.sink_api) {
    const details = node("details"); const summary = node("summary", "", tr("Static evidence", "정적 분석 근거")); details.append(summary);
    if (point.source) details.append(node("code", "", `${tr("Input location", "입력 위치")}: ${JSON.stringify(point.source)}`));
    if (point.sink_api) details.append(node("code", "", `${tr("Sink API", "처리 API")}: ${point.sink_api}`));
    if (point.sink) details.append(node("code", "", `${tr("Sink location", "처리 위치")}: ${JSON.stringify(point.sink)}`));
    item.append(details);
  }
  const result = node("div", "result-line"); const pair = verdict(point.result?.finding_status, point.scanner, point.result?.reason, point.result?.observation_status);
  add(result, badge(pair[0], pair[1]));
  if (point.result) add(result, node("span", "muted", `${tr("Execution", "실행")} ${executionState(point.result.execution_status)} · ${tr(`${text(point.result.request_count, "0")} requests`, `요청 ${text(point.result.request_count, "0")}회`)}`));
  item.append(result);
  const proof = proofCard(point.result);
  if (proof) item.append(proof);
  return item;
}
function providerCard(provider, reportOnly) {
  const card = node("section", "panel provider"); const head = node("div", "panel-head provider-head");
  const left = node("div");
  left.append(node("h2", "mono", text(provider.authority)));
  if (provider.name) left.append(node("p", "small muted", provider.name));
  const info = node("div", "provider-info");
  if (provider.has_metadata) add(info,
    badge(provider.exported === true ? "exported" : provider.exported === false ?
      tr("not exported", "exported 아님") : tr("exported: unknown", "exported 정보 없음")),
    badge(tr(`${provider.flow_count} input flow${provider.flow_count === 1 ? "" : "s"}`, `입력 흐름 ${provider.flow_count}건`)));
  const candidateCount = provider.points.length + provider.scenario_count;
  if (candidateCount) info.append(badge(tr(`${candidateCount} scan candidate${candidateCount === 1 ? "" : "s"}`,
    `검사 후보 ${candidateCount}건`)));
  if (provider.record_count) info.append(badge(tr(`${provider.record_count} execution record${provider.record_count === 1 ? "" : "s"}`,
    `실행 기록 ${provider.record_count}건`)));
  if (info.childElementCount) left.append(info);
  head.append(left); card.append(head);
  const body = node("div", "provider-body");
  if (provider.has_metadata) {
    const permission = value => text(value, tr("not declared", "선언 없음"));
    body.append(node("p", "small muted", `readPermission: ${permission(provider.read_permission)} · writePermission: ${permission(provider.write_permission)}`));
  } else body.append(node("p", "small muted", tr("No static analysis data", "정적 분석 정보 없음")));
  body.append(node("h3", "", reportOnly ?
    tr("Content Provider addresses tested", "검사한 Content Provider 주소") :
    tr("Content URI candidates", "Content URI 후보")));
  const uris = node("div", "uri-list");
  if (provider.uri_candidates.length) provider.uri_candidates.forEach(uri => uris.append(node("code", "", uri)));
  else uris.append(node("span", "muted small", tr("No URI data saved.", "URI 정보 없음")));
  body.append(uris); card.append(body);
  if (provider.uri_matchers.length) {
    const patterns = node("details"); patterns.append(node("summary", "", `${provider.uri_matchers.length} URI matcher patterns`));
    provider.uri_matchers.forEach(pattern => patterns.append(node("code", "", typeof pattern === "string" ? pattern : JSON.stringify(pattern))));
    body.append(patterns);
  }
  if (!reportOnly) {
    const pointHead = node("div", "panel-head"); pointHead.append(node("h3", "", tr("Injection points / scans", "입력 위치와 검사"))); card.append(pointHead);
    const points = node("div", "panel-body point-list");
    if (provider.points.length) provider.points.forEach(point => points.append(pointCard(point)));
    else points.append(node("p", "empty", provider.scenario_count ?
      tr("SQLi scenarios appear below.", "SQLi 시나리오는 아래에 표시됩니다.") : provider.record_count ?
      tr("Execution records appear below. Input location needs a Targets document.",
        "실행 기록은 아래에 표시됩니다. 입력 위치 정보는 대상 문서가 필요합니다.") :
      tr("No scan candidates for this Content Provider.", "이 Content Provider의 검사 후보가 없습니다.")));
    card.append(points);
  }
  return card;
}
function detail(app) {
  document.getElementById("breadcrumb").replaceChildren(targetName(app));
  content.replaceChildren(link(tr("← Targets", "← 대상 목록"), "/targets", "back"),
    heading(tr("TARGET PROFILE", "대상 상세"), targetName(app),
      app.report_only ? tr("Review saved dynamic scan results.", "저장된 동적 검사 결과를 확인합니다.") :
        tr("Review injection points from static analysis and saved dynamic scan findings.",
          "정적 분석에서 찾은 입력 위치와 저장된 동적 검사 결과를 확인합니다.")));
  const grid = node("div", "meta-grid");
  if (app.version_name) grid.append(meta(tr("App version", "앱 버전"), app.version_name));
  if (app.version_code !== null && app.version_code !== undefined)
    grid.append(meta("versionCode", app.version_code));
  grid.append(meta(app.report_only ? tr("Providers in scan records", "검사 기록의 Provider") :
    "Content Providers", app.provider_count));
  if (app.has_targets) grid.append(meta(tr("Scan candidates", "검사 후보"), app.point_count + app.scenario_count));
  if (app.record_count) grid.append(meta(tr("Execution records", "실행 기록"), app.record_count));
  content.append(grid);
  if (app.apk_sha256) content.append(node("p", "note mono", `APK SHA-256  ${app.apk_sha256}`));
  content.append(node("p", "note mono", `${app.report_only ? tr("Source report", "원본 보고서") :
    app.source.startsWith("apks.prev-") ? tr("Archived analysis folder", "이전 분석 폴더") :
    tr("Analysis folder", "분석 폴더")}: ${app.source}`));
  const title = node("div", "section-title"); add(title, node("h2", "", app.report_only ?
    tr("Providers in scan records", "검사 기록의 Provider") : "Content Providers")); content.append(title);
  const active = app.providers.filter(provider => provider.points.length || provider.scenario_count || provider.record_count);
  const other = app.providers.filter(provider => !provider.points.length && !provider.scenario_count && !provider.record_count);
  if (active.length) active.forEach(provider => content.append(providerCard(provider, app.report_only)));
  if (other.length) {
    const folded = node("details", "other-providers");
    folded.append(node("summary", "", tr(`Show ${other.length} Content Providers without scan candidates`,
      `검사 후보가 없는 Content Provider ${other.length}개 보기`)));
    other.forEach(provider => folded.append(providerCard(provider, app.report_only)));
    content.append(folded);
  }
  if (!app.providers.length) content.append(node("p", "empty panel", tr("No Content Provider data saved.", "저장된 Content Provider 정보가 없습니다.")));
  if (app.scenarios.length) {
    const section = panel(tr("SQLi scenarios", "SQLi 시나리오"));
    for (const scenario of app.scenarios) {
      const row = node("div", "list-row"); const left = node("div");
      add(left, node("span", "list-title mono", text(scenario.id)),
        node("span", "list-sub", `${scenario.operations.join(" → ")} · ${status(scenario.status)}`),
        node("span", "list-sub mono", `${text(scenario.uri, tr("URI unknown", "URI 정보 없음"))} · ${locationName(scenario.input_location)}${scenario.key ? ": " + scenario.key : ""}`));
      if (scenario.result) left.append(node("span", "list-sub", `${tr(`${text(scenario.result.request_count, "0")} requests`, `요청 ${text(scenario.result.request_count, "0")}회`)} · ${executionState(scenario.result.execution_status)}${scenario.result.state_restored === true ? tr(" · state restored", " · 상태 복원 완료") : ""}`));
      const proof = proofCard(scenario.result);
      if (proof) left.append(proof);
      const pair = verdict(scenario.result?.finding_status, "sqli", scenario.result?.reason); add(row, left, badge(pair[0], pair[1])); section.append(row);
    }
    content.append(section);
  }
  const linkedTargets = new Set(app.providers.flatMap(provider => provider.points.map(point => point.target_index)));
  const linkedScenarios = new Set(app.scenarios.map(scenario => scenario.id));
  const standalone = app.results.filter(result => !linkedTargets.has(result.target_index) &&
    !linkedScenarios.has(result.scenario_id));
  if (standalone.length) {
    const section = panel(tr("Execution records", "실행 기록"));
    for (const result of standalone) {
      const entry = node("details", "execution-record");
      const row = node("summary", "list-row"); const left = node("div");
      add(left, node("span", "list-title mono", `${scannerName(text(result.scanner))} · ${text(result.operation)}`),
        node("span", "list-sub mono", text(result.uri, tr("URI unknown", "URI 정보 없음"))),
        node("span", "list-sub", `${tr("Execution", "실행")} ${executionState(result.execution_status)} · ${tr(`${text(result.request_count, "0")} requests`, `요청 ${text(result.request_count, "0")}회`)}`));
      const pair = verdict(result.finding_status, result.scanner, result.reason, result.observation_status);
      add(row, left, badge(pair[0], pair[1])); entry.append(row);
      const body = node("div", "execution-detail");
      body.append(node("p", "small", `${tr("Input location", "입력 위치")}: ${inputDescription(result)}`));
      const proof = proofCard(result, true);
      body.append(proof || node("p", "small muted", tr("No request evidence saved", "저장된 요청 근거 없음")));
      entry.append(body); section.append(entry);
    }
    content.append(section);
  }
  content.append(node("p", "note", app.record_count ?
    `${tr("Dynamic scan", "동적 검사")}: ${executionSummary(app)}` : executionSummary(app)));
}
async function load() {
  try {
    if (selectedTarget) {
      const response = await fetch(`/api/target?id=${encodeURIComponent(selectedTarget)}`, {cache:"no-store"});
      if (!response.ok) throw new Error(`${tr("Target not found", "Target을 찾지 못했습니다")} (${response.status})`);
      detail(await response.json());
    } else {
      const response = await fetch("/api/overview", {cache:"no-store"});
      if (!response.ok) throw new Error(`${tr("Could not load results", "결과를 불러오지 못했습니다")} (${response.status})`);
      const data = await response.json(); overviewData = data; showWarnings(data.warnings || []);
      if (onTargets) targetList(data); else home(data);
    }
    await refreshProgress();
  } catch (error) {
    content.replaceChildren(node("p", "callout", error.message || tr("Could not load results.", "결과를 불러오지 못했습니다.")));
  }
}
async function refreshProgress() {
  try {
    const response = await fetch("/api/progress", {cache:"no-store"});
    if (!response.ok) return;
    liveProgress = await response.json();
    scanProgress.hidden = !liveProgress.active;
    if (liveProgress.active) {
      const latest = liveProgress.current_package;
      const age = liveProgress.latest_age_seconds;
      scanProgress.textContent = latest ?
        `${tr("Dynamic scan running", "동적 검사 진행 중")} · ${tr("latest captured app", "최근 캡처 앱")} ${latest} · ${age}${tr("s ago", "초 전")} · ${tr("apps with ADB captures", "ADB 캡처가 있는 앱")} ${Object.keys(liveProgress.apps || {}).length} · ${tr("no vulnerability verdict implied", "취약점 판정은 아님")}` :
        tr("Dynamic scan running · waiting for the first captured request", "동적 검사 진행 중 · 첫 요청 기록 대기");
    }
    for (const cell of document.querySelectorAll("[data-live-package]")) {
      const app = overviewData?.apps.find(item => item.package_name === cell.dataset.livePackage);
      if (app) cell.textContent = executionSummary(app);
    }
  } catch (_) { /* Saved results remain available when live status is unavailable. */ }
}
async function refreshOverview() {
  if (!onTargets || selectedTarget || !overviewData || document.activeElement?.classList.contains("search")) return;
  try {
    const response = await fetch("/api/overview", {cache:"no-store"});
    if (!response.ok) return;
    const data = await response.json();
    const signature = value => JSON.stringify(value.apps.map(app =>
      [app.id, app.record_count, app.completed_count, app.counts.confirmed,
        app.counts.suspected, app.counts.inconclusive]));
    if (signature(data) !== signature(overviewData)) {
      overviewData = data;
      targetList(data);
      refreshProgress();
    }
  } catch (_) { /* Keep the last complete overview. */ }
}
load();
setInterval(() => { refreshProgress(); refreshOverview(); }, 10000);
