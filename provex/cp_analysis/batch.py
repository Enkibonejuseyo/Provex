"""Directory analysis — process-parallel (CPU 작업이라 멀티프로세스).

순차 대비: provex.common.multithread.run_parallel(mode="process") 로 앱 폴더를
병렬 분석한다. 한 폴더 처리는 최상위 함수(_analyze_one)라 피클 가능하다.
커스텀 apk_reader(테스트용 등)가 주어지면 피클 불가라 순차로 처리한다.
"""
from contextlib import ExitStack
from functools import partial
import errno
import os
if os.name == "nt":
    import msvcrt
else:
    import fcntl
import json
import stat
import tempfile
import uuid
from pathlib import Path

from .collector import collect_metadata, PACKAGE_NAME
from .targets import build_detection_targets, build_handoff
from provex.common import multithread as mt


BATCH_STATE_NAME = ".provex-batch-state.json"


def collect_directory(directory, *, apk_reader=None):
    """Yield one metadata/error record per APK folder, without writing files.

    (순차 제너레이터 — 기존 공개 API 호환용. 병렬은 run_batch 가 담당.)
    """
    root = Path(directory).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Batch input must be a directory")
    found = False
    errors = []
    for current, directories, files in os.walk(root, onerror=errors.append):
        folder = Path(current)
        directories[:] = sorted(d for d in directories if not (folder / d).is_symlink())
        apks = sorted(folder / f for f in files if Path(f).suffix.lower() == ".apk"
                      and not (folder / f).is_symlink())
        manifest = folder / "download_manifest.json"
        has_manifest = manifest.is_file() and not manifest.is_symlink()
        if not has_manifest and not apks:
            continue
        found = True
        directories.clear()
        record = {"directory": str(folder), "status": "failed", "metadata": None, "error": None}
        try:
            if not has_manifest and len(apks) != 1:
                raise ValueError("Multiple APKs in an app folder require "
                                 "download_manifest.json; use one folder per app")
            source = manifest if has_manifest else apks[0]
            if PACKAGE_NAME.fullmatch(folder.name):
                metadata = collect_metadata(folder.name, apk_root=folder.parent, apk_reader=apk_reader)
            else:
                metadata = collect_metadata(source, apk_reader=apk_reader)
            record.update(status=metadata["collection_status"], metadata=metadata)
        except Exception as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
        yield record
    for error in errors:
        found = True
        yield {"directory": str(error.filename), "status": "failed", "metadata": None,
               "error": f"{type(error).__name__}: {error}"}
    if not found:
        raise ValueError("No APK inputs found in directory")



def _find_app_folders(directory):
    """분석 대상 앱 폴더 경로(str) 목록 + os.walk 오류 레코드를 반환.

    앱 폴더는 원자적: APK/manifest 가 있으면 그 폴더를 대상으로 삼고 더 내려가지
    않는다. 심링크와 APK 입력이 없는 폴더는 건너뛴다.
    """
    root = Path(directory).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Batch input must be a directory")
    folders, walk_errors = [], []
    for current, directories, files in os.walk(root, onerror=walk_errors.append):
        folder = Path(current)
        directories[:] = sorted(d for d in directories if not (folder / d).is_symlink())
        apks = [f for f in files if Path(f).suffix.lower() == ".apk"
                and not (folder / f).is_symlink()]
        manifest = folder / "download_manifest.json"
        has_manifest = manifest.is_file() and not manifest.is_symlink()
        if not has_manifest and not apks:
            continue
        folders.append(str(folder))
        directories.clear()                      # 앱 폴더는 원자적 — 더 안 내려감
    errors = [{"directory": str(e.filename), "status": "failed", "outputs": {},
               "error": f"{type(e).__name__}: {e}"} for e in walk_errors]
    if not folders and not errors:
        raise ValueError("No APK inputs found in directory")
    return folders, errors


def write_document(path, document):
    """Replace a JSON document atomically without following an output symlink."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"Refusing output symlink: {path}")
    text = json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".provex-", suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if path.is_symlink():
            raise ValueError(f"Refusing output symlink: {path}")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _archive_outputs(folder_str, run_id, archived=None):
    """Remove old active outputs before any worker can fail or be cancelled.

    Keep historical files beside their originals under hidden names that the
    exploit directory loader does not discover. Targets are invalidated first.
    """
    folder = Path(folder_str)
    archived = {} if archived is None else archived
    for name in ("targets", "metadata", "handoff"):
        path = folder / (name + ".json")
        if path.is_symlink():
            raise ValueError(f"Refusing output symlink: {path}")
        if path.exists():
            if not path.is_file():
                raise ValueError(f"Output is not a regular file: {path}")
            destination = folder / ("." + name + ".previous-" + run_id + ".json")
            path.rename(destination)
            archived[name] = str(destination)
    return archived


def _failed_record(folder, error):
    return {"directory": str(folder), "status": "failed", "outputs": {}, "error": error}


def _resumed_record(folder_str):
    """Rebuild a summary record from a folder's existing outputs, or None.

    The ``--resume`` contract trusts persisted outputs: a folder whose
    metadata/targets/handoff all exist as regular JSON files is treated as
    already analyzed and skipped. It does not re-verify the APK against the
    metadata, so resume assumes the inputs are unchanged since the last run.
    """
    folder = Path(folder_str)
    outputs = {}
    for name in ("metadata", "targets", "handoff"):
        path = folder / (name + ".json")
        if path.is_symlink() or not path.is_file():
            return None
        outputs[name] = str(path)
    try:
        metadata = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(metadata, dict) or metadata.get("collection_status") not in ("complete", "partial", "failed"):
        return None
    findings = metadata.get("static_findings") or []
    if not isinstance(findings, list):
        return None
    return {"directory": folder_str, "status": metadata["collection_status"],
            "outputs": outputs, "error": None, "resumed": True,
            "package_name": metadata.get("package_name"),
            "apk_sha256": metadata.get("apk_sha256"),
            "static_finding_count": len(findings),
            "static_findings": [{
                "code": finding.get("code"), "finding_status": finding.get("finding_status"),
                "authority": finding.get("authority"), "component": finding.get("component"),
                "analysis_kind": finding.get("analysis_kind"),
            } for finding in findings if isinstance(finding, dict)]}


def _normalize_record(task, record):
    folder = task[0]
    if (isinstance(record, dict) and record.get("directory") == folder and
            record.get("status") in ("complete", "partial", "failed") and
            isinstance(record.get("outputs"), dict)):
        return record
    error = record.get("error", "invalid_worker_result") if isinstance(record, dict) else "invalid_worker_result"
    return _failed_record(folder, str(error))


def _analyze_one(folder_str, write_outputs, apk_reader):
    """한 앱 폴더 분석 → 요약 record(dict) 반환. (피클 가능한 입출력만)

    metadata 전체는 반환에 안 담는다(너무 큼) — 파일로만 쓰고 요약만 돌려줌.
    """
    folder = Path(folder_str)
    record = {"directory": folder_str, "status": "failed", "outputs": {}, "error": None}
    try:
        apks = sorted(folder / f for f in os.listdir(folder)
                      if Path(f).suffix.lower() == ".apk" and not (folder / f).is_symlink())
        manifest = folder / "download_manifest.json"
        has_manifest = manifest.is_file() and not manifest.is_symlink()
        if not has_manifest and len(apks) != 1:
            raise ValueError("Multiple APKs in an app folder require "
                             "download_manifest.json; use one folder per app")
        source = manifest if has_manifest else apks[0]
        if PACKAGE_NAME.fullmatch(folder.name):
            metadata = collect_metadata(folder.name, apk_root=folder.parent, apk_reader=apk_reader)
        else:
            metadata = collect_metadata(source, apk_reader=apk_reader)
        record.update(status=metadata["collection_status"],
                      package_name=metadata["package_name"],
                      apk_sha256=metadata["apk_sha256"],
                      static_finding_count=len(metadata.get("static_findings", [])),
                      static_findings=[{
                          "code": finding["code"], "finding_status": finding["finding_status"],
                          "authority": finding.get("authority"),
                          "component": finding.get("component"),
                          "analysis_kind": finding["analysis_kind"],
                      } for finding in metadata.get("static_findings", [])])
        documents = {"metadata": metadata,
                     "targets": build_detection_targets(metadata),
                     "handoff": build_handoff(metadata)}
        if write_outputs:
            # Publish targets last. A failed earlier write must not advertise
            # executable candidates for an incomplete output set.
            for name in ("metadata", "handoff", "targets"):
                path = folder / (name + ".json")
                write_document(path, documents[name])
                record["outputs"][name] = str(path)
    except Exception as exc:
        record.update(status="failed", error=f"{type(exc).__name__}: {exc}")
    return record


def _analyze_folder(task):
    """process 워커용 최상위 래퍼 (피클 가능). task=(folder_str, write_outputs)."""
    folder_str, write_outputs = task
    return _analyze_one(folder_str, write_outputs, None)   # 병렬은 기본 리더만


def _analyze_one_task(task, *, apk_reader):
    return _analyze_one(*task, apk_reader)


def _run_batch(directory, *, workers=2, mode="process", write_outputs=True, apk_reader=None, on_result=None, discovered=None, resume=False):
    """디렉터리 내 앱들을 '병렬(process)'로 분석하고 요약 리포트 반환.

    workers: 동시 프로세스 수 (androguard 메모리 때문에 2~4 권장).
    apk_reader 가 주어지면(테스트 등) 피클 불가라 순차 처리.
    """
    if type(workers) is not int or workers < 1:
        raise ValueError("workers must be a positive integer")
    report = {"document_type": "provex.batch_report", "schema_version": 1,
              "directory": str(Path(directory).resolve()), "results": [],
              "vulnerability_verdict": "not_evaluated", "progress_errors": []}
    folders, walk_errors = discovered if discovered is not None else _find_app_folders(directory)
    records = []
    archives = {}
    ready_folders = []
    run_id = uuid.uuid4().hex
    state_path = Path(report["directory"]) / BATCH_STATE_NAME
    state = {"document_type": "provex.batch_state", "schema_version": 1,
             "run_id": run_id, "directory": report["directory"],
             "execution_status": "in_progress",
             "apps": [{"directory": folder, "status": "in_progress", "outputs": {}}
                      for folder in folders]}
    if write_outputs:
        # Publish the guard before archiving so even an old targets file that
        # cannot be moved can be recognized as stale by downstream consumers.
        write_document(state_path, state)
    for folder in folders:
        try:
            if resume:
                resumed = _resumed_record(folder)
                if resumed is not None:
                    records.append(resumed)
                    continue
            if write_outputs:
                archives[folder] = {}
                _archive_outputs(folder, run_id, archives[folder])
            ready_folders.append(folder)
        except (ValueError, OSError) as exc:
            record = _failed_record(folder, f"output_invalidation_failed: {type(exc).__name__}: {exc}")
            record["previous_outputs"] = archives.get(folder, {})
            records.append(record)

    def progress(record):
        if on_result is not None:
            try:
                on_result(record)
            except Exception as exc:
                report["progress_errors"].append({"directory": record["directory"],
                                                  "error": f"{type(exc).__name__}: {exc}"})

    def accept(done, total, task, record):
        normalized = _normalize_record(task, record)
        if task[0] in archives:
            normalized["previous_outputs"] = archives[task[0]]
        records.append(normalized)
        progress(normalized)

    for record in records:
        progress(record)
    if apk_reader is not None and mode == "process":
        for i, folder in enumerate(ready_folders, 1):
            accept(i, len(ready_folders), (folder, write_outputs),
                   _analyze_one(folder, write_outputs, apk_reader))
    elif ready_folders:
        tasks = [(folder, write_outputs) for folder in ready_folders]
        try:
            worker = partial(_analyze_one_task, apk_reader=apk_reader) if mode == "thread" else _analyze_folder
            mt.run_parallel(tasks, worker, workers=workers,
                            mode=mode, stagger=0, on_result=accept)
        except Exception as exc:
            # Executor startup/submission failures still leave one result per
            # app; completed callbacks have already preserved their results.
            completed = {record["directory"] for record in records}
            for task in tasks:
                if task[0] not in completed:
                    accept(0, len(tasks), task, {"error": f"{type(exc).__name__}: {exc}"})
    for record in walk_errors:
        records.append(record)
        progress(record)
    records.sort(key=lambda record: record["directory"])
    report["results"] = records
    report["summary"] = {status: sum(record["status"] == status for record in records)
                         for status in ("complete", "partial", "failed")}
    report["summary"]["static_suspected"] = sum(record.get("static_finding_count", 0)
                                                 for record in records)
    if write_outputs:
        state.update(execution_status="completed", apps=records)
        # A write failure leaves the earlier in_progress guard in place.
        write_document(state_path, state)
        report["state_file"] = str(state_path)
        report["run_id"] = run_id
    return report


def _lock_writer(path, stack, message):
    if path.is_symlink():
        raise ValueError(f"Refusing lock symlink: {path}")
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    stack.callback(os.close, descriptor)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        raise ValueError("Batch lock must be a regular file")
    try:
        if os.name == "nt":
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            def unlock():
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            stack.callback(unlock)
        else:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
            raise ValueError(message) from None
        raise


def _check_batch_owners(root, folders):
    """An app keeps its original batch root, so ancestor receipts stay valid."""
    states = {}
    for folder_str in folders:
        folder = Path(folder_str)
        for ancestor in (folder, *folder.parents):
            if ancestor == root:
                continue
            marker = ancestor / BATCH_STATE_NAME
            if marker.is_symlink():
                raise ValueError(f"Refusing batch state symlink: {marker}")
            if not marker.exists():
                continue
            if marker not in states:
                state = json.loads(marker.read_text(encoding="utf-8"))
                if (not isinstance(state, dict) or state.get("document_type") != "provex.batch_state"
                        or state.get("schema_version") != 1 or not isinstance(state.get("apps"), list)):
                    raise ValueError(f"Invalid batch state: {marker}")
                states[marker] = state
            for app in states[marker]["apps"]:
                if (isinstance(app, dict) and isinstance(app.get("directory"), str)
                        and Path(app["directory"]).resolve() == folder):
                    raise ValueError(f"App already belongs to batch root {ancestor}; rerun that directory")


def run_batch(directory, *, workers=2, mode="process", write_outputs=True, apk_reader=None, on_result=None, resume=False):
    """Analyze under its original root; overlapping writers are rejected.

    Output-free runs do not acquire locks or alter freshness receipts.
    ``resume=True`` skips folders whose outputs already exist (see
    ``_resumed_record``) so an interrupted run can continue without redoing
    completed apps.
    """
    if type(workers) is not int or workers < 1:
        raise ValueError("workers must be a positive integer")
    if mode not in ("thread", "process"):
        raise ValueError("mode must be thread or process")
    options = {"workers": workers, "mode": mode, "write_outputs": write_outputs,
               "apk_reader": apk_reader, "on_result": on_result, "resume": resume}
    if not write_outputs:
        return _run_batch(directory, **options)
    root = Path(directory).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Batch input must be a directory")
    with ExitStack() as stack:
        _lock_writer(root / ".provex-batch.lock", stack,
                     "Another batch is already writing this directory")
        discovered = _find_app_folders(root)
        folders, _ = discovered
        for folder in sorted(folders):
            _lock_writer(Path(folder) / ".provex-app-write.lock", stack,
                         f"Another batch is already writing app directory {folder}")
        # Check after app locks: a concurrently completing parent/child run
        # cannot slip a conflicting ownership receipt past this preflight.
        _check_batch_owners(root, folders)
        return _run_batch(root, discovered=discovered, **options)
