"""Command line access to the same API used by the pipeline."""
import json
import sys
from pathlib import Path
from provex.common.cli_help import ArgumentParser
from . import (collect_metadata, validate_metadata, probe_access,
               build_detection_targets, build_handoff, evaluate_scenario_contracts)
from .collector import _resolve_source
from .batch import BATCH_STATE_NAME, run_batch, write_document

OUTPUT_NAMES = {"collect": "metadata.json", "targets": "targets.json", "handoff": "handoff.json",
                "probe": "access-report.json", "regress": "regression-report.json"}


def main(argv=None):
    parser = ArgumentParser(prog="provex scan", description="Collect Android app metadata")
    parser.add_argument("command", choices=("collect", "batch", "validate", "probe", "targets", "handoff", "regress"))
    parser.add_argument("input", help="Directory for batch; package/APK/manifest for collect; metadata JSON otherwise")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("-o", "--output", type=Path, help="Override output file (batch: summary only)")
    output.add_argument("--stdout", action="store_true", help="Print JSON without saving files (batch: summary only)")
    parser.add_argument("--serial", help="ADB device serial for probe")
    parser.add_argument("--adb", default="adb", help="ADB executable path")
    parser.add_argument("--user", type=int, default=0, help="Android user ID for probe")
    parser.add_argument("--operations", nargs="+", choices=("query", "read"), default=["query", "read"])
    parser.add_argument("--timeout", type=float, default=10.0, help="Seconds per ADB command")
    parser.add_argument("--max-output", type=int, default=65536, help="Maximum bytes per output stream")
    parser.add_argument("--baseline-options", type=Path, help="URI to projection/where/selection_args/sort JSON for targets or handoff")
    parser.add_argument("--contracts", type=Path, help="Regression contracts JSON for regress")
    parser.add_argument("--fixture-recipes", type=Path, help="Insert fixture recipes JSON for targets/handoff")
    parser.add_argument("--private-files", type=Path, help="Authority -> known victim-private absolute paths JSON for targets (enables arbitrary-private-file-read confirmation)")
    parser.add_argument("--apk-root", type=Path, help="Override package APK storage root for collect")
    parser.add_argument("-w", "-t", "--workers", type=int, default=2, help="Concurrent app workers for batch (default: 2)")
    parser.add_argument("--mode", choices=("thread", "process"), default="process", help="Shared executor mode for batch (default: process)")
    parser.add_argument("--resume", action="store_true", help="Batch: skip app folders whose outputs already exist (continue an interrupted run)")
    args = parser.parse_args(argv)
    try:
        if args.command != "batch" and (args.workers != 2 or args.mode != "process" or args.resume):
            raise ValueError("--workers, --mode and --resume are only supported by batch")
        if args.command == "batch":
            destination = args.output or Path(args.input).resolve() / "batch-summary.json"
            if destination.suffix.lower() != ".json" or destination.name in {*OUTPUT_NAMES.values(), "download_manifest.json", BATCH_STATE_NAME}:
                raise ValueError("Batch summary needs a separate .json filename, e.g. batch-summary.json")
            if not args.stdout and not destination.parent.is_dir(): raise ValueError("Batch summary output directory does not exist")
            result = run_batch(args.input, write_outputs=not args.stdout, workers=args.workers, mode=args.mode,
                resume=args.resume,
                on_result=lambda row: print(
                    f"{row['status']}: {row['directory']}"
                    + (" (resumed)" if row.get("resumed") else "")
                    + (f" (APK 정적 suspected {row['static_finding_count']})"
                       if row.get("static_finding_count") else ""), file=sys.stderr))
            text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
            if args.stdout: print(text, end="")
            else:
                write_document(destination, result)
                print(f"Saved: {destination}", file=sys.stderr)
            return 1 if result["summary"]["failed"] else 0
        source = _resolve_source(args.input, args.apk_root)[0] if args.command == "collect" else Path(args.input).resolve()
        destination = args.output
        if destination is None and not args.stdout and args.command in OUTPUT_NAMES:
            destination = source.parent / OUTPUT_NAMES[args.command]
        if destination is not None and destination.resolve() == source.resolve():
            raise ValueError("Output would overwrite the input; choose another -o path")
        if args.command == "collect":
            result = collect_metadata(args.input, apk_root=args.apk_root)
        else:
            document = json.loads(Path(args.input).read_text(encoding="utf-8-sig"))
            if args.command == "regress":
                if args.contracts is None:
                    raise ValueError("regress requires --contracts")
                contracts = json.loads(args.contracts.read_text(encoding="utf-8-sig"))
                result = evaluate_scenario_contracts(document, contracts)
            elif args.command in ("targets", "handoff"):
                options = json.loads(args.baseline_options.read_text(encoding="utf-8-sig")) if args.baseline_options else None
                recipes = json.loads(args.fixture_recipes.read_text(encoding="utf-8-sig")) if args.fixture_recipes else None
                if args.command == "handoff":
                    if args.private_files is not None:
                        raise ValueError("--private-files is only supported by targets")
                    result = build_handoff(document, baseline_options=options, fixture_recipes=recipes)
                else:
                    private = json.loads(args.private_files.read_text(encoding="utf-8-sig")) if args.private_files else None
                    result = build_detection_targets(document, baseline_options=options,
                                                     fixture_recipes=recipes, private_files=private)
            elif args.command == "probe":
                result = probe_access(document, serial=args.serial, adb_path=args.adb, user_id=args.user,
                                      operations=args.operations, timeout=args.timeout, max_output=args.max_output)
            else:
                validate_metadata(document)
                result = {"valid": True}
        text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if destination is not None:
            write_document(destination, result)
            if args.output is None: print(f"Saved: {destination}", file=sys.stderr)
        else:
            print(text, end="")
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        parser.exit(2, f"Error: {exc}\n")
