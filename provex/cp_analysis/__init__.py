"""Android app metadata collection for downstream vulnerability detectors."""
from .collector import collect_metadata
from .contract import validate_metadata, validate_handoff
from .adb_probe import probe_access
from .targets import build_detection_targets, build_handoff
from .scenarios import build_sqli_scenarios, evaluate_scenario_contracts
from .batch import collect_directory

__all__ = ["collect_metadata", "collect_directory", "validate_metadata", "probe_access", "build_detection_targets", "build_handoff", "build_sqli_scenarios", "evaluate_scenario_contracts", "validate_handoff"]
