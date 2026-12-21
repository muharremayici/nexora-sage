"""Oracle report admission; compiler outcome is independent of finding count."""
from __future__ import annotations

from typing import Any


NATIVE_VALIDATION_CONTRACT = "oracle_native_validation_v1"
INCOMPLETE = "INCOMPLETE_EVIDENCE"


def oracle_report_status(report: dict[str, Any]) -> str:
    """Never promote absent native evidence or an empty diagnostic parse to PASS.

    A known source finding may remain FAIL even when native evidence is missing.
    PASS covers only the declared Sanctuary projection, not a complete target build.
    Freshness and execution authority remain the upstream artifact owner's job.
    """
    structural = str(report.get("status") or "UNKNOWN").upper()
    if structural in {"FAIL", "NOT_APPLICABLE"}:
        return structural
    native = report.get("native_validation")
    if not isinstance(native, dict) or native.get("contract") != NATIVE_VALIDATION_CONTRACT:
        return INCOMPLETE
    scope = native.get("input_scope")
    binding = native.get("analysis_binding")
    if (native.get("project") != report.get("project")
            or not isinstance(scope, dict)
            or scope.get("kind") != "bounded_sanctuary_projection"
            or scope.get("status") != "CONFIGURED"
            or scope.get("full_project_validation") is not False):
        return INCOMPLETE
    outcome = native.get("outcome")
    code = native.get("returncode")
    if (native.get("attempted") is not True or native.get("completed") is not True
            or type(code) is not int):
        return INCOMPLETE
    if outcome == "NONZERO" and code not in {0, 124}:
        return "FAIL"
    if outcome != "PASSED" or code != 0:
        return INCOMPLETE
    if (not isinstance(binding, dict)
            or not all(isinstance(binding.get(k), str) and binding[k].strip()
                       for k in ("snapshot_id", "scope_authority_id"))
            or not all(isinstance(native.get(k), str) and native[k].strip()
                       for k in ("source_root", "sanctuary_root"))
            or not isinstance(scope.get("config_sha256"), str)
            or len(scope["config_sha256"]) != 64):
        return INCOMPLETE
    return structural if structural in {"PASS", "WARN", "REHYDRATE_REQUIRED"} else INCOMPLETE


def normalize_oracle_report(report: dict[str, Any]) -> dict[str, Any]:
    """Project legacy reports conservatively without changing retained evidence."""
    status = oracle_report_status(report)
    if status == report.get("status"):
        return report
    return {**report, "reported_status": report.get("status"), "status": status}
