import os
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import codemaps
import copy
import json
import pytest

from tools.core.pipeline_run_receipts import pipeline_run_status, start_pipeline_run_receipt


@pytest.mark.parametrize("case", [
    "valid", "flat", "types", "nested", "privacy", "slug", "old", "claim", "exact",
    "missing", "prepared", "reverse", "drift", "duplicate", "shadow", "query",
    "json_only", "long_run",
])
def test_external_generation_scope_native_pair(tmp_path, case):
    from tools.core import external_execution_scope as scope
    from tools.tests.test_external_execution_scope import scope_request, scope_plan
    request = scope_request()
    plan = scope_plan(request)
    if case == "slug":
        plan["step_slug"] = "x" * 121
        plan["plan_sha256"] = scope.scope_digest({k: v for k, v in plan.items() if k != "plan_sha256"})
        with pytest.raises(ValueError):
            scope.scope_event_details(plan, stage="PREPARED")
        return
    recorder = _start(str(tmp_path), run_id=request["run_id"])
    stages = [] if case in {"old", "missing", "json_only"} else ["PREPARED", "CONFIRMED"]
    if case == "prepared":
        stages = stages[:1]
    if case == "reverse":
        stages.reverse()
    if case == "duplicate":
        stages += ["CONFIRMED"]
    for stage in stages:
        current = copy.deepcopy(plan)
        if case == "drift" and stage == "CONFIRMED":
            current["outputs_sha256"] = "f" * 64
            current["plan_sha256"] = scope.scope_digest({k: v for k, v in current.items() if k != "plan_sha256"})
        recorder.progress("execution_planned", **scope.scope_event_details(current, stage=stage),
                          **({"raw_target_path": "private/raw", "nested_plan": {"raw": "private"}} if case in {"privacy", "nested"} else {}))
    if case == "claim":
        recorder.progress("execution_planned", execution_claim_profile="target-quality",
                          execution_claim_target_step="Quality Gates", execution_claim_step_count=3)
    if case == "long_run":
        # Direct SQLite events avoid hundreds of unrelated heartbeat telemetry calls.
        import sqlite3
        from tools.core.unmanaged_atomic_io import native_filesystem_path
        with sqlite3.connect(native_filesystem_path(recorder.db_path)) as conn:
            row = conn.execute("SELECT * FROM governance_trace_events ORDER BY event_id DESC LIMIT 1").description
            cols = [c[0] for c in row if c[0] != "event_id"]
            values = list(conn.execute("SELECT " + ",".join(cols) + " FROM governance_trace_events ORDER BY event_id DESC LIMIT 1").fetchone())
            values[cols.index("details_json")] = json.dumps({"phase": "heartbeat", "pid": os.getpid()})
            conn.executemany("INSERT INTO governance_trace_events (" + ",".join(cols) + ") VALUES (" + ",".join("?" for _ in cols) + ")", [values] * 505)
    _mark_process_exit_ready(recorder)
    with patch("tools.core.pipeline_run_receipts.record_execution_duration"):
        recorder.terminal(terminal_status="PASS", exit_code=0)
    primary = pipeline_run_status(request["run_id"], db_path=recorder.db_path)
    shadow = json.loads((tmp_path / "pipeline_run_receipt.json").read_text())
    if case == "exact":
        assert pipeline_run_status("foreign", db_path=recorder.db_path)["status"] == "NOT_FOUND"
    if case == "old":
        assert primary["external_generation_scope"] is None
        return
    if case == "claim":
        assert primary["execution_claim_plan"]["profile"] == "target-quality"
    if case in {"nested", "privacy"}:
        from tools.core.pipeline_run_receipts import _query_events
        events = _query_events(run_id=request["run_id"], db_path=recorder.db_path)
        assert "private/raw" not in json.dumps(events) and "nested_plan" not in json.dumps(events)
    if case == "shadow":
        shadow["external_generation_scope"] = None
    if case == "query":
        primary["status"] = "QUERY_UNAVAILABLE"
    if case == "json_only":
        shadow["external_generation_scope"] = {"status": "CONFIRMED", **plan}
    bad = {"missing", "prepared", "reverse", "drift", "duplicate", "shadow", "query", "json_only"}
    if case in bad:
        with pytest.raises(ValueError):
            scope.admit_scope_for_promotion(request, primary, shadow, "a" * 64)
    else:
        admission = scope.admit_scope_for_promotion(request, primary, shadow, "a" * 64)
        assert admission.audit_required is False and admission.run_id == request["run_id"]
        assert primary["external_generation_scope"]["closure_count"] == 1


def _start(
    temp_dir: str,
    *,
    run_id: str,
    pid: int | None = None,
    acquisition_mode: str = "DEFAULT_WORKSPACE",
):
    root = Path(temp_dir)
    return start_pipeline_run_receipt(
        command_profile="run:test-receipt",
        scope="SAGE_ON_REPOSITORY",
        projects=["MAIN"],
        context={"acquisition_mode": acquisition_mode, "subject_root": "private-target"},
        run_id=run_id,
        db_path=root / "codemaps.db",
        shadow_path=root / "pipeline_run_receipt.json",
        pid=pid,
    )


def _mark_process_exit_ready(recorder) -> None:
    shadow_details = {
        "shadow_worker_started_count": 1,
        "shadow_worker_completed_count": 1,
        "shadow_worker_failed_count": 0,
        "shadow_worker_pending_count": 0,
        "shadow_worker_global_pending_count": 0,
        "shadow_worker_ids": ["shadow-test"],
        "shadow_artifacts": ["atlas"],
        "shadow_worker_identities_truncated": False,
        "shadow_flush_timed_out": False,
        "shadow_flush_timeout_seconds": 15,
        "shadow_flush_wait_seconds": 0.25,
    }
    recorder.progress("pipeline_completed")
    recorder.progress("evidence_closeout", **shadow_details)
    recorder.progress("process_exit_ready", **shadow_details)


def test_active_receipt_blocks_duplicate_retry_and_survives_lost_console() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-active")
        assert recorder is not None
        payload = pipeline_run_status("sage-run-active", db_path=Path(temp_dir) / "codemaps.db")
        assert payload["status"] == "ACTIVE"
        assert payload["run_id"] == "sage-run-active"
        assert "Do not retry" in payload["retry_guidance"]
        assert payload["duration_guidance"]["basis"] == "insufficient_exact_profile_samples"


def test_receipt_projects_exact_claim_owned_execution_plan() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-target-quality")
        assert recorder is not None
        recorder.progress(
            "execution_planned",
            active_steps=["Atlas", "Quality Gates"],
            execution_claim_profile="target-quality",
            execution_claim_target_step="Quality Gates",
            execution_claim_step_count=19,
            execution_claim_boundary="bounded_target_static_quality",
            execution_claim_release_authority=False,
            execution_claim_projects=["MAIN"],
            execution_claim_excluded_steps=["uiruntimecontractanalyzer"],
            execution_claim_cost_status="UNKNOWN",
            execution_claim_cost_basis="insufficient_exact_profile_samples",
        )

        payload = pipeline_run_status(
            "sage-run-target-quality",
            db_path=Path(temp_dir) / "codemaps.db",
        )

        assert payload["execution_claim_plan"]["profile"] == "target-quality"
        assert payload["execution_claim_plan"]["step_count"] == 19
        assert payload["execution_claim_plan"]["claim_boundary"] == "bounded_target_static_quality"
        assert payload["execution_claim_plan"]["project_scope"]["requested_projects"] == ["MAIN"]
        assert payload["execution_claim_plan"]["excluded_direct_dependency_slugs"] == [
            "uiruntimecontractanalyzer"
        ]


def test_terminal_pass_is_execution_only_not_engineering_proof() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-pass")
        assert recorder is not None
        with patch("tools.core.pipeline_run_receipts.record_execution_duration"):
            recorder.progress("step_started", step_id="Atlas", step_status="running")
            recorder.progress("step_completed", step_id="Atlas", step_status="success")
            _mark_process_exit_ready(recorder)
            recorder.terminal(
                terminal_status="PASS",
                exit_code=0,
                governance_verdict="PASS",
                completed_steps=["Atlas"],
                evidence_identities=["atlas"],
                scope_details={
                    "scope_topology_authority_id": "sha256:topology-test",
                    "scope_authority_id": "sha256:test",
                    "scope_evidence_status": "BOUNDED_PROJECT_SELECTION",
                    "scope_claim": "explicit_project_selection",
                    "scope_full_repository_claim_eligible": False,
                    "scope_effective_project_count": 1,
                    "scope_mismatch_reasons": [],
                    "scope_consumer_checks": ["audit:CONSISTENT"],
                    "scope_evidence_artifact": "analysis_scope_authority",
                },
            )
        payload = pipeline_run_status("sage-run-pass", db_path=Path(temp_dir) / "codemaps.db")
        assert payload["status"] == "PASS"
        assert payload["terminal"]["exit_code"] == 0
        assert payload["steps"] == {"Atlas": "success"}
        assert payload["evidence_identities"] == ["atlas"]
        assert payload["lifecycle"]["pipeline_completed_at"]
        assert payload["lifecycle"]["evidence_closeout_at"]
        assert payload["lifecycle"]["process_exit_ready_at"]
        assert payload["lifecycle"]["terminal_at"]
        assert payload["shadow_write_closeout"]["completed_count"] == 1
        assert payload["shadow_write_closeout"]["pending_count"] == 0
        assert payload["engineering_claim_validity"] == "not_evaluated_by_execution_receipt"
        assert payload["analysis_scope_evidence"]["topology_authority_id"] == "sha256:topology-test"
        assert payload["analysis_scope_evidence"]["evidence_status"] == "BOUNDED_PROJECT_SELECTION"
        assert payload["analysis_scope_evidence"]["effective_project_count"] == 1
        assert payload["analysis_scope_evidence"]["consumer_checks"] == ["audit:CONSISTENT"]
        assert "does not prove repository correctness" in payload["claim_boundary"]


def test_terminal_fails_closed_before_process_exit_readiness() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-premature-terminal")
        assert recorder is not None
        with patch("tools.core.pipeline_run_receipts.record_execution_duration"):
            try:
                recorder.terminal(terminal_status="PASS", exit_code=0)
            except RuntimeError as exc:
                assert "process_exit_ready" in str(exc)
            else:
                raise AssertionError("premature terminal receipt was accepted")

        payload = pipeline_run_status(
            "sage-run-premature-terminal",
            db_path=Path(temp_dir) / "codemaps.db",
        )
        assert payload["status"] == "ACTIVE"
        assert payload["terminal"]["status"] is None


def test_missing_terminal_with_dead_process_is_not_reported_as_failure_or_safe_retry() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-crash", pid=2_147_483_647)
        assert recorder is not None
        payload = pipeline_run_status("sage-run-crash", db_path=Path(temp_dir) / "codemaps.db")
        assert payload["status"] == "INTERRUPTED_UNCONFIRMED"
        assert "Human review is required" in payload["retry_guidance"]


def test_stale_heartbeat_with_live_process_remains_active() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-stale", pid=os.getpid())
        assert recorder is not None
        payload = pipeline_run_status(
            "sage-run-stale",
            db_path=Path(temp_dir) / "codemaps.db",
            now_epoch=time.time() + 10_000,
        )
        assert payload["status"] == "ACTIVE_STALE_HEARTBEAT"
        assert "Do not retry" in payload["retry_guidance"]


def test_busy_attempt_names_the_active_run_without_authorizing_eviction() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-blocked")
        assert recorder is not None
        with patch("tools.core.pipeline_run_receipts.record_execution_duration"):
            recorder.progress(
                "blocked_by_active_run",
                active_run_id="sage-run-owner",
                active_pid=1234,
            )
            _mark_process_exit_ready(recorder)
            recorder.terminal(
                terminal_status="BLOCKED",
                exit_code=1,
                interruption_reason="PipelineBusyError",
            )
        payload = pipeline_run_status("sage-run-blocked", db_path=Path(temp_dir) / "codemaps.db")
        assert payload["status"] == "BLOCKED"
        assert payload["blocking_run"] == {"run_id": "sage-run-owner", "pid": 1234}
        assert "Review the terminal reason" in payload["retry_guidance"]


def test_receipt_persists_fingerprint_not_raw_context() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-private")
        assert recorder is not None
        raw_database = (Path(temp_dir) / "codemaps.db").read_bytes()
        assert b"private-target" not in raw_database
        assert (Path(temp_dir) / "pipeline_run_receipt.json").is_file()


def test_unknown_run_fails_closed_without_starting_work() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        payload = pipeline_run_status("missing", db_path=Path(temp_dir) / "codemaps.db")
        assert payload["status"] == "NOT_FOUND"
        assert "No execution or engineering conclusion" in payload["claim_boundary"]


def test_external_target_receipt_preserves_target_bound_status_query() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(
            temp_dir,
            run_id="sage-run-external",
            acquisition_mode="EXPLICIT_TARGET",
        )
        assert recorder is not None
        payload = pipeline_run_status("sage-run-external", db_path=Path(temp_dir) / "codemaps.db")
        assert "--target-root <repository>" in payload["status_query"]
        assert "sage-run-external" in payload["status_query"]


def test_unknown_process_liveness_never_authorizes_retry() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-unknown-process", pid=1234)
        assert recorder is not None
        with patch("tools.core.pipeline_run_receipts._process_alive", return_value=None):
            payload = pipeline_run_status(
                "sage-run-unknown-process",
                db_path=Path(temp_dir) / "codemaps.db",
            )
        assert payload["status"] == "UNKNOWN"
        assert "Do not launch a duplicate" in payload["retry_guidance"]


def test_shadow_failure_does_not_orphan_sqlite_receipt() -> None:
    with tempfile.TemporaryDirectory() as temp_dir, patch(
        "tools.core.pipeline_run_receipts.PipelineRunRecorder._write_shadow",
        side_effect=OSError("shadow unavailable"),
    ):
        recorder = _start(temp_dir, run_id="sage-run-shadow-degraded")
        assert recorder is not None
        payload = pipeline_run_status(
            "sage-run-shadow-degraded",
            db_path=Path(temp_dir) / "codemaps.db",
        )
        assert payload["status"] == "ACTIVE"


def test_duration_telemetry_failure_does_not_erase_terminal_receipt() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        recorder = _start(temp_dir, run_id="sage-run-duration-degraded")
        assert recorder is not None
        with patch(
            "tools.core.pipeline_run_receipts.record_execution_duration",
            side_effect=OSError("telemetry unavailable"),
        ):
            _mark_process_exit_ready(recorder)
            recorder.terminal(terminal_status="PASS", exit_code=0)
        payload = pipeline_run_status(
            "sage-run-duration-degraded",
            db_path=Path(temp_dir) / "codemaps.db",
        )
        assert recorder.terminal_recorded is True
        assert payload["status"] == "PASS"


def test_unbounded_run_status_wait_does_not_invent_an_outer_transport_timeout() -> None:
    args = SimpleNamespace(
        target_root=None,
        run_id="sage-run-active",
        wait=True,
        timeout_seconds=0,
        poll_seconds=5,
        json=False,
    )
    with (
        patch.object(codemaps, "_target_root_env", return_value=None),
        patch.object(codemaps, "run_command", return_value=0) as run_command,
    ):
        assert codemaps.cmd_run_status(args) == 0

    assert run_command.call_args.kwargs["timeout"] is None


def test_bounded_run_status_wait_allows_query_closeout_margin() -> None:
    args = SimpleNamespace(
        target_root=None,
        run_id="sage-run-active",
        wait=True,
        timeout_seconds=45,
        poll_seconds=5,
        json=False,
    )
    with (
        patch.object(codemaps, "_target_root_env", return_value=None),
        patch.object(codemaps, "run_command", return_value=0) as run_command,
    ):
        assert codemaps.cmd_run_status(args) == 0

    assert run_command.call_args.kwargs["timeout"] == 75.0
