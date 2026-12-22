import copy
import hashlib
import json
from unittest.mock import Mock

import pytest

import codemaps
from tools.core import external_execution_scope as scope
from tools.core import pipeline_registry as registry
from tools.tests.test_external_execution_scope import scope_args, scope_catalog, scope_plan, scope_request


@pytest.mark.parametrize("case", [
    "valid", "flags", "without_flag", "audit_conflict", "callable", "edge", "policy",
    "ownership", "system_scope", "request", "pruning", "empty",
])
def test_external_scope_held_confirmation(case, monkeypatch):
    from tools.orchestrators import orchestrator as owner
    args = scope_args()
    request = scope_request()
    cat = scope_catalog()
    policy = copy.deepcopy(registry.load_pipeline_execution_policy())
    monkeypatch.setattr(owner, "load_pipeline_execution_policy", lambda: policy)
    identity = {"system_scope": "SAGE_ON_REPOSITORY"}
    if case == "flags":
        args = scope_args(full=True, profile="release-deep", force=True)
        request = scope_request(full=True, profile="release-deep", force=True)
    if case == "audit_conflict":
        args = scope_args(step="Audit", skip_audit=True)
        request = scope_request(step="Audit", skip_audit=True)
        with pytest.raises(ValueError, match="required_audit"):
            owner._external_scope_plan(args, identity, request, cat)
        return
    prepared = owner._external_scope_plan(args, identity, request, cat)
    selected = cat[:1]
    if case == "callable":
        cat[0].update(func=lambda: None, include_when=False)
    elif case == "edge":
        cat[0]["depends_on"] = ["Audit"];cat[1]["depends_on"] = []
    elif case == "policy":
        policy["project_scope_policy"]["synthetic_identity"] = "changed"
    elif case == "ownership":
        monkeypatch.setitem(registry.ARTIFACT_OWNERSHIP, "Atlas", {"writes": ["different"], "reads": []})
    elif case == "system_scope":
        identity["system_scope"] = "UNKNOWN"
    elif case == "request":
        request = scope_request(projects="OTHER")
    elif case in {"pruning", "empty"}:
        selected = []
    bad = {"edge", "policy", "ownership", "system_scope", "request", "pruning", "empty"}
    if case in bad:
        with pytest.raises(ValueError):
            owner._confirm_external_scope(args, identity, request, prepared, cat, selected)
    else:
        assert owner._confirm_external_scope(args, identity, request, prepared, cat, selected) == prepared
        assert not prepared["audit_required"]


@pytest.mark.parametrize("case", ["ordering", "unknown", "conflict", "request_mismatch"])
def test_external_scope_precedes_native_atlas_work(case, monkeypatch):
    from tools.orchestrators import orchestrator as owner
    args = scope_args(step="Missing" if case == "unknown" else "Audit" if case == "conflict" else "Atlas",
                      skip_audit=case == "conflict")
    request = scope.build_external_scope_request(run_id="sage-run-synthetic", canonical_root="synthetic-root", args=args)
    if case == "request_mismatch":
        request["target_sha256"] = "b" * 64
    monkeypatch.setenv(scope.REQUEST_ENV, json.dumps(request))
    monkeypatch.setenv("CODEMAPS_EXTERNAL_RUN_ID", "sage-run-synthetic")
    events = []
    recorder = Mock()
    recorder.progress.side_effect = lambda phase, **kw: events.append((phase, kw))
    monkeypatch.setattr(owner, "_PIPELINE_RUN_RECEIPT", None)
    monkeypatch.setattr(owner, "_PIPELINE_SHADOW_RUN_ID", "")
    monkeypatch.setattr(owner, "_PIPELINE_TERMINAL_DETAILS", {})
    monkeypatch.setattr(owner, "start_pipeline_run_receipt", lambda **kw: recorder)
    for name in ("ensure_output_dir", "activate_shadow_write_run", "_acquire_pipeline_lock",
                 "_heartbeat_pipeline_lock", "_apply_runtime_project_filter"):
        monkeypatch.setattr(owner, name, lambda *a, **k: None)
    monkeypatch.setattr(owner, "_resolve_pipeline_execution_identity", lambda: {
        "system_scope": "SAGE_ON_REPOSITORY", "subject_root": "synthetic-root"})
    monkeypatch.setattr(owner, "build_step_catalog", lambda *a, **k: scope_catalog())
    class ReachedCache(Exception):
        pass
    cache = Mock(side_effect=ReachedCache)
    monkeypatch.setattr(owner.cache_manager, "cache_execution_context", cache)
    with pytest.raises(ReachedCache if case == "ordering" else ValueError):
        owner.main(args)
    assert cache.call_count == (1 if case == "ordering" else 0)
    if case == "ordering":
        assert events[-1][1]["external_scope_stage"] == "PREPARED"


@pytest.mark.parametrize("case", [
    "valid", "skip_flag", "full", "profile", "legacy", "from_step", "list_steps",
    "missing_plan", "primary_drift", "query_unavailable", "child_failure", "truth_failure",
    "from_conflict", "foreign_primary", "diagnostic", "audit_required",
])
def test_cli_external_scope_exact_attempt(tmp_path, monkeypatch, case):
    target = tmp_path / "repo"
    target.mkdir()
    env = {"CODEMAPS_TARGET_ROOT": str(target.resolve())}
    monkeypatch.setattr(codemaps, "CODE_MAPS_DIR", tmp_path)
    monkeypatch.setattr(codemaps, "_target_output_slug", lambda path: "synthetic")
    monkeypatch.setattr(codemaps, "_target_root_env", lambda args: env)
    monkeypatch.setattr(codemaps, "_preflight_for_attempt", lambda *a: 0)
    monkeypatch.setattr(codemaps, "ensure_runtime_truth", lambda *a, **k: 8 if case == "truth_failure" else 0)
    args = scope_args(step="Audit" if case == "audit_required" else None if case in {"legacy", "from_step", "list_steps"} else "Atlas",
                      skip_audit=case == "skip_flag", full=case == "full",
                      profile="daily" if case == "profile" else None,
                      from_step="Atlas" if case in {"from_step", "from_conflict"} else None,
                      list_steps=case == "list_steps")
    args.skip_target_preflight = True
    args.typescript_diagnostic = "WEB::src/x.ts" if case == "diagnostic" else None
    args.target_root = str(target)
    if case == "diagnostic":
        from tools.core import typescript_inspection_evidence as ts
        monkeypatch.setattr(ts, "request_diagnostic", lambda *a: {})
        monkeypatch.setattr(ts, "completed_diagnostic", lambda *a: {"synthetic": True})
        from tools.core import typescript_diagnostic_receipt as diagnostic_owner
        monkeypatch.setattr(diagnostic_owner, "diagnostic_for_promotion", lambda *a: None)
    primary = {}
    seen = []
    def run(cmd, env=None, **kw):
        if cmd[1] != str(codemaps.PIPELINE_SCRIPT):
            return 0
        seen.append(env.copy())
        raw = tmp_path / "output" / "external_targets" / "synthetic" / "generations" / env["CODEMAPS_EXTERNAL_RUN_ID"] / ".raw"
        raw.mkdir()
        request = scope.decode_request(env[scope.REQUEST_ENV]) if scope.REQUEST_ENV in env else None
        plan = scope_plan(request, audit=case == "audit_required") if request else None
        value = {"status": "PASS", "run_id": env["CODEMAPS_EXTERNAL_RUN_ID"]}
        if request and case != "missing_plan":
            value["external_generation_scope"] = {"status": "CONFIRMED", **plan}
        (raw / "pipeline_run_receipt.json").write_text(json.dumps(value))
        primary.update(copy.deepcopy(value))
        if case == "primary_drift":
            primary["external_generation_scope"]["outputs_sha256"] = "f" * 64
        if case == "query_unavailable":
            primary["status"] = "QUERY_UNAVAILABLE"
        if case == "foreign_primary":
            primary["run_id"] = "foreign"
        import sqlite3
        with sqlite3.connect(raw / "codemaps.db") as conn:
            conn.execute("CREATE TABLE state_payloads (name TEXT, payload_sha TEXT, payload_bytes INTEGER, storage_mode TEXT, generation_id TEXT, part_count INTEGER, updated_at TEXT)")
            conn.execute("INSERT INTO state_payloads VALUES ('atlas', 'synthetic', 1, 'inline_json', NULL, 0, 'now')")
        if case in {"legacy", "from_step", "list_steps"}:
            (raw / "audit_report.json").write_text("{}")
        return 9 if case == "child_failure" else 0
    monkeypatch.setattr(codemaps, "run_command", run)
    from tools.core import pipeline_run_receipts
    def status(run_id, *, db_path):
        assert db_path.parent.name == ".raw" and run_id == env["CODEMAPS_EXTERNAL_RUN_ID"]
        return primary
    monkeypatch.setattr(pipeline_run_receipts, "pipeline_run_status", status)
    code = codemaps.cmd_run(args)
    failed = {"missing_plan", "primary_drift", "query_unavailable", "foreign_primary", "audit_required"}
    expected = 3 if case in failed else 9 if case == "child_failure" else 8 if case == "truth_failure" else 2 if case == "from_conflict" else 0
    assert code == expected
    namespace = tmp_path / "output" / "external_targets" / "synthetic"
    manifest = json.loads((namespace / "generations" / env["CODEMAPS_EXTERNAL_RUN_ID"] / "generation.json").read_text())
    assert (manifest["state"] == "VALIDATED") is (expected == 0)
    if expected != 0:
        assert not (namespace / "current.json").exists()
    if seen:
        assert (scope.REQUEST_ENV in seen[0]) is (case not in {"legacy", "from_step", "list_steps"})
