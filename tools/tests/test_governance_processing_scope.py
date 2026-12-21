"""Selected governance region history is distinct from input/rule/native proof."""
import builtins
import copy
import json
import subprocess
from pathlib import Path

import pytest

from tools.engines import mcp_governance_engine as engine
from tools.mcp import server
from tools.tests.test_phase5_engines import _parser_report_rows
from tools.tests.test_patch_aggregate_status_contract import (
    byte_patch, _mcp_fixture, _parser_brief_payload,
)


def _scope():
    return {
        "version": "v1-held-governance-region-scope",
        "identity_binding": "same_invocation_returned_metadata_only",
        "granularity": "selected_engine_regions_only",
        "loc_constraints": {"proposed": "region_completed", "existing": "region_completed"},
        "feature_tags": {"proposed": "region_completed", "existing": "region_completed"},
        "imports": {"proposed": "region_completed", "existing": "region_completed"},
        "owned_decisions": {"proposed": "skipped_sage_path_guard", "existing": "skipped_sage_path_guard"},
        "complete_input_coverage": False,
        "complete_rule_coverage": False,
        "native_enforcement_verified": False,
    }


def _payload():
    payload = _parser_brief_payload()
    payload["governance_processing_scope"] = _scope()
    return payload


def _render(payload):
    return server._render_patch_validation_brief(payload, "src/example.ts")


def _assert_unavailable(payload):
    text = _render(payload)
    assert 'governance_processing_scope: "not_available;' in text
    assert "  loc_constraints: " not in text and "  owned_decisions: " not in text


def _run_case(monkeypatch, root, case, calls):
    relative = "src/entry.ts"
    old = "export const oldValue = 1;\n"
    patch_text = "export const newValue = 2;\n"
    if case == "empty_baseline":
        old = ""
    elif case == "whitespace_baseline":
        old = "  \n"
    elif case == "unsupported_language":
        relative = "src/entry.vue"
    target = root / relative
    target.parent.mkdir(parents=True)
    target.write_text(old, encoding="utf-8")
    proposed = _parser_report_rows()
    baseline = _parser_report_rows()
    if case == "ordinary_empty":
        proposed = proposed[-1:]
        baseline = baseline[-1:]
    elif case == "unknown_baseline":
        baseline = []
    elif case == "degraded_baseline":
        baseline = _parser_report_rows("degraded", "partial_ast")
    elif case == "unknown_proposed":
        proposed = []
    elif case == "missing_loc":
        proposed = [{"name": "unlocated", "type": "Function", "features": []}, proposed[-1]]
    elif case == "advisory_findings":
        proposed[0]["features"] = ["synthetic_feature"]
        monkeypatch.setattr(engine, "DOCTRINE", {"architectural_integrity_rules": {
            "feature_tag_audit_rules": [{"tag": "synthetic_feature", "rule_key": "zustand_no_selector"}]}})
        monkeypatch.setattr(engine, "build_rule_taxonomy",
                            lambda: {"profiles": {"zustand_no_selector": {"mode": "advisory"}}})
    if case == "path_refusal":
        relative = "../escape.ts"
    elif case == "malformed_diff":
        patch_text = "@@ -1 +1 @@\n"
    elif case == "stale_diff":
        patch_text = "@@ -1 +1 @@\n-not current source\n+new\n"
    elif case == "no_effect":
        patch_text = "@@ -1 +1 @@\n-export const oldValue = 1;\n+export const oldValue = 1;\n"

    def sequence(path, _ext):
        calls["sequence"].append(path.name)
        return baseline if path.name.startswith("temp_mcp_existing_") else proposed

    def forbidden(*args, **kwargs):
        raise AssertionError("Synthetic region controls must not start a native parser")

    original_feature = engine._feature_tag_violations
    original_import = engine._collect_import_violations
    original_loc = engine._existing_loc_violation_keys

    def feature(rows, profiles):
        calls["feature"].append(rows)
        if case == "region_exception":
            raise RuntimeError("synthetic region failure")
        return original_feature(rows, profiles)

    def imports(*args, **kwargs):
        calls["imports"].append(args[1])
        return [] if case == "empty_import_result" else original_import(*args, **kwargs)

    def loc(*args, **kwargs):
        calls["baseline_loc"].append(args[0])
        return original_loc(*args, **kwargs)

    def owned(path, text):
        calls["owned"].append((path, text))
        return []

    monkeypatch.setattr(engine, "RAW_DIR", root / "engine_raw")
    monkeypatch.setattr(engine, "resolve_runtime_projects", lambda _root: {"MAIN": root})
    monkeypatch.setattr(engine, "load_effective_architecture_policy_context", lambda _raw: ({}, None))
    monkeypatch.setattr(engine, "run_ast_sequencer", sequence)
    monkeypatch.setattr(engine, "run_observed_subprocess", forbidden)
    monkeypatch.setattr(engine, "_feature_tag_violations", feature)
    monkeypatch.setattr(engine, "_collect_import_violations", imports)
    monkeypatch.setattr(engine, "_existing_loc_violation_keys", loc)
    monkeypatch.setattr(engine, "find_owned_decision_copies", owned)
    if case in {"sage_owned", "ownership_empty_result"}:
        monkeypatch.setattr(engine, "CODE_MAPS_DIR", root)
    if case in {"read_refusal", "write_refusal"}:
        original_open = builtins.open

        def controlled_open(file, mode="r", *args, **kwargs):
            if not isinstance(file, (str, Path)):
                return original_open(file, mode, *args, **kwargs)
            path = Path(file)
            if ((case == "read_refusal" and path == target and mode == "r")
                    or (case == "write_refusal" and path.name.startswith("temp_mcp_validate_"))):
                raise OSError("synthetic IO refusal")
            return original_open(file, mode, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", controlled_open)
    return engine.validate_proposed_patch(relative, patch_text, workspace_root=root)


@pytest.mark.parametrize("case", [
    "ordinary_empty", "empty_baseline", "whitespace_baseline", "read_refusal",
    "unknown_baseline", "degraded_baseline", "unknown_proposed", "disabled_architecture",
    "advisory_findings", "sage_owned", "ownership_empty_result", "empty_import_result",
    "missing_loc", "region_exception", "path_refusal", "unsupported_language",
    "malformed_diff", "stale_diff", "no_effect", "write_refusal",
])
def test_processing_scope_producer_contract(monkeypatch, tmp_path, case):
    calls = {name: [] for name in ("sequence", "feature", "imports", "owned", "baseline_loc")}
    if case == "region_exception":
        with pytest.raises(RuntimeError, match="synthetic region failure"):
            _run_case(monkeypatch, tmp_path, case, calls)
        assert len(calls["feature"]) == 1 and not calls["baseline_loc"]
        return
    result = _run_case(monkeypatch, tmp_path, case, calls)
    early = {"path_refusal", "unsupported_language", "malformed_diff",
             "stale_diff", "no_effect", "write_refusal"}
    if case in early:
        assert "governance_processing_scope" not in result
        assert not any(calls.values())
        assert result["status"] in {"FAIL", "NO_OP", "INCOMPLETE_EVIDENCE"}
        return
    expected = _scope()
    empty = case in {"empty_baseline", "read_refusal"}
    if empty:
        expected["imports"]["existing"] = "skipped_empty_existing_content"
    if case in {"sage_owned", "ownership_empty_result"}:
        expected["owned_decisions"] = dict(proposed="region_completed", existing="region_completed")
        assert len(calls["owned"]) == 2
    else:
        assert calls["owned"] == []
    assert result["governance_processing_scope"] == expected
    assert len(calls["feature"]) == 2 and len(calls["baseline_loc"]) == 1
    assert len(calls["imports"]) == (1 if empty else 2)
    assert len(calls["sequence"]) == (1 if empty else 2)
    assert json.loads(json.dumps(result))["governance_processing_scope"] == expected
    if case in {"unknown_baseline", "read_refusal", "empty_baseline"}:
        assert result["parser_observation_scope"]["existing"]["status"] == "unknown"
    if case == "unknown_proposed":
        assert result["parser_observation_scope"]["proposed"]["status"] == "unknown"
    if case == "degraded_baseline":
        assert result["parser_observation_scope"]["existing"]["reported_parser_status"] == "degraded"
    if case == "disabled_architecture":
        assert result["architecture_policy_application"]["architecture_sensitive_rules_enabled"] is False
    if case == "advisory_findings":
        assert result["status"] == "PASS" and result["introduced_violation_count"] == 0
        assert result["advisory_violation_count"] == 1
        assert result["advisory_violations"][0]["baseline_status"] == "introduced_advisory"
    for flag in ("complete_input_coverage", "complete_rule_coverage", "native_enforcement_verified"):
        assert expected[flag] is False


def test_processing_brief_keeps_control_flow_and_authority_separate():
    for status in ("PASS", "FAIL", "INVALID_CONTEXT"):
        payload = _payload()
        payload.update(status=status, governance_status=status)
        payload["parser_observation_scope"]["proposed"] = copy.deepcopy(
            payload["parser_observation_scope"]["existing"])
        text = _render(payload)
        assert 'granularity: "selected_engine_regions_only"' in text
        for name in ("loc_constraints", "feature_tags", "imports", "owned_decisions"):
            row = json.loads(next(line.split(": ", 1)[1] for line in text.splitlines()
                                  if line.startswith("  " + name + ": ")))
            assert row == payload["governance_processing_scope"][name]
        assert '"status": "unknown"' in text and "safe_to_apply: false" in text
        assert 'status: "NOT_RUN"' in text
        assert 'status: "' + ("INCOMPLETE_EVIDENCE" if status == "PASS" else status) + '"' in text
        assert "invocation history only" in text


def test_processing_brief_missing_or_other_protocol_is_unavailable():
    for value in (None, [], {}, True, "complete"):
        payload = _payload()
        payload["governance_processing_scope"] = value
        _assert_unavailable(payload)
    payload.pop("governance_processing_scope")
    _assert_unavailable(payload)
    for key in ("version", "identity_binding", "granularity"):
        for value in (None, "other", 0):
            payload = _payload()
            payload["governance_processing_scope"][key] = value
            _assert_unavailable(payload)


def test_processing_brief_invalid_region_never_leaves_partial_bundle():
    for name in ("loc_constraints", "feature_tags", "imports", "owned_decisions"):
        payload = _payload()
        payload["governance_processing_scope"].pop(name)
        _assert_unavailable(payload)
        for value in (None, [], {"proposed": True, "existing": "region_completed"},
                      {"existing": "region_completed"}, {"proposed": "region_completed"}):
            payload = _payload()
            payload["governance_processing_scope"][name] = value
            _assert_unavailable(payload)
    for name, lane, value in [
        ("loc_constraints", "existing", "skipped_empty_existing_content"),
        ("feature_tags", "proposed", "skipped_sage_path_guard"),
        ("imports", "proposed", "skipped_empty_existing_content"),
        ("owned_decisions", "proposed", "region_completed"),
    ]:
        payload = _payload()
        payload["governance_processing_scope"][name][lane] = value
        _assert_unavailable(payload)


def test_processing_brief_flags_require_actual_false():
    for flag in ("complete_input_coverage", "complete_rule_coverage", "native_enforcement_verified"):
        for value in (True, None, 0, "false"):
            payload = _payload()
            payload["governance_processing_scope"][flag] = value
            _assert_unavailable(payload)
        payload["governance_processing_scope"].pop(flag)
        _assert_unavailable(payload)


def test_processing_brief_does_not_traverse_unselected_payload():
    class Unselected:
        def __str__(self):
            raise AssertionError("Unselected source/symbol payload was traversed")
    payload = _payload()
    payload["governance_processing_scope"]["source"] = Unselected()
    payload["governance_processing_scope"]["imports"]["symbols"] = Unselected()
    text = _render(payload)
    assert 'granularity: "selected_engine_regions_only"' in text
    assert "symbols" not in text and "Unselected" not in text


def test_processing_brief_budget_retains_all_older_metadata():
    payload = _payload()
    found = None
    for size in range(0, server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS * 4, 16):
        payload["target_file"] = "x" * size
        text = _render(payload)
        if ('governance_processing_scope: "omitted_context_budget;' in text
                and "effective_policy_status:" in text and "  proposed: " in text):
            found = text
            break
    assert found is not None, "No pressure witness retained the higher-priority complete metadata"
    assert "  loc_constraints: " not in found and "  owned_decisions: " not in found
    assert "select format=machine on original request; no automatic repeat" in found
    assert "safe_to_apply: false" in found
    assert server.context_budget_profile(
        found, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"


def test_processing_brief_is_held_metadata_only(monkeypatch):
    from tools.core import architecture_blueprints
    payload = _payload()
    before = copy.deepcopy(payload)
    action = server._patch_validation_next_action_contract(
        "run_target_native_policy_and_validation_oracles_before_apply")
    monkeypatch.setattr(server, "_patch_validation_next_action_contract", lambda _action: action)
    def forbidden(*args, **kwargs):
        raise AssertionError("Region display invoked IO or an evidence producer")
    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(engine, "validate_proposed_patch", forbidden)
    monkeypatch.setattr(engine, "run_ast_sequencer", forbidden)
    monkeypatch.setattr(engine, "_parser_observation", forbidden)
    monkeypatch.setattr(architecture_blueprints, "load_effective_architecture_policy_context", forbidden)
    assert 'granularity: "selected_engine_regions_only"' in _render(payload)
    assert payload == before


def test_processing_machine_and_continuity_refusal_keep_history(byte_patch):
    governance = {"status": "PASS", "violations": [], "governance_processing_scope": _scope()}
    stack, producer, oracle = _mcp_fixture(byte_patch, governance=governance)
    with stack:
        payload = json.loads(server.validate_patch(
            byte_patch[3]["target_ref"], "", format="machine", patch_input=byte_patch[2]))
        assert payload["governance_processing_scope"] == governance["governance_processing_scope"]
        before = copy.deepcopy(payload)
        _render(payload)
        assert payload == before and producer.call_count == oracle.call_count == 1
        def evaluated(*args, **kwargs):
            (byte_patch[0] / byte_patch[3]["target_file"]).write_bytes(b"changed during governance")
            return governance
        producer.side_effect = evaluated
        refused = json.loads(server.validate_patch(
            byte_patch[3]["target_ref"], "", format="machine", patch_input=byte_patch[2]))
        text = _render(refused)
    assert refused["status"] == "INVALID_CONTEXT"
    assert refused["patch_input_receipt"]["source_binding"] == "REFUSED_AT_RETURN"
    assert refused["governance_processing_scope"] == governance["governance_processing_scope"]
    assert refused["safe_to_apply"] is False and "safe_to_apply: false" in text
    assert "invocation history only" in text
    assert producer.call_count == 2
