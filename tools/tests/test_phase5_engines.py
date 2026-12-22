from pathlib import Path

import pytest

from tools.engines.confidence_engine import scan_reflection_indicators
from tools.engines.blast_radius_engine import _atlas_dependency_coverage
from tools.engines.local_telemetry_engine import get_hybrid_telemetry_analysis, record_trace
from tools.engines.mcp_governance_engine import _symbol_loc, validate_proposed_patch
from tools.engines import mcp_governance_engine as mcp_governance
from tools.engines.test_impact_matcher import extract_base_name, generate_test_command, is_test_file
from tools.engines.ui_runtime_contract_analyzer import _smoke_plan, _smoke_route_for_target
from tools.core.import_classifier import should_enforce_alias_for_local_import
from tools.core.audit_rules import violates_canonical_alias_boundary
from tools.core import audit_rules, pipeline_policy
from tools.core.target_policy_profile import _payload_sha256, load_target_policy_contract


def test_ui_smoke_route_requires_explicit_route_evidence() -> None:
    assert _smoke_route_for_target("src/ideation/Editor.tsx", "writing") == "/"

    fallback = _smoke_plan(
        {"target_path": "src/publishing/Panel.tsx", "studio": "publishing", "ui_surface": True},
        "medium",
        [],
    )
    explicit = _smoke_plan(
        {"target_path": "src/feature/Panel.tsx", "studio": "feature", "ui_surface": True},
        "medium",
        [],
        {"smoke_path": "/verified-feature", "source": "framework_route_contract"},
    )

    assert fallback["suggested_route"] == "/"
    assert fallback["route_source"] == "root_fallback_not_target_route"
    assert explicit["suggested_route"] == "/verified-feature"
    assert explicit["route_source"] == "framework_route_contract"


def test_blast_radius_exposes_unavailable_atlas_dependency_coverage():
    evidence = _atlas_dependency_coverage(
        {
            "MAIN": {
                "project": {
                    "sequencer_evidence": {
                        "coverage": {
                            "details": [
                                {
                                    "claim_status": "unavailable",
                                    "status_counts": {
                                        "observed": 0,
                                        "degraded": 0,
                                        "unavailable": 12,
                                    },
                                }
                            ],
                            "warnings": [{"warning": "parser unavailable"}],
                        }
                    }
                }
            }
        }
    )

    assert evidence["status"] == "unavailable"
    assert evidence["status_counts"]["unavailable"] == 12
    assert evidence["warning_count"] == 1
    assert "forbids" in evidence["claim_boundary"]


def test_mcp_governance_uses_runtime_module_root_not_legacy_fallback():
    source = Path(__file__).parents[1] / "engines" / "mcp_governance_engine.py"
    text = source.read_text(encoding="utf-8")
    assert "get_module_root_name()" in text
    assert 'DOCTRINE.get("layer_definitions"' not in text
    assert '"lifecycle-modules"' not in text


def test_mcp_governance_alias_rule_requires_exact_target_alias_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr(
        mcp_governance,
        "resolve_runtime_projects",
        lambda root: {"WEB": root},
    )
    monkeypatch.setitem(
        audit_rules.DYNAMIC_CONFIG,
        "_target_root_override",
        {"enabled": True, "observed_path_aliases": []},
    )

    without_alias_evidence = validate_proposed_patch(
        "src/lifecycle-modules/01-ideation/features/demo.tsx",
        "import x from '../../../../platform/core/serviceContainer';\nexport const Demo = () => null;\n",
        workspace_root=tmp_path,
    )
    assert without_alias_evidence["status"] == "PASS"
    assert "relative_imports_no_alias" not in {
        item["rule"] for item in without_alias_evidence["violations"]
    }

    monkeypatch.setitem(
        audit_rules.DYNAMIC_CONFIG,
        "_target_root_override",
        {"enabled": True, "observed_path_aliases": ["@/*"]},
    )
    with_alias_evidence = validate_proposed_patch(
        "src/lifecycle-modules/01-ideation/features/demo.tsx",
        "import x from '../../../../platform/core/serviceContainer';\nexport const Demo = () => null;\n",
        workspace_root=tmp_path,
    )
    assert with_alias_evidence["status"] == "FAIL"
    assert "relative_imports_no_alias" in {
        item["rule"] for item in with_alias_evidence["violations"]
    }


def test_mcp_governance_preserves_safe_sibling_and_barrel_imports():
    sibling = validate_proposed_patch(
        "src/platform/ai/widgets/ProjectAiSettingsModal.tsx",
        "import { AgentCard } from './AgentCard';\nexport const ProjectAiSettingsModal = AgentCard;\n",
    )
    barrel = validate_proposed_patch(
        "src/platform/ai/widgets/index.ts",
        "export { AgentCard } from './AgentCard';\n",
    )

    for result in (sibling, barrel):
        assert "relative_imports_no_alias" not in [item["rule"] for item in result["violations"]]


def test_mcp_governance_keeps_sage_limit_without_measurement_proof(monkeypatch, tmp_path):
    effective_policy = {
        "projects": {
            "MAIN": {
                "tools": [
                    {
                        "id": "biome",
                        "config_files": [
                            {
                                "path": "biome.json",
                                "sha256": "a" * 64,
                                "static_projection": {
                                    "status": "partial_literal_projection",
                                    "rule_level_contract": "tool_specific_literal_v1",
                                    "scope_match_contract": "tool_specific_segment_glob_v1",
                                    "literal_applicability": {
                                        "contract": "bounded_literal_applicability_v1",
                                        "policy_sha256": _payload_sha256(load_target_policy_contract()["static_projection"]["literal_applicability"]),
                                        "status": "bounded_declared_subset", "reasons": [],
                                    },
                                    "extends_unresolved": False,
                                    "rules_truncated": False,
                                    "rules": [
                                        {
                                            "id": "complexity/noExcessiveLinesPerFunction",
                                            "state": "enforced",
                                            "numeric_options": {"maxLines": 100},
                                            "scope": {"includes": ["src/**/*.tsx"], "excludes": []},
                                        }
                                    ],
                                },
                            }
                        ],
                    }
                ]
            }
        }
    }
    monkeypatch.setitem(pipeline_policy.DYNAMIC_CONFIG, "effective_target_policy", effective_policy)
    monkeypatch.setattr(mcp_governance, "resolve_runtime_projects", lambda _root: {"MAIN": tmp_path})
    monkeypatch.setattr(
        mcp_governance,
        "run_ast_sequencer",
        lambda *_args, **_kwargs: [
            {"type": "Component", "name": "Panel", "line": 1, "endLine": 420, "features": []}
        ],
    )
    monkeypatch.setattr(
        mcp_governance,
        "load_effective_architecture_policy_context",
        lambda _raw_dir: ({}, None),
    )

    result = validate_proposed_patch(
        "src/Panel.tsx",
        "export const Panel = () => null;\n",
        workspace_root=tmp_path,
    )

    loc_findings = [row for row in result["violations"] if row["rule"] == "loc_limits_component"]
    assert len(loc_findings) == 1
    assert loc_findings[0]["limit"] == 400
    assert (
        loc_findings[0]["limit_authority"]
        == "sage_default"
    )
    assert loc_findings[0]["target_policy_resolution"]["project"] == "MAIN"
    assert loc_findings[0]["target_policy_resolution"]["file"] == "src/Panel.tsx"


def test_mcp_governance_requires_exact_project_policy_for_architecture_rules(monkeypatch, tmp_path):
    monkeypatch.setattr(
        mcp_governance,
        "resolve_runtime_projects",
        lambda root: {"WEB": root},
    )

    def policy(profile):
        return {
            "meta": {"kind": "effective_architecture_policy", "version": "v1"},
            "invalidation": {"atlas_snapshot_id": "snapshot-a"},
            "projects": {
                "WEB": {
                    "status": "ACTIVE",
                    "policy_activation_allowed": True,
                    "recommended_profile": profile,
                    "feature_flags": {"architecture_sensitive_rules": "enabled"},
                }
            },
        }

    monkeypatch.setattr(
        mcp_governance,
        "load_effective_architecture_policy_context",
        lambda _raw_dir: (policy("NEXTJS_APP_ROUTER"), "snapshot-a"),
    )
    next_result = validate_proposed_patch(
        "src/domain/order.ts",
        "import { Button } from '@/ui/Button';\nexport const order = Button;\n",
        workspace_root=tmp_path,
    )

    monkeypatch.setattr(
        mcp_governance,
        "load_effective_architecture_policy_context",
        lambda _raw_dir: (policy("CLEAN_ARCHITECTURE"), "snapshot-a"),
    )
    clean_result = validate_proposed_patch(
        "src/domain/order.ts",
        "import { Button } from '@/ui/Button';\nexport const order = Button;\n",
        workspace_root=tmp_path,
    )

    self_claimed_next_rules = {row["rule"] for row in next_result["violations"]}
    clean_rules = {row["rule"] for row in clean_result["violations"]}
    assert "domain_ui_leaks" not in self_claimed_next_rules
    assert "domain_ui_leaks" in clean_rules
    assert next_result["architecture_policy_application"] == {
        "authority": "effective_architecture_policy_v1",
        "project": "WEB",
        "effective_policy_status": "ACTIVE",
        "recommended_profile": "NEXTJS_APP_ROUTER",
        "architecture_sensitive_rules_enabled": True,
        "expected_snapshot_id": "snapshot-a",
        "observed_snapshot_id": "snapshot-a",
    }


def test_alias_hygiene_does_not_flag_package_subpath_imports():
    assert should_enforce_alias_for_local_import("./local/Button", "@/")
    assert should_enforce_alias_for_local_import("../platform/service", "@/")
    assert not should_enforce_alias_for_local_import("react-dom/client", "@/")
    assert not should_enforce_alias_for_local_import("zustand/react/shallow", "@/")
    assert not should_enforce_alias_for_local_import("@scope/pkg/subpath", "@/")

    package_subpaths = validate_proposed_patch(
        "src/main.tsx",
        "import ReactDOM from 'react-dom/client';\nimport { shallow } from 'zustand/react/shallow';\nexport const ok = true;\n",
    )
    assert "relative_imports_no_alias" not in [item["rule"] for item in package_subpaths["violations"]]


def test_alias_boundary_scope_preserves_safe_variants_and_flags_boundary_bypass():
    base = {
        "language": "typescript",
        "primary_alias": "@/",
        "module_root_name": "modules",
        "alias_contract_applies": True,
    }
    module_file = "src/modules/billing/ui/Card.tsx"

    assert not violates_canonical_alias_boundary(module_file, "./Button", **base)
    assert not violates_canonical_alias_boundary(module_file, "../model/types", **base)
    assert not violates_canonical_alias_boundary("src/platform/ai/widgets/index.ts", "./AgentCard", **base)
    assert not violates_canonical_alias_boundary(
        "src/platform/ai/widgets/ProjectAiSettingsModal.tsx",
        "./AiSettingsSidebar",
        **base,
    )
    assert violates_canonical_alias_boundary(module_file, "../../other-module/api", **base)
    assert violates_canonical_alias_boundary(module_file, "../../../platform/api", **base)
    assert not violates_canonical_alias_boundary("src/pages/Home.tsx", "./Button", **base)
    assert not violates_canonical_alias_boundary("src/pages/nested/Home.tsx", "../Button", **base)
    assert not violates_canonical_alias_boundary(
        "src/layouts/components/PanelControls.tsx",
        "../types",
        **base,
    )
    assert violates_canonical_alias_boundary(
        "src/layouts/components/PanelControls.tsx",
        "../../platform/api",
        **base,
    )
    assert not violates_canonical_alias_boundary("src/pages/Home.tsx", "./nested/../Button", **base)
    assert violates_canonical_alias_boundary("src/pages/Home.tsx", "./nested/../../platform/api", **base)
    assert not violates_canonical_alias_boundary(module_file, "react-dom/client", **base)
    assert not violates_canonical_alias_boundary(module_file, "../../theme.css", **base)
    assert not violates_canonical_alias_boundary(
        module_file,
        "../../../platform/api",
        **{**base, "alias_contract_applies": False},
    )
    assert not violates_canonical_alias_boundary(
        module_file,
        "../../../platform/api",
        **{**base, "language": "python"},
    )


def test_mcp_governance_rejects_path_escape_targets():
    result = validate_proposed_patch("../outside.py", "print('nope')\n")
    assert result["status"] == "FAIL"
    assert "mcp_path_escape" in [item["rule"] for item in result["violations"]]


def test_mcp_governance_fails_closed_for_unsupported_and_observation_only_languages(tmp_path):
    ruby = validate_proposed_patch(
        "spec/widget_spec.rb",
        "class Widget\n  def call\n    true\n  end\nend\n",
        workspace_root=tmp_path,
    )
    vue = validate_proposed_patch(
        "src/Widget.vue",
        "<template><div>Widget</div></template>\n",
        workspace_root=tmp_path,
    )

    for result, language in ((ruby, "unknown"), (vue, "vue")):
        assert result["status"] == "INCOMPLETE_EVIDENCE"
        assert result["safe_to_apply"] is False
        assert result["unsupported_language"] is True
        assert result["language"] == language
        assert "unsupported_language_extension" in [item["rule"] for item in result["violations"]]


def test_mcp_governance_rejects_no_effect_unified_diff(tmp_path):
    target = tmp_path / "sample.ts"
    target.write_text("export const value = 1;\n", encoding="utf-8")
    result = validate_proposed_patch(
        "sample.ts",
        "--- a/sample.ts\n+++ b/sample.ts\n@@ -1,1 +1,1 @@\n-export const value = 1;\n+export const value = 1;\n",
        workspace_root=tmp_path,
    )
    assert result["status"] == "NO_OP"
    assert result["safe_to_apply"] is False
    assert result["no_op_patch"] is True
    assert "mcp_no_effect_patch" in [item["rule"] for item in result["violations"]]


def test_mcp_governance_uses_audit_rule_mode_and_feature_tag_delta(monkeypatch, tmp_path):
    target = tmp_path / "src" / "service.ts"
    target.parent.mkdir(parents=True)
    target.write_text(
        "import { useProjectStore } from './stores/projectStore';\n"
        "export const current = () => useProjectStore();\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        mcp_governance,
        "build_rule_taxonomy",
        lambda: {"profiles": {"zustand_no_selector": {"mode": "enforced"}}},
    )

    unchanged = validate_proposed_patch(
        "src/service.ts",
        "import { useProjectStore } from './stores/projectStore';\n"
        "export const current = () => useProjectStore();\n"
        "export const note = true;\n",
        workspace_root=tmp_path,
    )

    assert unchanged["status"] == "PASS"
    assert unchanged["introduced_violation_count"] == 0
    assert any(row["rule"] == "zustand_no_selector" for row in unchanged["unchanged_violations"])


def test_mcp_governance_keeps_new_advisory_feature_tag_non_blocking(monkeypatch, tmp_path):
    monkeypatch.setattr(
        mcp_governance,
        "build_rule_taxonomy",
        lambda: {"profiles": {"zustand_no_selector": {"mode": "advisory"}}},
    )

    result = validate_proposed_patch(
        "src/service.ts",
        "import { useProjectStore } from './stores/projectStore';\n"
        "export const current = () => useProjectStore();\n",
        workspace_root=tmp_path,
    )

    assert result["status"] == "PASS"
    assert result["introduced_violation_count"] == 0
    assert result["advisory_violation_count"] == 1
    assert result["advisory_violations"][0]["rule"] == "zustand_no_selector"
    assert result["advisory_violations"][0]["baseline_status"] == "introduced_advisory"


def test_mcp_governance_does_not_treat_imperative_zustand_api_as_hook_subscription(monkeypatch, tmp_path):
    monkeypatch.setattr(
        mcp_governance,
        "build_rule_taxonomy",
        lambda: {"profiles": {"zustand_no_selector": {"mode": "enforced"}}},
    )

    result = validate_proposed_patch(
        "src/service.ts",
        "import { useProjectStore } from './stores/projectStore';\n"
        "export const save = () => useProjectStore.getState().saveFullProject();\n",
        workspace_root=tmp_path,
    )

    assert result["status"] == "PASS"
    assert not any(row["rule"] == "zustand_no_selector" for row in result["violations"])


def test_mcp_governance_rejects_unified_diff_with_stale_source_context(tmp_path):
    target = tmp_path / "sample.ts"
    target.write_text("export const value = 2;\n", encoding="utf-8")

    result = validate_proposed_patch(
        "sample.ts",
        "--- a/sample.ts\n+++ b/sample.ts\n@@ -1,1 +1,1 @@\n-export const value = 1;\n+export const value = 3;\n",
        workspace_root=tmp_path,
    )

    assert result["status"] == "FAIL"
    assert result["invalid_patch"] is True
    assert "mcp_patch_source_mismatch" in [item["rule"] for item in result["violations"]]


def test_mcp_governance_symbol_loc_prefers_line_coordinates():
    symbol = {"start": 194, "end": 601, "line": 9, "endLine": 18}
    assert _symbol_loc(symbol) == 10


def test_test_impact_matcher_polyglot_naming_and_commands():
    assert is_test_file("src/Foo.test.tsx")
    assert is_test_file("tests/test_book_chapter.py")
    assert is_test_file("pkg/book_chapter_test.go")
    assert is_test_file("src/BookChapterTest.java")
    assert extract_base_name("BookChapter.test.tsx") == "BookChapter"
    assert extract_base_name("test_book_chapter.py") == "book_chapter"
    assert generate_test_command("pkg/book_chapter_test.go").startswith("go test")


def test_confidence_engine_detects_dynamic_magic_tokens():
    indicators = scan_reflection_indicators("value = getattr(obj, name)\nmodule = importlib.import_module(name)\n")
    assert any("getattr" in item for item in indicators)
    assert len(indicators) >= 2


@pytest.mark.parametrize("dependency_status,dependent_count", [("PASS", 0), ("PASS", 2), ("UNKNOWN", 0)])
def test_confidence_static_fallback_is_bounded_without_changing_metrics(
    monkeypatch, dependency_status, dependent_count,
):
    from tools.engines import confidence_engine as engine
    from tools.core import layer_resolver

    node = "MAIN::src/value.ts"
    atlas = {"MAIN": {"files": {"src/value.ts": {"import_records": []}}}}
    monkeypatch.setattr(engine, "load_atlas_data", lambda: atlas)
    monkeypatch.setattr(engine, "project_runtime_atlas", lambda data: (data, {}))
    monkeypatch.setattr(engine, "load_source_text", lambda *_args, **_kwargs: "export const value = 1;\n")
    monkeypatch.setattr(engine, "require_doctrine_mapping", lambda _name: {})
    monkeypatch.setattr(layer_resolver, "resolve_layer", lambda *_args: None)
    edges = [{"source": f"MAIN::src/consumer{i}.ts", "target": node} for i in range(dependent_count)]
    monkeypatch.setattr(engine, "_dependency_graph_evidence", lambda: (
        {"edges": edges, "cycles": []}, {"status": dependency_status},
    ))

    result = engine.evaluate_file_confidence(node)
    assert result["confidence_matrix"] == {
        "dead_code_confidence": 0.97,
        "merge_safety": "UNKNOWN" if dependency_status != "PASS" else "MEDIUM" if dependent_count else "SAFE",
        "architecture_drift_certainty": 0.1, "dynamic_magic_hazard": 0.0,
    }
    assert result["metrics"]["blast_radius_dependents"] == dependent_count
    assert result["input_evidence"]["circular_deps"]["status"] == dependency_status
    reasons = result["metrics"]["risk_mitigation_reasons"]
    if dependency_status != "PASS":
        assert any("unavailable" in reason for reason in reasons)
        assert "unavailable" in result["verdict"]
    elif dependent_count:
        assert any("Moderate dependent count" in reason for reason in reasons)
    else:
        assert reasons == [engine.NO_STATIC_RISK_INDICATORS_REASON]
        assert "does not prove runtime correctness" in reasons[0]
        assert "authorize a merge or deployment" in reasons[0]
    assert "not a standalone merge or deploy approval" in result["decision_boundary"]


def test_local_telemetry_records_and_maps_trace_shape():
    trace = record_trace("component", "MAIN::src/main.tsx", 12)
    assert trace["trace_origin"] == "local"
    analysis = get_hybrid_telemetry_analysis()
    assert "mapped_hotpaths" in analysis
    assert analysis["coverage_gap_label"] == "local_session_coverage_gap"
    assert "trace_origin_summary" in analysis
    assert analysis["total_captured_traces"] >= 1



def _parser_report_rows(status="observed", depth="ast_normalized"):
    return [
        {"type": "Function", "name": "ordinary", "start": 1, "end": 1, "features": []},
        {"type": "Meta", "name": "__file_meta__", "start": 0, "end": 0,
         "parserStatus": status, "parserKind": "typescript_compiler_api",
         "semanticDepth": depth, "parserDiagnosticCount": 0},
    ]


def _assert_unknown_parser_report(result, count):
    assert result["status"] == "unknown"
    assert result["returned_symbol_records"] == count
    for field in ("reported_parser_status", "reported_parser_kind",
                  "reported_semantic_depth", "reported_diagnostic_count"):
        assert result[field] is None


def test_parser_report_observed_meta_is_not_full_rule_coverage():
    rows = _parser_report_rows()
    rows.insert(0, {"type": "Function", "name": "__file_meta__"})
    result = mcp_governance._parser_observation(rows)
    assert result == {
        "status": "reported", "reported_parser_status": "observed",
        "reported_parser_kind": "typescript_compiler_api",
        "reported_semantic_depth": "ast_normalized",
        "reported_diagnostic_count": 0, "returned_symbol_records": 2,
    }
    assert "safe_to_apply" not in result and "complete_rule_coverage" not in result


def test_parser_report_valid_empty_native_file_is_reported():
    result = mcp_governance._parser_observation(_parser_report_rows()[1:])
    assert result["status"] == "reported"
    assert result["reported_parser_status"] == "observed"
    assert result["returned_symbol_records"] == 0


def test_parser_report_retains_degraded_native_state():
    rows = _parser_report_rows("degraded", "partial_ast")
    rows[1]["parserDiagnosticCount"] = 3
    result = mcp_governance._parser_observation(rows)
    assert result["status"] == "reported"
    assert result["reported_parser_status"] == "degraded"
    assert result["reported_semantic_depth"] == "partial_ast"
    assert result["reported_diagnostic_count"] == 3


def test_parser_report_retains_unavailable_native_state():
    result = mcp_governance._parser_observation(
        _parser_report_rows("unavailable", "unavailable")[1:])
    assert result["status"] == "reported"
    assert result["reported_parser_status"] == "unavailable"
    assert result["reported_semantic_depth"] == "unavailable"


def test_parser_report_empty_list_is_unknown_not_observed():
    _assert_unknown_parser_report(mcp_governance._parser_observation([]), 0)


def test_parser_report_legacy_symbol_list_does_not_infer_success():
    _assert_unknown_parser_report(
        mcp_governance._parser_observation(_parser_report_rows()[:1]), 1)


def test_parser_report_duplicate_meta_is_ambiguous():
    rows = _parser_report_rows()
    rows.append(dict(rows[1]))
    _assert_unknown_parser_report(mcp_governance._parser_observation(rows), 1)


def test_parser_report_invalid_container_never_means_empty():
    class CustomList(list):
        pass
    for value in (None, {}, (), "[]", CustomList(_parser_report_rows())):
        _assert_unknown_parser_report(mcp_governance._parser_observation(value), None)


def test_parser_report_malformed_collection_never_reports_partial_count():
    class CustomRow(dict):
        def get(self, *args):
            raise AssertionError("Custom row must not be accessed")
    for value in (None, "row", [], CustomRow()):
        rows = [_parser_report_rows()[0], value, _parser_report_rows()[1]]
        _assert_unknown_parser_report(mcp_governance._parser_observation(rows), None)


def test_parser_report_missing_or_malformed_native_scalars_stay_unknown():
    for field in ("parserStatus", "parserKind", "semanticDepth"):
        for bad in (None, "", " ", [], False):
            rows = _parser_report_rows()
            rows[1][field] = bad
            _assert_unknown_parser_report(mcp_governance._parser_observation(rows), 1)
    rows = _parser_report_rows()
    rows[1]["type"] = "Function"
    _assert_unknown_parser_report(mcp_governance._parser_observation(rows), 2)


def test_parser_report_diagnostic_counter_is_exact_nonnegative_integer():
    for bad in (None, True, False, -1, 0.0, "0"):
        rows = _parser_report_rows()
        rows[1]["parserDiagnosticCount"] = bad
        _assert_unknown_parser_report(mcp_governance._parser_observation(rows), 1)


def test_parser_report_is_pure_and_does_not_copy_unselected_payload(monkeypatch):
    import builtins
    import copy
    import json
    import subprocess
    rows = _parser_report_rows()
    before = copy.deepcopy(rows)
    class Unvisited:
        def __repr__(self):
            raise AssertionError("Unselected payload traversed")
    sentinel = Unvisited()
    rows[0]["unselected"] = sentinel
    def forbidden(*args, **kwargs):
        raise AssertionError("Pure projection crossed IO/parser/policy boundary")
    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(mcp_governance, "run_ast_sequencer", forbidden)
    monkeypatch.setattr(mcp_governance, "load_effective_architecture_policy_context", forbidden)
    result = mcp_governance._parser_observation(rows)
    assert result["status"] == "reported" and json.loads(json.dumps(result)) == result
    assert rows[0]["unselected"] is sentinel
    assert {k: v for k, v in rows[0].items() if k != "unselected"} == before[0]
    assert rows[1] == before[1]


def _mock_parser_report_governance(monkeypatch, tmp_path, proposed, baseline):
    target = tmp_path / "src" / "entry.ts"
    target.parent.mkdir()
    target.write_text("export const oldValue = 1;\n", encoding="utf-8")
    sequenced, projected = [], []
    original_project = mcp_governance._parser_observation
    def sequence(path, _ext):
        rows = baseline if path.name.startswith("temp_mcp_existing_") else proposed
        sequenced.append(rows)
        return rows
    def project(rows):
        projected.append(rows)
        return original_project(rows)
    def forbidden(*args, **kwargs):
        raise AssertionError("Mocked producer must not start a native parser")
    monkeypatch.setattr(mcp_governance, "RAW_DIR", tmp_path / "engine_raw")
    monkeypatch.setattr(mcp_governance, "resolve_runtime_projects", lambda root: {"MAIN": root})
    monkeypatch.setattr(mcp_governance, "load_effective_architecture_policy_context", lambda _raw: ({}, None))
    monkeypatch.setattr(mcp_governance, "run_ast_sequencer", sequence)
    monkeypatch.setattr(mcp_governance, "run_observed_subprocess", forbidden)
    monkeypatch.setattr(mcp_governance, "_parser_observation", project)
    result = validate_proposed_patch("src/entry.ts", "export const newValue = 2;\n",
                                     workspace_root=tmp_path)
    return result, sequenced, projected


def test_parser_report_engine_uses_same_held_lanes_without_extra_sequence(monkeypatch, tmp_path):
    import json
    proposed, baseline = _parser_report_rows(), _parser_report_rows("degraded", "partial_ast")
    result, sequenced, projected = _mock_parser_report_governance(
        monkeypatch, tmp_path, proposed, baseline)
    assert len(sequenced) == len(projected) == 2
    assert sequenced[0] is proposed and sequenced[1] is baseline
    assert projected[0] is proposed
    assert all(left is right for left, right in zip(projected[1], baseline))
    scope = result["parser_observation_scope"]
    assert scope["proposed"]["reported_parser_status"] == "observed"
    assert scope["existing"]["reported_parser_status"] == "degraded"
    assert scope["identity_binding"] == "same_invocation_returned_metadata_only"
    assert result["metrics"]["symbols_analyzed"] == len(proposed)
    assert json.loads(json.dumps(result))["parser_observation_scope"] == scope


def test_parser_report_unknown_baseline_is_not_verified_clean(monkeypatch, tmp_path):
    result, sequenced, _ = _mock_parser_report_governance(
        monkeypatch, tmp_path, _parser_report_rows(), [])
    assert len(sequenced) == 2
    _assert_unknown_parser_report(result["parser_observation_scope"]["existing"], 0)
    assert result["parser_observation_scope"]["complete_rule_coverage"] is False
    assert result["parser_observation_scope"]["complete_input_coverage"] is False


def test_parser_report_pre_ast_refusal_does_not_invent_full_evaluation(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("Precheck refusal must not sequence")
    monkeypatch.setattr(mcp_governance, "run_ast_sequencer", forbidden)
    result = validate_proposed_patch("../outside.ts", "export const value = 1;",
                                     workspace_root=tmp_path)
    assert result["status"] == "FAIL"
    assert "parser_observation_scope" not in result


def test_parser_report_legacy_rows_preserve_previous_findings_and_no_new_gate(monkeypatch, tmp_path):
    legacy = _parser_report_rows()[:1]
    result, _, _ = _mock_parser_report_governance(monkeypatch, tmp_path, legacy, legacy)
    assert result["status"] == "PASS" and result["violations"] == []
    assert result["introduced_violation_count"] == result["resolved_violation_count"] == 0
    scope = result["parser_observation_scope"]
    _assert_unknown_parser_report(scope["proposed"], 1)
    _assert_unknown_parser_report(scope["existing"], 1)
    for field in ("complete_input_coverage", "complete_rule_coverage", "native_enforcement_verified"):
        assert scope[field] is False
    assert "safe_to_apply" not in scope and "full_rule_pass" not in scope
