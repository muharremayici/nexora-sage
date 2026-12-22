from __future__ import annotations

import json
from copy import deepcopy

import pytest

from tools.mcp import server


@pytest.fixture
def unresolved_export_inputs():
    from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION, LOC_MEASUREMENT_VERSION
    parser = {"reported_by_adapter": True, "status": "observed", "parser_diagnostic_count": 0,
              "parser_kind": "typescript_compiler_api"}
    meta = {"language": "typescript", "ast_contract_version": AST_CONTRACT_VERSION, "parser_evidence": parser,
            "hash": "a" * 64, "import_records": [], "symbols": [], "internal_deps": []}
    span = {"line": 2, "end_line": 2, "start": 10, "end": 48}
    record = {"version": LOC_MEASUREMENT_VERSION, "status": "observed", "offset_unit": "utf8_bytes",
              "source_hash": meta["hash"], "atlas_source_hash": "b" * 32, "ast_contract_version": AST_CONTRACT_VERSION,
              "parser_kind": parser["parser_kind"], "parser_version": "5.9.3", "non_iife": True,
              "callable_kind": "function_declaration", "runtime_execution": "not_established",
              "spans": {"declaration": span, "callable": {**span, "start": 17}}}
    symbol = {**span, "name": "siblingHelper", "exported": True, "parser_kind": parser["parser_kind"],
              "parser_version": "5.9.3", "loc_measurement_evidence": record}
    target = {**meta, "symbols": [symbol]}
    named = {"source": "mixed.ts", "raw_source": "./mixed", "kind": "named", "scope": "top_level",
             "name": "usedHelper"}
    importer = {**meta, "internal_deps": ["mixed.ts"], "import_records": [named, dict(named)]}
    row = {"project": "MAIN", "file": "mixed.ts", "symbol": "siblingHelper", "language": "typescript",
           "status": "UNKNOWN", "mutation_proposed": False}
    return [row], {"mixed.ts": target, "consumer.ts": importer}


def test_unresolved_export_keeps_its_declaration_and_sibling_import_separate(unresolved_export_inputs):
    from tools.core.dead_code_reachability_review import project_unresolved_export_reviews
    rows, files = unresolved_export_inputs
    original = deepcopy((rows, files))
    enriched, = project_unresolved_export_reviews(rows, files)
    review = enriched["review_context"]
    assert enriched["status"] == "UNKNOWN" and enriched["mutation_proposed"] is False
    assert review["declaration"] == {"line": 2, "end_line": 2, "source_sha256": files["mixed.ts"]["hash"]}
    assert review["matching_importer_count"] == 0 and review["file_import_pair_count"] == 1
    assert review["examples"] == [{"file": "consumer.ts", "imported_name": "usedHelper", "relation": "other_name_in_same_file"}]
    assert (rows, files) == original


@pytest.mark.parametrize("damage", ["legacy", "duplicate", "hash", "parser", "span", "not_exported"])
def test_unresolved_export_withholds_unbound_declaration(unresolved_export_inputs, damage):
    from tools.core.dead_code_reachability_review import project_unresolved_export_reviews
    rows, files = unresolved_export_inputs
    target = files["mixed.ts"]
    symbol = target["symbols"][0]
    if damage == "legacy":
        symbol.pop("loc_measurement_evidence")
    elif damage == "duplicate":
        target["symbols"].append(deepcopy(symbol))
    elif damage == "hash":
        target["hash"] = "f" * 64
    elif damage == "parser":
        target["parser_evidence"] = {**target["parser_evidence"], "status": "degraded"}
    elif damage == "span":
        symbol["line"] = 1
    else:
        symbol["exported"] = False
    enriched, = project_unresolved_export_reviews(rows, files)
    assert enriched["review_context"]["declaration"] is None
    assert enriched["status"] == "UNKNOWN"


@pytest.mark.parametrize("damage", ["bare", "dynamic", "unresolved", "ambiguous", "namespace", "legacy"])
def test_unresolved_export_refuses_unattributable_import(unresolved_export_inputs, damage):
    from tools.core.dead_code_reachability_review import project_unresolved_export_reviews
    rows, files = unresolved_export_inputs
    caller = files["consumer.ts"]
    record = caller["import_records"][0].copy()
    caller["import_records"] = [record]
    if damage == "bare":
        record["raw_source"] = "mixed.ts"
    elif damage in ("dynamic", "namespace"):
        record["kind"] = damage
    elif damage == "unresolved":
        caller["internal_deps"] = []
    elif damage == "ambiguous":
        caller["import_records"].append({**record, "source": "mixed/index.ts"})
    else:
        caller.pop("import_records")
    enriched, = project_unresolved_export_reviews(rows, files)
    assert enriched["review_context"]["examples"] == []
    assert enriched["review_context"]["matching_importer_count"] == 0


def test_unresolved_export_preserves_matching_example_under_cap(unresolved_export_inputs):
    from tools.core.dead_code_reachability_review import project_unresolved_export_reviews
    rows, files = unresolved_export_inputs
    caller = files["consumer.ts"]
    for i in range(4):
        files[f"extra{i}.ts"] = deepcopy(caller)
    files["extra3.ts"]["import_records"][0]["name"] = "siblingHelper"
    review = project_unresolved_export_reviews(rows, files)[0]["review_context"]
    assert review["file_import_pair_count"] == 6 and review["omitted_import_pairs"] == 3
    assert review["matching_importer_count"] == 1
    assert review["examples"][-1] == {"file": "extra3.ts", "imported_name": "siblingHelper", "relation": "same_export_name"}


def test_mcp_unresolved_export_brief_keeps_candidates_and_legacy_separate(unresolved_export_inputs, monkeypatch, tmp_path):
    from tools.core.dead_code_reachability_review import project_unresolved_export_reviews
    rows, files = unresolved_export_inputs
    artifact = {"items": [], "unresolved_reachability": project_unresolved_export_reviews(rows, files)}
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda root: tmp_path)
    monkeypatch.setattr(server, "_artifact_or_missing", lambda *args: (artifact, None))
    monkeypatch.setattr(server, "_target_file_from_ref", lambda raw, ref: "src/" + ref.split("::", 1)[1])
    monkeypatch.setattr(server, "_target_context_from_project_file", lambda raw, project, path, **kw: {"target_file": "src/" + path})
    brief = server.get_dead_code(path="src/mixed.ts", max_items=1)
    assert "unresolved_exports:" in brief and '"declaration_line": 2' in brief
    row = next(json.loads(line.strip()[2:]) for line in brief.splitlines() if line.strip().startswith("- {"))
    assert row["followup_calls"] == [
        {"tool": "inspect_symbol", "arguments": {"symbol": "siblingHelper", "project": "MAIN", "target_root": ""}},
        {"tool": "get_test_impact", "arguments": {"target_file": "MAIN::src/mixed.ts", "target_root": ""}},
    ]
    assert '"target_file": "src/consumer.ts"' in brief and '"relation": "other_name_in_same_file"' in brief
    assert json.loads(server.get_dead_code(format="machine")) == []
    assert "unresolved_exports:" not in server.get_dead_code(path="absent")
    artifact["items"] = [{"project": "MAIN", "file": "mixed.ts", "symbol": "another"}]
    assert "unresolved_exports:" not in server.get_dead_code(max_items=1)
    artifact.update(items=[], unresolved_reachability=rows)
    assert "unresolved_exports:" not in server.get_dead_code()


def test_dead_code_followups_keep_external_root_and_explicit_project(unresolved_export_inputs, tmp_path, monkeypatch):
    from tools.core.dead_code_reachability_review import project_unresolved_export_reviews
    rows, files = unresolved_export_inputs
    rows[0].update(project="DEMO", scoped_file="DEMO::mixed.ts")
    artifact = {"items": [], "unresolved_reachability": project_unresolved_export_reviews(rows, files)}
    root = str(tmp_path / "React app")
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda target: tmp_path)
    monkeypatch.setattr(server, "_artifact_or_missing", lambda *args: (artifact, None))
    monkeypatch.setattr(server, "_target_file_from_ref", lambda raw, ref: "examples/src/" + ref.split("::", 1)[1])
    monkeypatch.setattr(server, "inspect_symbol", lambda **kwargs: pytest.fail("unexpected symbol lookup"))
    monkeypatch.setattr(server, "get_test_impact", lambda **kwargs: pytest.fail("unexpected test-impact lookup"))
    assert "followup_calls" not in server.get_dead_code(target_root=root)
    brief = server.get_dead_code(path="DEMO::examples/src/mixed.ts", target_root=root)
    row = next(json.loads(line.strip()[2:]) for line in brief.splitlines() if line.strip().startswith("- {"))
    assert row["status"] == "UNKNOWN"
    assert row["followup_calls"] == [
        {"tool": "inspect_symbol", "arguments": {"symbol": "siblingHelper", "project": "DEMO", "target_root": root}},
        {"tool": "get_test_impact", "arguments": {"target_file": "DEMO::examples/src/mixed.ts", "target_root": root}},
    ]


@pytest.mark.parametrize(("project", "symbol", "path"), [
    ("", "named", "src/file.ts"), ("all", "named", "src/file.ts"), ("MAIN", "", "src/file.ts"),
    ("MAIN", "OTHER::named", "src/file.ts"), ("MAIN", "named", ""),
    ("MAIN", "named", "../file.ts"), ("MAIN", "named", "C:/elsewhere/file.ts"),
])
def test_dead_code_followups_withhold_ambiguous_addresses(project, symbol, path):
    assert server._unresolved_export_followup_calls(project, symbol, path, "") == []


def test_dead_code_followups_cannot_displace_review_rows(monkeypatch):
    rows = [{"symbol": name, "status": "UNKNOWN", "target_file": f"src/{name}.ts"} for name in ("alpha", "beta")]
    payload = {"surface": "dead_code", "items": [], "unresolved_exports": rows}
    render = server._render_supporting_context_brief
    original = render("Dead Code Context Brief", payload)
    budget = server.context_budget_profile(original, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["estimated_tokens"]
    monkeypatch.setattr(server, "DEFAULT_AGENT_PACKET_BUDGET_TOKENS", budget)
    for row in rows:
        row["followup_calls"] = server._unresolved_export_followup_calls("MAIN", row["symbol"], row["target_file"], "")
    assert render("Dead Code Context Brief", payload) == original
