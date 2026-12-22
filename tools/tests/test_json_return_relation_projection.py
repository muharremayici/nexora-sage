"""Authored stored-return controls; no parser, compiler or target analysis."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sqlite3

import pytest

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.inspect_target import project_json_return_relations, project_response_field_relations, render_agent_inspection_brief
from tools.tests.test_source_relation_projection import sample as field_sample


def sample_return(*, kind="async_function", assertion=False, whole=False, renamed=False, prefix=""):
    name, binding = ("loadPayload", "packet") if not renamed else ("readEnvelope", "decoded")
    keys = [] if whole else (["item", "name"] if not renamed else ["entry", "label"])
    selected = binding + ("." + ".".join(keys) if keys else "")
    expression = selected + (" as Shape" if assertion else "")
    declaration = f"async function {name}()" if kind == "async_function" else f"const {name} = async () =>"
    text = prefix + "\ufeff// \U0001f680 retained source\r\n" + declaration + " {\r\n"
    start = len(prefix) + len("\ufeff// \U0001f680 retained source\r\n")
    fetch = "const reply = await fetch('/resource');"
    json_stmt = f"const {binding} = await reply.json();"
    ret = f"return {expression};"
    text += fetch + "\r\n" + json_stmt + "\r\n" + ret + "\r\n}"
    def span(token, at=start):
        pos = text.index(token, at)
        return {"start": len(text[:pos].encode()), "end": len(text[:pos + len(token)].encode()),
                "line": text[:pos].count("\n") + 1, "end_line": text[:pos + len(token) - 1].count("\n") + 1}
    json_start, ret_start = text.index(json_stmt, start), text.index(ret, start)
    spans = {"callable": span(text[start:]), "callable_binding": span(name),
             "body": span(text[text.index("{", start):]),
             "fetch": span(fetch), "fetch_binding": span("reply"),
             "json": span(json_stmt), "json_binding": span(binding, json_start),
             "response_ref": span("reply", json_start), "return_statement": span(ret),
             "return_expression": span(expression, ret_start),
             "selected_expression": span(selected, ret_start), "json_ref": span(binding, ret_start)}
    if assertion:
        spans["type_assertion"] = span(expression, ret_start)
    digest = hashlib.sha256(text.encode()).hexdigest()
    lane = {"status": "observed", "scope": "finite_top_level_async_json_return_expression",
            "version": "v1-three-statement-async-json-return", "offset_unit": "utf8_bytes",
            "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": digest,
            "records": [{"callable_name": name, "callable_kind": kind, "field_path": keys,
                         "return_type_assertion": assertion, "spans": spans}],
            "schema_authority": "not_established", "promise_resolution": "not_established",
            "caller_state_binding": "not_established", "runtime_proof": "not_performed"}
    info = {"hash": digest, "ast_contract_version": AST_CONTRACT_VERSION,
            "response_json_return_evidence": lane, "workspace_rel": "View.tsx", "symbols": [], "language": "typescript",
            "parser_evidence": {"status": "observed", "parser_kind": "typescript_compiler_api"}}
    status = {"target_ref": "MAIN::View.tsx", "inside_root": True, "exists": True, "indexed": True,
              "source_snapshot_status": "ok", "source_snapshot_hash": digest, "drift_check_status": "match"}
    payload = {"analysis_root": "/authored", "target": {"kind": "file", "value": "MAIN::View.tsx"},
               "target_file_context": [{"project": "MAIN", "file": "View.tsx", "repo_relative_path": "View.tsx",
                                       "atlas_node": "MAIN::View.tsx"}], "summary": {}}
    return text, info, status, payload


def project(text, info, status, payload, *, older=None, cache=None):
    project_json_return_relations(payload, info, status, snapshot_content=text, syntax_sections=older or {},
                                  coordinate_cache=cache if cache is not None else {})
    return payload.get("source_return_relations")


@pytest.mark.parametrize("kind,assertion,whole", [
    ("async_function", False, False), ("const_async_arrow", False, True), ("async_function", True, False)])
def test_return_fragment_uses_neutral_values_and_retains_async_unknowns(kind, assertion, whole):
    text, info, status, payload = sample_return(kind=kind, assertion=assertion, whole=whole)
    result = project(text, info, status, payload)
    assert result["status"] == "observed" and result["shown"] == result["record_count"] == 1
    assert result["offset_unit"] == "utf8_bytes" and result["basis"]["source_hash"] == hashlib.sha256(text.encode()).hexdigest()
    row = result["records"][0]
    assert [r["kind"] for r in row["relations"]] == ["selects_return_value", "returns_expression"]
    assert row["field_path"] == info["response_json_return_evidence"]["records"][0]["field_path"]
    assert row["return_type_assertion"] is assertion
    assert result["promise_resolution"] == result["caller_state_binding"] == "not_established"
    assert result["runtime_proof"] == "not_performed" and result["edit_authority"] == "not_granted"
    assert result["open_frontiers"] and row["runtime_execution"] == "not_performed"
    assert json.loads(next(l.split(": ", 1)[1] for l in render_agent_inspection_brief(payload).splitlines()
                           if l.startswith("source_return_relations: "))) == result
    row["nodes"][0]["span"]["start"] = 0
    assert info["response_json_return_evidence"]["records"][0]["spans"]["json_binding"]["start"] != 0


def test_consistent_rename_keeps_classification_with_new_identity():
    first = sample_return();second = sample_return(renamed=True)
    a = project(*first);b = project(*second)
    assert a["status"] == b["status"] == "observed"
    assert a["records"][0]["relations"] == b["records"][0]["relations"]
    assert [n["kind"] for n in a["records"][0]["nodes"]] == [n["kind"] for n in b["records"][0]["nodes"]]
    assert a["basis"]["source_hash"] != b["basis"]["source_hash"]
    assert a["records"][0]["callable_name"] != b["records"][0]["callable_name"]


@pytest.mark.parametrize("case", ["digest", "ast", "units", "promise", "caller", "schema", "runtime",
    "span", "ordering", "duplicate", "assertion_shape", "kind", "name", "path", "budget", "hidden_bad_row"])
def test_corrupt_rows_cannot_be_sampled_as_valid_relations(case):
    text, info, status, payload = sample_return();lane = info["response_json_return_evidence"];row = lane["records"][0]
    if case == "digest": lane["source_hash"] = "b" * 64
    elif case == "ast": lane["ast_contract_version"] = "foreign"
    elif case == "units": lane["offset_unit"] = "utf16_code_units"
    elif case == "promise": lane["promise_resolution"] = "established"
    elif case == "caller": lane["caller_state_binding"] = "bound"
    elif case == "schema": lane["schema_authority"] = "validated"
    elif case == "runtime": lane["runtime_proof"] = "passed"
    elif case == "span": row["spans"]["json_ref"]["start"] = 2
    elif case == "ordering": row["spans"]["fetch"] = deepcopy(row["spans"]["return_statement"])
    elif case == "duplicate": lane["records"].append(deepcopy(row))
    elif case == "assertion_shape": row["return_type_assertion"] = True
    elif case == "kind": row["callable_kind"] = "ordinary_function"
    elif case == "name": row["callable_name"] = "unrelated"
    elif case == "path": row["field_path"] = [None]
    elif case == "budget": lane["records"] *= 65
    elif case == "hidden_bad_row":
        lane["records"].append(deepcopy(row));lane["records"][-1]["field_path"] = None
    result = project(text, info, status, payload, older={"old": {"records": [{}] * 6}})
    assert result["status"] == "unavailable" and not result["records"] and result["record_count"] is None


@pytest.mark.parametrize("case", ["stale", "foreign", "missing_snapshot", "parser", "root", "snapshot_text"])
def test_return_scope_and_current_source_refusals(case):
    text, info, status, payload = sample_return()
    if case == "stale": status["drift_check_status"] = "mismatch"
    elif case == "foreign": payload["target_file_context"][0]["project"] = "OTHER"
    elif case == "missing_snapshot": status["source_snapshot_status"] = "missing"
    elif case == "parser": info["parser_evidence"]["status"] = "degraded"
    elif case == "root": status["inside_root"] = False
    elif case == "snapshot_text": text += "// changed"
    result = project(text, info, status, payload)
    assert result["status"] == "unavailable" and not result["records"]


def test_empty_legacy_and_whole_value_are_not_no_impact():
    text, info, status, payload = sample_return()
    info["response_json_return_evidence"]["records"] = []
    result = project(None, info, status, payload)
    assert result["status"] == "observed" and result["record_count"] == 0
    assert result["empty_result_meaning"] == "no_recorded_finite_relation_not_no_impact"
    info.pop("response_json_return_evidence");payload.pop("source_return_relations")
    assert project(text, info, status, payload) is None


def combined():
    field_text, field_info, _, _ = field_sample()
    text, info, status, payload = sample_return(prefix=field_text + "\n")
    lane = deepcopy(field_info["response_field_evidence"]);lane["source_hash"] = info["hash"]
    info["response_field_evidence"] = lane
    return text, info, status, payload


def test_both_lanes_use_one_coordinate_batch_and_do_not_join_callers(monkeypatch):
    from tools import inspect_target
    text, info, status, payload = combined()
    native = inspect_target._utf8_span_validator;calls = []
    def track(*args):
        calls.append(True)
        return native(*args)
    monkeypatch.setattr(inspect_target, "_utf8_span_validator", track)
    cache = {}
    project_response_field_relations(payload, info, status, snapshot_content=text, syntax_sections={}, coordinate_cache=cache)
    first = deepcopy(payload["source_relations"])
    result = project(text, info, status, payload, cache=cache)
    assert len(calls) == 1 and payload["source_relations"] == first
    assert first["shown"] == 1 and result["status"] in ("observed", "partial")
    assert result["caller_state_binding"] == "not_established"
    assert all(r["from"] in {n["id"] for n in row["nodes"]} for row in result["records"] for r in row["relations"])


def test_return_respects_older_field_records_and_whole_path_budget():
    text, info, status, payload = combined()
    project_response_field_relations(payload, info, status, snapshot_content=text, syntax_sections={}, coordinate_cache={})
    first = deepcopy(payload["source_relations"])
    result = project(text, info, status, payload, older={"old": {"records": [{}] * 5}})
    assert payload["source_relations"] == first and result["status"] == "partial"
    assert result["shown"] == 0 and result["omitted"] == 1
    text, info, status, payload = sample_return()
    info["response_json_return_evidence"]["records"][0]["field_path"] = ["x" * 20000]
    result = project(text, info, status, payload)
    assert result["status"] == "partial" and not result["records"] and result["omitted"] == 1


@pytest.mark.parametrize("partitioned", [False, True])
def test_mcp_return_sqlite_brief_machine_drift_and_primary_failure(tmp_path, monkeypatch, partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    text, info, _, _ = sample_return()
    target = tmp_path / "target";target.mkdir();file = target / "View.tsx";file.write_bytes(text.encode())
    raw = tmp_path / "analysis" / ".raw"
    store = ArtifactStore(raw_dir=raw);store.use_sqlite, store.backend = True, "hybrid_sqlite";store._ensure_schema()
    if partitioned: store.state_payload_inline_limit_bytes, store.state_payload_part_size_bytes = 128, 64
    atlas = {"MAIN": {"root_path": str(target), "files": {"View.tsx": info}, "symbols": []}}
    store._save_payload_to_state_table("atlas", atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw / "codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server, "_atlas", lambda *a, **k: pytest.fail("whole Atlas acquisition"))
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda root: raw)
    monkeypatch.setattr(server, "_reports_dir_for_target", lambda root: tmp_path / "reports")
    monkeypatch.setattr(server, "_analysis_root_display", lambda root: str(target))
    machine = json.loads(server.inspect_file("MAIN::View.tsx", target_root=str(target), format="json"))
    result = machine["source_return_relations"]
    if result["status"] != "observed":
        from tools.core.response_json_return_contract import json_return_relation_record
        from tools.inspect_target import project_client_local_parser_evidence
        from tools.core.agent_packet_budget import context_budget_profile, COMPACT_AGENT_PACKET_TOKENS, DEFAULT_AGENT_PACKET_BUDGET_TOKENS
        old = project_client_local_parser_evidence(info, machine["target_path_status"])
        for name in ("manifest_type_entry_links", "wiring_source_observations", "client_safeparse_success_evidence",
                     "effect_safeparse_callback_evidence", "effect_safeparse_merge_evidence",
                     "safeparse_early_return_evidence", "resolver_factory_evidence", "source_relations"):
            if isinstance(machine.get(name), dict): old[name] = machine[name]
        candidate = {**result, "status": "observed", "reason": "recorded_source_relations_only",
            "shown": 1, "omitted": 0, "records": [json_return_relation_record(0, info["response_json_return_evidence"]["records"][0])]}
        diagnostics = {"compact": context_budget_profile(json.dumps({**old, "source_return_relations": candidate}, ensure_ascii=False), budget_tokens=COMPACT_AGENT_PACKET_TOKENS),
            "machine": context_budget_profile(json.dumps({**machine, "source_return_relations": candidate}, indent=2, ensure_ascii=False), budget_tokens=DEFAULT_AGENT_PACKET_BUDGET_TOKENS)}
        pytest.fail(json.dumps(diagnostics))
    assert result["shown"] == 1 and not machine["one_shot_edit_ready"]
    assert result["promise_resolution"] == result["caller_state_binding"] == "not_established"
    brief = server.inspect_file("MAIN::View.tsx", target_root=str(target))
    assert json.loads(next(l.split(": ", 1)[1] for l in brief.splitlines() if l.startswith("source_return_relations: "))) == result
    file.write_bytes((text + "// changed").encode())
    stale = json.loads(server.inspect_file("MAIN::View.tsx", target_root=str(target), format="json"))
    assert stale["source_return_relations"]["status"] == "unavailable" and not stale["one_shot_edit_ready"]
    file.write_bytes(text.encode())
    with sqlite3.connect(native_filesystem_path(raw / "codemaps.db")) as conn:
        if partitioned: conn.execute("DELETE FROM state_payload_parts WHERE name='atlas'")
        else: conn.execute("UPDATE state_payloads SET payload='{}' WHERE name='atlas'")
    failed = json.loads(server.inspect_file("MAIN::View.tsx", target_root=str(target), format="json"))
    assert failed["source_return_relations"]["status"] == "unavailable" and not failed["source_return_relations"]["records"]
