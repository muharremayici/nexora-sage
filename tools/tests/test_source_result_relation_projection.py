"""Authored guarded-result facts and temporary SQLite/MCP; no compiler run."""
from copy import deepcopy
import hashlib
import json
import sqlite3

import pytest

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.state_flow import project_source_call_relations, project_source_result_relations
from tools.tests.test_source_call_relation_projection import call_sample, admitted as admit_call


PRIMARY = {"storage_namespace": "/authored/raw", "primary_source": "sqlite_primary", "primary_identity": "sqlite:" + "a" * 64}


def result_sample(*, renamed=False):
    atlas, texts = call_sample(renamed=renamed)
    imported = atlas["MAIN"]["files"]["adapter.ts"]["symbols"][0]["name"]
    local, owner, value, prop, sink = (("read", "invoke", "result", "ready", "setRows") if not renamed
        else ("obtain", "dispatch", "packet", "available", "consume"))
    initializer = f"await {local}()"
    condition = f"{value}.{prop}"
    sink_call = f"{sink}({condition})"
    body = f"{{\r\n    const {value} = {initializer};\r\n    if ({condition}) {{ {sink_call}; }}\r\n  }}"
    declaration = f"{owner} = async () => {body}"
    text = (f"\ufeff// \U0001f680 caller\r\nimport {{ {imported} as {local} }} from './adapter';\r\n"
        f"function Outer() {{\r\n  const {sink} = (value: unknown) => {{}};\r\n  const {declaration};\r\n}}\r\n")
    def span(token, at=0):
        start = text.index(token, at);end = start + len(token)
        return {"start": len(text[:start].encode()), "end": len(text[:end].encode()),
            "line": text[:start].count("\n") + 1, "end_line": text[:end-1].count("\n") + 1}
    start = text.index(declaration);read_at = text.index(initializer, start)
    condition_at = text.index(condition, read_at);sink_at = text.index(sink_call, condition_at)
    spans = {"owner": span(declaration), "owner_binding": span(owner, start), "body": span(body),
        "call": span(local + "()", read_at), "callee": span(local, read_at),
        "result_binding": span(value, start), "initializer": span(initializer),
        "condition": span(condition, condition_at), "argument": span(condition, sink_at),
        "sink_call": span(sink_call, sink_at), "sink_callee": span(sink, sink_at), "sink_binding": span(sink)}
    reference = {"source": "./adapter", "localName": local, "importedName": imported, "kind": "named"}
    call = {**reference, "member": None, "optional": False, "lexical_owner": owner,
        "lexical_owner_kind": "const_local_arrow", "spans": {key: spans[key] for key in ("owner", "owner_binding", "body", "call", "callee")}}
    identity = hashlib.sha256(text.encode()).hexdigest()
    metadata = {"status": "observed", "omitted": 0, "offset_unit": "utf8_bytes", "source_hash": identity,
        "ast_contract_version": AST_CONTRACT_VERSION, "runtime_execution": "not_established"}
    outer = {"name": "Outer", "type": "Function", **span(text[text.index("function Outer"):].rstrip()),
        "dependency_imports": [reference], "import_call_evidence": {"status": "observed", "calls": [], "limitations": [],
            "binding_admission_version": "v1-unique-top-level-import-declaration",
            "binding_scope": "single_file_lexical_import", "runtime_execution": "not_established"},
        "local_arrow_import_call_evidence": {**metadata, "version": "v1-immediate-const-arrow-named-import-call", "records": [call]},
        "local_arrow_result_use_evidence": {**metadata, "version": "v1-immediate-async-const-arrow-guarded-result-argument",
            "records": [{**call, "result_name": value, "selected_property": prop, "sink_name": sink, "spans": spans}]}}
    caller = {"hash": identity, "size": len(text.encode()), "loc": text.count("\n") + 1, "workspace_rel": "caller.ts", "language": "typescript",
        "ast_contract_version": AST_CONTRACT_VERSION, "parser_evidence": {"status": "observed", "parser_kind": "typescript_compiler_api"},
        "symbols": [outer], "import_records": [{"raw_source": "./adapter", "source": "adapter.ts", "name": imported,
            "kind": "named", "scope": "top_level"}]}
    atlas["MAIN"]["files"]["caller.ts"] = caller;texts["caller.ts"] = text
    return atlas, texts


def admitted(atlas):
    focus, statuses = admit_call(atlas)
    focus["symbol_context"]["local_arrow_result_uses"]["source_binding"] = "snapshot_and_live_match"
    focus["source_call_relations"] = project_source_call_relations(focus, atlas["MAIN"]["files"], statuses, primary_basis=PRIMARY)
    return focus, statuses


def project(atlas, focus, statuses, primary=PRIMARY):
    return project_source_result_relations(focus, atlas["MAIN"]["files"], statuses, primary_basis=primary)


@pytest.mark.parametrize("renamed", [False, True])
def test_result_chain_keeps_two_property_occurrences_and_generic_sink(renamed):
    atlas, texts = result_sample(renamed=renamed);focus, statuses = admitted(atlas)
    before = deepcopy(focus);section = project(atlas, focus, statuses)
    assert section["status"] == "observed" and section["shown"] == section["record_count"] == 1
    record = section["records"][0];nodes = {node["id"]: node for node in record["nodes"]}
    assert set(nodes) == {"call", "awaited_binding", "condition_read", "argument_read", "sink_call"}
    assert nodes["condition_read"]["span"] != nodes["argument_read"]["span"]
    raw = texts["caller.ts"].encode()
    reads = [raw[nodes[key]["span"]["start"]:nodes[key]["span"]["end"]] for key in ("condition_read", "argument_read")]
    assert reads[0] == reads[1]  # Same spelling, independent occurrences, no value-equality edge.
    assert nodes["sink_call"]["kind"] == "call_expression" and len(record["relations"]) == 4
    assert record["branch_context"]["condition_node"] == "condition_read" and record["branch_context"]["runtime_truth"] == "not_established"
    assert record["source_call_relation"]["status"] == "observed" and "field_path" not in record
    assert section["basis"]["caller"]["source_hash"] == atlas["MAIN"]["files"]["caller.ts"]["hash"]
    assert section["promise_resolution"] == section["caller_state_binding"] == section["schema_authority"] == "not_established"
    assert section["runtime_proof"] == "not_performed" and section["outer_callable_execution"] == "not_established"
    record["nodes"][0]["span"]["start"] = 0
    assert focus == before


@pytest.mark.parametrize("damage", ["caller_drift", "snapshot", "foreign_project", "ast", "parser", "lane_hash",
    "incomplete", "schema", "runtime", "span_bool", "span_end", "line_end", "ordering", "missing_role",
    "duplicate", "hidden_bad_row", "namespace", "primary_source", "primary_identity"])
def test_result_identity_and_corruption_withhold_every_new_record(damage):
    atlas, _ = result_sample();focus, statuses = admitted(atlas);primary = deepcopy(PRIMARY)
    lane = focus["symbol_context"]["local_arrow_result_uses"];usage = lane["items"][0]
    if damage == "caller_drift": focus["source_binding"] = "snapshot_match_live_unverified"
    elif damage == "snapshot": statuses["MAIN::caller.ts"]["source_snapshot_hash"] = "0" * 64
    elif damage == "foreign_project": focus["selector"]["project"] = "OTHER"
    elif damage == "ast": atlas["MAIN"]["files"]["caller.ts"]["ast_contract_version"] = "old"
    elif damage == "parser": atlas["MAIN"]["files"]["caller.ts"]["parser_evidence"]["status"] = "degraded"
    elif damage == "lane_hash": lane["source_hash"] = "0" * 64
    elif damage == "incomplete": lane["status"] = "incomplete_scan"
    elif damage == "schema": lane["schema_authority"] = "validated"
    elif damage == "runtime": lane["runtime_execution"] = "executed"
    elif damage == "span_bool": usage["spans"]["result_binding"]["start"] = True
    elif damage == "span_end": usage["spans"]["argument"]["end"] = 99999
    elif damage == "line_end": usage["spans"]["argument"]["end_line"] = 99999
    elif damage == "ordering": usage["spans"]["condition"] = deepcopy(usage["spans"]["argument"])
    elif damage == "missing_role": usage["spans"].pop("initializer")
    elif damage in {"duplicate", "hidden_bad_row"}:
        lane["items"].append(deepcopy(usage));lane["returned"] += 1
        if damage == "hidden_bad_row": lane["items"][-1]["spans"] = []
    elif damage == "namespace": primary["storage_namespace"] = ""
    elif damage == "primary_source": primary["primary_source"] = "json_shadow"
    elif damage == "primary_identity": primary["primary_identity"] = None
    result = project(atlas, focus, statuses, primary)
    assert result["status"] == "unavailable" and result["records"] == []


@pytest.mark.parametrize("damage", ["missing", "namespace", "identity", "duplicate", "span", "binding", "owner", "basis", "runtime", "index"])
def test_local_fragment_survives_without_an_exact_retained_cross_file_call(damage):
    atlas, _ = result_sample();focus, statuses = admitted(atlas);calls = focus["source_call_relations"]
    row = calls["records"][0]
    if damage == "missing": calls.update(status="unavailable", records=[])
    elif damage == "namespace": calls["basis"]["storage_namespace"] = "/foreign"
    elif damage == "identity": calls["basis"]["primary_identity"] = "sqlite:" + "b" * 64
    elif damage == "duplicate": calls["records"].append(deepcopy(row))
    elif damage == "span": row["nodes"][0]["span"]["end"] -= 1
    elif damage == "binding": row["binding"]["source"] = "./other"
    elif damage == "owner": row["lexical_owner_span"]["end"] -= 1
    elif damage == "basis": row["nodes"][0]["basis"]["source_hash"] = "0" * 64
    elif damage == "runtime": row["runtime_execution"] = "proved"
    elif damage == "index": row["record_index"] = True
    section = project(atlas, focus, statuses)
    assert section["shown"] == 1 and section["records"][0]["source_call_relation"]["status"] == "unavailable"


@pytest.mark.parametrize("partitioned", [False, True])
def test_result_sqlite_mcp_machine_brief_drift_and_budget(tmp_path, monkeypatch, partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    atlas, texts = result_sample();target = tmp_path / "target";target.mkdir()
    for path, text in texts.items(): (target / path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"] = str(target);raw = tmp_path / "analysis" / ".raw"
    store = ArtifactStore(raw_dir=raw);store.use_sqlite, store.backend = True, "hybrid_sqlite";store._ensure_schema()
    if partitioned: store.state_payload_inline_limit_bytes, store.state_payload_part_size_bytes = 128, 64
    store._save_payload_to_state_table("atlas", atlas);store._save_atlas_to_sqlite(atlas)
    db = native_filesystem_path(raw / "codemaps.db")
    with sqlite3.connect(db) as conn: conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear();monkeypatch.setattr(server, "_raw_dir_for_target", lambda root: raw)
    monkeypatch.setattr(server, "_analysis_root_display", lambda root: str(target))
    original = server._atlas_read;reads = []
    def counted(*args, **kwargs):
        value = original(*args, **kwargs);reads.append(value.identity);return value
    monkeypatch.setattr(server, "_atlas_read", counted)
    result = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert len(reads) == 1
    section = result["source_result_relations"]
    assert section["status"] == "observed" and section["shown"] == 1, section
    assert section["basis"]["primary"]["primary_identity"] == reads[0]
    assert section["records"][0]["source_call_relation"]["status"] == "observed"
    brief = server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target))
    brief_row = json.loads(next(line[4:] for line in brief.splitlines() if line.startswith("  - {") and "source_result_relations" in line))
    assert brief_row["source_result_relations"] == section
    (target / "caller.ts").write_bytes((texts["caller.ts"] + "// drift").encode())
    stale = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert not stale["source_result_relations"]["records"]
    (target / "caller.ts").write_bytes(texts["caller.ts"].encode())
    old = deepcopy(result);old.pop("source_result_relations");old_size = len(json.dumps(old, ensure_ascii=False))
    native_budget = server.context_budget_profile
    monkeypatch.setattr(server, "context_budget_profile", lambda payload, **kw: {
        "status": "pass" if len(payload) <= old_size + 140 else "over_budget"})
    bounded = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert bounded["source_result_relations"]["status"] == "unavailable"
    for key in ("symbol_context", "local_arrow_import_callees", "source_call_relations"):
        assert bounded[key] == result[key]
    # When even the new header cannot fit, the human-facing message names the
    # actually removed view and does not report retained older views as omitted.
    monkeypatch.setattr(server, "context_budget_profile", lambda payload, **kw: {
        "status": "pass" if len(payload) <= old_size else "over_budget"})
    headerless = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert "source_result_relations" not in headerless
    assert "source_result_relations" in headerless["next_action"]
    assert "source_call_relations" not in headerless["next_action"]
    assert headerless["source_call_relations"] == result["source_call_relations"]
    bare = deepcopy(old);bare.pop("source_call_relations");bare_size = len(json.dumps(bare, ensure_ascii=False))
    monkeypatch.setattr(server, "context_budget_profile", lambda payload, **kw: {
        "status": "pass" if len(payload) <= bare_size else "over_budget"})
    both = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert "source_call_relations" not in both and "source_call_relations" in both["next_action"]
    if "source_result_relations" not in both:
        assert "source_result_relations" in both["next_action"]
    monkeypatch.setattr(server, "context_budget_profile", native_budget)
    with sqlite3.connect(db) as conn:
        if partitioned: conn.execute("DELETE FROM state_payload_parts WHERE name='atlas'")
        else: conn.execute("UPDATE state_payloads SET payload='{}' WHERE name='atlas'")
    missing = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert missing["status"] == "unavailable" and "source_result_relations" not in missing


def test_result_empty_and_omitted_rows_do_not_claim_absence_or_lose_counts():
    atlas, _ = result_sample();focus, statuses = admitted(atlas)
    lane = focus["symbol_context"]["local_arrow_result_uses"]
    lane["omitted"] = 2
    partial = project(atlas, focus, statuses)
    assert partial["status"] == "partial" and (partial["record_count"], partial["shown"], partial["omitted"]) == (3, 1, 2)
    lane.update(items=[], returned=0, omitted=0)
    empty = project(atlas, focus, statuses)
    assert empty["status"] == "observed" and empty["record_count"] == empty["shown"] == empty["omitted"] == 0
    assert empty["open_frontiers"] and empty["coverage"] == "finite_guarded_await_result_grammar_only"
