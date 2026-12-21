"""Authored stored-fact controls; no parser, compiler or target analysis."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sqlite3

import pytest

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.source_relation_projection import source_relation_record
from tools.inspect_target import project_response_field_relations, render_agent_inspection_brief


def sample(*, renamed=False):
    binding, setter, path = ("payload", "setItem", ["profile", "name"]) if not renamed else ("packet", "update", ["card", "title"])
    text = ("\ufeff// \U0001f680\r\nimport {useState} from 'react';\r\n"
        f"const [item, {setter}] = useState();\r\n"
        "async function load() {\r\n"
        "const reply = await fetch('/resource');\r\n"
        f"const {binding} = await reply.json();\r\n"
        f"{setter}({binding}.{'.'.join(path)});\r\n"
        "}\r\n")
    def span(token, start=0):
        index = text.index(token, start)
        return {"start": len(text[:index].encode()), "end": len(text[:index + len(token)].encode()),
                "line": text[:index].count("\n") + 1,
                "end_line": text[:index + len(token) - 1].count("\n") + 1}
    json_token = f"const {binding} = await reply.json();"
    spans = {"fetch": span("fetch('/resource')"), "json": span(json_token),
             "sink": span(f"{setter}({binding}.{'.'.join(path)})"),
             "argument": span(f"{binding}.{'.'.join(path)}"),
             "json_binding": span(binding, text.index(json_token)),
             "setter_binding": span(setter)}
    digest = hashlib.sha256(text.encode()).hexdigest()
    lane = {"status": "observed", "scope": "existing_response_field_state_candidates",
            "version": "v1-literal-response-field-state", "offset_unit": "utf8_bytes",
            "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": digest,
            "records": [{"feature": f"React:ExternalResponseFieldState:{spans['sink']['line']}:{spans['json']['line']}",
                         "field_path": path, "spans": spans}],
            "schema_authority": "not_established", "runtime_proof": "not_performed"}
    info = {"hash": digest, "ast_contract_version": AST_CONTRACT_VERSION, "response_field_evidence": lane,
            "workspace_rel": "View.tsx", "symbols": [], "language": "typescript",
            "parser_evidence": {"status": "observed", "parser_kind": "typescript_compiler_api"}}
    status = {"target_ref": "MAIN::View.tsx", "inside_root": True, "exists": True, "indexed": True,
              "source_snapshot_status": "ok", "source_snapshot_hash": digest, "drift_check_status": "match"}
    payload = {"analysis_root": "/authored", "target": {"kind": "file", "value": "MAIN::View.tsx"},
               "target_file_context": [{"project": "MAIN", "file": "View.tsx", "repo_relative_path": "View.tsx",
                                        "atlas_node": "MAIN::View.tsx"}], "summary": {}}
    return text, info, status, payload


def project(text, info, status, payload, *, older=None, cache=None):
    project_response_field_relations(payload, info, status, snapshot_content=text,
        syntax_sections=older or {}, coordinate_cache=cache if cache is not None else {})
    return payload.get("source_relations")


@pytest.mark.parametrize("renamed", [False, True])
def test_recorded_chain_has_typed_witnesses_without_runtime_authority(renamed):
    text, info, status, payload = sample(renamed=renamed)
    section = project(text, info, status, payload)
    assert section["status"] == "observed" and section["shown"] == section["record_count"] == 1
    record = section["records"][0]
    assert [r["kind"] for r in record["relations"]] == ["reads_field", "passes_to_sink"]
    assert {node["id"] for node in record["nodes"]} == {"json_value", "selected_field", "state_sink"}
    assert record["field_path"] == info["response_field_evidence"]["records"][0]["field_path"]
    assert section["basis"]["source_hash"] == hashlib.sha256(text.encode()).hexdigest()
    assert section["offset_unit"] == "utf8_bytes"
    assert section["runtime_proof"] == "not_performed" and section["edit_authority"] == "not_granted"
    assert section["open_frontiers"] and record["runtime_execution"] == "not_performed"
    assert json.loads(next(l.split(": ", 1)[1] for l in render_agent_inspection_brief(payload).splitlines()
                           if l.startswith("source_relations: "))) == section
    record["nodes"][0]["span"]["start"] = 0
    assert info["response_field_evidence"]["records"][0]["spans"]["json_binding"]["start"] != 0


@pytest.mark.parametrize("case", ["digest", "ast", "units", "authority", "runtime", "path", "span",
                                    "ordering", "duplicate", "producer", "record_budget", "hidden_bad_row"])
def test_stored_corruption_withholds_every_relation(case):
    text, info, status, payload = sample()
    lane = info["response_field_evidence"];row = lane["records"][0]
    if case == "digest": lane["source_hash"] = "b" * 64
    elif case == "ast": lane["ast_contract_version"] = "foreign"
    elif case == "units": lane["offset_unit"] = "utf16_code_units"
    elif case == "authority": lane["schema_authority"] = "validated"
    elif case == "runtime": lane["runtime_proof"] = "passed"
    elif case == "path": row["field_path"] = [object()]
    elif case == "span": row["spans"]["argument"]["start"] = 2
    elif case == "ordering": row["spans"]["fetch"] = deepcopy(row["spans"]["sink"])
    elif case == "duplicate": lane["records"].append(deepcopy(row))
    elif case == "producer": lane["status"] = "unavailable"
    elif case == "record_budget": lane["records"] *= 65
    elif case == "hidden_bad_row":
        lane["records"].append(deepcopy(row));lane["records"][-1]["field_path"] = None
    section = project(text, info, status, payload)
    assert section["status"] == "unavailable" and not section["records"] and section["record_count"] is None


@pytest.mark.parametrize("case", ["stale", "foreign_project", "missing_snapshot", "parser", "root", "snapshot_text"])
def test_scope_and_current_source_refusals(case):
    text, info, status, payload = sample()
    if case == "stale": status["drift_check_status"] = "mismatch"
    elif case == "foreign_project": payload["target_file_context"][0]["project"] = "OTHER"
    elif case == "missing_snapshot": status["source_snapshot_status"] = "missing"
    elif case == "parser": info["parser_evidence"]["status"] = "degraded"
    elif case == "root": status["inside_root"] = False
    elif case == "snapshot_text": text += "// changed"
    section = project(text, info, status, payload)
    assert section["status"] == "unavailable" and not section["records"]


def test_empty_and_legacy_keep_absence_unknown():
    text, info, status, payload = sample()
    info["response_field_evidence"]["records"] = []
    section = project(None, info, status, payload)
    assert section["status"] == "observed" and section["record_count"] == 0
    assert section["empty_result_meaning"] == "no_recorded_finite_relation_not_no_impact"
    info.pop("response_field_evidence")
    payload.pop("source_relations")
    assert project(text, info, status, payload) is None


def test_shared_record_and_compact_budget_preserve_older_sections():
    text, info, status, payload = sample()
    older = {"older": {"records": [{"preserve": i} for i in range(6)]}}
    old = deepcopy(older)
    section = project(text, info, status, payload, older=older)
    assert section["status"] == "partial" and section["shown"] == 0 and section["omitted"] == 1
    assert older == old
    # A huge recorded literal stays whole or is omitted; it is never cut.
    text, info, status, payload = sample()
    info["response_field_evidence"]["records"][0]["field_path"] = ["x" * 20000]
    section = project(text, info, status, payload)
    assert section["status"] == "partial" and not section["records"] and section["omitted"] == 1


def test_coordinate_batch_is_shared_with_existing_lane_projection(monkeypatch):
    from tools import inspect_target
    text, info, status, payload = sample()
    native = inspect_target._utf8_span_validator;calls = []
    def track(*args):
        calls.append(True)
        return native(*args)
    monkeypatch.setattr(inspect_target, "_utf8_span_validator", track)
    cache = {}
    inspect_target._safeparse_snapshot_spans(info, text, info["hash"], cache)
    section = project(text, info, status, payload, cache=cache)
    assert section["status"] == "observed" and len(calls) == 1


def test_neutral_record_requires_real_endpoints_and_detaches_spans():
    span = {"start": 0, "end": 1, "line": 1, "end_line": 1}
    result = source_relation_record(0, {"left": ("binding", span), "right": ("use", span)}, [("uses", "left", "right")])
    result["nodes"][0]["span"]["start"] = 99
    assert span["start"] == 0
    with pytest.raises(ValueError, match="endpoint"):
        source_relation_record(0, {"left": ("binding", span)}, [("uses", "left", "absent")])


@pytest.mark.parametrize("partitioned", [False, True])
def test_mcp_sqlite_machine_brief_drift_and_primary_failure(tmp_path, monkeypatch, partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    text, info, _, _ = sample()
    target = tmp_path / "target";target.mkdir()
    file = target / "View.tsx";file.write_bytes(text.encode())
    raw = tmp_path / "analysis" / ".raw"
    store = ArtifactStore(raw_dir=raw);store.use_sqlite, store.backend = True, "hybrid_sqlite"
    store._ensure_schema()
    if partitioned:
        store.state_payload_inline_limit_bytes, store.state_payload_part_size_bytes = 128, 64
    atlas = {"MAIN": {"root_path": str(target), "files": {"View.tsx": info}, "symbols": []}}
    store._save_payload_to_state_table("atlas", atlas)
    store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw / "codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server, "_atlas", lambda *a, **k: pytest.fail("whole Atlas acquisition"))
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda root: raw)
    monkeypatch.setattr(server, "_reports_dir_for_target", lambda root: tmp_path / "reports")
    monkeypatch.setattr(server, "_analysis_root_display", lambda root: str(target))
    machine = json.loads(server.inspect_file("MAIN::View.tsx", target_root=str(target), format="json"))
    section = machine["source_relations"]
    assert section["status"] == "observed" and section["shown"] == 1
    assert section["offset_unit"] == "utf8_bytes"
    assert not machine["one_shot_edit_ready"]
    brief = server.inspect_file("MAIN::View.tsx", target_root=str(target))
    assert json.loads(next(l.split(": ", 1)[1] for l in brief.splitlines() if l.startswith("source_relations: "))) == section
    file.write_bytes((text + "// changed").encode())
    stale = json.loads(server.inspect_file("MAIN::View.tsx", target_root=str(target), format="json"))
    assert stale["source_relations"]["status"] == "unavailable" and not stale["one_shot_edit_ready"]
    file.write_bytes(text.encode())
    with sqlite3.connect(native_filesystem_path(raw / "codemaps.db")) as conn:
        if partitioned:
            conn.execute("DELETE FROM state_payload_parts WHERE name='atlas'")
        else:
            conn.execute("UPDATE state_payloads SET payload='{}' WHERE name='atlas'")
    failed = json.loads(server.inspect_file("MAIN::View.tsx", target_root=str(target), format="json"))
    assert failed["source_relations"]["status"] == "unavailable" and not failed["source_relations"]["records"]


@pytest.mark.parametrize("bad_span", [
    {"start": False, "end": 1, "line": 1, "end_line": 1},
    {"start": 2, "end": 1, "line": 1, "end_line": 1},
    {"start": 0, "end": 1, "line": 1, "end_line": 1, "raw_source": "unqualified"},
])
def test_neutral_record_refuses_unqualified_span_payload(bad_span):
    with pytest.raises(ValueError, match="occurrences"):
        source_relation_record(0, {"left": ("binding", bad_span)}, [("uses", "left", "left")])


def _local_basis_record(count=14):
    occurrences = {f"role{i}": ("identifier_reference", {"start": 10+i*2, "end": 11+i*2,
                    "line": 2, "end_line": 2}) for i in range(count)}
    basis = {"target_ref": "MAIN::src/şema_🚀.ts", "source_hash": "a"*64, "ast_contract_version": "ast-source-v1"}
    row = source_relation_record(7, occurrences, [("source_association", f"role{i}", f"role{i+1}")
        for i in range(count-1)], endpoint_basis={key:basis for key in occurrences})
    row.update(argument_binding={"argument_index": 0, "formal_parameter_index": 0,
               "returned_parameter_binding_index": 3}, unknown_extension={"status":"not_established"})
    return row


@pytest.mark.parametrize("difference", ["none", "target_ref", "source_hash", "ast_contract_version"])
def test_local_source_basis_roundtrip_preserves_every_identity_and_occurrence(difference):
    from tools.core.source_relation_projection import project_relation_source_bases, expand_relation_source_bases
    row = _local_basis_record()
    if difference != "none":
        row["nodes"][-1]["basis"][difference] = ("b"*64 if difference == "source_hash" else "other")
    before = deepcopy(row)
    projected = project_relation_source_bases(row)
    assert projected is not row and row == before
    assert len(projected["source_bases"]) == (1 if difference == "none" else 2)
    assert "basis" not in projected["nodes"][0] and projected["nodes"][0]["basis_ref"] == 0
    assert projected["nodes"][-1]["basis_ref"] == (0 if difference == "none" else 1)
    assert expand_relation_source_bases(projected) == row
    assert project_relation_source_bases(projected) is projected
    assert len(projected["nodes"]) == 14 and len(projected["relations"]) == 13


@pytest.mark.parametrize("case", ["legacy", "inline_smaller"])
def test_local_source_basis_keeps_legacy_and_larger_projection_inline(case):
    from tools.core.source_relation_projection import project_relation_source_bases, expand_relation_source_bases
    row = _local_basis_record(2)
    if case == "legacy":
        for node in row["nodes"]: node.pop("basis")
    else:
        row["nodes"][1]["basis"]["source_hash"] = "b"*64
    before = deepcopy(row)
    assert project_relation_source_bases(row) is row
    assert expand_relation_source_bases(row) is row and row == before


@pytest.mark.parametrize("damage", ["bool_ref", "negative_ref", "foreign_ref", "duplicate_basis",
    "unused_basis", "inline_and_ref", "missing_format", "future_format", "bad_hash",
    "duplicate_node", "dangling_edge", "boolean_span"])
def test_local_source_basis_refuses_corrupt_compact_records_whole(damage):
    from tools.core.source_relation_projection import project_relation_source_bases, expand_relation_source_bases
    row = deepcopy(project_relation_source_bases(_local_basis_record()))
    if damage == "bool_ref": row["nodes"][0]["basis_ref"] = True
    elif damage == "negative_ref": row["nodes"][0]["basis_ref"] = -1
    elif damage == "foreign_ref": row["nodes"][0]["basis_ref"] = 99
    elif damage == "duplicate_basis": row["source_bases"].append(deepcopy(row["source_bases"][0]))
    elif damage == "unused_basis": row["source_bases"].append({**row["source_bases"][0], "source_hash":"b"*64})
    elif damage == "inline_and_ref": row["nodes"][0]["basis"] = row["source_bases"][0]
    elif damage == "missing_format": row.pop("basis_format")
    elif damage == "future_format": row["basis_format"] = "future"
    elif damage == "bad_hash": row["source_bases"][0]["source_hash"] = "x"*64
    elif damage == "duplicate_node": row["nodes"][1]["id"] = row["nodes"][0]["id"]
    elif damage == "dangling_edge": row["relations"][0]["to"] = "absent"
    else: row["nodes"][0]["span"]["start"] = True
    before = deepcopy(row)
    assert expand_relation_source_bases(row) is None
    assert project_relation_source_bases(row) is None and row == before


@pytest.mark.parametrize("damage", ["missing_basis", "bad_hash", "bad_kind", "mixed_ref", "bad_span", "dangling_edge"])
def test_local_source_basis_refuses_corrupt_qualified_inline_records(damage):
    from tools.core.source_relation_projection import project_relation_source_bases
    row = _local_basis_record()
    if damage == "missing_basis": row["nodes"][0].pop("basis")
    elif damage == "bad_hash": row["nodes"][0]["basis"]["source_hash"] = "bad"
    elif damage == "bad_kind": row["nodes"][0]["kind"] = None
    elif damage == "mixed_ref": row["nodes"][0]["basis_ref"] = 0
    elif damage == "bad_span": row["nodes"][0]["span"]["end"] = 0
    else: row["relations"][0]["to"] = "absent"
    before = deepcopy(row)
    assert project_relation_source_bases(row) is None and row == before


def test_local_source_basis_view_projection_uses_declared_containers_and_shared_work_only():
    from tools.core.source_relation_projection import project_relation_view_source_bases, expand_relation_source_bases
    record = _local_basis_record()
    view = {"records":[record], "record_count":2, "shown":1, "omitted":1,
            "basis":{"primary_identity":"sqlite:"+"f"*64}}
    root = {"lane":view, "untouched":{"records":[deepcopy(record)]}, "visited_records":45}
    before = deepcopy(root)
    projected = project_relation_view_source_bases(root, [["lane"]], work_limit=100)
    assert projected["visited_records"] == 45 and projected["untouched"] == before["untouched"]
    assert expand_relation_source_bases(projected["lane"]["records"][0]) == record
    assert {k:v for k,v in projected["lane"].items() if k != "records"} == {k:v for k,v in view.items() if k != "records"}
    assert project_relation_view_source_bases(root, [["lane"]], work_limit=1) is None
    assert project_relation_view_source_bases(root, [["missing"]], work_limit=10) is root
    assert root == before


@pytest.mark.parametrize("case", ["success","zero","shape","unchanged"])
def test_local_source_basis_cost_reporting(case):
    from tools.core.source_relation_projection import project_relation_view_source_bases, expand_relation_source_bases
    row=_local_basis_record();before=deepcopy(row)
    if case=="shape":row["nodes"][0]["basis"]["source_hash"]="bad"
    packet={"lane":{"records":[row]}};limit=0 if case=="zero" else 1000
    report=project_relation_view_source_bases(packet,[["lane"]],work_limit=limit,with_cost=True)
    assert 0<=report["visited_records"]<=limit
    if case in {"shape","zero"}:
        assert report["value"] is None
    else:
        assert report["value"] is not None
        assert expand_relation_source_bases(report["value"]["lane"]["records"][0])==before
        assert report["visited_records"]>0
        if case=="unchanged":
            assert project_relation_view_source_bases(packet,[["lane"]],work_limit=1000)==report["value"]


@pytest.mark.parametrize("retained_count", [0, 1, 2])
def test_relation_retention_preserves_source_rows_and_withholds_dependent_children(retained_count):
    from tools.core.source_relation_projection import retain_relation_view
    source = {"status": "observed", "reason": "source_syntax", "records": [
        {"record_index": 0, "nodes": [{"id": "left"}]}, {"record_index": 1, "nodes": [{"id": "right"}]}],
        "record_count": 2, "shown": 2, "omitted": 0,
        "child": {"status": "observed", "records": [{"parent_index": 1}], "record_count": 1, "shown": 1, "omitted": 0}}
    before = deepcopy(source)
    result = retain_relation_view(source, lambda row: len(row["records"]) <= retained_count, reason="wire_budget")
    assert source == before
    assert result["records"] == before["records"][:retained_count]
    assert result["shown"] == retained_count and result["omitted"] == 2-retained_count
    if retained_count == 2:
        assert result == before
    else:
        assert result["status"] == "partial" and result["reason"] == "wire_budget"
        assert result["child"]["records"] == []
        assert result["child"]["reason"] == "required_parent_output_withheld"
    result["records"].append({"record_index": 3})
    assert source == before


def test_relation_retention_never_claims_an_unknown_total():
    from tools.core.source_relation_projection import retain_relation_view
    source = {"status": "partial", "records": [{"record_index": 0}], "record_count": None,
              "shown": 1, "omitted": None}
    result = retain_relation_view(source, lambda row: not row["records"], reason="wire_budget")
    assert source["records"] and result["records"] == []
    assert result["record_count"] is None and result["omitted"] is None
