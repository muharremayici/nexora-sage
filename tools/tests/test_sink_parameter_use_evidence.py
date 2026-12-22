"""Synthetic parameter-position/use facts through parser, Atlas and SQLite/MCP."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess

import jsonschema
import pytest

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.source_sink_declaration_contract import SINK_PARAMETER_USE_VERSION
from tools.core.state_flow import (project_state_flow_focus, project_source_result_relations,
    project_source_sink_declarations, project_source_sink_parameter_uses)
from tools.engines import generate_atlas as engine
from tools.tests.test_source_result_relation_projection import result_sample, PRIMARY

ROOT = Path(__file__).resolve().parents[2]
LANE = "local_arrow_sink_parameter_use_evidence"

CASES = {
    "Function": ("", "function accept(value: unknown) { forward(value); }", "accept", True),
    "Return": ("", "function accept(value) { return forward(value); }", "accept", True),
    "Arrow": ("", "const accept = (value) => { forward(value); };", "accept", True),
    "Expression": ("", "const accept = function(value) { return forward(value); };", "accept", True),
    "Renamed": ("", "const deliver = (packet: unknown) => { route(packet); };", "deliver", True),
    "Unicode": ("", "function işle(öğe: unknown) { aktar(öğe); }", "işle", True),
    "Generic": ("", "function accept<T>(value: T) { forward<T>(value); }", "accept", True),
    "Shared": ("", "function accept(value) { forward(value); }", "accept", True),
    "Empty": ("", "function accept(value) {}", "accept", False),
    "ManyStatements": ("", "function accept(value) { forward(value); forward(value); }", "accept", False),
    "ManyParameters": ("", "function accept(value, other) { forward(value); }", "accept", False),
    "NoParameter": ("", "function accept() { forward(other); }", "accept", False),
    "Default": ("", "function accept(value = other) { forward(value); }", "accept", False),
    "Rest": ("", "function accept(...value) { forward(value); }", "accept", False),
    "Optional": ("", "function accept(value?: unknown) { forward(value); }", "accept", False),
    "This": ("", "function accept(this: unknown) { forward(other); }", "accept", False),
    "Destructure": ("", "function accept({value}) { forward(value); }", "accept", False),
    "PropertyCall": ("", "function accept(value) { object.forward(value); }", "accept", False),
    "OptionalCall": ("", "function accept(value) { forward?.(value); }", "accept", False),
    "WrongBinding": ("", "function accept(value) { forward(other); }", "accept", False),
    "PropertyArgument": ("", "function accept(value) { forward(value.ready); }", "accept", False),
    "ManyArguments": ("", "function accept(value) { forward(value, other); }", "accept", False),
    "Spread": ("", "function accept(value) { forward(...value); }", "accept", False),
    "Branch": ("", "function accept(value) { if (value) forward(value); }", "accept", False),
    "Deferred": ("", "function accept(value) { queue(() => forward(value)); }", "accept", False),
    "Assignment": ("", "function accept(value) { forward(value = other); }", "accept", False),
    "Async": ("", "async function accept(value) { forward(value); }", "accept", False),
    "Generator": ("", "function* accept(value) { yield forward(value); }", "accept", False),
    "ExpressionBody": ("", "const accept = (value) => forward(value);", "accept", False),
    "Import": ("", "", "importedSink", False),
    "Ambient": ("", "", "ambientSink", False),
    "Parameter": ("accept: (v: unknown) => void", "", "accept", False),
    "BindingElement": ("", "const [value, accept] = pair();", "accept", False),
    "Alias": ("", "const accept = importedSink;", "accept", False),
    "Let": ("", "let accept = (value) => { forward(value); };", "accept", False),
}


@pytest.fixture(scope="module")
def parsed(tmp_path_factory):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    text = ("\ufeff// \U0001f680 parameter witnesses\r\n"
            "import { read, sink as importedSink } from './adapter';\r\n"
            "declare function ambientSink(v: unknown): void;\r\n")
    for name, (params, declaration, sink, _) in CASES.items():
        text += f"function Outer{name}({params}) {{ {declaration}\r\n"
        for owner in (("invoke", "invokeAgain") if name == "Shared" else ("invoke",)):
            text += (f" const {owner} = async () => {{ const result = await read();"
                     f" if (result.ready) {{ {sink}(result.ready); }} }};\r\n")
        text += "}\r\n"
    text += "throw new Error('Never execute authored source');\r\n"
    path = tmp_path_factory.mktemp("parameter") / "sample.tsx"
    path.write_bytes(text.encode())
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(path)],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    raw = json.loads(run.stdout)
    rows = engine._normalize_polyglot_symbols(raw, text, "typescript")
    return text, raw, {row["name"]: row for row in rows}


def atlas_for(parsed, name="Function", *, currentness=False):
    text, raw, rows = parsed
    atlas, texts = result_sample()
    file = atlas["MAIN"]["files"]["caller.ts"]
    if currentness:
        from tools.tests.workspace_source_fixtures import currentness_file_fixture
        atlas["MAIN"]["files"]["caller.ts"] = currentness_file_fixture(text, raw, relative_path="caller.ts")
    else:
        file.update(hash=hashlib.sha256(text.encode()).hexdigest(), size=len(text.encode()),
                    loc=text.count("\n") + 1, symbols=[deepcopy(rows["Outer" + name])])
    texts["caller.ts"] = text
    return atlas, texts


def qualified(atlas, name="Function", *, file="caller.ts"):
    files = atlas["MAIN"]["files"]
    focus = project_state_flow_focus(atlas, project="MAIN", file=file,
                                    symbol="Outer" + name, max_items=3, scan_limit=500)
    focus["source_binding"] = "snapshot_and_live_match"
    statuses = {f"MAIN::{path}": {"resolved_node": f"MAIN::{path}", "target_file": path,
        "source_snapshot_hash": info["hash"], "source_snapshot_status": "ok", "drift_check_status": "match",
        "inside_root": True, "exists": True, "indexed": True} for path, info in files.items()}
    focus["symbol_context"]["local_arrow_result_uses"]["source_binding"] = "snapshot_and_live_match"
    focus["source_result_relations"] = project_source_result_relations(focus, files, statuses, primary_basis=PRIMARY)
    symbol = files[file]["symbols"][0]
    focus["source_result_relations"]["sink_declarations"] = project_source_sink_declarations(
        focus, files, statuses, symbol, primary_basis=PRIMARY, budget=500)
    return focus, statuses


def view(atlas, focus=None, statuses=None, *, name="Function", budget=500, primary=PRIMARY):
    if focus is None:
        focus, statuses = qualified(atlas, name)
    files = atlas["MAIN"]["files"]
    return project_source_sink_parameter_uses(focus, files, statuses, files["caller.ts"]["symbols"][0],
                                             primary_basis=primary, budget=budget)


@pytest.mark.parametrize("name", list(CASES))
def test_parser_and_atlas_account_for_every_supported_or_unsupported_parent(parsed, name):
    text, _, rows = parsed
    symbol = rows["Outer" + name]
    lane = symbol[LANE]
    assert lane["status"] == "observed", (name, lane)
    assert lane["source_hash"] == hashlib.sha256(text.encode()).hexdigest()
    assert lane["offset_unit"] == "utf8_bytes" and lane["version"] == SINK_PARAMETER_USE_VERSION
    assert len(lane["records"]) == (2 if name == "Shared" else 1)
    for row in lane["records"]:
        assert (row["status"] == "observed") == CASES[name][-1], (name, row)
        if CASES[name][-1]:
            spans = row["spans"];data = text.encode()
            binding = data[spans["parameter_binding"]["start"]:spans["parameter_binding"]["end"]]
            reference = data[spans["parameter_reference"]["start"]:spans["parameter_reference"]["end"]]
            assert binding == reference
            assert row["argument_index"] == row["parameter_index"] == 0
            assert spans["parameter"]["end"] <= spans["callable_body"]["start"]
        else:
            assert row["reason"] and "parameter_reference" not in row["spans"]
    if name == "Shared":
        first, second = lane["records"]
        assert first["spans"]["call"] != second["spans"]["call"]
        assert first["spans"]["parameter_reference"] == second["spans"]["parameter_reference"]
    assert all(len(row["spans"]) == 12 for row in symbol["local_arrow_result_use_evidence"]["records"])
    schema = json.loads((ROOT / "config/schemas/atlas.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/sink_parameter_use_evidence"}).validate(lane)


def test_one_coordinate_batch_transports_both_outcome_shapes(parsed, monkeypatch):
    text, raw, _ = parsed
    original = engine._utf16_offsets_to_utf8_byte_offsets;calls = []
    def counted(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)
    monkeypatch.setattr(engine, "_utf16_offsets_to_utf8_byte_offsets", counted)
    engine._normalize_polyglot_symbols(raw, text, "typescript")
    assert len(calls) == 1


@pytest.mark.parametrize("damage", ["missing", "hash", "ast", "version", "runtime", "duplicate", "hidden_bad_row",
    "bool_index", "wrong_position", "argument_anchor", "declaration_anchor", "binding_anchor",
    "bool_span", "out_of_file", "parameter_outside", "reference_outside", "statement_kind", "callable_kind",
    "incomplete", "unknown_reason", "unknown_field"])
def test_corrupt_parameter_detail_preserves_v1_views(parsed, damage):
    atlas, _ = atlas_for(parsed)
    symbol = atlas["MAIN"]["files"]["caller.ts"]["symbols"][0]
    lane = symbol[LANE];row = lane["records"][0];spans = row["spans"]
    if damage == "missing": symbol.pop(LANE)
    elif damage == "hash": lane["source_hash"] = "0" * 64
    elif damage == "ast": lane["ast_contract_version"] = "old"
    elif damage == "version": lane["version"] = "future"
    elif damage == "runtime": lane["runtime_execution"] = "executed"
    elif damage in {"duplicate", "hidden_bad_row"}:
        lane["records"].append(deepcopy(row))
        if damage == "hidden_bad_row": lane["records"][-1]["spans"] = []
    elif damage == "bool_index": row["parameter_index"] = False
    elif damage == "wrong_position": row["argument_index"] = 1
    elif damage == "argument_anchor": spans["sink_argument"] = deepcopy(spans["sink_callee"])
    elif damage == "declaration_anchor": spans["declaration"] = deepcopy(spans["owner"])
    elif damage == "binding_anchor": spans["sink_binding"] = deepcopy(spans["sink_callee"])
    elif damage == "bool_span": spans["parameter_binding"]["start"] = True
    elif damage == "out_of_file": spans["parameter_reference"]["end"] = 9999999
    elif damage == "parameter_outside": spans["parameter"] = deepcopy(spans["sink_call"])
    elif damage == "reference_outside": spans["parameter_reference"] = deepcopy(spans["parameter_binding"])
    elif damage == "statement_kind": row["statement_kind"] = "return"
    elif damage == "callable_kind": row["callable_kind"] = "const_arrow"
    elif damage == "incomplete": lane.update(status="incomplete_scan", omitted=1)
    elif damage == "unknown_reason": row.clear();row.update(status="unsupported_shape", reason="guessed_clean", spans=spans)
    elif damage == "unknown_field": row["react_state"] = True
    focus, statuses = qualified(atlas)
    before = deepcopy(focus)
    assert focus["source_result_relations"]["records"] and focus["source_result_relations"]["sink_declarations"]["records"]
    result = view(atlas, focus, statuses)
    assert result["status"] == "unavailable" and not result["records"]
    assert focus == before


@pytest.mark.parametrize("damage", ["none", "foreign_primary", "drift", "parent_omitted", "parent_kind", "parent_duplicate", "base_argument", "budget"])
def test_projection_requires_exact_retained_parents_and_current_source(parsed, damage):
    atlas, _ = atlas_for(parsed);focus, statuses = qualified(atlas)
    primary = deepcopy(PRIMARY);budget = 500
    parent = focus["source_result_relations"]["sink_declarations"]
    if damage == "foreign_primary": primary["storage_namespace"] = "/foreign"
    elif damage == "drift": statuses["MAIN::caller.ts"]["drift_check_status"] = "changed"
    elif damage == "parent_omitted": parent["records"] = []
    elif damage == "parent_kind": parent["records"][0]["nodes"][0]["kind"] = "unknown"
    elif damage == "parent_duplicate": parent["records"].append(deepcopy(parent["records"][0]))
    elif damage == "base_argument": focus["source_result_relations"]["records"][0]["nodes"][3]["span"]["start"] += 1
    elif damage == "budget": budget = 1
    result = view(atlas, focus, statuses, primary=primary, budget=budget)
    if damage == "none":
        assert result["status"] == "observed" and result["shown"] == 1
        assert len(result["records"][0]["nodes"]) == 4 and len(result["records"][0]["relations"]) == 3
        assert result["runtime_argument_transfer"] == result["actual_callable_value_identity"] == "not_established"
        assert result["runtime_execution"] == "not_performed"
    else:
        assert not result["records"]


@pytest.mark.parametrize("name", ["Function", "Import", "Empty"])
def test_cache_requires_evaluated_outcomes_only_for_relevant_files(parsed, name):
    atlas, _ = atlas_for(parsed, name, currentness=True);file = atlas["MAIN"]["files"]["caller.ts"]
    assert engine.file_contract_is_current(file)
    symbol = next(row for row in file["symbols"] if row["name"] == "Outer" + name)
    symbol.pop(LANE)
    assert not engine.file_contract_is_current(file)
    symbol["local_arrow_result_use_evidence"]["records"] = []
    assert engine.file_contract_is_current(file)
    if name != "Function":
        atlas, _ = atlas_for(parsed, name)
        result = view(atlas, name=name)
        assert result["status"] == "unavailable" and result["unsupported_shape_count"] == 1
        assert result["record_count"] == 0 and result["reason"] == "parameter_use_shape_unsupported"


@pytest.mark.parametrize("partitioned", [False, True])
def test_sqlite_mcp_nested_detail_old_frames_budget_and_live_drift(parsed, tmp_path, monkeypatch, partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    atlas, texts = atlas_for(parsed);target = tmp_path / "target";target.mkdir()
    for path, text in texts.items(): (target / path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"] = str(target);raw = tmp_path / "analysis" / ".raw"
    store = ArtifactStore(raw_dir=raw);store.use_sqlite, store.backend = True, "hybrid_sqlite";store._ensure_schema()
    if partitioned: store.state_payload_inline_limit_bytes, store.state_payload_part_size_bytes = 128, 64
    store._save_payload_to_state_table("atlas", atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw / "codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda root: raw)
    monkeypatch.setattr(server, "_analysis_root_display", lambda root: str(target))
    original = server._atlas_read;reads = []
    def counted(*args, **kwargs):
        result = original(*args, **kwargs);reads.append(result.identity);return result
    monkeypatch.setattr(server, "_atlas_read", counted)
    def query(fmt="machine", *, max_items=1):
        return server.get_state_flow(file="caller.ts", symbol="OuterFunction", target_root=str(target),
                                     format=fmt, max_items=max_items)
    dense = json.loads(query("json", max_items=1))
    dense_detail = dense["source_result_relations"]["sink_declarations"].get("parameter_uses", {})
    assert server.context_budget_profile(json.dumps(dense, ensure_ascii=False),
        budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
    if dense_detail.get("status") != "observed":
        assert dense_detail.get("reason") == "focus_sink_parameter_use_budget_exhausted"
        assert dense_detail["omitted"] == 1
        assert dense["source_result_relations"]["records"]
        assert dense["source_result_relations"]["sink_declarations"]["records"]
    reads.clear()
    wire = query();output = json.loads(wire);assert len(reads) == 1
    assert wire == json.dumps(output, ensure_ascii=False, separators=(",", ":"))
    assert server.context_budget_profile(wire,
        budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
    parent = output["source_result_relations"]["sink_declarations"]
    detail = parent["parameter_uses"]
    if detail.get("status") != "observed":
        print(json.dumps({"packet_field_chars": {k: len(json.dumps(v, ensure_ascii=False)) for k, v in output.items()},
            "symbol_context_field_chars": {k: len(json.dumps(v, ensure_ascii=False)) for k, v in output.get("symbol_context", {}).items()},
            "result_view_field_chars": {k: len(json.dumps(v, ensure_ascii=False)) for k, v in output.get("source_result_relations", {}).items()}}, sort_keys=True))
    assert detail["status"] == "observed" and detail["shown"] == detail["record_count"] == 1, (detail, {"packet_chars": len(json.dumps(output, ensure_ascii=False))})
    assert detail["basis_ref"] == "source_result_relations.sink_declarations"
    assert parent["basis"]["primary"]["primary_identity"] == reads[0]
    from tools.tests.test_agent_artifact_query_contract import _assert_focused_wire_meter, _focused_brief_item
    policy_reads = []; title_reads = []; action_reads = []
    native_policy = server._state_flow_brief_policy
    native_title = server._supporting_context_title
    native_actions = server._supporting_context_actions
    monkeypatch.setattr(server, "_state_flow_brief_policy", lambda: (policy_reads.append(1), native_policy())[1])
    monkeypatch.setattr(server, "_supporting_context_title", lambda *args: (title_reads.append(1), native_title(*args))[1])
    monkeypatch.setattr(server, "_supporting_context_actions", lambda *args, **kw: (action_reads.append(1), native_actions(*args, **kw))[1])
    reads.clear()
    brief = query("brief")
    assert _assert_focused_wire_meter(brief)["status"] == "pass"
    assert len(reads) == 1 and policy_reads == title_reads == action_reads == [1]
    brief_item = _focused_brief_item(brief)
    assert brief_item is not None, brief
    assert brief_item["source_binding"] == output["source_binding"]
    # A complete retained relation has the same evidence; whole-view omissions
    # are explicit and cannot become absence or runtime claims.
    shown = brief_item.get("source_result_relations", {})
    assert shown.get("records")
    declaration = shown.get("sink_declarations", {})
    if declaration.get("records"):
        assert declaration["records"] == parent["records"]
        detail_brief = declaration.get("parameter_uses", {})
        if detail_brief.get("records"):
            assert detail_brief["records"] == detail["records"]
        elif detail_brief:
            assert detail_brief.get("reason") == "focus_sink_parameter_use_budget_exhausted"
    assert server._state_flow_brief_policy()["agent_rule"] not in brief
    monkeypatch.setattr(server, "_state_flow_brief_policy", native_policy)
    monkeypatch.setattr(server, "_supporting_context_title", native_title)
    monkeypatch.setattr(server, "_supporting_context_actions", native_actions)
    base = deepcopy(output["source_result_relations"]);base["sink_declarations"].pop("parameter_uses")
    dense_base = deepcopy(dense["source_result_relations"])
    dense_base["sink_declarations"].pop("parameter_uses", None)
    assert dense_base == base
    for key in ("symbol_context", "local_arrow_import_callees", "source_call_relations"):
        assert dense.get(key) == output.get(key)
    native_budget = server.context_budget_profile
    for fmt in ("machine", "brief"):
        profile_base = deepcopy(base if fmt == "machine" else brief_item["source_result_relations"])
        profile_base.get("sink_declarations", {}).pop("parameter_uses", None)
        def decode(wire):
            return json.loads(wire) if fmt == "machine" else _focused_brief_item(wire)
        def force_over(payload, **kw):
            result = native_budget(payload, **kw)
            return {**result, "status": "over_budget"} if '"parameter_uses"' in payload and '"caller_argument"' in payload else result
        monkeypatch.setattr(server, "context_budget_profile", force_over)
        limited_wire = query(fmt)
        limited_output = decode(limited_wire)
        assert limited_output is not None, limited_wire
        limited = limited_output["source_result_relations"]
        omitted_parameter = limited["sink_declarations"].pop("parameter_uses", None)
        if omitted_parameter is not None:
            assert omitted_parameter["omitted"] == 1
        elif limited["sink_declarations"].get("records"):
            assert "source_result_relations.sink_declarations.parameter_uses" in limited_output["next_action"]
        else:
            assert limited["sink_declarations"].get("reason") == "focus_sink_declaration_budget_exhausted", (fmt, limited)
            assert limited["sink_declarations"]["omitted"] == 1
        assert limited == profile_base, (fmt, limited, profile_base)
        def force_header(payload, **kw):
            result = native_budget(payload, **kw)
            return {**result, "status": "over_budget"} if '"parameter_uses"' in payload else result
        monkeypatch.setattr(server, "context_budget_profile", force_header)
        headerless_wire = query(fmt)
        headerless = decode(headerless_wire)
        assert headerless is not None, headerless_wire
        assert headerless["source_result_relations"] == profile_base
        if profile_base["sink_declarations"].get("records"):
            assert "source_result_relations.sink_declarations.parameter_uses" in headerless["next_action"]
        else:
            assert profile_base["sink_declarations"]["reason"] == "focus_sink_declaration_budget_exhausted"
        monkeypatch.setattr(server, "context_budget_profile", native_budget)
        if fmt == "brief":
            assert _assert_focused_wire_meter(limited_wire)["status"] == "pass"
            assert _assert_focused_wire_meter(headerless_wire)["status"] == "pass"
    (target / "caller.ts").write_bytes((texts["caller.ts"] + "// drift").encode())
    drifted = json.loads(query())
    assert not drifted.get("source_result_relations", {}).get("records")
    drifted_brief = query("brief")
    assert _assert_focused_wire_meter(drifted_brief)["status"] == "pass"
    drifted_item = _focused_brief_item(drifted_brief)
    assert drifted_item is not None and drifted_item["source_binding"] != "snapshot_and_live_match"
    assert not drifted_item.get("source_result_relations", {}).get("records")

@pytest.mark.parametrize("damage", ["none", "hash", "parent", "late_bad_row", "offset_map", "result_shape",
    "upstream_version", "upstream_hash", "upstream_offset", "upstream_runtime", "upstream_omitted",
    "upstream_extra", "upstream_ast"])
def test_normalizer_preserves_v1_and_refuses_malformed_parameter_metadata(parsed, damage):
    text, raw, _ = parsed
    source = deepcopy(next(row for row in raw if row.get("name") == "OuterFunction"))
    parent = source["import_call_evidence"];lane = parent[LANE]
    if damage == "hash": lane["source_hash"] = "0" * 64
    elif damage == "parent": lane["records"][0]["spans"]["declaration"] = deepcopy(lane["records"][0]["spans"]["owner"])
    elif damage == "late_bad_row": lane["records"].append({"spans": []})
    elif damage == "result_shape": parent["local_arrow_result_use_evidence"] = []
    elif damage.startswith("upstream_"):
        upstream = parent["local_arrow_result_use_evidence"]
        field, value = {"upstream_version": ("version", "future"), "upstream_hash": ("source_hash", "0" * 64),
            "upstream_offset": ("offset_unit", "utf8_bytes"), "upstream_runtime": ("runtime_execution", "executed"),
            "upstream_omitted": ("omitted", False), "upstream_extra": ("extra", True),
            "upstream_ast": ("ast_contract_version", "foreign")}[damage]
        upstream[field] = value
    output = engine._normalize_sink_parameter_uses(source, text, {} if damage == "offset_map" else None)
    if damage == "none":
        assert output["status"] == "observed" and output["records"][0]["status"] == "observed"
    else:
        assert output["status"] == "unavailable" and not output["records"]


def test_plain_javascript_uses_the_same_lexical_contract(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    text = ("import { read } from './adapter'; function Outer() {"
            " function accept(value) { forward(value); }"
            " const run = async () => { const result = await read();"
            " if (result.ready) { accept(result.ready); } }; }")
    path = tmp_path / "source.js";path.write_bytes(text.encode())
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(path)],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    rows = engine._normalize_polyglot_symbols(json.loads(run.stdout), text, "javascript")
    outer = next(row for row in rows if row["name"] == "Outer")
    assert outer[LANE]["status"] == "observed"
    assert outer[LANE]["records"][0]["status"] == "observed"
    assert outer[LANE]["records"][0]["callable_kind"] == "function_declaration"

FORWARD_LANE = "local_arrow_sink_forward_target_evidence"
FORWARD_CASES = {
    "TargetFunction": ("", "function deliver(v) {}", "deliver", "", True),
    "TargetArrow": ("", "const deliver = (v) => v;", "deliver", "", True),
    "TargetExpression": ("", "const deliver = function(v) { return v; };", "deliver", "", True),
    "TargetBefore": ("function before(v) {}\n", "", "before", "", True),
    "TargetAfter": ("", "", "after", "function after(v) {}\n", True),
    "TargetUnicode": ("", "function aktar(öğe) {}", "aktar", "", True),
    "TargetShadow": ("function shadow(v) {}\n", "function shadow(v) {}", "shadow", "", True),
    "TargetRecursive": ("", "", "accept", "", True),
    "TargetRebound": ("", "function deliver(v) {} deliver = other;", "deliver", "", True),
    "TargetAsync": ("", "async function deliver(v) { return v; }", "deliver", "", True),
    "TargetGenerator": ("", "function* deliver(v) { yield v; }", "deliver", "", True),
    "TargetGeneric": ("", "function deliver<T>(v: T) { return v; }", "deliver", "", True),
    "TargetMissing": ("", "", "missing", "", False),
    "TargetImport": ("import { remote as importedTarget } from './remote';\n", "", "importedTarget", "", False),
    "TargetAmbient": ("declare function ambientTarget(v: unknown): void;\n", "", "ambientTarget", "", False),
    "TargetAlias": ("", "const deliver = other;", "deliver", "", False),
    "TargetLet": ("", "let deliver = (v) => v;", "deliver", "", False),
    "TargetVar": ("", "var deliver = function(v) {};", "deliver", "", False),
    "TargetParameter": ("", "", "value", "", False),
    "TargetBindingElement": ("", "const { deliver } = pair();", "deliver", "", False),
    "TargetOverload": ("", "function deliver(v: string): void; function deliver(v) {}", "deliver", "", False),
}


@pytest.fixture(scope="module")
def forward_parsed(tmp_path_factory):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    text = "\ufeff// 🚀 exact forward declaration\r\nimport { read } from './adapter';\r\n"
    for name, (prefix, local, callee, suffix, _) in FORWARD_CASES.items():
        text += prefix + f"function Outer{name}() {{ {local} function accept(value) {{ return {callee}(value); }}\r\n"
        for owner in ("invoke", "invokeAgain"):
            text += (f"const {owner} = async () => {{ const result = await read();"
                     "if (result.ready) { accept(result.ready); } };\r\n")
        text += "}\r\n" + suffix
    text += "throw new Error('Authored source is never executed');\r\n"
    path = tmp_path_factory.mktemp("forward-target") / "sample.tsx";path.write_bytes(text.encode())
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(path)],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    raw = json.loads(run.stdout);rows = engine._normalize_polyglot_symbols(raw, text, "typescript")
    return text, raw, {row["name"]: row for row in rows}


def forward_context(parsed, name="TargetFunction"):
    atlas, texts = atlas_for(parsed, name)
    focus, statuses = qualified(atlas, name)
    parent = focus["source_result_relations"]["sink_declarations"]
    parent["parameter_uses"] = view(atlas, focus, statuses, name=name)
    return atlas, texts, focus, statuses


def forward_view(atlas, focus, statuses, *, primary=PRIMARY, budget=500):
    from tools.core.state_flow import project_source_forward_targets
    files = atlas["MAIN"]["files"]
    return project_source_forward_targets(focus, files, statuses, files["caller.ts"]["symbols"][0],
                                         primary_basis=primary, budget=budget)


@pytest.mark.parametrize("name", list(FORWARD_CASES))
def test_forward_target_parser_transport_and_projection(forward_parsed, name):
    from tools.core.source_sink_declaration_contract import SINK_FORWARD_TARGET_VERSION
    text, _, rows = forward_parsed;symbol = rows["Outer" + name]
    lane = symbol[FORWARD_LANE]
    assert lane["status"] == "observed" and lane["version"] == SINK_FORWARD_TARGET_VERSION
    assert lane["source_hash"] == hashlib.sha256(text.encode()).hexdigest()
    assert lane["offset_unit"] == "utf8_bytes" and len(lane["records"]) == 2
    schema = json.loads((ROOT / "config/schemas/atlas.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/sink_forward_target_evidence"}).validate(lane)
    atlas, _, focus, statuses = forward_context(forward_parsed, name)
    result = forward_view(atlas, focus, statuses)
    assert result["evaluated"] == 2 and result["runtime_execution"] == "not_performed"
    assert result["actual_callable_value_identity"] == result["argument_value_transfer"] == "not_established"
    if FORWARD_CASES[name][-1]:
        assert result["shown"] == result["record_count"] == 2 and result["unresolved_count"] == 0
        data = text.encode()
        for row in lane["records"]:
            spans = row["spans"]
            callee = data[spans["forward_callee"]["start"]:spans["forward_callee"]["end"]]
            binding = data[spans["target_binding"]["start"]:spans["target_binding"]["end"]]
            assert callee == binding
            assert spans["target_declaration"]["start"] <= spans["target_binding"]["start"] < spans["target_binding"]["end"] <= spans["target_declaration"]["end"]
        assert lane["records"][0]["spans"]["call"] != lane["records"][1]["spans"]["call"]
        assert lane["records"][0]["spans"]["target_declaration"] == lane["records"][1]["spans"]["target_declaration"]
        if name in {"TargetBefore", "TargetAfter"}:
            target = lane["records"][0]["spans"]["target_declaration"]
            assert target["end"] <= symbol["start"] or target["start"] >= symbol["end"]
        if name == "TargetShadow":
            assert lane["records"][0]["spans"]["target_declaration"]["start"] > symbol["start"]
        if name == "TargetRecursive":
            assert lane["records"][0]["spans"]["target_declaration"] == symbol["local_arrow_sink_parameter_use_evidence"]["records"][0]["spans"]["declaration"]
    else:
        assert result["status"] == "unavailable" and not result["records"]
        assert result["record_count"] == 0 and result["unresolved_count"] == 2
        assert all(row["status"] == "unresolved" and row["reason"] for row in lane["records"])
    assert all(len(row["spans"]) == 12 for row in symbol["local_arrow_result_use_evidence"]["records"])
    assert all(not any(k.startswith("target_") for k in row["spans"])
               for row in symbol[LANE]["records"])


def test_forward_target_uses_one_shared_coordinate_batch(forward_parsed, monkeypatch):
    text, raw, _ = forward_parsed;calls = []
    original = engine._utf16_offsets_to_utf8_byte_offsets
    monkeypatch.setattr(engine, "_utf16_offsets_to_utf8_byte_offsets",
                        lambda *a, **kw: (calls.append(1), original(*a, **kw))[1])
    engine._normalize_polyglot_symbols(raw, text, "typescript")
    assert calls == [1]


@pytest.mark.parametrize("damage", ["version", "hash", "offset", "ast", "missing", "duplicate", "late_bad",
                                    "parent_call", "target_outside", "bool_span", "kind", "initializer", "extra", "reason"])
def test_forward_target_refusals_preserve_old_parameter_view(forward_parsed, damage):
    atlas, _, focus, statuses = forward_context(forward_parsed)
    old = deepcopy(focus["source_result_relations"])
    symbol = atlas["MAIN"]["files"]["caller.ts"]["symbols"][0];lane = symbol[FORWARD_LANE]
    if damage == "version": lane["version"] = "future"
    elif damage == "hash": lane["source_hash"] = "0" * 64
    elif damage == "offset": lane["offset_unit"] = "utf16_code_units"
    elif damage == "ast": lane["ast_contract_version"] = "future"
    elif damage == "missing": lane["records"].pop()
    elif damage == "duplicate": lane["records"][1] = deepcopy(lane["records"][0])
    elif damage == "late_bad": lane["records"][1] = {"spans": []}
    elif damage == "parent_call": lane["records"][1]["spans"]["forward_call"]["start"] += 1
    elif damage == "target_outside": lane["records"][1]["spans"]["target_binding"]["end"] = 10**9
    elif damage == "bool_span": lane["records"][1]["spans"]["target_binding"]["start"] = True
    elif damage == "kind": lane["records"][1]["syntax_kind"] = "typescript.SyntaxKind.Parameter"
    elif damage == "initializer": lane["records"][1]["initializer_kind"] = "typescript.SyntaxKind.ArrowFunction"
    elif damage == "extra": lane["records"][1]["fake"] = True
    elif damage == "reason":
        row = lane["records"][1]
        row.update(status="unresolved", reason="fake")
        row.pop("syntax_kind");row.pop("initializer_kind")
        row["spans"] = {k:v for k,v in row["spans"].items() if not k.startswith("target_")}
    result = forward_view(atlas, focus, statuses)
    assert result["status"] == "unavailable" and not result["records"]
    assert focus["source_result_relations"] == old


@pytest.mark.parametrize("damage", ["none", "foreign_primary", "drift", "parent_omitted", "parent_span",
                                    "parent_duplicate", "parent_ref", "parent_self_index", "parent_swapped_index",
                                    "parent_bool_reference", "budget"])
def test_forward_target_requires_current_exact_retained_parent(forward_parsed, damage):
    atlas, _, focus, statuses = forward_context(forward_parsed)
    parent = focus["source_result_relations"]["sink_declarations"]["parameter_uses"]
    primary = PRIMARY;budget = 500
    if damage == "foreign_primary": primary = {**PRIMARY, "primary_identity": "0"*64}
    elif damage == "drift": focus["source_binding"] = "live_drift"
    elif damage == "parent_omitted": parent["records"] = []
    elif damage == "parent_span": parent["records"][0]["nodes"][0]["span"]["start"] += 1;parent["records"][1]["nodes"][0]["span"]["start"] += 1
    elif damage == "parent_duplicate": parent["records"] += deepcopy(parent["records"])
    elif damage == "parent_ref":
        for row in parent["records"]:row["sink_declaration_relation"]["record_index"] += 10
    elif damage == "parent_self_index":
        for row in parent["records"]:
            row["record_index"] += 10;row["sink_declaration_relation"]["record_index"] += 10
    elif damage == "parent_swapped_index":
        for row in parent["records"]:
            row["record_index"] = 1 - row["record_index"]
            row["sink_declaration_relation"]["record_index"] = row["record_index"]
    elif damage == "parent_bool_reference":
        parent["records"] = [parent["records"][1]]
        parent["records"][0]["sink_declaration_relation"]["record_index"] = True
    elif damage == "budget": budget = 1
    result = forward_view(atlas, focus, statuses, primary=primary, budget=budget)
    if damage == "none": assert result["shown"] == 2
    else: assert not result["records"]


@pytest.mark.parametrize("name", ["TargetFunction", "TargetMissing"])
def test_forward_target_cache_retains_completed_unresolved_and_refreshes_missing(forward_parsed, name):
    atlas, _ = atlas_for(forward_parsed, name, currentness=True);file = atlas["MAIN"]["files"]["caller.ts"]
    assert engine.file_contract_is_current(file)
    symbol = next(row for row in file["symbols"] if row["name"] == "Outer" + name);symbol.pop(FORWARD_LANE)
    assert not engine.file_contract_is_current(file)
    symbol["local_arrow_result_use_evidence"]["records"] = []
    assert engine.file_contract_is_current(file)


@pytest.mark.parametrize("damage", ["version", "hash", "upstream", "coordinates", "late_bad"])
def test_forward_target_raw_normalizer_refuses_without_erasing_parent(forward_parsed, damage):
    text, raw, _ = forward_parsed
    row = deepcopy(next(r for r in raw if r.get("name") == "OuterTargetFunction"))
    parent = row["import_call_evidence"];lane = parent[FORWARD_LANE]
    if damage == "version": lane["version"] = "future"
    elif damage == "hash": lane["source_hash"] = "0"*64
    elif damage == "upstream": parent[LANE]["version"] = "future"
    elif damage == "coordinates": lane["records"][0]["spans"]["target_binding"]["start"] = -1
    elif damage == "late_bad": lane["records"][1] = {"spans": []}
    result = engine._normalize_sink_forward_targets(row, text)
    assert result["status"] == "unavailable" and not result["records"]
    if damage != "upstream": assert engine._normalize_sink_parameter_uses(row, text)["status"] == "observed"

def test_forward_target_explicit_lookup_unavailability_preserves_parent(forward_parsed):
    text, raw, _ = forward_parsed
    row = deepcopy(next(r for r in raw if r.get("name") == "OuterTargetFunction"))
    evidence = row["import_call_evidence"][FORWARD_LANE]
    evidence["status"] = "unavailable"
    evidence["records"][0] = {"status": "unavailable", "reason": "target_lookup_unavailable"}
    assert engine._normalize_sink_forward_targets(row, text)["status"] == "unavailable"
    assert engine._normalize_sink_parameter_uses(row, text)["status"] == "observed"


@pytest.mark.parametrize("partitioned", [False, True])
@pytest.mark.parametrize("dense", [False, True])
def test_forward_target_actual_sqlite_mcp_and_budget(forward_parsed, tmp_path, monkeypatch, partitioned, dense):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    from tools.tests.test_agent_artifact_query_contract import _assert_focused_wire_meter, _focused_brief_item
    atlas, texts = atlas_for(forward_parsed, "TargetFunction")
    selected = atlas["MAIN"]["files"]["caller.ts"]["symbols"][0]
    if not dense:
        # Construct a valid minimal optional-lane consumer fixture from the real
        # normalized facts. This does not claim that dense/default output fits.
        retained = {"import_call_evidence", "local_arrow_import_call_evidence",
                    "local_arrow_result_use_evidence", "local_arrow_sink_declaration_evidence",
                    LANE, FORWARD_LANE}
        for key in list(selected):
            if key.endswith("_evidence") and key not in retained:
                selected.pop(key)
    target = tmp_path / "target";target.mkdir()
    for path, text in texts.items(): (target / path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"] = str(target);raw = tmp_path / "analysis" / ".raw"
    store = ArtifactStore(raw_dir=raw);store.use_sqlite, store.backend = True, "hybrid_sqlite";store._ensure_schema()
    if partitioned: store.state_payload_inline_limit_bytes, store.state_payload_part_size_bytes = 128, 64
    store._save_payload_to_state_table("atlas", atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw / "codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda root: raw)
    monkeypatch.setattr(server, "_analysis_root_display", lambda root: str(target))
    native_read = server._atlas_read;reads = []
    monkeypatch.setattr(server, "_atlas_read", lambda *a, **kw: (reads.append(1), native_read(*a, **kw))[1])
    path = "source_result_relations.sink_declarations.parameter_uses.forward_targets"
    def query(fmt):
        reads.clear()
        wire = server.get_state_flow(file="caller.ts", symbol="OuterTargetFunction", target_root=str(target),
                                     format=fmt, max_items=1)
        assert reads == [1]
        if fmt == "brief":
            assert _assert_focused_wire_meter(wire)["status"] == "pass"
            return _focused_brief_item(wire), wire
        assert server.context_budget_profile(wire, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
        return json.loads(wire), wire
    def child(output):
        return output.get("source_result_relations", {}).get("sink_declarations", {}).get("parameter_uses", {}).get("forward_targets", {})
    machine, wire = query("machine");detail = child(machine)
    if not dense:
        assert detail.get("records"), (detail, machine.get("next_action"), len(wire))
        assert detail["evaluated"] == detail["record_count"] == 2 and detail["shown"] == 1
        assert detail["runtime_execution"] == "not_performed"
        assert detail["actual_callable_value_identity"] == "not_established"
    elif detail and not detail.get("records"):
        assert detail.get("reason") == "focus_forward_target_budget_exhausted"
    brief, _ = query("brief")
    if brief is not None:
        projected = child(brief)
        if projected.get("records"):
            assert projected["records"] == detail["records"]
        elif projected:
            assert projected["reason"] == "focus_forward_target_budget_exhausted"
    if not dense:
        base = deepcopy(machine);base["source_result_relations"]["sink_declarations"]["parameter_uses"].pop("forward_targets")
        native_budget = server.context_budget_profile
        for header in (False, True):
            def refuse(text, **kw):
                result = native_budget(text, **kw)
                trigger = '"forward_targets"' in text and (header or '"target_declaration"' in text)
                return {**result, "status": "over_budget"} if trigger else result
            monkeypatch.setattr(server, "context_budget_profile", refuse)
            limited, _ = query("machine")
            parent = limited["source_result_relations"]["sink_declarations"]["parameter_uses"]
            omitted = parent.pop("forward_targets", None)
            if omitted is None: assert path in limited["next_action"]
            else: assert omitted["omitted"] == 2 and not omitted.get("records")
            assert limited["source_result_relations"] == base["source_result_relations"]
        monkeypatch.setattr(server, "context_budget_profile", native_budget)
    (target / "caller.ts").write_bytes((texts["caller.ts"] + "// drift").encode())
    drifted, _ = query("machine")
    assert not child(drifted).get("records") and drifted["source_binding"] != "snapshot_and_live_match"


def test_forward_target_plain_javascript_uses_same_binding_contract(tmp_path):
    node = shutil.which("node")
    if not node: pytest.skip("Node is unavailable")
    text = ("// ş\nimport { read } from './adapter';\n"
            "function OuterJS() { const deliver = (v) => v; function accept(value) { deliver(value); }"
            "const invoke = async () => { const result = await read(); if (result.ready) { accept(result.ready); } }; }")
    path = tmp_path / "plain.js";path.write_bytes(text.encode("utf-8"))
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(path)],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    rows = engine._normalize_polyglot_symbols(json.loads(run.stdout), text, "javascript")
    row = next(r for r in rows if r["name"] == "OuterJS")
    evidence = row[FORWARD_LANE]
    assert evidence["status"] == "observed" and evidence["records"][0]["status"] == "observed"
    spans = evidence["records"][0]["spans"];data = text.encode()
    assert data[spans["target_binding"]["start"]:spans["target_binding"]["end"]] == b"deliver"

@pytest.mark.parametrize("parent_status", ["unsupported", "incomplete"])
def test_forward_target_readiness_does_not_refresh_unsupported_or_incomplete_parent(forward_parsed, parent_status):
    atlas, _ = atlas_for(forward_parsed, "TargetFunction", currentness=True);file = atlas["MAIN"]["files"]["caller.ts"]
    symbol = next(row for row in file["symbols"] if row["name"] == "OuterTargetFunction");symbol.pop(FORWARD_LANE)
    if parent_status == "unsupported":
        # Contract fixture for a completed unsupported evaluation, without a
        # target claim; this is not a new parser applicability measurement.
        declarations = symbol["local_arrow_sink_declaration_evidence"]["records"]
        usages = symbol["local_arrow_result_use_evidence"]["records"]
        symbol[LANE]["records"] = [{"status": "unsupported_shape", "reason": "unsupported_body_form",
            "spans": {**decl["spans"], "sink_argument": use["spans"]["argument"]}}
            for decl, use in zip(declarations, usages)]
    else:
        for lane in ["local_arrow_result_use_evidence", "local_arrow_sink_declaration_evidence", LANE]:
            symbol[lane].update(status="incomplete_scan", omitted=1)
    assert engine.file_contract_is_current(file)


@pytest.mark.parametrize("damage", ["missing_callable", "missing_returned", "wrong_hash", "wrong_ast"])
def test_cache_file_scope_coverage_is_required(parsed, damage):
    atlas, _ = atlas_for(parsed, currentness=True)
    file = atlas["MAIN"]["files"]["caller.ts"]
    assert engine.file_contract_is_current(file)
    if damage == "missing_callable":
        file.pop("callable_index_coverage")
    elif damage == "missing_returned":
        file.pop("returned_callable_coverage")
    elif damage == "wrong_hash":
        file["callable_index_coverage"]["atlas_source_hash"] = "0" * 64
    else:
        file["returned_callable_coverage"]["ast_contract_version"] = "old"
    assert not engine.file_contract_is_current(file)
