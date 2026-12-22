"""Finite synthetic syntax, Atlas transport and SQLite/MCP declaration witnesses."""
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
from tools.core.source_sink_declaration_contract import (SINK_DECLARATION_VERSION,
    SINK_DECLARATION_ANCHORS, sink_declaration_records_valid)
from tools.core.state_flow import project_source_result_relations, project_source_sink_declarations
from tools.engines import generate_atlas as atlas_engine
from tools.tests.test_source_result_relation_projection import result_sample, admitted, PRIMARY

ROOT = Path(__file__).resolve().parents[2]
LANE = "local_arrow_sink_declaration_evidence"


@pytest.fixture(scope="module")
def parsed(tmp_path_factory):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    cases = {
        "OuterFunction": ("", "function consume(value: unknown) {}", "consume", "FunctionDeclaration", None),
        "OuterArrow": ("", "const consume = (value: unknown) => {};", "consume", "VariableDeclaration", "ArrowFunction"),
        "OuterParameter": ("consume: (v: unknown) => void", "", "consume", "Parameter", None),
        "OuterImport": ("", "", "importedSink", "ImportSpecifier", None),
        "OuterBinding": ("", "const [value, consume] = makePair();", "consume", "BindingElement", None),
        "OuterAlias": ("", "const consume = importedSink;", "consume", "VariableDeclaration", "Identifier"),
        "OuterAmbient": ("", "", "ambientSink", "FunctionDeclaration", None),
        "OuterReact": ("", "const [value, consume] = useState([]);", "consume", "BindingElement", None),
    }
    text = "\ufeff// \U0001f680 synthetic\r\nimport { read, sink as importedSink } from './adapter';\r\nimport { useState } from 'react';\r\ndeclare function ambientSink(v: unknown): void;\r\n"
    for name, (params, decl, sink, _, _) in cases.items():
        text += (f"function {name}({params}) {{ {decl}\r\n"
                 f" const invoke = async () => {{ const result = await read();"
                 f" if (result.ready) {{ {sink}(result.ready); }} }};\r\n}}\r\n")
    # Same spelling must not select the unrelated outer declaration.
    text += ("function consume(v: unknown) {}\r\n"
             "function OuterShadow(consume: (v: unknown) => void) {"
             " const invoke = async () => { const result = await read();"
             " if (result.ready) { consume(result.ready); } }; }\r\n"
             "function OuterUnsupported() { const consume = (v: unknown) => {};"
             " const invoke = async () => { const result = await read();"
             " if (result.ready) { consume?.(result.ready); } }; }\r\n")
    target = tmp_path_factory.mktemp("sink") / "sample.tsx"
    target.write_bytes(text.encode())
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(target)],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    raw = json.loads(run.stdout)
    normalized = atlas_engine._normalize_polyglot_symbols(raw, text, "typescript")
    return text, raw, {row["name"]: row for row in normalized}, cases


@pytest.mark.parametrize("name", ["OuterFunction", "OuterArrow", "OuterParameter", "OuterImport",
    "OuterBinding", "OuterAlias", "OuterAmbient", "OuterReact", "OuterShadow"])
def test_real_parser_transports_exact_declaration_without_runtime_inference(parsed, name):
    text, raw, normalized, cases = parsed
    symbol = normalized[name]
    lane = symbol[LANE]
    assert lane["status"] == "observed", lane
    assert lane["source_hash"] == hashlib.sha256(text.encode()).hexdigest()
    row = lane["records"][0]
    kind, init = cases[name][-2:] if name in cases else ("Parameter", None)
    assert row["syntax_kind"] == "typescript.SyntaxKind." + kind
    assert row["initializer_kind"] == ("typescript.SyntaxKind." + init if init else None)
    spans = row["spans"]
    wire = text.encode()
    binding = wire[spans["sink_binding"]["start"]:spans["sink_binding"]["end"]].decode()
    declaration = wire[spans["declaration"]["start"]:spans["declaration"]["end"]].decode()
    assert binding in declaration
    if kind == "BindingElement":
        assert declaration == binding and "declaration_initializer" not in spans
    if name == "OuterShadow":
        assert declaration == "consume: (v: unknown) => void"
    result = symbol["local_arrow_result_use_evidence"]["records"][0]
    assert len(result["spans"]) == 12 and len(row["spans"]) in {7, 8}
    assert all(spans[k] == result["spans"][k] for k in SINK_DECLARATION_ANCHORS)
    assert lane["runtime_execution"] == "not_established"
    original = next(row for row in raw if row.get("name") == name)
    assert original["import_call_evidence"][LANE]["offset_unit"] == "utf16_code_units"
    schema = json.loads((ROOT / "config/schemas/atlas.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/sink_declaration_evidence"}).validate(lane)


def test_same_coordinate_batch_and_unsupported_grammar(parsed, monkeypatch):
    text, raw, normalized, _ = parsed
    original = atlas_engine._utf16_offsets_to_utf8_byte_offsets
    calls = []
    def counted(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)
    monkeypatch.setattr(atlas_engine, "_utf16_offsets_to_utf8_byte_offsets", counted)
    atlas_engine._normalize_polyglot_symbols(raw, text, "typescript")
    assert len(calls) == 1
    assert normalized["OuterUnsupported"]["local_arrow_result_use_evidence"]["records"] == []
    assert normalized["OuterUnsupported"][LANE]["records"] == []


def authored():
    atlas, texts = result_sample()
    file = atlas["MAIN"]["files"]["caller.ts"]
    symbol = file["symbols"][0]
    result = symbol["local_arrow_result_use_evidence"]
    text = texts["caller.ts"]
    token = "setRows = (value: unknown) => {}"
    start = text.index(token)
    def span(at, end):
        return {"start": len(text[:at].encode()), "end": len(text[:end].encode()),
                "line": text[:at].count("\n") + 1, "end_line": text[:end-1].count("\n") + 1}
    spans = {k: deepcopy(result["records"][0]["spans"][k]) for k in SINK_DECLARATION_ANCHORS}
    spans["declaration"] = span(start, start + len(token))
    at = text.index("(value: unknown) => {}", start)
    spans["declaration_initializer"] = span(at, at + len("(value: unknown) => {}"))
    symbol[LANE] = {**{k: deepcopy(v) for k, v in result.items() if k != "records"},
        "version": SINK_DECLARATION_VERSION, "records": [{"syntax_kind": "typescript.SyntaxKind.VariableDeclaration",
        "initializer_kind": "typescript.SyntaxKind.ArrowFunction", "spans": spans}]}
    return atlas, texts


def view(atlas, *, budget=500):
    focus, statuses = admitted(atlas)
    files = atlas["MAIN"]["files"]
    focus["source_result_relations"] = project_source_result_relations(focus, files, statuses, primary_basis=PRIMARY)
    return project_source_sink_declarations(focus, files, statuses, files["caller.ts"]["symbols"][0],
                                           primary_basis=PRIMARY, budget=budget)


@pytest.mark.parametrize("damage", ["missing", "hash", "ast", "version", "runtime", "duplicate",
    "hidden_bad_row", "boolean", "line", "outside", "initializer", "kind", "alignment", "unknown_field", "incomplete"])
def test_companion_refusals_preserve_existing_result_chain(damage):
    atlas, _ = authored()
    symbol = atlas["MAIN"]["files"]["caller.ts"]["symbols"][0]
    lane = symbol[LANE]; row = lane["records"][0]
    if damage == "missing": symbol.pop(LANE)
    elif damage == "hash": lane["source_hash"] = "0" * 64
    elif damage == "ast": lane["ast_contract_version"] = "old"
    elif damage == "version": lane["version"] = "future"
    elif damage == "runtime": lane["runtime_execution"] = "executed"
    elif damage == "duplicate": lane["records"].append(deepcopy(row))
    elif damage == "hidden_bad_row":
        symbol["local_arrow_result_use_evidence"]["records"].append(deepcopy(symbol["local_arrow_result_use_evidence"]["records"][0]))
        lane["records"].append(deepcopy(row));lane["records"][-1]["spans"] = []
    elif damage == "boolean": row["spans"]["declaration"]["start"] = True
    elif damage == "line": row["spans"]["declaration"]["end_line"] = 9999
    elif damage == "outside": row["spans"]["declaration"] = deepcopy(row["spans"]["sink_callee"])
    elif damage == "initializer": row["spans"]["declaration_initializer"] = deepcopy(row["spans"]["owner"])
    elif damage == "kind": row["syntax_kind"] = "ReactSetter"
    elif damage == "alignment": row["spans"]["sink_binding"] = deepcopy(row["spans"]["sink_callee"])
    elif damage == "unknown_field": lane["react_state"] = True
    elif damage == "incomplete": lane.update(status="incomplete_scan", omitted=1)
    if damage != "hidden_bad_row":
        focus, statuses = admitted(atlas)
        base = project_source_result_relations(focus, atlas["MAIN"]["files"], statuses, primary_basis=PRIMARY)
        assert base["shown"] == 1 and len(base["records"][0]["nodes"]) == 5
    assert view(atlas)["status"] == "unavailable"


def test_binding_relation_and_scan_exhaustion_are_explicit():
    atlas, _ = authored()
    before = deepcopy(atlas)
    result = view(atlas)
    assert result["status"] == "observed" and result["shown"] == 1
    record = result["records"][0]
    assert record["relations"] == [{"kind": "binds_identifier_to_declaration_syntax",
                                   "from": "sink_reference", "to": "sink_declaration"}]
    assert result["callability"] == result["react_state_binding"] == result["implementation"] == "not_established"
    assert result["runtime_execution"] == "not_performed"
    assert view(atlas, budget=1)["reason"] == "sink_declaration_scan_budget_exhausted"
    assert atlas == before


def test_cache_readiness_is_feature_scoped(parsed):
    from tools.tests.workspace_source_fixtures import currentness_file_fixture
    text, raw, _, _ = parsed
    file = currentness_file_fixture(text, raw, relative_path="sample.tsx")
    symbol = next(row for row in file["symbols"] if row["name"] == "OuterFunction")
    assert atlas_engine.file_contract_is_current(file)
    symbol.pop(LANE)
    assert not atlas_engine.file_contract_is_current(file)
    lane = symbol["local_arrow_result_use_evidence"]
    lane["records"] = []
    assert atlas_engine.file_contract_is_current(file)
    lane.update(status="incomplete_scan", omitted=1)
    assert atlas_engine.file_contract_is_current(file)


@pytest.mark.parametrize("partitioned", [False, True])
def test_parser_atlas_sqlite_mcp_and_optional_budget(parsed, tmp_path, monkeypatch, partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    text, _, normalized, _ = parsed
    atlas, texts = result_sample()
    file = atlas["MAIN"]["files"]["caller.ts"]
    file.update(hash=hashlib.sha256(text.encode()).hexdigest(), size=len(text.encode()),
                loc=text.count("\n") + 1, symbols=[deepcopy(normalized["OuterFunction"])])
    texts["caller.ts"] = text
    target = tmp_path / "target";target.mkdir()
    for path, content in texts.items(): (target / path).write_bytes(content.encode())
    atlas["MAIN"]["root_path"] = str(target)
    raw = tmp_path / "analysis" / ".raw"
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
    def query(fmt="json"):
        return server.get_state_flow(file="caller.ts", symbol="OuterFunction", target_root=str(target), format=fmt)
    output = json.loads(query())
    assert len(reads) == 1
    section = output["source_result_relations"]
    assert section["sink_declarations"]["status"] == "observed", section
    detail = section["sink_declarations"]["records"][0]
    assert detail["syntax_kind"] == "typescript.SyntaxKind.FunctionDeclaration"
    assert "sink_declarations" in query("brief")
    base = deepcopy(section);base.pop("sink_declarations")
    native_budget = server.context_budget_profile
    monkeypatch.setattr(server, "context_budget_profile", lambda payload, **kw: {
        "status": "over_budget" if '"sink_declarations": {' in payload and '"sink_reference"' in payload else "pass"})
    limited = json.loads(query())
    limited_base = deepcopy(limited["source_result_relations"]);limited_base.pop("sink_declarations")
    assert limited_base == base
    assert limited["source_result_relations"]["sink_declarations"]["omitted"] == 1
    monkeypatch.setattr(server, "context_budget_profile", lambda payload, **kw: {
        "status": "over_budget" if '"sink_declarations": ' in payload else "pass"})
    headerless = json.loads(query())
    assert headerless["source_result_relations"] == base
    assert "source_result_relations.sink_declarations" in headerless["next_action"]
    for key in ("symbol_context", "local_arrow_import_callees", "source_call_relations"):
        assert headerless.get(key) == output.get(key)
    monkeypatch.setattr(server, "context_budget_profile", native_budget)
    (target / "caller.ts").write_bytes((text + "// drift").encode())
    drifted = json.loads(query())
    assert not drifted["source_result_relations"].get("records")

@pytest.mark.parametrize("damage", ["none", "hash", "binding", "late_bad_row", "offset_map", "parser"])
def test_normalizer_uses_same_text_and_refuses_corrupt_companions(damage):
    atlas, texts = authored()
    text = texts["caller.ts"]
    raw = deepcopy(atlas["MAIN"]["files"]["caller.ts"]["symbols"][0])
    raw["parserKind"] = "typescript_compiler_api"
    raw["import_call_evidence"].update({key: raw.pop(key) for key in
        ("local_arrow_result_use_evidence", LANE)})
    raw["start"] = len(text.encode()[:raw["start"]].decode().encode("utf-16-le")) // 2
    raw["end"] = len(text.encode()[:raw["end"]].decode().encode("utf-16-le")) // 2
    for lane in (raw["import_call_evidence"][LANE], raw["import_call_evidence"]["local_arrow_result_use_evidence"]):
        lane.pop("ast_contract_version")
        lane["offset_unit"] = "utf16_code_units"
        for row in lane["records"]:
            for span in row["spans"].values():
                for key in ("start", "end"):
                    span[key] = len(text.encode()[:span[key]].decode().encode("utf-16-le")) // 2
    lane = raw["import_call_evidence"][LANE]
    if damage == "hash": lane["source_hash"] = "0" * 64
    elif damage == "binding":
        lane["records"][0]["spans"]["sink_binding"] = deepcopy(lane["records"][0]["spans"]["sink_callee"])
    elif damage == "late_bad_row": lane["records"].append({"spans": []})
    elif damage == "parser": raw["parserKind"] = "legacy"
    output = atlas_engine._normalize_sink_declarations(raw, text, {} if damage == "offset_map" else None)
    if damage == "none":
        assert output == atlas["MAIN"]["files"]["caller.ts"]["symbols"][0][LANE]
    else:
        assert output["status"] == "unavailable" and not output["records"]


def test_schema_refuses_a_borrowed_or_untyped_initializer():
    atlas, _ = authored()
    lane = atlas["MAIN"]["files"]["caller.ts"]["symbols"][0][LANE]
    schema = json.loads((ROOT / "config/schemas/atlas.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/sink_declaration_evidence"})
    lane["records"][0]["initializer_kind"] = None
    assert list(validator.iter_errors(lane))
    lane["records"][0]["spans"].pop("declaration_initializer")
    validator.validate(lane)
