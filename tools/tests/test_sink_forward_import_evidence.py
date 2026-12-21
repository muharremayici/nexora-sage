"""Synthetic exact forward named-import declaration evidence and consumers."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess

import jsonschema
import pytest

from tools.core.state_flow import project_source_sink_parameter_uses
from tools.tests.test_sink_parameter_use_evidence import (
    ROOT, LANE, FORWARD_LANE, PRIMARY, engine, atlas_for, qualified,
)

IMPORT_LANE = "local_arrow_sink_forward_import_evidence"
IMPORT_CASES = {
    "Named": ("import { plain } from './writer';", "", "plain", True),
    "Alias": ("import { remote as aliased } from './writer';", "", "aliased", True),
    "SameAlias": ("import { sameAlias as sameAlias } from './writer';", "", "sameAlias", True),
    "Escaped": (r"import { remote as escapedImport } from './wr\u0069ter';", "", "escapedImport", True),
    "Unicode": ("import { remote as işle } from '@scope/pkg';", "", "işle", True),
    "TypeWord": ("import { type as typeWord } from './writer';", "", "typeWord", True),
    "TypeClause": ("import type { remote as typeClause } from './writer';", "", "typeClause", False),
    "TypeSpecifier": ("import { type remote as typeSpecifier } from './writer';", "", "typeSpecifier", False),
    "DefaultClause": ("import defaultForward from './writer';", "", "defaultForward", False),
    "Namespace": ("import * as namespaceForward from './writer';", "", "namespaceForward", False),
    "Shadow": ("import { remote as shadowed } from './writer';", "function shadowed(v) {}", "shadowed", False),
    "Local": ("", "function localForward(v) {}", "localForward", False),
    "Missing": ("", "", "missingForward", False),
    "Duplicate": ("import { a as ambiguousForward } from './a'; import { b as ambiguousForward } from './b';", "", "ambiguousForward", False),
    "QuotedName": ('import { "remote-name" as quotedName } from "./writer";', "", "quotedName", False),
    "UnsupportedParent": ("import * as namespaceMember from './writer';", "", "namespaceMember.remote", False),
}


@pytest.fixture(scope="module")
def import_parsed(tmp_path_factory):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    text = "\ufeff// \u03c0\U0001f680 import witnesses\r\nimport { read } from './adapter';\r\n"
    for name, (prefix, local, callee, _) in IMPORT_CASES.items():
        text += prefix + f"\r\nfunction Outer{name}() {{ {local} function accept(value) {{ return {callee}(value); }}\r\n"
        for owner in ("invoke", "invokeAgain"):
            text += (f"const {owner} = async () => {{ const result = await read();"
                     "if (result.ready) { accept(result.ready); } };\r\n")
        text += "}\r\n"
    text += "throw new Error('Authored source is never executed');\r\n"
    path = tmp_path_factory.mktemp("forward-import") / "sample.tsx"; path.write_bytes(text.encode("utf-8"))
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(path)],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    raw = json.loads(run.stdout); before = deepcopy(raw)
    rows = engine._normalize_polyglot_symbols(raw, text, "typescript")
    assert raw == before
    return text, raw, {row["name"]: row for row in rows}


@pytest.fixture(scope="module")
def import_js_parsed(tmp_path_factory):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    text = ("// \u03c0\U0001f680\nimport { read } from './adapter';\n"
            "import { apply as jsForward } from './writer';\n"
            "function OuterJS() { function accept(value) { jsForward(value); }"
            "const invoke = async () => { const result = await read();"
            "if (result.ready) { accept(result.ready); } }; }\n"
            "throw new Error('Authored source is never executed');\n")
    path = tmp_path_factory.mktemp("forward-import-js") / "sample.js";path.write_bytes(text.encode("utf-8"))
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(path)],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    raw = json.loads(run.stdout);rows = engine._normalize_polyglot_symbols(raw, text, "javascript")
    return text, raw, {row["name"]: row for row in rows}


def import_context(parsed, name="Named", *, javascript=False):
    atlas, texts = atlas_for(parsed, name)
    rel = "caller.js" if javascript else "caller.ts"
    if javascript:
        file = atlas["MAIN"]["files"].pop("caller.ts")
        file.update(workspace_rel=rel, language="javascript")
        atlas["MAIN"]["files"][rel] = file
        texts[rel] = texts.pop("caller.ts")
    focus, statuses = qualified(atlas, name, file=rel)
    selected = atlas["MAIN"]["files"][rel]["symbols"][0]
    parent = focus["source_result_relations"]["sink_declarations"]
    parent["parameter_uses"] = project_source_sink_parameter_uses(
        focus, atlas["MAIN"]["files"], statuses, selected, primary_basis=PRIMARY, budget=500)
    return atlas, texts, focus, statuses, rel


def import_view(atlas, focus, statuses, rel="caller.ts", *, primary=PRIMARY, budget=500):
    from tools.core.state_flow import project_source_forward_imports
    files = atlas["MAIN"]["files"]
    return project_source_forward_imports(focus, files, statuses, files[rel]["symbols"][0],
                                         primary_basis=primary, budget=budget)


@pytest.mark.parametrize("name", list(IMPORT_CASES))
def test_forward_import_parser_transport_and_projection(import_parsed, name):
    from tools.core.source_sink_declaration_contract import SINK_FORWARD_IMPORT_VERSION
    text, raw, rows = import_parsed; symbol = rows["Outer" + name]
    lane = symbol[IMPORT_LANE]
    schema = json.loads((ROOT / "config/schemas/atlas.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator({"$ref": "#/$defs/sink_forward_import_evidence",
                                    "$defs": schema["$defs"]}).validate(lane)
    assert lane["version"] == SINK_FORWARD_IMPORT_VERSION
    assert lane["source_hash"] == hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert lane["offset_unit"] == "utf8_bytes"
    atlas, _, focus, statuses, rel = import_context(import_parsed, name)
    projected = import_view(atlas, focus, statuses, rel)
    parameters = focus["source_result_relations"]["sink_declarations"]["parameter_uses"]
    if name == "UnsupportedParent":
        assert lane["records"] == [] and parameters["status"] == "unavailable"
        assert projected["status"] == "unavailable"
        return
    assert len(lane["records"]) == 2
    if not IMPORT_CASES[name][-1]:
        assert all(row["status"] == "unresolved" for row in lane["records"])
        assert projected["status"] == "unavailable" and projected["unresolved_count"] == 2
        assert parameters["records"]
        return
    assert all(row["status"] == "observed" for row in lane["records"])
    assert projected["shown"] == projected["record_count"] == 2
    assert projected["foreign_target_resolution"] == "not_performed"
    assert projected["module_existence"] == "not_established"
    assert {row["parameter_relation"]["record_index"] for row in projected["records"]} == {0, 1}
    selected_start = symbol["start"]
    for row in lane["records"]:
        spans = row["spans"]
        assert spans["import_statement"]["end"] < selected_start
        token = text.encode("utf-8")[spans["module_specifier"]["start"]:spans["module_specifier"]["end"]].decode("utf-8")
        assert token[0] in "'\"" and token[-1] == token[0]
        if name == "Escaped":
            assert "\\u0069" in token and row["module_source"] == "./writer"
    # Same-file target outcomes answer another question and are never promoted.
    assert all(row["status"] == "unresolved" for row in symbol[FORWARD_LANE]["records"])
    raw_lane = next(row for row in raw if row["name"] == "Outer" + name)["import_call_evidence"][IMPORT_LANE]
    assert raw_lane["records"][0]["spans"]["module_specifier"]["start"] != lane["records"][0]["spans"]["module_specifier"]["start"]


def test_forward_import_uses_one_coordinate_batch(import_parsed, monkeypatch):
    text, raw, rows = import_parsed; calls = []; native = engine._utf16_offsets_to_utf8_byte_offsets
    def counted(content, offsets):
        offsets = list(offsets);calls.append(offsets);return native(content, offsets)
    monkeypatch.setattr(engine, "_utf16_offsets_to_utf8_byte_offsets", counted)
    before = deepcopy(raw)
    normalized = engine._normalize_polyglot_symbols(raw, text, "typescript")
    assert len(calls) == 1 and raw == before
    assert next(row for row in normalized if row["name"] == "OuterNamed") == rows["OuterNamed"]


@pytest.mark.parametrize("damage", ["version", "hash", "unit", "ast", "duplicate", "missing", "extra",
    "bool_span", "parent_span", "import_outside_file", "binding_outside_specifier",
    "module_overlaps_specifier", "wrong_kind", "empty_module", "bad_alias", "bad_unresolved"])
def test_forward_import_guard_refusals_preserve_parent(import_parsed, damage):
    atlas, _, focus, statuses, rel = import_context(import_parsed)
    selected = atlas["MAIN"]["files"][rel]["symbols"][0];lane = selected[IMPORT_LANE]
    before = deepcopy(focus["source_result_relations"])
    row = lane["records"][0];spans = row["spans"]
    if damage == "version": lane["version"] = "old"
    elif damage == "hash": lane["source_hash"] = "0" * 64
    elif damage == "unit": lane["offset_unit"] = "utf16_code_units"
    elif damage == "ast": lane["ast_contract_version"] = "old"
    elif damage == "duplicate": lane["records"][1] = deepcopy(row)
    elif damage == "missing": lane["records"].pop()
    elif damage == "extra": lane["records"].append(deepcopy(row))
    elif damage == "bool_span": spans["import_binding"]["start"] = True
    elif damage == "parent_span": spans["forward_call"]["start"] += 1
    elif damage == "import_outside_file": spans["import_statement"]["end"] = len(import_parsed[0].encode("utf-8")) + 1
    elif damage == "binding_outside_specifier": spans["import_binding"] = deepcopy(spans["forward_callee"])
    elif damage == "module_overlaps_specifier": spans["module_specifier"] = deepcopy(spans["import_specifier"])
    elif damage == "wrong_kind": row["syntax_kind"] = "typescript.SyntaxKind.ImportClause"
    elif damage == "empty_module": row["module_source"] = ""
    elif damage == "bad_alias": row["aliased"] = 1
    elif damage == "bad_unresolved": row.update(status="unresolved", reason="invented")
    result = import_view(atlas, focus, statuses, rel)
    assert result["status"] == "unavailable" and result["records"] == []
    assert focus["source_result_relations"] == before


@pytest.mark.parametrize("damage", ["primary", "drift", "parent_missing", "wrong_basis_ref",
    "index", "bool_index", "nested_bool_index", "swapped_parent", "duplicate_parent",
    "upstream_bool_pointer", "budget", "selected_symbol"])
def test_forward_import_requires_current_exact_parent(import_parsed, damage):
    atlas, _, focus, statuses, rel = import_context(import_parsed)
    parent = focus["source_result_relations"]["sink_declarations"]["parameter_uses"]
    primary, budget = PRIMARY, 500
    if damage == "primary": primary = {}
    elif damage == "drift": statuses["MAIN::" + rel]["drift_check_status"] = "changed"
    elif damage == "parent_missing": parent["records"] = []
    elif damage == "wrong_basis_ref": parent["basis_ref"] = "other"
    elif damage == "index": parent["records"][0]["record_index"] = 42
    elif damage == "bool_index": parent["records"][1]["record_index"] = True
    elif damage == "nested_bool_index": parent["records"][1]["sink_declaration_relation"]["record_index"] = True
    elif damage == "swapped_parent": parent["records"][0]["record_index"] = 1;parent["records"][1]["record_index"] = 0
    elif damage == "duplicate_parent": parent["records"].append(deepcopy(parent["records"][0]))
    elif damage == "upstream_bool_pointer":
        focus["source_result_relations"]["sink_declarations"]["records"][1]["source_result_relation"]["record_index"] = True
    elif damage == "budget": budget = 1
    elif damage == "selected_symbol": focus["target"]["symbol"] = "Other"
    result = import_view(atlas, focus, statuses, rel, primary=primary, budget=budget)
    assert result["shown"] < 2, result
    assert result["status"] in {"unavailable", "partial"}, result


@pytest.mark.parametrize("name", ["Named", "DefaultClause", "Local", "UnsupportedParent"])
def test_forward_import_cache_preserves_completed_outcomes(import_parsed, name):
    atlas, _ = atlas_for(import_parsed, name, currentness=True);file = atlas["MAIN"]["files"]["caller.ts"]
    assert engine.file_contract_is_current(file)
    symbol = next(row for row in file["symbols"] if row["name"] == "Outer" + name)
    symbol.pop(IMPORT_LANE)
    assert engine.file_contract_is_current(file) is (name == "UnsupportedParent")


@pytest.mark.parametrize("damage", ["version", "hash", "duplicate", "missing", "span", "lookup_unavailable"])
def test_forward_import_normalizer_failure_preserves_existing_lanes(import_parsed, damage):
    text, raw, rows = import_parsed
    changed = deepcopy(next(row for row in raw if row["name"] == "OuterNamed"))
    lane = changed["import_call_evidence"][IMPORT_LANE]
    if damage == "version": lane["version"] = "old"
    elif damage == "hash": lane["source_hash"] = "0" * 64
    elif damage == "duplicate": lane["records"][1] = deepcopy(lane["records"][0])
    elif damage == "missing": lane["records"].pop()
    elif damage == "span": lane["records"][0]["spans"]["import_binding"]["start"] = True
    elif damage == "lookup_unavailable":
        lane["status"] = "unavailable";lane["records"][0]["status"] = "unavailable"
    normalized = engine._normalize_polyglot_symbol(changed, text, "typescript")
    assert normalized[IMPORT_LANE]["status"] == "unavailable"
    for key in ("local_arrow_result_use_evidence", "local_arrow_sink_declaration_evidence", LANE, FORWARD_LANE):
        assert normalized[key] == rows["OuterNamed"][key]


def test_forward_import_javascript_has_same_binding_contract(import_js_parsed):
    atlas, _, focus, statuses, rel = import_context(import_js_parsed, "JS", javascript=True)
    view = import_view(atlas, focus, statuses, rel)
    assert view["status"] == "observed" and view["shown"] == 1
    assert view["records"][0]["module_source"] == "./writer"
    assert view["records"][0]["local_name"] == "jsForward"


@pytest.mark.parametrize("partitioned", [False, True])
@pytest.mark.parametrize("dense", [False, True])
def test_forward_import_sqlite_mcp_and_budget(import_js_parsed, tmp_path, monkeypatch, partitioned, dense):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    from tools.tests.test_agent_artifact_query_contract import _assert_focused_wire_meter, _focused_brief_item
    atlas, texts, _, _, rel = import_context(import_js_parsed, "JS", javascript=True)
    selected = atlas["MAIN"]["files"][rel]["symbols"][0]
    if not dense:
        retained = {"import_call_evidence", "local_arrow_import_call_evidence",
                    "local_arrow_result_use_evidence", "local_arrow_sink_declaration_evidence",
                    LANE, FORWARD_LANE, IMPORT_LANE}
        for key in list(selected):
            if key.endswith("_evidence") and key not in retained: selected.pop(key)
    target = tmp_path / "target";target.mkdir()
    for path, text in texts.items(): (target / path).write_bytes(text.encode("utf-8"))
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
    def counted(*args, **kwargs):
        result = native_read(*args, **kwargs);reads.append(result.identity);return result
    monkeypatch.setattr(server, "_atlas_read", counted)
    def query(fmt):
        reads.clear()
        wire = server.get_state_flow(file=rel, symbol="OuterJS", target_root=str(target), format=fmt, max_items=1)
        assert len(reads) == 1
        if fmt == "brief":
            assert _assert_focused_wire_meter(wire)["status"] == "pass"
            return _focused_brief_item(wire), wire
        assert server.context_budget_profile(wire, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
        return json.loads(wire), wire
    def detail(packet):
        return packet.get("source_result_relations", {}).get("sink_declarations", {}).get("parameter_uses", {}).get("import_bindings", {})
    output, _ = query("machine");shown = detail(output)
    if not dense:
        assert shown.get("shown") == 1, shown
        assert shown["records"][0]["module_source"] == "./writer"
        assert shown["foreign_target_resolution"] == "not_performed"
    elif shown.get("records"):
        assert shown["records"][0]["module_source"] == "./writer"
    # Existing optional records/header yield first; a dense omission is never no-impact.
    brief, _ = query("brief")
    assert brief is not None
    if detail(brief).get("records"):
        assert detail(brief)["records"] == shown["records"]
    native_budget = server.context_budget_profile
    def force_records(payload, **kw):
        result = native_budget(payload, **kw)
        return {**result, "status": "over_budget"} if '"import_bindings"' in payload and '"import_specifier"' in payload else result
    monkeypatch.setattr(server, "context_budget_profile", force_records)
    limited, _ = query("machine")
    omitted = detail(limited)
    if shown.get("records"):
        assert omitted.get("omitted") == shown["record_count"] and not omitted.get("records")
    monkeypatch.setattr(server, "context_budget_profile", native_budget)
    (target / rel).write_bytes(b"// changed\n")
    drift, _ = query("machine")
    assert not detail(drift).get("records")

@pytest.mark.parametrize("form", ["arrow", "expression"])
def test_forward_import_const_sink_forms(tmp_path, form):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    sink = ("const accept = (value) => { remote(value); };" if form == "arrow"
            else "const accept = function(value) { return remote(value); };")
    text = ("// \u03c0\U0001f680\nimport { read } from './adapter';\n"
            "import { apply as remote } from './writer';\nfunction OuterForms() { " + sink +
            "const invoke = async () => { const result = await read();"
            "if (result.ready) { accept(result.ready); } }; }\n")
    path = tmp_path / "forms.ts";path.write_bytes(text.encode("utf-8"))
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(path)],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    raw = json.loads(run.stdout);rows = engine._normalize_polyglot_symbols(raw, text, "typescript")
    parsed = text, raw, {row["name"]: row for row in rows}
    assert len(parsed[2]["OuterForms"][IMPORT_LANE]["records"][0]["spans"]) == 22
    atlas, _, focus, statuses, rel = import_context(parsed, "Forms")
    result = import_view(atlas, focus, statuses, rel)
    assert result["status"] == "observed" and result["shown"] == 1
    assert result["records"][0]["local_name"] == "remote"

