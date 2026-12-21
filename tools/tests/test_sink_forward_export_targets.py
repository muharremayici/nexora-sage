"""Exact named import to indexed exported declaration; source-only evidence."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess

import pytest

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.atlas_typescript_inputs import capture_auxiliary_inputs, auxiliary_context_identity
from tools.core.polyglot_imports import extract_typescript_import_evidence
from tools.core.state_flow import (
    project_state_flow_focus, project_source_result_relations, project_source_sink_declarations,
    project_source_sink_parameter_uses, project_source_forward_imports,
    _forward_import_record_identity, prepare_source_forward_export_targets,
    project_source_forward_export_targets, _focus_import_candidates, _focus_import_reference_candidates,
)
from tools.engines.generate_atlas import _normalize_polyglot_symbols
from tools.tests.test_source_result_relation_projection import PRIMARY

ROOT = Path(__file__).resolve().parents[2]
IMPORT_PATH = "source_result_relations.sink_declarations.parameter_uses.import_bindings"


def import_parent(focus):
    return focus["source_result_relations"]["sink_declarations"]["parameter_uses"]["import_bindings"]


def _parse_export_sample(tmp_path_factory, suffix, *, single_chain=False):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    directory = tmp_path_factory.mktemp("forward-exports")
    texts = {
        "caller." + suffix: (
            "// π🚀 exact source\r\nimport { read } from './reader';\r\n"
            "import { write as first, write as second } from './wr\\u0069ter';\r\n"
            "export function Outer() { function accept(v) { return first(v); }"
            "function acceptAgain(v) { return second(v); }"
            "const invoke = async () => { const result=await read(); if(result.ready){accept(result.ready);} };"
            "const again = async () => { const result=await read(); if(result.ready){acceptAgain(result.ready);} }; }\r\n"),
        "reader." + suffix: "export function read(){ return {ready: true}; }\n",
        "writer." + suffix: "// Ω\nexport function write(value) { return value; }\n",
        "tsconfig.json": '{"compilerOptions":{}}\n',
    }
    if single_chain:
        texts["caller." + suffix] = (
            "// π🚀 exact source\r\nimport { read } from './reader';\r\n"
            "import { write as first } from './wr\\u0069ter';\r\n"
            "export function Outer() { function accept(v) { return first(v); }"
            "const invoke = async () => { const result=await read();"
            "if(result.ready){accept(result.ready);} }; }\r\n")
    for rel, text in texts.items():
        (directory / rel).write_bytes(text.encode("utf-8"))
    walk = [(str(directory / rel), rel, suffix if rel.endswith(suffix) else "json") for rel in texts]
    auxiliary = capture_auxiliary_inputs(directory, walk)
    context = auxiliary_context_identity(auxiliary)
    assert context
    files, raw_by_file = {}, {}
    from tools.core.path_engine import resolve_project_import
    for rel, text in texts.items():
        if rel.endswith(".json"):
            continue
        run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(directory / rel)],
                             cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert run.returncode == 0, run.stderr
        raw = json.loads(run.stdout); raw_by_file[rel] = raw
        imports = extract_typescript_import_evidence(raw)
        files[rel] = {
            "hash": hashlib.sha256(text.encode()).hexdigest(), "size": len(text.encode()),
            "loc": text.count("\n") + 1, "language": "typescript" if suffix == "ts" else "javascript",
            "workspace_rel": rel, "repo_relative_path": rel, "atlas_rel_path": rel,
            "project_key": "MAIN", "target_ref": "MAIN::" + rel,
            "ast_contract_version": AST_CONTRACT_VERSION, "auxiliary_input_identity": context,
            "parser_evidence": {"status": "observed", "parser_kind": "typescript_compiler_api",
                                "reported_by_adapter": True},
            "symbols": _normalize_polyglot_symbols(raw, text, "typescript" if suffix == "ts" else "javascript"),
            "import_records": [
                {**entry, "raw_source": entry["source"],
                 "source": resolve_project_import(entry["source"], str(directory), str(directory), str(directory))}
                for entry in imports["records"]],
        }
    # Keep only the already supported lanes in this minimal optional-view fixture.
    needed = {"import_call_evidence", "local_arrow_import_call_evidence", "local_arrow_result_use_evidence",
              "local_arrow_sink_declaration_evidence", "local_arrow_sink_parameter_use_evidence",
              "local_arrow_sink_forward_target_evidence", "local_arrow_sink_forward_import_evidence"}
    for record in files.values():
        for symbol in record["symbols"]:
            for key in list(symbol):
                if key.endswith("_evidence") and key not in needed:
                    symbol.pop(key)
    atlas = {"MAIN": {"root_path": str(directory), "files": files, "typescript_auxiliary_inputs": auxiliary}}
    return atlas, texts, suffix, raw_by_file


@pytest.fixture(scope="module", params=["ts", "js"])
def sample(tmp_path_factory, request):
    return _parse_export_sample(tmp_path_factory, request.param)


@pytest.fixture(scope="module", params=["ts", "js"])
def positive_sample(tmp_path_factory, request):
    return _parse_export_sample(tmp_path_factory, request.param, single_chain=True)


def context(sample):
    atlas = deepcopy(sample[0]); suffix = sample[2]
    files = atlas["MAIN"]["files"]; caller = "caller." + suffix
    deferred = {}
    focus = project_state_flow_focus(atlas, project="MAIN", file=caller, symbol="Outer",
                                    max_items=3, scan_limit=2000, _deferred_result_use=deferred)
    # Materialize the canonical existing parent chain through its owners.
    from tools.core.state_flow import _focus_local_arrow_result_uses
    focus["source_binding"] = "snapshot_and_live_match"
    statuses = {f"MAIN::{rel}": {"resolved_node": f"MAIN::{rel}", "target_file": rel,
        "source_snapshot_hash": info["hash"], "source_snapshot_status": "ok", "drift_check_status": "match",
        "inside_root": True, "exists": True, "indexed": True} for rel, info in files.items()}
    row = deferred["symbol"]; record = deferred["record"]
    focus["symbol_context"]["local_arrow_result_uses"] = _focus_local_arrow_result_uses(
        record, row, 3, 2000, focus["symbol_context"]["local_arrow_import_calls"],
        focus.get("local_arrow_import_callees", {}))
    focus["symbol_context"]["local_arrow_result_uses"]["source_binding"] = "snapshot_and_live_match"
    result = project_source_result_relations(focus, files, statuses, primary_basis=PRIMARY)
    focus["source_result_relations"] = result
    result["sink_declarations"] = project_source_sink_declarations(
        focus, files, statuses, row, primary_basis=PRIMARY, budget=2000)
    declarations = result["sink_declarations"]
    declarations["parameter_uses"] = project_source_sink_parameter_uses(
        focus, files, statuses, row, primary_basis=PRIMARY, budget=2000)
    imports = project_source_forward_imports(focus, files, statuses, row, primary_basis=PRIMARY, budget=2000)
    declarations["parameter_uses"]["import_bindings"] = imports
    identities = {r["record_index"]: _forward_import_record_identity(r) for r in imports["records"]}
    return atlas, focus, statuses, deferred, identities


def prepare(ctx, *, limit=3, budget=2000):
    atlas, focus, statuses, deferred, identities = ctx
    return prepare_source_forward_export_targets(focus, atlas["MAIN"]["files"], statuses,
        deferred["symbol"], primary_basis=PRIMARY, file_index=deferred["file_index"],
        auxiliary_inputs=deferred["auxiliary_inputs"], canonical_records=identities,
        limit=limit, budget=budget)


def finish(ctx, prepared, *, primary=None):
    atlas, focus, statuses, _, _ = ctx
    return project_source_forward_export_targets(prepared, focus, atlas["MAIN"]["files"], statuses,
        primary_basis=PRIMARY, primary_matches=primary if primary is not None
        else {ref: True for ref in statuses})


def test_exact_two_aliases_keep_occurrences_and_endpoint_bases(sample):
    ctx = context(sample); parent = import_parent(ctx[1])
    assert len(parent["records"]) == 2, parent
    before = deepcopy(parent)
    plan = prepare(ctx); result = finish(ctx, plan)
    assert result["shown"] == 2, result
    assert import_parent(ctx[1]) == before
    assert len(plan["target_index"]) == 1
    assert result["runtime_execution"] == "not_performed"
    assert result["implementation_body_presence"] == "not_established"
    assert [r["record_index"] for r in result["records"]] == [0, 1]
    assert len({r["import_relation"]["record_index"] for r in result["records"]}) == 2
    for row in result["records"]:
        nodes = {n["id"]: n for n in row["nodes"]}
        assert nodes["import_binding"]["basis"]["target_ref"].endswith("caller." + sample[2])
        assert nodes["exported_callable"]["basis"]["target_ref"].endswith("writer." + sample[2])
        assert row["relations"][0]["kind"] == "indexed_import_export_association"
        assert row["binding"]["module_source"] == "./writer"
    # The exact lane admits decoded escaped modules independently of Audit's narrower occurrences.
    assert sample[3]["caller." + sample[2]][-1]["name"] == "__file_meta__"
    json.dumps(result)  # No private file/symbol/index objects leak into the view.


@pytest.mark.parametrize("damage", ["bool_index", "float_index", "span", "swapped", "duplicate", "canonical_bool_key"])
def test_retained_parent_damage_never_resolves(sample, damage):
    ctx = context(sample); rows = import_parent(ctx[1])["records"]
    if damage == "bool_index":
        rows[0]["record_index"] = False
    elif damage == "float_index":
        rows[0]["record_index"] = 0.0
    elif damage == "span":
        rows[0]["nodes"][0]["span"]["start"] += 1
    elif damage == "swapped":
        rows[0]["record_index"], rows[1]["record_index"] = rows[1]["record_index"], rows[0]["record_index"]
    elif damage == "duplicate":
        rows.append(deepcopy(rows[0]))
    else:
        ctx[-1][False] = ctx[-1].pop(0)
    result = finish(ctx, prepare(ctx))
    assert not result["records"]
    assert result["reason"] in {"forward_export_parent_identity_invalid", "forward_export_parent_unavailable"}


@pytest.mark.parametrize("damage", ["missing_context", "target_context", "ambiguous_module", "missing_module",
                                    "ambiguous_export", "reexport", "not_exported", "missing_span",
                                    "same_file", "default_slot"])
def test_lookup_refusals_preserve_local_parent(sample, damage):
    ctx = context(sample); atlas, focus, _, deferred, _ = ctx
    files = atlas["MAIN"]["files"]; suffix = sample[2]; caller=files["caller." + suffix]; writer=files["writer." + suffix]
    parent = deepcopy(import_parent(focus))
    if damage == "missing_context":
        deferred["auxiliary_inputs"] = None
    elif damage == "target_context":
        writer["auxiliary_input_identity"] = "b" * 64
    elif damage == "ambiguous_module":
        deferred["file_index"]["writer." + suffix].append(deepcopy(deferred["file_index"]["writer." + suffix][0]))
    elif damage == "missing_module":
        caller["import_records"] = [r for r in caller["import_records"] if r["raw_source"] != "./writer"]
    elif damage == "ambiguous_export":
        writer["symbols"].append(deepcopy(writer["symbols"][0]))
    elif damage == "reexport":
        writer["symbols"][0]["type"] = "ReExportedSymbol"
    elif damage == "not_exported":
        writer["symbols"][0]["exported"] = False
    elif damage == "missing_span":
        writer["symbols"][0].pop("start")
    elif damage == "same_file":
        reference=deferred["file_index"]["writer." + suffix][0]
        reference.update(deferred["file_index"]["caller." + suffix][0])
        caller["symbols"].append(deepcopy(writer["symbols"][0]))
    else:
        # A named specifier may refer to default; use its canonical parent identity as the admission input.
        for row in import_parent(focus)["records"]:
            row["imported_name"]="default"
        ctx[-1].update({r["record_index"]:_forward_import_record_identity(r) for r in import_parent(focus)["records"]})
        for row in caller["import_records"]:
            if row["raw_source"]=="./writer": row["name"]="default"
        writer["symbols"][0].update(name="Default", export_kind="default")
    result=finish(ctx,prepare(ctx))
    assert not result["records"], result
    assert import_parent(focus)==parent or damage=="default_slot"


@pytest.mark.parametrize("damage", ["target_drift", "caller_drift", "primary_caller", "primary_target",
                                    "removed_parent", "changed_target_span", "other_project", "invalid_primary"])
def test_endpoint_or_post_lookup_damage_withholds_edges(sample, damage):
    ctx=context(sample); plan=prepare(ctx); primary={ref:True for ref in ctx[2]}
    assert plan["entries"]
    suffix=sample[2]; writer_ref="MAIN::writer."+suffix; caller_ref="MAIN::caller."+suffix
    if damage=="target_drift":
        ctx[2][writer_ref]["drift_check_status"]="changed"
    elif damage=="caller_drift":
        ctx[2][caller_ref]["drift_check_status"]="changed"
    elif damage.startswith("primary"):
        primary[caller_ref if damage=="primary_caller" else writer_ref]=False
    elif damage=="removed_parent":
        import_parent(ctx[1])["records"].clear()
    elif damage=="changed_target_span":
        for row in plan["entries"]:row["target"]["callable_span"]["start"]+=1
    elif damage=="other_project":
        for row in plan["entries"]:row["target"]["atlas_ref"]="OTHER::writer."+suffix
    else:
        from tools.core.state_flow import project_source_forward_export_targets
        result=project_source_forward_export_targets(plan,ctx[1],ctx[0]["MAIN"]["files"],ctx[2],
                    primary_basis=None,primary_matches=primary)
        assert not result["records"];return
    assert not finish(ctx,plan,primary=primary)["records"]


def test_limits_and_old_module_wrapper_stay_bounded(sample):
    ctx=context(sample)
    plan=prepare(ctx,limit=1);result=finish(ctx,plan)
    assert result["shown"]==1 and result["omitted"]==1
    assert not finish(ctx,prepare(ctx,budget=0))["records"]
    record,row=ctx[3]["record"],ctx[3]["symbol"]
    original=_focus_import_candidates(record,row,ctx[3]["file_index"],3,1000)
    shared=_focus_import_reference_candidates(record,row["dependency_imports"],ctx[3]["file_index"],3,1000)
    assert original==shared
    old_by_name={row["localName"]:row for row in original["items"]}
    assert old_by_name["first"]["reason"]=="module_import_not_recorded"
    assert old_by_name["read"]["reason"]=="stored_module_resolution_only"


def _native_export_query(sample, tmp_path, monkeypatch, partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    atlas=deepcopy(sample[0]);target=tmp_path/"target";target.mkdir()
    for rel,text in sample[1].items():(target/rel).write_bytes(text.encode())
    atlas["MAIN"]["root_path"]=str(target)
    raw=tmp_path/"analysis"/".raw";store=ArtifactStore(raw_dir=raw)
    store.use_sqlite,store.backend=True,"hybrid_sqlite";store._ensure_schema()
    if partitioned:store.state_payload_inline_limit_bytes,store.state_payload_part_size_bytes=128,64
    store._save_payload_to_state_table("atlas",atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw/"codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda _:raw)
    monkeypatch.setattr(server,"_analysis_root_display",lambda _:str(target))
    native_read=server._atlas_read;reads=[]
    def counted(*args,**kwargs):
        value=native_read(*args,**kwargs);reads.append(value.identity);return value
    monkeypatch.setattr(server,"_atlas_read",counted)
    native_status=server._target_path_status;calls=[]
    def statuses(*args,**kwargs):
        calls.append(args[1]);return native_status(*args,**kwargs)
    monkeypatch.setattr(server,"_target_path_status",statuses)
    def diagnostic_summary(wire, fmt, packet=None, *, observation="parsed"):
        # Supplied metadata only; no source text or second native query.
        paths = (
            ("source_result_relations",),
            ("source_result_relations", "sink_declarations"),
            ("source_result_relations", "sink_declarations", "parameter_uses"),
            ("source_result_relations", "sink_declarations", "parameter_uses", "import_bindings"),
            ("source_result_relations", "sink_declarations", "parameter_uses", "import_bindings", "export_targets"),
        )
        def scalar(value, maximum=256):
            if isinstance(value, str) and len(value.encode("utf-8")) > maximum:
                return {"withheld": "diagnostic_scalar_cap", "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}
            return value if value is None or type(value) in (str, bool, int) else None
        observed = isinstance(packet, dict) and observation == "parsed"
        views = [] if observed else None
        if observed:
            for path in paths:
                node = packet
                for key in path:
                    node = node.get(key) if isinstance(node, dict) else None
                if not isinstance(node, dict):
                    views.append({"path": ".".join(path), "present": False})
                    continue
                views.append({"path": ".".join(path), "present": True,
                    **{key: scalar(node.get(key)) for key in ("status", "reason", "record_count", "shown", "omitted", "visited_records")},
                    "records": len(node["records"]) if isinstance(node.get("records"), list) else None,
                    "withheld_reasons": {key: count for key, count in node.get("withheld_reasons", {}).items()
                        if isinstance(key, str) and len(key) <= 128 and type(count) is int}
                        if isinstance(node.get("withheld_reasons"), dict) else None})
        captured = wire.encode("utf-8")
        base = {"format": fmt, "wire_sha256": hashlib.sha256(captured).hexdigest(),
            "wire_utf8_bytes": len(captured),
            "observation": observation if observed or observation == "awaiting_parse" else "parsed_non_object",
            "primary_reads": len(reads), "target_status_calls": len(calls)}
        root = ({key: scalar(packet.get(key), 512 if key == "next_action" else 256)
                 for key in ("status", "reason", "source_binding", "visited_records", "next_action")} if observed else None)
        if not observed:
            task = {}; in_task = False
            for line in wire.splitlines():
                if line == "task:": in_task = True; continue
                if line and not line.startswith(" "): in_task = False
                if in_task and line.startswith("  ") and ":" in line:
                    key, value = line.strip().split(":", 1)
                    if key in {"status", "reason", "context_omitted", "source_binding", "absence_claim"}:
                        try: task[key] = scalar(json.loads(value.strip()))
                        except ValueError: task[key] = "unparsed_scalar"
            base["wire_task"] = task
        encoded = json.dumps({**base, "root": root, "views": views}, sort_keys=True, ensure_ascii=True)
        if len(encoded.encode("utf-8")) > 4096:
            encoded = json.dumps({**base, "view_metadata": "withheld_diagnostic_cap"},
                                 sort_keys=True, ensure_ascii=True)
        print("[forward-export-diagnostic] " + encoded, file=__import__("sys").stderr, flush=True)

    def query(fmt="brief", *, depth=2):
        reads.clear();calls.clear()
        wire=server.get_state_flow(file="caller."+sample[2],symbol="Outer",target_root=str(target),
                                   format=fmt,max_items=1,source_depth=depth)
        packet = json.loads(wire) if fmt != "brief" else None
        diagnostic_summary(wire, fmt, packet, observation="parsed" if fmt != "brief" else "awaiting_parse")
        assert len(reads)==1
        if fmt=="brief":
            from tools.tests.test_agent_artifact_query_contract import _assert_focused_wire_meter, _focused_brief_item
            packet = _focused_brief_item(wire)
            diagnostic_summary(wire, fmt, packet)
            assert _assert_focused_wire_meter(wire)["status"]=="pass"
            assert isinstance(packet, dict), "Native focused fixture has no item; see preserved forward-export diagnostic."
        return packet,wire
    return query, atlas, raw, target, calls


def _export_records(view):
    from tools.core.source_relation_projection import expand_relation_source_bases
    result = []
    for row in view.get("records", []):
        expanded = expand_relation_source_bases(row)
        assert expanded is not None, "Invalid source-basis transport"
        result.append(expanded)
    return result


def _assert_native_export(view, atlas, suffix):
    assert view.get("shown") == 1, view
    records = _export_records(view)
    assert len(records) == 1
    nodes = {row["id"]: row for row in records[0]["nodes"]}
    for node, relative in [("import_binding", "caller." + suffix), ("exported_callable", "writer." + suffix)]:
        assert nodes[node]["basis"] == {
            "target_ref": "MAIN::" + relative,
            "source_hash": atlas["MAIN"]["files"][relative]["hash"],
            "ast_contract_version": AST_CONTRACT_VERSION,
        }
    assert records[0]["runtime_execution"] == "not_performed"
    assert view["whole_graph_completeness"] == "not_established"
    assert view["mutation_authority"] == "none"
    return records


@pytest.mark.parametrize("partitioned", [False, True])
def test_real_sqlite_mcp_first_read_reuse_and_omission(positive_sample, tmp_path, monkeypatch, partitioned):
    from tools.mcp import server
    query, atlas, raw, target, calls = _native_export_query(positive_sample, tmp_path, monkeypatch, partitioned)
    suffix = positive_sample[2]
    packet, wire = query()
    parent = import_parent(packet)
    view = parent.get("export_targets", {})
    records = _assert_native_export(view, atlas, suffix)
    assert calls.count("MAIN::writer." + suffix) == 1

    # Default machine transport remains bounded; omission is not positive edge credit.
    machine, machine_wire = query("machine", depth=1)
    assert server.context_budget_profile(machine_wire, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
    machine_view = import_parent(machine).get("export_targets", {})
    if machine_view.get("records"):
        assert _assert_native_export(machine_view, atlas, suffix) == records
    else:
        assert machine_view.get("reason") == "focus_forward_export_budget_exhausted", machine_view
        assert machine_view.get("omitted", 0) >= 1

    # A corrupt compatibility shadow cannot impersonate the selected SQLite primary.
    (raw / "atlas.json").write_text("{broken shadow", encoding="utf-8")
    shadow, _ = query()
    assert _assert_native_export(import_parent(shadow)["export_targets"], atlas, suffix) == records
    original_budget = server.context_budget_profile

    def force_parent(payload, **kw):
        value = original_budget(payload, **kw)
        return {**value, "status": "over_budget"} if '"import_bindings"' in payload and '"import_specifier"' in payload else value

    monkeypatch.setattr(server, "context_budget_profile", force_parent)
    no_parent, _ = query()
    from tools.core.state_flow import _forward_import_parent_view
    assert not _forward_import_parent_view(no_parent).get("records")
    assert calls.count("MAIN::writer." + suffix) == 0
    monkeypatch.setattr(server, "context_budget_profile", original_budget)

    def force_export(payload, **kw):
        value = original_budget(payload, **kw)
        return {**value, "status": "over_budget"} if '"export_targets"' in payload and '"exported_callable"' in payload else value

    monkeypatch.setattr(server, "context_budget_profile", force_export)
    limited, _ = query()
    assert _export_records(import_parent(limited)) == _export_records(parent)
    assert not import_parent(limited).get("export_targets", {}).get("records")
    monkeypatch.setattr(server, "context_budget_profile", original_budget)
    (target / ("writer." + suffix)).write_bytes(b"// target drift\n")
    drift, _ = query()
    assert _export_records(import_parent(drift)) == _export_records(parent)
    assert not import_parent(drift).get("export_targets", {}).get("records")


@pytest.mark.parametrize("partitioned", [False, True])
def test_real_sqlite_mcp_dense_packet_retention_is_honest(sample, tmp_path, monkeypatch, partitioned):
    from tools.mcp import server
    query, atlas, _, _, _ = _native_export_query(sample, tmp_path, monkeypatch, partitioned)
    packet, wire = query("machine", depth=1)
    assert server.context_budget_profile(wire, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
    parent = import_parent(packet)
    assert parent.get("records"), "A missing parent is not an export-retention result"
    view = parent.get("export_targets", {})
    if view.get("records"):
        _assert_native_export(view, atlas, sample[2])
    else:
        assert view.get("status") in {"unavailable", "partial"}
        assert view.get("reason") == "focus_forward_export_budget_exhausted", view
        assert view.get("omitted", 0) >= 1



@pytest.mark.parametrize("held", [False, True])
def test_query_qualification_coalesces_two_candidates_without_overwriting_held_status(sample,monkeypatch,held):
    from tools.mcp import server
    ctx=context(sample);plan=prepare(ctx);writer_ref="MAIN::writer."+sample[2]
    statuses={writer_ref:{"drift_check_status":"changed"}} if held else {}
    calls=[]
    monkeypatch.setattr(server,"_state_flow_jsx_primary_record_matches",lambda *a,**k:True)
    def qualify(_raw,target,_root,_symbol,*,status_cache):
        calls.append(target["atlas_ref"]);status_cache[target["atlas_ref"]]={"drift_check_status":"match"}
    monkeypatch.setattr(server,"_state_flow_endpoint_binding",qualify)
    matches=server._state_flow_forward_export_bindings(Path("."),plan,ctx[1]["target"],ctx[3]["record"],
                                                     statuses,{},"",None)
    assert matches[writer_ref] is True
    assert calls==([] if held else [writer_ref])
    assert statuses[writer_ref]["drift_check_status"]==("changed" if held else "match")



@pytest.mark.parametrize("damage", ["parent_container", "invalid_primary", "caller_context_after_lookup", "missing_live_target"])
def test_additional_boundary_shapes_fail_closed(sample,damage):
    ctx=context(sample)
    if damage=="parent_container":
        ctx[1]["source_result_relations"]["sink_declarations"]=None
        assert not finish(ctx,prepare(ctx))["records"];return
    if damage=="invalid_primary":
        plan=prepare_source_forward_export_targets(ctx[1],ctx[0]["MAIN"]["files"],ctx[2],ctx[3]["symbol"],
            primary_basis=None,file_index=ctx[3]["file_index"],auxiliary_inputs=ctx[3]["auxiliary_inputs"],
            canonical_records=ctx[4],limit=3,budget=2000)
        assert not plan["entries"];return
    plan=prepare(ctx)
    if damage=="caller_context_after_lookup":
        ctx[3]["record"]["auxiliary_input_identity"]="b"*64
    else:
        ctx[2]["MAIN::writer."+sample[2]]["exists"]=False
    assert not finish(ctx,plan)["records"]


def test_repeated_call_sites_do_not_collapse_one_import_occurrence(sample,tmp_path):
    node=shutil.which("node");assert node
    atlas=deepcopy(sample[0]);suffix=sample[2];rel="caller."+suffix
    text=sample[1][rel].replace("acceptAgain(result.ready)","accept(result.ready)")
    path=tmp_path/rel;path.write_bytes(text.encode())
    run=subprocess.run([node,str(ROOT/"tools/engines/ast_sequencer.cjs"),str(path)],
                       cwd=ROOT,capture_output=True,text=True,encoding="utf-8",timeout=30)
    assert run.returncode==0,run.stderr
    atlas["MAIN"]["files"][rel].update(hash=hashlib.sha256(text.encode()).hexdigest(),
        size=len(text.encode()),symbols=_normalize_polyglot_symbols(json.loads(run.stdout),text,
            "typescript" if suffix=="ts" else "javascript"))
    altered=(atlas,{**sample[1],rel:text},suffix,sample[3])
    ctx=context(altered);result=finish(ctx,prepare(ctx))
    assert result["shown"]==2,result
    assert [r["record_index"] for r in result["records"]]==[0,1]
    bindings=[r["nodes"][0]["span"] for r in result["records"]]
    assert bindings[0]==bindings[1]



@pytest.mark.parametrize("budget", [1,5,8])
def test_lookup_budget_never_leaves_a_partial_positive(sample,budget):
    ctx=context(sample);before=deepcopy(import_parent(ctx[1]))
    plan=prepare(ctx,budget=budget)
    assert plan["view"]["visited_records"]<=budget
    assert not plan["entries"]
    assert not finish(ctx,plan)["records"]
    assert import_parent(ctx[1])==before


def test_native_exported_const_arrow_uses_its_canonical_declaration(sample,tmp_path):
    node=shutil.which("node");assert node
    atlas=deepcopy(sample[0]);suffix=sample[2];rel="writer."+suffix
    text="// π🚀 arrow target\\nexport const write = (value) => value;\\n".replace("\\n","\n")
    path=tmp_path/rel;path.write_bytes(text.encode())
    run=subprocess.run([node,str(ROOT/"tools/engines/ast_sequencer.cjs"),str(path)],
                       cwd=ROOT,capture_output=True,text=True,encoding="utf-8",timeout=30)
    assert run.returncode==0,run.stderr
    rows=_normalize_polyglot_symbols(json.loads(run.stdout),text,
                                   "typescript" if suffix=="ts" else "javascript")
    atlas["MAIN"]["files"][rel].update(hash=hashlib.sha256(text.encode()).hexdigest(),
        size=len(text.encode()),loc=text.count("\n")+1,symbols=rows)
    ctx=context((atlas,{**sample[1],rel:text},suffix,sample[3]))
    result=finish(ctx,prepare(ctx))
    assert result["shown"]==2,result
    assert rows[0]["type"]=="Arrow"
    for record in result["records"]:
        target=next(n for n in record["nodes"] if n["id"]=="exported_callable")
        assert target["span"]=={k:rows[0][v] for k,v in
            (("start","start"),("end","end"),("line","line"),("end_line","end_line"))}
        assert result["implementation_body_presence"]=="not_established"
