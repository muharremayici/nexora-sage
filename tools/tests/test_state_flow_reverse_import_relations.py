"""Retained exact reverse import occurrences; no runtime or full graph claim."""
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
from tools.core.source_import_call_contract import KEY
from tools.core.state_flow import project_state_flow_focus, _focus_upstream_named_import_calls
from tools.core.state_flow_import_index import build_resolved_module_importer_index
from tools.core.source_reverse_import_relations import plan_reverse_import_relations, project_reverse_import_relations
from tools.engines.generate_atlas import _normalize_polyglot_symbols
from tools.tests.test_source_result_relation_projection import PRIMARY

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module", params=["ts", "js"])
def sample(tmp_path_factory, request):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    suffix = request.param
    directory = tmp_path_factory.mktemp("reverse-imports")
    texts = {
        "caller."+suffix: "// π🚀\r\nimport {save as first, save as second} from './writer';\r\n"
            "export function Apply(value) { first(value); first(value); second(value); }\r\n"
            "export function Other(value) { second(value); }\r\n",
        "writer."+suffix: "// Ω\r\nexport function save(value) { return value; }\r\n",
        "tsconfig.json": '{"compilerOptions":{}}\n',
    }
    paths = []
    for rel, text in texts.items():
        p = directory/rel;p.write_bytes(text.encode())
        if rel.endswith("."+suffix):paths.append(str(p))
    run = subprocess.run([node, str(ROOT/"tools/engines/ast_sequencer.cjs"),
                          "--batch-json", "--batch-metrics", *paths],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert run.returncode == 0, run.stderr
    results = json.loads(run.stdout)["results"]
    walk = [(str(directory/rel),rel,suffix if rel.endswith("."+suffix) else "json") for rel in texts]
    auxiliary = capture_auxiliary_inputs(directory,walk);identity = auxiliary_context_identity(auxiliary)
    assert identity
    files = {}
    for rel in texts:
        if not rel.endswith("."+suffix):continue
        text = texts[rel];raw = results[str(directory/rel)]
        symbols = _normalize_polyglot_symbols(raw,text,"typescript" if suffix=="ts" else "javascript")
        # A minimal current primary proves the optional view can fit; dense
        # producer lanes remain separate and may exhaust an actual packet.
        for symbol in symbols:
            for key in list(symbol):
                if key.endswith("_evidence") and key not in {
                        KEY,"import_call_evidence","same_file_direct_call_evidence"}:
                    symbol.pop(key)
        imports = extract_typescript_import_evidence(raw)["records"]
        files[rel] = {"hash":hashlib.sha256(text.encode()).hexdigest(),"size":len(text.encode()),
            "loc":text.count("\n")+1,"workspace_rel":rel,"repo_relative_path":rel,"atlas_rel_path":rel,
            "project_key":"MAIN","target_ref":"MAIN::"+rel,
            "language":"typescript" if suffix=="ts" else "javascript",
            "ast_contract_version":AST_CONTRACT_VERSION,"auxiliary_input_identity":identity,
            "parser_evidence":{"status":"observed","parser_kind":"typescript_compiler_api","reported_by_adapter":True},
            "symbols":symbols,"import_records":[{**row,"raw_source":row["source"],
                "source":"writer."+suffix if row["source"]=="./writer" else row["source"]} for row in imports]}
    project = {"root_path":str(directory),"files":files,"typescript_auxiliary_inputs":auxiliary}
    project["resolved_module_importer_index"] = build_resolved_module_importer_index(files)
    return {"MAIN":project},texts,suffix


def context(sample, *, max_items=8, indexed=True):
    atlas = deepcopy(sample[0]);files=atlas["MAIN"]["files"]
    if not indexed:atlas["MAIN"].pop("resolved_module_importer_index")
    ctx={}
    focus=project_state_flow_focus(atlas,project="MAIN",file="writer."+sample[2],symbol="save",
        max_items=max_items,scan_limit=50000,_deferred_reverse_imports=ctx)
    assert focus["status"]=="selected"
    focus["source_binding"]="snapshot_and_live_match"
    statuses={"MAIN::"+rel:{"resolved_node":"MAIN::"+rel,"target_file":rel,
        "source_snapshot_hash":row["hash"],"source_snapshot_status":"ok","drift_check_status":"match",
        "inside_root":True,"exists":True,"indexed":True} for rel,row in files.items()}
    return atlas,focus,statuses,ctx


def plan(ctx, *, limit=8,budget=1000):
    atlas,focus,statuses,private=ctx
    return plan_reverse_import_relations(focus,atlas["MAIN"]["files"],statuses,private,
        primary_basis=PRIMARY,limit=limit,budget=budget)


def finish(ctx,prepared,*,matches=None,budget=1000):
    atlas,focus,statuses,_=ctx
    if matches is None:matches={"MAIN::"+rel:True for rel in atlas["MAIN"]["files"]}
    return project_reverse_import_relations(prepared,focus,atlas["MAIN"]["files"],statuses,
        primary_basis=PRIMARY,primary_matches=matches,budget=budget)


def test_same_line_calls_have_distinct_parent_and_exact_endpoint_identities(sample):
    ctx=context(sample);parents=deepcopy(ctx[1]["upstream_direct_import_calls"])
    prepared=plan(ctx);view=finish(ctx,prepared)
    assert view["status"]=="observed" and view["shown"]==4 and view["omitted"]==0
    assert [row["source_call_ordinal"] for row in view["records"]]==[0,1,2,0]
    assert [row["upstream_candidate"]["item_index"] for row in view["records"]]==[0,1,2,3]
    starts=[]
    for row in view["records"]:
        nodes={node["id"]:node for node in row["nodes"]}
        starts.append(nodes["call"]["span"]["start"])
        assert nodes["call"]["basis"]["target_ref"]=="MAIN::caller."+sample[2]
        assert nodes["exported_callable"]["basis"]["target_ref"]=="MAIN::writer."+sample[2]
        assert nodes["call"]["basis"]["source_hash"]!=nodes["exported_callable"]["basis"]["source_hash"]
        assert row["runtime_execution"]=="not_performed"
    assert starts[0]!=starts[1]
    assert view["whole_graph_completeness"]=="not_established" and view["mutation_authority"]=="none"
    assert ctx[1]["upstream_direct_import_calls"]==parents
    wire=json.dumps(view)
    assert '"origins"' not in wire and '"target_record"' not in wire
    assert view["visited_records"] <= prepared["reserved_records"] <= 1000


def test_index_fallback_and_legacy_scan_public_results_are_compatible(sample):
    first=context(sample);second=context(sample,indexed=False)
    assert finish(first,plan(first))["records"]==finish(second,plan(second))["records"]
    ctx=first[3];target=first[1]["target"];record=ctx["record"]
    rows=[(rel,row) for rel,row in first[0]["MAIN"]["files"].items()]
    plain=_focus_upstream_named_import_calls(rows,ctx["file_index"],ctx["symbol"],target,"MAIN",8,5000)
    held={}
    traced=_focus_upstream_named_import_calls(rows,ctx["file_index"],ctx["symbol"],target,"MAIN",8,5000,
                                             _deferred_exact=held)
    assert traced==plain and len(held["origins"])==4
    assert record is first[0]["MAIN"]["files"]["writer."+sample[2]]


@pytest.mark.parametrize("damage",[
    "missing_child","legacy_child","bad_late_row","bool_origin","float_origin","wrong_call_reference",
    "wrong_symbol_reference","replaced_parent","duplicated_parent","parent_line_bool","wrong_module",
    "ambiguous_module","ambiguous_export","reexport","caller_context","selected_context","missing_context",
    "caller_source","selected_source","caller_primary","selected_primary","integer_primary","caller_ast",
])
def test_refusals_never_turn_orientation_into_exact_authority(sample,damage):
    ctx=context(sample);files=ctx[0]["MAIN"]["files"];private=ctx[3]
    caller=files["caller."+sample[2]];selected=files["writer."+sample[2]]
    origin=private["origins"][0]
    if damage=="missing_child":
        for row in caller["symbols"]:row.pop(KEY,None)
    elif damage=="legacy_child":
        for row in caller["symbols"]:
            if KEY in row:row[KEY]["version"]="old"
    elif damage=="bad_late_row":
        ctx=context(sample,max_items=1);files=ctx[0]["MAIN"]["files"];private=ctx[3]
        private["origins"][0].symbol[KEY]["records"][2]["call_index"]=False
    elif damage in {"bool_origin","float_origin"}:
        private["origins"]=[row._replace(call_index=False if damage=="bool_origin" else 0.0) for row in private["origins"]]
    elif damage=="wrong_call_reference":
        private["origins"]=[row._replace(call=deepcopy(row.call)) for row in private["origins"]]
    elif damage=="wrong_symbol_reference":
        private["origins"]=[row._replace(symbol=deepcopy(row.symbol)) for row in private["origins"]]
    elif damage=="replaced_parent":
        ctx[1]["upstream_direct_import_calls"]["items"]=deepcopy(ctx[1]["upstream_direct_import_calls"]["items"])
    elif damage=="duplicated_parent":
        ctx[1]["upstream_direct_import_calls"]["items"]=[origin.parent,origin.parent]
    elif damage=="parent_line_bool":
        for row in ctx[1]["upstream_direct_import_calls"]["items"]:row["call_line"]=True
    elif damage=="wrong_module":caller["import_records"][0]["source"]="caller."+sample[2]
    elif damage=="ambiguous_module":
        private["file_index"]["writer."+sample[2]].append(deepcopy(private["file_index"]["writer."+sample[2]][0]))
    elif damage=="ambiguous_export":selected["symbols"].append(deepcopy(private["symbol"]))
    elif damage=="reexport":private["symbol"]["export_kind"]="reexport"
    elif damage=="caller_context":caller["auxiliary_input_identity"]="other"
    elif damage=="selected_context":selected["auxiliary_input_identity"]="other"
    elif damage=="missing_context":private["auxiliary_inputs"]=None
    elif damage=="caller_source":ctx[2]["MAIN::caller."+sample[2]]["drift_check_status"]="changed"
    elif damage=="selected_source":ctx[2]["MAIN::writer."+sample[2]]["drift_check_status"]="changed"
    elif damage=="caller_ast":caller["ast_contract_version"]="old"
    prepared=plan(ctx)
    matches={"MAIN::"+rel:True for rel in files}
    if damage=="caller_primary":matches["MAIN::caller."+sample[2]]=False
    elif damage=="selected_primary":matches["MAIN::writer."+sample[2]]=False
    elif damage=="integer_primary":matches["MAIN::writer."+sample[2]]=1
    assert not finish(ctx,prepared,matches=matches)["records"]


@pytest.mark.parametrize("budget",[0,1,10,20,27,1000])
def test_metadata_budget_precedes_endpoint_work_and_remains_bounded(sample,budget):
    ctx=context(sample);prepared=plan(ctx,budget=budget)
    view=finish(ctx,prepared,budget=budget)
    assert view["visited_records"]<=budget
    assert view["shown"]<=4
    if budget<=10:assert not prepared["entries"] and not view["records"]


def test_late_parent_and_context_changes_are_rechecked(sample):
    ctx=context(sample);prepared=plan(ctx)
    ctx[1]["upstream_direct_import_calls"]["items"].clear()
    assert not finish(ctx,prepared)["records"]
    ctx=context(sample);prepared=plan(ctx)
    ctx[3]["auxiliary_inputs"]=None
    assert not finish(ctx,prepared)["records"]


@pytest.mark.parametrize("partitioned",[False,True])
def test_actual_sqlite_mcp_budgets_primary_and_source_refusals(sample,tmp_path,monkeypatch,partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.atlas_io import AtlasRead
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    from tools.core import state_flow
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
    def read(*args,**kwargs):
        result=native_read(*args,**kwargs);reads.append(result.identity);return result
    monkeypatch.setattr(server,"_atlas_read",read)
    native_meta=AtlasRead.file_metadata;metadata=[]
    def file_meta(self,project,rel):
        metadata.append((project,rel));return native_meta(self,project,rel)
    monkeypatch.setattr(AtlasRead,"file_metadata",file_meta)
    def query(fmt="machine"):
        reads.clear();metadata.clear()
        wire=server.get_state_flow(file="writer."+sample[2],symbol="save",target_root=str(target),
                                  format=fmt,max_items=1)
        assert len(reads)==1
        if fmt=="brief":
            from tools.tests.test_agent_artifact_query_contract import _assert_focused_wire_meter,_focused_brief_item
            assert _assert_focused_wire_meter(wire)["status"]=="pass"
            return _focused_brief_item(wire),wire
        assert server.context_budget_profile(wire,budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"]=="pass"
        return json.loads(wire),wire
    packet,_=query();view=packet.get("source_upstream_relations",{})
    assert view.get("shown")==1,view
    for rel in ["writer."+sample[2],"caller."+sample[2]]:assert metadata.count(("MAIN",rel))==1
    brief,_=query("brief")
    if brief.get("source_upstream_relations",{}).get("records"):
        assert brief["source_upstream_relations"]["records"]==view["records"]
    native_primary=server._state_flow_jsx_primary_record_matches
    def false_caller(raw_dir,endpoint,record,cache,**kw):
        answer=native_primary(raw_dir,endpoint,record,cache,**kw)
        return False if endpoint["atlas_ref"]=="MAIN::caller."+sample[2] else answer
    monkeypatch.setattr(server,"_state_flow_jsx_primary_record_matches",false_caller)
    refused,_=query()
    assert not refused.get("source_upstream_relations",{}).get("records")
    monkeypatch.setattr(server,"_state_flow_jsx_primary_record_matches",native_primary)
    original_budget=server.context_budget_profile
    def omit_child(payload,**kw):
        value=original_budget(payload,**kw)
        return {**value,"status":"over_budget"} if '"source_upstream_relations"' in payload and '"exported_callable"' in payload else value
    monkeypatch.setattr(server,"context_budget_profile",omit_child)
    limited,_=query()
    assert limited["upstream_direct_import_calls"]==packet["upstream_direct_import_calls"]
    assert not limited.get("source_upstream_relations",{}).get("records")
    monkeypatch.setattr(server,"context_budget_profile",original_budget)
    original_focus=state_flow.project_state_flow_focus
    native_peers=server._state_flow_forward_export_bindings;peer_entries=[]
    def peers(raw_dir,prepared,*args,**kwargs):
        peer_entries.append(len(prepared["entries"]));return native_peers(raw_dir,prepared,*args,**kwargs)
    def omit_parent(*args,**kwargs):
        result=original_focus(*args,**kwargs)
        if result.get("status")=="selected":result.get("upstream_direct_import_calls",{}).get("items",[]).clear()
        return result
    monkeypatch.setattr(server,"_state_flow_forward_export_bindings",peers)
    monkeypatch.setattr(state_flow,"project_state_flow_focus",omit_parent)
    no_parent,_=query()
    assert not no_parent.get("source_upstream_relations",{}).get("records") and not peer_entries
    monkeypatch.setattr(state_flow,"project_state_flow_focus",original_focus)
    (target/("caller."+sample[2])).write_bytes((sample[1]["caller."+sample[2]]+"// drift").encode())
    drifted,_=query()
    assert not drifted.get("source_upstream_relations",{}).get("records")



@pytest.fixture(scope="module",params=["js","ts","tsx"])
def inline_sources(tmp_path_factory,request):
    """One native batch per language; two files, no target/corpus or program."""
    from tools.tests.test_source_import_call_witness import info_for
    suffix=request.param;directory=tmp_path_factory.mktemp("inline-import")
    typed=": any" if suffix!="js" else ""
    texts={
        "library."+suffix: "// π🚀\\r\\n".replace("\\r\\n","\r\n")
            +f"export const make = (handler{typed}, spare{typed}) => () => {{ spare(); return handler(); }};\r\n"
            +f"export function plain(handler{typed}) {{ return () => handler(); }}\r\n"
            +f"export const bad = (handler = () => 1) => () => handler();\r\n",
        "caller."+suffix: "import {make as wrap,plain,bad} from './library';\r\n"
            +"export function UsePlain() { plain(()=>0); }\r\n"
            +"export function Apply(value"+typed+") { wrap((x"+typed+")=>x); wrap((x"+typed+")=>x);"
            +" wrap(value); wrap(()=>0,()=>1); wrap?.(()=>2); wrap(function(){return 1}); bad(()=>0); }\r\n"
            +"export function Other() { wrap(()=>3); }\r\n",
        "tsconfig.json": '{"compilerOptions":{}}\n'}
    paths=[]
    for rel,text in texts.items():
        p=directory/rel;p.write_bytes(text.encode())
        if rel!="tsconfig.json":paths.append(str(p))
    node=shutil.which("node")
    if not node:pytest.skip("Node is unavailable")
    run=subprocess.run([node,str(ROOT/"tools/engines/ast_sequencer.cjs"),"--batch-json","--batch-metrics",*paths],
        cwd=ROOT,capture_output=True,text=True,encoding="utf-8",timeout=60)
    assert run.returncode==0,run.stderr
    raws=json.loads(run.stdout)["results"]
    auxiliary=capture_auxiliary_inputs(directory,[(str(directory/r),r,suffix if r!="tsconfig.json" else "json") for r in texts])
    identity=auxiliary_context_identity(auxiliary);files={}
    from tools.core.returned_callable_source_contract import KEY as RKEY,FIRST_FORMAL_KEY
    from tools.core.source_import_call_contract import ARGUMENT_KEY
    for rel,text in texts.items():
        if rel=="tsconfig.json":continue
        raw=raws[str(directory/rel)];info=info_for(raw,text,"ts" if suffix!="js" else "js")
        for symbol in info["symbols"]:
            for key in list(symbol):
                if key.endswith("_evidence") and key not in {KEY,ARGUMENT_KEY,RKEY,FIRST_FORMAL_KEY,
                        "import_call_evidence","same_file_direct_call_evidence"}:symbol.pop(key)
        info.update(workspace_rel=rel,repo_relative_path=rel,atlas_rel_path=rel,project_key="MAIN",
            target_ref="MAIN::"+rel,auxiliary_input_identity=identity,
            import_records=[{**r,"raw_source":r["source"],"source":"library."+suffix if r["source"]=="./library" else r["source"]}
                for r in extract_typescript_import_evidence(raw)["records"]])
        files[rel]=info
    project={"root_path":str(directory),"files":files,"typescript_auxiliary_inputs":auxiliary}
    project["resolved_module_importer_index"]=build_resolved_module_importer_index(files)
    return {"MAIN":project},texts,suffix


def inline_frame(sample,symbol="make"):
    from tools.core.source_returned_callable_relations import prepare_returned_callable_relations,project_returned_callable_relations
    atlas=deepcopy(sample[0]);files=atlas["MAIN"]["files"];private={};query={}
    focus=project_state_flow_focus(atlas,project="MAIN",file="library."+sample[2],symbol=symbol,
        max_items=8,scan_limit=50000,_deferred_reverse_imports=private,_source_query_context=query)
    assert focus["status"]=="selected",focus
    focus["source_binding"]="snapshot_and_live_match"
    statuses={"MAIN::"+rel:{"resolved_node":"MAIN::"+rel,"target_file":rel,
        "source_snapshot_hash":r["hash"],"source_snapshot_status":"ok","drift_check_status":"match",
        "inside_root":True,"exists":True,"indexed":True} for rel,r in files.items()}
    matches={ref:True for ref in statuses}
    prepared=plan_reverse_import_relations(focus,files,statuses,private,primary_basis=PRIMARY,limit=8,budget=10000)
    base=project_reverse_import_relations(prepared,focus,files,statuses,
        primary_basis=PRIMARY,primary_matches=matches,budget=10000,capture_supply=True)
    focus["source_upstream_relations"]=base
    returned_plan=prepare_returned_callable_relations(focus,query,primary_basis=PRIMARY,limit=8,budget=10000)
    returned=project_returned_callable_relations(returned_plan,focus,statuses,
        primary_basis=PRIMARY,primary_matches=matches,budget=10000)
    focus["source_returned_callable_relations"]=returned
    return {"atlas":atlas,"files":files,"focus":focus,"statuses":statuses,"matches":matches,"plan":prepared,
        "returned_plan":returned_plan,"returned":returned,"private":private}


def inline_project(f,budget=10000,preflight=lambda _view:True):
    from tools.core.source_returned_callable_relations import project_parameter_use_bundle
    return project_parameter_use_bundle(f["returned_plan"],f["focus"],f["statuses"],f["returned"],None,
        primary_basis=PRIMARY,primary_matches=f["matches"],limit=8,budget=budget,
        providers=("imported_inline_arrow",),imported_plan=f["plan"],imported_matches=f["matches"],
        imported_preflight=preflight)


def test_inline_native_facets_and_nonzero_catalogue_chain(inline_sources):
    from tools.core.source_import_call_contract import ARGUMENT_KEY,import_argument_current
    from tools.core.returned_callable_source_contract import KEY as RKEY,FIRST_FORMAL_KEY,first_formal_current
    f=inline_frame(inline_sources);selected=f["private"]["symbol"];record=f["private"]["record"]
    assert first_formal_current(selected[FIRST_FORMAL_KEY],selected[RKEY],selected,
        source_hash=record["hash"],file_size=record["size"],line_count=record["loc"])
    assert selected[RKEY]["outer_parameter_bindings"][0]["parameter_name"]=="spare"
    assert selected[FIRST_FORMAL_KEY]["parameter_name"]=="handler"
    for origin in f["private"]["origins"]:
        assert import_argument_current(origin.symbol[ARGUMENT_KEY],origin.symbol[KEY],
            origin.symbol["import_call_evidence"],origin.symbol,source_hash=origin.record["hash"],
            file_size=origin.record["size"],line_count=origin.record["loc"])
    before=deepcopy((f["returned"],f["focus"]["source_upstream_relations"]))
    bundle=inline_project(f)
    assert bundle["paths"]["shown"]==3,bundle
    child=bundle["imported_supply"];assert child["shown"]==3,child
    assert {r["returned_parameter_binding_index"] for r in child["records"]}=={1}
    for path in bundle["paths"]["records"]:
        supply=child["records"][path["supplied"]["record_index"]]
        nodes={r["id"]:r for r in supply["nodes"]}
        assert nodes["argument"]["basis"]["target_ref"].startswith("MAIN::caller.")
        assert nodes["parameter_declaration"]["basis"]["target_ref"].startswith("MAIN::library.")
        assert nodes["argument"]["basis"]["source_hash"]!=nodes["parameter_declaration"]["basis"]["source_hash"]
    assert (f["returned"],f["focus"]["source_upstream_relations"])==before


@pytest.mark.parametrize("damage",["missing_argument","missing_formal","bad_child_row","wrong_first","caller_source",
    "target_source","caller_primary","auxiliary","index","duplicate_parent","replaced_frame","formal_bool"])
def test_inline_new_provider_refuses_without_erasing_native_parents(inline_sources,damage):
    from tools.core.source_import_call_contract import ARGUMENT_KEY
    from tools.core.returned_callable_source_contract import FIRST_FORMAL_KEY
    f=inline_frame(inline_sources);origin=f["private"]["origins"][0]
    if damage=="missing_argument":origin.symbol.pop(ARGUMENT_KEY)
    elif damage=="missing_formal":f["private"]["symbol"].pop(FIRST_FORMAL_KEY)
    elif damage=="bad_child_row":origin.symbol[ARGUMENT_KEY]["records"][-1]["call_index"]=False
    elif damage=="wrong_first":f["private"]["symbol"][FIRST_FORMAL_KEY]["spans"]=deepcopy(
        f["private"]["symbol"]["direct_returned_callable_evidence"]["outer_parameter_bindings"][0]["spans"])
    elif damage=="caller_source":f["statuses"]["MAIN::caller."+inline_sources[2]]["drift_check_status"]="changed"
    elif damage=="target_source":f["statuses"]["MAIN::library."+inline_sources[2]]["drift_check_status"]="changed"
    elif damage=="caller_primary":f["matches"]["MAIN::caller."+inline_sources[2]]=False
    elif damage=="auxiliary":f["private"]["auxiliary_inputs"]=None
    elif damage=="index":f["private"]["file_index"].clear()
    elif damage=="duplicate_parent":f["focus"]["source_upstream_relations"]["records"].append(deepcopy(
        f["focus"]["source_upstream_relations"]["records"][0]))
    elif damage=="replaced_frame":f["plan"]["_import_supply_frame"]=None
    elif damage=="formal_bool":f["private"]["symbol"][FIRST_FORMAL_KEY]["formal_parameter_index"]=False
    before=deepcopy((f["returned"],f["focus"]["source_upstream_relations"]))
    bundle=inline_project(f)
    assert not bundle["paths"]["records"],bundle
    assert (f["returned"],f["focus"]["source_upstream_relations"])==before


@pytest.mark.parametrize("budget",[0,1,50,10000])
def test_inline_shared_work_is_bounded(inline_sources,budget):
    f=inline_frame(inline_sources);bundle=inline_project(f,budget=budget)
    assert bundle["paths"]["visited_records"]<=budget
    if budget<10000:assert not bundle["paths"]["records"]


def test_inline_preflight_refusal_performs_no_optional_guard(inline_sources,monkeypatch):
    from tools.core import source_reverse_import_relations as owner
    f=inline_frame(inline_sources)
    monkeypatch.setattr(owner,"project_import_argument_supplies",lambda *a,**k:pytest.fail("No optional work"))
    bundle=inline_project(f,preflight=lambda _:False)
    assert not bundle["paths"]["records"] and bundle["imported_supply"] is None


@pytest.mark.parametrize("partitioned",[False,True])
def test_inline_native_sqlite_mcp_whole_parent_closure(inline_sources,tmp_path,monkeypatch,partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    from tools.tests.test_agent_artifact_query_contract import _assert_focused_wire_meter
    atlas=deepcopy(inline_sources[0]);target=tmp_path/"target";target.mkdir()
    for rel,text in inline_sources[1].items():(target/rel).write_bytes(text.encode())
    atlas["MAIN"]["root_path"]=str(target)
    raw=tmp_path/"proof"/".raw";store=ArtifactStore(raw_dir=raw);store.use_sqlite,store.backend=True,"hybrid_sqlite"
    store._ensure_schema()
    if partitioned:store.state_payload_inline_limit_bytes,store.state_payload_part_size_bytes=128,64
    store._save_payload_to_state_table("atlas",atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw/"codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda _:raw)
    monkeypatch.setattr(server,"_analysis_root_display",lambda _:str(target))
    native=server._atlas_read;reads=[]
    def read(*a,**k):
        value=native(*a,**k);reads.append(value.identity);return value
    monkeypatch.setattr(server,"_atlas_read",read)
    wire=server.get_state_flow(file="library."+inline_sources[2],symbol="plain",target_root=str(target),
        source_depth=2,format="machine",max_items=1)
    assert len(reads)==1
    assert server.context_budget_profile(wire,budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"]=="pass"
    packet=json.loads(wire);returned=packet.get("source_returned_callable_relations",{})
    paths=returned.get("parameter_use_paths",{})
    upstream=packet.get("source_upstream_relations",{})
    assert paths.get("shown")==1,json.dumps({"path_reason":paths.get("reason"),
        "path_withheld":paths.get("withheld_reasons"),"import_status":upstream.get("status"),
        "import_reason":upstream.get("reason"),"import_withheld":upstream.get("withheld_reasons"),
        "import_records":len(upstream.get("records",[])),
        "returned_records":len(returned.get("records",[]))},separators=(",",":"))
    supply=packet["source_upstream_relations"]["argument_parameter_companion"]
    path=paths["records"][0];row=supply["records"][path["supplied"]["record_index"]]
    parent=packet["source_upstream_relations"]["records"][row["parent_call"]["record_index"]]
    assert parent["source_call_ordinal"]==row["source_call_ordinal"]
    assert path["use"]["record_index"] in [r["record_index"] for r in returned["records"]]



@pytest.mark.parametrize("damage",["argument_index","row_reference","caller_late_drift","formal_late",
    "base_bool","supplies_reference"])
def test_inline_final_native_membership_refuses_late_change(inline_sources,monkeypatch,damage):
    from tools.core import source_reverse_import_relations as owner
    f=inline_frame(inline_sources);native=owner.project_import_argument_supplies
    def changed(*a,**k):
        value=native(*a,**k);assert value["supplies"],value
        if damage=="argument_index":value["view"]["records"][0]["argument_index"]=False
        elif damage=="row_reference":value["view"]["records"][0]=deepcopy(value["view"]["records"][0])
        elif damage=="caller_late_drift":f["statuses"]["MAIN::caller."+inline_sources[2]]["drift_check_status"]="changed"
        elif damage=="formal_late":f["private"]["symbol"]["direct_returned_callable_first_formal_evidence"]["formal_parameter_index"]=False
        elif damage=="base_bool":f["focus"]["source_upstream_relations"]["records"][0]["source_call_ordinal"]=False
        else:value["supplies"]=list(value["supplies"])
        return value
    monkeypatch.setattr(owner,"project_import_argument_supplies",changed)
    bundle=inline_project(f)
    assert not bundle["paths"]["records"] and bundle["imported_supply"] is None
