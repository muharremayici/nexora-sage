"""First-hop same-file reverse source relations; no runtime/complete graph claim."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess

import pytest

from tools.core.artifact_store import get_adaptive_timeout
from tools.core.source_direct_call_contract import KEY,PARENT as CARRIER
from tools.core.state_flow import project_state_flow_focus,_focus_same_file_direct_calls
from tools.core.source_reverse_same_file_relations import plan_same_file_relations,project_same_file_relations,VIEW,PARENT
from tools.tests.test_source_import_call_witness import info_for,named
from tools.tests.test_source_result_relation_projection import PRIMARY

ROOT=Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module",params=["ts","js"])
def sample(tmp_path_factory,request):
    node=shutil.which("node")
    if not node:pytest.skip("Node is unavailable")
    suffix=request.param;directory=tmp_path_factory.mktemp("same-file-relations")
    text=("// π🚀 exact reverse\r\n"
        "function target(value) { return value; }\r\n"
        "export const targetArrow=(value)=>value; export const targetExpression=function local(value){return value;};\r\n"
        "export let mutable=(value)=>value; const privateHidden=(value)=>value;\r\n"
        "function Recursive(value){return Recursive(value);}\r\n"
        "export function Caller(value){target(value);target(value);targetArrow(value);targetExpression(value);mutable(value);privateHidden(value);}\r\n"
        "function Other(value){target(value);}\r\n")
    path=directory/("calls."+suffix);path.write_bytes(text.encode())
    run=subprocess.run([node,str(ROOT/"tools/engines/ast_sequencer.cjs"),"--batch-json","--batch-metrics",str(path)],
        capture_output=True,text=True,encoding="utf-8",cwd=ROOT,timeout=get_adaptive_timeout(180))
    assert run.returncode==0,run.stderr
    raw=json.loads(run.stdout)["results"][str(path)];info=info_for(raw,text,suffix)
    # A minimal current primary tests optional fit; dense default lanes can omit it.
    for row in info["symbols"]:
        for key in list(row):
            if key.endswith("_evidence") and key not in {KEY,CARRIER,"import_call_evidence"}:row.pop(key)
    atlas={"MAIN":{"root_path":str(directory),"files":{"calls."+suffix:info}}}
    return atlas,text,suffix


def context(sample,*,symbol="target",limit=8):
    atlas=deepcopy(sample[0]);files=atlas["MAIN"]["files"];ctx={}
    focus=project_state_flow_focus(atlas,project="MAIN",file="calls."+sample[2],symbol=symbol,
        max_items=limit,scan_limit=50000,_deferred_same_file_calls=ctx)
    assert focus["status"]=="selected"
    focus["source_binding"]="snapshot_and_live_match"
    target=focus["target"];ref=target["atlas_ref"]
    statuses={ref:{"resolved_node":ref,"target_file":target["target_file"],
        "source_snapshot_hash":target["source_hash"],"source_snapshot_status":"ok","drift_check_status":"match",
        "inside_root":True,"exists":True,"indexed":True}}
    return focus,files,statuses,ctx


def plan(values,*,budget=1000,limit=8):
    return plan_same_file_relations(*values,primary_basis=PRIMARY,budget=budget,limit=limit)


def finish(planned,values,*,budget=1000,primary=True):
    focus,files,statuses,_=values
    return project_same_file_relations(planned,focus,files,statuses,primary_basis=PRIMARY,
        primary_matches={focus["target"]["atlas_ref"]:primary} if isinstance(focus.get("target"),dict) else {},
        budget=budget)


def test_same_line_calls_keep_real_ordinals_source_bases_and_old_navigation(sample):
    values=context(sample);focus,files,statuses,ctx=values;old=deepcopy(focus[PARENT])
    p=plan(values);view=finish(p,values)
    assert view["status"]=="observed" and view["shown"]==view["record_count"]==3
    assert [r["source_call_ordinal"] for r in view["records"]]==[0,1,0]
    assert [r["upstream_candidate"]["item_index"] for r in view["records"]]==[0,1,2]
    calls=[next(n for n in r["nodes"] if n["id"]=="call")["span"] for r in view["records"]]
    assert calls[0]["line"]==calls[1]["line"] and calls[0]["start"]!=calls[1]["start"]
    assert sample[1].encode()[calls[0]["start"]:calls[0]["end"]]==b"target(value)"
    assert not ctx["symbol"]["exported"]  # Private selected declarations are supported.
    assert focus[PARENT]==old
    for row in view["records"]:
        assert all(n["basis"]["target_ref"]=="MAIN::calls."+sample[2] for n in row["nodes"])
        assert all(n["basis"]["source_hash"]==ctx["record"]["hash"] for n in row["nodes"])
    assert "origins" not in json.dumps(view) and "target_record" not in json.dumps(view)
    assert view["visited_records"]<=p["reserved_records"]<=1000


@pytest.mark.parametrize("symbol",["targetArrow","targetExpression","Recursive","mutable","privateHidden"])
def test_callable_forms_recursion_and_unsupported_keep_their_coverage(sample,symbol):
    values=context(sample,symbol=symbol);view=finish(plan(values),values)
    if symbol=="mutable":
        assert view["record_count"]==1 and view["records"]==[] and view["status"]=="partial"
    else:
        assert view["shown"]==1
        if symbol=="Recursive":
            nodes={n["id"]:n for n in view["records"][0]["nodes"]}
            assert nodes["caller_callable"]["span"]==nodes["target_declaration"]["span"]
        else:assert any(n["id"]=="target_initializer" for n in view["records"][0]["nodes"])


def test_default_and_deferred_legacy_helper_results_are_equal(sample):
    focus,files,statuses,ctx=context(sample)
    args=(ctx["record"],ctx["symbol"],focus["target"],8,1000)
    private={};plain=_focus_same_file_direct_calls(*args)
    deferred=_focus_same_file_direct_calls(*args,_deferred_exact=private)
    assert plain==deferred==focus[PARENT]
    assert len(private["origins"])==3


@pytest.mark.parametrize("damage",[
    "missing","legacy","bad_late","bool_index","float_index","wrong_call_reference","wrong_symbol_reference",
    "replaced_parent","duplicate_parent","wrong_reason","foreign_file","caller_path","bool_line",
    "source","ast","source_flag","search","selected_copy","selected_span","selected_name",
    "selected_primary","integer_primary","primary_identity","record_replaced"])
def test_unqualified_or_unretained_calls_never_become_relations(sample,damage):
    values=context(sample,limit=1 if damage=="bad_late" else 8)
    focus,files,statuses,ctx=values;origin=ctx["origins"][0]
    primary=True
    if damage=="missing":
        for row in ctx["record"]["symbols"]:row.pop(KEY,None)
    elif damage=="legacy":origin.symbol[KEY]["version"]="old"
    elif damage=="bad_late":origin.symbol[KEY]["records"][-1]["reason"]="invented"
    elif damage=="bool_index":ctx["origins"][0]=origin._replace(call_index=False)
    elif damage=="float_index":ctx["origins"][0]=origin._replace(symbol_index=float(origin.symbol_index))
    elif damage=="wrong_call_reference":ctx["origins"][0]=origin._replace(call=deepcopy(origin.call))
    elif damage=="wrong_symbol_reference":ctx["origins"][0]=origin._replace(symbol=deepcopy(origin.symbol))
    elif damage=="replaced_parent":focus[PARENT]["items"][0]=deepcopy(origin.parent)
    elif damage=="duplicate_parent":focus[PARENT]["items"]=[origin.parent,origin.parent]
    elif damage=="wrong_reason":
        for row in focus[PARENT]["items"]:row["reason"]="by_name"
    elif damage=="foreign_file":
        for row in focus[PARENT]["items"]:row["caller"]["atlas_ref"]="ELSE::calls."+sample[2]
    elif damage=="caller_path":
        for row in focus[PARENT]["items"]:row["caller"]["target_file"]="other.ts"
    elif damage=="bool_line":
        for row in focus[PARENT]["items"]:row["call_line"]=True
    elif damage=="source":statuses[focus["target"]["atlas_ref"]]["drift_check_status"]="changed"
    elif damage=="ast":ctx["record"]["ast_contract_version"]="old"
    elif damage=="source_flag":focus["source_binding"]="unavailable"
    elif damage=="search":focus["search_complete"]=False
    elif damage=="selected_copy":ctx["symbol"]=deepcopy(ctx["symbol"])
    elif damage=="selected_span":ctx["symbol"]["end"]-=1
    elif damage=="selected_name":focus["target"]["symbol"]="Else"
    elif damage=="selected_primary":primary=False
    elif damage=="integer_primary":primary=1
    elif damage=="record_replaced":files["calls."+sample[2]]=deepcopy(ctx["record"])
    p=plan(values)
    if damage=="primary_identity":
        changed={**PRIMARY,"primary_identity":"different"}
        view=project_same_file_relations(p,focus,files,statuses,primary_basis=changed,
            primary_matches={focus["target"]["atlas_ref"]:True},budget=1000)
    else:view=finish(p,values,primary=primary)
    # Single-origin corruption can leave independently retained siblings valid.
    damaged_first={"bool_index","float_index","wrong_call_reference","wrong_symbol_reference","replaced_parent","legacy"}
    if damage in damaged_first:
        assert not any(r["upstream_candidate"]["item_index"]==0 for r in view["records"])
    else:assert view["records"]==[]


@pytest.mark.parametrize("budget",[0,1,8,20,30,50,1000])
def test_scan_work_is_reserved_before_endpoint_qualification_and_bounded(sample,budget):
    values=context(sample);p=plan(values,budget=budget);view=finish(p,values,budget=budget)
    assert view["visited_records"]<=budget
    if p["entries"]:assert view["visited_records"]<=p["reserved_records"]<=budget
    if budget<=8:assert not p["entries"] and not view["records"]


@pytest.mark.parametrize("damage",["parent_cleared","target_none","selected_span","selected_index_bool","parent_index_bool","source"])
def test_late_parent_selection_and_source_changes_are_rechecked(sample,damage):
    values=context(sample);focus,files,statuses,ctx=values;p=plan(values)
    if damage=="parent_cleared":focus[PARENT]["items"]=[]
    elif damage=="target_none":focus["target"]=None
    elif damage=="selected_span":ctx["symbol"]["end"]-=1
    elif damage=="selected_index_bool":p["selected_index"]=True
    elif damage=="parent_index_bool":
        for entry in p["entries"]:entry["parent_index"]=False
    elif damage=="source":statuses[focus["target"]["atlas_ref"]]["drift_check_status"]="changed"
    assert finish(p,values)["records"]==[]


def test_incomplete_parent_never_becomes_complete_graph_or_absence(sample):
    values=context(sample);focus,files,statuses,ctx=values
    focus[PARENT].update(status="incomplete_scan",omitted=None)
    view=finish(plan(values),values)
    assert view["shown"]==3 and view["status"]=="partial" and view["parent_omitted"] is None
    assert view["whole_graph_completeness"]=="not_established"


@pytest.mark.parametrize("partitioned",[False,True])
@pytest.mark.parametrize("symbol",["target","privateHidden"])
def test_actual_sqlite_mcp_fit_primary_source_and_parent_refusals(sample,tmp_path,monkeypatch,partitioned,symbol):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.atlas_io import AtlasRead
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    from tools.core import state_flow
    atlas=deepcopy(sample[0]);target=tmp_path/"target";target.mkdir()
    rel="calls."+sample[2];(target/rel).write_bytes(sample[1].encode())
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
    def meta(self,project,path):metadata.append((project,path));return native_meta(self,project,path)
    monkeypatch.setattr(AtlasRead,"file_metadata",meta)
    native_budget=server.context_budget_profile
    def query(fmt="machine"):
        reads.clear();metadata.clear()
        wire=server.get_state_flow(file=rel,symbol=symbol,target_root=str(target),format=fmt,max_items=1)
        assert len(reads)==1
        if fmt=="brief":
            from tools.tests.test_agent_artifact_query_contract import _assert_focused_wire_meter,_focused_brief_item
            assert _assert_focused_wire_meter(wire)["status"]=="pass"
            return _focused_brief_item(wire),wire
        assert native_budget(wire,budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"]=="pass"
        return json.loads(wire),wire
    packet,_=query();view=packet.get(VIEW,{})
    assert view.get("shown")==1,view
    assert metadata.count(("MAIN",rel))==1
    brief,wire=query("brief")
    if brief.get(VIEW,{}).get("records"):
        assert brief[VIEW]["records"]==view["records"]
    else:assert "budget" in str(brief.get(VIEW,{}).get("reason","")) or VIEW in wire
    primary=server._state_flow_jsx_primary_record_matches
    monkeypatch.setattr(server,"_state_flow_jsx_primary_record_matches",lambda *a,**kw:False)
    refused,_=query();assert not refused.get(VIEW,{}).get("records")
    monkeypatch.setattr(server,"_state_flow_jsx_primary_record_matches",primary)
    original_budget=server.context_budget_profile
    def omit(payload,**kw):
        result=original_budget(payload,**kw)
        if ('"'+VIEW+'":') in str(payload):result={**result,"status":"fail"}
        return result
    monkeypatch.setattr(server,"context_budget_profile",omit)
    omitted,_=query()
    assert omitted[PARENT]==packet[PARENT] and not omitted.get(VIEW,{}).get("records")
    monkeypatch.setattr(server,"context_budget_profile",original_budget)
    original_project=state_flow.project_state_flow_focus
    def cleared(*args,**kw):
        result=original_project(*args,**kw)
        if result.get("status")=="selected":result[PARENT]["items"]=[]
        return result
    monkeypatch.setattr(state_flow,"project_state_flow_focus",cleared)
    qualify=server._state_flow_forward_export_bindings;calls=[]
    def track(*args,**kw):calls.append(1);return qualify(*args,**kw)
    monkeypatch.setattr(server,"_state_flow_forward_export_bindings",track)
    absent,_=query();assert not calls and not absent.get(VIEW,{}).get("records")
    monkeypatch.setattr(state_flow,"project_state_flow_focus",original_project)
    (target/rel).write_bytes((sample[1]+"// drift\n").encode())
    drift,_=query();assert not drift.get(VIEW,{}).get("records")
