"""Integrated bounded source neighborhoods; synthetic syntax, no target execution."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess

import pytest

from tools.core.artifact_store import get_adaptive_timeout
from tools.core.atlas_typescript_inputs import capture_auxiliary_inputs, auxiliary_context_identity
from tools.core.polyglot_imports import extract_typescript_import_evidence
from tools.core.source_direct_call_contract import KEY as DIRECT, PARENT as DIRECT_PARENT
from tools.core.source_import_call_contract import KEY as IMPORT
from tools.core.source_impact_projection import VIEW, project_source_impact, prune_source_impact
from tools.core.state_flow import project_state_flow_focus
from tools.core.state_flow_import_index import build_resolved_module_importer_index
from tools.tests.test_source_import_call_witness import info_for, named
from tools.tests.test_source_result_relation_projection import PRIMARY

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module", params=["ts", "js"])
def samples(tmp_path_factory, request):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    suffix = request.param
    variants = {
        "chain": {"a": "function A(v){return v;}\nexport function B(v){A(v);}\n",
                  "b": "import {B} from './a';\nexport function C(v){B(v);}\n"},
        "repeated": {"a": "function A(v){return v;}\nexport function B(v){A(v);A(v);}\n",
                     "b": "import {B} from './a';\nexport function C(v){B(v);}\n"},
        "import_first": {"a": "export function A(v){return v;}\n",
                         "b": "import {A} from './a';\nfunction B(v){A(v);}\nfunction C(v){B(v);}\n"},
        "diamond": {"a": "function A(v){return v;}\nfunction B(v){A(v);}\n"
                        "function D(v){A(v);}\nfunction C(v){B(v);D(v);}\n"},
        "cycles": {"a": "function A(v){B(v);}\nfunction B(v){A(v);}\nfunction R(v){R(v);}\n"},
        "unsupported": {"a": "function A(v){return v;}\n"
                           "function Good(v){A(v);}\nfunction Nested(v){return ()=>A(v);}\n"
                           "function Optional(v){A?.(v);}\nfunction Shadow(A){A(1);}\n"},
    }
    directory = tmp_path_factory.mktemp("source-neighborhood")
    authored = {}
    paths = []
    for label, texts in variants.items():
        folder = directory/label
        folder.mkdir()
        mapped = {stem+"."+suffix: "// π🚀\r\n"+text.replace("\n", "\r\n") for stem,text in texts.items()}
        mapped["tsconfig.json"] = '{"compilerOptions":{}}\n'
        authored[label] = mapped
        for rel,text in mapped.items():
            path = folder/rel
            path.write_bytes(text.encode())
            if rel.endswith("."+suffix):
                paths.append(str(path))
    run = subprocess.run([node, str(ROOT/"tools/engines/ast_sequencer.cjs"),
                          "--batch-json", "--batch-metrics", *paths],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                         timeout=get_adaptive_timeout(180))
    assert run.returncode == 0, run.stderr
    parsed = json.loads(run.stdout)["results"]
    out = {}
    for label,texts in authored.items():
        folder = directory/label
        walk = [(str(folder/rel),rel,suffix if rel.endswith("."+suffix) else "json") for rel in texts]
        auxiliary = capture_auxiliary_inputs(folder, walk)
        identity = auxiliary_context_identity(auxiliary)
        assert identity
        files = {}
        for rel,text in texts.items():
            if not rel.endswith("."+suffix):
                continue
            raw = parsed[str(folder/rel)]
            info = info_for(raw,text,suffix)
            info.update(workspace_rel=rel,repo_relative_path=rel,atlas_rel_path=rel,
                        target_ref="MAIN::"+rel,auxiliary_input_identity=identity)
            for row in info["symbols"]:
                for key in list(row):
                    if key.endswith("_evidence") and key not in {DIRECT,DIRECT_PARENT,IMPORT,"import_call_evidence"}:
                        row.pop(key)
            imports = extract_typescript_import_evidence(raw)["records"]
            info["import_records"] = [{**row,"raw_source":row["source"],
                "source":row["source"][2:]+"."+suffix if row["source"].startswith("./") else row["source"]}
                for row in imports]
            files[rel] = info
        project = {"root_path":str(folder),"files":files,"typescript_auxiliary_inputs":auxiliary,
                   "resolved_module_importer_index":build_resolved_module_importer_index(files)}
        out[label] = ({"MAIN":project},texts,suffix)
    return out


def context(sample, *, symbol="A", limit=20):
    atlas = deepcopy(sample[0])
    same,imports,query = {},{},{}
    focus = project_state_flow_focus(atlas,project="MAIN",file="a."+sample[2],symbol=symbol,
        max_items=limit,scan_limit=50000,_deferred_same_file_calls=same,
        _deferred_reverse_imports=imports,_source_query_context=query)
    assert focus["status"] == "selected"
    focus["source_binding"] = "snapshot_and_live_match"
    statuses = {"MAIN::"+rel:{"resolved_node":"MAIN::"+rel,"target_file":rel,
        "source_snapshot_hash":row["hash"],"source_snapshot_status":"ok","drift_check_status":"match",
        "inside_root":True,"exists":True,"indexed":True} for rel,row in query["files"].items()}
    calls = []
    def qualify(planned, selected, record):
        calls.append((selected["target"]["atlas_ref"], len(planned["entries"])))
        return {ref:True for ref in statuses}
    return focus,{"same_file":same,"import":imports},query,statuses,qualify,calls


def finish(values, *, budget=5000,limit=20,primary=PRIMARY,qualify=None):
    focus,contexts,query,statuses,default,_ = values
    return project_source_impact(focus,contexts,query,statuses,primary_basis=primary,
                                 qualify=qualify or default,limit=limit,budget=budget)[0]


def edges(view):
    nodes = {n["id"]:n for n in view["nodes"]}
    return [(nodes[e["caller"]]["symbol"],nodes[e["callee"]]["symbol"],e["family"])
            for e in view["records"]]


@pytest.mark.parametrize("label,expected",[
    ("chain",[("B","A","same_file"),("C","B","import")]),
    ("repeated",[("B","A","same_file"),("B","A","same_file"),("C","B","import")]),
    ("import_first",[("B","A","import"),("C","B","same_file")]),
    ("diamond",[("B","A","same_file"),("D","A","same_file"),
                ("C","B","same_file"),("C","D","same_file")]),
    ("cycles",[("B","A","same_file"),("A","B","same_file")]),
    ("unsupported",[("Good","A","same_file")]),
])
def test_composes_exact_retained_occurrences_without_runtime_claims(samples,label,expected):
    values = context(samples[label])
    parents = deepcopy(values[0])
    view = finish(values)
    assert edges(view) == expected, json.dumps(view)
    assert view["shown"] == view["record_count"] == len(expected)
    assert view["requested_depth"] == 2 and view["reached_depth"] <= 2
    assert view["runtime_execution"] == "not_performed"
    assert view["runtime_path_feasibility"] == view["whole_graph_completeness"] == "not_established"
    assert view["mutation_authority"] == "none"
    assert values[0] == parents
    assert view["visited_records"] <= 5000
    assert all(n["observed_depth"] <= 2 for n in view["nodes"])
    assert "origins" not in json.dumps(view) and "target_record" not in json.dumps(view)
    sources = {s["id"]:s for s in view["sources"]}
    for edge in view["records"]:
        call = next(w for w in edge["witnesses"] if w["role"] == "call")
        rel = sources[call["basis"]]["target_ref"].split("::")[1]
        span = call["span"]
        token = samples[label][1][rel].encode()[span["start"]:span["end"]]
        assert token in {b"A(v)",b"B(v)",b"D(v)"}
    if label == "repeated":
        first,second = view["records"][:2]
        assert first["caller"] == second["caller"] and first["source_call_ordinal"] != second["source_call_ordinal"]
        assert len(view["nodes"]) == 3  # Calls do not duplicate callable nodes.
    if label == "cycles":
        assert len(view["nodes"]) == 2
        assert any(f["reason"] == "cycle_or_shared_callable_already_expanded" for f in view["frontiers"])
    if label == "diamond":
        assert len(view["nodes"]) == 4


def test_self_cycle_is_one_occurrence_and_not_reexpanded(samples):
    view = finish(context(samples["cycles"],symbol="R"))
    assert edges(view) == [("R","R","same_file")] and len(view["nodes"]) == 1
    assert len(view["frontiers"]) >= 1


@pytest.mark.parametrize("damage",[
    "root_source","peer_source","second_context","root_primary","peer_primary","integer_primary",
    "duplicate_occurrence","selected_copy","replaced_parent","wrong_call_reference","bool_ordinal",
    "legacy_second","source_hash_second","query_files_copy","no_query","source_selector",
])
def test_missing_or_changed_bases_never_gain_transitive_authority(samples,damage):
    values = context(samples["chain"])
    focus,contexts,query,statuses,qualify,_ = values
    files = query["files"]
    suffix = samples["chain"][2]
    selected = contexts["same_file"]["symbol"]
    if damage == "root_source": statuses["MAIN::a."+suffix]["drift_check_status"] = "changed"
    elif damage == "peer_source": statuses["MAIN::b."+suffix]["drift_check_status"] = "changed"
    elif damage == "second_context": files["b."+suffix]["auxiliary_input_identity"] = "other"
    elif damage == "duplicate_occurrence": files["a."+suffix]["symbols"].append(deepcopy(selected))
    elif damage == "selected_copy": query["root_symbol"] = deepcopy(selected)
    elif damage == "replaced_parent": focus["same_file_direct_calls"]["items"] = deepcopy(focus["same_file_direct_calls"]["items"])
    elif damage == "wrong_call_reference":
        contexts["same_file"]["origins"] = [o._replace(call=deepcopy(o.call)) for o in contexts["same_file"]["origins"]]
    elif damage == "bool_ordinal":
        contexts["same_file"]["origins"] = [o._replace(call_index=False) for o in contexts["same_file"]["origins"]]
    elif damage == "legacy_second":
        for row in files["b."+suffix]["symbols"]: row.pop(IMPORT,None)
    elif damage == "source_hash_second": files["b."+suffix]["hash"] = "e"*64
    elif damage == "query_files_copy": query["files"] = deepcopy(files)
    elif damage == "no_query": query.clear()
    elif damage == "source_selector": focus["source_binding"] = "snapshot_match_live_unverified"
    if damage in {"root_primary","peer_primary","integer_primary"}:
        ref = "MAIN::"+("b." if damage=="peer_primary" else "a.")+suffix
        def qualify(planned,selected,record):
            return {key:(1 if damage=="integer_primary" else False) if key==ref else True for key in statuses}
    view = finish(values,qualify=qualify)
    if damage in {"peer_source","second_context","peer_primary","legacy_second","source_hash_second"}:
        assert edges(view) == [("B","A","same_file")], view
    else:
        assert not view["records"], view


@pytest.mark.parametrize("budget",[0,1,3,20,80,250,5000])
def test_one_work_allowance_is_shared_across_hops(samples,budget):
    values = context(samples["diamond"])
    view = finish(values,budget=budget)
    assert view["visited_records"] <= budget and view["shown"] <= 4
    if budget < 20: assert not view["records"]
    if budget == 5000: assert view["shown"] == 4


@pytest.mark.parametrize("limit",[1,2,3])
def test_global_edge_limit_and_rooted_pruning_do_not_dangle(samples,limit):
    view = finish(context(samples["diamond"],limit=limit),limit=limit)
    assert view["shown"] <= limit and view["whole_graph_completeness"] == "not_established"
    if view["records"]:
        view["records"].pop()
        view["omitted"] += 1
    work = prune_source_impact(view)
    ids = {n["id"] for n in view["nodes"]}
    basis = {s["id"] for s in view["sources"]}
    assert work > 0
    assert all(e["caller"] in ids and e["callee"] in ids for e in view["records"])
    assert all(n["basis"] in basis for n in view["nodes"])
    assert view["shown"] == len(view["records"])
    assert view["reached_depth"] <= 2


@pytest.mark.parametrize("depth",[True,False,0,3,-1,2.0,"2",None])
def test_invalid_depth_is_rejected_before_acquisition(monkeypatch,depth):
    from tools.mcp import server
    def forbidden(*args,**kw): raise AssertionError("Atlas must not be acquired")
    monkeypatch.setattr(server,"_raw_dir_for_target",forbidden)
    result = json.loads(server.get_state_flow(file="a.ts",symbol="A",source_depth=depth))
    assert result["status"] == "invalid_request"


def test_depth_two_requires_focus_and_policy_but_default_does_not(monkeypatch):
    from tools.mcp import server
    def forbidden(*args,**kw): raise AssertionError("Atlas must not be acquired")
    monkeypatch.setattr(server,"_raw_dir_for_target",forbidden)
    assert json.loads(server.get_state_flow(source_depth=2))["status"] == "invalid_request"
    original = server._state_flow_brief_policy
    monkeypatch.setattr(server,"_state_flow_brief_policy",lambda:{**original(),"source_impact":None})
    assert json.loads(server.get_state_flow(file="a.ts",source_depth=2))["status"] == "unavailable"


@pytest.mark.parametrize("partitioned",[False,True])
def test_actual_sqlite_mcp_depth_default_wire_and_held_observations(samples,tmp_path,monkeypatch,partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.atlas_io import AtlasRead
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.core import source_impact_projection as composer
    from tools.mcp import server
    sample = samples["chain"]
    atlas = deepcopy(sample[0])
    target = tmp_path/"target";target.mkdir()
    for rel,text in sample[1].items(): (target/rel).write_bytes(text.encode())
    atlas["MAIN"]["root_path"] = str(target)
    raw = tmp_path/"analysis"/".raw"
    store = ArtifactStore(raw_dir=raw);store.use_sqlite,store.backend=True,"hybrid_sqlite";store._ensure_schema()
    if partitioned: store.state_payload_inline_limit_bytes,store.state_payload_part_size_bytes=128,64
    store._save_payload_to_state_table("atlas",atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw/"codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda _:raw)
    monkeypatch.setattr(server,"_analysis_root_display",lambda _:str(target))
    native_read,native_meta = server._atlas_read,AtlasRead.file_metadata
    reads,metadata = [],[]
    def read(*args,**kw):
        answer = native_read(*args,**kw);reads.append(answer.identity);return answer
    def meta(self,project,rel):
        metadata.append((project,rel));return native_meta(self,project,rel)
    monkeypatch.setattr(server,"_atlas_read",read)
    monkeypatch.setattr(AtlasRead,"file_metadata",meta)
    def query(fmt="machine",**kw):
        reads.clear();metadata.clear()
        wire = server.get_state_flow(file="a."+sample[2],symbol="A",target_root=str(target),
                                     format=fmt,max_items=4,**kw)
        assert len(reads) == 1
        if fmt == "brief":
            from tools.tests.test_agent_artifact_query_contract import _assert_focused_wire_meter,_focused_brief_item
            assert _assert_focused_wire_meter(wire)["status"] == "pass"
            return _focused_brief_item(wire),wire
        assert server.context_budget_profile(wire,budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
        return json.loads(wire),wire
    plain,plain_wire = query()
    explicit,explicit_wire = query(source_depth=1)
    assert plain_wire == explicit_wire and VIEW not in explicit
    packet,_ = query(source_depth=2)
    view = packet.get(VIEW,{})
    assert edges(view) == [("B","A","same_file"),("C","B","import")], packet
    assert all(metadata.count(("MAIN",rel)) == 1 for rel in atlas["MAIN"]["files"])
    brief,_ = query("brief",source_depth=2)
    if brief.get(VIEW,{}).get("records"):
        assert edges(brief[VIEW]) == edges(view)[:brief[VIEW]["shown"]]
    native = server._state_flow_jsx_primary_record_matches
    def reject_peer(raw_dir,endpoint,record,cache,**kw):
        result = native(raw_dir,endpoint,record,cache,**kw)
        return False if endpoint["atlas_ref"]=="MAIN::b."+sample[2] else result
    monkeypatch.setattr(server,"_state_flow_jsx_primary_record_matches",reject_peer)
    rejected,_ = query(source_depth=2)
    assert edges(rejected[VIEW]) == [("B","A","same_file")]
    monkeypatch.setattr(server,"_state_flow_jsx_primary_record_matches",native)
    original_meter = server.context_budget_profile
    def omit(payload,**kw):
        result = original_meter(payload,**kw)
        return {**result,"status":"fail"} if '"'+VIEW+'":' in str(payload) else result
    monkeypatch.setattr(server,"context_budget_profile",omit)
    limited,_ = query(source_depth=2)
    assert not limited.get(VIEW,{}).get("records")
    monkeypatch.setattr(server,"context_budget_profile",original_meter)
    (target/("b."+sample[2])).write_bytes((sample[1]["b."+sample[2]]+"// drift").encode())
    drifted,_ = query(source_depth=2)
    assert edges(drifted[VIEW]) == [("B","A","same_file")]
    def forbidden(*args,**kw): raise AssertionError("Default must not compose")
    monkeypatch.setattr(composer,"project_source_impact",forbidden)
    assert VIEW not in query()[0]


@pytest.mark.parametrize("depth",[True,False,2.0,"2"])
def test_mcp_transport_does_not_coerce_depth_before_admission(monkeypatch,depth):
    import asyncio
    from mcp.server.fastmcp.exceptions import ToolError
    from tools.mcp import server
    acquired = []
    def acquire(*args,**kw):
        acquired.append(True)
        raise AssertionError("Invalid depth must not acquire target")
    monkeypatch.setattr(server,"_raw_dir_for_target",acquire)
    with pytest.raises(ToolError):
        asyncio.run(server.mcp._tool_manager.call_tool(
            "get_state_flow",{"file":"a.ts","symbol":"A","source_depth":depth},convert_result=False))
    assert not acquired


def test_mcp_registered_argument_and_role_preserve_explicit_depth(monkeypatch):
    import asyncio
    from tools.mcp import server
    from tools.validate_mcp_agent_surface import _mcp_tool_metadata
    assert "source_depth" in _mcp_tool_metadata()["get_state_flow"]["parameters"]
    calls = []
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda _:Path("unused"))
    def focused(*args,**kw):
        calls.append(kw);return {"status":"selected","source_impact_neighborhood":{"status":"unavailable"}}
    monkeypatch.setattr(server,"_focused_state_flow",focused)
    result = asyncio.run(server.mcp._tool_manager.call_tool("get_state_flow",
        {"file":"a.ts","symbol":"A","source_depth":2,"format":"machine"},convert_result=False))
    assert json.loads(result)["status"] == "selected"
    assert calls[-1]["source_depth"] == 2
    from tools.core.json_io import load_json_file
    role = load_json_file(ROOT/"config/mcp_tool_roles.json",{})["tools"]["get_state_flow"]
    assert role["role"] == "supporting_context" and role["mutates"] is False


@pytest.mark.parametrize("layout",["single","multiline","spaced"])
def test_signature_guard_accepts_equivalent_canonical_declarations(layout):
    import ast
    from tools.validate_mcp_agent_surface import _state_flow_signature_is_compatible
    parameters = 'project: str = "MAIN", max_items: int = 20, full: bool = False, target_root: str = "", format: str = "brief", file: str = "", symbol: str = "", source_depth: StrictInt = 1'
    if layout == "multiline": parameters = "\n    "+parameters.replace(", ",",\n    ")+"\n"
    if layout == "spaced": parameters = parameters.replace(" = ","=")
    node = ast.parse("def command("+parameters+"):\n    pass\n").body[0]
    assert _state_flow_signature_is_compatible(node.args)


@pytest.mark.parametrize("damage",[
    "root_scope","unbounded_full","not_brief","item_default","depth_default","bool_depth",
    "float_depth","coercing_depth","missing_depth","required_depth","renamed_scope","varargs",
])
def test_signature_guard_preserves_old_summary_defaults_and_new_strict_opt_in(damage):
    import ast
    from tools.validate_mcp_agent_surface import _state_flow_signature_is_compatible
    parameters = 'project: str = "MAIN", max_items: int = 20, full: bool = False, target_root: str = "", format: str = "brief", file: str = "", symbol: str = "", source_depth: StrictInt = 1'
    replacements = {
        "root_scope":('project: str = "MAIN"','project: str = "*"'),
        "unbounded_full":("full: bool = False","full: bool = True"),
        "not_brief":('format: str = "brief"','format: str = "json"'),
        "item_default":("max_items: int = 20","max_items: int = 2000"),
        "depth_default":("source_depth: StrictInt = 1","source_depth: StrictInt = 2"),
        "bool_depth":("source_depth: StrictInt = 1","source_depth: StrictInt = True"),
        "float_depth":("source_depth: StrictInt = 1","source_depth: StrictInt = 1.0"),
        "coercing_depth":("source_depth: StrictInt = 1","source_depth: int = 1"),
        "missing_depth":(", source_depth: StrictInt = 1",""),
        "required_depth":("source_depth: StrictInt = 1","*, source_depth: StrictInt"),
        "renamed_scope":('target_root: str = ""','target: str = ""'),
        "varargs":("source_depth: StrictInt = 1","source_depth: StrictInt = 1, **kwargs"),
    }
    parameters = parameters.replace(*replacements[damage])
    node = ast.parse("def command("+parameters+"):\n    pass\n").body[0]
    assert not _state_flow_signature_is_compatible(node.args)


from tools.tests.test_source_direct_call_witness import argument_samples, argument_context


@pytest.mark.parametrize("suffix",["ts","js"])
def test_argument_late_context_does_not_add_runtime_or_ordinary_graph_edges(argument_samples,suffix):
    from tools.core.source_reverse_same_file_relations import project_argument_parameter_companion
    focus,contexts,query,statuses,primary=argument_context(argument_samples,suffix,"Order",1)
    impact,views=project_source_impact(focus,contexts,query,statuses,primary_basis=primary,
        qualify=lambda *args:{ref:True for ref in statuses},limit=1,budget=10000)
    before=deepcopy(impact);base=views["source_same_file_upstream_relations"];base_before=deepcopy(base)
    planned,matches=query["_same_file_argument_plan"]
    section=project_argument_parameter_companion(planned,focus,query["files"],statuses,base,
        primary_basis=primary,primary_matches=matches,limit=1,budget=10000-impact["visited_records"])
    assert section["records"] and section["records"][0]["returned_parameter_binding_index"]==1
    assert impact==before and base==base_before
    assert all(e["family"]=="same_file" for e in impact["records"])
    assert section["argument_value_transfer"]=="not_established"


@pytest.mark.parametrize("suffix",["ts","js"])
def test_argument_companion_uses_only_remaining_work_and_retained_base(argument_samples,suffix):
    from tools.core.source_reverse_same_file_relations import project_argument_parameter_companion
    focus,contexts,query,statuses,primary=argument_context(argument_samples,suffix,"Make",1)
    impact,views=project_source_impact(focus,contexts,query,statuses,primary_basis=primary,
        qualify=lambda *args:{ref:True for ref in statuses},limit=1,budget=10000)
    planned,matches=query["_same_file_argument_plan"];base=views["source_same_file_upstream_relations"]
    before=deepcopy(base)
    for remaining in [0,1,2]:
        section=project_argument_parameter_companion(planned,focus,query["files"],statuses,base,
            primary_basis=primary,primary_matches=matches,limit=1,budget=remaining)
        assert not section["records"] and section["visited_records"]<=remaining
    empty={**base,"records":[]}
    section=project_argument_parameter_companion(planned,focus,query["files"],statuses,empty,
        primary_basis=primary,primary_matches=matches,limit=1,budget=10000)
    assert not section["records"] and base==before


def _navigation_sample(provider="ordinary_same_file"):
    from tools.core.source_call_origins import ParameterUseNavigationFrame
    from tools.core.source_returned_callable_relations import PARAMETER_USE_PROVIDER_PATHS
    from tools.core.source_relation_projection import source_relation_record
    basis={"target_ref":"LIB::factory.ts","source_hash":"a"*64,"ast_contract_version":"test-syntax-v1"}
    span={"start":0,"end":60,"line":1,"end_line":2}
    formal={"start":10,"end":12,"line":1,"end_line":1}
    def relation():
        return source_relation_record(0,{"owner":("callable_declaration",span),
            "formal":("parameter_declaration",formal)},[("declares_parameter","owner","formal")],
            endpoint_basis={"owner":basis,"formal":basis})
    use=relation()
    returned={"status":"partial","basis":deepcopy(PRIMARY),"records":[use]}
    parent_path=".".join(PARAMETER_USE_PROVIDER_PATHS[provider][:-1])
    parent=returned if parent_path=="source_returned_callable_relations" else {
        "status":"partial","basis":deepcopy(PRIMARY),"records":[relation()]}
    child={"status":"partial","records":[relation()]}
    child["records"][0]["parent_call"]={"view":parent_path,"record_index":0}
    child_key=PARAMETER_USE_PROVIDER_PATHS[provider][-1]
    parent[child_key]=child
    key=".".join(PARAMETER_USE_PROVIDER_PATHS[provider])
    path={"record_index":0,"supplied":{"view":key,"record_index":0},
          "use":{"view":"source_returned_callable_relations","record_index":0}}
    paths={"status":"partial","records":[path],"omitted":None}
    returned["parameter_use_paths"]=paths
    graph={"status":"partial","primary":deepcopy(PRIMARY),"root":17,"nodes":[
        {"id":17,"basis":7,"kind":"callable_declaration","span":span,"observed_depth":0}],
        "sources":[{"id":7,**basis}],"records":[],"reached_depth":0,"frontiers":[{"node":17,"reason":"unknown"}]}
    focus={"source_returned_callable_relations":returned,"source_impact_neighborhood":graph}
    focus[parent_path]=parent
    flags={"common":True,"provider":True}
    query={"root":"private fixture"}
    frame=ParameterUseNavigationFrame(focus,query,deepcopy(PRIMARY),deepcopy(basis),deepcopy(span),
        (deepcopy(path),),{key:(child,deepcopy(child["records"]),lambda:flags["provider"],
            parent,deepcopy(parent["records"]))},lambda:flags["common"],1)
    return focus,query,frame,flags


@pytest.mark.parametrize("provider",["scoped_returned_method","ordinary_same_file","imported_inline_arrow","workspace_imported_inline_arrow"])
def test_source_paths_attach_all_existing_providers(provider):
    from tools.core.source_impact_projection import project_source_impact_paths
    focus,query,frame,_=_navigation_sample(provider);before=deepcopy(focus)
    value=project_source_impact_paths(focus,query,frame,limit=4,budget=1000)
    assert value["shown"]==1 and value["status"]=="partial",value
    assert value["omitted"] is None and value["runtime_value_transfer"]=="not_established"
    assert value["records"][0]["anchor"]=={"impact_node":17,"use_owner_node":"owner"}
    assert focus==before  # no new BFS edge, depth change or input mutation


@pytest.mark.parametrize("case",["multiple","sparse_local_refs"])
def test_source_paths_reference_occurrences_and_sparse_ids(case):
    from tools.core.source_impact_projection import project_source_impact_paths
    focus,query,frame,_=_navigation_sample()
    paths=focus["source_returned_callable_relations"]["parameter_use_paths"]
    if case=="multiple":
        row=deepcopy(paths["records"][0]);row["record_index"]=9;paths["records"].append(row)
        frame=frame._replace(paths=tuple(deepcopy(paths["records"])))
    else:
        paths["records"][0]["record_index"]=9
        frame=frame._replace(paths=tuple(deepcopy(paths["records"])))
    value=project_source_impact_paths(focus,query,frame,limit=4,budget=1000)
    assert value["shown"]==(2 if case=="multiple" else 1),value
    assert value["records"][-1]["path_ref"]["record_index"]==9


@pytest.mark.parametrize("damage",["frame","query","primary","hash","ast","span","ambiguous",
    "duplicate_path","duplicate_source","parent_basis","supply"])
def test_source_paths_refuse_unqualified_or_mismatched_identity(damage):
    from tools.core.source_impact_projection import project_source_impact_paths
    focus,query,frame,_=_navigation_sample()
    graph=focus["source_impact_neighborhood"]
    if damage=="frame":frame=frame._asdict()
    elif damage=="query":query=deepcopy(query)
    elif damage=="primary":graph["primary"]["primary_identity"]="other"
    elif damage=="hash":graph["sources"][0]["source_hash"]="b"*64
    elif damage=="ast":graph["sources"][0]["ast_contract_version"]="other"
    elif damage=="span":graph["nodes"][0]["span"]={**graph["nodes"][0]["span"],"end":59}
    elif damage=="ambiguous":
        row=focus["source_returned_callable_relations"]["records"][0]
        row["nodes"].append({**deepcopy(row["nodes"][0]),"id":"another"})
    elif damage=="duplicate_path":
        paths=focus["source_returned_callable_relations"]["parameter_use_paths"]["records"]
        paths.append(deepcopy(paths[0]))
    elif damage=="duplicate_source":graph["sources"].append(deepcopy(graph["sources"][0]))
    elif damage=="parent_basis":
        next(iter(frame.parents.values()))[3]["basis"]["primary_identity"]="other"
    elif damage=="supply":
        next(iter(frame.parents.values()))[0]["records"][0]["parent_call"]["record_index"]=7
    value=project_source_impact_paths(focus,query,frame,limit=4,budget=1000)
    assert value["status"]=="unavailable" and not value["records"],value


@pytest.mark.parametrize("case",["common","provider","removed_parent","removed_path"])
def test_source_paths_keep_no_dangling_or_late_current_reference(case):
    from tools.core.source_impact_projection import project_source_impact_paths
    focus,query,frame,flags=_navigation_sample()
    if case in flags:flags[case]=False
    elif case=="removed_parent":focus.pop("source_same_file_upstream_relations")
    elif case=="removed_path":focus["source_returned_callable_relations"]["parameter_use_paths"]["records"]=[]
    before=deepcopy(focus)
    value=project_source_impact_paths(focus,query,frame,limit=4,budget=1000)
    assert not value["records"] and value["status"]=="unavailable",value
    assert before==focus


@pytest.mark.parametrize("budget",[0,1])
def test_source_paths_only_spend_remaining_shared_work(budget):
    from tools.core.source_impact_projection import project_source_impact_paths
    focus,query,frame,_=_navigation_sample()
    value=project_source_impact_paths(focus,query,frame,limit=1,budget=budget)
    assert value["visited_records"]<=budget and not value["records"]
