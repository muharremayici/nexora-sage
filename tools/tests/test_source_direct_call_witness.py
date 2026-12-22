"""Exact same-file call occurrences without runtime or reverse-view promotion."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import shutil

import pytest

from tools.core.artifact_store import get_adaptive_timeout
from tools.core.source_direct_call_contract import (
    KEY, PARENT, RAW_PARENT_FIELDS, ARGUMENT_KEY, direct_same_file_call_current, normalize_direct_same_file_calls,
)
from tools.core.source_coordinates import normalize_same_file_direct_calls
from tools.engines.generate_atlas import _normalize_polyglot_symbols, file_contract_is_current
from tools.tests.test_source_import_call_witness import info_for, named

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module", params=["ts", "js"])
def sample(tmp_path_factory, request):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    suffix = request.param
    directory = tmp_path_factory.mktemp("same-file-witness")
    text = ("// π🚀 exact capture\r\n"
        "function target(value) { return value; }\r\n"
        "const arrow = (value) => value; const expression = function local(value) { return value; };\r\n"
        "let mutable = (value) => value; const wrapped = ((value) => value);\r\n"
        "export function Caller(value) { target(value); target(value); arrow(value); expression(value); "
        "mutable(value); wrapped(value); (target)(value); target?.(value); "
        "{ const target = () => {}; target(value); } const inner = () => target(value); return inner; }\r\n"
        "export function Recursive(value) { Recursive(value); }\r\n"
        "export const OwnArrow = (value) => target(value);\r\n"
        "export function Empty() {}\r\n"
        "export function Capped(value) { "+"target(value);"*66+" }\r\n")
    cases = {
        "base":text,
        "index":("// π🚀 index scope\r\n"
            "const hidden=(value)=>value; const hiddenExpression=function internal(value){return value;};\r\n"
            "const α=(value)=>value; const useLocal=()=>hidden(1); export const Public=(value)=>hidden(value);\r\n"
            "let changed=(value)=>value; var legacy=(value)=>value; const wrapped=((value)=>value);\r\n"
            "const alias=hidden; const built=make(); const [destructured]=[(value)=>value];\r\n"
            "{const blocked=(value)=>value;} function Container(){const nested=(value)=>value;return nested;}\r\n"
            "export function Calls(value){hidden(value);hiddenExpression(value);α(value);}\r\n"),
        "index_duplicate":"const hidden=()=>{}; const hidden=()=>{}; export function Calls(){hidden();}",
        "duplicate":"const target=()=>{}; var target; export function Case(){target();}",
        "shadow":"function target(){} export function Case(target){target();}",
        "imported":"import {target} from './else'; export function Case(){target();}",
        "optional":"function target(){} export function Case(){target?.();}",
        "nested":"function target(){} export function Case(){return ()=>target();}",
        "diagnostic":"function target(){} export function Case(){target(;}",
    }
    if suffix=="ts":
        cases["type_collision"]="interface target {} const target=()=>{}; export function Case(){target();}"
        cases["declare"]="declare function target():void; export function Case(){target();}"
    paths=[]
    for key,source in cases.items():
        path=directory/(key+"."+suffix);path.write_bytes(source.encode());paths.append(str(path))
    run=subprocess.run([node,str(ROOT/"tools/engines/ast_sequencer.cjs"),"--batch-json","--batch-metrics",*paths],
        capture_output=True,text=True,encoding="utf-8",cwd=ROOT,timeout=get_adaptive_timeout(180))
    assert run.returncode==0,run.stderr
    results=json.loads(run.stdout)["results"]
    captures={key:(results[str(directory/(key+"."+suffix))],info_for(results[str(directory/(key+"."+suffix))],source,suffix),source)
        for key,source in cases.items()}
    return captures,suffix


def current(evidence,row,info):
    return direct_same_file_call_current(evidence,row[PARENT],row,source_hash=info["hash"],
        file_size=info["size"],line_count=info["loc"])


def test_same_line_calls_have_exact_spans_and_legacy_parent_is_unchanged(sample):
    captures,_=sample;raw,info,text=captures["base"]
    row=named(info["symbols"],"Caller");native=named(raw,"Caller")
    e=row[KEY];assert current(e,row,info)
    assert set(native[PARENT])==RAW_PARENT_FIELDS
    assert KEY not in row[PARENT] and KEY not in native[PARENT]
    assert [r["call_index"] for r in e["records"]]==list(range(7))
    assert [r["status"] for r in e["records"]]==["observed"]*4+["unsupported_shape"]*2+["observed"]
    assert e["records"][4]["reason"]=="target_declaration_unsupported"
    a,b=e["records"][:2]
    assert row[PARENT]["calls"][0]==row[PARENT]["calls"][1]
    assert a["spans"]["call"]!=b["spans"]["call"]
    assert a["spans"]["target_declaration"]==b["spans"]["target_declaration"]
    data=text.encode();assert data[a["spans"]["call"]["start"]:a["spans"]["call"]["end"]]==b"target(value)"
    assert a["spans"]["target_declaration"]["end"]<e["owner"]["start"]
    assert data[e["records"][-1]["spans"]["callee"]["start"]:e["records"][-1]["spans"]["callee"]["end"]]==b"target"
    assert e["records"][3]["initializer_kind"]=="typescript.SyntaxKind.FunctionExpression"
    assert e["offset_unit"]=="utf8_bytes"
    assert a["spans"]["call"]["start"]>native[KEY]["records"][0]["spans"]["call"]["start"]


@pytest.mark.parametrize("name",["Recursive","OwnArrow","Empty","Capped"])
def test_complete_native_outcomes_and_recursion(sample,name):
    captures,_=sample;_,info,_=captures["base"];row=named(info["symbols"],name);e=row[KEY]
    assert current(e,row,info)
    if name=="Capped":
        assert e["status"]=="incomplete_scan" and len(e["records"])==64 and e["omitted"]==2
        assert e["parent_call_count"]==64
    elif name=="Empty":
        assert e["status"]=="observed" and e["records"]==[]
    elif name=="Recursive":
        assert e["records"][0]["spans"]["target_declaration"]==e["owner"]
    else:assert len(e["records"])==1


@pytest.mark.parametrize("shape",["duplicate","shadow","imported","optional","nested","diagnostic","type_collision","declare"])
def test_native_ambiguity_and_unsupported_shapes_do_not_create_exact_positives(sample,shape):
    captures,_=sample
    if shape not in captures:
        pytest.skip("TypeScript-only grammar; no JavaScript observation claimed")
    _,info,_=captures[shape];row=named(info["symbols"],"Case");e=row[KEY]
    assert current(e,row,info)
    assert not any(r["status"]=="observed" for r in e["records"])
    if shape=="diagnostic":assert e["status"]=="unavailable"
    if shape=="type_collision" and e["records"]:
        assert e["records"][0]["reason"]=="target_top_level_name_ambiguous"


@pytest.mark.parametrize("damage",[
    "version","source","unit","ast","coverage","runtime","status","reason","count","bool_count",
    "bool_index","float_index","negative_index","orphan_index","duplicate_index","reorder",
    "missing_role","bool_span","float_span","overflow","line","owner","body","target_start",
    "parent_late","bad_late","syntax","initializer","unsupported_reason","parent_omitted"])
def test_full_prefix_corruption_is_never_current(sample,damage):
    captures,_=sample;_,original,_=captures["base"];info=deepcopy(original)
    row=named(info["symbols"],"Caller");e=row[KEY];first=e["records"][0]
    if damage=="version":e["version"]="old"
    elif damage=="source":e["source_hash"]="0"*64
    elif damage=="unit":e["offset_unit"]="utf16_code_units"
    elif damage=="ast":e["ast_contract_version"]="old"
    elif damage=="coverage":e["coverage"]="everything"
    elif damage=="runtime":e["runtime_execution"]="proven"
    elif damage=="status":e["status"]={}
    elif damage=="reason":e["reason"]="invented"
    elif damage=="count":e["parent_call_count"]+=1
    elif damage=="bool_count":e["parent_call_count"]=True
    elif damage=="bool_index":first["call_index"]=False
    elif damage=="float_index":first["call_index"]=0.0
    elif damage=="negative_index":first["call_index"]=-1
    elif damage=="orphan_index":first["call_index"]=9
    elif damage=="duplicate_index":e["records"][1]["call_index"]=0
    elif damage=="reorder":e["records"][0],e["records"][1]=e["records"][1],e["records"][0]
    elif damage=="missing_role":first["spans"].pop("callee")
    elif damage=="bool_span":first["spans"]["call"]["start"]=True
    elif damage=="float_span":first["spans"]["call"]["start"]=float(first["spans"]["call"]["start"])
    elif damage=="overflow":first["spans"]["call"]["end"]=info["size"]+1
    elif damage=="line":first["spans"]["call"]["line"]+=1
    elif damage=="owner":e["owner"]["end"]-=1
    elif damage=="body":e["body"]["start"]=e["owner"]["start"]-1
    elif damage=="target_start":first["spans"]["target_declaration"]["start"]+=1
    elif damage=="parent_late":row[PARENT]["calls"][-1]["target_start"]=True
    elif damage=="bad_late":e["records"][-1]["spans"]["callee"]["start"]=True
    elif damage=="syntax":first["syntax_kind"]="method"
    elif damage=="initializer":e["records"][2]["initializer_kind"]="call"
    elif damage=="unsupported_reason":e["records"][4]["reason"]="invented"
    elif damage=="parent_omitted":row[PARENT]["omitted"]=1
    assert not current(e,row,info)


@pytest.mark.parametrize("damage",["hash","unit","bad_late","parent","producer","missing","canonical","map"])
def test_raw_ingress_refuses_without_changing_parent(sample,damage):
    captures,_=sample;raw,info,text=captures["base"]
    row=deepcopy(named(raw,"Caller"));parent=deepcopy(named(info["symbols"],"Caller")[PARENT])
    if damage=="hash":row[KEY]["source_hash"]="0"*64
    elif damage=="unit":row[KEY]["offset_unit"]="utf8_bytes"
    elif damage=="bad_late":row[KEY]["records"][-1]["spans"]["callee"]["start"]=True
    elif damage=="parent":row[PARENT]["calls"][-1]["target_start"]=True
    elif damage=="producer":row["parserKind"]="other"
    elif damage=="missing":row.pop(KEY)
    elif damage=="canonical":row=deepcopy(named(info["symbols"],"Caller"))
    before=deepcopy(parent)
    out=normalize_direct_same_file_calls(row,parent,text,{} if damage=="map" else None)
    assert out["status"]=="unavailable" and out["reason"]=="contract_or_identity_invalid"
    assert not current(out,named(info["symbols"],"Caller"),info)
    assert parent==before


def test_file_ingress_uses_one_held_conversion_and_context(sample,monkeypatch):
    from tools.engines import generate_atlas as engine
    from tools.core import source_direct_call_contract as contract
    captures,suffix=sample;raw,_,text=captures["base"];before=deepcopy(raw)
    batches=[];contexts=[];parents=[]
    native_batch=engine._utf16_offsets_to_utf8_byte_offsets;native_context=engine._native_utf16_span_validator
    native_parent=engine.normalize_same_file_direct_calls
    def batch(text,offsets):
        values=list(offsets);batches.append(values);return native_batch(text,values)
    def context(text):contexts.append(1);return native_context(text)
    def parent(*args,**kwargs):parents.append(1);return native_parent(*args,**kwargs)
    def forbidden(*args,**kwargs):raise AssertionError("consumer repeated acquisition/conversion")
    monkeypatch.setattr(engine,"_utf16_offsets_to_utf8_byte_offsets",batch)
    monkeypatch.setattr(engine,"_native_utf16_span_validator",context)
    monkeypatch.setattr(engine,"normalize_same_file_direct_calls",parent)
    monkeypatch.setattr(contract,"_utf16_offsets_to_utf8_byte_offsets",forbidden)
    monkeypatch.setattr(contract,"_native_utf16_span_validator",forbidden)
    rows=engine._normalize_polyglot_symbols(raw,text,"typescript" if suffix=="ts" else "javascript")
    assert named(rows,"Caller")[KEY]["status"]=="observed"
    assert len(batches)==len(contexts)==1
    assert len(parents)==sum(PARENT in row for row in raw)
    assert raw==before


@pytest.mark.parametrize("variant",["current","missing","corrupt","old_empty","stale_child","unsupported","unrelated"])
def test_cache_readiness_is_feature_local_and_never_promotes_legacy(sample,variant):
    captures,_=sample;_,original,_=captures["base"];info=deepcopy(original)
    row=named(info["symbols"],"Caller");info["symbols"]=[row]
    if variant=="missing":row.pop(KEY)
    elif variant=="corrupt":row[KEY]["records"][-1]["call_index"]=True
    elif variant in {"old_empty","stale_child"}:
        row[PARENT].update(status="observed",calls=[],omitted=0)
        if variant=="old_empty":
            row.pop(KEY)
            row.pop(ARGUMENT_KEY,None)  # A genuinely old empty base has no dependent facet.
    elif variant=="unsupported":
        row.pop(ARGUMENT_KEY,None)  # Exercise the base capability without an inconsistent child.
        row[KEY]["records"]=[{"call_index":i,"status":"unsupported_shape","reason":"target_declaration_unsupported"} for i in range(len(row[PARENT]["calls"]))]
    elif variant=="unrelated":
        info["language"]="python";row.pop(KEY);row.pop(ARGUMENT_KEY,None)
    assert file_contract_is_current(info) is (variant in {"current","old_empty","unsupported","unrelated"})


def test_genuine_unavailable_reuses_but_invalid_normalization_does_not(sample):
    captures,_=sample;raw,info,text=captures["base"];row=deepcopy(named(raw,"Caller"))
    row[PARENT].update(status="unavailable",calls=[],omitted=0)
    row[KEY].update(status="unavailable",reason="single_file_binding_unavailable",records=[],parent_call_count=0,omitted=0)
    parent=normalize_same_file_direct_calls(row[PARENT],text,compiler_offsets=True)
    evidence=normalize_direct_same_file_calls(row,parent,text)
    outer=deepcopy(named(info["symbols"],"Caller"));outer[PARENT]=parent
    assert current(evidence,outer,info)
    row[KEY]["reason"]="contract_or_identity_invalid"
    assert not current(normalize_direct_same_file_calls(row,parent,text),outer,info)


@pytest.mark.parametrize("partitioned",[False,True])
def test_actual_sqlite_transport_preserves_the_exact_separate_companion(sample,tmp_path,partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.atlas_io import load_atlas_file_metadata
    captures,suffix=sample;_,info,_=captures["base"]
    store=ArtifactStore(raw_dir=tmp_path);store.use_sqlite,store.backend=True,"hybrid_sqlite";store._ensure_schema()
    if partitioned:store.state_payload_inline_limit_bytes,store.state_payload_part_size_bytes=128,64
    atlas={"MAIN":{"root_path":".","files":{"calls."+suffix:deepcopy(info)}}}
    store._save_payload_to_state_table("atlas",atlas);store._save_atlas_to_sqlite(atlas)
    loaded=load_atlas_file_metadata(tmp_path,"MAIN","calls."+suffix)
    assert loaded==info
    row=named(loaded["symbols"],"Caller");assert current(row[KEY],row,loaded)
    import sqlite3
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    with sqlite3.connect(native_filesystem_path(tmp_path / "codemaps.db")) as conn:
        statuses = dict(conn.execute("SELECT name,export_status FROM symbols"))
    assert statuses["target"] == statuses["arrow"] == statuses["expression"] == "local"
    assert statuses["Caller"] == "exported"


@pytest.mark.parametrize("name", ["hidden", "hiddenExpression", "α", "useLocal", "Public"])
def test_private_const_index_uses_native_declarations_and_truthful_exports(sample, name):
    from tools.core.state_flow import project_state_flow_focus
    captures, suffix = sample
    raw, info, text = captures["index"]
    native = named(raw, name)
    symbol = named(info["symbols"], name)
    assert native["exported"] is (name == "Public")
    assert native["exportKind"] == ("named" if name == "Public" else "local")
    assert symbol["exported"] is native["exported"] and symbol["export_kind"] == native["exportKind"]
    assert symbol["type"] == ("Hook" if name == "useLocal" else "Arrow")
    assert text.encode()[symbol["start"]:symbol["end"]].startswith(name.encode())
    atlas = {"MAIN": {"root_path": ".", "files": {"calls." + suffix: info}}}
    result = project_state_flow_focus(atlas, project="MAIN", file="calls." + suffix,
                                      symbol=name, max_items=8, scan_limit=50000)
    assert result["status"] == "selected"
    assert result["unknowns"]["absence_claim"] == "not_established"


@pytest.mark.parametrize("name", ["changed", "legacy", "wrapped", "alias", "built", "destructured", "blocked", "nested"])
def test_new_index_does_not_expand_mutable_wrapped_alias_or_nested_scope(sample, name):
    _, info, _ = sample[0]["index"]
    assert name not in {row["name"] for row in info["symbols"]}


def test_repeated_private_names_remain_ambiguous_occurrences(sample):
    from tools.core.state_flow import project_state_flow_focus
    _, info, _ = sample[0]["index_duplicate"]
    rows = [row for row in info["symbols"] if row["name"] == "hidden"]
    assert len(rows) == 2 and rows[0]["start"] != rows[1]["start"]
    result = project_state_flow_focus({"MAIN": {"files": {"calls.ts": info}}},
        project="MAIN", file="calls.ts", symbol="hidden", max_items=8, scan_limit=50000)
    assert result["status"] == "ambiguous" and result["matches"] == 2


@pytest.mark.parametrize("damage", ["current", "missing", "version", "scope", "source", "atlas", "ast",
                                   "reason", "status", "extra", "null_hash", "parser"])
def test_callable_scope_cache_identity_is_strict_and_language_local(sample, damage):
    _, original, _ = sample[0]["base"]
    info = deepcopy(original)
    evidence = info["callable_index_coverage"]
    if damage == "missing": info.pop("callable_index_coverage")
    elif damage == "version": evidence["version"] = "old"
    elif damage == "scope": evidence["scope"] = "all_functions"
    elif damage == "source": evidence["source_hash"] = "not-a-source-hash"
    elif damage == "atlas": evidence["atlas_source_hash"] = "0" * 64
    elif damage == "ast": evidence["ast_contract_version"] = "old"
    elif damage == "reason": evidence["reason"] = "parser_unavailable"
    elif damage == "status": evidence["status"] = "complete"
    elif damage == "extra": evidence["runtime"] = True
    elif damage == "null_hash": evidence["source_hash"] = None
    elif damage == "parser": info["parser_evidence"]["status"] = "degraded"
    assert file_contract_is_current(info) is (damage == "current")
    info["language"] = "python"
    assert file_contract_is_current(info)


@pytest.mark.parametrize("damage", ["current", "missing", "duplicate_meta", "version", "scope", "hash", "extra", "status", "parser"])
def test_callable_scope_normalizes_one_native_file_observation(sample, damage):
    import hashlib
    import jsonschema
    from tools.engines.generate_atlas import _callable_index_coverage
    from tools.core.source_direct_call_contract import callable_index_coverage_current
    raw, _, text = sample[0]["base"]
    raw = deepcopy(raw)
    meta = named(raw, "__file_meta__")
    evidence = meta["callableIndexCoverage"]
    if damage == "missing": meta.pop("callableIndexCoverage")
    elif damage == "duplicate_meta": raw.append(deepcopy(meta))
    elif damage == "version": evidence["version"] = "old"
    elif damage == "scope": evidence["scope"] = "all"
    elif damage == "hash": evidence["source_hash"] = "0" * 64
    elif damage == "extra": evidence["runtime"] = True
    elif damage == "status": evidence["status"] = "unavailable_parser"
    elif damage == "parser": meta["parserKind"] = "other"
    before = deepcopy(raw)
    atlas_hash = hashlib.md5(text.encode()).hexdigest()
    result = _callable_index_coverage(raw, text, atlas_hash)
    schema = json.loads((ROOT / "config/schemas/atlas.schema.json").read_bytes())
    jsonschema.validate(result, schema["$defs"]["callable_index_coverage"])
    assert callable_index_coverage_current(result, atlas_hash, parser_status="observed") is (damage == "current")
    assert raw == before
    if damage != "current": assert result["reason"] == "contract_or_identity_invalid"


def test_genuine_parser_diagnostic_scope_is_unavailable_not_complete(sample):
    from tools.engines.generate_atlas import _callable_index_coverage, _file_parser_evidence
    from tools.core.source_direct_call_contract import callable_index_coverage_current
    raw, info, text = sample[0]["diagnostic"]
    evidence = _callable_index_coverage(raw, text, info["hash"])
    parser = _file_parser_evidence(raw, "typescript")
    assert parser["status"] == "degraded"
    assert evidence["status"] == "unavailable" and evidence["reason"] == "parser_unavailable"
    assert callable_index_coverage_current(evidence, info["hash"], parser_status=parser["status"])
    assert not callable_index_coverage_current(evidence, info["hash"], parser_status="observed")


def test_existing_staged_and_final_lifts_share_the_current_file_guard(monkeypatch):
    import ast
    from tools.engines import generate_atlas as engine
    from tools.core import atlas_integrity, source_direct_call_contract as owner
    tree = ast.parse(Path(engine.__file__).read_text(encoding="utf-8-sig"))
    arguments = {node.args[0].id for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == "file_contract_is_current"
                 and node.args and isinstance(node.args[0], ast.Name)}
    assert {"staged", "cached"} <= arguments
    before = engine.atlas_staging_producer_contract(), atlas_integrity.generator_fingerprint()
    native_read = Path.read_bytes
    def changed(path):
        value = native_read(path)
        return value + b"\n# changed shared callable-index owner" if path.resolve() == Path(owner.__file__).resolve() else value
    monkeypatch.setattr(Path, "read_bytes", changed)
    after = engine.atlas_staging_producer_contract(), atlas_integrity.generator_fingerprint()
    assert before[0] != after[0] and before[1] != after[1]


@pytest.fixture(scope="module")
def argument_samples(tmp_path_factory):
    from tools.tests.test_source_import_call_witness import _returned_native_samples
    factory = ("// π🚀 first argument source\r\n"
        "import {Goal as importedArg} from './target';\r\n"
        "const handler=()=>1; const opaque=7; const alias=handler; let mutableArg=handler;\r\n"
        "const first=1,second=2; const {destructured}={destructured:handler};\r\n"
        "const duplicate=1; var duplicate;\r\n"
        "const Make=(fn,options={})=>()=>fn();\r\n"
        "function MakeFunction(fn){return function(){fn();};}\r\n"
        "const Order=(fn,later)=>()=>{later();fn();};\r\n"
        "const Unicode=(π)=>()=>π();\r\n"
        "function UseImplicit(){return Make(handler);}\r\n"
        "function UseFunction(){return MakeFunction(opaque);}\r\n"
        "function UseOrder(){return Order(alias);}\r\n"
        "function UseUnicode(){return Unicode(handler);}\r\n"
        "function UseWrapped(){return (Make)(handler);}\r\n"
        "function Repeated(){Make(handler);Make(handler);}\r\n"
        "function CappedArguments(){"+"Make(handler);"*66+"}\r\n"
        "function NoArgument(){Make();} function ManyArguments(){Make(handler,opaque);}\r\n"
        "function SpreadArgument(){Make(...[handler]);} function InlineArgument(){Make(()=>0);}\r\n"
        "function MutableArgument(){Make(mutableArg);} function ImportedArgument(){Make(importedArg);}\r\n"
        "function LocalArgument(){const handler=()=>0;Make(handler);}\r\n"
        "function MultiDeclaration(){Make(first);} function DestructuredArgument(){Make(destructured);}\r\n"
        "function DuplicateArgument(){Make(duplicate);}\r\n"
        "function Default(fn=handler){return ()=>fn();} function DefaultFormal(){Default(handler);}\r\n"
        "function Rest(...fn){return ()=>fn();} function RestFormal(){Rest(handler);}\r\n"
        "function Destructured({fn}){return ()=>fn();} function DestructuredFormal(){Destructured(handler);}\r\n"
        "function Duplicate(fn,fn){return ()=>fn();} function DuplicateFormal(){Duplicate(handler);}\r\n"
        "function Ordinary(value){return value;} function UseOrdinary(){Ordinary(handler);}\r\n"
        "function Shadow(Make){Make(handler);} function OptionalCall(){Make?.(handler);}\r\n"
        "function MemberCall(){object.Make(handler);} function Nested(){return ()=>Make(handler);}\r\n"
        "function EscapedArgument(){Make(h"+chr(92)+"u0061ndler);}\r\n")
    typed = ("function TypedOptional(fn?:()=>void){return ()=>fn();} function OptionalFormal(){TypedOptional(handler);}\n"
             "function TypedThis(this:unknown,fn:()=>void){return ()=>fn();} function ThisFormal(){TypedThis(handler);}\n")
    return _returned_native_samples(tmp_path_factory,factory,typed_factory=typed,tag="argument-parameter")


def argument_row(samples,suffix,caller):
    return named(samples[suffix]["atlas"]["MAIN"]["files"]["factory."+suffix]["symbols"],caller)


def argument_context(samples,suffix,root="Make",limit=4):
    from tools.core.state_flow import project_state_flow_focus
    atlas=deepcopy(samples[suffix]["atlas"]);same,imports,query={},{},{}
    focus=project_state_flow_focus(atlas,project="MAIN",file="factory."+suffix,symbol=root,
        max_items=limit,scan_limit=50000,_deferred_same_file_calls=same,
        _deferred_reverse_imports=imports,_source_query_context=query)
    assert focus["status"]=="selected"
    focus["source_binding"]="snapshot_and_live_match"
    statuses={"MAIN::"+rel:{"resolved_node":"MAIN::"+rel,"target_file":rel,
        "source_snapshot_hash":row["hash"],"source_snapshot_status":"ok","drift_check_status":"match",
        "inside_root":True,"exists":True,"indexed":True} for rel,row in query["files"].items()}
    primary={"storage_namespace":"/authored/raw","primary_source":"sqlite_primary","primary_identity":"a"*64}
    return focus,{"same_file":same,"import":imports},query,statuses,primary


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("caller",["UseImplicit","UseFunction","UseOrder","UseUnicode","UseWrapped","Repeated","CappedArguments"])
def test_argument_native_exact_source_companion(argument_samples,suffix,caller):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY,argument_parameter_current
    sample=argument_samples[suffix];info=sample["atlas"]["MAIN"]["files"]["factory."+suffix]
    row=argument_row(argument_samples,suffix,caller);e=row[ARGUMENT_KEY]
    assert argument_parameter_current(e,row[KEY],row[PARENT],row,source_hash=info["hash"],
        file_size=info["size"],line_count=info["loc"])
    assert len(e["records"])==len(row[KEY]["records"])
    assert all(r["status"]=="observed" for r in e["records"])
    assert all(r["argument_index"]==r["formal_parameter_index"]==0 for r in e["records"])
    assert all(r["source_const_binding_kind"]=="source_file_const_identifier" for r in e["records"])
    data=sample["texts"]["factory."+suffix].encode()
    for r in e["records"]:
        for role,name in [("argument_reference",r["argument_name"]),("argument_binding",r["argument_name"]),
                          ("parameter_binding",r["parameter_name"])]:
            s=r["spans"][role];assert data[s["start"]:s["end"]].decode()==name
    if caller=="Repeated":
        assert e["records"][0]["spans"]["argument_reference"]!=e["records"][1]["spans"]["argument_reference"]
    if caller=="CappedArguments":assert len(e["records"])==64 and e["omitted"]==2
    if caller=="UseFunction":assert e["records"][0]["argument_name"]=="opaque" # callability is unknown.


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("caller",["NoArgument","ManyArguments","SpreadArgument","InlineArgument","MutableArgument",
    "ImportedArgument","LocalArgument","MultiDeclaration","DestructuredArgument","DuplicateArgument",
    "DefaultFormal","RestFormal","DestructuredFormal","DuplicateFormal","EscapedArgument"])
def test_argument_native_refusals_preserve_base(argument_samples,suffix,caller):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY,argument_parameter_current
    info=argument_samples[suffix]["atlas"]["MAIN"]["files"]["factory."+suffix]
    row=argument_row(argument_samples,suffix,caller)
    assert direct_same_file_call_current(row[KEY],row[PARENT],row,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])
    assert argument_parameter_current(row[ARGUMENT_KEY],row[KEY],row[PARENT],row,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])
    assert row[KEY]["records"] and row[KEY]["records"][0]["status"]=="observed"
    assert row[ARGUMENT_KEY]["records"][0]["status"]=="unsupported_shape"


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("damage",["version","source","unit","coverage","runtime","parent_count","bool_index","formal_index",
    "argument_index","missing_role","bool_span","overflow","call_outside","parameter_outside","binding_outside",
    "row_extra","record_missing","base_corrupt"])
def test_argument_companion_corruption_never_certifies_new_fact(argument_samples,suffix,damage):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY,argument_parameter_current
    info=deepcopy(argument_samples[suffix]["atlas"]["MAIN"]["files"]["factory."+suffix])
    row=named(info["symbols"],"UseImplicit");e=row[ARGUMENT_KEY];r=e["records"][0]
    if damage=="version":e["version"]="old"
    elif damage=="source":e["source_hash"]="0"*64
    elif damage=="unit":e["offset_unit"]="utf16_code_units"
    elif damage=="coverage":e["coverage"]="all"
    elif damage=="runtime":e["runtime_execution"]="proved"
    elif damage=="parent_count":e["parent_call_count"]+=1
    elif damage=="bool_index":r["call_index"]=False
    elif damage=="formal_index":r["formal_parameter_index"]=True
    elif damage=="argument_index":r["argument_index"]=1
    elif damage=="missing_role":r["spans"].pop("parameter_binding")
    elif damage=="bool_span":r["spans"]["argument_binding"]["start"]=True
    elif damage=="overflow":r["spans"]["argument_declaration"]["end"]=info["size"]+1
    elif damage=="call_outside":r["spans"]["argument_reference"]=deepcopy(r["spans"]["argument_binding"])
    elif damage=="parameter_outside":r["spans"]["parameter_declaration"]=deepcopy(r["spans"]["argument_declaration"])
    elif damage=="binding_outside":r["spans"]["parameter_binding"]=deepcopy(r["spans"]["argument_binding"])
    elif damage=="row_extra":r["runtime_target"]="handler"
    elif damage=="record_missing":e["records"]=[]
    elif damage=="base_corrupt":row[KEY]["version"]="old"
    assert not argument_parameter_current(e,row[KEY],row[PARENT],row,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])
    if damage!="base_corrupt":assert direct_same_file_call_current(row[KEY],row[PARENT],row,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("damage",["argument_name","parameter_name","extra","missing","raw_span"])
def test_argument_held_text_normalization_and_legacy_base(argument_samples,suffix,damage):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY,normalize_direct_call_companions
    sample=argument_samples[suffix];raw=deepcopy(named(sample["raw"]["factory."+suffix],"UseImplicit"))
    content=sample["texts"]["factory."+suffix]
    parent=normalize_same_file_direct_calls(raw[PARENT],content,compiler_offsets=True)
    original=normalize_direct_same_file_calls(raw,parent,content)
    e=raw[ARGUMENT_KEY]
    if damage=="argument_name":e["records"][0]["argument_name"]="other"
    elif damage=="parameter_name":e["records"][0]["parameter_name"]="other"
    elif damage=="extra":e["unknown"]=True
    elif damage=="missing":raw.pop(ARGUMENT_KEY)
    elif damage=="raw_span":e["records"][0]["spans"]["argument_reference"]["end"]-=1
    result=normalize_direct_call_companions(raw,parent,content)
    assert result[KEY]==original
    if damage=="missing":assert ARGUMENT_KEY not in result
    else:assert result[ARGUMENT_KEY]["status"]=="unavailable"


@pytest.mark.parametrize("suffix",["ts","js"])
def test_argument_new_fact_is_independently_current_and_base_shapes_unchanged(argument_samples,suffix):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY
    sample=argument_samples[suffix];info=deepcopy(sample["atlas"]["MAIN"]["files"]["factory."+suffix])
    assert file_contract_is_current(info)
    raw=named(sample["raw"]["factory."+suffix],"UseImplicit")
    assert set(raw[PARENT])==RAW_PARENT_FIELDS
    assert ARGUMENT_KEY not in raw[PARENT] and ARGUMENT_KEY not in raw[KEY]
    named(info["symbols"],"UseImplicit")[ARGUMENT_KEY]["version"]="old"
    assert not file_contract_is_current(info)


@pytest.mark.parametrize("caller",["OptionalFormal","ThisFormal"])
def test_argument_typescript_pseudo_and_optional_formals_are_refused(argument_samples,caller):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY
    row=argument_row(argument_samples,"ts",caller)
    assert row[KEY]["records"][0]["status"]=="observed"
    assert row[ARGUMENT_KEY]["records"][0]=={"call_index":0,"status":"unsupported_shape","reason":"formal_parameter_unsupported"}


@pytest.fixture(scope="module")
def caller_parameter_samples(tmp_path_factory):
    from tools.tests.test_source_import_call_witness import _returned_native_samples
    factory = ("// π🚀 caller ownership\r\n"
        "const sentinel=()=>0;\r\n"
        "function Make(fn){return function(){fn();return {"
        "run(next){return Make(next);},skip(next=sentinel){return Make(next);},"
        "captured(){return Make(fn);},nested(next){const local=()=>Make(next);return local;},"
        "async wait(next){return Make(next);},get value(){return Make(sentinel);},"
        "['computed'](next){return Make(next);}};};}\r\n"
        "function EmptyRoot(){return function(){return {run(next){return Make(next);}};};}\r\n"
        "const Branch=(fn)=>()=>{fn();try{return {then(next){return Branch(next);}};}"
        "catch(e){return {then(next){return Branch(next);}};}};\r\n"
        "const Capped=(fn)=>()=>{"+"fn();" * 65+
        "return {run(next){return Capped(next);}};};\r\n"
        "function Wrap(next){return Make(next);} "
        "const WrapArrow=(next)=>Make(next); const WrapExpression=function(next){return Make(next);};\r\n"
        "function Mixed(next){Make(sentinel);return Make(next);} "
        "function Reassigned(next){next=sentinel;return Make(next);} "
        "function Unicode(π){return Make(π);}\r\n"
        "function DefaultCaller(next=sentinel){return Make(next);} "
        "function RestCaller(...next){return Make(next);} "
        "function DestructuredCaller({next}){return Make(next);} "
        "function LocalCaller(next){let local=next;return Make(local);} "
        "function EscapedCaller(next){return Make(n"+chr(92)+"u0065xt);} "
        "function MultiCaller(next){return Make(next,sentinel);}\r\n")
    return _returned_native_samples(tmp_path_factory,factory,tag="caller-parameter-scoped")


@pytest.fixture(scope="module")
def compact_scoped_samples(tmp_path_factory):
    from tools.tests.test_source_import_call_witness import _returned_native_samples
    return _returned_native_samples(tmp_path_factory,
        "export function makeHandler(handler){return function(){handler();"
        "return {run(next){return makeHandler(next);}};};}\n", tag="compact-scoped")


@pytest.fixture(scope="module")
def compact_caller_parameter_samples(tmp_path_factory):
    from tools.tests.test_source_import_call_witness import _returned_native_samples
    return _returned_native_samples(tmp_path_factory,
        "export function makeHandler(handler){return function(){handler();};}"
        "function Forward(next){return makeHandler(next);}", tag="compact-caller-parameter")


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("caller",["Wrap","WrapArrow","WrapExpression","Mixed","Reassigned","Unicode"])
def test_caller_parameter_exact_origin(caller_parameter_samples,suffix,caller):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY,ARGUMENT_V2_VERSION,argument_parameter_current
    sample=caller_parameter_samples[suffix];info=sample["atlas"]["MAIN"]["files"]["factory."+suffix]
    row=named(info["symbols"],caller);e=row[ARGUMENT_KEY]
    assert argument_parameter_current(e,row[KEY],row[PARENT],row,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])
    assert e["version"]==ARGUMENT_V2_VERSION
    r=e["records"][-1]
    assert r["source_binding_kind"]=="immediate_caller_required_parameter"
    assert r["spans"]["argument_declaration"]==r["spans"]["argument_binding"] # untyped plain formal
    assert row["start"]<=r["spans"]["argument_declaration"]["start"]<e["body"]["start"]
    if caller=="Mixed":assert e["records"][0]["source_binding_kind"]=="source_file_const_identifier"


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("caller",["DefaultCaller","RestCaller","DestructuredCaller","LocalCaller","EscapedCaller","MultiCaller"])
def test_caller_parameter_origin_refusals(caller_parameter_samples,suffix,caller):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY
    row=argument_row(caller_parameter_samples,suffix,caller)
    assert row[KEY]["records"][0]["status"]=="observed"
    assert row[ARGUMENT_KEY]["records"][0]["status"]=="unsupported_shape"


@pytest.mark.parametrize("suffix",["ts","js"])
def test_scoped_method_native_ownership(caller_parameter_samples,suffix):
    from tools.core.returned_callable_source_contract import KEY as RKEY,SCOPED_KEY,scoped_calls_current
    sample=caller_parameter_samples[suffix];info=sample["atlas"]["MAIN"]["files"]["factory."+suffix]
    root=named(info["symbols"],"Make");e=root[SCOPED_KEY]
    assert scoped_calls_current(e,root[RKEY],root,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"]),e
    assert [o["name"] for o in e["owners"]]==["run","skip","captured"]
    assert [r["argument"]["status"] for r in e["records"]]==["observed","unsupported_shape","unsupported_shape"]
    assert len(root[RKEY]["records"])==1 and root[RKEY]["records"][0]["family"]=="outer_parameter"
    assert len(root[RKEY]["outer_parameter_bindings"])==1
    empty=named(info["symbols"],"EmptyRoot")
    assert empty[RKEY]["records"]==[] and len(empty[SCOPED_KEY]["records"])==1
    branch=named(info["symbols"],"Branch")[SCOPED_KEY]
    assert [o["name"] for o in branch["owners"]]==["then","then"]
    assert branch["owners"][0]["spans"]["declaration"]!=branch["owners"][1]["spans"]["declaration"]
    capped=named(info["symbols"],"Capped")[SCOPED_KEY]
    assert capped["records"]==[] and capped["owners"]==[] and capped["omitted"]==1


@pytest.mark.parametrize("damage",["hash","version","body","root","index","tail","method_alias","prefix"])
def test_scoped_method_corrupt_carrier(caller_parameter_samples,damage):
    from tools.core.returned_callable_source_contract import KEY as RKEY,SCOPED_KEY,scoped_calls_current
    info=deepcopy(caller_parameter_samples["ts"]["atlas"]["MAIN"]["files"]["factory.ts"])
    root=named(info["symbols"],"Make");e=root[SCOPED_KEY]
    if damage=="hash":e["source_hash"]="0"*64
    elif damage=="version":e["version"]="old"
    elif damage=="body":e["owners"][0]["spans"]["body"]=deepcopy(root[RKEY]["owner"])
    elif damage=="root":e["callback"]=deepcopy(e["owner"])
    elif damage=="index":e["records"][0]["owner_index"]=True
    elif damage=="tail":e["records"][-1]["spans"]["call"]["end"]=info["size"]+1
    elif damage=="method_alias":e["owners"][1]["spans"]=deepcopy(e["owners"][0]["spans"])
    elif damage=="prefix":e["call_count"]+=1
    assert not scoped_calls_current(e,root[RKEY],root,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])


def test_scoped_bad_argument_preserves_native_base(caller_parameter_samples):
    from tools.core.returned_callable_source_contract import KEY as RKEY,SCOPED_KEY,normalize_scoped_calls
    sample=caller_parameter_samples["ts"];raw=deepcopy(named(sample["raw"]["factory.ts"],"Make"))
    raw[SCOPED_KEY]["records"][0]["argument"]["spans"]["argument_binding"]["end"]=10**9
    text=sample["texts"]["factory.ts"];e=normalize_scoped_calls(raw,text)
    assert e["status"]=="observed" and e["records"][0]["status"]=="observed"
    assert e["records"][0]["argument"]["status"]=="unavailable"
    assert e["records"][1]["argument"]["status"]=="unsupported_shape"


def test_scoped_generic_renamed_occurrences(caller_parameter_samples):
    # The independent Branch factory uses different identifiers and repeated method names.
    from tools.core.returned_callable_source_contract import SCOPED_KEY
    rows=named(caller_parameter_samples["ts"]["atlas"]["MAIN"]["files"]["factory.ts"]["symbols"],"Branch")[SCOPED_KEY]["records"]
    assert len(rows)==2 and all(r["target_name"]=="Branch" for r in rows)
    assert all(r["argument"]["source_binding_kind"]=="immediate_caller_required_parameter" for r in rows)
    assert rows[0]["argument"]["spans"]["argument_binding"]!=rows[1]["argument"]["spans"]["argument_binding"]
