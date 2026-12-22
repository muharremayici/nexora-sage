"""Direct named-import call occurrence proof, not runtime or reverse-graph proof."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.polyglot_imports import extract_module_root_import_call_evidence
from tools.core.source_import_call_contract import (
    KEY, ARGUMENT_KEY, ROW_LIMIT, direct_named_import_call_current, normalize_direct_named_import_calls,
)
from tools.engines.generate_atlas import _normalize_polyglot_symbols, file_contract_is_current, _callable_index_coverage

ROOT = Path(__file__).resolve().parents[2]


def named(rows, name):
    return next(row for row in rows if row.get("name") == name)


def parse(path, text):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    path.write_bytes(text.encode("utf-8"))
    request = json.dumps({"protocolVersion":1, "requestId":"direct-import-fixture", "paths":[str(path)]})
    shutdown = json.dumps({"command":"shutdown", "requestId":"done"})
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"), "--worker-jsonl"],
                         input=request+"\n"+shutdown+"\n", cwd=ROOT,
                         capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    envelope = json.loads(run.stdout.splitlines()[0])
    assert not envelope.get("error"), envelope.get("error")
    return envelope["results"][str(path)]


def authored_empty_returned_coverage(source_hash):
    """Authored empty-scope test metadata; never native parser evidence."""
    from tools.core.returned_callable_source_contract import VERSION, COVERAGE
    return {"version": VERSION, "scope": COVERAGE, "status": "observed", "reason": "",
            "source_hash": source_hash, "atlas_source_hash": source_hash,
            "ast_contract_version": AST_CONTRACT_VERSION}


def info_for(raw, text, suffix):
    from tools.core.returned_callable_source_contract import COVERAGE_KEY, normalize_returned_coverage
    return {"hash": hashlib.sha256(text.encode()).hexdigest(), "size": len(text.encode()),
            "loc": text.count("\n") + 1, "language": "typescript" if suffix == "ts" else "javascript",
            "ast_contract_version": AST_CONTRACT_VERSION, "project_key": "MAIN",
            "atlas_rel_path": "calls." + suffix, "workspace_rel": "calls." + suffix,
            "repo_relative_path": "calls." + suffix, "target_ref": "MAIN::calls." + suffix,
            "callable_index_coverage": _callable_index_coverage(raw, text, hashlib.sha256(text.encode()).hexdigest()),
            COVERAGE_KEY: normalize_returned_coverage(raw, text, hashlib.sha256(text.encode()).hexdigest()),
            "module_root_import_call_evidence": extract_module_root_import_call_evidence(raw),
            "parser_evidence": {"status": "observed", "parser_kind": "typescript_compiler_api",
                                "reported_by_adapter": True},
            "symbols": _normalize_polyglot_symbols(raw, text,
                "typescript" if suffix == "ts" else "javascript")}


@pytest.fixture(scope="module", params=["ts", "js"])
def sample(tmp_path_factory, request):
    suffix = request.param
    directory = tmp_path_factory.mktemp("direct-import-witness")
    text = ("// π🚀 same capture\r\n"
            "import {save as first, save as second} from './writer';\r\n"
            "import {save as escaped} from './wr\\u0069ter'; import {bus} from './writer';\r\n"
            "import fallback from './writer'; import * as ns from './writer';\r\n"
            "import {default as alt} from './writer';\r\n"
            "export function Direct(value) { first(value); first(value); second(value); return (first)(value); }\r\n"
            "export const Arrow = (value) => second(value);\r\n"
            "export function Later(value) { after(value); }\r\n"
            "import {save as after} from './writer';\r\n"
            "export function Excluded(value) { fallback(value); ns.save(value); alt(value); first?.(value);"
            " bus.emit('go'); const inner=()=>second(value); return inner; }\r\n"
            "export function Shadow(first) { first(1); }\r\n"
            "export function Escaped(value) { escaped(value); }\r\n"
            "export function Empty() {}\r\n"
            "class Worker { work(value) { first(value); } }\r\n"

            "export function Capped(value) { " + "first(value);" * 66 + " }\r\n")
    raw = parse(directory / ("calls." + suffix), text)
    return raw, info_for(raw, text, suffix), text, suffix


def current(evidence, row, info):
    return direct_named_import_call_current(evidence, row["import_call_evidence"], row,
        source_hash=info["hash"], file_size=info["size"], line_count=info["loc"])


def test_same_line_aliases_and_raw_tokens_keep_exact_occurrences(sample):
    raw, info, text, _ = sample
    row = named(info["symbols"], "Direct"); evidence = row[KEY]
    assert current(evidence, row, info)
    assert evidence["status"] == "observed" and evidence["omitted"] == 0
    assert [r["call_index"] for r in evidence["records"]] == [0, 1, 2, 3]
    assert len({r["spans"]["call"]["start"] for r in evidence["records"]}) == 4
    first, repeated, alias, wrapped = evidence["records"]
    assert first["binding"] == repeated["binding"]
    assert first["spans"]["import_binding"] == repeated["spans"]["import_binding"]
    assert alias["binding"]["localName"] == "second"
    assert alias["spans"]["import_binding"] != first["spans"]["import_binding"]
    data = text.encode("utf-8")
    span = first["spans"]["module_specifier"]
    assert data[span["start"]:span["end"]] == b"'./writer'"
    assert first["binding"]["source"] == "./writer"
    assert data[first["spans"]["call"]["start"]:first["spans"]["call"]["end"]] == b"first(value)"
    assert data[wrapped["spans"]["callee"]["start"]:wrapped["spans"]["callee"]["end"]] == b"first"
    native = named(raw, "Direct")["import_call_evidence"][KEY]
    assert native["offset_unit"] == "utf16_code_units"
    assert first["spans"]["call"]["start"] > native["records"][0]["spans"]["call"]["start"]
    assert KEY not in row["import_call_evidence"]
    assert evidence["ast_contract_version"] == AST_CONTRACT_VERSION


@pytest.mark.parametrize("name", ["Arrow", "Later", "Empty", "Shadow", "Escaped", "Excluded", "Capped"])
def test_complete_supported_and_unsupported_outcomes_are_current(sample, name):
    _, info, _, _ = sample
    row = named(info["symbols"], name); evidence = row[KEY]
    assert current(evidence, row, info)
    if name == "Excluded":
        assert all(r["status"] == "unsupported_shape" for r in evidence["records"])
        assert {r["reason"] for r in evidence["records"]} == {
            "not_named_import", "member_call", "default_export_slot", "optional_call"}
    elif name == "Capped":
        assert evidence["status"] == "incomplete_scan"
        assert len(evidence["records"]) == ROW_LIMIT and evidence["omitted"] == 2
        assert evidence["parent_call_count"] == 66
    elif name in {"Empty", "Shadow", "Escaped"}:
        assert evidence["status"] == "observed" and evidence["records"] == []
    else:
        assert len(evidence["records"]) == 1 and evidence["records"][0]["status"] == "observed"


@pytest.mark.parametrize("damage", [
    "version", "source", "unit", "ast", "coverage", "reason", "runtime", "status_shape",
    "missing_role", "bool_span", "float_span", "overflow_span", "line", "owner", "body",
    "bool_index", "float_index", "orphan_index", "duplicate_index", "reordered_rows",
    "parent_count", "bool_count", "omitted", "binding", "parent_revision", "parent_source",
    "parent_kind_shape", "parent_member_shape", "parent_nested_bool", "parent_optional_shape",
    "unsupported_positive", "unsupported_missing_reason", "extra_key",
    "outer_start_float", "outer_end_float", "outer_line_float", "outer_end_line_float",
])
def test_guard_refusals_do_not_change_parent(sample, damage):
    _, info, _, _ = sample
    row = deepcopy(named(info["symbols"], "Direct")); evidence = row[KEY]
    parent = row["import_call_evidence"]
    first = evidence["records"][0]
    if damage.startswith("outer_"):
        key = damage[len("outer_"):-len("_float")]
        row[key] = float(row[key])
    elif damage in {"version", "unit", "ast", "coverage", "runtime"}:
        key = {"unit":"offset_unit", "ast":"ast_contract_version"}.get(damage, damage)
        evidence[key] = "wrong"
    elif damage == "source": evidence["source_hash"] = "0"*64
    elif damage == "reason": evidence["reason"] = "unexpected"
    elif damage == "status_shape": evidence["status"] = []
    elif damage == "missing_role": first["spans"].pop("callee")
    elif damage in {"bool_span", "float_span", "overflow_span"}:
        first["spans"]["call"]["start"] = {"bool_span":True, "float_span":1.0, "overflow_span":info["size"]+1}[damage]
    elif damage == "line": first["spans"]["call"]["line"] += 1
    elif damage == "owner": evidence["owner"]["start"] += 1
    elif damage == "body": evidence["body"] = deepcopy(first["spans"]["callee"])
    elif damage in {"bool_index", "float_index", "orphan_index"}:
        first["call_index"] = {"bool_index":False, "float_index":0.0, "orphan_index":123}[damage]
    elif damage == "duplicate_index": evidence["records"][1]["call_index"] = 0
    elif damage == "reordered_rows": evidence["records"].reverse()
    elif damage == "parent_count": evidence["parent_call_count"] += 1
    elif damage == "bool_count": evidence["parent_call_count"] = True
    elif damage == "omitted": evidence["omitted"] = 1
    elif damage == "binding": first["binding"]["localName"] = "second"
    elif damage == "parent_revision": parent["binding_admission_version"] = "old"
    elif damage == "parent_source": parent["calls"][0]["source"] = "./other"
    elif damage == "parent_kind_shape": parent["calls"][0]["kind"] = []
    elif damage == "parent_member_shape": parent["calls"][0]["member"] = {}
    elif damage == "parent_nested_bool": parent["calls"][0]["nested_callable_depth"] = False
    elif damage == "parent_optional_shape": parent["calls"][0]["optional"] = "false"
    elif damage == "unsupported_positive": parent["calls"][0]["optional"] = True
    elif damage == "unsupported_missing_reason":
        first.clear();first.update(call_index=0,status="unsupported_shape",reason=None)
    else: evidence["extra"] = True
    before = deepcopy(row)
    assert not current(evidence, row, info)
    assert row == before


@pytest.mark.parametrize("damage", ["missing", "wrong_hash", "bad_offset", "bad_ordinal", "bad_status", "bad_binding"])
def test_raw_refusal_preserves_generic_and_specialized_lanes(sample, damage):
    raw, _, text, suffix = sample
    broken = deepcopy(raw); row = named(broken, "Direct"); parent = row["import_call_evidence"]
    if damage == "missing": parent[KEY].pop("version")
    elif damage == "wrong_hash": parent[KEY]["source_hash"] = "0"*64
    elif damage == "bad_offset": parent[KEY]["records"][0]["spans"]["callee"]["end"] = 10**12
    elif damage == "bad_ordinal": parent[KEY]["records"][1]["call_index"] = 0
    elif damage == "bad_status": parent[KEY]["status"] = {}
    else: parent[KEY]["records"][0]["binding"]["source"] = "wrong"
    original_parent = {k:v for k,v in parent.items() if k not in {KEY,ARGUMENT_KEY} and not k.startswith("local_arrow_")}
    normalized = _normalize_polyglot_symbols(broken, text, "typescript" if suffix=="ts" else "javascript")
    result = named(normalized, "Direct")
    assert result[KEY]["status"] == "unavailable"
    assert result[KEY]["reason"] == "contract_or_identity_invalid"
    assert result["import_call_evidence"] == original_parent
    assert result[ARGUMENT_KEY]["status"] == "unavailable"
    assert result[ARGUMENT_KEY].get("records",[]) == []
    assert named(normalized, "Arrow")[KEY]["status"] == "observed"


def test_file_coordinate_batch_and_context_are_shared(sample, monkeypatch):
    from tools.engines import generate_atlas
    from tools.core import source_import_call_contract as contract
    raw, _, text, suffix = sample
    native = generate_atlas._utf16_offsets_to_utf8_byte_offsets; batches = []
    native_span = generate_atlas._native_utf16_span_validator; contexts = []
    def batch(content, offsets):
        batches.append(1);return native(content, offsets)
    def span(content):
        contexts.append(1);return native_span(content)
    def forbidden(*args, **kwargs):
        raise AssertionError("per-symbol coordinate/context fallback")
    monkeypatch.setattr(generate_atlas, "_utf16_offsets_to_utf8_byte_offsets", batch)
    monkeypatch.setattr(generate_atlas, "_native_utf16_span_validator", span)
    monkeypatch.setattr(contract, "_utf16_offsets_to_utf8_byte_offsets", forbidden)
    monkeypatch.setattr(contract, "_native_utf16_span_validator", forbidden)
    normalized = generate_atlas._normalize_polyglot_symbols(raw, text, "typescript" if suffix=="ts" else "javascript")
    assert named(normalized, "Direct")[KEY]["status"] == "observed"
    assert len(batches) == 1 and len(contexts) == 1


@pytest.mark.parametrize("partitioned", [False, True])
def test_canonical_witness_survives_actual_sqlite_transport(sample, tmp_path, partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.atlas_io import load_atlas_file_metadata
    _, info, _, suffix = sample
    store = ArtifactStore(raw_dir=tmp_path)
    store.use_sqlite, store.backend = True, "hybrid_sqlite"
    store._ensure_schema()
    if partitioned:
        store.state_payload_inline_limit_bytes, store.state_payload_part_size_bytes = 128, 64
    atlas = {"MAIN":{"root_path":".","files":{"calls."+suffix:deepcopy(info)}}}
    store._save_payload_to_state_table("atlas", atlas)
    store._save_atlas_to_sqlite(atlas)
    loaded = store.load_raw("atlas", default={})
    assert loaded["MAIN"]["files"]["calls."+suffix]["symbols"] == info["symbols"]
    metadata = load_atlas_file_metadata(tmp_path, "MAIN", "calls."+suffix)
    assert metadata == info
    row = named(metadata["symbols"], "Direct")
    assert current(row[KEY], row, metadata)


@pytest.mark.parametrize("damage", ["missing_positive", "corrupt_positive", "old_empty", "unsupported_current"])
def test_cache_currentness_retains_legacy_unknown_and_completed_outcomes(sample, damage):
    _, original, _, _ = sample
    assert file_contract_is_current(original)
    info = deepcopy(original)
    name = "Empty" if damage=="old_empty" else "Excluded" if damage=="unsupported_current" else "Direct"
    row = named(info["symbols"], name);info["symbols"] = [row]
    if damage == "missing_positive": row.pop(KEY)
    elif damage == "corrupt_positive": row[KEY]["records"][0]["call_index"] = True
    elif damage == "old_empty":
        from tools.core.source_import_call_contract import ARGUMENT_KEY
        row.pop(ARGUMENT_KEY,None)  # A genuine old empty carrier had no new optional child.
        row["import_call_evidence"].pop("binding_admission_version")
    assert file_contract_is_current(info) is (damage in {"old_empty", "unsupported_current"})
    if damage == "old_empty": assert not current(row[KEY], row, info)


def test_completed_binding_unavailable_is_reusable_but_normalizer_error_is_not(sample):
    raw, info, text, _ = sample
    row = deepcopy(named(raw, "Direct")); parent = row["import_call_evidence"]
    parent.update(status="unavailable", calls=[])
    parent[KEY].update(status="unavailable", reason="single_file_binding_unavailable",
                       parent_call_count=0, records=[], omitted=0)
    normalized = normalize_direct_named_import_calls(row, text)
    canonical = deepcopy(named(info["symbols"], "Direct"));canonical["import_call_evidence"] = {
        k:v for k,v in parent.items() if k != KEY}
    assert current(normalized, canonical, info)
    row["import_call_evidence"][KEY]["reason"] = "contract_or_identity_invalid"
    invalid = normalize_direct_named_import_calls(row, text)
    assert not current(invalid, canonical, info)


@pytest.mark.parametrize("shape", ["type_only", "duplicate", "parse_diagnostic"])
def test_native_refusals_do_not_create_exact_positive_rows(tmp_path, shape):
    bodies = {
        "type_only":"import type {save} from './writer'; export function Case(){ save(); }",
        "duplicate":"import {save} from './one'; import {save} from './two'; export function Case(){ save(); }",
        "parse_diagnostic":"import {save} from './writer'; export function Case(){ save(; }",
    }
    text = bodies[shape];raw = parse(tmp_path/"refusal.ts", text)
    info = info_for(raw, text, "ts")
    row = named(info["symbols"], "Case");evidence = row[KEY]
    assert not any(r["status"] == "observed" for r in evidence["records"])
    if shape == "parse_diagnostic":
        assert evidence["status"] == "unavailable"
    else:
        assert evidence["status"] == "observed" and evidence["records"] == []


def test_member_carriers_do_not_store_a_native_coordinate_companion(sample):
    raw, info, _, _ = sample
    assert KEY not in named(raw, "Worker")["memberDetails"][0]["import_call_evidence"]
    assert KEY not in named(info["symbols"], "Worker")["member_details"][0]["import_call_evidence"]


def _returned_native_samples(tmp_path_factory, factory, *, tag="returned-call-source", suffixes=("ts","js"), jsx_factory="", typed_factory=""):
    """One bounded native batch; held authored strings are never target execution."""
    from tools.core.artifact_store import get_adaptive_timeout
    from tools.core.atlas_typescript_inputs import capture_auxiliary_inputs, auxiliary_context_identity
    from tools.core.polyglot_imports import extract_typescript_import_evidence
    from tools.core.state_flow_import_index import build_resolved_module_importer_index
    node = shutil.which("node")
    assert node, "The approved synthetic parser requires the configured Node runtime"
    root = tmp_path_factory.mktemp(tag)
    authored = {}; paths = []
    for suffix in suffixes:
        folder = root/suffix; folder.mkdir()
        texts = {"target."+suffix:"export function Goal(v){return v;}\n",
                 "factory."+suffix:factory + (typed_factory if suffix in ("ts","tsx") else "")
                     + (jsx_factory if suffix in ("tsx","jsx") else ""),
                 "tsconfig.json":json.dumps({"compilerOptions":{"jsx":"preserve"}} if jsx_factory else {"compilerOptions":{}})+"\n"}
        for rel,text in texts.items():
            (folder/rel).write_bytes(text.encode("utf8"))
            if rel.endswith("."+suffix): paths.append(str(folder/rel))
        authored[suffix] = (folder,texts)
    run = subprocess.run([node,str(ROOT/"tools/engines/ast_sequencer.cjs"),
        "--batch-json","--batch-metrics",*paths],cwd=ROOT,capture_output=True,text=True,
        encoding="utf8",timeout=get_adaptive_timeout(180))
    print(f"returned_callable_native_parser_invocations=1 files={len(paths)}",flush=True)
    assert run.returncode == 0,run.stderr
    parsed = json.loads(run.stdout)["results"]; result = {}
    for suffix,(folder,texts) in authored.items():
        auxiliary = capture_auxiliary_inputs(folder,[(str(folder/rel),rel,
            suffix if rel.endswith("."+suffix) else "json") for rel in texts])
        identity = auxiliary_context_identity(auxiliary); assert identity
        files = {}; natives = {}
        for rel,text in texts.items():
            if not rel.endswith("."+suffix):continue
            raw = parsed[str(folder/rel)];natives[rel]=raw
            info = info_for(raw,text,"ts" if suffix in ("ts","tsx") else "js")
            info.update(workspace_rel=rel,repo_relative_path=rel,atlas_rel_path=rel,
                target_ref="MAIN::"+rel,auxiliary_input_identity=identity)
            info["import_records"] = [{**row,"raw_source":row["source"],
                "source":row["source"][2:]+"."+suffix if row["source"].startswith("./") else row["source"]}
                for row in extract_typescript_import_evidence(raw)["records"]]
            files[rel]=info
        project={"project":{"name":"MAIN","root":str(folder),"language":"typescript"},
            "root_path":str(folder),"files":files,"typescript_auxiliary_inputs":auxiliary,
            "resolved_module_importer_index":build_resolved_module_importer_index(files)}
        result[suffix]={"atlas":{"MAIN":project},"texts":texts,"raw":natives,"folder":folder}
    return result


@pytest.fixture(scope="module")
def returned_source_samples(tmp_path_factory):
    factory = ("// π🚀 same captured source\r\n"
        "import {Goal as linked} from './target';\r\n"
        "import fallback from './target'; import * as ns from './target';\r\n"
        "function Local(v){return v;}\r\n"
        "export function Make(p){return (v)=>{linked(v);linked(v);Local(v);p(v);};}\r\n"
        "export const ConstOuter=()=>{return function(v){return linked(v);};};\r\n"
        "export const FuncOuter=function(){return ()=>Local(1);};\r\n"
        "function Conditional(){return (v)=>linked(v)?linked(v):false;}\r\n"
        "function Never(){return ()=>{if(false)linked(1);};}\r\n"
        "function Shadow(){return (linked)=>linked(1);}\r\n"
        "function LocalShadow(){return ()=>{const linked=()=>0;return linked();};}\r\n"
        "function Third(){return ()=>()=>linked(1);}\r\n"
        "function ParameterDefault(){return (v=linked(1))=>v;}\r\n"
        "function Wrapped(){return wrap(()=>linked(1));}\r\n"
        "function Alias(){const cb=()=>linked(1);return cb;}\r\n"
        "function Multiple(flag){if(flag)return ()=>linked(1);return ()=>linked(2);}\r\n"
        "async function AsyncOuter(){return ()=>linked(1);}\r\n"
        "function AsyncInner(){return async()=>linked(1);}\r\n"
        "function NamedInner(){return function named(){linked(1);};}\r\n"
        "function Optional(){return ()=>linked?.(1);}\r\n"
        "function Member(){return ()=>ns.Goal(1);}\r\n"
        "function Fallback(){return ()=>fallback(1);}\r\n"
        "function Empty(){return ()=>1;}\r\n"
        "function Parenthesized(){return ((v)=>linked(v));}\r\n"
        "function NestedCalls(){return ()=>linked(linked(1));}\r\n"
        "function Capped(){return ()=>{" + "linked(1);"*66 + "};}\r\n")
    factory += (
        "export const ParamBlock=(fn)=>{return ()=>fn();};\n"
        "export const ParamImplicit=(fn)=>()=>fn();\n"
        "export const ParamFunction=function(fn){return function(){fn();};};\n"
        "function ParamRepeated(unused,fn){return ()=>{fn();fn();};}\n"
        "function ParamTwo(a,b){return ()=>{b();a();b();};}\n"
        "function ParamUnicode(π){return ()=>π();}\n"
        "function ParamReassign(fn){fn=()=>0;return ()=>fn();}\n"
        "function ParamShadowsImport(linked){return ()=>linked();}\n"
        "function ParamOtherDefault(fn,other=0){return ()=>fn();}\n"
        "function ParamShadow(fn){return (fn)=>fn();}\n"
        "function ParamLocalShadow(fn){return ()=>{const fn=()=>0;fn();};}\n"
        "function ParamDuplicate(fn,fn){return ()=>fn();}\n"
        "function ParamDefault(fn=()=>0){return ()=>fn();}\n"
        "function ParamRest(...fn){return ()=>fn();}\n"
        "function ParamDestructure({fn}){return ()=>fn();}\n"
        "function ParamOptionalCall(fn){return ()=>fn?.();}\n"
        "function ParamMember(fn){return ()=>fn.run();}\n"
        "function ParamAlias(fn){return ()=>{const alias=fn;alias();};}\n"
        "function ParamDeeper(fn){return ()=>()=>fn();}\n"
        "function ParamInitializer(fn){return (x=fn())=>x;}\n"
        "function ParamEscaped(f"+chr(92)+"u006e){return ()=>fn();}\n"
        "function ParamOtherOwner(fn){function local(fn){fn();}return ()=>local(fn);}\n"
        "function ParamPriority(p){return ()=>p();}\n"
        "function ParamOlder(){return ()=>ParamPriority(1);}\n"
        "function ParamCap(fn){return ()=>{"+"fn();"*66+"};}\n")
    typed = ("function ParamOptional(fn?:()=>void){return ()=>fn();}\n"
             "function ParamThis(this:()=>void){return ()=>this();}\n"
             "function ParamNumber(fn:number){return ()=>fn();}\n")
    factory += "function ParamUniqueCap("+",".join("p"+str(i) for i in range(66))+"){return ()=>{"+"".join("p"+str(i)+"();" for i in range(66))+"};}\n"
    return _returned_native_samples(tmp_path_factory,factory,typed_factory=typed)


@pytest.mark.parametrize("suffix",["ts","js"])
def test_returned_native_smoke(returned_source_samples,suffix):
    from tools.core.returned_callable_source_contract import KEY as RKEY, returned_callable_current
    sample=returned_source_samples[suffix]
    info=sample["atlas"]["MAIN"]["files"]["factory."+suffix]
    outer=named(info["symbols"],"Make");evidence=outer[RKEY]
    assert returned_callable_current(evidence,outer,source_hash=info["hash"],
        file_size=info["size"],line_count=info["loc"])
    assert evidence["status"]=="observed" and evidence["call_count"]==4
    assert [r.get("family") for r in evidence["records"]]==["named_import","named_import","same_file","outer_parameter"]
    assert evidence["records"][-1]["status"]=="observed"
    first,second=evidence["records"][:2]
    assert first["spans"]["call"]!=second["spans"]["call"]
    data=sample["texts"]["factory."+suffix].encode("utf8")
    span=first["spans"]["callee"]
    assert data[span["start"]:span["end"]]==b"linked"
    native=named(sample["raw"]["factory."+suffix],"Make")[RKEY]
    assert first["spans"]["call"]["start"]>native["records"][0]["spans"]["call"]["start"]
    assert outer["import_call_evidence"]["calls"]==[], "Never flatten inner calls into the outer parent"


@pytest.mark.parametrize("damage",[
    "version","source","unit","ast","coverage","owner","body","return","callback","callback_body",
    "bool_span","float_index","duplicate","count","omitted","binding","extra","reason",
])
def test_returned_guard_refusals(returned_source_samples,damage):
    from tools.core.returned_callable_source_contract import KEY as RKEY, returned_callable_current
    info=returned_source_samples["ts"]["atlas"]["MAIN"]["files"]["factory.ts"]
    outer=deepcopy(named(info["symbols"],"Make"));e=outer[RKEY];row=e["records"][0]
    if damage in {"version","source","unit","ast","coverage"}:
        key={"source":"source_hash","unit":"offset_unit","ast":"ast_contract_version"}.get(damage,damage)
        e[key]="wrong"
    elif damage=="owner":e["owner"]["start"]+=1
    elif damage in {"body","callback"}:e[damage]=deepcopy(row["spans"]["callee"])
    elif damage=="callback_body":e["callback_body"]=deepcopy(e["return_statement"])
    elif damage=="return":e["return_statement"]=deepcopy(e["callback"])
    elif damage=="bool_span":row["spans"]["call"]["start"]=True
    elif damage=="float_index":row["call_index"]=0.0
    elif damage=="duplicate":e["records"][1]=deepcopy(row)
    elif damage=="count":e["call_count"]=False
    elif damage=="omitted":e["omitted"]=1
    elif damage=="binding":row["binding"]["kind"]="default"
    elif damage=="extra":e["extra"]=True
    elif damage=="reason":e["reason"]=[]
    assert not returned_callable_current(e,outer,source_hash=info["hash"],
        file_size=info["size"],line_count=info["loc"])


@pytest.mark.parametrize("damage",["missing","version","source","atlas","ast","status"])
def test_returned_coverage_refusals(returned_source_samples,damage):
    from tools.core.returned_callable_source_contract import COVERAGE_KEY, returned_coverage_current
    info=returned_source_samples["ts"]["atlas"]["MAIN"]["files"]["factory.ts"]
    e=deepcopy(info[COVERAGE_KEY])
    if damage=="missing":e=None
    else:e[{"source":"source_hash","atlas":"atlas_source_hash","ast":"ast_contract_version"}.get(damage,damage)]="wrong"
    assert not returned_coverage_current(e,info["hash"],parser_status="observed")


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("owner,status,count",[
    ("ConstOuter","observed",1),("FuncOuter","observed",1),("Conditional","observed",2),
    ("Never","observed",1),("Shadow","observed",1),("LocalShadow","observed",1),
    ("Third","observed",0),("ParameterDefault","observed",0),
    ("Wrapped","not_applicable",0),("Alias","not_applicable",0),("Multiple","not_applicable",0),
    ("AsyncOuter","not_applicable",0),("AsyncInner","not_applicable",0),("NamedInner","not_applicable",0),
    ("Optional","observed",1),("Member","observed",1),("Fallback","observed",1),
    ("Empty","observed",0),("Parenthesized","observed",1),("NestedCalls","observed",2),
    ("Capped","incomplete_scan",64),
])
def test_returned_grammar_matrix(returned_source_samples,suffix,owner,status,count):
    from tools.core.returned_callable_source_contract import KEY as RKEY, returned_callable_current
    info=returned_source_samples[suffix]["atlas"]["MAIN"]["files"]["factory."+suffix]
    outer=named(info["symbols"],owner);e=outer[RKEY]
    assert returned_callable_current(e,outer,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])
    assert e["status"]==status and len(e["records"])==count
    if owner in {"Shadow","LocalShadow","Optional","Member","Fallback"}:
        assert all(r["status"]=="unsupported_shape" for r in e["records"])
    if owner=="Capped":assert e["call_count"]==66 and e["omitted"]==2
    assert e["runtime_execution"]=="not_established"


@pytest.fixture(scope="module")
def implicit_source_samples(tmp_path_factory):
    factory = ("// π🚀 implicit source, retained CRLF\r\n"
        "import {Goal as linked} from './target';\r\n"
        "function Local(v){return v;}\r\n"
        "export const ImplicitMake=(p)=>(v)=>{linked(v);linked(v);Local(v);p(v);};\r\n"
        "const ILocal=()=>()=>Local(1);\r\n"
        "const IFunction=()=>function(v){return linked(v);};\r\n"
        "const IParen=()=>(((v)=>linked(v)));\r\n"
        "const IEmpty=()=>()=>1;\r\n"
        "const IThird=()=>()=>()=>linked(1);\r\n"
        "const IParameterDefault=()=>(v=linked(1))=>v;\r\n"
        "const IShadow=(p)=>(linked)=>linked(p);\r\n"
        "const IAsyncOuter=async()=>()=>linked(1);\r\n"
        "const IAsyncInner=()=>async()=>linked(1);\r\n"
        "const INamed=()=>function named(){linked(1);};\r\n"
        "const IConditional=(flag)=>flag?()=>linked(1):()=>Local(1);\r\n"
        "const IWrapped=()=>wrap(()=>linked(1));\r\n"
        "const existing=()=>1; const IAlias=()=>existing;\r\n"
        "const IOptional=()=>()=>linked?.(1);\r\n"
        "const ICapped=()=>()=>{"+"linked(1);"*66+"};\r\n")
    jsx = ("const Comp=()=>null;\r\n"
        "const View=(p)=>(v)=><Comp value={linked(v)}/>;\r\n"
        "const RenderOnly=(Comp)=>(props)=><Comp {...props}/>;\r\n")
    return _returned_native_samples(tmp_path_factory,factory,tag="implicit-call-source",
        suffixes=("ts","js","tsx","jsx"),jsx_factory=jsx)


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("owner,status,count",[
    ("ImplicitMake","observed",4),("ILocal","observed",1),("IFunction","observed",1),
    ("IParen","observed",1),("IEmpty","observed",0),("IThird","observed",0),
    ("IParameterDefault","observed",0),("IShadow","observed",1),
    ("IAsyncOuter","not_applicable",0),("IAsyncInner","not_applicable",0),
    ("INamed","not_applicable",0),("IConditional","not_applicable",0),
    ("IWrapped","not_applicable",0),("IAlias","not_applicable",0),
    ("IOptional","observed",1),("ICapped","incomplete_scan",64),
])
def test_implicit_return_grammar(implicit_source_samples,suffix,owner,status,count):
    from tools.core.returned_callable_source_contract import KEY as RKEY, returned_callable_current
    sample=implicit_source_samples[suffix]
    info=sample["atlas"]["MAIN"]["files"]["factory."+suffix]
    outer=named(info["symbols"],owner);e=outer[RKEY]
    assert returned_callable_current(e,outer,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])
    assert e["status"]==status and len(e["records"])==count,e
    assert e["return_statement"] is None
    if status=="not_applicable":
        assert e["return_kind"] is None and e["owner_callable_kind"] is None
        return
    assert e["return_kind"]=="implicit_arrow_expression" and e["owner_callable_kind"]=="arrow"
    assert e["body"]==e["return_expression"]
    assert e["callback_kind"]==("function_expression" if owner=="IFunction" else "arrow")
    if owner=="ImplicitMake":
        assert [x.get("family") for x in e["records"]]==["named_import","named_import","same_file","outer_parameter"]
        assert e["records"][-1]["status"]=="observed"
        assert outer["import_call_evidence"]["calls"]==[], "No outer ordinary caller is invented"
        assert e["body"]==e["callback"],"Equal spans are different roles, not separate source occurrences"
    if owner in ("IShadow","IOptional"):
        assert not any(x["status"]=="observed" for x in e["records"])
    if owner=="ICapped":assert e["call_count"]==66 and e["omitted"]==2
    if e["records"]:
        span=e["records"][0]["spans"]["call"]
        source=sample["texts"]["factory."+suffix].encode("utf8")
        assert b"(" in source[span["start"]:span["end"]]
    native=named(sample["raw"]["factory."+suffix],owner)[RKEY]
    assert native["offset_unit"]=="utf16_code_units"
    assert e["owner"]["start"]>native["owner"]["start"]


@pytest.mark.parametrize("suffix",["tsx","jsx"])
@pytest.mark.parametrize("owner,count",[("View",1),("RenderOnly",0)])
def test_implicit_jsx_calls_are_not_component_invocations(implicit_source_samples,suffix,owner,count):
    from tools.core.returned_callable_source_contract import KEY as RKEY, returned_callable_current
    sample=implicit_source_samples[suffix];info=sample["atlas"]["MAIN"]["files"]["factory."+suffix]
    row=named(info["symbols"],owner);e=row[RKEY]
    assert returned_callable_current(e,row,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])
    assert e["status"]=="observed" and e["call_count"]==count
    assert e["return_kind"]=="implicit_arrow_expression" and e["return_statement"] is None
    if count:assert e["records"][0]["binding"]["importedName"]=="Goal"


@pytest.mark.parametrize("damage",[
    "version","mode","owner_kind","missing","extra","fake_statement","body","return_expression",
    "callback","callback_body","bool_span","old_fields","count","order","unavailable_mode","mixed",
])
def test_implicit_return_guard_refusals(implicit_source_samples,damage):
    from tools.core.returned_callable_source_contract import KEY as RKEY, LEGACY_VERSION, returned_callable_current
    info=implicit_source_samples["ts"]["atlas"]["MAIN"]["files"]["factory.ts"]
    row=deepcopy(named(info["symbols"],"ImplicitMake"));e=row[RKEY]
    if damage=="version":e["version"]="future"
    elif damage=="mode":e["return_kind"]="explicit_statement"
    elif damage=="owner_kind":e["owner_callable_kind"]="function_declaration"
    elif damage=="missing":e.pop("return_kind")
    elif damage=="extra":e["extra"]=True
    elif damage=="fake_statement":e["return_statement"]=deepcopy(e["callback"])
    elif damage=="body":e["body"]=deepcopy(e["owner"])
    elif damage=="return_expression":e["return_expression"]=deepcopy(e["callback_body"])
    elif damage=="callback":e["callback"]=deepcopy(e["owner"])
    elif damage=="callback_body":e["callback_body"]=deepcopy(e["owner"])
    elif damage=="bool_span":e["callback"]["start"]=True
    elif damage=="old_fields":e.pop("owner_callable_kind")
    elif damage=="count":e["call_count"]=False
    elif damage=="order":e["records"][0],e["records"][1]=e["records"][1],e["records"][0]
    elif damage=="unavailable_mode":
        from tools.core.returned_callable_source_contract import OWNER_ROLES
        e.update(status="unavailable",reason="source_parse_diagnostics",callback_kind=None,
                 records=[],call_count=0,omitted=0,**dict.fromkeys(OWNER_ROLES))
    elif damage=="mixed":e["version"]=LEGACY_VERSION
    assert not returned_callable_current(e,row,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])


@pytest.mark.parametrize("case",["normalized","native","extra_mode","source","geometry","unavailable","coverage","mixed_cache"])
def test_authored_v1_history_never_becomes_current(returned_source_samples,case):
    from tools.core.returned_callable_source_contract import (
        KEY as RKEY, COVERAGE_KEY, OWNER_ROLES, LEGACY_VERSION,
        returned_callable_valid,returned_callable_current,returned_coverage_current,normalize_returned_callable,
    )
    from tools.core.source_coordinates import _native_utf16_span_validator
    sample=returned_source_samples["ts"];info=deepcopy(sample["atlas"]["MAIN"]["files"]["factory.ts"])
    row=named(info["symbols"],"ConstOuter");e=deepcopy(row[RKEY])
    # Authored transport compatibility only: this does not impersonate a native v1 emission.
    if case=="native":
        row=deepcopy(named(sample["raw"]["factory.ts"],"ConstOuter"));e=deepcopy(row[RKEY])
    # Authored v1 uses an explicit-return callable with no v3-only parameter records.
    assert e["outer_parameter_bindings"] == []
    e.pop("outer_parameter_bindings")
    e["version"]=LEGACY_VERSION;e.pop("return_kind");e.pop("owner_callable_kind")
    valid=case not in ("extra_mode","source","geometry")
    if case=="extra_mode":e["return_kind"]="explicit_statement"
    elif case=="source":e["source_hash"]="0"*64
    elif case=="geometry":e["return_statement"]=None
    elif case=="unavailable":
        e.update(status="unavailable",reason="source_parse_diagnostics",callback_kind=None,
                 records=[],call_count=0,omitted=0,**dict.fromkeys(OWNER_ROLES))
    if case=="native":
        assert returned_callable_valid(e,row,_native_utf16_span_validator(sample["texts"]["factory.ts"]),
            source_hash=info["hash"],offset_unit="utf16_code_units")
        row[RKEY]=e
        assert normalize_returned_callable(row,sample["texts"]["factory.ts"])["status"]=="unavailable"
    else:
        def span(s):
            return (isinstance(s,dict) and set(s)=={"start","end","line","end_line"}
                and all(type(v) is int for v in s.values()) and 0<=s["start"]<s["end"]<=info["size"]
                and 1<=s["line"]<=s["end_line"]<=info["loc"])
        assert returned_callable_valid(e,row,span,source_hash=info["hash"],offset_unit="utf8_bytes",
            ast_contract_version=AST_CONTRACT_VERSION) is valid
    assert not returned_callable_current(e,row,source_hash=info["hash"],file_size=info["size"],line_count=info["loc"])
    if case=="coverage":
        info[COVERAGE_KEY]["version"]=LEGACY_VERSION
        assert not returned_coverage_current(info[COVERAGE_KEY],info["hash"],parser_status="observed")
        assert not file_contract_is_current(info)
    elif case=="mixed_cache":
        assert file_contract_is_current(info)
        row[RKEY]=e
        assert not file_contract_is_current(info)


def outer_parameter_sample(sample, name):
    from tools.core.returned_callable_source_contract import KEY as RKEY
    suffix = "ts" if "factory.ts" in sample["texts"] else "js"
    info = sample["atlas"]["MAIN"]["files"]["factory." + suffix]
    outer = named(info["symbols"], name)
    return info, outer, outer[RKEY]


@pytest.mark.parametrize("suffix", ["ts", "js"])
@pytest.mark.parametrize("owner", ["Make", "ParamBlock", "ParamImplicit", "ParamFunction"])
def test_outer_parameter_native_binding(returned_source_samples, suffix, owner):
    from tools.core.returned_callable_source_contract import returned_callable_current
    sample = returned_source_samples[suffix]
    info, outer, evidence = outer_parameter_sample(sample, owner)
    assert returned_callable_current(evidence, outer, source_hash=info["hash"],
                                     file_size=info["size"], line_count=info["loc"])
    rows = [r for r in evidence["records"] if r.get("family") == "outer_parameter"]
    assert len(rows) == 1
    row = rows[0]
    binding = evidence["outer_parameter_bindings"][row["parameter_binding_index"]]
    data = sample["texts"]["factory." + suffix].encode()
    for span in (row["spans"]["callee"], binding["spans"]["parameter_binding"]):
        assert data[span["start"]:span["end"]].decode() == row["parameter_name"]
    assert binding["spans"]["parameter_declaration"]["end"] <= evidence["body"]["start"]
    assert outer["import_call_evidence"]["calls"] == []
    assert evidence["runtime_execution"] == "not_established"


@pytest.mark.parametrize("owner", [
    "ParamShadow", "ParamLocalShadow", "ParamDuplicate", "ParamDefault",
    "ParamRest", "ParamDestructure", "ParamOptional", "ParamThis",
    "ParamOptionalCall", "ParamMember", "ParamAlias", "ParamDeeper",
    "ParamInitializer", "ParamEscaped", "ParamOtherOwner", "parse_error",
])
def test_outer_parameter_native_refusals(returned_source_samples, tmp_path, owner):
    from tools.core.returned_callable_source_contract import KEY as RKEY
    if owner == "parse_error":
        rows = parse(tmp_path / "broken.ts", "function Broken(fn){return()=>{fn(;};}")
        evidence = named(rows, "Broken")[RKEY]
        assert evidence["status"] == "unavailable"
    else:
        _, _, evidence = outer_parameter_sample(returned_source_samples["ts"], owner)
    assert not evidence["outer_parameter_bindings"]
    assert not any(r.get("family") == "outer_parameter" for r in evidence["records"])


@pytest.mark.parametrize("damage", [
    "missing", "not_list", "catalogue_extra", "entry_extra", "bool_index",
    "entry_index", "entry_name", "duplicate_name", "duplicate_span", "outside_owner",
    "binding_outside", "bool_span", "orphan", "first_use", "row_bool",
    "row_range", "row_other", "row_extra", "row_name", "source",
])
def test_outer_parameter_guard_damage(returned_source_samples, damage):
    from tools.core.returned_callable_source_contract import returned_callable_current
    info, outer, original = outer_parameter_sample(returned_source_samples["ts"], "ParamTwo")
    e = deepcopy(original); bindings = e["outer_parameter_bindings"]; row = e["records"][0]
    if damage == "missing": e.pop("outer_parameter_bindings")
    elif damage == "not_list": e["outer_parameter_bindings"] = {}
    elif damage == "catalogue_extra": bindings.append({})
    elif damage == "entry_extra": bindings[0]["extra"] = True
    elif damage == "bool_index": bindings[0]["binding_index"] = False
    elif damage == "entry_index": bindings[0]["binding_index"] = 1
    elif damage == "entry_name": bindings[0]["parameter_name"] = "changed"
    elif damage == "duplicate_name": bindings[1]["parameter_name"] = bindings[0]["parameter_name"]
    elif damage == "duplicate_span": bindings[1]["spans"] = deepcopy(bindings[0]["spans"])
    elif damage == "outside_owner": bindings[0]["spans"]["parameter_declaration"] = deepcopy(e["callback"])
    elif damage == "binding_outside": bindings[0]["spans"]["parameter_binding"] = deepcopy(e["body"])
    elif damage == "bool_span": bindings[0]["spans"]["parameter_binding"]["start"] = False
    elif damage == "orphan":
        e["records"].pop(1); e["records"][1]["call_index"] = 1; e["call_count"] = 2
    elif damage == "first_use":
        row["parameter_binding_index"] = 1; row["parameter_name"] = bindings[1]["parameter_name"]
    elif damage == "row_bool": row["parameter_binding_index"] = False
    elif damage == "row_range": row["parameter_binding_index"] = len(bindings)
    elif damage == "row_other": row["parameter_binding_index"] = 1
    elif damage == "row_extra": row["target_name"] = "invented implementation"
    elif damage == "row_name": row["parameter_name"] = "changed"
    else: e["source_hash"] = "0" * 64
    assert not returned_callable_current(e, outer, source_hash=info["hash"],
                                         file_size=info["size"], line_count=info["loc"])


@pytest.mark.parametrize("case", ["v1_explicit", "v2_explicit", "v1_implicit", "v2_implicit",
                                  "coverage_v1", "coverage_v2", "coverage_missing", "coverage_mixed"])
def test_outer_parameter_history_and_coverage(returned_source_samples, implicit_source_samples, case):
    from tools.core.returned_callable_source_contract import (
        KEY as RKEY, COVERAGE_KEY, LEGACY_VERSION, IMPLICIT_VERSION,
        returned_callable_valid, returned_coverage_current, normalize_returned_callable,
    )
    from tools.core.source_coordinates import _native_utf16_span_validator
    if case.startswith("coverage"):
        info, _, _ = outer_parameter_sample(returned_source_samples["ts"], "Make")
        coverage = deepcopy(info[COVERAGE_KEY])
        if case == "coverage_missing": coverage = None
        elif case == "coverage_mixed": coverage["scope"] = "mixed"
        else: coverage["version"] = LEGACY_VERSION if case.endswith("v1") else IMPLICIT_VERSION
        assert not returned_coverage_current(coverage, info["hash"], parser_status="observed")
        return
    implicit = case.endswith("implicit")
    sample = (implicit_source_samples if implicit else returned_source_samples)["ts"]
    outer = deepcopy(named(sample["raw"]["factory.ts"], "ILocal" if implicit else "ConstOuter"))
    e = outer[RKEY]
    e.pop("outer_parameter_bindings")
    e["version"] = LEGACY_VERSION if case.startswith("v1") else IMPLICIT_VERSION
    if e["version"] == LEGACY_VERSION:
        e.pop("return_kind"); e.pop("owner_callable_kind")
    text = sample["texts"]["factory.ts"]
    valid = returned_callable_valid(e, outer, _native_utf16_span_validator(text),
                                   source_hash=hashlib.sha256(text.encode()).hexdigest(),
                                   offset_unit="utf16_code_units")
    assert valid is (case != "v1_implicit")
    assert normalize_returned_callable(outer, text)["status"] == "unavailable"


@pytest.mark.parametrize("case", ["catalogue", "cap", "identity", "tokens"])
def test_outer_parameter_caps_and_capture(returned_source_samples, case):
    from tools.core.returned_callable_source_contract import KEY as RKEY, normalize_returned_callable
    sample = returned_source_samples["ts"]
    if case == "catalogue":
        _, _, e = outer_parameter_sample(sample, "ParamTwo")
        assert [b["parameter_name"] for b in e["outer_parameter_bindings"]] == ["b", "a"]
        assert [r["parameter_binding_index"] for r in e["records"]] == [0, 1, 0]
        _, _, repeated = outer_parameter_sample(sample, "ParamRepeated")
        assert len(repeated["outer_parameter_bindings"]) == 1
        assert [r["parameter_binding_index"] for r in repeated["records"]] == [0, 0]
        assert repeated["records"][0]["spans"] != repeated["records"][1]["spans"]
        json.dumps(e)  # Only JSON witnesses, never a private native AST.
    elif case == "cap":
        for owner, expected in [("ParamCap", 1), ("ParamUniqueCap", 64)]:
            _, _, e = outer_parameter_sample(sample, owner)
            assert e["call_count"] == 66 and e["omitted"] == 2 and len(e["records"]) == 64
            assert len(e["outer_parameter_bindings"]) == expected
    elif case == "identity":
        for owner, name in [("ParamShadowsImport", "linked"), ("ParamUnicode", "π"),
                            ("ParamReassign", "fn"), ("ParamOtherDefault", "fn"), ("ParamNumber", "fn")]:
            _, _, e = outer_parameter_sample(sample, owner)
            assert e["outer_parameter_bindings"][0]["parameter_name"] == name
            assert e["runtime_execution"] == "not_established"
            assert e["records"][0]["family"] == "outer_parameter"
    else:
        outer = deepcopy(named(sample["raw"]["factory.ts"], "ParamTwo"))
        e = outer[RKEY]; e["outer_parameter_bindings"][0]["parameter_name"] = "fake"
        for row in e["records"]:
            if row["parameter_binding_index"] == 0: row["parameter_name"] = "fake"
        assert normalize_returned_callable(outer, sample["texts"]["factory.ts"])["status"] == "unavailable"




@pytest.mark.parametrize("damage",["legacy_optional","child_index","child_version","formal_version"])
def test_optional_import_facets_cache_scope_preserves_old_parent(sample,damage):
    from tools.core.source_import_call_contract import ARGUMENT_KEY
    from tools.core.returned_callable_source_contract import FIRST_FORMAL_KEY
    _,original,_,_=sample
    assert file_contract_is_current(original)
    info=deepcopy(original);row=named(info["symbols"],"Direct")
    if damage=="legacy_optional":
        for symbol in info["symbols"]:
            symbol.pop(ARGUMENT_KEY,None);symbol.pop(FIRST_FORMAL_KEY,None)
    elif damage=="child_index":row[ARGUMENT_KEY]["records"][0]["call_index"]=False
    elif damage=="child_version":row[ARGUMENT_KEY]["version"]="old"
    else:row[FIRST_FORMAL_KEY]["version"]="old"
    assert current(row[KEY],row,info)
    assert file_contract_is_current(info) is (damage=="legacy_optional")


def test_import_contract_alone_changes_native_generator_identity(tmp_path,monkeypatch):
    from tools.core import atlas_integrity as owner
    root=tmp_path/"installed";core=root/"tools"/"core";core.mkdir(parents=True)
    guard=core/"source_import_call_contract.py";guard.write_bytes(b"first guard")
    monkeypatch.setattr(owner,"__file__",str(core/"atlas_integrity.py"))
    first=owner.generator_fingerprint()
    guard.write_bytes(b"changed guard")
    assert owner.generator_fingerprint()!=first
