"""Authored call witnesses and SQLite/MCP integration; no parser or target run."""
from copy import deepcopy
import hashlib
import json
import sqlite3

import pytest

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.source_relation_projection import source_relation_record
from tools.core.state_flow import project_source_call_relations, project_state_flow_focus
from tools.tests.test_json_return_relation_projection import sample_return


def call_sample(*, renamed=False, repeated=False):
    text, callee, _, _ = sample_return(renamed=renamed)
    row = callee["response_json_return_evidence"]["records"][0]
    # Author a real direct export while retaining an independent byte-span oracle.
    start = row["spans"]["callable"]["start"]
    raw = text.encode();text = (raw[:start] + b"export " + raw[start:]).decode()
    for role, span in row["spans"].items():
        span["start"] += 0 if role == "callable" else 7
        span["end"] += 7
    digest = hashlib.sha256(text.encode()).hexdigest()
    callee.update(hash=digest, size=len(text.encode()), workspace_rel="adapter.ts")
    callee["response_json_return_evidence"]["source_hash"] = digest
    callable_span = row["spans"]["callable"]
    callee["symbols"] = [{"name": row["callable_name"], "type": "Function", "exported": True,
        "export_kind": "named", "response_json_callable_kind": row["callable_kind"], **callable_span}]
    imported, local, owner = row["callable_name"], "read" if not renamed else "obtain", "invoke" if not renamed else "dispatch"
    source = f"\ufeff// \U0001f680 caller\r\nimport {{ {imported} as {local} }} from './adapter';\r\nfunction Outer() {{\r\n"
    body = f"const {owner} = () => {{ {local}();" + (f" {local}();" if repeated else "") + " };"
    source += body + "\r\n}\r\n"
    def span(token, at=0):
        pos = source.index(token, at);end = pos + len(token)
        return {"start": len(source[:pos].encode()), "end": len(source[:end].encode()),
                "line": source[:pos].count("\n") + 1, "end_line": source[:end-1].count("\n") + 1}
    reference = {"source": "./adapter", "localName": local, "importedName": imported, "kind": "named"}
    calls = []
    cursor = source.index(body)
    for _ in range(2 if repeated else 1):
        call = span(local + "()", cursor)
        calls.append({**reference, "member": None, "optional": False, "lexical_owner": owner,
            "lexical_owner_kind": "const_local_arrow", "spans": {"owner": span(body),
                "owner_binding": span(owner, source.index(body)), "body": span(body[body.index("{"):]),
                "call": call, "callee": {**call, "end": call["start"] + len(local)}}})
        cursor = source.index(local + "()", cursor) + len(local) + 2
    identity = hashlib.sha256(source.encode()).hexdigest()
    outer_span = span(source[source.index("function Outer"):].rstrip())
    outer = {"name": "Outer", "type": "Function", **outer_span, "dependency_imports": [reference],
        "import_call_evidence": {"status": "observed", "calls": [], "limitations": [],
            "binding_admission_version": "v1-unique-top-level-import-declaration",
            "binding_scope": "single_file_lexical_import", "runtime_execution": "not_established"},
        "local_arrow_import_call_evidence": {"status": "observed", "records": calls, "omitted": 0,
            "version": "v1-immediate-const-arrow-named-import-call", "offset_unit": "utf8_bytes",
            "source_hash": identity, "ast_contract_version": AST_CONTRACT_VERSION,
            "runtime_execution": "not_established"}}
    caller = {"hash": identity, "size": len(source.encode()), "workspace_rel": "caller.ts", "language": "typescript",
        "ast_contract_version": AST_CONTRACT_VERSION, "parser_evidence": {"status": "observed", "parser_kind": "typescript_compiler_api"},
        "symbols": [outer], "import_records": [{"raw_source": "./adapter", "source": "adapter.ts",
            "name": imported, "kind": "named", "scope": "top_level"}]}
    return {"MAIN": {"files": {"caller.ts": caller, "adapter.ts": callee}}}, {"caller.ts": source, "adapter.ts": text}


def admitted(atlas):
    files = atlas["MAIN"]["files"]
    result = project_state_flow_focus(atlas, project="MAIN", file="caller.ts", symbol="Outer", max_items=3, scan_limit=100)
    result["source_binding"] = "snapshot_and_live_match"
    statuses = {f"MAIN::{path}": {"resolved_node": f"MAIN::{path}", "target_file": path,
        "source_snapshot_hash": info["hash"], "source_snapshot_status": "ok", "drift_check_status": "match",
        "inside_root": True, "exists": True, "indexed": True} for path, info in files.items()}
    lane = result.get("local_arrow_import_callees", {"items": [], "target_symbol_contexts": []})
    for candidate in lane["items"]:
        candidate["endpoint_content_binding"] = "both_snapshot_and_live_match"
    for context in lane["target_symbol_contexts"]:
        from tools.inspect_target import _project_response_json_return_evidence
        target = context["target"];ref = target["atlas_ref"]
        context["response_json_return_evidence"] = _project_response_json_return_evidence(
            files[ref.split("::", 1)[1]], statuses[ref], selected_target=target, scan_limit=100)
    return result, statuses


def project(atlas, focus, statuses, basis=None):
    return project_source_call_relations(focus, atlas["MAIN"]["files"], statuses,
        primary_basis=basis if basis is not None else {"storage_namespace": "/authored/raw",
            "primary_source": "sqlite_primary", "primary_identity": "a" * 64})


@pytest.mark.parametrize("renamed,repeated", [(False, False), (True, False), (False, True)])
def test_call_edges_keep_both_exact_source_bases_and_no_value_transfer(renamed, repeated):
    atlas, texts = call_sample(renamed=renamed, repeated=repeated);focus, statuses = admitted(atlas)
    before = deepcopy(focus);section = project(atlas, focus, statuses)
    assert section["status"] == "observed" and section["shown"] == (2 if repeated else 1)
    assert focus == before
    spans = []
    for record in section["records"]:
        assert record["relations"] == [{"kind": "source_call_binding_candidate", "from": "call", "to": "callable"}]
        call, callee = record["nodes"]
        assert call["basis"]["target_ref"] == "MAIN::caller.ts" and callee["basis"]["target_ref"] == "MAIN::adapter.ts"
        assert call["basis"]["source_hash"] != callee["basis"]["source_hash"]
        assert texts["caller.ts"].encode()[call["span"]["start"]:call["span"]["end"]] in (b"read()", b"obtain()")
        assert texts["adapter.ts"].encode()[callee["span"]["start"]:callee["span"]["end"]].startswith(b"export async function")
        assert record["callee_return_context"]["status"] == "observed"
        assert record["runtime_execution"] == "not_performed" and record["outer_callable_execution"] == "not_established"
        spans.append(call["span"]["start"])
    assert len(set(spans)) == len(spans)
    assert section["call_result_binding"] == "not_established" and section["open_frontiers"]
    section["records"][0]["nodes"][0]["basis"]["target_ref"] = "changed"
    assert focus == before


@pytest.mark.parametrize("damage", ["caller_drift", "callee_drift", "snapshot", "foreign_project", "source_hash",
    "old_ast", "legacy_parser", "size", "call_span", "call_bool", "callee_span", "context_swap", "line_only",
    "shadowed", "optional", "incomplete", "duplicate_export", "private_export", "reexport", "module_missing"])
def test_unqualified_or_unsupported_calls_never_become_edges(damage):
    atlas, _ = call_sample();files = atlas["MAIN"]["files"]
    owner = files["caller.ts"]["symbols"][0];lane = owner["local_arrow_import_call_evidence"]
    if damage == "line_only": owner.pop("local_arrow_import_call_evidence")
    elif damage == "shadowed": lane["records"][0]["kind"] = "local"
    elif damage == "optional": lane["records"][0]["optional"] = True
    elif damage == "incomplete": lane.update(status="incomplete_scan", omitted=1)
    elif damage == "duplicate_export": files["adapter.ts"]["symbols"] *= 2
    elif damage == "private_export": files["adapter.ts"]["symbols"][0]["exported"] = False
    elif damage == "reexport": files["adapter.ts"]["symbols"][0]["type"] = "LocalReExport"
    elif damage == "module_missing": files["caller.ts"]["import_records"] = []
    focus, statuses = admitted(atlas)
    if damage == "caller_drift": focus["source_binding"] = "snapshot_match_live_unverified"
    elif damage == "callee_drift": statuses["MAIN::adapter.ts"]["drift_check_status"] = "mismatch"
    elif damage == "snapshot": statuses["MAIN::adapter.ts"]["source_snapshot_hash"] = "0" * 64
    elif damage == "foreign_project": focus["selector"]["project"] = "FOREIGN"
    elif damage == "source_hash": files["adapter.ts"]["hash"] = "0" * 64
    elif damage == "old_ast": files["adapter.ts"]["ast_contract_version"] = "old"
    elif damage == "legacy_parser": files["adapter.ts"]["parser_evidence"]["parser_kind"] = "legacy"
    elif damage == "size": files["caller.ts"]["size"] = 1
    elif damage == "call_span": focus["local_arrow_import_callees"]["items"][0]["caller_spans"] = {}
    elif damage == "call_bool": focus["symbol_context"]["local_arrow_import_calls"]["items"][0]["spans"]["call"]["start"] = True
    elif damage == "callee_span": focus["local_arrow_import_callees"]["items"][0]["target"]["callable_span"]["end"] = 99999
    elif damage == "context_swap": focus["local_arrow_import_callees"]["items"][0]["target_context_index"] = 99
    assert not project(atlas, focus, statuses)["records"]


def test_call_binding_survives_unavailable_return_without_inventing_a_value_edge():
    atlas, _ = call_sample();focus, statuses = admitted(atlas)
    focus["local_arrow_import_callees"]["target_symbol_contexts"][0]["response_json_return_evidence"] = {"status": "unavailable"}
    section = project(atlas, focus, statuses)
    assert section["shown"] == 1 and section["records"][0]["callee_return_context"]["status"] == "unavailable"
    assert len(section["records"][0]["relations"]) == 1


@pytest.mark.parametrize("damage", ["namespace", "unverified", "empty_identity", "malformed_identity", "callee_digest"])
def test_primary_and_endpoint_identity_shapes_cannot_impersonate_qualification(damage):
    atlas, _ = call_sample();focus, statuses = admitted(atlas)
    basis = {"storage_namespace": "/authored/raw", "primary_source": "sqlite_primary", "primary_identity": "a" * 64}
    if damage == "namespace": basis["storage_namespace"] = ""
    elif damage == "unverified": basis["primary_source"] = "json_shadow"
    elif damage == "empty_identity": basis["primary_identity"] = ""
    elif damage == "malformed_identity": basis["primary_identity"] = 1
    elif damage == "callee_digest":
        atlas["MAIN"]["files"]["adapter.ts"]["hash"] = "x" * 64
        focus["local_arrow_import_callees"]["items"][0]["target"]["source_hash"] = "x" * 64
        statuses["MAIN::adapter.ts"]["source_snapshot_hash"] = "x" * 64
    assert not project(atlas, focus, statuses, basis)["records"]


@pytest.mark.parametrize("damage", ["missing", "foreign", "hash", "ast"])
def test_neutral_endpoint_bases_are_complete_and_old_same_file_values_unchanged(damage):
    span = {"start": 0, "end": 1, "line": 1, "end_line": 1}
    occurrences = {"left": ("call", span), "right": ("callable", span)}
    links = [("source_call_binding_candidate", "left", "right")]
    plain = source_relation_record(0, occurrences, links)
    assert all(set(node) == {"id", "kind", "span"} for node in plain["nodes"])
    bases = {key: {"target_ref": f"MAIN::{key}.ts", "source_hash": "a" * 64,
                   "ast_contract_version": AST_CONTRACT_VERSION} for key in occurrences}
    if damage == "missing": bases.pop("right")
    elif damage == "foreign": bases["extra"] = bases["right"]
    elif damage == "hash": bases["right"]["source_hash"] = "bad"
    elif damage == "ast": bases["right"]["ast_contract_version"] = ""
    with pytest.raises(ValueError, match="endpoint_basis"):
        source_relation_record(0, occurrences, links, endpoint_basis=bases)


@pytest.mark.parametrize("partitioned", [False, True])
def test_sqlite_mcp_currentness_bounded_budget_and_one_primary_read(tmp_path, monkeypatch, partitioned):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    atlas, texts = call_sample();target = tmp_path / "target";target.mkdir()
    for path, text in texts.items(): (target / path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"] = str(target)
    raw = tmp_path / "analysis" / ".raw"
    store = ArtifactStore(raw_dir=raw);store.use_sqlite, store.backend = True, "hybrid_sqlite";store._ensure_schema()
    if partitioned: store.state_payload_inline_limit_bytes, store.state_payload_part_size_bytes = 128, 64
    store._save_payload_to_state_table("atlas", atlas);store._save_atlas_to_sqlite(atlas)
    db = native_filesystem_path(raw / "codemaps.db")
    with sqlite3.connect(db) as conn: conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda root: raw)
    monkeypatch.setattr(server, "_analysis_root_display", lambda root: str(target))
    original = server._atlas_read;reads = []
    def counted(*args, **kwargs):
        reads.append(True);return original(*args, **kwargs)
    monkeypatch.setattr(server, "_atlas_read", counted)
    result = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert len(reads) == 1
    section = result["source_call_relations"]
    assert section["status"] == "observed" and section["shown"] == 1, section
    assert section["basis"]["primary_source"] == "sqlite_primary"
    assert section["records"][0]["callee_return_context"]["status"] == "observed"
    brief = server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target))
    brief_row = json.loads(next(line[4:] for line in brief.splitlines() if line.startswith("  - {") and "source_call_relations" in line))
    assert brief_row["source_call_relations"] == section
    # Current source drift leaves the stored call orientation but withholds edges.
    (target / "adapter.ts").write_bytes((texts["adapter.ts"] + "// drift").encode())
    stale = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert not stale["source_call_relations"]["records"]
    (target / "adapter.ts").write_bytes(texts["adapter.ts"].encode())
    # Give the old packet exactly its current measured allowance. New rows must
    # yield whole, without editing older lane values to purchase more room.
    actual_budget = server.context_budget_profile
    old = deepcopy(result);old.pop("source_call_relations")
    old_size = len(json.dumps(old, ensure_ascii=False))
    def tight(payload, **kwargs):
        return {"status": "pass" if len(payload) <= old_size + 140 else "over_budget"}
    monkeypatch.setattr(server, "context_budget_profile", tight)
    bounded = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert bounded["source_call_relations"]["status"] == "unavailable"
    for key in ("symbol_context", "local_arrow_import_callees", "direct_callees"):
        assert bounded[key] == result[key]
    monkeypatch.setattr(server, "context_budget_profile", actual_budget)
    with sqlite3.connect(db) as conn:
        if partitioned: conn.execute("DELETE FROM state_payload_parts WHERE name='atlas'")
        else: conn.execute("UPDATE state_payloads SET payload='{}' WHERE name='atlas'")
    unavailable = json.loads(server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target), format="json"))
    assert unavailable["status"] == "unavailable" and "source_call_relations" not in unavailable


# This fixture uses the actual same-capture native protocol, not authored spans.
from tools.tests.test_source_import_call_witness import returned_source_samples, implicit_source_samples


def _returned_projection_context(sample, symbol="Goal", limit=3):
    from tools.core.state_flow import project_state_flow_focus
    suffix="ts"
    rel="target."+suffix if symbol=="Goal" else "factory."+suffix
    atlas=deepcopy(sample["atlas"]);query={}
    focus=project_state_flow_focus(atlas,project="MAIN",file=rel,symbol=symbol,
        max_items=limit,scan_limit=5000,_source_query_context=query)
    assert focus["status"]=="selected"
    focus["source_binding"]="snapshot_and_live_match"
    statuses={"MAIN::"+path:{"resolved_node":"MAIN::"+path,"target_file":path,
        "source_snapshot_hash":row["hash"],"source_snapshot_status":"ok","drift_check_status":"match",
        "inside_root":True,"exists":True,"indexed":True} for path,row in query["files"].items()}
    return focus,query,statuses


@pytest.mark.parametrize("symbol",["Goal","Local"])
def test_returned_typed_relations_preserve_owner(returned_source_samples,symbol):
    from tools.core.source_returned_callable_relations import prepare_returned_callable_relations, project_returned_callable_relations
    focus,query,statuses=_returned_projection_context(returned_source_samples["ts"],symbol)
    basis={"storage_namespace":"synthetic-held-primary","primary_source":"sqlite_primary","primary_identity":"sqlite:"+"1"*64}
    prepared=prepare_returned_callable_relations(focus,query,primary_basis=basis,limit=3,budget=5000)
    matches={ref:True for ref in statuses}
    view=project_returned_callable_relations(prepared,focus,statuses,primary_basis=basis,primary_matches=matches,budget=5000)
    assert view["records"],view
    for row in view["records"]:
        roles={n["id"]:n for n in row["nodes"]}
        assert roles["outer_callable"]["span"]!=roles["returned_callable"]["span"]
        relations={(r["kind"],r["from"],r["to"]) for r in row["relations"]}
        assert ("lexically_returns_callable","return_site","returned_callable") in relations
        assert ("contains_call","returned_callable","call") in relations
        assert ("contains_call","outer_callable","call") not in relations
        assert row["runtime_execution"]=="not_performed"
        assert row["target_symbol"]==symbol
    assert view["whole_graph_completeness"]=="not_established"
    assert view["visited_records"]<=5000


@pytest.mark.parametrize("damage",["legacy","malformed","drift","primary","basis","origin","scope","budget",
                                   "empty_version","empty_source"])
def test_returned_relation_refusals(returned_source_samples,damage):
    from tools.core.returned_callable_source_contract import KEY as RKEY, COVERAGE_KEY
    from tools.core.source_returned_callable_relations import prepare_returned_callable_relations, project_returned_callable_relations
    focus,query,statuses=_returned_projection_context(returned_source_samples["ts"],"Local")
    if damage=="legacy":
        for info in query["files"].values():info.pop(COVERAGE_KEY,None)
    elif damage=="malformed":
        for outer in query["root_record"]["symbols"]:
            if RKEY in outer:outer[RKEY]["version"]="bad"
    elif damage.startswith("empty_"):
        from tools.core.returned_callable_source_contract import OWNER_ROLES
        for outer in query["root_record"]["symbols"]:
            if RKEY not in outer:continue
            e=outer[RKEY]
            e.update(status="not_applicable",reason="owner_shape_unsupported",records=[],call_count=0,omitted=0,
                     callback_kind=None,**dict.fromkeys(OWNER_ROLES))
            e["version" if damage=="empty_version" else "source_hash"]="bad"
    basis={"storage_namespace":"synthetic-held-primary","primary_source":"sqlite_primary","primary_identity":"sqlite:"+"1"*64}
    prepared=prepare_returned_callable_relations(focus,query,primary_basis=basis,limit=3,budget=5000)
    matches={ref:True for ref in statuses};current=dict(basis);budget=5000
    if damage=="drift":statuses[focus["target"]["atlas_ref"]]["drift_check_status"]="mismatch"
    elif damage=="primary":matches[focus["target"]["atlas_ref"]]=False
    elif damage=="basis":current["primary_identity"]="sqlite:"+"2"*64
    elif damage=="origin":
        for entry in prepared["entries"]:entry["origin"]=tuple(entry["origin"])
    elif damage=="scope":focus["source_binding"]="snapshot_match_live_unverified"
    elif damage=="budget":budget=1
    view=project_returned_callable_relations(prepared,focus,statuses,primary_basis=current,primary_matches=matches,budget=budget)
    assert not view["records"],view
    if damage.startswith("empty_"):assert view["status"]=="unavailable",view
    assert view["whole_graph_completeness"]=="not_established"



@pytest.mark.parametrize("case", ["positive", "repeated", "two", "older_priority", "origin",
                                  "catalogue_entry", "catalogue_list", "root", "drift", "primary", "basis", "budget"])
def test_outer_parameter_selected_owner_projection(returned_source_samples, case):
    from tools.core.returned_callable_source_contract import KEY as RKEY
    from tools.core.source_returned_callable_relations import prepare_returned_callable_relations, project_returned_callable_relations
    owner = {"repeated": "ParamRepeated", "two": "ParamTwo", "older_priority": "ParamPriority"}.get(case, "Make")
    limit = 1 if case == "older_priority" else 4
    focus, query, statuses = _returned_projection_context(returned_source_samples["ts"], owner, limit)
    basis = {"storage_namespace":"synthetic-held-primary","primary_source":"sqlite_primary","primary_identity":"sqlite:"+"1"*64}
    prepared = prepare_returned_callable_relations(focus, query, primary_basis=basis, limit=limit, budget=5000)
    assert prepared["entries"]
    matches = {ref:True for ref in statuses}
    current = dict(basis); budget = 5000
    if case == "origin":
        for entry in prepared["entries"]: entry["origin"] = tuple(entry["origin"])
    elif case == "catalogue_entry":
        e = query["root_symbol"][RKEY]
        e["outer_parameter_bindings"][0] = deepcopy(e["outer_parameter_bindings"][0])
    elif case == "catalogue_list":
        e = query["root_symbol"][RKEY]
        e["outer_parameter_bindings"] = list(e["outer_parameter_bindings"])
    elif case == "root": query["root_symbol"] = deepcopy(query["root_symbol"])
    elif case == "drift": statuses[focus["target"]["atlas_ref"]]["drift_check_status"] = "mismatch"
    elif case == "primary": matches[focus["target"]["atlas_ref"]] = False
    elif case == "basis": current["primary_identity"] = "sqlite:"+"2"*64
    elif case == "budget": budget = 1
    view = project_returned_callable_relations(prepared, focus, statuses, primary_basis=current, primary_matches=matches, budget=budget)
    if case in {"origin","catalogue_entry","catalogue_list","root","drift","primary","basis","budget"}:
        assert not view["records"], view
        return
    if case == "older_priority":
        assert view["records"][0]["target_family"] == "same_file"
        assert view["records"][0]["outer_symbol"] == "ParamOlder"
        assert view["record_count"] == 2 and view["omitted"] == 1
        return
    assert len(view["records"]) == {"repeated":2,"two":3}.get(case,1)
    for row in view["records"]:
        roles = {n["id"]:n for n in row["nodes"]}
        assert "target_callable" not in roles and "target_symbol" not in row
        assert row["query_role"] == "selected_outer_owner" and row["target_family"] == "outer_parameter"
        links = {(r["kind"],r["from"],r["to"]) for r in row["relations"]}
        assert ("lexical_outer_parameter_binding","callee","parameter_binding") in links
        assert ("contains_call","outer_callable","call") not in links
        assert all(node["basis"] == roles["outer_callable"]["basis"] for node in row["nodes"])
        assert row["parameter_index_semantics"] == "local_witness_catalogue_not_argument_position"
        assert row["runtime_execution"] == "not_performed"
    assert view["whole_graph_completeness"] == "not_established"
    assert view["visited_records"] <= 5000



@pytest.mark.parametrize("symbol",["Goal","Local"])
def test_implicit_typed_relations_preserve_owner(implicit_source_samples,symbol):
    from tools.core.returned_callable_source_contract import KEY as RKEY
    from tools.core.source_returned_callable_relations import prepare_returned_callable_relations, project_returned_callable_relations
    sample=implicit_source_samples["ts"]
    focus,query,statuses=_returned_projection_context(sample,symbol)
    basis={"storage_namespace":"synthetic-held-primary","primary_source":"sqlite_primary","primary_identity":"sqlite:"+"1"*64}
    prepared=prepare_returned_callable_relations(focus,query,primary_basis=basis,limit=3,budget=5000)
    view=project_returned_callable_relations(prepared,focus,statuses,primary_basis=basis,
        primary_matches={ref:True for ref in statuses},budget=5000)
    assert view["records"],view
    for row in view["records"]:
        roles={n["id"]:n for n in row["nodes"]}
        source=next(x for x in sample["atlas"]["MAIN"]["files"]["factory.ts"]["symbols"]
                    if x["name"]==row["outer_symbol"])[RKEY]
        assert roles["return_site"]["kind"]=="arrow_expression_body"
        assert roles["return_site"]["span"]==source["return_expression"]
        relations={(r["kind"],r["from"],r["to"]) for r in row["relations"]}
        assert ("contains_implicit_return_expression","outer_callable","return_site") in relations
        assert ("implicitly_returns_callable","return_site","returned_callable") in relations
        assert ("contains_call","returned_callable","call") in relations
        assert ("contains_call","outer_callable","call") not in relations
        assert not any(n["kind"]=="return_statement" for n in row["nodes"])
        assert row["runtime_execution"]=="not_performed" and row["target_symbol"]==symbol
    assert view["whole_graph_completeness"]=="not_established"


@pytest.mark.parametrize("damage",["legacy","fake_statement","kind","drift","primary","basis","origin","scope","budget","empty"])
def test_implicit_relation_refusals(implicit_source_samples,damage):
    from tools.core.returned_callable_source_contract import KEY as RKEY,COVERAGE_KEY,LEGACY_VERSION,OWNER_ROLES
    from tools.core.source_returned_callable_relations import prepare_returned_callable_relations, project_returned_callable_relations
    focus,query,statuses=_returned_projection_context(implicit_source_samples["ts"],"Local")
    if damage=="legacy":
        for info in query["files"].values():info[COVERAGE_KEY]["version"]=LEGACY_VERSION
    elif damage in ("fake_statement","kind","empty"):
        for outer in query["root_record"]["symbols"]:
            if RKEY not in outer:continue
            e=outer[RKEY]
            if damage=="fake_statement":e["return_statement"]=deepcopy(e["callback"])
            elif damage=="kind":e["owner_callable_kind"]="function_declaration"
            else:
                e.update(status="not_applicable",reason="owner_shape_unsupported",records=[],call_count=0,omitted=0,
                    callback_kind=None,return_kind=None,owner_callable_kind=None,**dict.fromkeys(OWNER_ROLES))
                e["source_hash"]="bad"
    basis={"storage_namespace":"synthetic-held-primary","primary_source":"sqlite_primary","primary_identity":"sqlite:"+"1"*64}
    prepared=prepare_returned_callable_relations(focus,query,primary_basis=basis,limit=3,budget=5000)
    matches={ref:True for ref in statuses};current=dict(basis);budget=5000
    if damage=="drift":statuses[focus["target"]["atlas_ref"]]["drift_check_status"]="mismatch"
    elif damage=="primary":matches[focus["target"]["atlas_ref"]]=False
    elif damage=="basis":current["primary_identity"]="sqlite:"+"2"*64
    elif damage=="origin":
        for entry in prepared["entries"]:entry["origin"]=tuple(entry["origin"])
    elif damage=="scope":focus["source_binding"]="snapshot_match_live_unverified"
    elif damage=="budget":budget=1
    view=project_returned_callable_relations(prepared,focus,statuses,primary_basis=current,primary_matches=matches,budget=budget)
    assert not view["records"],view
    assert view["whole_graph_completeness"]=="not_established"


from tools.tests.test_source_direct_call_witness import argument_samples, argument_context


def _argument_projection(samples,suffix,root="Make",limit=4):
    from tools.core.source_impact_projection import project_source_impact
    values=argument_context(samples,suffix,root,limit)
    focus,contexts,query,statuses,primary=values
    matches={ref:True for ref in statuses}
    _impact,views=project_source_impact(focus,contexts,query,statuses,primary_basis=primary,
        qualify=lambda *args:matches,limit=limit,budget=10000)
    planned,qualified=query["_same_file_argument_plan"]
    return values,views["source_same_file_upstream_relations"],planned,qualified


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("root,index", [("Make",0),("MakeFunction",0),("Order",1),("Unicode",0)])
def test_argument_projection_joins_actual_declaration_not_catalogue_position(argument_samples,suffix,root,index):
    from tools.core.source_reverse_same_file_relations import project_argument_parameter_companion
    values,base,planned,matches=_argument_projection(argument_samples,suffix,root,limit=1)
    focus,_,query,statuses,primary=values;before=deepcopy(base)
    section=project_argument_parameter_companion(planned,focus,query["files"],statuses,base,
        primary_basis=primary,primary_matches=matches,limit=1,budget=10000)
    assert section["records"],section
    row=section["records"][0]
    assert row["argument_index"]==row["formal_parameter_index"]==0
    assert row["returned_parameter_binding_index"]==index
    assert row["catalogue_index_semantics"]=="local_witness_not_argument_position"
    assert row["parent_call"]["source_call_ordinal"]==base["records"][0]["source_call_ordinal"]
    assert row["parent_call"]["record_index"]==base["records"][0]["record_index"]
    assert row["runtime_execution"]=="not_performed"
    assert all(n["basis"]["source_hash"]==focus["target"]["source_hash"] for n in row["nodes"])
    assert "primary_identity" not in row
    assert base==before and not section.get("runtime_target")
    if root=="MakeFunction":assert row["argument_name"]=="opaque"


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("damage",["legacy","version","bad_index","name","primary","source","origin","selected","catalogue","budget"])
def test_argument_projection_refusals_do_not_erase_base_witness(argument_samples,suffix,damage):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY
    from tools.core.returned_callable_source_contract import KEY as RKEY
    from tools.core.source_reverse_same_file_relations import project_argument_parameter_companion
    values,base,planned,matches=_argument_projection(argument_samples,suffix,limit=1)
    focus,_,query,statuses,primary=values;before=deepcopy(base)
    origin=planned["entries"][0]["origin"];budget=10000
    if damage=="legacy":origin.symbol.pop(ARGUMENT_KEY)
    elif damage=="version":origin.symbol[ARGUMENT_KEY]["version"]="old"
    elif damage=="bad_index":origin.symbol[ARGUMENT_KEY]["records"][origin.call_index]["formal_parameter_index"]=True
    elif damage=="name":origin.symbol[ARGUMENT_KEY]["records"][origin.call_index]["parameter_name"]="other"
    elif damage=="primary":primary={**primary,"primary_identity":"b"*64}
    elif damage=="source":statuses[focus["target"]["atlas_ref"]]["drift_check_status"]="changed"
    elif damage=="origin":focus["same_file_direct_calls"]["items"][0]=deepcopy(focus["same_file_direct_calls"]["items"][0])
    elif damage=="selected":planned["context"]["symbol"]=deepcopy(planned["context"]["symbol"])
    elif damage=="catalogue":planned["context"]["symbol"][RKEY]["outer_parameter_bindings"][0]["parameter_name"]="other"
    elif damage=="budget":budget=1
    section=project_argument_parameter_companion(planned,focus,query["files"],statuses,base,
        primary_basis=primary,primary_matches=matches,limit=1,budget=budget)
    assert not section["records"],section
    assert section["visited_records"]<=budget and base==before


@pytest.mark.parametrize("suffix",["ts","js"])
@pytest.mark.parametrize("replace",["descriptor","catalogue"])
def test_argument_projection_rechecks_held_entries_after_its_guard(argument_samples,suffix,monkeypatch,replace):
    from tools.core import source_direct_call_contract as contract
    from tools.core.returned_callable_source_contract import KEY as RKEY
    from tools.core.source_reverse_same_file_relations import project_argument_parameter_companion
    values,base,planned,matches=_argument_projection(argument_samples,suffix,limit=1)
    focus,_,query,statuses,primary=values
    native=contract.argument_parameter_current
    def changed(*args,**kwargs):
        valid=native(*args,**kwargs)
        if replace=="descriptor":
            e=args[0];e["records"][0]=deepcopy(e["records"][0])
        else:
            e=planned["context"]["symbol"][RKEY];e["outer_parameter_bindings"][0]=deepcopy(e["outer_parameter_bindings"][0])
        return valid
    monkeypatch.setattr(contract,"argument_parameter_current",changed)
    section=project_argument_parameter_companion(planned,focus,query["files"],statuses,base,
        primary_basis=primary,primary_matches=matches,limit=1,budget=10000)
    assert not section["records"],section


from tools.tests.test_source_direct_call_witness import compact_scoped_samples,caller_parameter_samples,argument_context


def _scoped_test_projection(samples,suffix="ts"):
    from tools.core.source_returned_callable_relations import prepare_returned_callable_relations
    focus,_,query,statuses,basis=argument_context(samples,suffix,root="makeHandler",limit=4)
    prepared=prepare_returned_callable_relations(focus,query,primary_basis=basis,limit=4,budget=50000)
    matches={ref:True for ref in statuses}
    return prepared,focus,statuses,basis,matches


@pytest.mark.parametrize("suffix",["ts","js"])
def test_scoped_method_retained_projection(compact_scoped_samples,caller_parameter_samples,suffix):
    from tools.core.source_returned_callable_relations import project_scoped_method_calls,prepare_returned_callable_relations
    prepared,focus,statuses,basis,matches=_scoped_test_projection(compact_scoped_samples,suffix)
    view=project_scoped_method_calls(prepared,focus,statuses,primary_basis=basis,primary_matches=matches,limit=4,budget=50000)
    assert view["shown"]==view["record_count"]==1,view
    row=view["records"][0];assert row["argument_binding"]["status"]=="observed"
    roles={n["id"]:n for n in row["nodes"]}
    assert roles["argument_declaration"]["kind"]=="parameter_declaration"
    edges={(e["kind"],e["from"],e["to"]) for e in row["relations"]}
    assert ("declares_method","returned_object","method") in edges
    assert ("contains_own_body_call","method","call") in edges
    assert ("lexical_argument_parameter_binding","argument","argument_binding") in edges
    assert view["argument_value_transfer"]==view["receiver_resolution"]=="not_established"
    # A qualified source root with zero old own-call records remains useful.
    focus,_,query,statuses,basis=argument_context(caller_parameter_samples,suffix,root="Make",limit=4)
    prepared=prepare_returned_callable_relations(focus,query,primary_basis=basis,limit=4,budget=50000)
    view=project_scoped_method_calls(prepared,focus,statuses,primary_basis=basis,primary_matches={r:True for r in statuses},limit=4,budget=50000)
    assert any(r["source_symbol_ordinal"]==next(i for i,s in enumerate(query["root_record"]["symbols"]) if s["name"]=="EmptyRoot") for r in view["records"])


@pytest.mark.parametrize("damage",["primary","drift","origin","carrier","tail","budget"])
def test_scoped_method_projection_refusals(compact_scoped_samples,damage):
    from tools.core.source_returned_callable_relations import project_scoped_method_calls
    from tools.core.returned_callable_source_contract import SCOPED_KEY
    prepared,focus,statuses,basis,matches=_scoped_test_projection(compact_scoped_samples)
    query=prepared["context"];ref=focus["target"]["atlas_ref"]
    budget=50000
    if damage=="primary":matches[ref]=False
    elif damage=="drift":statuses[ref]["drift_check_status"]="different"
    elif damage=="origin":query["files"]["factory.ts"]=deepcopy(query["root_record"])
    elif damage=="carrier":query["root_symbol"].pop(SCOPED_KEY)
    elif damage=="tail":query["root_symbol"][SCOPED_KEY]["records"][-1]["owner_index"]=999
    elif damage=="budget":budget=1
    view=project_scoped_method_calls(prepared,focus,statuses,primary_basis=basis,primary_matches=matches,limit=4,budget=budget)
    assert not view["records"],view
    assert view["visited_records"]<=budget


def parameter_use_frame(*, renamed=False, nonzero=False, uses=1, supplies=1, limit=8):
    """Authored held native frame; no parser, target IO or Atlas production."""
    from tools.core.returned_callable_source_contract import (
        KEY, VERSION, COVERAGE, SCOPED_KEY, SCOPED_VERSION, SCOPED_COVERAGE,
    )
    from tools.core.source_returned_callable_relations import (
        ReturnedCallableOrigin, _view, VIEW, project_returned_callable_relations,
        project_scoped_method_calls,
    )
    name, param, next_name = ("factory", "work", "incoming") if renamed else ("make", "handler", "next")
    prefix = "\ufeff// \U0001f680\r\n" if renamed else ""
    args = param + (", other" if nonzero else "")
    calls = (["other(value);"] if nonzero else []) + [f"{param}(value);" for _ in range(uses)]
    method = f"apply({next_name}) {{ return " + " + ".join(f"{name}({next_name})" for _ in range(supplies)) + "; }"
    object_text = "{ " + method + " }"
    text = prefix + f"const {name} = ({args}) => (value) => {{ " + " ".join(calls) + " return " + object_text + "; };"
    digest = hashlib.sha256(text.encode()).hexdigest()
    def span(start, end):
        return {"start":len(text[:start].encode()), "end":len(text[:end].encode()),
            "line":text[:start].count("\n")+1, "end_line":text[:end-1].count("\n")+1}
    def token(value, at=0):
        start=text.index(value, at);return span(start,start+len(value))
    start=text.index(name);end=text.rindex("}")
    owner=span(start,end+1)
    callback=span(text.index("(value)"),end+1)
    body=span(text.index("{",text.index("(value)")),end+1)
    bindings=[]
    for i, binding_name in enumerate((["other",param] if nonzero else [param])):
        declaration=token(binding_name,text.index("(",start))
        bindings.append({"binding_index":i,"parameter_name":binding_name,
                         "spans":{"parameter_declaration":declaration,"parameter_binding":dict(declaration)}})
    rows=[];cursor=body["start"]-len(prefix.encode())+len(prefix)
    # Character indices are used only by this authored independent UTF-8 oracle.
    cursor=text.index("{",text.index("(value)"))+1
    for binding_name in (["other"] if nonzero else []) + [param]*uses:
        pos=text.index(binding_name+"(value)",cursor)
        index=0 if binding_name=="other" or not nonzero else 1
        rows.append({"call_index":len(rows),"status":"observed","reason":None,"family":"outer_parameter",
            "parameter_binding_index":index,"parameter_name":binding_name,
            "spans":{"call":span(pos,pos+len(binding_name)+7),"callee":span(pos,pos+len(binding_name))}})
        cursor=pos+len(binding_name)+7
    evidence={"version":VERSION,"coverage":COVERAGE,"status":"observed","reason":None,
        "source_hash":digest,"offset_unit":"utf8_bytes","ast_contract_version":AST_CONTRACT_VERSION,
        "owner":owner,"body":callback,"return_statement":None,"return_expression":callback,
        "callback":callback,"callback_body":body,"callback_kind":"arrow",
        "return_kind":"implicit_arrow_expression","owner_callable_kind":"arrow",
        "records":rows,"outer_parameter_bindings":bindings,"call_count":len(rows),
        "omitted":0,"runtime_execution":"not_established"}
    method_start=text.index(method);method_end=method_start+len(method)
    method_body=span(text.index("{",method_start),method_end)
    object_start=text.index(object_text)
    method_owner={"owner_index":0,"kind":"returned_object_method","name":"apply",
        "spans":{"declaration":span(method_start,method_end),"body":method_body,
                 "object":span(object_start,object_start+len(object_text)),
                 "return_statement":span(object_start-7,object_start+len(object_text)+1)}}
    native=[];cursor=text.index("return ",method_start)
    target_param=token(param,text.index("(",start))
    argument_decl=token(next_name,method_start)
    for i in range(supplies):
        pos=text.index(name+"("+next_name+")",cursor);call=span(pos,pos+len(name)+len(next_name)+2)
        native.append({"call_index":i,"owner_index":0,"status":"observed","reason":None,
            "syntax_kind":"typescript.SyntaxKind.VariableDeclaration",
            "initializer_kind":"typescript.SyntaxKind.ArrowFunction","target_name":name,
            "spans":{"call":call,"callee":span(pos,pos+len(name)),"target_declaration":owner,
                     "target_binding":token(name),"target_initializer":span(text.index("(",start),end+1)},
            "argument":{"call_index":i,"status":"observed","reason":None,
                "argument_index":0,"formal_parameter_index":0,"argument_name":next_name,"parameter_name":param,
                "source_binding_kind":"immediate_caller_required_parameter",
                "spans":{"argument_reference":span(pos+len(name)+1,pos+len(name)+1+len(next_name)),
                    "argument_binding":argument_decl,"argument_declaration":argument_decl,
                    "parameter_declaration":target_param,"parameter_binding":target_param}}})
        cursor=text.index(name+"("+next_name+")",cursor)+len(name)+len(next_name)+2
    scoped={"version":SCOPED_VERSION,"coverage":SCOPED_COVERAGE,"status":"observed","reason":None,
        "source_hash":digest,"offset_unit":"utf8_bytes","ast_contract_version":AST_CONTRACT_VERSION,
        "owner":owner,"callback":callback,"owners":[method_owner],"records":native,
        "call_count":len(native),"omitted":0,"runtime_execution":"not_established"}
    selected={"name":name,"type":"Arrow",**owner,KEY:evidence,SCOPED_KEY:scoped}
    record={"hash":digest,"size":len(text.encode()),"loc":text.count("\n")+1,"workspace_rel":"factory.ts",
        "ast_contract_version":AST_CONTRACT_VERSION,
        "parser_evidence":{"status":"observed","parser_kind":"typescript_compiler_api"},"symbols":[selected]}
    files={"factory.ts":record};ref="MAIN::factory.ts"
    target={"atlas_ref":ref,"target_ref":ref,"target_file":"factory.ts","source_hash":digest,
            "symbol":name,"start_line":owner["line"],"end_line":owner["end_line"]}
    focus={"status":"selected","search_complete":True,"source_binding":"snapshot_and_live_match",
        "selector":{"project":"MAIN","file":"factory.ts","symbol":name},"target":target}
    statuses={ref:{"resolved_node":ref,"target_file":"factory.ts","source_snapshot_hash":digest,
        "source_snapshot_status":"ok","drift_check_status":"match","inside_root":True,"exists":True,"indexed":True}}
    primary={"storage_namespace":"/authored","primary_source":"sqlite_primary","primary_identity":"sqlite:"+"c"*64}
    query={"files":files,"root_record":record,"root_symbol":selected,"project":"MAIN","project_data":{"files":files}}
    entries=[{"origin":ReturnedCallableOrigin(record,selected,0,evidence,row,i,bindings,
        row["parameter_binding_index"],bindings[row["parameter_binding_index"]]),
        "target":target,"target_record":record} for i,row in enumerate(rows[:limit])]
    initial=_view();initial.update(record_count=len(rows),scan_complete=True,status="partial")
    plan={"view":initial,"entries":entries,"context":query,"primary_basis":primary,
          "reserved_records":0,"scoped_roots":[(record,selected,0,evidence)]}
    matches={ref:True}
    returned=project_returned_callable_relations(plan,focus,statuses,primary_basis=primary,primary_matches=matches,budget=10000)
    methods=project_scoped_method_calls(plan,focus,statuses,primary_basis=primary,primary_matches=matches,limit=limit,budget=10000)
    returned["scoped_method_calls"]=methods;focus[VIEW]=returned
    return {"text":text,"plan":plan,"focus":focus,"statuses":statuses,"primary":primary,"matches":matches,
            "returned":returned,"scoped":methods,"selected":selected,"limit":limit}


def parameter_use_project(frame, budget=10000):
    from tools.core.source_returned_callable_relations import project_parameter_use_paths
    return project_parameter_use_paths(frame["plan"],frame["focus"],frame["statuses"],
        frame["returned"],frame["scoped"],primary_basis=frame["primary"],
        primary_matches=frame["matches"],limit=frame["limit"],budget=budget)


@pytest.mark.parametrize("renamed,nonzero",[(False,False),(True,False),(False,True),(True,True)])
def test_parameter_use_qualified_typed_declaration_and_unchanged_parents(renamed,nonzero):
    f=parameter_use_frame(renamed=renamed,nonzero=nonzero)
    before=deepcopy((f["returned"],f["scoped"]))
    view=parameter_use_project(f)
    assert view["status"]=="observed",view
    assert view["shown"]==view["record_count"]==1 and view["omitted"]==0
    assert (f["returned"],f["scoped"])==before
    link=view["records"][0]
    use=f["returned"]["records"][link["use"]["record_index"]]
    supplied=f["scoped"]["records"][link["supplied"]["record_index"]]
    a={node["id"]:node for node in use["nodes"]};b={node["id"]:node for node in supplied["nodes"]}
    assert a["parameter_declaration"]==b["parameter_declaration"]
    assert a["parameter_binding"]["kind"]=="declaration_binding"
    assert b["parameter_binding"]["kind"]=="parameter_binding"
    assert use["source_parameter_binding_index"]==int(nonzero)
    assert supplied["argument_binding"]["formal_parameter_index"]==0
    assert view["runtime_value_transfer"]=="not_established"
    for parent in (use,supplied):
        for node in parent["nodes"]:
            raw=f["text"].encode()[node["span"]["start"]:node["span"]["end"]]
            assert raw and raw.decode("utf8")


@pytest.mark.parametrize("uses,supplies,limit,shown,count",[(2,2,8,4,4),(3,2,2,2,4),(3,3,1,1,1)])
def test_parameter_use_occurrences_and_retained_pair_cap(uses,supplies,limit,shown,count):
    f=parameter_use_frame(uses=uses,supplies=supplies,limit=limit)
    view=parameter_use_project(f)
    assert view["shown"]==shown and view["record_count"]==count
    assert view["omitted"]==count-shown
    assert view["status"]==("observed" if count==shown and limit>=max(uses,supplies) else "partial")
    assert len({(r["supplied"]["record_index"],r["use"]["record_index"]) for r in view["records"]})==shown


@pytest.mark.parametrize("damage",[
    "primary","match","hash","ast","span","name","owner","legacy","carrier","origin","binding_bool",
    "record_bool","call_bool","method_bool","formal_bool","catalogue_bool","duplicate","dangling","source_drift",
    "missing_parent","missing_context","binding_kind",
])
def test_parameter_use_refuses_mismatched_or_dangling_parent_without_erasing_it(damage):
    from tools.core.returned_callable_source_contract import KEY,SCOPED_KEY
    f=parameter_use_frame()
    root=f["returned"]["records"][0];scoped=f["scoped"]["records"][0]
    if damage=="primary": f["returned"]["basis"]["primary_identity"]="sqlite:"+"e"*64
    elif damage=="match": f["matches"]["MAIN::factory.ts"]=False
    elif damage=="hash": root["nodes"][0]["basis"]["source_hash"]="e"*64
    elif damage=="ast": scoped["nodes"][0]["basis"]["ast_contract_version"]="future"
    elif damage=="span": root["nodes"][-2]["span"]["start"]+=1
    elif damage=="name": root["parameter_name"]="other"
    elif damage=="owner": f["selected"][KEY]["owner"]["end"]-=1
    elif damage=="legacy": f["selected"][KEY]["version"]="v2-direct-returned-callable-source"
    elif damage=="carrier": f["selected"][SCOPED_KEY]["records"]=[]
    elif damage=="origin": f["plan"]["entries"][0]["origin"]=f["plan"]["entries"][0]["origin"]._replace(call_index=2)
    elif damage=="binding_bool": root["source_parameter_binding_index"]=False
    elif damage=="record_bool": root["record_index"]=False
    elif damage=="call_bool": scoped["source_call_ordinal"]=False
    elif damage=="method_bool": scoped["source_method_ordinal"]=False
    elif damage=="formal_bool": scoped["argument_binding"]["formal_parameter_index"]=False
    elif damage=="catalogue_bool": scoped["argument_binding"]["returned_parameter_binding_index"]=False
    elif damage=="duplicate": f["returned"]["records"].append(deepcopy(root))
    elif damage=="dangling": scoped["nodes"].pop()
    elif damage=="source_drift": f["statuses"]["MAIN::factory.ts"]["drift_check_status"]="changed"
    elif damage=="missing_parent": f["returned"].pop("scoped_method_calls")
    elif damage=="missing_context": f["plan"]["context"]=[]
    else: scoped["nodes"][-1]["kind"]="declaration_binding"
    before=deepcopy((f["returned"],f["scoped"]))
    view=parameter_use_project(f)
    assert view["status"]=="unavailable" and not view["records"],view
    assert (f["returned"],f["scoped"])==before


@pytest.mark.parametrize("damage",["evidence","carrier","parent","entry","source","primary"])
def test_parameter_use_rechecks_retained_membership_after_guard(monkeypatch,damage):
    import tools.core.returned_callable_source_contract as contract
    from tools.core.returned_callable_source_contract import KEY,SCOPED_KEY
    f=parameter_use_frame();original=contract.scoped_calls_current
    def guard(*args,**kwargs):
        result=original(*args,**kwargs)
        if damage=="evidence":f["selected"][KEY]=deepcopy(f["selected"][KEY])
        elif damage=="carrier":f["selected"][SCOPED_KEY]=deepcopy(f["selected"][SCOPED_KEY])
        elif damage=="parent":f["returned"]["records"][0]["outer_symbol"]="changed"
        elif damage=="entry":f["plan"]["entries"][0]["origin"]=deepcopy(f["plan"]["entries"][0]["origin"])
        elif damage=="source":f["statuses"]["MAIN::factory.ts"]["drift_check_status"]="changed"
        else:f["primary"]["storage_namespace"]="/foreign"
        return result
    monkeypatch.setattr(contract,"scoped_calls_current",guard)
    view=parameter_use_project(f)
    assert view["status"]=="unavailable" and not view["records"],view


@pytest.mark.parametrize("budget",[0,1,5,50])
def test_parameter_use_shared_work_limit_has_no_partial_links(budget):
    f=parameter_use_frame();before=deepcopy(f["returned"])
    view=parameter_use_project(f,budget=budget)
    assert view["status"]=="unavailable" and not view["records"]
    assert 0<=view["visited_records"]<=budget and f["returned"]==before


def test_parameter_use_zero_retained_parents_does_not_claim_global_absence():
    f=parameter_use_frame()
    f["returned"]["records"]=[];f["scoped"]["records"]=[]
    view=parameter_use_project(f)
    assert view["status"]=="observed" and view["record_count"]==0
    assert view["record_count_semantics"]=="retained_qualified_parent_pairs_only"
    assert view["whole_graph_completeness"]=="not_established"


def test_parameter_use_work_counter_preserves_existing_spend_semantics():
    from tools.core.source_returned_callable_relations import _Work,_Exhausted
    work=_Work(3)
    assert work.try_spend(2) and work.used==2
    for invalid in [True,-1,2]:
        assert not work.try_spend(invalid) and work.used==2
    work.spend(1)
    with pytest.raises(_Exhausted):work.spend(1)
    assert work.used==3


def ordinary_parameter_use_frame(*, callers=1, const=False, nonzero=False, renamed=False, limit=8, capture=True, defer=False):
    """Authored current native frames for both existing owners; no parser or IO."""
    from tools.core.returned_callable_source_contract import KEY as RETURNED,SCOPED_KEY,COVERAGE_KEY,VERSION as RV,COVERAGE as RC
    from tools.core.source_direct_call_contract import (KEY,PARENT,VERSION,COVERAGE,ARGUMENT_KEY,ARGUMENT_VIEW,
        ARGUMENT_V2_VERSION,ARGUMENT_V2_COVERAGE)
    from tools.core.source_coordinates import SAME_FILE_DIRECT_CALL_COORDINATE_VERSION
    from tools.core.source_call_origins import ReverseCallOrigin
    from tools.core.source_reverse_same_file_relations import plan_same_file_relations,project_same_file_relations,project_argument_parameter_companion,VIEW
    from tools.core.source_returned_callable_relations import project_returned_callable_relations,project_scoped_method_calls
    f=parameter_use_frame(nonzero=nonzero,renamed=renamed,limit=limit)
    selected=f["selected"];name=selected["name"];param=selected[RETURNED]["outer_parameter_bindings"][int(nonzero)]["parameter_name"]
    text=f["text"]
    if const:text+="\nconst supplied = () => 1;"
    for i in range(callers):text+=f"\nfunction Caller{i}(" + ("" if const else "input") + f") {{ return {name}(" + ("supplied" if const else "input") + "); }"
    digest=hashlib.sha256(text.encode()).hexdigest()
    def span(a,z):return {"start":len(text[:a].encode()),"end":len(text[:z].encode()),
        "line":text[:a].count("\n")+1,"end_line":text[:z-1].count("\n")+1}
    def token(t,at=0):
        a=text.index(t,at);return span(a,a+len(t))
    record=f["plan"]["context"]["root_record"];files=f["plan"]["context"]["files"]
    record.update(hash=digest,size=len(text.encode()),loc=text.count("\n")+1)
    for k in (RETURNED,SCOPED_KEY):selected[k]["source_hash"]=digest
    record[COVERAGE_KEY]={"version":RV,"scope":RC,"status":"observed","reason":"",
        "source_hash":digest,"atlas_source_hash":digest,"ast_contract_version":AST_CONTRACT_VERSION}
    f["focus"]["target"]["source_hash"]=digest
    f["statuses"]["MAIN::factory.ts"]["source_snapshot_hash"]=digest
    parents=[];origins=[]
    for i in range(callers):
        a=text.index(f"function Caller{i}");z=text.index("}",a)+1;body_start=text.index("{",a)
        call_start=text.index(name+"(",body_start);argument_name="supplied" if const else "input"
        call=token(name+"("+argument_name+")",call_start)
        declaration=token(param,text.index("("))
        argument_declaration=(span(text.index("supplied"),text.index(";",text.index("supplied"))) if const else token("input",a))
        argument_binding=token(argument_name,text.index("supplied") if const else a)
        parent_call={"target_symbol":name,"target_start":selected["start"],"line":call["line"],"end_line":call["end_line"]}
        carrier={"status":"observed","calls":[parent_call],"omitted":0,"limitations":[],
            "binding_scope":"single_file_lexical_direct_callable","runtime_execution":"not_established",
            "version":SAME_FILE_DIRECT_CALL_COORDINATE_VERSION,"offset_unit":"utf8_bytes","source_hash":digest,"ast_contract_version":AST_CONTRACT_VERSION}
        owner=span(a,z);body=span(body_start,z)
        native={"call_index":0,"status":"observed","reason":None,
            "syntax_kind":"typescript.SyntaxKind.VariableDeclaration","initializer_kind":"typescript.SyntaxKind.ArrowFunction",
            "spans":{"call":call,"callee":token(name,call_start),"target_declaration":{k:selected[k] for k in ("start","end","line","end_line")},
                "target_binding":token(name),"target_initializer":span(text.index("("),len(f["text"])-1)}}
        base={"version":VERSION,"coverage":COVERAGE,"status":"observed","reason":None,
            "source_hash":digest,"offset_unit":"utf8_bytes","ast_contract_version":AST_CONTRACT_VERSION,
            "owner":owner,"body":body,"parent_call_count":1,"records":[native],"omitted":0,"runtime_execution":"not_established"}
        argument={"call_index":0,"status":"observed","reason":None,"argument_index":0,"formal_parameter_index":0,
            "argument_name":argument_name,"parameter_name":param,
            "source_binding_kind":"source_file_const_identifier" if const else "immediate_caller_required_parameter",
            "spans":{"argument_reference":token(argument_name,call_start),"argument_binding":argument_binding,
                "argument_declaration":argument_declaration,"parameter_declaration":declaration,"parameter_binding":declaration}}
        companion={**{k:v for k,v in base.items() if k not in ("version","coverage","records")},
            "version":ARGUMENT_V2_VERSION,"coverage":ARGUMENT_V2_COVERAGE,"records":[argument]}
        symbol={"name":f"Caller{i}","type":"Function",**owner,KEY:base,PARENT:carrier,ARGUMENT_KEY:companion}
        index=len(record["symbols"]);record["symbols"].append(symbol)
        parent={"status":"target_candidate","reason":"lexical_same_file_direct_call",
            "caller":{**f["focus"]["target"],"symbol":symbol["name"],"start_line":owner["line"],"end_line":owner["end_line"]},
            "caller_symbol":symbol["name"],"call_line":call["line"],"call_end_line":call["end_line"],"runtime_execution":"not_established"}
        parents.append(parent);origins.append(ReverseCallOrigin(parent,record,symbol,index,0,parent_call))
    f["focus"]["same_file_direct_calls"]={"status":"observed","items":parents,"omitted":0}
    context={"record":record,"symbol":selected,"origins":origins}
    plan=plan_same_file_relations(f["focus"],files,f["statuses"],context,primary_basis=f["primary"],limit=limit,budget=10000)
    parent=project_same_file_relations(plan,f["focus"],files,f["statuses"],primary_basis=f["primary"],primary_matches=f["matches"],budget=10000)
    f["focus"][VIEW]=parent
    child=project_argument_parameter_companion(plan,f["focus"],files,f["statuses"],parent,
        primary_basis=f["primary"],primary_matches=f["matches"],limit=limit,budget=10000,capture_parameter_use=capture,defer_parameter_use_capture=defer)
    parent[ARGUMENT_VIEW]=child
    returned=project_returned_callable_relations(f["plan"],f["focus"],f["statuses"],primary_basis=f["primary"],primary_matches=f["matches"],budget=10000)
    scoped=project_scoped_method_calls(f["plan"],f["focus"],f["statuses"],primary_basis=f["primary"],primary_matches=f["matches"],limit=limit,budget=10000)
    returned["scoped_method_calls"]=scoped;f["focus"]["source_returned_callable_relations"]=returned
    f.update(text=text,returned=returned,scoped=scoped,ordinary=child,ordinary_base=parent,ordinary_plan=plan)
    return f


def ordinary_parameter_use_project(f, *, providers=("scoped_returned_method","ordinary_same_file"), budget=10000):
    from tools.core.source_returned_callable_relations import project_parameter_use_paths
    return project_parameter_use_paths(f["plan"],f["focus"],f["statuses"],f["returned"],f["scoped"],
        primary_basis=f["primary"],primary_matches=f["matches"],limit=f["limit"],budget=budget,
        ordinary=f["ordinary"],ordinary_plan=f["ordinary_plan"],ordinary_matches=f["matches"],providers=providers)


@pytest.mark.parametrize("mode",["parameter","const","two_callers","nonzero","renamed","ordinary_only","mixed","cap","capture_disabled"])
def test_parameter_providers_existing_ordinary_facts_join_without_new_acquisition(mode):
    f=ordinary_parameter_use_frame(callers=2 if mode=="two_callers" else 1,const=mode=="const",
        nonzero=mode=="nonzero",renamed=mode=="renamed",limit=1 if mode=="cap" else 8,capture=mode!="capture_disabled")
    assert f["ordinary_base"]["records"],f["ordinary_base"]
    assert f["ordinary"]["records"],f["ordinary"]
    before=deepcopy((f["returned"],f["ordinary_base"]))
    providers=("scoped_returned_method","ordinary_same_file") if mode in ("mixed","cap") else ("ordinary_same_file",)
    if mode=="ordinary_only":
        f["returned"].pop("scoped_method_calls");f["scoped"]=None;before=deepcopy((f["returned"],f["ordinary_base"]))
    view=ordinary_parameter_use_project(f,providers=providers)
    if mode=="capture_disabled":
        assert view["status"]=="unavailable" and not view["records"];return
    assert view["status"] in ("observed","partial"),view
    expected=2 if mode in ("two_callers","mixed") else 1
    assert view["shown"]==expected,view
    ordinary=[r for r in view["records"] if r["supplied"]["view"].startswith("source_same_file")]
    assert len(ordinary)==(0 if mode=="cap" else 2 if mode=="two_callers" else 1)
    if mode=="cap":assert view["record_count"]==2 and view["omitted"]==1
    if mode=="two_callers":assert len({r["supplied"]["record_index"] for r in ordinary})==2
    for path in ordinary:
        supply=f["ordinary"]["records"][path["supplied"]["record_index"]]
        base=f["ordinary_base"]["records"][supply["parent_call"]["record_index"]]
        use=f["returned"]["records"][path["use"]["record_index"]]
        a={r["id"]:r for r in supply["nodes"]};b={r["id"]:r for r in use["nodes"]}
        assert a["parameter_declaration"]==b["parameter_declaration"]
        assert base["source_call_ordinal"]==supply["source_call_ordinal"]==0
        assert supply["returned_parameter_binding_index"]==int(mode=="nonzero")
    assert (f["returned"],f["ordinary_base"])==before


@pytest.mark.parametrize("damage",["parent_copy","companion_copy","missing_parent","missing_companion","record_bool",
    "formal_bool","parent_bool","source","primary","frame_copy","origin","caller_carrier",
    "argument_carrier","argument_record","selected","selected_membership","parent_row","companion_row","ast","binding"])
def test_parameter_providers_ordinary_refusal_keeps_independent_scoped_path(damage):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY,PARENT
    from tools.core.returned_callable_source_contract import KEY as RETURNED
    f=ordinary_parameter_use_frame();base=f["ordinary_base"];child=f["ordinary"];frame=f["ordinary_plan"]["_parameter_use_frame"]
    caller=f["ordinary_plan"]["entries"][0]["origin"].symbol
    if damage=="parent_copy":f["ordinary_base"]=deepcopy(base);f["focus"]["source_same_file_upstream_relations"]=f["ordinary_base"]
    elif damage=="companion_copy":f["ordinary"]=deepcopy(child);base["argument_parameter_companion"]=f["ordinary"]
    elif damage=="missing_parent":f["focus"].pop("source_same_file_upstream_relations")
    elif damage=="missing_companion":base.pop("argument_parameter_companion");f["ordinary"]=None
    elif damage=="record_bool":child["records"][0]["record_index"]=False
    elif damage=="formal_bool":child["records"][0]["formal_parameter_index"]=False
    elif damage=="parent_bool":child["records"][0]["parent_call"]["record_index"]=False
    elif damage=="source":f["statuses"]["MAIN::factory.ts"]["drift_check_status"]="changed"
    elif damage=="primary":f["matches"]["MAIN::factory.ts"]=False
    elif damage=="frame_copy":f["ordinary_plan"]["_parameter_use_frame"]=deepcopy(frame)
    elif damage=="origin":f["ordinary_plan"]["entries"][0]["origin"]=deepcopy(f["ordinary_plan"]["entries"][0]["origin"])
    elif damage=="caller_carrier":caller[PARENT]=deepcopy(caller[PARENT])
    elif damage=="argument_carrier":caller[ARGUMENT_KEY]=deepcopy(caller[ARGUMENT_KEY])
    elif damage=="argument_record":caller[ARGUMENT_KEY]["records"][0]["parameter_name"]="wrong"
    elif damage=="selected":f["selected"][RETURNED]=deepcopy(f["selected"][RETURNED])
    elif damage=="selected_membership":f["plan"]["context"]["root_record"]["symbols"][0]=deepcopy(f["selected"])
    elif damage=="parent_row":base["records"][0]["nodes"][0]["span"]["start"]+=1
    elif damage=="companion_row":child["records"][0]["nodes"][0]["basis"]["source_hash"]="e"*64
    elif damage=="ast":caller[ARGUMENT_KEY]["ast_contract_version"]="future"
    else:caller[ARGUMENT_KEY]["records"][0]["spans"]["parameter_binding"]["start"]+=1
    before=deepcopy(f["returned"]["records"])
    view=ordinary_parameter_use_project(f)
    if damage in ("source","primary","selected","selected_membership"):
        assert not view["records"],view
    else:
        assert view["status"]=="partial" and view["shown"]==1 and view["record_count"] is None,view
        assert view["records"][0]["supplied"]["view"].endswith("scoped_method_calls")
    assert f["returned"]["records"]==before


@pytest.mark.parametrize("mutation",["carrier","parent","source","entry"])
def test_parameter_providers_recheck_after_ordinary_native_guard(monkeypatch,mutation):
    import tools.core.source_reverse_same_file_relations as owner
    from tools.core.source_direct_call_contract import ARGUMENT_KEY
    f=ordinary_parameter_use_frame();native=owner._argument_native_current
    def changed(origin,*args):
        valid=native(origin,*args)
        if mutation=="carrier":origin.symbol[ARGUMENT_KEY]=deepcopy(origin.symbol[ARGUMENT_KEY])
        elif mutation=="parent":f["ordinary_base"]["records"][0]["record_index"]=False
        elif mutation=="source":f["statuses"]["MAIN::factory.ts"]["drift_check_status"]="changed"
        else:f["ordinary_plan"]["entries"][0]["origin"]=deepcopy(origin)
        return valid
    monkeypatch.setattr(owner,"_argument_native_current",changed)
    view=ordinary_parameter_use_project(f)
    if mutation=="source":assert not view["records"]
    else:assert view["shown"]==1 and view["status"]=="partial"


def test_parameter_providers_optional_capture_preserves_existing_companion_records():
    first=ordinary_parameter_use_frame(capture=False);second=ordinary_parameter_use_frame(capture=True)
    assert first["ordinary"]["records"]==second["ordinary"]["records"]
    assert first["ordinary_base"]["records"]==second["ordinary_base"]["records"]
    assert first["ordinary"]["visited_records"]<second["ordinary"]["visited_records"]


@pytest.mark.parametrize("boundary",["adapter_reservation","pair_emission"])
def test_parameter_providers_shared_work_keeps_qualified_scoped_prefix(boundary):
    f=ordinary_parameter_use_frame()
    scoped=ordinary_parameter_use_project(f,providers=("scoped_returned_method",))
    full=ordinary_parameter_use_project(f)
    budget=scoped["visited_records"]+1 if boundary=="adapter_reservation" else full["visited_records"]-1
    before=deepcopy((f["returned"],f["ordinary_base"]))
    view=ordinary_parameter_use_project(f,budget=budget)
    assert view["visited_records"]<=budget and view["status"]=="partial",view
    assert view["records"]==scoped["records"] and view["shown"]==1,view
    assert view["record_count"] is None and view["omitted"] is None
    assert (f["returned"],f["ordinary_base"])==before


def test_parameter_providers_capture_budget_cannot_remove_older_companion():
    from tools.core.source_reverse_same_file_relations import project_argument_parameter_companion
    f=ordinary_parameter_use_frame(capture=False);before=deepcopy(f["ordinary"]["records"])
    cap=f["ordinary"]["visited_records"]
    result=project_argument_parameter_companion(f["ordinary_plan"],f["focus"],
        f["plan"]["context"]["files"],f["statuses"],f["ordinary_base"],
        primary_basis=f["primary"],primary_matches=f["matches"],limit=f["limit"],budget=cap,capture_parameter_use=True)
    assert result["records"]==before and result["visited_records"]<=cap
    assert "_parameter_use_frame" not in f["ordinary_plan"]

@pytest.mark.parametrize("boundary",["parent_priority","path_priority"])
def test_parameter_providers_deferred_capture_preserves_all_older_work(boundary):
    f=ordinary_parameter_use_frame(defer=True)
    old=ordinary_parameter_use_frame(capture=False)
    assert f["ordinary"]==old["ordinary"],"No new capture cost may debit the older companion"
    assert "_parameter_use_pending" in f["ordinary_plan"] and "_parameter_use_frame" not in f["ordinary_plan"]
    scoped=ordinary_parameter_use_project(f,providers=("scoped_returned_method",))
    # Exactly enough old work must still preserve the old path before any new reservation.
    view=ordinary_parameter_use_project(f,budget=scoped["visited_records"]+(1 if boundary=="path_priority" else 0))
    assert view["records"]==scoped["records"] and view["shown"]==1
    assert view["visited_records"]<=scoped["visited_records"]+1
    assert view["status"]=="partial" and view["record_count"] is None



def test_imported_provider_preserves_existing_scoped_prefix_when_preflight_refuses():
    from tools.core.source_returned_callable_relations import project_parameter_use_bundle
    f=parameter_use_frame()
    old=parameter_use_project(f)
    bundle=project_parameter_use_bundle(f["plan"],f["focus"],f["statuses"],f["returned"],f["scoped"],
        primary_basis=f["primary"],primary_matches=f["matches"],limit=f["limit"],budget=10000,
        providers=("scoped_returned_method","imported_inline_arrow"),imported_preflight=lambda _:False)
    assert bundle["paths"]["records"]==old["records"]
    assert bundle["imported_supply"] is None


@pytest.mark.parametrize("mode",["no_callback","unavailable"])
def test_workspace_optional_provider_keeps_earlier_qualified_prefix(mode):
    from tools.core.source_returned_callable_relations import project_parameter_use_bundle
    f=parameter_use_frame();old=parameter_use_project(f)
    callback=None if mode=="no_callback" else lambda older,budget: {
        "view":{"status":"unavailable","reason":"workspace_catalogue_unavailable","records":[]},
        "supplies":[],"visited_records":0,"current":None}
    result=project_parameter_use_bundle(f["plan"],f["focus"],f["statuses"],f["returned"],f["scoped"],
        primary_basis=f["primary"],primary_matches=f["matches"],limit=f["limit"],budget=10000,
        providers=("scoped_returned_method","workspace_imported_inline_arrow"),workspace_supply=callback)
    assert result["paths"]["records"]==old["records"]
    assert result["workspace_supply"] is None


def _outgoing_navigation_sample(*, renamed=False, repeated=False):
    from tools.core.source_call_origins import OutgoingCallNavigationAdmission
    from tools.core.state_flow import prepare_outgoing_call_navigation
    atlas,texts=call_sample(renamed=renamed,repeated=repeated)
    focus,statuses=admitted(atlas);files=atlas["MAIN"]["files"]
    parent=project(atlas,focus,statuses);focus["source_call_relations"]=parent
    symbol=files["caller.ts"]["symbols"][0]
    query={"files":files,"root_record":files["caller.ts"],"root_symbol":symbol}
    flags={"native":True}
    def qualify(target,record):
        return flags["native"] and files.get(target["atlas_ref"].partition("::")[2]) is record
    admission=OutgoingCallNavigationAdmission(focus,query,deepcopy(parent["basis"]),qualify)
    captured=prepare_outgoing_call_navigation(focus,query,statuses,parent,admission,budget=10000)
    frame=captured["frame"]
    assert frame is not None,captured
    focus["source_impact_neighborhood"]={"status":"partial","primary":deepcopy(frame.primary),
        "root":13,"sources":[{"id":7,**frame.root_basis}],
        "nodes":[{"id":13,"basis":7,"kind":"callable_declaration","span":deepcopy(frame.root_span)}],
        "records":[],"reached_depth":0,"frontiers":[{"node":13,"reason":"unknown"}]}
    return atlas,texts,focus,query,statuses,admission,frame,flags


@pytest.mark.parametrize("renamed,repeated",[(False,False),(True,False),(False,True)])
def test_outgoing_navigation_keeps_real_nested_owner_and_occurrences(renamed,repeated):
    from tools.core.source_impact_projection import project_outgoing_source_paths
    atlas,texts,focus,query,statuses,admission,frame,flags=_outgoing_navigation_sample(renamed=renamed,repeated=repeated)
    before=deepcopy(focus)
    value=project_outgoing_source_paths(focus,query,frame,limit=4,budget=10000)
    assert value["shown"]==(2 if repeated else 1),value
    for row in value["records"]:
        parent=next(r for r in focus["source_call_relations"]["records"] if r["record_index"]==row["parent_ref"]["record_index"])
        owner=parent["lexical_owner_span"]
        assert owner!=frame.root_span and row["ownership"]["kind"]=="selected_callable_contains_local_const_arrow"
        text=texts["caller.ts"].encode()[owner["start"]:owner["end"]]
        assert text.startswith(b"const ") and (b"invoke" in text or b"dispatch" in text)
        assert parent["outer_callable_execution"]==value["outer_callable_execution"]=="not_established"
        assert row["anchor"]["impact_node"]==13
    assert focus==before and not focus["source_impact_neighborhood"]["records"]


@pytest.mark.parametrize("damage",["wire_admission","wrong_query","primary","source","ast","native",
    "owner","call","target_context","duplicate","parent_basis","symbol_membership"])
def test_outgoing_native_capture_refuses_forged_or_unbound_occurrence(damage):
    from tools.core.state_flow import prepare_outgoing_call_navigation
    from tools.core.source_impact_projection import project_outgoing_source_paths
    atlas,_,focus,query,statuses,admission,frame,flags=_outgoing_navigation_sample()
    files=atlas["MAIN"]["files"];parent=focus["source_call_relations"]
    if damage=="wire_admission":admission=admission._asdict()
    elif damage=="wrong_query":query=deepcopy(query)
    elif damage=="primary":admission=admission._replace(primary={**admission.primary,"primary_identity":"other"})
    elif damage=="source":files["caller.ts"]["hash"]="b"*64
    elif damage=="ast":files["caller.ts"]["ast_contract_version"]="other"
    elif damage=="native":flags["native"]=False
    elif damage=="owner":query["root_symbol"]["local_arrow_import_call_evidence"]["records"][0]["spans"]["owner"]["start"]+=1
    elif damage=="call":parent["records"][0]["binding"]["localName"]="other"
    elif damage=="target_context":focus["local_arrow_import_callees"]["items"][0]["target_context_index"]=999
    elif damage=="duplicate":parent["records"].append(deepcopy(parent["records"][0]))
    elif damage=="parent_basis":parent["basis"]={**parent["basis"],"primary_identity":"other"}
    elif damage=="symbol_membership":query["root_symbol"]=deepcopy(query["root_symbol"])
    captured=prepare_outgoing_call_navigation(focus,query,statuses,parent,admission,budget=10000)
    value=project_outgoing_source_paths(focus,query,captured["frame"],limit=4,budget=10000)
    assert not value["records"] and value["status"]=="unavailable",value


@pytest.mark.parametrize("damage",["raw_mutation","callee_source","parent_removed","parent_record",
    "root_hash","root_pruned","duplicate_locator","primary_changed"])
def test_outgoing_navigation_refuses_late_change_without_touching_older_views(damage):
    from tools.core.source_impact_projection import project_outgoing_source_paths
    atlas,_,focus,query,statuses,admission,frame,flags=_outgoing_navigation_sample()
    if damage=="raw_mutation":query["root_symbol"]["local_arrow_import_call_evidence"]["source_hash"]="b"*64
    elif damage=="callee_source":atlas["MAIN"]["files"]["adapter.ts"]["hash"]="b"*64
    elif damage=="parent_removed":focus.pop("source_call_relations")
    elif damage=="parent_record":focus["source_call_relations"]["records"][0]["lexical_owner_span"]["start"]+=1
    elif damage=="root_hash":focus["source_impact_neighborhood"]["sources"][0]["source_hash"]="b"*64
    elif damage=="root_pruned":focus["source_impact_neighborhood"]["nodes"]=[]
    elif damage=="duplicate_locator":focus["source_call_relations"]["records"].append(deepcopy(frame.records[0]))
    elif damage=="primary_changed":frame=frame._replace(primary={**frame.primary,"primary_identity":"other"})
    before=deepcopy(focus)
    value=project_outgoing_source_paths(focus,query,frame,limit=4,budget=10000)
    assert value["status"]=="unavailable" and not value["records"],value
    assert focus==before


@pytest.mark.parametrize("budget",[0,1])
def test_outgoing_navigation_uses_only_remaining_work(budget):
    from tools.core.state_flow import prepare_outgoing_call_navigation
    from tools.core.source_impact_projection import project_outgoing_source_paths
    _,_,focus,query,statuses,admission,frame,_=_outgoing_navigation_sample()
    captured=prepare_outgoing_call_navigation(focus,query,statuses,focus["source_call_relations"],admission,budget=budget)
    value=project_outgoing_source_paths(focus,query,frame,limit=1,budget=budget)
    assert captured["visited_records"]<=budget and value["visited_records"]<=budget
    assert not captured["frame"] and not value["records"]


@pytest.mark.parametrize("case",["inline","partitioned","optional_wire","native_refusal"])
def test_outgoing_navigation_authored_sqlite_mcp_and_prior_map(tmp_path,monkeypatch,case):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.core import source_impact_projection as nav,state_flow
    from tools.mcp import server
    atlas,texts=call_sample();target=tmp_path/"target";target.mkdir()
    for path,text in texts.items():(target/path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"]=str(target)
    raw=tmp_path/"analysis"/".raw"
    store=ArtifactStore(raw_dir=raw);store.use_sqlite,store.backend=True,"hybrid_sqlite";store._ensure_schema()
    if case=="partitioned":store.state_payload_inline_limit_bytes,store.state_payload_part_size_bytes=128,64
    store._save_payload_to_state_table("atlas",atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw/"codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    server._ATLAS_CACHE.clear()
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda root:raw)
    monkeypatch.setattr(server,"_analysis_root_display",lambda root:str(target))
    captured=[]
    original=state_flow.prepare_outgoing_call_navigation
    def capture(focus,query,statuses,parent,admission,**kw):
        captured.append(deepcopy(focus))
        if case=="native_refusal":admission=admission._replace(qualify=lambda *a:False)
        return original(focus,query,statuses,parent,admission,**kw)
    monkeypatch.setattr(state_flow,"prepare_outgoing_call_navigation",capture)
    if case=="optional_wire":
        project=nav.project_outgoing_source_paths
        def large(*a,**kw):
            value=project(*a,**kw);value["reason"]="x"*40000;return value
        monkeypatch.setattr(nav,"project_outgoing_source_paths",large)
    response=json.loads(server.get_state_flow(file="caller.ts",symbol="Outer",target_root=str(target),
        source_depth=2,format="machine"))
    graph=response["source_impact_neighborhood"];outgoing=graph.get("outgoing_source_paths",{})
    assert captured,response
    before=captured[-1]
    assert response["source_call_relations"]==before["source_call_relations"]
    assert graph.get("source_paths")==before["source_impact_neighborhood"].get("source_paths")
    assert graph["reached_depth"]==before["source_impact_neighborhood"]["reached_depth"]
    if case in {"inline","partitioned"}:
        assert outgoing.get("shown")==1,outgoing
        assert outgoing["records"][0]["ownership"]["owner_span_ref"]=="lexical_owner_span"
    else:assert not outgoing.get("records"),outgoing
    assert response["visited_records"]<=server._state_flow_brief_policy()["focus_scan_limit"]


@pytest.mark.parametrize("partitioned", [False, True])
@pytest.mark.parametrize("case", ["depth_one","positive","caller_drift","callee_drift","optional_wire","native_refusal"])
def test_selected_outgoing_dependency_authored_native_wire(tmp_path, monkeypatch, partitioned, case):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.core import source_impact_projection as nav,state_flow
    from tools.mcp import server
    atlas,texts=call_sample();files=atlas["MAIN"]["files"];caller=files["caller.ts"];symbol=caller["symbols"][0]
    noise={"source":"./unrelated","localName":"noise","importedName":"noise","kind":"named"}
    symbol["dependency_imports"].insert(0,noise)
    caller["import_records"].insert(0,{"raw_source":"./unrelated","source":"missing.ts","name":"noise","kind":"named","scope":"top_level"})
    target=tmp_path/"target";target.mkdir()
    for path,text in texts.items():(target/path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"]=str(target)
    raw=tmp_path/"analysis"/".raw";store=ArtifactStore(raw_dir=raw);store.use_sqlite,store.backend=True,"hybrid_sqlite";store._ensure_schema()
    if partitioned:store.state_payload_inline_limit_bytes,store.state_payload_part_size_bytes=128,64
    store._save_payload_to_state_table("atlas",atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw/"codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    if case=="caller_drift":(target/"caller.ts").write_bytes(b"// drift")
    if case=="callee_drift":(target/"adapter.ts").write_bytes(b"// drift")
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda _:raw)
    monkeypatch.setattr(server,"_analysis_root_display",lambda _:str(target))
    server._ATLAS_CACHE.clear()
    if case=="optional_wire":
        original=nav.project_outgoing_source_paths
        def large(*a,**kw):
            value=original(*a,**kw);value["reason"]="x"*40000;return value
        monkeypatch.setattr(nav,"project_outgoing_source_paths",large)
    if case=="native_refusal":
        original=state_flow.prepare_outgoing_call_navigation
        def refuse(focus,query,statuses,parent,admission,**kw):
            return original(focus,query,statuses,parent,admission._replace(qualify=lambda *a:False),**kw)
        monkeypatch.setattr(state_flow,"prepare_outgoing_call_navigation",refuse)
    wire=server.get_state_flow(file="caller.ts",symbol="Outer",target_root=str(target),max_items=1,
        source_depth=1 if case=="depth_one" else 2,format="machine")
    response=json.loads(wire);graph=response.get("source_impact_neighborhood",{});outgoing=graph.get("outgoing_source_paths",{})
    if case=="depth_one":
        assert "source_impact_neighborhood" not in response
        assert response["local_arrow_import_callees"]["items"][0]["status"]=="target_candidate"
    elif case=="positive":
        assert outgoing.get("shown")==1,response
        parent=response["source_call_relations"]["records"][0]
        record=outgoing["records"][0]
        assert record["parent_ref"]["record_index"]==parent["record_index"]
        assert record["ownership"]["owner_span_ref"]=="lexical_owner_span"
        assert parent["outer_callable_execution"]=="not_established"
        assert graph["reached_depth"]==0
    else:assert not outgoing.get("records"),response
    assert response["visited_records"] <= server._state_flow_brief_policy()["focus_scan_limit"]
    if case!="depth_one":
        assert server.context_budget_profile(wire,budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"]=="pass"


@pytest.mark.parametrize("partitioned", [False, True])
def test_authored_jsx_deferred_native_selected_dependency(tmp_path, monkeypatch, partitioned):
    from tools.tests.test_state_flow_jsx_prop_callback_contract import _authored_jsx_dependency_sample
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.mcp import server
    atlas,texts=_authored_jsx_dependency_sample();target=tmp_path/"jsx";target.mkdir()
    for path,text in texts.items():(target/path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"]=str(target)
    raw=tmp_path/"jsx-analysis"/".raw";store=ArtifactStore(raw_dir=raw);store.use_sqlite,store.backend=True,"hybrid_sqlite";store._ensure_schema()
    if partitioned:store.state_payload_inline_limit_bytes,store.state_payload_part_size_bytes=128,64
    store._save_payload_to_state_table("atlas",atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw/"codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda _:raw)
    monkeypatch.setattr(server,"_analysis_root_display",lambda _:str(target));server._ATLAS_CACHE.clear()
    response=json.loads(server.get_state_flow(file="Panel.tsx",symbol="Parent",target_root=str(target),max_items=1,format="machine"))
    lane=response["symbol_context"]["jsx_prop_callbacks"]
    assert lane["items"][0]["child"]["status"]=="source_candidate",lane
    assert lane["items"][0]["child"]["endpoint_content_binding"]=="both_snapshot_and_live_match"
    assert response["import_candidates"]["items"][0]["source"]=="./noise"

@pytest.mark.parametrize("family", ["source_paths", "outgoing_source_paths"])
@pytest.mark.parametrize("mode", ["brief", "machine", "exact_machine"])
@pytest.mark.parametrize("transition", ["whole", "stub", "notice", "drop"])
def test_navigation_settlement_authored_mode_matrix(tmp_path, monkeypatch, family, mode, transition):
    """Drive fit decisions synthetically; retain real native source owners and cap."""
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.core import source_impact_projection as nav
    from tools.mcp import server
    atlas, texts = call_sample()
    target = tmp_path / "target"
    target.mkdir()
    for path, text in texts.items():
        (target / path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"] = str(target)
    raw = tmp_path / "analysis" / ".raw"
    store = ArtifactStore(raw_dir=raw)
    store.use_sqlite, store.backend = True, "hybrid_sqlite"
    store._ensure_schema()
    store._save_payload_to_state_table("atlas", atlas)
    store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw / "codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda _: raw)
    monkeypatch.setattr(server, "_analysis_root_display", lambda _: str(target))
    server._ATLAS_CACHE.clear()

    def decode(text):
        try:
            value = json.loads(text)
        except (ValueError, TypeError):
            for line in text.splitlines():
                if line.startswith("  - {"):
                    return json.loads(line[4:])
            return {}
        return value

    actual_budget = server.context_budget_profile
    trials = []
    reason = "impact_path_wire_budget" if family == "source_paths" else "outgoing_path_wire_budget"
    def controlled_fit(text, **kw):
        report = actual_budget(text, **kw)
        item = decode(text)
        graph = item.get("source_impact_neighborhood", {})
        if family not in graph:
            return report
        value = graph[family]
        notice = ":wire" in item.get("next_action", "")
        stub = value.get("reason") == reason
        trials.append({"stub": stub, "notice": notice, "item": deepcopy(item)})
        refuse = (transition != "whole" and not stub
                  or transition in {"notice", "drop"} and stub and not notice
                  or transition == "drop" and stub)
        return {**report, "status": "exceeded"} if refuse else report
    monkeypatch.setattr(server, "context_budget_profile", controlled_fit)

    # Capture the previous packet from the existing projector. This hook observes
    # authored source data; it neither qualifies nor invents source relationships.
    capture = []
    name = "project_source_impact_paths" if family == "source_paths" else "project_outgoing_source_paths"
    original = getattr(nav, name)
    def observe(focus, *args, **kw):
        capture.append(deepcopy(focus))
        return original(focus, *args, **kw)
    monkeypatch.setattr(nav, name, observe)
    kwargs = {"source_caller": "MAIN::caller.ts"} if mode == "exact_machine" else {}
    wire = server.get_state_flow(file="caller.ts", symbol="Outer", target_root=str(target),
        source_depth=2, max_items=1, format="brief" if mode == "brief" else "machine", **kwargs)
    item = decode(wire)
    graph = item.get("source_impact_neighborhood", {})
    assert capture and trials, item
    assert actual_budget(wire, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
    assert item["status"] == "selected", item
    assert item["source_call_relations"]["shown"] == 1, item
    assert graph["reached_depth"] == capture[-1]["source_impact_neighborhood"]["reached_depth"]
    # The source record remains tied to the independently authored caller bytes,
    # including the lexical owner; view compaction may factor source bases.
    assert "lexical_owner_span" in json.dumps(item["source_call_relations"])
    assert "not_established" in json.dumps(item["source_call_relations"])
    if transition == "whole":
        assert family in graph and graph[family].get("reason") != reason
        assert not any(t["notice"] for t in trials)
    elif transition in {"stub", "notice"}:
        assert graph[family] == {"status": "unavailable", "reason": reason, "shown": 0, "omitted": None}
        assert any(t["stub"] for t in trials)
        assert (":wire" in item["next_action"]) == (transition == "notice")
    else:
        assert family not in graph
        assert ":wire" in item["next_action"]
        assert any(t["stub"] and t["notice"] for t in trials)
    if transition in {"notice", "drop"}:
        assert family + ":wire" in item["next_action"] or "nav:wire" in item["next_action"]
        # The old source parent and root cannot be lost to a metadata-only retry.
        before_notice = next(t["item"] for t in trials if t["stub"] and not t["notice"])
        assert item["source_call_relations"] == before_notice["source_call_relations"]
        assert graph["root"] == before_notice["source_impact_neighborhood"]["root"]
    assert item["visited_records"] <= server._state_flow_brief_policy()["focus_scan_limit"]

def _explicit_outgoing_view_sample(*, renamed=False, repeated=False):
    from tools.core.source_impact_projection import project_outgoing_source_paths
    atlas, texts, focus, query, statuses, admission, frame, flags = _outgoing_navigation_sample(
        renamed=renamed, repeated=repeated)
    focus["source_impact_neighborhood"]["outgoing_source_paths"] = project_outgoing_source_paths(
        focus, query, frame, limit=3, budget=10000)
    focus.update(analysis_root="C:/synthetic", next_action="Inspect the exact source parents before acting.",
                 source_grounding={"drift_check_status":"match"})
    return focus


@pytest.mark.parametrize("renamed,repeated", [(False,False),(True,False),(False,True)])
def test_explicit_outgoing_view_preserves_whole_parent_and_root(renamed,repeated):
    from tools.core.source_relation_projection import outgoing_navigation_policy, project_outgoing_navigation_view
    from tools.mcp import server
    focus = _explicit_outgoing_view_sample(renamed=renamed,repeated=repeated)
    before = deepcopy(focus)
    focus["file_context"] = {"unrequested":"x"*40000}
    report = project_outgoing_navigation_view(focus,outgoing_navigation_policy(server._state_flow_brief_policy()),
        {"tool":"get_state_flow","arguments":{"file":"caller.ts","symbol":"Outer"}},work_limit=20000)
    value = report["value"]
    assert value is not None,report
    assert value["source_call_relations"] == before["source_call_relations"]
    graph = value["source_impact_neighborhood"]
    assert graph["root"] == 13 and graph["sources"][0]["id"] == 7
    assert graph["nodes"] == before["source_impact_neighborhood"]["nodes"]
    assert "records" not in graph and "reached_depth" not in graph and "source_paths" not in graph
    assert graph["outgoing_source_paths"]["shown"] == (2 if repeated else 1)
    assert "file_context" not in value and "file_context" in value["requested_source_view"]["deferred_not_absent"]
    assert report["visited_records"] <= 20000 and focus["source_call_relations"] == before["source_call_relations"]


@pytest.mark.parametrize("damage", ["root_bool","duplicate_node","duplicate_basis","root_missing","basis_missing",
    "hash","primary","parent_duplicate","parent_nodes","ref","anchor","ownership","kind","version",
    "parent_primary","owner","call_basis","target_basis","call_kind","target_kind"])
def test_explicit_outgoing_view_refuses_unclosed_references(damage):
    from tools.core.source_relation_projection import outgoing_navigation_policy, project_outgoing_navigation_view
    from tools.mcp import server
    focus = _explicit_outgoing_view_sample()
    graph=focus["source_impact_neighborhood"];parent=focus["source_call_relations"];path=graph["outgoing_source_paths"]["records"][0]
    row=parent["records"][0]
    if damage=="root_bool":graph["root"]=False
    elif damage=="duplicate_node":graph["nodes"].append(deepcopy(graph["nodes"][0]))
    elif damage=="duplicate_basis":graph["sources"].append(deepcopy(graph["sources"][0]))
    elif damage=="root_missing":graph["root"]=999
    elif damage=="basis_missing":graph["nodes"][0]["basis"]=999
    elif damage=="hash":graph["sources"][0]["source_hash"]="bad"
    elif damage=="primary":graph["primary"]={}
    elif damage=="parent_duplicate":parent["records"].append(deepcopy(row))
    elif damage=="parent_nodes":row["nodes"]=None
    elif damage=="ref":path["parent_ref"]["record_index"]=999
    elif damage=="anchor":path["anchor"]["impact_node"]=999
    elif damage=="ownership":path["ownership"]["kind"]="outer_invokes"
    elif damage=="kind":path["kind"]="runtime_call"
    elif damage=="version":graph["outgoing_source_paths"]["version"]="unknown"
    elif damage=="parent_primary":parent["basis"]={"primary_identity":"different"}
    elif damage=="owner":row["lexical_owner_span"]={**row["lexical_owner_span"],"end":99999}
    elif damage=="call_basis":row["nodes"][0]["basis"]["source_hash"]="f"*64
    elif damage=="target_basis":row["nodes"][1]["basis"]["source_hash"]="bad"
    elif damage=="call_kind":row["nodes"][0]["kind"]="value"
    else:row["nodes"][1]["kind"]="runtime_target"
    before=deepcopy(focus)
    report=project_outgoing_navigation_view(focus,outgoing_navigation_policy(server._state_flow_brief_policy()),{},work_limit=20000)
    assert report["value"] is None and report["reason"]=="outgoing_view_reference_unavailable",report
    assert focus==before


@pytest.mark.parametrize("stage",["no_graph","no_parent","refusal","wire_stub","no_navigation"])
def test_explicit_outgoing_view_keeps_staged_or_native_unknowns(stage):
    from tools.core.source_relation_projection import outgoing_navigation_policy, project_outgoing_navigation_view
    from tools.mcp import server
    focus=_explicit_outgoing_view_sample();graph=focus["source_impact_neighborhood"]
    if stage=="no_graph":focus.pop("source_impact_neighborhood")
    elif stage=="no_parent":
        focus.pop("source_call_relations");graph.pop("outgoing_source_paths")
    elif stage=="no_navigation":graph.pop("outgoing_source_paths")
    else:graph["outgoing_source_paths"]={"status":"unavailable","reason":"native_refusal" if stage=="refusal" else "outgoing_path_wire_budget","shown":0,"omitted":None}
    report=project_outgoing_navigation_view(focus,outgoing_navigation_policy(server._state_flow_brief_policy()),{},work_limit=20000)
    assert report["value"] is not None,report
    value=report["value"];shown=value["source_impact_neighborhood"].get("outgoing_source_paths",{})
    assert not shown.get("records")
    if stage in ("refusal","wire_stub"):assert shown==graph["outgoing_source_paths"]
    else:assert value["requested_source_view"]["navigation_transport"]=="not_retained_not_absent"


@pytest.mark.parametrize("budget",[0,1,5,50])
def test_explicit_outgoing_view_work_is_bounded(budget):
    from tools.core.source_relation_projection import outgoing_navigation_policy, project_outgoing_navigation_view
    from tools.mcp import server
    focus=_explicit_outgoing_view_sample();before=deepcopy(focus)
    report=project_outgoing_navigation_view(focus,outgoing_navigation_policy(server._state_flow_brief_policy()),{},work_limit=budget)
    assert report["value"] is None and report["reason"]=="outgoing_view_shared_work_limit"
    assert report["visited_records"]<=budget and focus==before


@pytest.mark.parametrize("case",["inline","partitioned","dense_unrequested","native_refusal","wire_stub","source_drift","projection_work"])
def test_explicit_outgoing_view_authored_native_sqlite(tmp_path,monkeypatch,case):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.core import source_impact_projection as nav,state_flow
    from tools.core.source_relation_projection import expand_relation_source_bases
    from tools.mcp import server
    atlas,texts=call_sample();target=tmp_path/"target";target.mkdir()
    for path,text in texts.items():(target/path).write_bytes(text.encode())
    atlas["MAIN"]["root_path"]=str(target)
    raw=tmp_path/"analysis"/".raw";store=ArtifactStore(raw_dir=raw)
    store.use_sqlite,store.backend=True,"hybrid_sqlite";store._ensure_schema()
    if case=="partitioned":store.state_payload_inline_limit_bytes,store.state_payload_part_size_bytes=128,64
    store._save_payload_to_state_table("atlas",atlas);store._save_atlas_to_sqlite(atlas)
    with sqlite3.connect(native_filesystem_path(raw/"codemaps.db")) as conn:
        conn.execute("UPDATE projects SET path='.' WHERE project_key='MAIN'")
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda _:raw)
    monkeypatch.setattr(server,"_analysis_root_display",lambda _:str(target))
    server._ATLAS_CACHE.clear()
    captured=[];prepare=state_flow.prepare_outgoing_call_navigation
    def capture(focus,query,statuses,parent,admission,**kw):
        captured.append(deepcopy(focus))
        if case=="native_refusal":admission=admission._replace(qualify=lambda *a:False)
        return prepare(focus,query,statuses,parent,admission,**kw)
    monkeypatch.setattr(state_flow,"prepare_outgoing_call_navigation",capture)
    if case=="dense_unrequested":
        original=state_flow.project_state_flow_focus
        def dense(*a,**kw):
            value=original(*a,**kw)
            if value.get("status")=="selected":value["file_context"]={"unrequested":"x"*60000}
            return value
        monkeypatch.setattr(state_flow,"project_state_flow_focus",dense)
    if case=="wire_stub":
        project=nav.project_outgoing_source_paths
        def large(*a,**kw):
            value=project(*a,**kw);value["reason"]="x"*40000;return value
        monkeypatch.setattr(nav,"project_outgoing_source_paths",large)
    if case=="projection_work":
        from tools.core import source_relation_projection as transport
        pure=transport.project_outgoing_navigation_view
        def bounded(focus,spec,followup,**kw):
            candidate=focus.get("source_impact_neighborhood",{}).get("outgoing_source_paths",{})
            if candidate.get("records"):
                return {"value":None,"visited_records":kw["work_limit"],"reason":"outgoing_view_shared_work_limit"}
            return pure(focus,spec,followup,**kw)
        monkeypatch.setattr(transport,"project_outgoing_navigation_view",bounded)
    if case=="source_drift":(target/"caller.ts").write_bytes(b"changed")
    wire=server.get_state_flow(file="caller.ts",symbol="Outer",target_root=str(target),
        source_depth=2,max_items=1,source_view="outgoing_navigation")
    rows=[json.loads(line[4:]) for line in wire.splitlines() if line.startswith("  - {")]
    if case=="source_drift":
        assert not rows or rows[0].get("source_binding")!="snapshot_and_live_match"
        return
    assert rows and captured,wire
    value=rows[0];graph=value["source_impact_neighborhood"]
    assert value["mode"]=="focused_outgoing_navigation_v1",value
    assert value["visited_records"]<=server._state_flow_brief_policy()["focus_scan_limit"]
    assert server.context_budget_profile(wire,budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"]=="pass"
    before=captured[-1]
    assert [expand_relation_source_bases(r) for r in value["source_call_relations"]["records"]]==before["source_call_relations"]["records"]
    assert graph["root"]==before["source_impact_neighborhood"]["root"]
    assert "records" not in graph and "reached_depth" not in graph and "source_paths" not in graph
    outgoing=graph.get("outgoing_source_paths",{})
    if case in ("inline","partitioned","dense_unrequested"):
        assert outgoing.get("shown")==1,outgoing
        assert outgoing["records"][0]["parent_ref"]["record_index"]==value["source_call_relations"]["records"][0]["record_index"]
    else:assert not outgoing.get("records"),outgoing
    if case=="projection_work":
        assert value["requested_source_view"]["presentation_withheld_reason"]=="outgoing_view_shared_work_limit",value
        assert value["visited_records"]==server._state_flow_brief_policy()["focus_scan_limit"]
        assert ":wire" in value["next_action"]
