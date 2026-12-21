from tools.tests.workspace_source_fixtures import (
    _selected_scope_fixture, _metadata_context_fixture, _membership_context_fixture, _shared_context_fixture, _query_source_fixture,
)
import json
import os

import pytest

from tools.core.config import CODE_MAPS_DIR


@pytest.mark.parametrize("case", ["none", "missing", "ambiguous_files", "multiple_targets", "duplicate_scope", "duplicate_owner", "not_selected", "outside", "foreign_caller", "same_project", "relative", "unknown_alias", "prefix_collision", "traversal", "query", "unknown_language", "longer_alias_missing", "longer_alias_unsupported", "longer_alias_empty"])
def test_workspace_alias_source_candidate_is_unique_confined_and_optional(tmp_path, monkeypatch, case):
    from copy import deepcopy
    from tools.core import path_engine
    root = tmp_path / "workspace"
    app, lib = root / "apps/app", root / "packages/lib"
    app.mkdir(parents=True)
    lib.mkdir(parents=True)
    (lib / "factory.ts").write_text("export const make = () => 1;", encoding="utf-8")
    projects = {"APP": app, "LIB": lib}
    scopes = [{"scope_root": "apps/app", "base_url": ".", "path_aliases": {"@lib/*": ["../../packages/lib/*"]}}]
    source, language, current = "@lib/factory", "typescript", str(app)
    if case == "missing": (lib / "factory.ts").unlink()
    elif case == "ambiguous_files": (lib / "factory.tsx").write_text("export const other = 1;")
    elif case == "multiple_targets": scopes[0]["path_aliases"]["@lib/*"].append("../../other/*")
    elif case == "duplicate_scope": scopes.append(deepcopy(scopes[0]))
    elif case == "duplicate_owner": projects["OTHER"] = lib
    elif case == "not_selected": projects.pop("LIB")
    elif case == "outside":
        external = tmp_path / "external"
        external.mkdir()
        (external / "factory.ts").write_text("export const other = 1;")
        scopes[0]["path_aliases"]["@lib/*"] = ["../../../external/*"]
        projects["EXTERNAL"] = external
    elif case == "foreign_caller": current = str(tmp_path)
    elif case == "same_project": projects = {"APP": root}
    elif case == "relative": source = "../../packages/lib/factory"
    elif case == "unknown_alias": source = "@unknown/factory"
    elif case == "prefix_collision": source = "@library/factory"
    elif case == "traversal": source = "@lib/../lib/factory"
    elif case == "query": source += "?raw"
    elif case == "unknown_language": language = "python"
    elif case == "longer_alias_missing": scopes[0]["path_aliases"]["@lib/factory"] = ["../../absent"]
    elif case == "longer_alias_unsupported": scopes[0]["path_aliases"]["@lib/factory"] = ["../../one", "../../two"]
    elif case == "longer_alias_empty": scopes[0]["path_aliases"]["@lib/factory"] = []
    monkeypatch.setitem(path_engine.ENVIRONMENT, "scoped_path_aliases", scopes)
    monkeypatch.setattr(os, "walk", lambda *a, **k: pytest.fail("No second workspace/package walk"))
    candidate = path_engine.workspace_import_source_candidate(source, current, str(root), "APP", projects, language=language)
    assert candidate == ({"version": "v1-declared-workspace-alias-source", "source_project": "APP",
                          "target_ref": "LIB::factory.ts", "workspace_rel": "packages/lib/factory.ts"} if case == "none" else None)


@pytest.mark.parametrize("damage", ["none", "version", "extra", "missing"])
def test_workspace_import_source_schema_does_not_certify_legacy_or_promoted_records(damage):
    from tools.core.artifact_validator import _validate
    schema = json.loads((CODE_MAPS_DIR / "config/schemas/atlas.schema.json").read_text(encoding="utf-8"))
    row = {"version":"v1-declared-workspace-alias-source", "source_project":"APP", "target_ref":"LIB::factory.ts", "workspace_rel":"packages/lib/factory.ts"}
    if damage == "version": row["version"] = "future"
    elif damage == "extra": row["runtime_proof"] = True
    elif damage == "missing": row.pop("source_project")
    errors = []
    _validate(row, schema["$defs"]["workspace_import_source_candidate"], schema, ["candidate"], errors)
    assert bool(errors) == (damage != "none")

 
@pytest.mark.parametrize("case", ["none", "export_target", "root_export", "workspace_caret", "workspace_tilde",
    "duplicate_name", "no_dependency", "registry_dependency", "peer_only", "prefix_collision",
    "blocked", "conditional", "wildcard", "array", "generated", "type_only_file",
    "ambiguous", "unindexed", "foreign_owner", "duplicate_owner", "traversal",
    "wrong_context", "alias_override", "malformed_version", "same_project"])
def test_workspace_package_source_route_preserves_snapshot_boundary(tmp_path, monkeypatch, case):
    from copy import deepcopy
    from tools.core import path_engine, package_contracts
    from tools.core.workspace_package_source_contract import context_identity, candidate_valid
    from tools.tests.workspace_source_fixtures import _workspace_package_test_context
    exports = {"export_target":{"./factory":"./internal.ts"}, "root_export":"./internal.ts",
        "blocked":{"./factory":None}, "conditional":{"./factory":{"import":"./factory.ts"}},
        "wildcard":{"./*":"./*.ts"}, "array":["./factory.ts"], "generated":{"./factory":"./dist/factory.js"}}.get(case,"absent")
    intent = {"workspace_caret":"workspace:^", "workspace_tilde":"workspace:~",
              "registry_dependency":"*", "no_dependency":"unsupported"}.get(case,"workspace:*")
    root, projects, atlas, contexts = _workspace_package_test_context(tmp_path,exports_marker=exports,intent=intent)
    context = deepcopy(contexts["APP"])
    source = "@unit/lib" if case == "root_export" else "@unit/lib/factory"
    target = "internal.ts" if case in {"export_target","root_export"} else "factory.ts"
    row = {"workspace_rel":"packages/lib/"+target,"hash":"a"*64,"ast_contract_version":"unit-ast"}
    index = {row["workspace_rel"]:[("LIB",target,row)]}
    if case == "duplicate_name": context["packages"][1]["name"] = "@unit/lib"
    if case == "peer_only":
        next(p for p in context["packages"] if p["root"]=="apps/app")["dependencies"] = {}
    if case == "prefix_collision": source="@unit/library/factory"
    if case == "type_only_file":
        row["workspace_rel"]="packages/lib/factory.d.ts";index={row["workspace_rel"]:[("LIB","factory.d.ts",row)]}
    if case == "ambiguous": index["packages/lib/factory.tsx"]=[("LIB","factory.tsx",{**row,"workspace_rel":"packages/lib/factory.tsx"})]
    if case == "unindexed": index={}
    if case == "foreign_owner": index[row["workspace_rel"]]=[("OTHER",target,row)]
    if case == "duplicate_owner": context["projects"]["OTHER"]="packages/lib"
    if case == "traversal": source="@unit/lib/../factory"
    if case == "same_project": index[row["workspace_rel"]]=[("APP",target,row)]
    context["input_identity"]=context_identity(context)
    if case == "wrong_context": context["input_identity"]="b"*64
    if case == "malformed_version": context["version"]="future"
    monkeypatch.setitem(path_engine.ENVIRONMENT,"scoped_path_aliases",[
        {"scope_root":"apps/app","path_aliases":{"@unit/lib/*":["../../other/*"]}}
    ] if case=="alias_override" else [])
    monkeypatch.setattr(os,"walk",lambda *a,**k:pytest.fail("No route filesystem walk"))
    candidate=path_engine.workspace_import_source_candidate(source,str(projects["APP"]),str(root),"APP",projects,
        package_context=context,source_index=index,package_policy=package_contracts.workspace_package_policy())
    positive=case in {"none","export_target","root_export","workspace_caret","workspace_tilde"}
    assert (candidate is not None)==positive
    if positive:
        assert candidate_valid(candidate,context,package_contracts.workspace_package_policy(),
            project="APP",source=source,caller_path="apps/app/Caller.ts")
        damaged={**candidate,"workspace_rel":"packages/lib/unrelated.ts","target_ref":"LIB::unrelated.ts"}
        assert not candidate_valid(damaged,context,package_contracts.workspace_package_policy(),
            project="APP",source=source,caller_path="apps/app/Caller.ts")

 
@pytest.mark.parametrize("damage", ["none","unavailable","version","missing","extra","status","metric_bool","member_int"])
def test_workspace_package_context_schema_is_closed(tmp_path, damage):
    from copy import deepcopy
    from tools.tests.workspace_source_fixtures import _workspace_package_test_context
    from tools.core.artifact_validator import _validate
    _,_,_,contexts=_workspace_package_test_context(tmp_path)
    row=deepcopy(contexts["APP"])
    if damage=="unavailable": row={"version":row["version"],"status":"unavailable","reason":"bounded","metrics":{}}
    elif damage=="version": row["version"]="future"
    elif damage=="missing":row.pop("packages")
    elif damage=="extra":row["runtime_proof"]=False
    elif damage=="status":row["status"]="unknown"
    elif damage=="metric_bool":row["metrics"]["manifest_reads"]=False
    elif damage=="member_int":row["packages"][1]["member"]=1
    schema=json.loads((CODE_MAPS_DIR/"config/schemas/atlas.schema.json").read_text(encoding="utf-8-sig"))
    errors=[];_validate(row,schema["$defs"]["workspace_package_source_inputs"],schema,["context"],errors)
    assert bool(errors)==(damage not in {"none","unavailable"}),errors

 
@pytest.mark.parametrize("damage", ["root_member","undeclared_member","exports_flag","metric_bool",
                                    "metric_extra","empty_member"])
def test_workspace_package_context_refuses_inconsistent_captured_facts(tmp_path,damage):
    from copy import deepcopy
    from tools.tests.workspace_source_fixtures import _workspace_package_test_context
    from tools.core.package_contracts import workspace_package_policy
    from tools.core.workspace_package_source_contract import context_valid,context_identity
    _,_,_,contexts=_workspace_package_test_context(tmp_path)
    row=deepcopy(contexts["APP"])
    if damage=="root_member":row["packages"][0]["member"]=True
    elif damage=="undeclared_member":row["declarations"]["patterns"]=["other/*"]
    elif damage=="exports_flag":row["packages"][2]["exports"]={"./factory":"./forbidden.ts"}
    elif damage=="metric_bool":row["metrics"]["manifest_reads"]=False
    elif damage=="metric_extra":row["metrics"]["extra"]=0
    elif damage=="empty_member":row["packages"][2]["name"]=""
    row["input_identity"]=context_identity(row)
    assert not context_valid(row,workspace_package_policy(),project="APP")


def _workspace_catalog_fixture(tmp_path):
    from tools.tests.workspace_source_fixtures import _workspace_package_test_context
    from tools.core.package_contracts import workspace_package_policy
    from tools.core.path_engine import workspace_import_source_candidate
    root,projects,atlas,contexts=_workspace_package_test_context(tmp_path)
    policy=workspace_package_policy()
    target={"workspace_rel":"packages/lib/factory.ts","hash":"a"*64,"ast_contract_version":"unit-ast","import_records":[]}
    index={target["workspace_rel"]:[("LIB","factory.ts",target)]}
    for key in atlas:atlas[key].update(project={"workspace_package_sources":contexts[key]},files={})
    atlas["LIB"]["files"]["factory.ts"]=target
    for name in ("Caller.ts","Other.ts"):
        route=workspace_import_source_candidate("@unit/lib/factory",str(projects["APP"]),str(root),"APP",projects,
            package_context=contexts["APP"],source_index=index,package_policy=policy)
        assert route is not None
        atlas["APP"]["files"][name]={"workspace_rel":"apps/app/"+name,"import_records":[
            {"raw_source":"@unit/lib/factory","name":"make","kind":"named","workspace_source_candidate":route}]}
    return atlas,policy


@pytest.mark.parametrize("damage",["none","disabled","missing_context","mixed_context","missing_files","malformed_imports",
    "invalid_route","uninspected","file_budget","record_limit","metadata_limit","legacy_route"])
def test_workspace_reverse_catalogue_is_held_optional_and_bounded(tmp_path,monkeypatch,damage):
    from tools.core.workspace_package_source_contract import build_importer_catalogs,importer_catalog_valid,context_identity,fingerprint,wire_size
    from tools.core.state_flow import plan_workspace_import_sources
    atlas,policy=_workspace_catalog_fixture(tmp_path)
    if damage=="missing_context":atlas["APP"]["project"].pop("workspace_package_sources")
    elif damage=="mixed_context":atlas["APP"]["project"]["workspace_package_sources"]["input_identity"]="0"*64
    elif damage=="missing_files":atlas["APP"].pop("files")
    elif damage=="malformed_imports":atlas["APP"]["files"]["Caller.ts"]["import_records"]=None
    elif damage=="invalid_route":atlas["APP"]["files"]["Caller.ts"]["import_records"][0]["workspace_source_candidate"]["target_source_hash"]=False
    elif damage in {"uninspected","file_budget"}:
        atlas["APP"]["project"]["workspace_package_sources"]["metrics"]["candidate_uninspected" if damage=="uninspected" else "candidate_file_budget_withheld"]=1
    elif damage in {"record_limit","metadata_limit"}:
        policy={**policy,"max_candidate_records":1} if damage=="record_limit" else {**policy,"max_catalog_metadata_bytes":wire_size(atlas["LIB"]["project"]["workspace_package_sources"])+350}
        for data in atlas.values():
            ctx=data["project"]["workspace_package_sources"];ctx["policy_sha256"]=fingerprint(policy);ctx["input_identity"]=context_identity(ctx)
        for row in atlas["APP"]["files"].values():
            row["import_records"][0]["workspace_source_candidate"]["workspace_input_identity"]=atlas["APP"]["project"]["workspace_package_sources"]["input_identity"]
    elif damage=="legacy_route":
        for info in atlas["APP"]["files"].values():info["import_records"][0]["workspace_source_candidate"]["version"]="v1-declared-workspace-alias-source"
    monkeypatch.setattr(os,"walk",lambda *a,**k:pytest.fail("No catalogue filesystem walk"))
    catalogues=build_importer_catalogs(atlas,policy,enabled=damage!="disabled")
    cat=catalogues["LIB"];context=atlas["LIB"]["project"]["workspace_package_sources"]
    if damage in {"disabled","missing_context","mixed_context"}:assert cat["status"]=="unavailable";return
    assert importer_catalog_valid(cat,context,policy,project="LIB"),cat
    if damage=="none":assert len(cat["records"])==2 and cat["status"]=="complete"
    elif damage=="legacy_route":assert cat["records"]==[] and cat["record_count"]==0
    else:assert cat["status"]=="partial" and cat["withheld_reasons"],cat
    atlas["LIB"]["project"]["workspace_package_importers"]=cat
    focus={"selector":{"project":"LIB"},"target":{"atlas_ref":"LIB::factory.ts"}}
    plan=plan_workspace_import_sources(atlas,focus,policy,limit=1,budget=512)
    assert plan["view"]["current_resolution"]=="not_rechecked"
    assert len(plan["entries"])<=1


@pytest.mark.parametrize("damage",["none","partial","version","scope","extra","missing","identity","project","caller_project","self",
    "path","index_bool","index_negative","route_hash","duplicate","record_count_bool","omitted_bool","complete_reason","unknown_count","partial_no_reason"])
def test_workspace_reverse_catalogue_refuses_ambiguous_or_promoted_metadata(tmp_path,damage):
    from tools.core.workspace_package_source_contract import build_importer_catalogs,importer_catalog_valid
    from tools.core.artifact_validator import _validate
    atlas,policy=_workspace_catalog_fixture(tmp_path)
    context=atlas["LIB"]["project"]["workspace_package_sources"]
    cat=build_importer_catalogs(atlas,policy,enabled=True)["LIB"]
    if damage=="partial":cat.update(status="partial",record_count=None,omitted=None,withheld_reasons={"scoped":1})
    elif damage=="version":cat["version"]="future"
    elif damage=="scope":cat["scope"]="whole_graph"
    elif damage=="extra":cat["runtime_execution"]="proven"
    elif damage=="missing":cat.pop("record_count")
    elif damage=="identity":cat["workspace_input_identity"]="0"*64
    elif damage=="project":cat["target_project"]="APP"
    elif damage=="caller_project":cat["records"][0]["caller_ref"]="UNKNOWN::Caller.ts"
    elif damage=="self":cat["records"][0]["caller_ref"]="LIB::factory.ts"
    elif damage=="path":cat["records"][0]["caller_ref"]="APP::../Caller.ts"
    elif damage=="index_bool":cat["records"][0]["caller_import_record_index"]=False
    elif damage=="index_negative":cat["records"][0]["caller_import_record_index"]=-1
    elif damage=="route_hash":cat["records"][0]["route_fingerprint"]="unknown"
    elif damage=="duplicate":cat["records"][1]=dict(cat["records"][0])
    elif damage=="record_count_bool":cat["record_count"]=True
    elif damage=="omitted_bool":cat["omitted"]=False
    elif damage=="complete_reason":cat["withheld_reasons"]={"unknown":1}
    elif damage=="unknown_count":cat["record_count"]=None
    elif damage=="partial_no_reason":cat["status"]="partial"
    assert importer_catalog_valid(cat,context,policy,project="LIB")==(damage in {"none","partial"})
    schema=json.loads((CODE_MAPS_DIR/"config/schemas/atlas.schema.json").read_text(encoding="utf-8-sig"))
    errors=[];_validate(cat,schema["$defs"]["workspace_package_importers"],schema,["catalogue"],errors)
    if damage in {"none","partial"}:assert not errors,errors
    if damage in {"version","scope","extra","missing","index_bool","index_negative","record_count_bool","omitted_bool"}:assert errors


# Selected-project admission uses held synthetic facts here. Native producer
# correspondence is exercised separately through the actual CLI, not inferred.


@pytest.mark.parametrize("damage", [
    "none_external","none_observed","missing_policy","policy_changed","scope_extra","scope_version",
    "scope_claim","scope_hash","scope_policy_hash","authority_contract","authority_scope","authority_topology",
    "authority_kind","authority_run","authority_identity","selected_missing","selected_unowned",
    "capture_missing","capture_status","capture_mode","capture_root","capture_count_bool","capture_inventory",
    "capture_materialized","capture_aux","capture_recipe","producer_recipe","fence_extra_project",
    "fence_escape","fence_duplicate","context_version","context_extra"])
def test_selected_workspace_admission_contract(tmp_path, damage):
    from copy import deepcopy
    from tools.core.package_contracts import workspace_package_policy, workspace_scope_admission_policy
    from tools.core.workspace_package_source_contract import context_valid, context_identity, fingerprint
    _,_,_,_,contexts = _selected_scope_fixture(tmp_path)
    row = deepcopy(contexts["APP"])
    assert row["status"] == "captured", row
    proof = row["scope_admission"]; authority = proof["authority"]; capture = proof["captures"]["APP"]
    ap = workspace_scope_admission_policy()
    if damage == "none_observed": authority["provenance_kind"] = "validated_current_project_observation"
    elif damage == "missing_policy": ap = None
    elif damage == "policy_changed": ap = {**ap, "claim":"whole_graph"}
    elif damage == "scope_extra": proof["runtime_proof"] = True
    elif damage == "scope_version": proof["version"] = "future"
    elif damage == "scope_claim": proof["claim"] = "whole_graph"
    elif damage == "scope_policy_hash": proof["policy_sha256"] = "0"*64
    elif damage == "authority_contract": authority["contract"] = "fallback"
    elif damage == "authority_scope": authority["scope_authority_id"] = ""
    elif damage == "authority_topology": authority["topology_authority_id"] = ""
    elif damage == "authority_kind": authority["provenance_kind"] = "serialized_discovery"
    elif damage == "authority_run": authority["provenance_run_id"] = ""
    elif damage == "authority_identity": authority["provenance_identity"] = "bad"
    elif damage == "selected_missing": authority["effective_projects"].pop("APP")
    elif damage == "selected_unowned": authority["effective_projects"]["APP"] = "other"
    elif damage == "capture_missing": proof["captures"].pop("LIB")
    elif damage == "capture_status": capture["status"] = "partial"
    elif damage == "capture_mode": capture["mode"] = "cache_lift"
    elif damage == "capture_root": capture["root"] += "/other"
    elif damage == "capture_count_bool": capture["source_count"] = False
    elif damage == "capture_inventory": capture["inventory_sha256"] = "bad"
    elif damage == "capture_materialized": capture["materialized_sha256"] = "bad"
    elif damage == "capture_aux": capture["auxiliary_identity"] = ""
    elif damage == "capture_recipe": capture["recipe_sha256"] = "0"*64
    elif damage == "producer_recipe": proof["producer_recipe"] = "0"*64
    elif damage == "fence_extra_project": proof["ownership_exclusions"]["FOREIGN"] = []
    elif damage == "fence_escape": proof["ownership_exclusions"]["APP"] = ["../foreign"]
    elif damage == "fence_duplicate": proof["ownership_exclusions"]["APP"] = ["apps/app/sub"]*2
    elif damage == "context_version": row["version"] = "future"
    elif damage == "context_extra": row["complete"] = True
    proof["scope_identity"] = fingerprint({k:v for k,v in proof.items() if k != "scope_identity"})
    if damage == "scope_hash": proof["scope_identity"] = "0"*64
    row["input_identity"] = context_identity(row)
    assert context_valid(row, workspace_package_policy(), project="APP",
                         admission_policy=ap) == damage.startswith("none"), row


@pytest.mark.parametrize("damage", ["none","unselected_target","unselected_caller","nested_owner",
    "duplicate_owner","fenced_target","fenced_caller","wrong_input","bad_hash","future_candidate",
    "extra_candidate","outside","ambiguous_spelling","alias_override","wrong_language","missing_policy"])
def test_selected_workspace_candidate_transport(tmp_path, monkeypatch, damage):
    from tools.core import path_engine
    from tools.core.package_contracts import workspace_package_policy, workspace_scope_admission_policy
    from tools.core.workspace_package_source_contract import context_identity, fingerprint
    root, projects, atlas, _, contexts = _selected_scope_fixture(tmp_path)
    row = contexts["APP"]; proof = row["scope_admission"]
    if damage in {"unselected_target","unselected_caller"}:
        key = "LIB" if damage == "unselected_target" else "APP"
        for mapping in (proof["captures"], proof["ownership_exclusions"], proof["authority"]["effective_projects"]):
            mapping.pop(key)
    elif damage == "nested_owner": row["projects"]["OTHER"] = "packages/lib/factory.ts"
    elif damage == "duplicate_owner": row["projects"]["OTHER"] = "packages/lib"
    elif damage == "fenced_target": proof["ownership_exclusions"]["LIB"] = ["packages/lib/factory.ts"]
    elif damage == "fenced_caller": proof["ownership_exclusions"]["APP"] = ["apps/app"]
    proof["scope_identity"] = fingerprint({k:v for k,v in proof.items() if k != "scope_identity"})
    row["input_identity"] = context_identity(row)
    if damage == "wrong_input": row["input_identity"] = "0"*64
    target = atlas["LIB"]["files"]["factory.ts"]
    if damage == "bad_hash": target["hash"] = "bad"
    if damage == "outside": target["workspace_rel"] = "../outside"
    index = {"packages/lib/factory.ts": [("LIB","factory.ts",target)]}
    if damage == "ambiguous_spelling": index["packages/lib/factory.ts"] *= 2
    monkeypatch.setitem(path_engine.ENVIRONMENT,"scoped_path_aliases",[
        {"scope_root":"apps/app","path_aliases":{"@unit/lib/*":["../../other/*"]}}
    ] if damage == "alias_override" else [])
    result = path_engine.workspace_import_source_candidate("@unit/lib/factory", str(projects["APP"]),
        str(root),"APP",projects, package_context=row,source_index=index,
        package_policy=workspace_package_policy(),
        admission_policy=None if damage == "missing_policy" else workspace_scope_admission_policy(),
        language="python" if damage == "wrong_language" else "typescript")
    if damage in {"future_candidate","extra_candidate"}:
        from tools.core.workspace_package_source_contract import candidate_valid
        assert result
        result["version" if damage == "future_candidate" else "runtime_proof"] = "future"
        assert not candidate_valid(result,row,workspace_package_policy(),project="APP",
            source="@unit/lib/factory",caller_path="apps/app",admission_policy=workspace_scope_admission_policy())
    else:
        assert (result is not None) == (damage == "none"), result


@pytest.mark.parametrize("damage", ["none","surgical","partial","walk_error","missing","noncanonical","hash","size"])
def test_selected_workspace_capture_reconciles_exact_inventory(damage):
    from tools.core.workspace_package_source_contract import source_capture
    row={"language":"typescript","hash":"1"*64,"size":1,"canonical_file_path":True,
         "ast_contract_version":"synthetic-v1","parser_evidence":{"status":"observed"}}
    files={"file.ts":row};canonical={"file.ts":True}
    resolution={"status":"captured","walk_errors":0,"omitted_directories":0}
    if damage == "partial": resolution["status"]="partial"
    elif damage == "walk_error": resolution["walk_errors"]=1
    elif damage == "missing": files={}
    elif damage == "noncanonical": canonical["file.ts"]=False
    elif damage == "hash": row["hash"]="bad"
    elif damage == "size": row["size"]=-1
    result=source_capture("C:/synthetic",canonical,files,resolution,"a"*64,"b"*64,
                          surgical=damage=="surgical")
    assert result["status"] == ("complete" if damage=="none" else "unavailable")


@pytest.mark.parametrize("damage", ["none","extra","missing","version","recipe","mode","count_bool","unavailable"])
def test_selected_workspace_closed_schema(tmp_path,damage):
    from tools.core.artifact_validator import _validate
    from tools.core.package_contracts import workspace_package_policy
    _,_,_,_,contexts=_selected_scope_fixture(tmp_path);row=contexts["APP"]
    if damage=="extra": row["scope_admission"]["complete"]=True
    elif damage=="missing": row.pop("scope_admission")
    elif damage=="version": row["version"]="future"
    elif damage=="recipe": row["scope_admission"]["producer_recipe"]="bad"
    elif damage=="mode": row["scope_admission"]["captures"]["APP"]["mode"]="surgical"
    elif damage=="count_bool": row["scope_admission"]["captures"]["APP"]["source_count"]=False
    elif damage=="unavailable":
        row={"version":"v1-declared-workspace-package-inputs","status":"unavailable","reason":"bounded","metrics":{}}
    schema=json.loads((CODE_MAPS_DIR/"config/schemas/atlas.schema.json").read_text(encoding="utf-8-sig"))
    errors=[];_validate(row,schema["$defs"]["workspace_package_source_inputs"],schema,["context"],errors)
    assert bool(errors)==(damage not in {"none","unavailable"}),errors




@pytest.mark.parametrize("damage",[
 "none","unfiltered","missing_metadata_policy","policy_hash","version","extra",
 "scope_missing","scope_downgrade","selected_project","recipe","roster_identity",
 "probe_extra","probe_no_witness","metrics_bool","record_extra","projection_extra",
 "unsupported_positive","raw_sha","duplicate_name","record_cap","context_cap",
 "header_missing","header_scope","header_recipe","legacy_header","context_identity",
 "foreign_packet","auxiliary_drift","one_acquisition","legacy_v1","legacy_v2","impossible_scope"])
def test_workspace_metadata_context_v3(tmp_path,monkeypatch,damage):
    from copy import deepcopy
    from tools.core import package_contracts as pc
    from tools.core.workspace_package_source_contract import (
        context_valid,context_identity,source_scope_descriptor,source_scope_valid,fingerprint)
    root,projects,atlas,inputs,legacy,binding,packet,contexts=_metadata_context_fixture(tmp_path)
    policy=pc.workspace_package_policy();meta_policy=pc.workspace_metadata_policy();admit=pc.workspace_scope_admission_policy()
    context=deepcopy(contexts["APP"]);original=deepcopy(context)
    if damage in {"one_acquisition","foreign_packet","auxiliary_drift","unfiltered","legacy_v1","legacy_v2"}:
        if damage=="legacy_v2":
            assert context_valid(legacy["APP"],policy,project="APP",admission_policy=admit);return
        if damage=="legacy_v1":
            old=pc.build_workspace_package_contexts(root,projects,atlas)["APP"]
            assert old["version"]=="v1-declared-workspace-package-inputs" and context_valid(old,policy);return
        if damage=="foreign_packet":binding={**binding,"other":True}
        if damage=="auxiliary_drift":atlas["APP"]["typescript_auxiliary_inputs"]["files"]["package.json"]["raw_sha256"]="0"*64
        if damage=="one_acquisition":
            monkeypatch.setattr(pc,"_capture_workspace_data",lambda *a,**k:pytest.fail("Unexpected metadata reacquisition"))
        out=pc.build_workspace_package_contexts(root,projects,atlas,bounded=damage!="unfiltered",
            scope_inputs=inputs,metadata_inputs=packet,operation_binding=binding)["APP"]
        assert (out["status"]=="captured")==(damage not in {"foreign_packet","auxiliary_drift"}),out
        if damage=="unfiltered":
            assert out["scope_admission"] is None and out["metadata_projection"]["source_scope"]=="unfiltered_legacy"
            assert context_valid(out,policy,project="APP",metadata_policy=meta_policy)
        return
    descriptor=source_scope_descriptor(context)
    if damage=="missing_metadata_policy":meta_policy=None
    if damage=="policy_hash":context["metadata_projection"]["policy_sha256"]="0"*64
    if damage=="version":context["version"]="v99"
    if damage=="extra":context["extra"]=True
    if damage=="scope_missing":context["scope_admission"]=None
    if damage=="scope_downgrade":context["metadata_projection"]["source_scope"]="unfiltered_legacy"
    if damage=="selected_project":context["metadata_projection"]["materialized_projects"]=["LIB"]
    if damage=="recipe":context["metadata_projection"]["producer_recipe"]="0"*64
    if damage=="roster_identity":context["metadata_projection"]["roster_identity"]="0"*64
    if damage in {"probe_extra","probe_no_witness"}:
        context["metadata_projection"]["container_probes"]=[{"root":"packages/group","manifest":"packages/group/package.json",
            "status":"observed_absent","matched_patterns":["packages/*"],"covering_patterns":["packages/group/*"],"descendants":["packages/lib"]}]
        if damage=="probe_extra":context["metadata_projection"]["container_probes"][0]["extra"]=True
    if damage=="metrics_bool":context["metrics"]["manifest_reads"]=False
    if damage=="record_extra":context["packages"][1]["extra"]=True
    if damage=="projection_extra":context["packages"][1]["dependency_projection"]["extra"]=True
    if damage=="unsupported_positive":context["packages"][1]["dependencies"]["invalid"]="unsupported"
    if damage=="raw_sha":context["packages"][1]["manifest"]["raw_sha256"]="not-hash"
    if damage=="duplicate_name":context["packages"][1]["name"]=context["packages"][2]["name"]
    if damage=="record_cap":policy={**policy,"max_record_bytes":1};context["policy_sha256"]=fingerprint(policy)
    if damage=="context_cap":policy={**policy,"max_catalog_metadata_bytes":1};context["policy_sha256"]=fingerprint(policy)
    if damage=="header_missing":assert not source_scope_valid(context,None);return
    if damage=="header_scope":
        descriptor["source_scope"]="unfiltered_legacy";assert not source_scope_valid(context,descriptor);return
    if damage=="header_recipe":
        descriptor["producer_recipe"]="0"*64;assert not source_scope_valid(context,descriptor);return
    if damage=="legacy_header":assert not source_scope_valid(legacy["APP"],descriptor);return
    if damage=="impossible_scope":context["metadata_projection"]["source_scope"]="surgical"
    if damage!="context_identity":context["input_identity"]=context_identity(context) if damage!="version" else "0"*64
    else:context["input_identity"]="0"*64
    assert context_valid(context,policy,project="APP",admission_policy=admit,metadata_policy=meta_policy)==(damage=="none")
    assert original==contexts["APP"]


@pytest.mark.parametrize("case", ["v3_explicit_policy", "v3_missing_policy", "legacy_v2"])
def test_workspace_metadata_actual_callable_seam(tmp_path,case):
    from tools.core.path_engine import workspace_import_source_candidate
    from tools.core import package_contracts as pc
    root,projects,atlas,inputs,legacy,binding,packet,contexts=_metadata_context_fixture(tmp_path)
    row=atlas["LIB"]["files"]["factory.ts"]
    context=legacy["APP"] if case=="legacy_v2" else contexts["APP"]
    arguments={"language":"typescript","package_context":context,
        "source_index":{row["workspace_rel"]:[("LIB","factory.ts",row)]},
        "package_policy":pc.workspace_package_policy(),
        "admission_policy":pc.workspace_scope_admission_policy()}
    if case=="v3_explicit_policy":
        arguments["metadata_policy"]=pc.workspace_metadata_policy()
    candidate=workspace_import_source_candidate("@unit/lib/factory",
        str(projects["APP"]),str(root),"APP",projects,**arguments)
    if case=="v3_missing_policy":
        assert candidate is None
    else:
        assert candidate is not None
        assert candidate["target_ref"]=="LIB::factory.ts"
        assert candidate["workspace_input_identity"]==context["input_identity"]




@pytest.mark.parametrize("case",[
 "v4_positive","v4_missing_policy","legacy_v3","legacy_v2","legacy_v1",
 "callee_boundary","caller_boundary","descendant_nonowner","missing_header","header_downgrade",
 "wrong_policy","unknown_version","extra_probe","nonpackage_fake_container",
 "container_missing_witness","probe_identity","manifest_identity","record_cap","joint_cap",
 "schema","schema_extra","unknown_policy_loader","auxiliary_drift","one_capture"])
def test_workspace_membership_contract_v4(tmp_path,monkeypatch,case):
    import json
    from copy import deepcopy
    from tools.core import package_contracts as pc
    from tools.core.path_engine import workspace_import_source_candidate
    from tools.core.workspace_package_source_contract import (
        context_valid,context_identity,source_scope_descriptor,source_scope_valid,
        fingerprint,joint_metadata_size,importer_catalog_valid)
    root,projects,atlas,inputs,legacy,binding,packet,old,contexts,meta=_membership_context_fixture(tmp_path)
    ctx=deepcopy(contexts["APP"]);policy=pc.workspace_package_policy();admit=pc.workspace_scope_admission_policy()
    if case in {"one_capture","auxiliary_drift"}:
        if case=="one_capture":monkeypatch.setattr(pc,"_capture_workspace_data",lambda *a,**k:pytest.fail("Unexpected reacquisition"))
        else:atlas["APP"]["typescript_auxiliary_inputs"]["files"]["notes/package.json"]={"status":"ok","raw_sha256":"0"*64}
        out=pc.build_workspace_package_contexts(root,projects,atlas,bounded=True,scope_inputs=inputs,
            metadata_inputs=packet,operation_binding=binding)["APP"]
        assert (out["status"]=="captured")==(case=="one_capture"),out;return
    if case=="unknown_policy_loader":
        assert pc.workspace_metadata_policy(input_version="future") is None
        assert pc.workspace_metadata_policy()==pc.workspace_metadata_policy(input_version="v3-declared-workspace-package-inputs")
        return
    if case in {"v4_positive","v4_missing_policy","legacy_v3","legacy_v2","legacy_v1","callee_boundary","caller_boundary","descendant_nonowner"}:
        if case=="legacy_v3":ctx=deepcopy(old["APP"]);meta=pc.workspace_metadata_policy()
        if case=="legacy_v2":ctx=deepcopy(legacy["APP"]);meta=None
        if case=="legacy_v1":
            ctx=deepcopy(legacy["APP"]);ctx.pop("scope_admission")
            ctx["version"]="v1-declared-workspace-package-inputs";ctx["input_identity"]=context_identity(ctx);meta=None
        if case=="v4_missing_policy":meta=None
        row=deepcopy(atlas["LIB"]["files"]["factory.ts"]);rel="factory.ts";source="@unit/lib/factory"
        caller=projects["APP"]
        if case in {"callee_boundary","descendant_nonowner"}:
            rel="notes/factory.ts";source="@unit/lib/notes/factory"
            row["workspace_rel"]="packages/lib/notes/factory.ts"
        if case=="caller_boundary":caller=caller/"notes"
        candidate=workspace_import_source_candidate(source,str(caller),str(root),"APP",projects,
            package_context=ctx,source_index={row["workspace_rel"]:[("LIB",rel,row)]},
            package_policy=policy,admission_policy=admit,metadata_policy=meta)
        assert bool(candidate)==(case in {"v4_positive","legacy_v3","legacy_v2","legacy_v1"}),(case,candidate)
        return
    if case=="missing_header":assert not source_scope_valid(ctx,None);return
    if case=="header_downgrade":
        descriptor=source_scope_descriptor(ctx);descriptor["context_input_identity"]="0"*64
        assert not source_scope_valid(ctx,descriptor);return
    if case=="wrong_policy":meta=pc.workspace_metadata_policy()
    if case=="unknown_version":ctx["version"]="future"
    if case=="extra_probe":ctx["metadata_projection"]["directory_observations"][0]["extra"]=True
    if case=="nonpackage_fake_container":ctx["metadata_projection"]["directory_observations"][0]["disposition"]="declared_container"
    if case=="container_missing_witness":
        ctx["metadata_projection"]["directory_observations"][0].update(disposition="declared_container",covering_patterns=[],descendants=[])
    if case=="probe_identity":ctx["metadata_projection"]["roster_identity"]="0"*64
    if case=="manifest_identity":ctx["packages"][1]["manifest"]["raw_sha256"]="0"*64
    if case=="record_cap":policy={**policy,"max_record_bytes":1};ctx["policy_sha256"]=fingerprint(policy)
    if case=="joint_cap":
        cat={"version":"v1-declared-workspace-package-importers","scope":"recorded_package_source_candidate_imports_only",
            "status":"partial","target_project":"APP","workspace_input_identity":ctx["input_identity"],
            "records":[],"record_count":None,"omitted":None,"withheld_reasons":{"selected_project_scope":1}}
        assert joint_metadata_size(ctx,cat)>len(json.dumps(ctx).encode())
        policy={**policy,"max_catalog_metadata_bytes":joint_metadata_size(ctx,cat)-1}
        ctx["policy_sha256"]=fingerprint(policy);ctx["input_identity"]=context_identity(ctx)
        cat["workspace_input_identity"]=ctx["input_identity"]
        assert not importer_catalog_valid(cat,ctx,policy,project="APP",admission_policy=admit,metadata_policy=meta)
        return
    if case in {"schema","schema_extra"}:
        from tools.core.artifact_validator import _validate
        from tools.core.config import CODE_MAPS_DIR
        if case=="schema_extra":ctx["metadata_projection"]["directory_observations"][0]["extra"]=True
        schema=json.loads((CODE_MAPS_DIR/"config/schemas/atlas.schema.json").read_text(encoding="utf-8-sig"))
        errors=[];_validate(ctx,schema["$defs"]["workspace_package_source_inputs"],schema,["ctx"],errors)
        assert bool(errors)==(case=="schema_extra"),errors;return
    if case!="unknown_version":ctx["input_identity"]=context_identity(ctx)
    assert not context_valid(ctx,policy,project="APP",admission_policy=admit,metadata_policy=meta)




@pytest.mark.parametrize("case",[
 "nonpackage_boundary","declared_container","nested_actual_descendant","wildcard_overlap","all_witness_equality",
 "sorted_unique_roots","root_not_a_package","no_undeclared_recursion","literal_missing","unexpected_enoent",
 "permission_not_absence","dangling_or_noncanonical","caller_parent_fallback","callee_parent_fallback","longest_actual_owner",
 "wrong_descendant","subset_v4_no_conversion","changed_patterns_identity","changed_absence_identity","absent_manifest_auxiliary_drift",
 "explicit_v5","missing_policy","wrong_sibling_policy","unknown_input","unknown_policy","extra_row_field","extra_header_field",
 "bool_counts","negative_counts","bad_digest","root_declaration_mismatch","foreign_operation","selected_scope_mismatch",
 "producer_recipe_mismatch","source_header_missing","source_header_downgrade",
 "normative_default_separators","unicode_utf8_charge","escaped_reference_charge","component_totals_equal_wire",
 "virtual_charge_equals_semantic_row","header_once","all_absence_roots_charged","known_floor_only","unknown_not_zero",
 "packet_cap_first","final_context_cap","scope_descriptor_charge","catalogue_charge","omission_metadata_reserve",
 "materialized_view_charge","bounded_summary_first_reason","small_work_budget_before_validation","absence_pattern_work_charge",
 "both_end_work_charge","repeated_validation_work_charge",
 "v1_stored_context","v2_selected_context","v3_stored_context","v4_stored_context","noarg_policy_stays_v3","legal_v4_subset_stays_v4",
 "old_identities_unchanged","old_failure_v1_unchanged","closed_v5_schema","extra_v5_schema_field_refusal",
 "unknown_schema_version_refusal","candidate_catalogue_versions_unchanged"])
def test_workspace_shared_contract_v5(tmp_path,monkeypatch,case):
    from pathlib import Path
    import json
    from copy import deepcopy
    from tools.core import package_contracts as pc
    from tools.core import workspace_package_source_contract as c
    from tools.core.state_flow import plan_workspace_import_sources
    root,projects,atlas,inputs,legacy,binding,packet,old,v4,contexts,meta,candidate=_shared_context_fixture(tmp_path)
    ctx=deepcopy(contexts["APP"]);policy=pc.workspace_package_policy();admit=pc.workspace_scope_admission_policy()
    row=next(r for r in ctx["packages"] if r["root"]=="packages/lib");header=ctx["metadata_projection"]
    valid=lambda: c.context_valid(ctx,policy,project="APP",admission_policy=admit,metadata_policy=meta)
    if case in {"v1_stored_context","v2_selected_context","v3_stored_context","v4_stored_context","old_identities_unchanged"}:
        value=deepcopy(legacy["APP"] if case in {"v1_stored_context","v2_selected_context"} else old["APP"] if case=="v3_stored_context" else v4["APP"])
        if case=="v1_stored_context":value.pop("scope_admission");value["version"]=c.INPUT_VERSION;value["input_identity"]=c.context_identity(value)
        before=c.context_identity(value)
        assert c.context_valid(value,policy,admission_policy=admit,metadata_policy=pc.workspace_metadata_policy(input_version=value["version"]))
        assert before==value["input_identity"];return
    if case in {"noarg_policy_stays_v3","unknown_policy"}:
        assert pc.workspace_metadata_policy()==pc.workspace_metadata_policy(input_version=c.METADATA_INPUT_VERSION)
        assert pc.workspace_metadata_policy(input_version="future") is None;return
    if case in {"foreign_operation","absent_manifest_auxiliary_drift"}:
        if case=="foreign_operation":binding={**binding,"foreign":True}
        else:atlas["APP"]["typescript_auxiliary_inputs"]["files"]["notes/package.json"]={"status":"ok","raw_sha256":"0"*64}
        out=pc.build_workspace_package_contexts(root,projects,atlas,bounded=True,scope_inputs=inputs,metadata_inputs=packet,operation_binding=binding)
        assert out["APP"]["status"]=="unavailable";return
    if case in {"closed_v5_schema","extra_v5_schema_field_refusal","unknown_schema_version_refusal"}:
        from tools.core.artifact_validator import _validate
        if case=="extra_v5_schema_field_refusal":row["extra"]=True
        if case=="unknown_schema_version_refusal":ctx["version"]="future"
        schema=json.loads((CODE_MAPS_DIR/"config/schemas/atlas.schema.json").read_text(encoding="utf-8-sig"))
        errors=[];_validate(ctx,schema["$defs"]["workspace_package_source_inputs"],schema,["context"],errors)
        assert bool(errors)==(case!="closed_v5_schema"),errors;return
    damages={"extra_row_field":lambda:row.update(extra=True),"extra_header_field":lambda:header.update(extra=True),
        "bool_counts":lambda:row.update(unsupported_intents=True),"negative_counts":lambda:row.update(conflicting_intents=-1),
        "bad_digest":lambda:row.update(manifest_sha256="bad"),"root_declaration_mismatch":lambda:ctx["declarations"]["manifest"].update(raw_sha256="0"*64),
        "selected_scope_mismatch":lambda:header.update(materialized_projects=["LIB"]),"producer_recipe_mismatch":lambda:header.update(producer_recipe="0"*64),
        "sorted_unique_roots":lambda:header["absent_roots"].append(header["absent_roots"][0]),
        "root_not_a_package":lambda:header["absent_roots"].append("packages/lib"),
        "changed_patterns_identity":lambda:ctx["declarations"]["patterns"].append("extra/*"),
        "changed_absence_identity":lambda:header["absent_roots"].pop()}
    if case in damages:
        damages[case]();ctx["input_identity"]=c.context_identity(ctx);assert not valid();return
    if case in {"missing_policy","wrong_sibling_policy","unknown_input"}:
        if case=="missing_policy":meta=None
        if case=="wrong_sibling_policy":meta=pc.workspace_metadata_policy()
        if case=="unknown_input":ctx["version"]="future"
        assert not valid();return
    if case in {"source_header_missing","source_header_downgrade"}:
        desc=None if case=="source_header_missing" else c.source_scope_descriptor(ctx)
        if desc:desc["source_scope"]="unfiltered_legacy"
        assert not c.source_scope_valid(ctx,desc);return
    if case in {"nonpackage_boundary","caller_parent_fallback","callee_parent_fallback","wrong_descendant"}:
        path="apps/app/notes/Caller.ts" if case=="caller_parent_fallback" else "packages/lib/notes/factory.ts"
        assert c.package_at(ctx,path) is None;return
    if case in {"declared_container","nested_actual_descendant","longest_actual_owner"}:
        assert c.package_at(ctx,"packages/lib/factory.ts")["root"]=="packages/lib"
        assert c.package_at(ctx,"packages/notes/a.ts") is None;return
    if case in {"subset_v4_no_conversion","legal_v4_subset_stays_v4"}:
        value=deepcopy(v4["APP"]);pattern="packages/lib/notes/*";parent="packages/lib/notes"
        value["declarations"]["patterns"]=sorted(set(value["declarations"]["patterns"]+[pattern]))
        template=next(r for r in value["packages"] if r["root"]=="packages/lib")
        for child in ("one","two"):
            added=deepcopy(template);added.update(name="@unit/"+child,root=parent+"/"+child)
            added["manifest"]["path"]=added["root"]+"/package.json";value["packages"].append(added)
        projection=value["metadata_projection"]
        probe=next(p for p in projection["directory_observations"] if p["root"]==parent)
        probe.update(covering_patterns=[pattern],descendants=[parent+"/one"],disposition="declared_container")
        projection["source_scope"]="unfiltered_legacy";value["scope_admission"]=None
        projection["roster_identity"]=c.fingerprint({"declarations":value["declarations"],"manifests":[r["manifest"] for r in value["packages"]],"directory_observations":projection["directory_observations"]})
        value["input_identity"]=c.context_identity(value)
        assert c.context_valid(value,policy,metadata_policy=pc.workspace_metadata_policy(input_version=c.MEMBERSHIP_INPUT_VERSION))
        before=c.fingerprint(value)
        with pytest.raises(ValueError,match="workspace_shared_witness_mismatch"):
            c.factor_directory_observations(value["declarations"]["patterns"],[r["root"] for r in value["packages"] if r["member"]],projection["directory_observations"])
        assert c.fingerprint(value)==before;return
    if case in {"wildcard_overlap","all_witness_equality"}:
        probes=deepcopy(v4["APP"]["metadata_projection"]["directory_observations"]);patterns=v4["APP"]["declarations"]["patterns"]
        members=[r["root"] for r in v4["APP"]["packages"] if r["member"]]
        roots=c.factor_directory_observations(patterns,members,probes)
        assert roots==header["absent_roots"]
        probes[0]["matched_patterns"]=[]
        with pytest.raises(ValueError,match="workspace_shared_witness_mismatch"):c.factor_directory_observations(patterns,members,probes)
        assert v4["APP"]["version"]==c.MEMBERSHIP_INPUT_VERSION;return
    if case in {"no_undeclared_recursion","literal_missing","unexpected_enoent","permission_not_absence","dangling_or_noncanonical"}:
        from tools.tests.test_package_contracts import _membership_test_packet
        kind={"literal_missing":"literal_missing","unexpected_enoent":"unrelated_missing","permission_not_absence":"permission","dangling_or_noncanonical":"path_alias"}.get(case,"nested")
        refusal=tmp_path/"refusal";refusal.mkdir()
        sub,base=_membership_test_packet(refusal,kind)
        if case in {"unexpected_enoent","permission_not_absence","dangling_or_noncanonical"}:
            from tools.core import repository_root as rr
            if case=="dangling_or_noncanonical":monkeypatch.setattr(rr,"_is_target_path_contained",lambda *a,**k:False)
            else:
                import errno
                original=Path.open
                def opened(path,*args,**kwargs):
                    if str(path).removeprefix("\\\\?\\")==str(sub/"packages/notes/package.json"):
                        if case=="permission_not_absence":raise PermissionError(errno.EACCES,"untrusted body",str(path))
                        raise FileNotFoundError(errno.ENOENT,"unrelated",str(sub/"other"))
                    return original(path,*args,**kwargs)
                monkeypatch.setattr(Path,"open",opened)
        out=pc.capture_workspace_package_inputs(sub,base_policy=base,metadata_policy=meta,operation_binding=binding)
        assert (out.status=="READY_METADATA_ONLY")==(case=="no_undeclared_recursion"),out.reason;return
    account=pc.workspace_byte_accounting(ctx,policy,stage="context")
    if case in {"normative_default_separators","unicode_utf8_charge","escaped_reference_charge"}:
        value={"key":"é" if case=="unicode_utf8_charge" else 'a"b' if case=="escaped_reference_charge" else "v"}
        assert c.wire_size(value)==len(json.dumps(value,ensure_ascii=False,allow_nan=False).encode())
        assert c.wire_size({"a":1,"b":2})>len(json.dumps({"a":1,"b":2},separators=(",",":")).encode());return
    if case in {"component_totals_equal_wire","header_once","all_absence_roots_charged"}:
        cost=json.loads(packet.accounting_json)
        assert sum(v for v in cost["components"].values() if v is not None)==c.wire_size(json.loads(packet.payload_json))
        assert cost["absent_count"]==len(header["absent_roots"]) and cost["components"]["absence_roots"]==c.wire_size(header["absent_roots"]);return
    if case=="virtual_charge_equals_semantic_row":
        legacy_row={k:row[k] for k in ("name","root","dependencies","export_mode","exports")}
        legacy_row.update(member=True,manifest=c.package_manifest(row,shared=True),dependency_projection=c.dependency_header()|{"positive_count":len(row["dependencies"]),"declared_key_count":len(row["dependencies"])+row["unsupported_intents"]+row["conflicting_intents"],"unsupported_count":row["unsupported_intents"],"conflict_count":row["conflicting_intents"]})
        assert c.virtual_record_size(row)==c.wire_size(legacy_row);return
    if case in {"known_floor_only","unknown_not_zero","scope_descriptor_charge"}:
        assert account["observed_total"] is None and not account["full_joint_qualified"]
        assert account["known_floor"]==c.wire_size(ctx)+c.wire_size(c.source_scope_descriptor(ctx));return
    if case in {"packet_cap_first","final_context_cap"}:
        if case=="packet_cap_first":
            out=pc.capture_workspace_package_inputs(root,base_policy={**policy,"max_catalog_metadata_bytes":1},metadata_policy=meta,operation_binding=binding)
            assert out.reason=="workspace_metadata_budget_exceeded" and json.loads(out.failure_json)["stage"]=="packet_budget"
        else:
            policy={**policy,"max_catalog_metadata_bytes":c.wire_size(ctx)-1};ctx["policy_sha256"]=c.fingerprint(policy);ctx["input_identity"]=c.context_identity(ctx)
            assert not valid()
        return
    if case in {"catalogue_charge","omission_metadata_reserve","materialized_view_charge"}:
        cat=atlas["LIB"]["project"]["workspace_package_importers"]
        assert c.joint_metadata_size(contexts["LIB"],cat)==c.wire_size(contexts["LIB"])+c.wire_size(cat)+c.wire_size(c.source_scope_descriptor(contexts["LIB"]))
        assert cat["status"]=="partial" and cat["record_count"] is None
        assert account["components"]["extra_materialized_views"]==0 and "member" not in row;return
    if case in {"bounded_summary_first_reason","old_failure_v1_unchanged"}:
        fact=c.failure_observation("workspace_metadata_budget_exceeded","packet_budget",counters={},policy=policy)
        assert fact["version"]==c.FAILURE_VERSION and c.failure_observation_valid(fact,policy)
        assert c.wire_size(json.loads(packet.accounting_json))<=policy["max_record_bytes"];return
    if case in {"small_work_budget_before_validation","absence_pattern_work_charge","both_end_work_charge","repeated_validation_work_charge"}:
        profile=c.shared_work_profile(ctx,policy);base=c.shared_validation_work(profile)
        if case=="small_work_budget_before_validation":
            monkeypatch.setattr(c,"importer_catalog_valid",lambda *a,**k:pytest.fail("Unreserved validation"))
            plan=plan_workspace_import_sources(atlas,{"selector":{"project":"LIB"},"target":{"atlas_ref":"LIB::factory.ts"}},policy,limit=1,budget=1,admission_policy=admit,metadata_policy=meta)
            assert plan["view"]["reason"]=="workspace_catalogue_shared_work_limit"
        else:
            more={**profile,"A":profile["A"]+1}
            assert c.shared_validation_work(more)>base and c.shared_pair_work(profile,policy)>3*base
        return
    assert case in {"explicit_v5","candidate_catalogue_versions_unchanged"} and valid()
    assert candidate["version"]==c.CANDIDATE_VERSION and atlas["LIB"]["project"]["workspace_package_importers"]["version"]==c.CATALOG_VERSION


# Existing native fixture/transport owners; one new generation shared by all cases.
from tools.tests.test_source_snapshot_integrity import metadata_native


@pytest.mark.parametrize("case",[
 "real_path_engine_signature","forward_candidate_hash_ast","reverse_catalogue_binding","same_primary_pair",
 "different_primary_refusal","different_store_refusal","different_root_refusal","changed_focus_hash",
 "changed_target_hash","changed_target_ast","selected_fence_caller","selected_fence_callee",
 "no_legacy_list_expansion","no_global_acceptance_cache","inline_project_read","partitioned_project_read"])
def test_workspace_shared_native_v5(metadata_native,tmp_path,monkeypatch,case):
    import json
    from copy import deepcopy
    from tools.core import package_contracts as pc
    from tools.core import atlas_io
    from tools.core.workspace_package_source_contract import context_valid,source_scope_valid,joint_metadata_size
    from tools.core.config import save_json_atomic
    from tools.tests.test_source_snapshot_integrity import _workspace_package_store,_workspace_parameter_query
    target,original_raw,native,evidence=metadata_native
    saved=json.loads(evidence.read_text(encoding="utf-8-sig"))
    assert len(saved["runs"])==1 and saved["runs"][0]["parser_starts"]==2,saved["runs"]
    atlas=deepcopy(native);ctx=atlas["APP"]["project"]["workspace_package_sources"]
    assert ctx["version"]=="v5-declared-workspace-package-inputs" and ctx["status"]=="captured",ctx
    assert context_valid(ctx,pc.workspace_package_policy(),admission_policy=pc.workspace_scope_admission_policy(),
                         metadata_policy=pc.workspace_metadata_policy(input_version=ctx["version"]))
    assert source_scope_valid(ctx,atlas["APP"]["project"]["workspace_package_source_scope"])
    assert all("member" not in r and "manifest" not in r for r in ctx["packages"])
    candidate=next(r["workspace_source_candidate"] for r in atlas["APP"]["files"]["Caller.ts"]["import_records"] if r.get("name")=="make")
    assert candidate["target_ref"]=="LIB::factory.ts" and candidate["target_source_hash"]==atlas["LIB"]["files"]["factory.ts"]["hash"]
    assert joint_metadata_size(ctx,atlas["APP"]["project"]["workspace_package_importers"])<=pc.workspace_package_policy()["max_catalog_metadata_bytes"]
    negative={"reverse_catalogue_binding","different_primary_refusal","different_store_refusal","different_root_refusal",
        "changed_focus_hash","changed_target_hash","changed_target_ast","selected_fence_caller","selected_fence_callee","no_global_acceptance_cache"}
    if case=="reverse_catalogue_binding":atlas["LIB"]["project"]["workspace_package_importers"]["workspace_input_identity"]="0"*64
    if case=="different_primary_refusal":atlas["APP"]["project"]["description"]="Different held primary; never acceptance authority."
    if case=="different_store_refusal":monkeypatch.setattr(atlas_io,"relate_atlas_file_contexts",lambda *a,**k:{"status":"UNRELATED_PRIMARY_STORE"})
    if case=="different_root_refusal":atlas["APP"]["project"]["root"]=str(target/"foreign")
    if case=="changed_focus_hash":atlas["APP"]["files"]["Caller.ts"]["hash"]="0"*64
    if case=="selected_fence_caller":atlas["APP"]["files"]["Caller.ts"]["workspace_rel"]="packages/notes/Caller.ts"
    if case=="selected_fence_callee":atlas["LIB"]["files"]["factory.ts"]["workspace_rel"]="packages/notes/factory.ts"
    damage={"changed_target_hash":"target_hash","changed_target_ast":"target_ast","no_global_acceptance_cache":"input_identity"}.get(case,"none")
    raw,_=_workspace_package_store(tmp_path,atlas,case=="partitioned_project_read",damage,original_raw=original_raw)
    if case=="different_primary_refusal":
        original=atlas_io.load_atlas_file_context_with_identity
        def loaded(raw_dir,project,path,**kwargs):
            return original(original_raw if project=="LIB" else raw_dir,project,path,**kwargs)
        monkeypatch.setattr(atlas_io,"load_atlas_file_context_with_identity",loaded)
    response=_workspace_parameter_query(raw,target,monkeypatch)
    saved=json.loads(evidence.read_text(encoding="utf-8-sig"))
    saved.setdefault("shared_v5_controls",[]).append({"case":case,"response":response})
    save_json_atomic(evidence,saved)
    assert bool(response.get("source_workspace_import_relations",{}).get("records"))==(case not in negative),response


@pytest.mark.parametrize("extra_projects",[0,1,7,32,128,250])
def test_workspace_shared_pair_project_visit_charge(tmp_path,monkeypatch,extra_projects):
    from tools.core import package_contracts as pc
    from tools.core import workspace_package_source_contract as c
    root,projects,atlas,inputs,legacy,binding,packet,old,v4,contexts,meta,candidate=_shared_context_fixture(tmp_path)
    ctx=contexts["APP"];visits=[0]
    class Projects(dict):
        def items(self):
            for item in super().items():
                visits[0]+=1
                yield item
    ctx["projects"]=Projects(ctx["projects"])
    ctx["projects"].update({f"EXTRA_{i}":f"unselected/p{i}" for i in range(extra_projects)})
    # Isolate the already-inspected owner scans; this never admits a primary.
    monkeypatch.setattr(c,"context_valid",lambda *a,**k:True)
    policy=pc.workspace_package_policy()
    assert c.candidate_valid(candidate,ctx,policy,project="APP",source="@unit/lib/factory",caller_path="apps/app/Caller.ts")
    measured=visits[0];profile=c.shared_work_profile(ctx,policy);k=profile["P"]+profile["A"]
    remainder=c.shared_pair_work(profile,policy)-3*c.shared_validation_work(profile)-(profile["P"]+k)-k-1-2*len(policy["source_suffixes"])-6
    assert measured==3*len(ctx["projects"]) and remainder>=measured,(measured,remainder)



@pytest.mark.parametrize("damage",[
 "none","alias","guard_hash","namespace_missing","namespace_extra","namespace_hash",
 "duplicate_spelling","unselected","same_project","work","namespace_bytes","stored_catalogue",
 "candidate_mutation","occurrence_mutation","foreign_primary","foreign_selector","missing_query_policy",
 "metadata_bytes","partial_counts","projector_origin"])
def test_query_scoped_workspace_selection(tmp_path,monkeypatch,damage):
    import copy
    from tools.core import package_contracts as pc
    from tools.core import workspace_package_source_contract as c
    from tools.core.state_flow import plan_workspace_import_sources
    from tools.core.config import workspace_query_source_policy
    atlas,ctx,guard,focus,meta=_query_source_fixture(tmp_path)
    kwargs=dict(limit=1,budget=50000,admission_policy=pc.workspace_scope_admission_policy(),
        metadata_policy=meta,source_caller="APP::z/Caller.ts",alias_guard=guard,
        primary_identity="sqlite:"+"8"*64,namespace_limit=8*1024*1024,
        query_policy=workspace_query_source_policy())
    if damage=="alias":guard["scopes"]=[{"scope_root":"apps/app","config_file":"apps/app/tsconfig.json","base_url":".","path_aliases":{"@unit/*":["unsupported/*"]}}]
    if damage=="guard_hash":guard["preflight_sha256"]="f"*64
    if damage=="namespace_missing":atlas["LIB"]["files"].clear()
    if damage=="namespace_extra":
        extra=copy.deepcopy(atlas["LIB"]["files"]["factory.ts"]);extra["workspace_rel"]="packages/lib/new.ts";atlas["LIB"]["files"]["new.ts"]=extra
    if damage=="namespace_hash":atlas["LIB"]["files"]["factory.ts"]["hash"]="f"*64
    if damage=="duplicate_spelling":
        from tools.core.workspace_package_source_contract import source_scope_descriptor,context_identity
        extra=copy.deepcopy(atlas["LIB"]["files"]["factory.ts"]);extra["workspace_rel"]="packages/lib/factory/index.ts"
        atlas["LIB"]["files"]["factory/index.ts"]=extra
        for key in ("APP","LIB"):
            context=atlas[key]["project"]["workspace_package_sources"]
            capture=context["scope_admission"]["captures"]["LIB"]
            files=atlas["LIB"]["files"];rows=[[p,r["hash"],r["ast_contract_version"]] for p,r in sorted(files.items())]
            capture.update(source_count=len(rows),materialized_sha256=c.fingerprint(rows),inventory_sha256=c.fingerprint(sorted(files)))
            admission=context["scope_admission"];admission["scope_identity"]=c.fingerprint({k:v for k,v in admission.items() if k!="scope_identity"})
            context["input_identity"]=context_identity(context)
            atlas[key]["project"]["workspace_package_source_scope"]=source_scope_descriptor(context)
            atlas[key]["project"]["workspace_package_importers"]["workspace_input_identity"]=context["input_identity"]
        ctx=atlas["APP"]["project"]["workspace_package_sources"];guard["workspace_input_identity"]=ctx["input_identity"]
    if damage=="unselected":kwargs["source_caller"]="EXTRA::z/Caller.ts"
    if damage=="same_project":kwargs["source_caller"]="LIB::factory.ts"
    if damage=="work":kwargs["budget"]=1
    if damage=="namespace_bytes":kwargs["namespace_limit"]=1
    if damage=="stored_catalogue":atlas["LIB"]["project"]["workspace_package_importers"]["target_project"]="APP"
    if damage=="missing_query_policy":kwargs["query_policy"]=None
    policy=pc.workspace_package_policy()
    if damage=="partial_counts":
        atlas["APP"]["project"]["workspace_package_sources"]["metrics"].update(
            candidate_emitted=256,candidate_uninspected=4709)
    if damage=="duplicate_spelling":
        for key in ("APP","LIB"):
            assert c.context_valid(atlas[key]["project"]["workspace_package_sources"],policy,
                project=key,admission_policy=pc.workspace_scope_admission_policy(),metadata_policy=meta)
    if damage=="metadata_bytes":
        policy=copy.deepcopy(policy);policy["max_catalog_metadata_bytes"]=1
    plan=plan_workspace_import_sources(atlas,focus,policy,**kwargs)
    if damage in {"none","candidate_mutation","occurrence_mutation","foreign_primary","foreign_selector","partial_counts","projector_origin"}:
        assert len(plan["entries"])==1,plan["view"]
        entry=plan["entries"][0]
        assert entry["descriptor"]["caller_ref"]=="APP::z/Caller.ts"
        assert "workspace_source_candidate" not in entry["import_record"]
        assert c.query_entry_current(entry,kwargs["primary_identity"],focus["selector"])
        if damage=="candidate_mutation":entry["candidate"]["target_source_hash"]="f"*64
        if damage=="occurrence_mutation":entry["import_record"]["raw_source"]="@unit/other"
        primary="sqlite:"+"9"*64 if damage=="foreign_primary" else kwargs["primary_identity"]
        selector=dict(focus["selector"],symbol="other") if damage=="foreign_selector" else focus["selector"]
        if damage not in {"none","partial_counts","projector_origin"}:assert not c.query_entry_current(entry,primary,selector)
        assert plan["view"]["record_count"] is None and plan["view"]["omitted"] is None
        assert plan["view"]["visited_records"]<=kwargs["budget"]
        if damage=="projector_origin":
            from tools.core import returned_callable_source_contract as rc
            from tools.core.source_reverse_import_relations import project_workspace_import_relations
            # Isolate selection-origin settlement, not AST/parameter grammar.
            monkeypatch.setattr(rc,"returned_callable_current",lambda *a,**k:True)
            monkeypatch.setattr(rc,"first_formal_current",lambda *a,**k:True)
            root={"outer_parameter_bindings":[{"spans":{},"parameter_name":"fn"}],"records":[]}
            formal={"status":"observed","spans":{},"parameter_name":"fn"}
            symbol={"name":"make","exported":True,"export_kind":"named","type":"Arrow",
                rc.KEY:root,rc.FIRST_FORMAL_KEY:formal}
            record=atlas["LIB"]["files"]["factory.ts"];record["symbols"]=[symbol]
            focus.update(search_complete=True,source_binding="snapshot_and_live_match")
            plan["entries"]=[]
            projected=project_workspace_import_relations(plan,atlas,focus,
                {"root_symbol":symbol,"root_record":record},lambda e:None,
                primary_basis={},limit=1,budget=50000)
            assert projected["view"]["status"]=="partial"
            assert projected["view"]["omitted"] is None
            assert callable(projected["current"]) and projected["current"]()
    else:
        assert not plan["entries"],plan["view"]

@pytest.mark.parametrize("caller,depth,file,symbol",[
 ("APP::../bad.ts",2,"factory.ts","make"),("APP::x.ts",1,"factory.ts","make"),
 ("APP::x.ts",2,"","make"),("APP::x.ts",2,"factory.ts","")])
def test_query_scoped_workspace_selector_precedes_primary(monkeypatch,caller,depth,file,symbol):
    import json
    from tools.mcp import server
    monkeypatch.setattr(server,"_raw_dir_for_target",lambda *a:(_ for _ in ()).throw(AssertionError("primary access")))
    result=json.loads(server.get_state_flow(file=file,symbol=symbol,source_depth=depth,source_caller=caller,format="machine"))
    assert result["status"]=="invalid_request"
