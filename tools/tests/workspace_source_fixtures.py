"""Shared synthetic workspace builders; no test-suite imports or native generation."""
import json
from copy import deepcopy

def _workspace_package_test_context(tmp_path, *, exports_marker="absent", intent="workspace:*"):
    from tools.core.package_contracts import build_workspace_package_contexts
    root = tmp_path / "workspace"
    app, lib = root / "apps/app", root / "packages/lib"
    app.mkdir(parents=True)
    lib.mkdir(parents=True)
    payloads = {
        root / "package.json": {"name": "workspace", "workspaces": ["apps/*", "packages/*"]},
        app / "package.json": {"name": "@unit/app", "dependencies": {"@unit/lib": intent}},
        lib / "package.json": {"name": "@unit/lib"}}
    if exports_marker != "absent": payloads[lib / "package.json"]["exports"] = exports_marker
    for path, data in payloads.items(): path.write_text(json.dumps(data), encoding="utf-8")
    projects = {"MAIN": root, "APP": app, "LIB": lib}
    atlas = {k: {"typescript_auxiliary_inputs": {"files": {}}} for k in projects}
    return root, projects, atlas, build_workspace_package_contexts(root, projects, atlas)


def _selected_scope_fixture(tmp_path):
    import hashlib
    from tools.core.package_contracts import build_workspace_package_contexts
    from tools.core.workspace_package_source_contract import fingerprint, source_capture
    root, owners, old, _ = _workspace_package_test_context(tmp_path)
    projects = {k: owners[k] for k in ("APP", "LIB")}
    recipe = fingerprint("synthetic-exact-recipe")
    atlas = {}
    captures = {}
    for key, path in projects.items():
        name = "Caller.ts" if key == "APP" else "factory.ts"
        row = {"language": "typescript", "hash": "1"*64, "ast_contract_version": "synthetic-v1",
               "parser_evidence": {"status": "observed"}, "canonical_file_path": True,
               "size": 20, "workspace_rel": path.relative_to(root).as_posix()+"/"+name}
        manifest = (path/"package.json").read_bytes()
        atlas[key] = {"files": {name: row}, "typescript_auxiliary_inputs": {"files": {
            "package.json": {"status": "ok", "raw_sha256": hashlib.sha256(manifest).hexdigest()}}}}
        captures[key] = source_capture(path.as_posix(), {name: True}, {name: row},
            {"status": "captured", "walk_errors": 0, "omitted_directories": 0}, "a"*64, recipe)
    inputs = {"projects": {k: v.relative_to(root).as_posix() for k,v in owners.items()},
        "captures": captures, "producer_recipe": recipe,
        "ownership_exclusions": {k: [] for k in projects},
        "authority": {"contract": "repository_analysis_scope_authority_v1",
            "scope_authority_id": "sha256:"+"2"*64, "topology_authority_id": "sha256:"+"3"*64,
            "provenance_kind": "external_target_preflight_receipt", "provenance_run_id": "synthetic-run",
            "provenance_identity": "4"*64,
            "effective_projects": {k:v.relative_to(root).as_posix() for k,v in projects.items()}}}
    contexts = build_workspace_package_contexts(root, projects, atlas, bounded=True, scope_inputs=inputs)
    return root, projects, atlas, inputs, contexts


def _metadata_context_fixture(tmp_path):
    import json
    from tools.core import package_contracts as pc
    root,projects,atlas,inputs,legacy=_selected_scope_fixture(tmp_path)
    binding={"producer_recipe":inputs["producer_recipe"]}
    packet=pc.capture_workspace_package_inputs(root,base_policy=pc.workspace_package_policy(),
        metadata_policy=pc.workspace_metadata_policy(),operation_binding=binding)
    assert packet.status=="READY_METADATA_ONLY",packet.reason
    contexts=pc.build_workspace_package_contexts(root,projects,atlas,bounded=True,
        scope_inputs=inputs,metadata_inputs=packet,operation_binding=binding)
    assert contexts["APP"]["status"]=="captured",contexts
    return root,projects,atlas,inputs,legacy,binding,packet,contexts


def _membership_context_fixture(tmp_path):
    import json
    from tools.core import package_contracts as pc
    root,projects,atlas,inputs,legacy,binding,packet,old=_metadata_context_fixture(tmp_path)
    manifest=root/"package.json";body=json.loads(manifest.read_text())
    body["workspaces"]+=["packages/lib/*","apps/app/*"];manifest.write_text(json.dumps(body))
    for rel in ("packages/notes","packages/lib/notes","apps/app/notes"):(root/rel).mkdir()
    policy=pc.workspace_metadata_policy(input_version="v4-declared-workspace-package-inputs")
    packet=pc.capture_workspace_package_inputs(root,base_policy=pc.workspace_package_policy(),
        metadata_policy=policy,operation_binding=binding)
    assert packet.status=="READY_METADATA_ONLY",packet.reason
    contexts=pc.build_workspace_package_contexts(root,projects,atlas,bounded=True,
        scope_inputs=inputs,metadata_inputs=packet,operation_binding=binding)
    assert contexts["APP"]["status"]=="captured",contexts
    return root,projects,atlas,inputs,legacy,binding,packet,old,contexts,policy


def _shared_context_fixture(tmp_path):
    from tools.core import package_contracts as pc
    from tools.core.workspace_package_source_contract import source_scope_descriptor,build_importer_catalogs
    from tools.core.path_engine import workspace_import_source_candidate
    root,projects,atlas,inputs,legacy,binding,packet,old,v4,_=_membership_context_fixture(tmp_path)
    policy=pc.workspace_package_policy();meta=pc.workspace_metadata_policy(input_version="v5-declared-workspace-package-inputs")
    packet=pc.capture_workspace_package_inputs(root,base_policy=policy,metadata_policy=meta,operation_binding=binding)
    contexts=pc.build_workspace_package_contexts(root,projects,atlas,bounded=True,scope_inputs=inputs,metadata_inputs=packet,operation_binding=binding)
    assert contexts["APP"]["status"]=="captured",(contexts,pc.workspace_metadata_summary(packet))
    candidate=workspace_import_source_candidate("@unit/lib/factory",str(projects["APP"]),str(root),"APP",projects,
        package_context=contexts["APP"],source_index={"packages/lib/factory.ts":[("LIB","factory.ts",atlas["LIB"]["files"]["factory.ts"])]},
        package_policy=policy,admission_policy=pc.workspace_scope_admission_policy(),metadata_policy=meta)
    assert candidate is not None,contexts
    atlas["APP"]["files"]["Caller.ts"]["import_records"]=[{"kind":"named","scope":"top_level","raw_source":"@unit/lib/factory","workspace_source_candidate":candidate}]
    for key in projects:
        atlas[key]["project"]={"root":str(projects[key]),"workspace_package_sources":contexts[key],
            "workspace_package_source_scope":source_scope_descriptor(contexts[key])}
    cats=build_importer_catalogs(atlas,policy,enabled=True,admission_policy=pc.workspace_scope_admission_policy(),metadata_policy=meta)
    for key in projects:atlas[key]["project"]["workspace_package_importers"]=cats[key]
    return root,projects,atlas,inputs,legacy,binding,packet,old,v4,contexts,meta,candidate


def _query_source_fixture(tmp_path):
    import copy
    from tools.core import package_contracts as pc
    from tools.core.workspace_package_source_contract import (
        source_capture,source_scope_descriptor,build_importer_catalogs)
    root,projects,atlas,inputs,legacy,binding,packet,old,v4,contexts,meta,candidate=_shared_context_fixture(tmp_path)
    caller=atlas["APP"]["files"].pop("Caller.ts")
    caller["workspace_rel"]="apps/app/z/Caller.ts"
    caller["import_records"]=[{"kind":"named","scope":"top_level","name":"make","raw_source":"@unit/lib/factory"}]
    atlas["APP"]["files"]["z/Caller.ts"]=caller
    earlier=copy.deepcopy(caller);earlier["workspace_rel"]="apps/app/A.ts"
    earlier["import_records"]=[{"kind":"named","scope":"top_level","name":"other"+str(i),"raw_source":"@unit/lib/factory"} for i in range(300)]
    atlas["APP"]["files"]["A.ts"]=earlier
    for key in projects:
        files=atlas[key]["files"]
        inputs["captures"][key]=source_capture(projects[key].as_posix(),{k:True for k in files},files,
            {"status":"captured","walk_errors":0,"omitted_directories":0},"a"*64,inputs["producer_recipe"])
    contexts=pc.build_workspace_package_contexts(root,projects,atlas,bounded=True,
        scope_inputs=inputs,metadata_inputs=packet,operation_binding=binding)
    for key in projects:
        atlas[key]["project"]={"root":str(projects[key]),"workspace_package_sources":contexts[key],
            "workspace_package_source_scope":source_scope_descriptor(contexts[key])}
    cats=build_importer_catalogs(atlas,pc.workspace_package_policy(),enabled=True,
        admission_policy=pc.workspace_scope_admission_policy(),metadata_policy=meta)
    for key in projects:atlas[key]["project"]["workspace_package_importers"]=cats[key]
    context=contexts["APP"];authority=context["scope_admission"]["authority"]
    guard={"version":"recorded_workspace_alias_guard_v1","root":context["root"],
        "workspace_input_identity":context["input_identity"],"preflight_run":authority["provenance_run_id"],
        "preflight_sha256":authority["provenance_identity"],"scopes":[],"input_bytes":100,"input_work":10}
    focus={"status":"selected","selector":{"project":"LIB","file":"factory.ts","symbol":"make",
        "source_caller":"APP::z/Caller.ts"},"target":{"atlas_ref":"LIB::factory.ts"}}
    return atlas,context,guard,focus,meta


def currentness_file_fixture(text, raw, *, relative_path, language="typescript", project="MAIN"):
    """Build only a synthetic currentness input from one held complete parse.

    No acquisition, parser launch, module resolution or production Atlas claim.
    Partial projection fixtures must keep their separate existing builders.
    """
    import hashlib
    from tools.engines import generate_atlas as engine
    from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
    from tools.core.polyglot_imports import extract_module_root_import_call_evidence
    from tools.core.returned_callable_source_contract import normalize_returned_coverage

    wire = text.encode("utf-8")
    identity = hashlib.sha256(wire).hexdigest()
    context = {"identity": identity}
    return {
        "hash": identity, "size": len(wire), "loc": text.count("\n") + 1,
        "language": language, "ast_contract_version": AST_CONTRACT_VERSION,
        "project_key": project, "atlas_rel_path": relative_path,
        "workspace_rel": relative_path, "repo_relative_path": relative_path,
        "target_ref": project + "::" + relative_path,
        "parser_evidence": engine._file_parser_evidence(raw, language),
        "symbols": [row for row in engine._normalize_polyglot_symbols(raw, text, language)
                    if row.get("name") != "__file_meta__"],
        "module_root_import_call_evidence": extract_module_root_import_call_evidence(raw),
        "callable_index_coverage": engine._callable_index_coverage(raw, text, identity, context),
        "returned_callable_coverage": normalize_returned_coverage(raw, text, identity, context),
    }
