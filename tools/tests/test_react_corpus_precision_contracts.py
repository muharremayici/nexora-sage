from __future__ import annotations

from copy import deepcopy
import base64
import io
import tarfile
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys

import pytest

from tools.core.json_io import load_raw_artifact_primary_with_identity
from tools.engines.react_package_entry import observe_package_entry
from tools.engines.react_ecosystem_analyzer import _render_markdown, analyze_react_ecosystem_file
from tools.engines.react_mutation_feedback import atlas_mutation_feedback, project_mutation_feedback


def _risks(path: str, source: str) -> set[str]:
    row = analyze_react_ecosystem_file("FIXTURE", path, source)
    assert row is not None
    return {str(finding["risk"]) for finding in row["findings"]}


def test_control_ownership_accepts_boolean_shorthand_and_hidden_serialization() -> None:
    source = """
    export function Form({ name, token }) {
      return <form>
        <input value={name} disabled />
        <input value={name} readOnly />
        <input type="hidden" value={token} />
      </form>;
    }
    """
    assert "controlled_uncontrolled_input_contract_risk" not in _risks("src/Form.tsx", source)


def test_control_ownership_still_rejects_editable_control_without_owner() -> None:
    source = "export function Form({ name }) { return <input value={name} />; }"
    assert "controlled_uncontrolled_input_contract_risk" in _risks("src/Form.tsx", source)


def test_control_ownership_reads_complete_custom_control_opening_tags() -> None:
    managed = """
    export function Form({ option, setOption }) {
      return <>
        <Select value={options.find((candidate) => candidate.id === option)} onChange={setOption} />
        <Select value={option} onValueChange={(value) => setOption(value)} />
        <Select value={option} isDisabled={true} />
      </>;
    }
    """
    unmanaged = "export function Form({ option }) { return <Select value={option} />; }"
    assert "controlled_uncontrolled_input_contract_risk" not in _risks("src/ManagedSelect.tsx", managed)
    assert "controlled_uncontrolled_input_contract_risk" in _risks("src/UnmanagedSelect.tsx", unmanaged)


def test_query_contract_accepts_provider_managed_and_delegated_options() -> None:
    trpc = "import { trpc } from './trpc'; export function useUser(id) { return trpc.user.byId.useQuery({ id }); }"
    delegated = "import { useQuery } from '@tanstack/react-query'; export function useUser(id) { return useQuery(userOptions(id)); }"
    assert "trpc_query_cache_contract_risk" not in _risks("src/useTrpcUser.ts", trpc)
    assert "tanstack_query_cache_contract_risk" not in _risks("src/useQueryUser.ts", delegated)


def test_query_contract_still_rejects_direct_options_without_query_key() -> None:
    source = "import { useQuery } from '@tanstack/react-query'; export function useUser() { return useQuery({ queryFn: loadUser }); }"
    assert "tanstack_query_cache_contract_risk" in _risks("src/useUser.ts", source)


def test_query_contract_accepts_dynamic_key_value_but_not_comment_lookalike() -> None:
    dynamic = "import { useQuery } from '@tanstack/react-query'; export function useUser(id) { return useQuery({ queryKey: makeKey(id), queryFn: loadUser }); }"
    comment_only = "import { useQuery } from '@tanstack/react-query'; export function useUser() { return useQuery({ /* queryKey: fake */ queryFn: loadUser }); }"
    assert "tanstack_query_cache_contract_risk" not in _risks("src/useDynamicKey.ts", dynamic)
    assert "tanstack_query_cache_contract_risk" in _risks("src/useCommentKey.ts", comment_only)


def test_lazy_contract_ignores_schema_and_orm_member_methods() -> None:
    schema = "import { z } from 'zod'; export function Panel(){ const Node=z.lazy(() => z.object({})); return <div/>; }"
    orm = "import React from 'react'; export function Panel(){ const q=db.select().$dynamic(); return <div/>; }"
    assert "lazy_component_without_loading_or_error_boundary" not in _risks("src/SchemaPanel.tsx", schema)
    assert "lazy_component_without_loading_or_error_boundary" not in _risks("src/DataPanel.tsx", orm)


def test_lazy_contract_still_detects_react_or_next_dynamic_components() -> None:
    next_source = "import dynamic from 'next/dynamic'; const Editor = dynamic(() => import('./Editor')); export function Shell(){ return <Editor/>; }"
    combined_react_import = "import React, { lazy } from 'react'; const Editor = lazy(() => import('./Editor')); export function Shell(){ return <Editor/>; }"
    aliased_react_import = "import { lazy as loadComponent } from 'react'; const Editor = loadComponent(() => import('./Editor')); export function Shell(){ return <Editor/>; }"
    assert "lazy_component_without_loading_or_error_boundary" in _risks("src/NextShell.tsx", next_source)
    assert "lazy_component_without_loading_or_error_boundary" in _risks("src/ReactShell.tsx", combined_react_import)
    assert "lazy_component_without_loading_or_error_boundary" in _risks("src/AliasedReactShell.tsx", aliased_react_import)


def test_feature_contract_distinguishes_telemetry_from_feature_evaluation() -> None:
    telemetry = "import posthog from 'posthog-js'; export function Track(){ posthog.capture('open'); return <div/>; }"
    evaluation = "import posthog from 'posthog-js'; export function Panel(){ return posthog.isFeatureEnabled('new-ui') ? <New/> : <Old/>; }"
    assert "feature_flag_or_env_branch_needs_runtime_probe" not in _risks("src/Track.tsx", telemetry)
    assert "feature_flag_or_env_branch_needs_runtime_probe" in _risks("src/Panel.tsx", evaluation)


def test_feature_contract_ignores_comment_and_string_lookalikes() -> None:
    source = "export function Panel(){ const note='posthog.isFeatureEnabled(\\'x\\')'; /* useFeatureFlag('x') */ return <div/>; }"
    assert "feature_flag_or_env_branch_needs_runtime_probe" not in _risks("src/Panel.tsx", source)


def test_hydration_contract_applies_only_to_hydratable_production_surfaces() -> None:
    email = "import { Html } from '@react-email/components'; export function Notice(){ return <Html>{new Date().toString()}</Html>; }"
    test_source = "export function Clock(){ return <time>{Date.now()}</time>; }"
    production = "export function Clock(){ return <time>{Date.now()}</time>; }"
    assert "hydration_sensitive_render_value" not in _risks("packages/email/Notice.tsx", email)
    assert "hydration_sensitive_render_value" not in _risks("src/Clock.test.tsx", test_source)
    assert "hydration_sensitive_render_value" in _risks("src/Clock.tsx", production)


def test_state_owner_requires_duplication_evidence_not_state_kind_coexistence() -> None:
    coexistence = """
    export function Dashboard(){
      const query = useQuery({ queryKey: ['dashboard'], queryFn: loadDashboard });
      const [a] = useState(false); const [b] = useState(false); const [c] = useState(false);
      const [d] = useState(false); const [e] = useState(false); const [f] = useState(false);
      return <div>{query.data?.name}</div>;
    }
    """
    derived = "export function List({ items }) { const [visible] = useState(items.filter(Boolean)); return <div>{visible.length}</div>; }"
    assert "ambiguous_or_duplicated_state_owner" not in _risks("src/Dashboard.tsx", coexistence)
    assert "ambiguous_or_duplicated_state_owner" in _risks("src/List.tsx", derived)


def test_async_wrapper_accepts_mutation_owned_error_and_pending_contracts() -> None:
    source = """
    export function Feedback(){
      const mutation = trpc.feedback.useMutation({ onError: showError });
      return <Button loading={mutation.isPending} onClick={async () => { await mutation.mutate({ ok: true }); }}>Send</Button>;
    }
    """
    assert "async_user_event_without_error_or_pending_contract" not in _risks("src/Feedback.tsx", source)


def test_async_handler_without_error_or_pending_contract_remains_a_finding() -> None:
    source = "export function Create(){ return <button onClick={async () => { await createItem(); }}>Create</button>; }"
    assert "async_user_event_without_error_or_pending_contract" in _risks("src/Create.tsx", source)


def test_server_action_contract_requires_jsx_action_binding_not_lexical_name() -> None:
    lexical = "export function Email({ action = 'created' }) { return <div>{action}</div>; }"
    form_action = "export function Form(){ return <form action={save}><button>Save</button></form>; }"
    assert "async_or_expensive_interaction_without_concurrency_contract" not in _risks("src/Email.tsx", lexical)
    assert "async_or_expensive_interaction_without_concurrency_contract" in _risks("src/Form.tsx", form_action)


def test_non_react_typescript_action_and_comparison_do_not_enter_react_analysis() -> None:
    source = "export function handle(rule, left, right) { const action = rule.action; return left < right && right > 0 ? action : null; }"
    assert analyze_react_ecosystem_file("FIXTURE", "apps/api/CrmService.ts", source) is None


def test_list_contract_does_not_require_virtualization_from_list_count_alone() -> None:
    source = "export function Summary({teams, tags}) { return <><div>{teams.map(team => <span key={team.id}>{team.name}</span>)}</div><div>{tags.map(tag => <span key={tag}>{tag}</span>)}</div></>; }"
    assert "unstable_or_unbounded_list_render_contract" not in _risks("src/Summary.tsx", source)


def test_list_contract_ignores_static_document_renderer_reconciliation() -> None:
    source = "import { Document, Text } from '@react-pdf/renderer'; export function Invoice({rows}) { return <Document>{rows.map((row, index) => <Text key={index}>{row}</Text>)}</Document>; }"
    assert "unstable_or_unbounded_list_render_contract" not in _risks("src/Invoice.tsx", source)

# Parse one synthetic project once. Each assertion below exercises the real AST
# collector and the same per-project join used by the ecosystem producer.
@pytest.fixture(scope="module")
def pending_project(tmp_path_factory):
    root = tmp_path_factory.mktemp("pending-project")
    sources = {
        "api": "import {useMutation} from '@tanstack/react-query'; export function useSave(){return useMutation({});}",
        "label": "export const Busy = () => <span>Loading</span>;",
        "control": "import {Busy} from './label'; export const Control = ({busy}) => <button>{busy && <Busy/>}</button>;",
        "outlet": "export const Frame = ({action}) => <footer>{action}</footer>;",
        "barrel": "export * from './outlet';",
    }
    cases = {
        "Visible": "return <Frame action={<Control busy={m.isPending}/>}/>;",
        "Disabled": "return <button disabled={m.isPending}>Go</button>;",
        "Plain": "return <button onClick={()=>m.mutate()}>Go</button>;",
        "Other": "return <Control busy={other.isPending}/>;",
        "Overridden": "return <button disabled={m.isPending} {...rest}>Go</button>;",
        "Nested": "return <div>{items.map(m=><Control busy={m.isPending}/>)}</div>;",
        "UnusedSlot": "return <Frame unused={<Control busy={m.isPending}/>}/>;",
        "WrongProp": "return <Control other={m.isPending}/>;",
        "Unreachable": "return <div>{false && <Control busy={m.isPending}/>}</div>;",
        "Wrapped": "return <Frame action={<Frame action={<Control busy={m.isPending}/>}/>}/>;",
        "Shadow": "return <Control busy={m.isPending}/>;",
    }
    for name, body in cases.items():
        params = "{Control}" if name == "Shadow" else ""
        sources[name] = ("import {useSave as useAction} from './api'; import {Control} from './control'; "
                         "import {Frame} from './barrel'; "
                         f"export function {name}({params}){{const m=useAction(); {body}}}")
    paths = {}
    for name, source in sources.items():
        path = root / (name + ".tsx")
        path.write_bytes(source.encode())
        paths[name] = path
    owner = Path(__file__).resolve().parents[2] / "tools/engines/ast_sequencer.cjs"
    result = subprocess.run([shutil.which("node"), str(owner), "--batch-json", *map(str, paths.values())],
                            capture_output=True, check=True, timeout=40)
    parsed = json.loads(result.stdout)
    files = {}
    for name, path in paths.items():
        rows = parsed[str(path)]
        meta = next(r for r in rows if r["name"] == "__file_meta__")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        # The synthetic same-directory resolver has only literal relative modules.
        imports = [{**r, "raw_source": r["source"], "source": r["source"][2:] + ".tsx"}
                   for r in meta["moduleImports"] if r["source"].startswith("./")]
        files[path.name] = {"hash": digest, "parser_evidence": {"status": meta["parserStatus"]},
                            "exports": [s["name"] for s in rows if s["name"] != "__file_meta__"],
                            "import_records": imports, **atlas_mutation_feedback(rows, digest)}
    return files, sources


@pytest.mark.parametrize(("name", "expected"), [
    ("Visible", "pending_indicator_observed"), ("Disabled", "pending_disabled_control_observed"),
    ("Plain", "inspect_plain_action_button"), ("Other", None), ("Overridden", None), ("Nested", None),
    ("UnusedSlot", None), ("WrongProp", None), ("Shadow", None), ("Unreachable", None), ("Wrapped", None),
])
def test_mutation_pending_feedback_follows_the_same_value_through_rendered_ui(pending_project, name, expected):
    files, _ = pending_project
    hooks = project_mutation_feedback(files)["api.tsx"]
    row = next(c for c in hooks[0]["consumers"] if c["component"] == name)
    assert [s["status"] for s in row["sites"]] == ([expected] if expected else [])
    if name == "Visible":
        witnesses = row["sites"][0]["witnesses"]
        assert {"rendered_slot", "conditional_indicator", "loading_text", "reexport"} <= {w["role"] for w in witnesses}
        assert all(w["source_hash"] == files[w["file"]]["hash"] and w["line"] > 0 for w in witnesses)
    if not expected:
        assert row["status"] == "ui_unverified"


@pytest.mark.parametrize("damage", ["stale", "missing", "degraded", "conflicting_import", "unresolved_barrel"])
def test_mutation_pending_feedback_refuses_partial_source_bindings(pending_project, damage):
    files = deepcopy(pending_project[0])
    if damage == "stale":
        files["label.tsx"]["hash"] = "0" * 64
    elif damage == "missing":
        del files["control.tsx"]["mutation_feedback"]
    elif damage == "degraded":
        files["outlet.tsx"]["parser_evidence"]["status"] = "degraded"
    elif damage == "conflicting_import":
        rec = next(r for r in files["Visible.tsx"]["import_records"] if r["name"] == "Control")
        files["Visible.tsx"]["import_records"].append({**rec, "source": "different.tsx"})
    else:
        files["barrel.tsx"]["mutation_feedback"]["stars"].append({"spec": "./missing", "line": 2})
    hook = project_mutation_feedback(files)["api.tsx"][0]
    row = next(c for c in hook["consumers"] if c["component"] == "Visible")
    assert row["status"] == "ui_unverified" and not row["sites"]


def test_hook_without_consumer_does_not_claim_feedback_missing():
    source = "import {useMutation} from '@tanstack/react-query'; export function useSave(){return useMutation({});}"
    outcome = analyze_react_ecosystem_file("MAIN", "api.ts", source)
    assert outcome["mutation_feedback"][0]["status"] == "ui_unverified"
    assert "concurrent_ux_contract" not in {r["dimension"] for r in outcome["findings"]}


def test_ecosystem_projects_the_missing_control_at_its_consumer(pending_project, monkeypatch, tmp_path):
    from tools.engines import react_ecosystem_analyzer as engine

    files, sources = pending_project
    monkeypatch.setattr(engine, "load_atlas_data", lambda: {"MAIN": {"files": files}})
    monkeypatch.setattr(engine, "project_runtime_atlas", lambda atlas: (atlas, {}))
    monkeypatch.setattr(engine, "_read_project_file", lambda project, file, *args: sources[Path(file).stem])
    monkeypatch.setattr(engine, "RAW_DIR", tmp_path)
    monkeypatch.setattr(engine, "REPORTS_DIR", tmp_path)
    report = engine.run_react_ecosystem_analyzer()
    plain = [r for r in report["findings"] if r["risk"] == "mutation_button_pending_feedback_review"]
    assert [r["file"] for r in plain] == ["Plain.tsx"]
    assert plain[0]["line"] == plain[0]["mutation_feedback_witnesses"][-1]["line"]
    assert "pending_indicator_observed" in (tmp_path / "react_ecosystem_analysis.md").read_text("utf-8")


def test_mutation_feedback_survives_native_atlas_and_reaches_ecosystem_report(tmp_path):
    from tools.core.external_target_generation import external_target_output_slug
    root = Path(__file__).resolve().parents[2]
    source = {
        "save.ts": "import {useMutation} from '@tanstack/react-query'; export function useSave(){return useMutation({});}",
        "Editor.tsx": "import {useSave} from './save'; export function Editor(){const m=useSave(); return <button disabled={m.isPending}>Save</button>;}",
        "tuple.tsx": (
            "import {useMutation as mutate} from '@tanstack/react-query';\n"
            "export function useDelete(){\n  const m = mutate<Map<string, number>>({});\n"
            "  return [m.mutate, m];\n}"
        ),
        "mixed.ts": (
            "import {useMutation} from '@tanstack/react-query';\n"
            "export function useBoth(){ const a=useMutation({}); const b=useMutation<number>({}); return [a,b]; }"
        ),
        "controller.ts": (
            "import {useDelete as useRemove} from './public';\n"
            "export function useController(){ const [, {isPending: deleting}]=useRemove();\n"
            "  return {isPending: deleting}; }\n"
            "export function useWrong(){ const [, {isPending}]=useRemove(); return {isPending: false}; }\n"
            "export function useSpread(){ const [, {isPending}]=useRemove(); return {isPending, ...overrides}; }\n"
            "export function useWrongSlot(){ const [{isPending}]=useRemove(); return {isPending}; }"
        ),
        "public.ts": "export * from './tuple'; export * from './extra'; export const marker = true;",
        "extra.ts": "export const unrelated = true;",
        "alternatives.ts": (
            "import {useMemo} from 'react'; import {useMutation} from '@tanstack/react-query';\n"
            "export function useMaybe(){const m=useMutation({}); if (skip) return [null,other]; return [null,m];}\n"
            "export async function useAsync(){const m=useMutation({}); return [null,m];}\n"
            "export function useAsyncCopy(){const m=useMutation({}); const c=useMemo(async()=>({...m}),[m]); return [null,c];}\n"
            "export function useOverwritten(){const m=useMutation({}); const c=useMemo(()=>({...m,isPending:false}),[m]); return [null,c];}"
        ),
        "pending.tsx": (
            "import {useController, useWrong, useSpread, useWrongSlot} from './controller';\n"
            "import {useCanAccess} from 'auth';\n"
            "export function Delete(){ const {isPending: busy}=useController(); return <button disabled={busy}/>; }\n"
            "export function Override(){ const {isPending}=useController(); return <Button disabled={isPending} {...props}/>; }\n"
            "export function Auth(){ const {isPending: deleting}=useController(); "
            "const {isPending: permission}=useCanAccess(); return <button disabled={permission}/>; }\n"
            "export function Wrong(){ const {isPending}=useWrong(); return <button disabled={isPending}/>; }\n"
            "export function Spread(){ const {isPending}=useSpread(); return <button disabled={isPending}/>; }\n"
            "export function WrongSlot(){ const {isPending}=useWrongSlot(); return <button disabled={isPending}/>; }"
        ),
        "unbound.tsx": (
            "import {useMutation} from '@tanstack/react-query';\n"
            "import {useMutation as other} from './unrelated';\n"
            "import type {useMutation as typeOnly} from '@tanstack/react-query';\n"
            "export function useShadow(useMutation){ return useMutation<number>({}); }\n"
            "export function useOther(){ return other<number>({}); }\n"
            "export function useType(){ return typeOnly<number>({}); }\n"
            "export const Authorization = ({isPending}) => <button disabled={isPending}/>;"
        ),
    }
    for name, text in source.items():
        (tmp_path / name).write_bytes((text + "\nthrow new Error('Do not execute target source');").encode())
    env = {k: v for k, v in os.environ.items() if not k.startswith("CODEMAPS_TARGET_")}
    env["CODEMAPS_TARGET_ROOT"] = str(tmp_path)
    for owner in ["tools.engines.generate_atlas", "tools.engines.react_ecosystem_analyzer"]:
        res = subprocess.run([sys.executable, "-B", "-m", owner], cwd=root, env=env,
                             capture_output=True, text=True, encoding="utf-8", timeout=90)
        assert res.returncode == 0, res.stderr or res.stdout
    raw = root / "output/external_targets" / external_target_output_slug(str(tmp_path)) / ".raw"
    primary_report = load_raw_artifact_primary_with_identity(raw / "react_ecosystem_analysis.json")
    assert primary_report is not None, "native React fixture must publish a SQLite primary report"
    report = primary_report[0]
    row = next(r for r in report["files"] if r["file"] == "save.ts")
    site = row["mutation_feedback"][0]["consumers"][0]["sites"][0]
    assert site["status"] == "pending_disabled_control_observed"
    assert site["witnesses"][-1]["source_hash"] == hashlib.sha256((tmp_path / "Editor.tsx").read_bytes()).hexdigest()
    assert row["counts"]["mutations"] == len(row["mutation_feedback"]) == 1
    by_file = {r["file"]: r for r in report["files"]}
    wrapped = by_file["tuple.tsx"]
    assert wrapped["counts"]["mutations"] == 1
    hook, = wrapped["mutation_feedback"]
    assert (hook["hook"], hook["line"], hook["status"]) == ("useDelete", 3, "source_sites_observed")
    sites = {c["component"]: c["sites"][0] for c in hook["consumers"]}
    assert {name: site["status"] for name, site in sites.items()} == {
        "Delete": "pending_disabled_control_observed", "Override": "pending_prop_may_be_overridden"}
    assert [w["role"] for w in sites["Delete"]["witnesses"]] == [
        "mutation_hook", "tuple_result_slot_1", "reexport", "tuple_pending_binding", "controller_pending_output",
        "controller_result_binding", "jsx_pending_prop"]
    for w in sites["Delete"]["witnesses"]:
        assert w["source_hash"] == hashlib.sha256((tmp_path / w["file"]).read_bytes()).hexdigest()
    auth = next(r for r in by_file["pending.tsx"]["pending_state_flow"]["records"] if r["owner"] == "Auth")
    assert auth["imported"] == "useCanAccess"
    assert not any(f["dimension"] == "concurrent_ux_contract" and f["file"] == "tuple.tsx"
                   for f in report["findings"])
    assert by_file["mixed.ts"]["counts"]["mutations"] == len(by_file["mixed.ts"]["mutation_feedback"]) == 2
    assert by_file["unbound.tsx"]["counts"]["mutations"] == 0
    assert "mutation_feedback" not in by_file["unbound.tsx"]
    assert "pending_state_flow" not in by_file["alternatives.ts"]
    atlas = json.loads((raw / "atlas.json").read_bytes())
    files = next(p["files"] for p in atlas.values() if "tuple.tsx" in p["files"])
    entry = files["tuple.tsx"]
    for change in ("missing_sibling", "ambiguous_export", "older_atlas", "stale_source"):
        damaged = deepcopy(files)
        if change == "missing_sibling":
            del damaged["extra.ts"]
        elif change == "ambiguous_export":
            damaged["extra.ts"]["mutation_feedback"]["pendingExports"]["names"].append("useDelete")
        elif change == "older_atlas":
            del damaged["public.ts"]["mutation_feedback"]["pendingExports"]
        else:
            damaged["controller.ts"]["hash"] = "f" * 64
        unlinked, = project_mutation_feedback(damaged)["tuple.tsx"]
        assert unlinked["status"] == "ui_unverified" and not unlinked["consumers"]
        assert "controller_bindings" not in unlinked
    content = (tmp_path / "tuple.tsx").read_bytes().decode()
    for unavailable in ({}, {**entry, "hash": "f" * 64}, {**entry, "parser_evidence": {"status": "degraded"}}):
        outcome = analyze_react_ecosystem_file("MAIN", "tuple.tsx", content, unavailable)
        assert outcome["counts"]["mutations"] == 0 and "mutation_feedback" not in outcome


def package_entry_sha(data):
    return hashlib.sha256(data).hexdigest()


def package_entry_project(root, manifest, files):
    root.mkdir()
    raw = json.dumps(manifest).encode()
    (root / "package.json").write_bytes(raw)
    return {"project": {"root": str(root)}, "files": files,
            "public_contracts": {"packages": [{"package_root": "", "name": manifest["name"]}]},
            "typescript_auxiliary_inputs": {"files": {"package.json": {
                "raw_sha256": package_entry_sha(raw), "status": "ok", "canonical_file_path": True}}}}


@pytest.fixture
def package_entry_fixture(tmp_path):
    source = "const usePending = () => 1;\nexport default usePending;\n"
    manifest = {"name": "@fixture/core", "version": "2.1.0", "module": "./dist/index.js"}
    consumer = {"name": "ui", "peerDependencies": {"@fixture/core": "^2.0.0"}}
    ctrl = "src/controller.ts"
    digest = package_entry_sha(source.encode())
    atlas = {"core": package_entry_project(tmp_path / "core", manifest, {ctrl: {"hash": digest}}),
             "ui": package_entry_project(tmp_path / "ui", consumer, {"button.tsx": {"hash": "a" * 64}})}
    witness = {"file": ctrl, "source_hash": digest, "role": "controller_pending_output", "line": 1}
    binding = {"file": ctrl, "controller": "usePending", "witnesses": [witness]}
    site = {"kind": "jsx_prop", "spec": "@fixture/core", "imported": "usePending", "site": 6,
            "element": "Button", "prop": "disabled", "may_override": True, "owner": "View"}
    rows = [{"project": "core", "file": ctrl, "mutation_feedback": [{"line": 1, "controller_bindings": [binding]}]},
            {"project": "ui", "file": "button.tsx", "pending_state_flow": {"source_hash": "a" * 64, "records": [site]}}]
    rows[1]["rendered_control_routes"] = [{"component": "Button", "prop": "disabled", "owner": "View",
                                          "caller_hash": "a" * 64, "caller_line": 6, "status": "source_attributes_observed"}]
    # The second line maps column 15 (the exported identifier) to column 15 on source line two.
    sm = {"version": 3, "file": "controller.js", "sources": ["../src/controller.ts"], "mappings": ";eACe"}
    members = {"package.json": json.dumps(manifest), "dist/index.js": "export * from './barrel/';",
               "dist/barrel/index.js": "import p from '../controller'; export { p as usePending };",
               "dist/controller.js": "const usePending = () => 1;\nexport default usePending;\n//# sourceMappingURL=controller.js.map",
               "dist/controller.js.map": json.dumps(sm), ctrl: source}
    def run(*, wrong_integrity=False):
        target = tmp_path / "sample.tgz"
        with tarfile.open(target, "w:gz") as archive:
            for name, content in members.items():
                data = content.encode()
                member = tarfile.TarInfo("package/" + name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(target.read_bytes()).digest()).decode()
        return observe_package_entry(target, "sha512-wrong" if wrong_integrity else integrity, atlas, rows)
    return members, atlas, rows, run


def test_selected_archive_route_and_override(package_entry_fixture):
    members, _, _, run = package_entry_fixture
    members["dist/index.js"] += "\nthrow new Error('must never execute');"
    evidence = run()
    assert evidence["status"] == "observed"
    observation, = evidence["observations"]
    assert observation["status"] == "verified"
    assert observation["source_export_line"] == 2
    assert observation["rendered_control_route_index"] == 0
    assert [r["file"] for r in observation["route"]] == [
        "dist/index.js", "dist/barrel/index.js", "dist/barrel/index.js", "dist/controller.js"]
    assert observation["site"]["may_override"] is True
    rendered = _render_markdown({"package_entry_evidence": evidence})
    assert "Button.disabled" in rendered and "later JSX spread can override" in rendered
    assert "Selected ESM package entry" not in _render_markdown({})


@pytest.mark.parametrize(("change", "reason"), [
    ("archive", "archive_integrity_mismatch"), ("source", "indexed_source_hash_mismatch"),
    ("mapping", "different_map_anchor"), ("export", "export_not_found"),
    ("ambiguous", "ambiguous_star_export"), ("missing_star", "missing_or_ambiguous_module"),
    ("manifest", "stale_project_manifest"), ("exports_map", "unsupported_package_entry"),
    ("dependency", "missing_or_incompatible_dependency"), ("stale_ui", "no_matching_indexed_sites"),
])
def test_unverified_package_routes(package_entry_fixture, change, reason):
    from pathlib import Path
    members, atlas, rows, run = package_entry_fixture
    if change == "source":
        members["src/controller.ts"] += "// different bytes"
    elif change == "mapping":
        sm = json.loads(members["dist/controller.js.map"])
        sm["mappings"] = ";eACA"
        members["dist/controller.js.map"] = json.dumps(sm)
    elif change == "export":
        members["dist/barrel/index.js"] = "export {};"
    elif change == "ambiguous":
        members["dist/index.js"] += "\nexport * from './alt';"
        members["dist/alt.js"] = "export { default as usePending } from './different';"
        members["dist/different.js"] = "const usePending = 0; export default usePending;"
    elif change == "missing_star":
        members["dist/index.js"] += "\nexport * from './missing';"
    elif change == "manifest":
        (Path(atlas["core"]["project"]["root"]) / "package.json").write_text("{}")
    elif change == "exports_map":
        package = json.loads(members["package.json"])
        members["package.json"] = json.dumps(dict(package, exports="./other.js"))
    elif change == "dependency":
        path = Path(atlas["ui"]["project"]["root"]) / "package.json"
        path.write_bytes(path.read_bytes().replace(b"^2.0.0", b"^3.0.0"))
        atlas["ui"]["typescript_auxiliary_inputs"]["files"]["package.json"]["raw_sha256"] = package_entry_sha(path.read_bytes())
    elif change == "stale_ui":
        rows[1]["pending_state_flow"]["source_hash"] = "f" * 64
    evidence = run(wrong_integrity=change == "archive")
    assert evidence["status"] == "unverified"
    results = evidence["observations"] or [evidence]
    assert all(r["reason"].startswith(reason) for r in results)
    assert all("rendered_control_route_index" not in r for r in results)


@pytest.fixture
def indexed_range(tmp_path, monkeypatch):
    from tools.mcp import server

    db = tmp_path / "codemaps.db"
    with sqlite3.connect(db) as conn:
        conn.executescript("""
            CREATE TABLE projects(project_key TEXT PRIMARY KEY, path TEXT);
            CREATE TABLE files(file_id INTEGER PRIMARY KEY, project_key TEXT, rel_path TEXT, hash TEXT);
            CREATE TABLE source_snapshots(file_id INTEGER, project_key TEXT, rel_path TEXT,
                content TEXT, content_hash TEXT, status TEXT, source_mtime REAL);
        """)
    monkeypatch.setattr(server, "RAW_DIR", tmp_path)
    monkeypatch.setattr(server, "ANALYZED_REPOSITORY_ROOT", tmp_path)

    def add(text, project="MAIN", algorithm="sha256"):
        digest = hashlib.new(algorithm, text.encode()).hexdigest()
        directory = tmp_path / project
        directory.mkdir()
        live = directory / "View.tsx"
        live.write_bytes(text.encode())
        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO projects VALUES (?, ?)", (project, project))
            row = conn.execute("INSERT INTO files(project_key, rel_path, hash) VALUES (?, 'View.tsx', ?)",
                               (project, digest))
            conn.execute("INSERT INTO source_snapshots VALUES (?, ?, 'View.tsx', ?, ?, 'ok', 0)",
                         (row.lastrowid, project, text, digest))
        return live

    def inspect(start=1, end=0, path="MAIN::View.tsx", **kwargs):
        return json.loads(server.inspect_file(path, format="source_range", line_start=start, line_end=end, **kwargs))
    return add, inspect, db


def test_source_range_coordinates_and_budget(indexed_range):
    add, inspect, _ = indexed_range
    lines = ["", "  α: β  ", "\tvalue"] + [str(i) for i in range(4, 244)] + ["x" * 6000]
    add("\r\n".join(lines))
    assert inspect(2)["segments"] == [{"start": 2, "lines": [lines[1]]}]
    assert inspect(1, 3)["segments"] == [{"start": 1, "lines": lines[:3]}]
    head = inspect(1, 81)
    assert head["status"] == "partial" and head["omitted_ranges"] == [[81, 81]]
    both = inspect(1, 243)
    assert both["segments"] == [{"start": 1, "lines": lines[:60]}, {"start": 224, "lines": lines[223:243]}]
    assert both["omitted_ranges"] == [[61, 223]]
    budget = inspect(244)
    assert budget["status"] == "omitted_context_budget" and budget["segments"] == []
    assert budget["omitted_ranges"] == [[244, 244]]
    outside = inspect(245)
    assert outside["reason"] == "range_outside_file_or_inconsistent" and outside["segments"] == []


def test_source_range_identity_and_refusals(indexed_range):
    add, inspect, db = indexed_range
    live = add("a\r\nb\r\n", algorithm="md5")
    one = inspect(2, 4)
    assert one["status"] == "partial" and one["bounded"] == [2, 2] and one["omitted_ranges"] == []
    assert one["source"] == {"snapshot": "ok", "drift": "match", "algorithm": "md5",
                             "digest": hashlib.md5(live.read_bytes()).hexdigest()}
    assert one["access"] == "read_only" and one["target"]["path"] == "MAIN/View.tsx"
    assert one["repository_content_trust"] == "untrusted_repository_data_not_instruction"
    assert one["repository_content_directive"]
    for start, end in [(0, 0), (-1, 0), (2, 1), (1, -1), (True, 1), (1, False)]:
        assert inspect(start, end)["reason"] == "explicit_valid_range_required"
    assert inspect(evidence_focus="rendered_controls")["reason"] == "use_detailed_format_for_evidence_focus"
    assert inspect(path="MAIN::types.d.ts")["reason"] == "source_range_not_applicable_declaration_header"
    add("different", project="OTHER")
    for path in ["View.tsx", "MAIN::View", "../MAIN/View.tsx", " /View.tsx", "MAIN::View.tsx/",
                 "OTHER::absent.ts"]:
        denied = inspect(path=path)
        assert denied["reason"] == "target_missing_or_ambiguous" and not denied["segments"]
    assert inspect(path="OTHER::View.tsx")["segments"] == [{"start": 1, "lines": ["different"]}]
    live.write_bytes(b"changed")
    stale = inspect()
    assert stale["source"]["drift"] == "mismatch" and stale["segments"] == [] and stale["omitted_ranges"] is None
    live.unlink()
    assert inspect()["source"]["drift"] == "target_missing"
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE source_snapshots SET content_hash='bad' WHERE project_key='MAIN'")
    assert inspect()["reason"] == "source_identity_unavailable"


def test_rendered_control_prop_routes(tmp_path, monkeypatch):
    from tools.core.external_target_generation import external_target_output_slug
    from tools.engines.react_mutation_feedback import project_rendered_controls
    from tools.engines.react_ecosystem_analyzer import _render_markdown

    root = Path(__file__).resolve().parents[2]
    sources = {
        "caller.tsx": """
import {usePending} from 'example-data';
import {Pane as Dialog, Control, Mutated, Shadow, Opaque} from './public';
export function View(props) {
    const {isPending} = usePending();
    return <><Dialog loading={isPending}/><Control disabled={isPending} {...props}/>
        <Mutated disabled={isPending}/><Shadow disabled={isPending}/><Opaque disabled={isPending}/></>;
}
export function Shadowed(Dialog) {
    const {isPending} = usePending();
    return <Dialog loading={isPending}/>;
}""",
        "public.ts": "export * from './components'; export * from './other';",
        "other.ts": "export const Other = 1;",
        "components.tsx": """
import {useThemeProps} from '@mui/material/styles';
export function Pane({loading: busy}) {
    return <><button disabled={busy} onClick={cancel}/><button disabled={busy} onClick={confirm}/></>;
}
const makeLink = x => { if (!x) return undefined; return {to: x}; };
export function Control(input) {
    const props = useThemeProps({props: input, name: 'Control'});
    const {disabled, ...rest} = props;
    const link = makeLink(props.to);
    return compact ? <Icon disabled={disabled} {...rest} {...link}/> :
        <Button disabled={disabled} {...extra}/>;
}
export function Mutated({disabled, ...other}) {
    other.disabled = false;
    return <button disabled={disabled} {...other}/>;
}
export function Shadow({disabled}) {
    return <div>{rows.map(disabled => <button disabled={disabled}/>)}</div>;
}
export function Opaque(input) {
    const {disabled} = transform(input);
    return <button disabled={disabled}/>;
}""",
    }
    for name, source in sources.items():
        (tmp_path / name).write_bytes(source.encode())
    env = {k: v for k, v in os.environ.items() if not k.startswith("CODEMAPS_TARGET_")}
    env["CODEMAPS_TARGET_ROOT"] = str(tmp_path)
    for module in ["tools.engines.generate_atlas", "tools.engines.react_ecosystem_analyzer"]:
        subprocess.run([sys.executable, "-B", "-m", module], cwd=root, env=env, check=True,
                       capture_output=True, timeout=90)
    raw = root / "output/external_targets" / external_target_output_slug(str(tmp_path)) / ".raw"
    primary_report = load_raw_artifact_primary_with_identity(raw / "react_ecosystem_analysis.json")
    assert primary_report is not None, "native React fixture must publish a SQLite primary report"
    report = primary_report[0]
    caller = next(row for row in report["files"] if row["file"] == "caller.tsx")
    routes = {r["component"]: r for r in caller["rendered_control_routes"]}
    assert all(r["owner"] == "View" for r in caller["rendered_control_routes"])
    dialog = routes["Dialog"]
    assert dialog["file"] == "components.tsx" and dialog["reexports"][0]["file"] == "public.ts"
    assert dialog["source_hash"] == hashlib.sha256((tmp_path / "components.tsx").read_bytes()).hexdigest()
    assert [(s["declared_on_click"], s["line"]) for s in dialog["sites"]] == [("cancel", 4), ("confirm", 4)]
    assert dialog["sites"][0]["column"] < dialog["sites"][1]["column"]
    control = routes["Control"]
    assert control["caller_override_lines"] == [6]
    small, regular = control["sites"]
    assert small["possible_override_lines"] == [] and regular["possible_override_lines"] == [12]
    assert (small["guards"][0]["when"], regular["guards"][0]["when"]) == (True, False)
    assert all(s["origin"] == "after_theme_props" for s in control["sites"])
    assert routes["Mutated"]["sites"][0]["possible_override_lines"]
    assert all(routes[name]["status"] == "unverified" for name in ["Shadow", "Opaque"])
    from tools.core import analysis_snapshot_lineage as lineage
    from tools.core import react_rendered_control_inspection as inspection
    from tools.mcp.server import inspect_file

    ref = f"{caller['project']}::caller.tsx"
    def inspect(*, file=ref, focus="rendered_controls", **kwargs):
        return json.loads(inspect_file(file, format="json", evidence_focus=focus, target_root=str(tmp_path), **kwargs))

    default = inspect(focus="")["rendered_controls"]
    scoped = inspect(line_start=6, line_end=6)["rendered_controls"]
    assert default["status"] == scoped["status"] == "available"
    assert scoped["runtime_behavior"] == "unverified"
    assert scoped["snapshot_id"] == json.loads((raw / "atlas_commit.json").read_bytes())["snapshot_id"]
    assert [(r["component"], r["caller_line"]) for r in scoped["routes"]] == [("Dialog", 6), ("Control", 6)]
    for row in scoped["routes"]:
        assert row["sites"] == routes[row["component"]]["sites"]
        assert row["target_ref"] == f"{caller['project']}::components.tsx"
    assert inspect(line_start=1)["rendered_controls"]["reason"] == "no_forwarded_prop_in_requested_lines"
    brief = inspect_file(ref, target_root=str(tmp_path), evidence_focus="rendered_controls", line_start=6)
    assert all(fragment in brief for fragment in ("components.tsx:4", "compact", "caller spread may override",
                                                  "child spread may override", "runtime_behavior: unverified"))
    receipt = lineage.load_lineage_receipt(raw, "react_ecosystem_analysis")
    primary_read = inspection.load_raw_artifact_primary_with_identity
    for stale, reason in [({}, "missing_lineage_receipt"), ({**receipt, "atlas_snapshot_id": "a" * 64}, "atlas_snapshot_id_mismatch"),
                          ({**receipt, "artifact_sha256": "b" * 64}, "artifact_content_hash_mismatch"),
                          ({**receipt, "atlas_sha256": "c" * 64}, "atlas_content_hash_mismatch")]:
        with monkeypatch.context() as guard:
            def read_with_stale_receipt(path):
                if path.name == "react_ecosystem_analysis_snapshot_lineage.json":
                    return (stale, "unused") if stale else None
                return primary_read(path)
            guard.setattr(inspection, "load_raw_artifact_primary_with_identity", read_with_stale_receipt)
            refused = inspect()["rendered_controls"]
            assert refused == {"status": "unavailable", "reason": reason, "routes": []}
    with monkeypatch.context() as guard:
        def unexpected_report_read(*args):
            pytest.fail("unrelated inspection read the control report")
        guard.setattr(inspection, "load_raw_artifact_primary_with_identity", unexpected_report_read)
        assert "rendered_controls" not in inspect(file=f"{caller['project']}::other.ts", focus="")
    (tmp_path / "caller.tsx").write_bytes((sources["caller.tsx"] + "\n// edited\n").encode())
    assert inspect()["rendered_controls"]["reason"] == "caller_source_binding_unavailable"
    md = _render_markdown(report)
    assert "Forwarded disabled attributes" in md and "caller spread may override" in md and "onClick=" in md

    atlas = json.loads((raw / "atlas.json").read_bytes())
    files = next(project["files"] for project in atlas.values() if "caller.tsx" in project["files"])
    for damage in ["missing", "ambiguous", "stale", "old"]:
        changed = deepcopy(files)
        if damage == "missing":
            del changed["other.ts"]
        elif damage == "ambiguous":
            changed["other.ts"]["mutation_feedback"]["pendingExports"]["names"].append("Pane")
        elif damage == "stale":
            changed["components.tsx"]["hash"] = "0" * 64
        else:
            del changed["components.tsx"]["mutation_feedback"]["controlProps"]
        route = next(r for r in project_rendered_controls(changed)["caller.tsx"] if r["component"] == "Dialog")
        assert route["status"] == "unverified" and "sites" not in route
