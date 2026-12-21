"""Direct CLI boundaries for the standalone target preflight and public doctor."""

import sys
import json
from pathlib import Path
from subprocess import CompletedProcess

import pytest

import codemaps
from tools import external_target_preflight
from tools.core import artifact_store


@pytest.mark.parametrize("form", ["positional", "option"])
def test_standalone_preflight_accepts_both_target_forms(monkeypatch, capsys, form):
    observed = []

    def fake_write(target_root, *, projects=None, trust_class=None):
        observed.append((target_root, projects, trust_class))
        return {"summary": {"status": "PASS"}}

    monkeypatch.setattr(external_target_preflight, "write_preflight", fake_write)
    args = ["C:/fixture/repository"] if form == "positional" else [
        "--target-root", "C:/fixture/repository"
    ]
    monkeypatch.setattr(sys, "argv", ["external_target_preflight.py", *args])

    assert external_target_preflight.main() == 0
    assert observed == [("C:/fixture/repository", None, "ordinary_unverified")]
    assert '"status": "PASS"' in capsys.readouterr().out


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--target-root"],
        ["C:/fixture/first", "--target-root", "C:/fixture/second"],
        ["--unknown", "C:/fixture/repository"],
    ],
)
def test_standalone_preflight_rejects_invalid_arity_before_target_work(
    monkeypatch, capsys, args
):
    observed = []
    monkeypatch.setattr(
        external_target_preflight,
        "write_preflight",
        lambda *a, **k: observed.append((a, k)),
    )
    monkeypatch.setattr(sys, "argv", ["external_target_preflight.py", *args])

    with pytest.raises(SystemExit) as exc:
        external_target_preflight.main()
    assert exc.value.code == 2
    assert observed == []
    assert "error:" in capsys.readouterr().err


def test_preflight_phases_preserve_result_and_stdout(tmp_path, monkeypatch, caplog, capsys):
    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.tsx").write_text("export const App = () => null;", encoding="utf-8")
    monkeypatch.setattr(external_target_preflight, "EXTERNAL_TARGETS_DIR", tmp_path / "out")
    monkeypatch.setattr(external_target_preflight, "_utc_now", lambda: "2026-01-01T00:00:00Z")
    monkeypatch.setenv("CODEMAPS_EXTERNAL_RUN_ID", "sage-run-phase-test")
    expected = external_target_preflight.build_preflight(target)
    caplog.set_level("INFO", logger="CodeMaps")
    result = external_target_preflight.write_preflight(target)
    assert result["meta"].pop("run_id").startswith("preflight-")
    result["meta"].pop("artifact_semantics")
    assert result == expected
    messages = [r.getMessage() for r in caplog.records if "engine=external_target_preflight" in r.getMessage()]
    phases = [msg.split("phase=", 1)[1].split()[0] for msg in messages if "state=PHASE " in msg]
    assert phases == ["load_policy", "resolve_project_scope", "workspace_manifest_discovery",
                      "package_ownership", "repository_inventory", "analysis_projection", "persist_receipt"]
    assert all("elapsed_seconds=" in msg and "run_id=sage-run-phase-test" in msg for msg in messages)
    assert "state=RECEIPT_WRITTEN" in messages[-1]
    assert "[ENGINE_PROGRESS]" not in capsys.readouterr().out


@pytest.mark.parametrize("status", ["PASS", "ATTENTION"])
def test_mcp_preflight_preserves_json_stdout_with_stderr_diagnostics(
    tmp_path, monkeypatch, capsys, status
):
    from tools.mcp import server

    capsys.readouterr()
    stdout = json.dumps({"status": status, "target": "örnek"}, ensure_ascii=False)
    diagnostic = "[PREFLIGHT_STARTUP] phase=engine_ready"

    def run(command, **_kwargs):
        assert Path(command[1]).name == "external_target_preflight.py"
        assert Path(command[2]) == tmp_path.resolve()
        return CompletedProcess(command, 0, stdout + "\n", diagnostic + "\n"), 0.1

    monkeypatch.setattr(server, "run_observed_subprocess", run)

    assert json.loads(server.external_target_preflight(str(tmp_path))) == json.loads(stdout)
    streams = capsys.readouterr()
    assert streams.out == ""
    assert streams.err == diagnostic + "\n"


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        '[{"status": "PASS"}]',
        '{"status": "FAIL", "status": "PASS"}',
        '{"status": "PASS"}\nunexpected output',
    ],
)
def test_mcp_preflight_rejects_non_object_or_ambiguous_stdout(tmp_path, monkeypatch, stdout):
    from tools.mcp import server

    monkeypatch.setattr(
        server, "run_observed_subprocess",
        lambda command, **_: (CompletedProcess(command, 0, stdout, ""), 0.1),
    )

    result = server.external_target_preflight(str(tmp_path))
    assert result.startswith("Script execution error:")
    assert not server._script_succeeded(result)


@pytest.mark.parametrize("returncode", [1, 124])
def test_mcp_preflight_preserves_failed_process_result(tmp_path, monkeypatch, returncode):
    from tools.mcp import server

    stdout = '{"status": "PASS"}'
    stderr = "Timed out after 180.0s" if returncode == 124 else "child failed"
    monkeypatch.setattr(
        server, "run_observed_subprocess",
        lambda command, **_: (CompletedProcess(command, returncode, stdout, stderr), 0.1),
    )

    result = server.external_target_preflight(str(tmp_path))
    assert result == f"Command failed ({returncode}):\n{stdout}\n{stderr}"
    assert not server._script_succeeded(result)


def test_external_index_script_retains_text_and_diagnostics(monkeypatch):
    from tools.mcp import server

    monkeypatch.setattr(
        server, "run_observed_subprocess",
        lambda command, **_: (CompletedProcess(command, 0, "index written\n", "index diagnostic\n"), 0.1),
    )

    result = server._run_python_script(server.TOOLS_DIR / "generate_external_target_index.py")
    assert result == "index written\nindex diagnostic"
    assert server._script_succeeded(result)


def test_standalone_preflight_help_does_not_start_target_work(monkeypatch, capsys):
    monkeypatch.setattr(
        external_target_preflight,
        "write_preflight",
        lambda *a, **k: pytest.fail("help must not scan a target"),
    )
    monkeypatch.setattr(sys, "argv", ["external_target_preflight.py", "--help"])

    with pytest.raises(SystemExit) as exc:
        external_target_preflight.main()
    assert exc.value.code == 0
    assert "--target-root" in capsys.readouterr().out


def test_doctor_target_root_redirects_before_storage_setup(monkeypatch, capsys):
    monkeypatch.setattr(
        artifact_store.STORE,
        "initialize_schema",
        lambda: pytest.fail("target-scoped doctor rejection must not initialize storage"),
    )
    monkeypatch.setattr(
        sys, "argv", ["sage.py", "doctor", "--target-root", "C:/fixture/repository"]
    )
    with pytest.raises(SystemExit) as exc:
        codemaps.main()
    assert exc.value.code == 2
    assert "external_target_preflight.py --target-root" in capsys.readouterr().err


def test_runbook_target_preflight_form_is_supported():
    runbook = (Path(__file__).resolve().parents[2] / "docs" / "FAILURE_MODE_RUNBOOK.md").read_text(
        encoding="utf-8"
    )
    assert "python tools/external_target_preflight.py --target-root <repo>" in runbook
    assert "doctor --target-root" in runbook
    assert "checks the SAGE installation, not the target repository" in runbook


def test_sibling_run_status_retains_target_scoped_argument():
    parser = codemaps.build_parser()
    args = parser.parse_args(
        ["run-status", "--run-id", "sage-run-fixture", "--target-root", "C:/fixture/repository"]
    )
    assert args.command == "run-status"
    assert args.target_root == "C:/fixture/repository"


@pytest.mark.parametrize("fields", [
    [], ["--project", "MAIN"], ["--target-root", "."],
    ["--target-root", ".", "--target-root", ".", "--project", "MAIN"],
    ["--target-root", ".", "--project", "MAIN", "--project", "SECOND"],
    ["--target-root", "", "--project", "MAIN"], ["--target-root", ".", "--project", " "],
])
def test_ts_references_requires_one_explicit_target_and_project(monkeypatch, fields):
    from tools.engines import react_frontier_intelligence as frontier
    monkeypatch.setattr(artifact_store.STORE, "initialize_schema", lambda: pytest.fail("unexpected storage setup"))
    monkeypatch.setattr(frontier, "local_typescript_reference_report", lambda *a, **kw: pytest.fail("unexpected collection"))
    monkeypatch.setattr(sys, "argv", ["sage.py", "ts-references", *fields])
    with pytest.raises(SystemExit) as exc:
        codemaps.main()
    assert exc.value.code == 2


def test_ts_references_missing_generation_returns_json(monkeypatch, tmp_path, capsys):
    from tools.engines import react_frontier_intelligence as frontier
    external_outputs = tmp_path / "external_targets"
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", external_outputs)
    monkeypatch.setattr(frontier, "run_observed_subprocess", lambda *a, **kw: pytest.fail("unexpected collection"))
    monkeypatch.setattr(sys, "argv", ["sage.py", "ts-references", "--target-root", str(tmp_path), "--project", "MAIN"])
    with pytest.raises(SystemExit) as exc:
        codemaps.main()
    assert exc.value.code == 1 and not external_outputs.exists()
    assert json.loads(capsys.readouterr().out) == {"status": "UNAVAILABLE", "reason": "current_pointer_unavailable", "targets": []}


def test_ts_references_malformed_pointer_refuses_before_atlas_read(monkeypatch, tmp_path, capsys):
    from tools.core.external_target_generation import external_target_output_slug
    from tools.engines import react_frontier_intelligence as frontier
    parent = tmp_path / "outputs"
    namespace = parent / external_target_output_slug(str(tmp_path.resolve()))
    namespace.mkdir(parents=True)
    (namespace / "current.json").write_text('{"meta":null}', encoding="utf-8")
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", parent)
    monkeypatch.setattr(frontier, "load_atlas_data_with_identity", lambda *_: pytest.fail("unexpected Atlas read"))
    monkeypatch.setattr(sys, "argv", ["sage.py", "ts-references", "--target-root", str(tmp_path), "--project", "MAIN"])
    with pytest.raises(SystemExit) as exc:
        codemaps.main()
    assert exc.value.code == 1 and json.loads(capsys.readouterr().out)["reason"] == "current_pointer_kind_invalid"


@pytest.mark.parametrize("case,reason", [
    ("valid", None), ("wrong_key", "project_outside_configured_scope"),
    ("outside", "project_root_outside_target_or_missing"),
    ("other_target", "current_generation_target_mismatch"),
    ("changed_primary", "current_generation_atlas_mismatch"),
    ("stale_commit", "atlas_commit_unavailable_or_stale"),
])
def test_product_reference_report_current_generation(tmp_path, monkeypatch, capsys, case, reason):
    import hashlib
    import sage
    from tools.engines import react_frontier_intelligence as frontier
    from tools.core.atlas_typescript_inputs import capture_auxiliary_inputs
    from tools.core.artifact_store import ArtifactStore
    from tools.core.atlas_integrity import build_atlas_commit
    from tools.core.external_target_generation import (
        begin_external_target_generation, external_target_output_slug, finalize_external_target_generation,
    )
    project = "Client,UI"
    target = tmp_path / "repo"
    app = target / "packages" / "client"
    (app / "other").mkdir(parents=True)
    (app / "other/tsconfig.json").write_text("{}", encoding="utf-8")
    (app / "tsconfig.json").write_text(json.dumps({
        "files": ["a.ts"], "extends": "./other/tsconfig.json", "compilerOptions": {"noLib": True, "types": []},
        "references": [{"path": "./other"}, {"path": "./missing"}],
    }), encoding="utf-8")
    source = b"export const a = 1;"
    (app / "a.ts").write_bytes(source)
    atlas = {project: {"project": {"root": str(app)}, "files": {"a.ts": {"hash": hashlib.sha256(source).hexdigest()}},
                       "typescript_auxiliary_inputs": capture_auxiliary_inputs(app, [
                           (str(app / name), Path(name).name, name) for name in ("tsconfig.json", "other/tsconfig.json")])}}
    if case == "outside":
        atlas[project]["project"]["root"] = str(tmp_path)
    generation_parent = tmp_path / "outputs"
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", generation_parent)
    parent = generation_parent / external_target_output_slug(str(target.resolve()))
    run_id = "sage-run-references"
    generation = begin_external_target_generation(parent, run_id, tmp_path if case == "other_target" else target)
    raw = generation / ".raw"
    raw.mkdir()
    store = ArtifactStore(raw_dir=raw)
    store.use_sqlite = True
    store.initialize_schema()
    store.save_raw("atlas", atlas)
    commit = build_atlas_commit({"foreign": {}} if case == "stale_commit" else atlas)
    store.save_raw("atlas_commit", commit)
    (raw / "pipeline_run_receipt.json").write_text(json.dumps({"status": "PASS", "run_id": run_id}), encoding="utf-8")
    finalized = finalize_external_target_generation(parent, run_id, exit_code=0, require_audit=False, require_preflight=False)
    assert finalized["state"] == "VALIDATED"
    if case == "changed_primary":
        store.save_raw("atlas", {"foreign": {}})
    # A conflicting default/legacy Atlas and an inherited run selection must not be used.
    monkeypatch.setattr(frontier, "load_atlas_data", lambda: pytest.fail("embedded Atlas read"))
    monkeypatch.setenv("CODEMAPS_EXTERNAL_RUN_ID", "sage-run-foreign")
    sentinel = raw / "ts_diagnostics.json"
    sentinel.write_bytes(b"existing report")
    pointer = (parent / "current.json").read_bytes()
    calls = []
    invoke = frontier.run_observed_subprocess

    def counted(cmd, **kwargs):
        assert reason is None
        config = json.loads(Path(cmd[cmd.index("--config") + 1]).read_text(encoding="utf-8"))
        assert Path(config["workspace_root"]) == target and config["variations"] == {project: "packages/client"}
        calls.append(cmd)
        return invoke(cmd, **kwargs)

    monkeypatch.setattr(frontier, "run_observed_subprocess", counted)
    key = project.lower() if case == "wrong_key" else project
    monkeypatch.setattr(sys, "argv", ["sage.py", "ts-references", "--target-root", str(target), "--project", key])
    capsys.readouterr()
    with pytest.raises(SystemExit) as exit_status:
        sage.main()
    report = json.loads(capsys.readouterr().out)
    assert (parent / "current.json").read_bytes() == pointer and sentinel.read_bytes() == b"existing report"
    if reason:
        assert not calls and exit_status.value.code == 1
        assert report == {"status": "UNAVAILABLE", "reason": reason, "targets": []}
    else:
        assert len(calls) == 1 and exit_status.value.code == 0
        assert report["status"] == "OBSERVED" and report["authority"] == "observation_only" and report["project"] == project
        assert [r["content"] for r in report["targets"]] == ["matches", "unknown"]


@pytest.fixture(scope="module")
def current_atlas_generation(tmp_path_factory):
    return _build_current_atlas_generation(tmp_path_factory.mktemp("generation-selection"))


def _build_current_atlas_generation(base, handoffs=None, *, run_id="sage-run-text-selection",
                                    app_text="\ufeffalpha\U0001f680\r\n", outputs=None, diagnostic=None):
    """One real published analysis generation, with intentionally ambiguous basenames."""
    import hashlib
    from tools.core.artifact_store import ArtifactStore
    from tools.core.external_target_generation import (
        begin_external_target_generation, external_target_output_slug, finalize_external_target_generation,
    )
    from tools.core.source_snapshot_integrity import atlas_text_identity_metadata, observe_atlas_text, prepare_atlas_text_read

    target = (base / "repo").resolve()
    outputs = outputs if outputs is not None else base / "outputs"
    parent = outputs / external_target_output_slug(str(target))
    generation = begin_external_target_generation(parent, run_id, target)
    raw = generation / ".raw"
    raw.mkdir()
    if diagnostic is not None:
        handoffs, finish = diagnostic(generation, target)
    atlas = {}
    for project in ("WEB", "ADMIN"):
        project_root = target / "packages" / project.lower()
        project_root.mkdir(parents=True, exist_ok=True)
        rows = {}
        for key, text in (("src/App.tsx", app_text), ("src/empty.ts", "")):
            data = text.encode("utf-8")
            legacy = hashlib.md5(data).hexdigest() if key.endswith("tsx") else hashlib.sha256(data).hexdigest()
            entry = {"content": text, "_first_read_text": observe_atlas_text(text, prepare_atlas_text_read(32))}
            workspace = f"packages/{project.lower()}/{key}"
            rows[key] = {"project_key": project, "atlas_rel_path": key, "workspace_rel": workspace,
                         "repo_relative_path": workspace, "target_ref": f"{project}::{workspace}",
                         "hash": legacy, "canonical_file_path": True,
                         "source_text_identity": atlas_text_identity_metadata(entry, legacy)}
        atlas[project] = {"project": {"root": str(project_root)}, "files": rows}
    store = ArtifactStore(raw_dir=raw)
    store.use_sqlite = True
    store.initialize_schema()
    if handoffs is None:
        store.save_raw("atlas", atlas)
    else:
        from tools.core.analysis_snapshot_lineage import (
            begin_atlas_parent_handoff, complete_atlas_parent_handoff, finish_atlas_parent_handoff,
        )
        from tools.core.atlas_integrity import build_atlas_commit

        tokens = [(receiver, begin_atlas_parent_handoff(receiver, raw_dir=raw)) for receiver in handoffs.values()]
        commit = build_atlas_commit(atlas)
        profile = (store.save_raw("atlas", atlas) if diagnostic is not None else
                   store._save_payload_to_state_table("atlas", atlas))
        for receiver, token in tokens:
            complete_atlas_parent_handoff(receiver, token, atlas=atlas, atlas_commit=commit, persist_profile=profile)
            finish_atlas_parent_handoff(receiver, token)
            assert receiver.observation.available, receiver.observation.reason
    (raw / "pipeline_run_receipt.json").write_text(json.dumps({"status": "PASS", "run_id": run_id}), encoding="utf-8")
    observation = finish() if diagnostic is not None else None
    finalized = finalize_external_target_generation(parent, run_id, exit_code=0, require_audit=False,
                                                     require_preflight=False, typescript_diagnostic=observation)
    assert finalized["state"] == "VALIDATED"
    return target, outputs, parent, generation



@pytest.fixture(scope="module")
def producer_generation(tmp_path_factory):
    from tools.core.analysis_snapshot_lineage import AtlasParentHandoff
    keys = [("WEB", "src/App.tsx"), ("ADMIN", "src/App.tsx"), ("WEB", "src/empty.ts")]
    handoffs = {key: AtlasParentHandoff(*key, max_parent_bytes=128 * 1024) for key in keys}
    target, outputs, parent, _ = _build_current_atlas_generation(tmp_path_factory.mktemp("producer-selection"), handoffs)
    return target, outputs, parent, handoffs



@pytest.fixture(scope="module")
def location_generation(tmp_path_factory):
    """One native compiler invocation; all location refusals reuse its retained records."""
    from tools.core.analysis_snapshot_lineage import AtlasParentHandoff
    from tools.core.json_io import load_json_object_strict
    from tools.core.source_snapshot_integrity import snapshot_hash_algorithms
    from tools.core.typescript_source_binding import hold_semantic_input_context
    from tools.engines import react_frontier_intelligence as frontier

    base = tmp_path_factory.mktemp("diagnostic-location")
    key = "src/App.tsx"
    text = '// fixture\r\n"\U0001f600"; const wrong: number = "x";\r\n'
    handoffs = {(p, key): AtlasParentHandoff(p, key, max_parent_bytes=128 * 1024) for p in ("WEB", "ADMIN")}
    target, outputs, namespace, _ = _build_current_atlas_generation(base, handoffs, app_text=text)
    root = target / "packages" / "web"
    (root / "src").mkdir()
    (root / key).write_bytes(text.encode("utf-8"))
    (root / "tsconfig.json").write_text(json.dumps({"files": [key], "compilerOptions": {"noLib": True, "types": []}}),
                                        encoding="utf-8")
    config = base / "request.json"
    config.write_text(json.dumps({"workspace_root": target.as_posix(), "variations": {"WEB": "packages/web"}}), encoding="utf-8")
    run = "recorded-location-fixture"
    inventory = frontier.capture_compiler_library_inputs(frontier.CODE_MAPS_DIR, run)
    assert inventory["status"] == "captured", inventory.get("reason")
    pointer = json.loads((namespace / "current.json").read_bytes())
    writer = handoffs[("WEB", key)]
    parent = writer.observation
    owner = hold_semantic_input_context(
        atlas_commit={"state": "complete", "snapshot_id": parent.snapshot_id, "atlas_sha256": parent.atlas_sha256},
        collector_run_id=run, projects=["WEB"], compiler_inputs=inventory, file_generation=(pointer, writer),
        policy_inputs={"lineage": load_json_object_strict(frontier.CONFIG_DIR / "analysis_snapshot_lineage_contract.json"),
                       "algorithms": snapshot_hash_algorithms()})
    payload = frontier._run_ts_collector(run, config, base / "result.json", projects=["WEB"], semantic=True)
    assert payload.get("collector_status") == "OK", payload.get("status")
    data = payload["projects"]["WEB"]
    matches = [i for i, row in enumerate(data["diagnostics"]) if row["code"] == "TS2322" and row["file"] == key]
    assert len(matches) == 1, data.get("summary")
    return target, outputs, handoffs, owner, payload, matches[0]


@pytest.mark.parametrize("case,expected", [
    ("native", "RECORDED_DIAGNOSTIC_LOCATION"), ("legacy", "diagnostic_locations_not_recorded"),
    ("line", "diagnostic_coordinate_mismatch"), ("column", "diagnostic_coordinate_mismatch"),
    ("code", "diagnostic_coordinate_mismatch"), ("offset", "diagnostic_coordinate_mismatch"),
    ("fileless", "diagnostic_file_unbound"), ("index", "diagnostic_not_emitted"),
    ("boolean", "diagnostic_index_invalid"), ("slot", "diagnostic_manifest_index_invalid"),
    ("missing_row", "diagnostic_inventory_invalid"), ("foreign_project", "compiler_text_not_matched"),
    ("stale_run", "compiler_text_not_matched"), ("text_differs", "compiler_text_not_matched"),
])
def test_current_diagnostic_location(location_generation, monkeypatch, case, expected):
    from copy import deepcopy
    from tools.engines import react_frontier_intelligence as frontier

    target, outputs, handoffs, owner, original, index = location_generation
    payload = deepcopy(original)
    data = payload["projects"]["WEB"]
    key, project = "src/App.tsx", "WEB"
    row = data["diagnostics"][index]
    proof = data["program_diagnostic_locations"]["rows"][index]
    if case == "legacy":
        del data["program_diagnostic_locations"]
    elif case in ("line", "column"):
        row["line" if case == "line" else "character"] += 1
    elif case == "code":
        row["code"] = "TS2323"
    elif case == "offset":
        proof["start_utf16"] -= 1
    elif case == "fileless":
        index = next(i for i, r in enumerate(data["diagnostics"]) if not r["file"])
    elif case == "index":
        index = len(data["diagnostics"])
    elif case == "boolean":
        index = False
    elif case == "slot":
        proof["manifest_index"] = -1
    elif case == "missing_row":
        data["program_diagnostic_locations"]["rows"].pop()
    elif case == "foreign_project":
        project = "ADMIN"
    elif case == "stale_run":
        payload["meta"]["collector_run_id"] = "earlier-call"
    elif case == "text_differs":
        changed = "d" * 64
        next(r for r in data["checked_source_manifest"]["files"] if r["file"] == key)["sha256"] = changed
        for r in data["semantic_context"]["observations"]:
            if r["stage"] == "compiler" and r["operation"] == "readFile" and r["path"].endswith("/" + key):
                r["value"]["text_sha256"] = changed
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    monkeypatch.setattr(frontier, "_run_ts_collector", lambda *a, **kw: pytest.fail("compiler replay"))
    result = frontier.current_target_atlas_text_identity(target, project, key, producer_handoff=handoffs[(project, key)],
                                                          compiler_context=owner, compiler_payload=payload, diagnostic_index=index)
    assert result["status"] == "OBSERVED"
    if case == "native":
        assert result["diagnostic_location"] == {"status": expected, "diagnostic_index": index, "code": "TS2322",
                                                 "line": 2, "column_utf16": 13, "start_utf16": 24}, result
    else:
        assert result["diagnostic_location"] == {"status": "UNAVAILABLE", "reason": expected}, result


def test_diagnostic_location_requires_same_source_object():
    import subprocess
    from tools.engines import react_frontier_intelligence as frontier

    script = """
const assert = require('node:assert/strict');
const {programDiagnosticLocations} = require('./tools/core/typescript_diagnostic_payload.cjs');
const file = {fileName:'same.ts', text:'abc'}, other = {...file};
const row = {file:'same.ts', code:'TS1000', line:1, character:1};
const checked = {file:'same.ts', sha256:'a'.repeat(64)};
function observe(diag, manifest) {
    return programDiagnosticLocations([diag], [row], manifest, manifest.map(() => checked), 'call', 'WEB').rows[0];
}
assert.ok(observe({file, start:0}, [file]));
assert.equal(observe({file:other, start:0}, [file]), null);
assert.equal(observe({file, start:0}, [file, file]), null);
for (const start of [undefined, -1, 4, 0.5]) assert.equal(observe({file, start}, [file]), null);
assert.equal(observe({start:0}, [file]), null);
"""
    subprocess.run(["node", "-e", script], cwd=frontier.CODE_MAPS_DIR, check=True,
                   timeout=frontier.TS_DIAGNOSTICS_TIMEOUT_SECONDS, capture_output=True)


def _recorded_file_example(generation, project, key, compiler_text):
    """Keep the caller-owned invocation separate from the simulated child output."""
    import hashlib
    from tools.core.config import CONFIG_DIR
    from tools.core.json_io import load_json_object_strict
    from tools.core.source_snapshot_integrity import snapshot_hash_algorithms
    from tools.core.typescript_source_binding import hold_semantic_input_context

    target, _, namespace, handoffs = generation
    handoff = handoffs[(project, key)]
    parent = handoff.observation
    root = target / "packages" / project.lower()
    run = "controlled-compiler-call"
    inventory = {"version": "v1", "status": "captured", "authority": "producer_preinvocation_installation_capture",
                 "collector_run_id": run, "compiler_version": "example", "library_root": "/sdk/lib",
                 "installed_module": "/sdk/lib/typescript.js", "installed_module_sha256": "1" * 64,
                 "inventory_sha256": "2" * 64}
    owner = hold_semantic_input_context(
        atlas_commit={"state": "complete", "snapshot_id": parent.snapshot_id, "atlas_sha256": parent.atlas_sha256},
        collector_run_id=run, projects=[project], compiler_inputs=inventory,
        file_generation=(json.loads((namespace / "current.json").read_text(encoding="utf-8")), handoff),
        policy_inputs={"lineage": load_json_object_strict(CONFIG_DIR / "analysis_snapshot_lineage_contract.json"),
                       "algorithms": snapshot_hash_algorithms()})
    sha = hashlib.sha256(compiler_text.encode("utf-8")).hexdigest()
    context = {"version": "v1", "authority": "observation_only", "workspace_root": target.as_posix(),
               "project_root": root.as_posix(), "current_directory": root.as_posix(),
               "observations_complete": True, "omitted_observations": 0, "observed_calls": 1,
               "observation_limit": 16, "use_case_sensitive_file_names": False,
               "path_basis": "normalized_absolute_host_paths",
               "hash_basis": "sha256_utf8_host_text_and_canonical_json_observations",
               "compiler": {"version": inventory["compiler_version"], "library_root": inventory["library_root"],
                            "installed_module": inventory["installed_module"], "installed_module_sha256": inventory["installed_module_sha256"],
                            "module_hash_basis": "installed_entry_bytes_read_before_analysis"},
               "observations": [{"stage": "compiler", "operation": "readFile", "path": (root / key).as_posix(),
                                 "allowed": True, "access_status": "present", "input_scope": "workspace",
                                 "value": {"text_sha256": sha}}]}
    manifest = {"version": "v1", "scope": "semantic_context_not_snapshot_bound", "hash_basis": "sha256_utf8_source_text",
                "files": [{"file": key, "sha256": sha}], "program_project_source_files": [key],
                "source_files_total": 1, "omitted_files": 0, "program_project_source_files_total": 1}
    payload = {"collector_status": "OK", "collector_exit_code": 0,
               "meta": {"kind": "ts_diagnostics", "version": "v1", "collector_run_id": run, "compiler_version": "example",
                        "execution_scope": {"requested_projects": [project], "analyzed_projects": [project],
                                            "unavailable_requested_projects": []}},
               "projects": {project: {"project": project, "project_root": root.as_posix(), "mode": "semantic",
                                      "status": "OK", "semantic_context": context, "checked_source_manifest": manifest}}}
    return handoff, owner, payload


@pytest.mark.parametrize("project,key,text,status", [
    ("WEB", "src/App.tsx", "\ufeffalpha\U0001f680\r\n", "RECORDED_TEXT_MATCH"),
    ("ADMIN", "src/App.tsx", "\ufeffalpha\U0001f680\r\n", "RECORDED_TEXT_MATCH"),
    ("WEB", "src/empty.ts", "", "RECORDED_TEXT_MATCH"),
    ("WEB", "src/App.tsx", "alpha\U0001f680\n", "RECORDED_TEXT_DIFFERS"),
], ids=["web", "admin", "empty", "different"])
def test_recorded_compiler_file_text(producer_generation, monkeypatch, project, key, text, status):
    import hashlib
    from tools.core import atlas_io
    from tools.engines import react_frontier_intelligence as frontier

    target, outputs, _, _ = producer_generation
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    handoff, owner, payload = _recorded_file_example(producer_generation, project, key, text)
    # Other files may be omitted while this exact Program member is visible.
    manifest = payload["projects"][project]["checked_source_manifest"]
    manifest.update(source_files_total=2, omitted_files=1)
    calls = []
    reader = atlas_io.load_atlas_file_context_with_identity

    def selected(*args, **kwargs):
        calls.append("row")
        return reader(*args, **kwargs)

    monkeypatch.setattr(atlas_io, "load_atlas_file_context_with_identity", selected)
    for name in ("_run_ts_collector", "load_atlas_data_with_identity", "run_observed_subprocess"):
        monkeypatch.setattr(frontier, name, lambda *a, **kw: pytest.fail("unexpected acquisition"))
    result = frontier.current_target_atlas_text_identity(target, project, key, producer_handoff=handoff,
                                                          compiler_context=owner, compiler_payload=payload)
    assert calls == ["row"] and result["status"] == "OBSERVED"
    assert result["producer_relation"]["status"] == "PRODUCER_FILE_CORRESPONDENCE"
    assert result["compiler_relation"] == {"status": status, "compiler_text_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "collector_run_sha256": hashlib.sha256(b"controlled-compiler-call").hexdigest()}


@pytest.mark.parametrize("case,reason", [
    ("plain_context", "compiler_owner_unavailable"), ("absent_parent", "producer_file_unavailable"),
    ("foreign_owner", "compiler_parent_or_project_mismatch"), ("other_run", "compiler_invocation_mismatch"),
    ("failed", "collector_unsuccessful"), ("project", "compiler_project_scope_mismatch"),
    ("workspace", "compiler_root_mismatch"), ("root", "compiler_root_mismatch"),
    ("syntax", "semantic_context_unavailable"), ("sdk", "compiler_installation_mismatch"),
    ("member_missing", "program_member_not_observed"), ("root_only", "program_member_not_observed"),
    ("duplicate", "program_row_ambiguous_or_invalid"), ("alias", "program_row_ambiguous_or_invalid"),
    ("digest", "program_sha256_unavailable"), ("counts", "program_manifest_counts_invalid"),
    ("host_absent", "host_read_not_observed"), ("host_conflict", "host_read_inconsistent"),
    ("host_alias", "host_path_ambiguous_or_invalid"), ("host_denied", "host_read_inconsistent"),
    ("omitted", "host_observations_incomplete"), ("oversize", "compiler_record_limit_or_type"),
])
def test_recorded_compiler_file_refusals(producer_generation, monkeypatch, case, reason):
    from tools.engines import react_frontier_intelligence as frontier

    target, outputs, _, _ = producer_generation
    project, key = "WEB", "src/App.tsx"
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    handoff, owner, payload = _recorded_file_example(producer_generation, project, key, "example")
    data = payload["projects"][project]
    manifest, context = data["checked_source_manifest"], data["semantic_context"]
    reads = context["observations"]
    if case == "plain_context":
        owner = payload["meta"]
    elif case == "absent_parent":
        handoff = None
    elif case == "foreign_owner":
        _, owner, _ = _recorded_file_example(producer_generation, "ADMIN", key, "example")
    elif case == "other_run":
        payload["meta"]["collector_run_id"] = "unrelated"
    elif case == "failed":
        payload["collector_exit_code"] = 1
    elif case == "project":
        payload["meta"]["execution_scope"]["analyzed_projects"] = ["ADMIN"]
    elif case == "workspace":
        context["workspace_root"] = context["project_root"]
    elif case == "root":
        data["project_root"] = context["workspace_root"]
    elif case == "syntax":
        data["mode"] = "syntax"
    elif case == "sdk":
        context["compiler"]["installed_module_sha256"] = "a" * 64
    elif case in ("member_missing", "root_only"):
        manifest.update(program_project_source_files=[], program_project_source_files_total=0)
        if case == "root_only":
            manifest["selected_root_files"] = [key]
    elif case in ("duplicate", "alias"):
        manifest["files"].append(dict(manifest["files"][0], file=key if case == "duplicate" else key.upper()))
        manifest["source_files_total"] += 1
    elif case == "digest":
        manifest["files"][0] = {"file": key, "md5": "d" * 32}
    elif case == "counts":
        manifest["omitted_files"] = True
    elif case == "host_absent":
        reads.clear()
        context["observed_calls"] = 0
    elif case == "host_conflict":
        reads.append(dict(reads[0], value={"text_sha256": "f" * 64}))
        context["observed_calls"] += 1
    elif case == "host_alias":
        reads[0]["path"] = reads[0]["path"].replace("/src/", "/other/../src/")
    elif case == "host_denied":
        reads[0]["allowed"] = False
    elif case == "omitted":
        context["observations_complete"] = False
    elif case == "oversize":
        context["observations"] = reads * (context["observation_limit"] + 1)
    result = frontier.current_target_atlas_text_identity(target, project, key, producer_handoff=handoff,
                                                          compiler_context=owner, compiler_payload=payload)
    assert result["status"] == "OBSERVED"
    assert result["compiler_relation"] == {"status": "UNAVAILABLE", "reason": reason}



def test_recorded_compiler_file_rejects_equal_parent_from_previous_generation(tmp_path, monkeypatch):
    from tools.core.analysis_snapshot_lineage import AtlasParentHandoff
    from tools.engines import react_frontier_intelligence as frontier

    key = ("WEB", "src/App.tsx")

    def generation(run_id):
        handoffs = {key: AtlasParentHandoff(*key, max_parent_bytes=128 * 1024)}
        target, outputs, namespace, _ = _build_current_atlas_generation(tmp_path, handoffs, run_id=run_id)
        return target, outputs, namespace, handoffs

    first = generation("sage-run-generation-one")
    _, owner, payload = _recorded_file_example(first, *key, "old text")
    target, outputs, _, second = generation("sage-run-generation-two")
    assert first[3][key].observation.snapshot_id == second[key].observation.snapshot_id
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    result = frontier.current_target_atlas_text_identity(target, *key, producer_handoff=second[key],
                                                          compiler_context=owner, compiler_payload=payload)
    assert result["producer_relation"]["status"] == "PRODUCER_FILE_CORRESPONDENCE"
    assert result["compiler_relation"] == {"status": "UNAVAILABLE", "reason": "compiler_generation_mismatch"}


@pytest.mark.parametrize("key", [("WEB", "src/App.tsx"), ("ADMIN", "src/App.tsx"), ("WEB", "src/empty.ts")])
def test_current_atlas_producer_matches_once(producer_generation, monkeypatch, key):
    from tools.core import atlas_io
    from tools.engines import react_frontier_intelligence as frontier

    target, outputs, _, handoffs = producer_generation
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    handoff = handoffs[key]
    reader = atlas_io.load_atlas_file_context_with_identity
    decode = atlas_io.loads_json_strict
    calls = []

    def selected(*args, **kwargs):
        calls.append("read")
        context = reader(*args, **kwargs)
        assert context is not handoff.observation.context
        return context

    def parsed(wire):
        if wire == handoff.observation.context.metadata_json:
            calls.append("metadata")
        return decode(wire)

    monkeypatch.setattr(atlas_io, "load_atlas_file_context_with_identity", selected)
    monkeypatch.setattr(atlas_io, "loads_json_strict", parsed)
    result = frontier.current_target_atlas_text_identity(target, *key, producer_handoff=handoff)
    assert "compiler_relation" not in result
    assert result["status"] == "OBSERVED" and calls == ["read", "metadata", "metadata"]
    assert result["producer_relation"] == {"status": "PRODUCER_FILE_CORRESPONDENCE",
                                          "snapshot_id": handoff.observation.snapshot_id}


@pytest.mark.parametrize("case,reason", [
    ("none", "producer_not_provided"), ("pending", "producer_observation_unavailable"),
    ("projection", "producer_handoff_required"), ("observation", "producer_handoff_required"),
    ("other_project", "selection_mismatch"), ("other_file", "selection_mismatch"),
    ("alias", "independent_producer_context_required"), ("size", "producer_snapshot_mismatch"),
    ("limit", "context_joint_budget_exceeded"), ("auxiliary", "producer_auxiliary_budget_unknown"),
    ("metadata", "metadata_mismatch"),
])
def test_current_atlas_producer_refusals(producer_generation, monkeypatch, case, reason):
    from dataclasses import replace
    from tools.core import atlas_io
    from tools.core.analysis_snapshot_lineage import AtlasParentHandoff
    from tools.engines import react_frontier_intelligence as frontier

    target, outputs, _, handoffs = producer_generation
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    key = ("WEB", "src/App.tsx")
    handoff = handoffs[key]
    obs = handoff.observation
    ctx = obs.context
    if case == "none":
        handoff = None
    elif case == "pending":
        handoff = AtlasParentHandoff(*key, max_parent_bytes=128 * 1024)
    elif case == "projection":
        handoff = {"snapshot_id": obs.snapshot_id, "identity": ctx.identity}
    elif case == "observation":
        handoff = obs
    elif case == "other_project":
        handoff = handoffs[("ADMIN", key[1])]
    elif case == "other_file":
        handoff = handoffs[("WEB", "src/empty.ts")]
    elif case == "alias":
        monkeypatch.setattr(atlas_io, "load_atlas_file_context_with_identity", lambda *a, **kw: ctx)
    else:
        if case == "size":
            obs = replace(obs, persisted_payload_bytes=obs.persisted_payload_bytes + 1)
        elif case == "limit":
            obs = replace(obs, context=replace(ctx, limit_bytes=ctx.logical_charge_bytes))
        elif case == "auxiliary":
            obs = replace(obs, auxiliary_inventory_json="{}", auxiliary_logical_charge_bytes=None)
        elif case == "metadata":
            body = json.loads(ctx.metadata_json)
            body["file_metadata"]["hash"] = "0" * len(body["file_metadata"]["hash"])
            wire = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
            obs = replace(obs, context=replace(ctx, metadata_json=wire))
        monkeypatch.setattr(handoff, "_observation", obs)
    result = frontier.current_target_atlas_text_identity(target, *key, producer_handoff=handoff)
    assert result["status"] == "OBSERVED"
    assert result["producer_relation"] == {"status": "UNAVAILABLE", "reason": reason}


def test_current_atlas_producer_rejects_relocated_store(producer_generation, monkeypatch, tmp_path):
    import shutil
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.engines import react_frontier_intelligence as frontier

    target, _, parent, handoffs = producer_generation
    shutil.copytree(native_filesystem_path(parent), native_filesystem_path(tmp_path / parent.name))
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", tmp_path)
    key = ("WEB", "src/App.tsx")
    result = frontier.current_target_atlas_text_identity(target, *key, producer_handoff=handoffs[key])
    assert result["status"] == "OBSERVED"
    assert result["producer_relation"] == {"status": "UNAVAILABLE", "reason": "store_scope_mismatch"}


def test_current_atlas_producer_requires_current_file(producer_generation, monkeypatch):
    from tools.engines import react_frontier_intelligence as frontier

    target, outputs, _, handoffs = producer_generation
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    result = frontier.current_target_atlas_text_identity(target, "WEB", "src/missing.ts",
                                                          producer_handoff=handoffs[("WEB", "src/App.tsx")])
    assert result["status"] == "UNAVAILABLE" and "producer_relation" not in result


@pytest.mark.parametrize("project,key,text", [("WEB", "src/App.tsx", "\ufeffalpha\U0001f680\r\n"),
                                               ("ADMIN", "src/App.tsx", "\ufeffalpha\U0001f680\r\n"),
                                               ("WEB", "src/empty.ts", "")], ids=["web", "admin", "empty"])
def test_current_atlas_text_selects_one_stored_row(current_atlas_generation, monkeypatch, project, key, text):
    import builtins
    import hashlib
    import io
    from tools.core import atlas_io
    from tools.engines import react_frontier_intelligence as frontier

    target, outputs, parent, generation = current_atlas_generation
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    resolver = frontier.resolve_current_external_target_generation
    reader = atlas_io.load_atlas_file_context_with_identity
    pointer = (parent / "current.json").read_bytes()
    called = []

    def resolve(namespace, **kwargs):
        assert namespace == parent and kwargs["expected_target_root"] == target
        called.append("resolve")
        return resolver(namespace, **kwargs)

    def selected(raw, p, f, **kwargs):
        assert (raw, p, f) == (generation / ".raw", project, key) and kwargs["sqlite_only"]
        called.append("selected")
        return reader(raw, p, f, **kwargs)

    source = target / "packages" / project.lower() / key
    def guard_open(original):
        def checked(file, *args, **kwargs):
            if isinstance(file, (str, Path)) and Path(file) == source:
                pytest.fail("source reopened")
            return original(file, *args, **kwargs)
        return checked

    monkeypatch.setattr(builtins, "open", guard_open(builtins.open))
    monkeypatch.setattr(io, "open", guard_open(io.open))
    monkeypatch.setattr(frontier, "resolve_current_external_target_generation", resolve)
    monkeypatch.setattr(atlas_io, "load_atlas_file_context_with_identity", selected)
    for name in ("run_observed_subprocess", "load_atlas_data", "load_atlas_data_with_identity"):
        monkeypatch.setattr(frontier, name, lambda *a, **kw: pytest.fail("unexpected full read or collector"))
    result = frontier.current_target_atlas_text_identity(target, project, key)
    assert result["status"] == "OBSERVED", result
    assert "producer_relation" not in result
    assert called == ["resolve", "selected"]
    assert (result["project"], result["atlas_rel_path"]) == (project, key)
    assert result["run_id"] == generation.name and result["generation_manifest_sha256"] == json.loads(pointer)["generation_manifest_sha256"]
    assert result["primary_identity"] == "sqlite:" + json.loads(pointer)["sqlite"]["atlas_payload_sha256"]
    assert len(result["primary_store_scope_sha256"]) == 64
    role = result["source_text_identity"]
    assert (role["sha256"], role["utf8_bytes"]) == (hashlib.sha256(text.encode()).hexdigest(), len(text.encode()))
    assert role["raw_disk_identity"] == "not_observed" and (parent / "current.json").read_bytes() == pointer


@pytest.mark.parametrize("key", ["../x.ts", "x/./a.ts", "/x.ts", "C:/x.ts", "a//b.ts", "a\\b.ts", "a.d.ts", "WEB::x.ts"])
def test_current_atlas_text_rejects_file_before_resolving(tmp_path, monkeypatch, key):
    from tools.engines import react_frontier_intelligence as frontier
    monkeypatch.setattr(frontier, "resolve_current_external_target_generation", lambda *a, **kw: pytest.fail("lookup"))
    assert frontier.current_target_atlas_text_identity(tmp_path, "WEB", key)["reason"] == "ordinary_file_key_required"


@pytest.mark.parametrize("damage,reason", [
    ("display_path", "selected_primary_unavailable"), ("project_case", "selected_primary_unavailable"),
    ("filtered", "project_outside_configured_scope"), ("wrong_store", "generation_store_mismatch"),
    ("stale_digest", "generation_atlas_mismatch"), ("wrong_project", "file_coordinates_mismatch"),
    ("degraded_path", "file_coordinates_mismatch"), ("workspace", "file_coordinates_mismatch"),
    ("outside_root", "file_coordinates_mismatch"), ("budget", "context_budget_exceeded"),
    ("unknown_cost", "context_budget_unknown"), ("legacy", "first_read_unavailable"),
    ("old_sha", "atlas_hash_mismatch"), ("bad_role", "first_read_invalid"), ("extra", "first_read_invalid"),
    ("bool_size", "first_read_invalid"), ("empty_mismatch", "first_read_invalid"),
    ("bad_digest", "first_read_invalid"), ("unavailable", "first_read_unavailable")])
def test_current_atlas_text_refuses_inconsistent_selection(current_atlas_generation, monkeypatch, damage, reason):
    from dataclasses import replace
    from tools.core import atlas_io, runtime_project_scope
    from tools.engines import react_frontier_intelligence as frontier

    target, outputs, _, _ = current_atlas_generation
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    if damage == "filtered":
        monkeypatch.setattr(runtime_project_scope, "_RUNTIME_PROJECT_FILTER", ["ADMIN"])
    reader = atlas_io.load_atlas_file_context_with_identity

    def selected(*args, **kwargs):
        ctx = reader(*args, **kwargs)
        if not ctx.primary_verified:
            return ctx
        if damage == "stale_digest":
            return replace(ctx, identity="sqlite:" + "f" * 64)
        if damage == "budget":
            return replace(ctx, limit_bytes=ctx.logical_charge_bytes)
        if damage == "unknown_cost":
            return replace(ctx, handoff_phase_bytes=None)
        body = json.loads(ctx.metadata_json)
        row = body["file_metadata"]
        role = row["source_text_identity"]
        if damage == "wrong_store": body["primary_store_scope_sha256"] = "0" * 64
        elif damage == "wrong_project": row["project_key"] = "ADMIN"
        elif damage == "degraded_path": row["canonical_file_path"] = False
        elif damage == "workspace": row["workspace_rel"] = "src/App.tsx"
        elif damage == "outside_root": body["project_metadata"]["root"] = str(target.parent)
        elif damage == "legacy": del row["source_text_identity"]
        elif damage == "old_sha": row["hash"] = "0" * 64
        elif damage == "bad_role": role["role"] = "raw"
        elif damage == "extra": role["text"] = "retained?"
        elif damage == "bool_size": role["utf8_bytes"] = True
        elif damage == "empty_mismatch": role["utf8_bytes"] = 0
        elif damage == "bad_digest": role["sha256"] = "z" * 64
        elif damage == "unavailable": row["source_text_identity"] = {"status": "unavailable"}
        wire = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        return replace(ctx, metadata_json=wire, handoff_phase_bytes=max(5 * len(wire.encode()), ctx.handoff_phase_bytes))

    monkeypatch.setattr(atlas_io, "load_atlas_file_context_with_identity", selected)
    key = "packages/web/src/App.tsx" if damage == "display_path" else "src/App.tsx"
    project = "web" if damage == "project_case" else "WEB"
    assert frontier.current_target_atlas_text_identity(target, project, key) == {"status": "UNAVAILABLE", "reason": reason}


@pytest.mark.parametrize("mode, long_layout", [
    pytest.param("legacy", False, id="legacy"),
    pytest.param("wrong_target", False, id="wrong_target"),
    pytest.param("pointer_changed", False, id="pointer_changed"),
    pytest.param("wrong_target", True, id="wrong_target-long"),
    pytest.param("pointer_changed", True, id="pointer_changed-long"),
])
def test_current_atlas_text_pins_validated_generation(
    current_atlas_generation, tmp_path, monkeypatch, mode, long_layout,
):
    import shutil
    from tools.core.external_target_generation import external_target_output_slug
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.engines import react_frontier_intelligence as frontier
    target, _, parent, generation = current_atlas_generation
    requested = tmp_path if mode == "wrong_target" else target
    outputs = tmp_path / "outputs"
    if long_layout:
        # Exercise long child paths even when the runner uses a short temporary root.
        outputs = outputs.joinpath(*(["x" * 96] * 3))
    namespace = outputs / external_target_output_slug(str(requested))
    if mode == "legacy":
        Path(native_filesystem_path(namespace)).mkdir(parents=True)
    else:
        shutil.copytree(native_filesystem_path(parent), native_filesystem_path(namespace))
        if long_layout:
            receipt = namespace / generation.relative_to(parent) / ".raw" / "pipeline_run_receipt.json"
            assert len(str(receipt)) > 260
            assert Path(native_filesystem_path(receipt)).is_file()
    monkeypatch.setattr(frontier, "EXTERNAL_TARGETS_DIR", outputs)
    original = frontier.resolve_current_external_target_generation
    def pin(*args, **kwargs):
        selected = original(*args, **kwargs)
        if mode == "pointer_changed":
            Path(native_filesystem_path(namespace / "current.json")).write_text("{}", encoding="utf-8")
        return selected
    monkeypatch.setattr(frontier, "resolve_current_external_target_generation", pin)
    result = frontier.current_target_atlas_text_identity(requested, "WEB", "src/App.tsx")
    if mode == "pointer_changed":
        assert result["status"] == "OBSERVED" and result["run_id"] == generation.name
    else:
        assert result["reason"] == ("current_generation_target_mismatch" if mode == "wrong_target" else "current_pointer_unavailable")


@pytest.mark.parametrize("selection", ["src/App.tsx", "WEB::../App.ts", "WEB::types.d.ts", "WEB::src/App.js"])
def test_recorded_diagnostic_cli_rejects_invalid_selection(selection, monkeypatch, tmp_path):
    from types import SimpleNamespace
    monkeypatch.setattr(codemaps, "_begin_external_target_generation", lambda *_: pytest.fail("started generation"))
    args = SimpleNamespace(typescript_diagnostic=selection, target_root=str(tmp_path), projects=None)
    assert codemaps.cmd_run(args) == 2


def _recorded_alias_receipt(tmp_path):
    import json,hashlib
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    raw=tmp_path/".raw";path=raw/"runs/preflight-0123456789abcdef.json"
    target=tmp_path/"target"
    keys=("topology_mode discovered_topology analysis_projection selection_mode selected_projects selected_project_roles "
        "project_candidates project_candidate_roles project_candidate_relationship_roles project_candidate_role_authority "
        "project_candidate_system_kinds project_candidate_selection_evidence relationship_operation_projects coverage_only_projects "
        "excluded_projects excluded_project_reasons project_ownership_exclusions file_ownership_contract relationship_role_contract "
        "system_kind_contract analysis_coverage_contract comparative_analysis_enabled ontology_contract topology_authority_id scope_authority").split()
    scope={k:None for k in keys};scope["requested_project_filter"]=["APP","LIB"]
    payload={"meta":{"kind":"external_target_preflight","run_id":"preflight-0123456789abcdef"},
        "target":{"root":str(target)},"summary":{"status":"PASS","analysis_scope":scope,"target_policy":{},
        "runtime_observation":{"bundler":"unit","plugins":[],"architecture":{},"path_aliases":{},
            "observed_path_aliases":{"aliases":[],"evidence_files":[],"scoped_alias_maps":[]}},
        "target_observation_identity":{"status":"complete","algorithm":"unit","fingerprint":"old"}}}
    data=json.dumps(payload).encode();sha=hashlib.sha256(data).hexdigest()
    Path(native_filesystem_path(path.parent)).mkdir(parents=True)
    Path(native_filesystem_path(path)).write_bytes(data)
    context={"root":target.resolve().as_posix(),"input_identity":"a"*64,"scope_admission":{"authority":{
        "provenance_kind":"external_target_preflight_receipt","provenance_run_id":payload["meta"]["run_id"],
        "provenance_identity":sha,"effective_projects":{"APP":"apps/app","LIB":"packages/lib"}}}}
    return raw,path,context,payload,data

@pytest.mark.parametrize("damage",["none","hash","missing","byte_limit","malformed_alias","wrong_target","freshness_preserved"])
def test_recorded_workspace_alias_receipt(tmp_path,monkeypatch,damage):
    import json,hashlib
    from tools.core import config
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    raw,path,ctx,payload,data=_recorded_alias_receipt(tmp_path)
    if damage=="hash":ctx["scope_admission"]["authority"]["provenance_identity"]="b"*64
    if damage=="missing":Path(native_filesystem_path(path)).unlink()
    if damage=="malformed_alias":
        payload["summary"]["runtime_observation"]["observed_path_aliases"]["scoped_alias_maps"]=[{"scope_root":".."}]
    if damage=="wrong_target":payload["target"]["root"]=str(tmp_path/"foreign")
    if damage in {"malformed_alias","wrong_target"}:
        data=json.dumps(payload).encode();Path(native_filesystem_path(path)).write_bytes(data)
        ctx["scope_admission"]["authority"]["provenance_identity"]=hashlib.sha256(data).hexdigest()
    if damage=="freshness_preserved":
        from tools.core import target_inventory
        monkeypatch.setattr(target_inventory,"target_observation_identity",lambda *a,**k:{"status":"complete","algorithm":"unit","fingerprint":"changed"})
        env={"CODEMAPS_TARGET_PREFLIGHT_RECEIPT":str(path),
            "CODEMAPS_TARGET_PREFLIGHT_RECEIPT_SHA256":hashlib.sha256(data).hexdigest(),
            "CODEMAPS_TARGET_PROJECTS":"APP,LIB"}
        with pytest.raises(RuntimeError,match="stale"):
            config.load_external_target_preflight_receipt(Path(ctx["root"]),source_env=env,require_freshness=True)
    elif damage=="none":
        from tools.core import target_inventory
        monkeypatch.setattr(target_inventory,"target_observation_identity",lambda *a,**k:(_ for _ in ()).throw(AssertionError("target discovery")))
        guard=config.load_recorded_workspace_alias_guard(raw,ctx,max_bytes=len(data),work_budget=50000)
        assert guard["preflight_sha256"]==hashlib.sha256(data).hexdigest()
        assert guard["scopes"]==[] and guard["input_bytes"]==len(data)
    else:
        with pytest.raises((ValueError,RuntimeError,OSError)):
            config.load_recorded_workspace_alias_guard(raw,ctx,max_bytes=1 if damage=="byte_limit" else len(data),work_budget=50000)
