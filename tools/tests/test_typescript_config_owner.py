import hashlib
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest

from tools.core import atlas_typescript_inputs as auxiliary
from tools.core import typescript_config_owner as owner


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    for name in ("src", "other"):
        (root / name).mkdir()
    (root / "tsconfig.json").write_text('{"include":["src"]}', encoding="utf-8")
    return root


def capture(root, projects=None):
    return owner.capture_config_owner_candidates(
        root, projects or {"MAIN": root / "src"}, capture_id="capture-test",
    )


def test_workspace_config_is_read_once_for_two_project_candidates(workspace, monkeypatch):
    raw = b'\xef\xbb\xbf{\r\n// retained privately\r\n"include":["src"],"references":[{"path":"node"}]}'
    config = workspace / "tsconfig.json"
    config.write_bytes(raw)
    opened = []
    original = Path.open

    def track(path, *args, **kwargs):
        if path == config:
            opened.append(path)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", track)
    result = capture(workspace, {"MAIN": workspace / "src", "OTHER": workspace / "other"})
    assert opened == [config]
    assert result["status"] == "captured_candidates" and result["membership_authority"] is False
    assert result["config_inputs"]["bytes_read"] == len(raw)
    assert result["config_inputs"]["project_root"] == workspace.as_posix()
    assert result["config_inputs"]["negative_resolution_authority"] is False
    for name, row in result["projects"].items():
        assert row["source_project_id"] == name
        assert row["status"] == "candidate" and row["selection_basis"] == "workspace_candidate"
        assert row["config_workspace_relative_path"] == "tsconfig.json"
        assert row["config_owner_root"] == workspace.as_posix()
        assert row["raw_sha256"] == hashlib.sha256(raw).hexdigest()
        assert row["host_text_sha256"] == hashlib.sha256(raw.decode("utf-8-sig").encode()).hexdigest()
        assert [p["status"] for p in row["candidate_lookup_observations"]] == ["missing", "present"]
        assert row["config_declarations"]["declared_reference_count"] == 1
        assert row["config_declarations"]["membership_status"] == "unverified"
        assert "retained privately" not in json.dumps(result)
    assert result["capture_identity"] == owner.payload_sha256(
        {key: value for key, value in result.items() if key != "capture_identity"}
    )


def test_local_priority_and_same_root_deduplication(workspace):
    local = workspace / "src" / "tsconfig.json"
    local.write_text("{}", encoding="utf-8")
    (workspace / "tsconfig.json").write_text("broken root config", encoding="utf-8")
    result = capture(workspace)
    row = result["projects"]["MAIN"]
    assert row["selection_basis"] == "project_local" and row["status"] == "candidate"
    assert row["config_workspace_relative_path"] == "src/tsconfig.json"
    assert len(row["candidate_lookup_observations"]) == 1
    assert set(result["config_inputs"]["files"]) == {"src/tsconfig.json"}
    (workspace / "tsconfig.json").write_text("{}", encoding="utf-8")
    same = capture(workspace, {"MAIN": workspace})["projects"]["MAIN"]
    assert same["status"] == "candidate" and same["selection_basis"] == "project_local"
    assert len(same["candidate_lookup_observations"]) == 1


@pytest.mark.parametrize("fault", ["denied", "directory", "invalid_json", "invalid_unicode", "missing"])
def test_failed_local_lookup_or_read_never_silently_uses_root(workspace, monkeypatch, fault):
    local = workspace / "src" / "tsconfig.json"
    if fault == "directory":
        local.mkdir()
    elif fault == "invalid_json":
        local.write_text("[1]", encoding="utf-8")
    elif fault == "invalid_unicode":
        local.write_bytes(b"\xff\xfe")
    elif fault == "missing":
        (workspace / "tsconfig.json").unlink()
    else:
        original = Path.lstat

        def denied(path, *args, **kwargs):
            if path == local:
                raise PermissionError("test denial")
            return original(path, *args, **kwargs)

        monkeypatch.setattr(Path, "lstat", denied)
    result = capture(workspace)
    row = result["projects"]["MAIN"]
    assert row["status"] == "unavailable" and row["unresolved_reasons"]
    assert not result["config_inputs"]["files"].get("tsconfig.json")


@pytest.mark.parametrize("location", ["inside", "outside"])
def test_project_directory_alias_cannot_acquire_config_authority(workspace, tmp_path, location):
    target = workspace / "other" if location == "inside" else tmp_path / "outside"
    target.mkdir(exist_ok=True)
    (target / "tsconfig.json").write_text("{}", encoding="utf-8")
    alias = workspace / "alias"
    if os.name == "nt":
        from _winapi import CreateJunction
        CreateJunction(str(target), str(alias))
    else:
        alias.symlink_to(target, target_is_directory=True)
    row = capture(workspace, {"MAIN": alias})["projects"]["MAIN"]
    assert row["status"] == "unavailable"
    assert row["candidate_lookup_observations"] == []


@pytest.mark.parametrize("fault", ["filename", "version", "missing", "scope", "membership"])
def test_invalid_selection_policy_refuses_before_capture(workspace, monkeypatch, fault):
    policy = deepcopy(owner.load_json_object_strict_cached(owner.POLICY_PATH))
    settings = policy["artifacts"]["ts_diagnostics"]
    if fault == "filename":
        settings["root_config_filename"] = "../tsconfig.json"
    elif fault == "missing":
        settings.pop("configuration_owner_candidate")
    else:
        key, value = {"version": ("version", "future"), "scope": ("scope", "all_files"),
                      "membership": ("membership_authority", True)}[fault]
        settings["configuration_owner_candidate"][key] = value
    monkeypatch.setattr(owner, "load_json_object_strict_cached", lambda *a, **k: policy)
    monkeypatch.setattr(owner, "capture_auxiliary_inputs", lambda *a, **k: pytest.fail("unexpected read"))
    with pytest.raises(ValueError, match="configuration_owner_policy_unavailable"):
        capture(workspace)


@pytest.mark.parametrize("fault", ["local_created", "selected_changed"])
def test_changed_selection_during_capture_is_unavailable(workspace, monkeypatch, fault):
    original = owner.capture_auxiliary_inputs

    def changed(*args, **kwargs):
        observed = original(*args, **kwargs)
        path = workspace / "src/tsconfig.json" if fault == "local_created" else workspace / "tsconfig.json"
        path.write_text('{"include":["other"]}', encoding="utf-8")
        return observed

    monkeypatch.setattr(owner, "capture_auxiliary_inputs", changed)
    row = capture(workspace)["projects"]["MAIN"]
    assert row["status"] == "unavailable"
    assert row["unresolved_reasons"] == ["config_selection_changed_during_capture"]


def test_shared_capture_keeps_existing_byte_budget(workspace, monkeypatch):
    limits = dict(auxiliary.auxiliary_input_policy(), max_total_bytes=3, max_file_bytes=4)
    for name in ("src", "other"):
        (workspace / name / "tsconfig.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(auxiliary, "auxiliary_input_policy", lambda: limits)
    monkeypatch.setattr(owner, "auxiliary_input_policy", lambda: limits)
    result = capture(workspace, {"MAIN": workspace / "src", "OTHER": workspace / "other"})
    assert result["status"] == "partial" and result["config_inputs"]["status"] == "partial"
    assert sum(row["status"] == "candidate" for row in result["projects"].values()) == 1
    assert any(row["status"] == "byte_budget_exceeded" for row in result["config_inputs"]["files"].values())


def test_source_outside_workspace_and_invalid_request(workspace, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    row = capture(workspace, {"OTHER": outside})["projects"]["OTHER"]
    assert row["status"] == "unavailable" and row["candidate_lookup_observations"] == []
    with pytest.raises(ValueError, match="configuration_owner_request_invalid"):
        owner.capture_config_owner_candidates(workspace, {}, capture_id="id")
    with pytest.raises(ValueError, match="configuration_owner_request_invalid"):
        owner.capture_config_owner_candidates(workspace, {"MAIN": workspace}, capture_id="")


def test_policy_change_during_capture_refuses_result(workspace, monkeypatch):
    initial = owner._candidate_policy()
    changed = (*initial[:2], "different-policy")
    calls = iter([initial, changed])
    monkeypatch.setattr(owner, "_candidate_policy", lambda: next(calls))
    with pytest.raises(ValueError, match="configuration_owner_policy_changed_during_capture"):
        capture(workspace)


@pytest.mark.parametrize("location", ["inside", "outside"])
def test_selected_config_resolution_cannot_escape_or_alias(workspace, tmp_path, monkeypatch, location):
    local = workspace / "src/tsconfig.json"
    local.write_text("{}", encoding="utf-8")
    resolved = workspace / "other/tsconfig.json" if location == "inside" else tmp_path / "outside.json"
    resolved.write_text("{}", encoding="utf-8")
    original_resolve = Path.resolve
    original_open = Path.open

    def redirect(path, *args, **kwargs):
        return resolved if path == local else original_resolve(path, *args, **kwargs)

    def never_read_target(path, *args, **kwargs):
        if path in (local, resolved):
            pytest.fail("unavailable config must not be read")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", redirect)
    monkeypatch.setattr(Path, "open", never_read_target)
    row = capture(workspace)["projects"]["MAIN"]
    assert row["status"] == "unavailable"
    expected = "config_lookup_noncanonical_path" if location == "inside" else "config_lookup_outside_workspace"
    assert row["unresolved_reasons"] == [expected]


from tools.tests.test_atlas_cache_input_identity import atlas_run


def config_atlas(workspace, roots):
    from tools.core.atlas_typescript_inputs import capture_auxiliary_inputs

    contexts = owner.project_config_owner_contexts(workspace, roots, capture_id="source-set")
    result = {}
    for key, root in roots.items():
        path = root / "main.ts"
        path.write_text("export const value = 1;", encoding="utf-8")
        result[key] = {
            "project": {"root": str(root)}, "files": {"main.ts": {
                "hash": hashlib.sha256(path.read_bytes()).hexdigest(),
            }},
            "typescript_auxiliary_inputs": capture_auxiliary_inputs(root, []),
            "typescript_config_owner": contexts[key],
        }
    return result


def test_normal_atlas_generation_attaches_owner_context(atlas_run):
    from tools.core import artifact_store
    from tools.core.atlas_integrity import build_atlas_commit

    root, baseline, calls, run = atlas_run
    before = run()
    context = before["MAIN"]["typescript_config_owner"]
    assert owner.config_owner_input_identity(context, "MAIN", root)
    assert context["candidate"]["raw_sha256"] == before["MAIN"]["typescript_auxiliary_inputs"]["files"]["tsconfig.json"]["raw_sha256"]
    assert artifact_store.STORE.load_raw("atlas", {})["MAIN"]["typescript_config_owner"] == context
    commit = build_atlas_commit(before)
    original_sources = {name: row["hash"] for name, row in before["MAIN"]["files"].items()}
    (root / "tsconfig.json").write_text('{"compilerOptions":{"strict":false}}', encoding="utf-8")
    after = run()
    assert {name: row["hash"] for name, row in after["MAIN"]["files"].items()} == original_sources
    assert build_atlas_commit(after)["snapshot_id"] != commit["snapshot_id"]


def test_external_config_changes_snapshot_without_changing_sources(workspace):
    from tools.core.atlas_integrity import build_atlas_commit, source_fingerprint

    roots = {"MAIN": workspace / "src", "OTHER": workspace / "other"}
    atlas = config_atlas(workspace, roots)
    before = build_atlas_commit(atlas)
    sources = source_fingerprint(atlas)
    (workspace / "tsconfig.json").write_text('{"include":["other"]}', encoding="utf-8")
    contexts = owner.project_config_owner_contexts(workspace, roots, capture_id="same-source-set")
    for key in atlas:
        atlas[key]["typescript_config_owner"] = contexts[key]
    assert source_fingerprint(atlas) == sources
    assert build_atlas_commit(atlas)["snapshot_id"] != before["snapshot_id"]


@pytest.mark.parametrize("change", ["edit", "delete", "local_created"])
def test_cache_rejects_external_owner_or_selection_change(workspace, monkeypatch, change):
    from tools.core import cache_manager
    monkeypatch.setattr(cache_manager, "ROOT", workspace)
    monkeypatch.setattr(cache_manager, "resolve_projects", lambda *a, **k: {"MAIN": workspace / "src"})
    roots = {"MAIN": workspace / "src"}
    atlas = config_atlas(workspace, roots)
    before = cache_manager.get_project_source_fingerprints(roots, expected_atlas=atlas)
    assert before["MAIN"]
    if change == "delete":
        (workspace / "tsconfig.json").unlink()
    else:
        path = workspace / "src/tsconfig.json" if change == "local_created" else workspace / "tsconfig.json"
        path.write_text('{"include":["other"]}', encoding="utf-8")
    assert cache_manager.get_project_source_fingerprints(roots, expected_atlas=atlas)["MAIN"] == ""


def test_cache_reads_shared_workspace_config_once(workspace, monkeypatch):
    from tools.core import cache_manager
    import builtins

    roots = {"MAIN": workspace / "src", "OTHER": workspace / "other"}
    atlas = config_atlas(workspace, roots)
    monkeypatch.setattr(cache_manager, "ROOT", workspace)
    monkeypatch.setattr(cache_manager, "resolve_projects", lambda *a, **k: roots)
    original = builtins.open
    reads = []

    def track(path, *args, **kwargs):
        if Path(path) == workspace / "tsconfig.json":
            reads.append(path)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", track)
    result = cache_manager.get_project_source_fingerprints(roots, expected_atlas=atlas)
    assert all(result.values()) and len(reads) == 1


def test_capture_ids_do_not_force_cache_invalidation(workspace):
    roots = {"MAIN": workspace / "src"}
    first = owner.project_config_owner_contexts(workspace, roots, capture_id="first")["MAIN"]
    second = owner.project_config_owner_contexts(workspace, roots, capture_id="second")["MAIN"]
    assert first["capture_id"] != second["capture_id"]
    assert owner.config_owner_input_identity(first, "MAIN", roots["MAIN"]) == owner.config_owner_input_identity(second, "MAIN", roots["MAIN"])


def test_surgical_and_legacy_contexts_remain_explicit(workspace, monkeypatch):
    from tools.core import cache_manager

    roots = {"MAIN": workspace / "src"}
    atlas = config_atlas(workspace, roots)
    monkeypatch.setattr(cache_manager, "ROOT", workspace)
    monkeypatch.setattr(cache_manager, "resolve_projects", lambda *a, **k: roots)
    unavailable = owner.project_config_owner_contexts(
        workspace, roots, capture_id="surgical", surgical_projects={"MAIN"},
    )["MAIN"]
    assert unavailable["status"] == "unavailable_surgical_scan"
    atlas["MAIN"]["typescript_config_owner"] = unavailable
    assert cache_manager.get_project_source_fingerprints(roots, expected_atlas=atlas)["MAIN"] == ""
    atlas["MAIN"].pop("typescript_config_owner")
    assert cache_manager.get_project_source_fingerprints(roots, expected_atlas=atlas)["MAIN"]


def test_missing_config_context_cannot_inject_an_arbitrary_dependency(workspace, monkeypatch):
    (workspace / "tsconfig.json").unlink()
    context = owner.project_config_owner_contexts(
        workspace, {"MAIN": workspace / "src"}, capture_id="absent",
    )["MAIN"]
    assert owner.config_owner_input_identity(context, "MAIN", workspace / "src")
    context["candidate"]["config_workspace_relative_path"] = "../outside.json"
    assert not owner.config_owner_input_identity(context, "MAIN", workspace / "src")
    assert not owner.config_owner_matches_live(
        context, "MAIN", workspace / "src", workspace, lambda path: pytest.fail("must not read"),
    )


def test_configuration_context_survives_partitioned_sqlite(workspace, tmp_path):
    from tools.tests.test_atlas_materialization_profile import _sqlite_store

    atlas = config_atlas(workspace, {"MAIN": workspace / "src"})
    context = atlas["MAIN"]["typescript_config_owner"]
    from jsonschema import Draft202012Validator
    spec = json.loads((owner.POLICY_PATH.parent / "schemas/atlas.schema.json").read_text(encoding="utf-8-sig"))
    Draft202012Validator({"$defs": spec["$defs"], "$ref": "#/$defs/typescript_config_owner_context"}).validate(context)
    store = _sqlite_store(tmp_path / "store", inline_limit=64, part_size=32)
    store._save_payload_to_state_table("atlas", atlas)
    assert store.load_raw("atlas", {}) == atlas


def test_normal_surgical_atlas_does_not_inherit_config_context(atlas_run):
    from tools.engines import generate_atlas as generator

    root, baseline, calls, run = atlas_run
    run()
    after, _, _ = generator.generate_atlas(stale_projects=["MAIN"], surgical_files=["MAIN::a.ts"])
    assert after["MAIN"]["typescript_config_owner"]["status"] == "unavailable_surgical_scan"
    assert not owner.config_owner_input_identity(after["MAIN"]["typescript_config_owner"], "MAIN", root)


def test_normal_atlas_exposes_config_change_between_acquisitions(atlas_run, monkeypatch):
    from tools.engines import generate_atlas as generator

    root, baseline, calls, run = atlas_run
    original = generator.project_config_owner_contexts

    def changed(*args, **kwargs):
        (root / "tsconfig.json").write_text('{"compilerOptions":{"strict":false}}', encoding="utf-8")
        return original(*args, **kwargs)

    monkeypatch.setattr(generator, "project_config_owner_contexts", changed)
    after = run()
    assert after["MAIN"]["typescript_config_owner"]["status"] == "unavailable_auxiliary_mismatch"


def run_owned_collector(workspace, tmp_path, *, semantic=False, atlas=None, inputs=None):
    from tools.engines import react_frontier_intelligence as frontier
    from uuid import uuid4

    atlas = atlas if atlas is not None else config_atlas(workspace, {"MAIN": workspace / "src"})
    runtime = tmp_path / "owned-runtime.json"
    runtime.write_text(json.dumps({"workspace_root": str(workspace), "variations": {"MAIN": "src"}}), encoding="utf-8")
    inputs = owner.collector_config_owner_inputs(atlas) if inputs is None else inputs
    result = frontier._run_ts_collector(
        str(uuid4()), runtime, tmp_path / "owned-diagnostics.json", projects=["MAIN"],
        semantic=semantic, config_owner_inputs=inputs,
    )
    return result, atlas


@pytest.mark.parametrize("semantic", [False, True])
def test_collector_uses_config_base_without_moving_source_root(workspace, tmp_path, semantic):
    from tools.core.typescript_source_binding import checked_source_errors, semantic_config_root_read_errors

    result, atlas = run_owned_collector(workspace, tmp_path, semantic=semantic)
    assert result["collector_status"] == "OK"
    data = result["projects"]["MAIN"]
    assert data["status"] in {"OK", "OK_SYNTAX_ONLY"}
    assert data["project_root"] == (workspace / "src").as_posix()
    assert data["config_parse_base"] == workspace.as_posix()
    assert data["tsconfig"] == "tsconfig.json"
    assert data["config_owner_binding"]["status"] == "matched"
    assert data["config_root_membership"]["source_project_roots"] == 1
    assert data["config_root_membership"]["outside_source_project_roots"] == 0
    assert data["config_root_membership"]["selected_roots"] == 1
    assert any(row["file"] == "main.ts" for row in data["checked_source_manifest"]["files"])
    if semantic:
        assert semantic_config_root_read_errors(data, atlas["MAIN"]) == []
        assert checked_source_errors(result, atlas)  # Existing semantic-profile authority stays bounded.
    else:
        assert checked_source_errors(result, atlas) == []


@pytest.mark.parametrize("fault", ["edited", "local_created", "unavailable", "wrong_root", "wrong_hash"])
def test_collector_refuses_owner_changes_before_source_read(workspace, tmp_path, fault):
    atlas = config_atlas(workspace, {"MAIN": workspace / "src"})
    inputs = owner.collector_config_owner_inputs(atlas)
    if fault == "edited":
        (workspace / "tsconfig.json").write_text('{"include":["other"]}', encoding="utf-8")
    elif fault == "local_created":
        (workspace / "src/tsconfig.json").write_text("{}", encoding="utf-8")
    elif fault == "unavailable":
        inputs["MAIN"] = {"status": "unavailable"}
    elif fault == "wrong_root":
        inputs["MAIN"]["project_root"] = workspace.as_posix()
    else:
        inputs["MAIN"]["raw_sha256"] = "0" * 64
    result, _ = run_owned_collector(workspace, tmp_path, atlas=atlas, inputs=inputs)
    data = result["projects"]["MAIN"]
    assert data["status"] == "CONFIG_OWNER_UNAVAILABLE"
    assert data["diagnostics"] == [] and "checked_source_manifest" not in data


def test_collector_keeps_extra_configured_roots_outside_main(workspace, tmp_path):
    from tools.core.typescript_source_binding import checked_source_errors

    (workspace / "other/extra.ts").write_text("export const extra = 1;", encoding="utf-8")
    (workspace / "tsconfig.json").write_text('{"include":["src","other"]}', encoding="utf-8")
    result, atlas = run_owned_collector(workspace, tmp_path)
    data = result["projects"]["MAIN"]
    assert data["config_root_membership"]["outside_source_project_roots"] == 1
    assert [row["file"] for row in data["checked_source_manifest"]["files"]] == ["main.ts"]
    assert data["checked_source_manifest"]["complete"] is False
    assert checked_source_errors(result, atlas)


@pytest.mark.parametrize("fault", ["hash", "root", "run_id", "missing"])
def test_syntax_owner_binding_refuses_forged_or_unavailable_proof(workspace, tmp_path, fault):
    from tools.core.typescript_source_binding import checked_source_errors

    result, atlas = run_owned_collector(workspace, tmp_path)
    assert checked_source_errors(result, atlas) == []
    data = result["projects"]["MAIN"]
    if fault == "missing":
        data.pop("config_owner_binding")
    elif fault == "root":
        data["config_owner_binding"]["config_owner_root"] = (workspace / "src").as_posix()
    elif fault == "run_id":
        data["config_owner_binding"]["collector_run_id"] = "another-run"
    else:
        data["config_owner_binding"]["host_text_sha256"] = "0" * 64
    assert any("configuration_owner_read_unbound" in code for code in checked_source_errors(result, atlas))


def normal_collector_runtime(workspace, tmp_path, monkeypatch):
    from tools.engines import react_frontier_intelligence as frontier

    # Deliberately retain an installation-relative disk config. The compiled
    # external runtime is the authority for this invocation, as in sage.py run.
    runtime = tmp_path / "runtime-normal.json"
    runtime.write_text(json.dumps({"workspace_root": "..", "variations": {"MAIN": "src"}}), encoding="utf-8")
    monkeypatch.setattr(frontier, "CONFIG_FILE", runtime)
    monkeypatch.setattr(frontier, "ROOT", workspace)
    monkeypatch.setattr(frontier, "DYNAMIC_CONFIG", {
        "workspace_root": str(workspace), "variations": {"MAIN": "src", "OTHER": "other"},
        "_target_root_override": {"enabled": True, "source": "CODEMAPS_TARGET_ROOT", "target_root": str(workspace)},
    })
    monkeypatch.setattr(frontier, "TS_DIAGNOSTICS_PATH", tmp_path / "normal-diagnostics.json")
    return frontier, runtime


def test_normal_collector_entry_uses_active_atlas_context(workspace, tmp_path, monkeypatch):
    from tools.core.typescript_source_binding import checked_source_errors

    atlas = config_atlas(workspace, {"MAIN": workspace / "src", "OTHER": workspace / "other"})
    frontier, runtime = normal_collector_runtime(workspace, tmp_path, monkeypatch)
    disk_before = runtime.read_bytes()
    original = frontier.run_observed_subprocess
    paths = []

    def observe(command, **kwargs):
        paths.extend(Path(command[command.index(flag) + 1]) for flag in ("--config", "--configOwners"))
        assert all(path.is_file() for path in paths)
        return original(command, **kwargs)

    monkeypatch.setattr(frontier, "run_observed_subprocess", observe)
    result = frontier._collect_ts_diagnostics(projects=["MAIN"], atlas=atlas)
    assert set(result["projects"]) == {"MAIN"}
    data = result["projects"]["MAIN"]
    assert data["status"] == "OK_SYNTAX_ONLY"
    assert data["project_root"] == (workspace / "src").as_posix()
    assert data["config_parse_base"] == workspace.as_posix()
    assert data["config_owner_binding"]["status"] == "matched"
    assert [row["file"] for row in data["checked_source_manifest"]["files"]] == ["main.ts"]
    assert checked_source_errors(result, {"MAIN": atlas["MAIN"]}) == []
    assert runtime.read_bytes() == disk_before
    assert paths and all(not path.exists() and not path.parent.exists() for path in paths)


def test_owner_manifest_from_another_invocation_is_rejected(workspace, tmp_path, monkeypatch):
    from tools.engines import react_frontier_intelligence as frontier

    original = frontier.run_observed_subprocess

    def stale(command, **kwargs):
        path = Path(command[command.index("--configOwners") + 1])
        request = json.loads(path.read_text(encoding="utf-8"))
        request["collector_run_id"] = "previous-invocation"
        path.write_text(json.dumps(request), encoding="utf-8")
        return original(command, **kwargs)

    monkeypatch.setattr(frontier, "run_observed_subprocess", stale)
    result, _ = run_owned_collector(workspace, tmp_path)
    assert result["projects"]["MAIN"]["status"] == "CONFIG_OWNER_UNAVAILABLE"


def test_config_root_bom_and_reference_remain_separate(workspace, tmp_path):
    from tools.core.typescript_source_binding import checked_source_errors, semantic_config_root_read_errors

    (workspace / "tsconfig.json").write_bytes(
        b'\xef\xbb\xbf{"include":["src"],"references":[{"path":"./tsconfig.node.json"}]}'
    )
    (workspace / "tsconfig.node.json").write_text('{"include":["vite.config.ts"]}', encoding="utf-8")
    (workspace / "vite.config.ts").write_text("export {};", encoding="utf-8")
    result, atlas = run_owned_collector(workspace, tmp_path, semantic=True)
    data = result["projects"]["MAIN"]
    assert semantic_config_root_read_errors(data, atlas["MAIN"]) == []
    assert data["semantic_context"]["project_references"] == 1
    assert data["checked_source_manifest"]["selected_root_files"] == ["main.ts"]
    assert any("semantic_project_references_unloaded" in code for code in checked_source_errors(result, atlas))


def test_owned_collector_keeps_existing_root_limit(workspace, tmp_path):
    from tools.core.typescript_source_binding import checked_source_errors

    for index in range(261):
        (workspace / "src" / f"part{index}.ts").write_text("export {};", encoding="utf-8")
    result, atlas = run_owned_collector(workspace, tmp_path)
    data = result["projects"]["MAIN"]
    assert data["config_root_membership"]["source_project_roots"] == 262
    assert data["config_root_membership"]["selected_roots"] == 260
    assert data["config_root_membership"]["selected_roots_truncated"] is True
    assert data["checked_source_manifest"]["complete"] is False
    assert checked_source_errors(result, atlas)


def test_config_growth_after_capture_is_bounded(workspace, tmp_path):
    atlas = config_atlas(workspace, {"MAIN": workspace / "src"})
    limit = auxiliary.auxiliary_input_policy()["max_file_bytes"]
    (workspace / "tsconfig.json").write_bytes(b" " * (limit + 1))
    result, _ = run_owned_collector(workspace, tmp_path, atlas=atlas)
    assert result["projects"]["MAIN"]["status"] == "CONFIG_OWNER_UNAVAILABLE"


@pytest.mark.parametrize("field,value", [
    ("project_root", "other-root"),
    ("config_parse_base", "other-base"),
    ("tsconfig", "another-config.json"),
])
def test_recorded_owner_cannot_mask_changed_consumer_roots(workspace, tmp_path, field, value):
    from tools.core.typescript_source_binding import checked_source_errors

    result, atlas = run_owned_collector(workspace, tmp_path)
    assert checked_source_errors(result, atlas) == []
    result["projects"]["MAIN"][field] = value
    assert any("configuration_owner_read_unbound" in code for code in checked_source_errors(result, atlas))


def test_semantic_owner_uses_recorded_root_and_held_policy(workspace, tmp_path, monkeypatch):
    from tools.core import typescript_source_binding as binding

    result, atlas = run_owned_collector(workspace, tmp_path, semantic=True)
    data = result["projects"]["MAIN"]
    assert binding.semantic_config_root_read_errors(data, atlas["MAIN"]) == []
    modified = deepcopy(data)
    modified["semantic_context"]["project_root"] = (workspace / "other").as_posix()
    assert binding.semantic_config_root_read_errors(modified, atlas["MAIN"])
    monkeypatch.setattr(binding, "_binding_lineage_policy", lambda: {})
    assert binding.semantic_config_root_read_errors(data, atlas["MAIN"])


def test_collector_rejects_source_root_replaced_by_directory_alias(workspace, tmp_path):
    atlas = config_atlas(workspace, {"MAIN": workspace / "src"})
    (workspace / "src").rename(workspace / "original-src")
    if os.name == "nt":
        from _winapi import CreateJunction
        CreateJunction(str(workspace / "other"), str(workspace / "src"))
    else:
        (workspace / "src").symlink_to(workspace / "other", target_is_directory=True)
    result, _ = run_owned_collector(workspace, tmp_path, atlas=atlas)
    assert result["projects"]["MAIN"]["status"] == "CONFIG_OWNER_UNAVAILABLE"



def test_normal_collector_refuses_owner_for_another_runtime_root(workspace, tmp_path, monkeypatch):
    atlas = config_atlas(workspace, {"MAIN": workspace / "other"})
    frontier, _ = normal_collector_runtime(workspace, tmp_path, monkeypatch)
    result = frontier._collect_ts_diagnostics(projects=["MAIN"], atlas=atlas)
    data = result["projects"]["MAIN"]
    assert data["status"] == "CONFIG_OWNER_UNAVAILABLE"
    assert data["error"] == "config_owner_root_mismatch"
    assert data["diagnostics"] == [] and "checked_source_manifest" not in data


def test_normal_collector_keeps_legacy_local_config(workspace, tmp_path, monkeypatch):
    (workspace / "src/tsconfig.json").write_text('{"include":["*.ts"]}', encoding="utf-8")
    (workspace / "src/main.ts").write_text("export const value = 1;", encoding="utf-8")
    frontier, runtime = normal_collector_runtime(workspace, tmp_path, monkeypatch)
    disk_before = runtime.read_bytes()
    result = frontier._collect_ts_diagnostics(projects=["MAIN"])
    data = result["projects"]["MAIN"]
    assert data["status"] == "OK_SYNTAX_ONLY"
    assert data["project_root"] == (workspace / "src").as_posix()
    assert data["tsconfig"] == "tsconfig.json"
    assert "config_owner_binding" not in data
    assert data["checked_source_manifest"]["complete"] is True
    assert [row["file"] for row in data["checked_source_manifest"]["files"]] == ["main.ts"]
    assert runtime.read_bytes() == disk_before


@pytest.mark.parametrize("failure", ["missing_node", "timeout", "unexpected_error"])
def test_normal_collector_releases_runtime_config_on_launch_failure(workspace, tmp_path, monkeypatch, failure):
    from subprocess import CompletedProcess

    atlas = config_atlas(workspace, {"MAIN": workspace / "src"})
    frontier, runtime = normal_collector_runtime(workspace, tmp_path, monkeypatch)
    disk_before = runtime.read_bytes()
    paths = []

    def fail(command, **kwargs):
        paths.extend(Path(command[command.index(flag) + 1]) for flag in ("--config", "--configOwners"))
        assert all(path.is_file() for path in paths)
        assert kwargs["timeout"] == frontier.TS_DIAGNOSTICS_TIMEOUT_SECONDS
        if failure == "missing_node":
            raise FileNotFoundError("controlled missing Node")
        if failure == "unexpected_error":
            raise RuntimeError("controlled launch failure")
        return CompletedProcess(command, 124, "", ""), 0.01

    monkeypatch.setattr(frontier, "run_observed_subprocess", fail)
    if failure == "unexpected_error":
        with pytest.raises(RuntimeError, match="controlled launch failure"):
            frontier._collect_ts_diagnostics(projects=["MAIN"], atlas=atlas)
    else:
        result = frontier._collect_ts_diagnostics(projects=["MAIN"], atlas=atlas)
        assert result["status"] == {"missing_node": "NODE_MISSING", "timeout": "TIMEOUT"}[failure]
        assert "projects" not in result and not frontier.TS_DIAGNOSTICS_PATH.exists()
    assert runtime.read_bytes() == disk_before
    assert paths and all(not path.exists() and not path.parent.exists() for path in paths)
