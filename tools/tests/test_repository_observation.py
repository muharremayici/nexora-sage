"""Focused static facts/admission tests; no target scripts, components or tests execute."""
from copy import deepcopy
import os
import json
from pathlib import Path

import pytest

from tools import config_compiler, external_target_preflight as preflight
from tools.core import repository_observation as observation
from tools.core import target_inventory
from tools.core.analysis_scope_authority import runtime_scope_authority
from tools.orchestrators import discovery, orchestrator


@pytest.mark.parametrize("limit", [4, 100])
def test_inventory_prunes_before_descent_and_preserves_selection(tmp_path, monkeypatch, limit):
    root = tmp_path / "repo"
    eligible = {"package.json", ".pytest_cache_extra/keep.ts", "leaf/build", "a/dist/one.ts", "a/first/x.ts",
                "a/second/y.tsx", "z/first/deep/end.ts", "z/second/main.ts", "z/value.ts"}
    excluded = {".pytest_cache/root.ts", "a/.pytest_cache/nested.ts", "dist/no.ts", "embedded/app.tsx", "a/NODE_MODULES/pkg/ignored.js"}
    for name in sorted(eligible | excluded):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
    ordered = [p for p in root.rglob("*") if p.relative_to(root).as_posix() in eligible]
    forbidden = {root / name for name in (".pytest_cache", "a/.pytest_cache", "dist", "embedded", "a/NODE_MODULES")}
    scanned = []
    original = Path.iterdir

    def track(directory):
        assert not any(directory.is_relative_to(path) for path in forbidden)
        scanned.append(directory)
        return original(directory)

    monkeypatch.setattr(Path, "iterdir", track)
    selected = []
    traversal = {}
    result = target_inventory.source_inventory(
        root, {"file_count_limit": limit, "root_only_skip_dirs": ["dist"]},
        [], {"node": ["package.json"]}, {}, excluded_roots={root / "embedded"},
        file_observer=selected.append, traversal_state=traversal,
    )
    assert traversal["error"] is None
    assert selected == ordered[:limit]
    assert len(scanned) == len(set(scanned)) and scanned[0] == root
    assert result[0] == len(selected)


@pytest.mark.parametrize("denied_path", [".", "src"])
def test_inventory_listing_error_marks_both_scopes_incomplete(tmp_path, monkeypatch, denied_path):
    root = tmp_path / "repo"
    src = root / "src"
    src.mkdir(parents=True)
    (src / "required.ts").touch()
    topology = {"selected_projects": {"MAIN": "src"}, "project_ownership_exclusions": {}}
    denied = root / denied_path
    original = Path.iterdir

    def list_directory(directory):
        if directory == denied:
            raise PermissionError(13, "Directory listing denied", str(directory))
        return original(directory)

    monkeypatch.setattr(Path, "iterdir", list_directory)
    identity = {}
    repository, selected = target_inventory.repository_and_selected_project_inventory(
        root, topology, {}, [], {}, {}, observation_state=identity,
    )
    assert repository[1] and selected[1]
    assert identity["status"] == "incomplete"
    assert "PermissionError" in identity["error"] and str(denied.name) in identity["error"]


def test_inventory_cache_contents_do_not_change_target_identity(tmp_path):
    def identity():
        return target_inventory.target_observation_identity(tmp_path, {}, [], {})

    src = tmp_path / "src"
    src.mkdir()
    comparison = src / ".pytest_cache_extra"
    comparison.mkdir()
    original = identity()
    for parent in (tmp_path, src):
        cache = parent / ".pytest_cache"
        cache.mkdir()
        (cache / "cached.ts").touch()
    assert original["status"] == "complete"
    assert identity() == original
    (comparison / "new.ts").touch()
    changed = identity()
    assert changed["status"] == "complete"
    assert changed["fingerprint"] != original["fingerprint"]


def test_inventory_rechecks_directory_destination_before_descent(tmp_path, monkeypatch):
    subject = tmp_path / "repo"
    child = subject / "child"
    child.mkdir(parents=True)
    (child / "private.ts").touch()
    original_resolve = Path.resolve
    original_iterdir = Path.iterdir
    scanned = []

    def resolve(path, strict=False):
        if path == child and strict:
            return tmp_path / "changed"
        return original_resolve(path, strict=strict)

    def visit(path):
        scanned.append(path)
        return original_iterdir(path)

    monkeypatch.setattr(Path, "resolve", resolve)
    monkeypatch.setattr(Path, "iterdir", visit)
    identity = {}
    _, truncated, *_ = target_inventory.source_inventory(subject, {}, [], {}, {}, observation_state=identity)
    assert scanned == [subject]
    assert truncated and identity["status"] == "incomplete"
    assert "changed before traversal" in identity["error"]


def test_inventory_directory_aliases_obey_target_boundary(tmp_path, monkeypatch):
    from tools.core.target_repository_trust import new_target_path_boundary_state

    root = tmp_path / "repo"
    internal = root / "internal"
    outside = tmp_path / "outside"
    internal.mkdir(parents=True)
    outside.mkdir()
    (internal / "value.ts").touch()
    (outside / "never.ts").touch()
    if os.name == "nt":
        from _winapi import CreateJunction
        for link, dest in (("alias", internal), ("outside", outside)):
            CreateJunction(str(dest), str(root / link))
    else:
        (root / "alias").symlink_to(internal, target_is_directory=True)
        (root / "outside").symlink_to(outside, target_is_directory=True)
    expected = [p for p in root.rglob("*") if p.name == "value.ts"]
    original = Path.iterdir

    def contained(directory):
        assert directory.resolve().is_relative_to(root)
        return original(directory)

    monkeypatch.setattr(Path, "iterdir", contained)
    boundary = new_target_path_boundary_state()
    selected = []
    traversal = {}
    target_inventory.source_inventory(root, {}, [], {}, {}, file_observer=selected.append,
                                      path_boundary_state=boundary, traversal_state=traversal)
    assert traversal["completed"] and traversal["error"] is None
    assert selected == expected
    assert boundary["escaping_path_count"] >= 1


def test_preflight_observes_aliases_once_and_keeps_scope(tmp_path, monkeypatch):
    from unittest.mock import patch
    from tools.core import config

    target = tmp_path / "workspace"
    for folder, alias, value in (("app", "@shared/*", "./app/*"),
                                 ("lib", "@shared/*", "./lib/*"),
                                 (".pytest_cache", "@ignored/*", "./cache/*")):
        scope = target / folder
        scope.mkdir(parents=True)
        options = {"compilerOptions": {"paths": {alias: [value]}}}
        (scope / "tsconfig.json").write_text(json.dumps(options), encoding="utf-8")
    (target / "app.tsx").touch()
    monkeypatch.setenv("CODEMAPS_TARGET_ROOT", str(target))
    for key in ("CODEMAPS_TARGET_PREFLIGHT_RECEIPT", "CODEMAPS_TARGET_PREFLIGHT_RECEIPT_SHA256",
                "CODEMAPS_TARGET_PROJECTS", "CODEMAPS_EXTERNAL_RUN_ID"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(preflight, "EXTERNAL_TARGETS_DIR", tmp_path / "out")
    inherited = {"environment": {"scoped_path_aliases": ["old-workspace"]}}
    with patch.object(config, "_observe_target_path_aliases", wraps=config._observe_target_path_aliases) as fallback_walk:
        pending = config._apply_target_root_override(inherited, defer_workspace_aliases=True)
        assert pending["_target_root_override"]["workspace_alias_observation"] == "deferred_to_preflight_inventory"
        assert "observed_path_aliases" not in pending["_target_root_override"]
        assert "scoped_path_aliases" not in pending["environment"]
        with patch.object(preflight, "_observe_target_path_aliases_from_files",
                          wraps=preflight._observe_target_path_aliases_from_files) as inventoried:
            receipt = preflight.write_preflight(target)
        inventoried.assert_called_once_with(target, receipt["summary"]["config_files"])
        fallback_walk.assert_not_called()
        aliases = receipt["summary"]["runtime_observation"]["observed_path_aliases"]
        assert aliases["aliases"] == ["@shared/*"]
        assert aliases["evidence_files"] == ["app/tsconfig.json", "lib/tsconfig.json"]
        assert [(row["scope_root"], row["path_aliases"]) for row in aliases["scoped_alias_maps"]] == [
            ("app", {"@shared/*": ["./app/*"]}), ("lib", {"@shared/*": ["./lib/*"]}),
        ]
        fallback = config._apply_target_root_override(inherited)
        fallback_walk.assert_called_once_with(target)
        assert fallback["environment"]["scoped_path_aliases"] == aliases["scoped_alias_maps"]

        transport = preflight.preflight_receipt_transport(receipt)
        monkeypatch.setenv("CODEMAPS_TARGET_PREFLIGHT_RECEIPT", transport["path"])
        monkeypatch.setenv("CODEMAPS_TARGET_PREFLIGHT_RECEIPT_SHA256", transport["sha256"])
        bound = config._apply_target_root_override(inherited, defer_workspace_aliases=True)
        assert bound["environment"]["scoped_path_aliases"] == aliases["scoped_alias_maps"]
        assert bound["_target_root_override"]["observation_source"] == "external_target_preflight_receipt"
        monkeypatch.setenv("CODEMAPS_TARGET_PREFLIGHT_RECEIPT_SHA256", "0" * 64)
        with pytest.raises(RuntimeError, match="identity mismatch"):
            config._apply_target_root_override(inherited, defer_workspace_aliases=True)
        fallback_walk.assert_called_once_with(target)


def test_startup_timing_separates_fallback_from_receipt(tmp_path, monkeypatch, capsys):
    from tools.core import config, preflight_startup

    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.tsx").write_text("export const App = () => null;", encoding="utf-8")
    monkeypatch.setenv("CODEMAPS_TARGET_ROOT", str(target))
    for key in ("CODEMAPS_TARGET_PREFLIGHT_RECEIPT", "CODEMAPS_TARGET_PREFLIGHT_RECEIPT_SHA256",
                "CODEMAPS_EXTERNAL_RUN_ID", "CODEMAPS_TARGET_PROJECTS"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(preflight, "EXTERNAL_TARGETS_DIR", tmp_path / "out")
    monkeypatch.setattr(preflight_startup, "_started_at", None)

    def markers():
        streams = capsys.readouterr()
        assert "[PREFLIGHT_STARTUP]" not in streams.out
        return [line for line in streams.err.splitlines() if line.startswith("[PREFLIGHT_STARTUP]")]

    # Library and explicit-bypass fallback are quiet unless the standalone entry point starts timing.
    fallback = config._apply_target_root_override({})
    assert fallback["_target_root_override"]["observation_source"] == "runtime_recomputed_fallback"
    assert markers() == []
    preflight_startup.begin()
    assert config._apply_target_root_override({}) == fallback
    receipt = preflight.write_preflight(target)
    lines = markers()
    assert [line.split()[1] for line in lines] == [
        "phase=preflight_imports", "phase=target_override", "phase=receipt_lookup",
        "phase=dependency_and_config_hints", "phase=workspace_alias_discovery",
        "phase=plugins_and_architecture", "phase=main_project_scope", "phase=repository_topology",
        "phase=selected_project_policies", "phase=runtime_projection", "phase=engine_setup", "phase=engine_ready",
    ]
    elapsed = [float(line.split("elapsed_seconds=")[1]) for line in lines]
    assert elapsed == sorted(elapsed)
    preflight_startup.phase("after_engine_start")
    assert markers() == []

    transport = preflight.preflight_receipt_transport(receipt)
    monkeypatch.setenv("CODEMAPS_TARGET_PREFLIGHT_RECEIPT", transport["path"])
    monkeypatch.setenv("CODEMAPS_TARGET_PREFLIGHT_RECEIPT_SHA256", transport["sha256"])
    preflight_startup.begin()
    bound = config._apply_target_root_override({})
    assert bound["_target_root_override"]["observation_source"] == "external_target_preflight_receipt"
    preflight_startup.finish()
    assert [line.split()[1] for line in markers()] == [
        "phase=preflight_imports", "phase=target_override", "phase=receipt_lookup",
        "phase=receipt_projection", "phase=runtime_projection", "phase=engine_ready",
    ]
    monkeypatch.setenv("CODEMAPS_TARGET_PREFLIGHT_RECEIPT_SHA256", "0" * 64)
    with pytest.raises(RuntimeError, match="identity mismatch"):
        config._apply_target_root_override({})


@pytest.fixture
def observed_subject(tmp_path, monkeypatch):
    root = tmp_path / "subject"
    root.mkdir()
    for name, payload in {
        "package.json": {"workspaces": ["packages/*"], "dependencies": {"react": "19", "vite": "6"}, "scripts": {"dev": "never execute this"}},
        "packages/widget/package.json": {"exports": {".": "./value.ts"}},
    }.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
    (root / "page.tsx").write_text("export function Page(){return null;}", encoding="utf-8")
    (root / "packages/widget/value.ts").write_text("", encoding="utf-8")
    monkeypatch.setattr(discovery, "ROOT_DIR", root)
    monkeypatch.setattr(discovery, "DYNAMIC_CONFIG", {})
    monkeypatch.delenv("CODEMAPS_TOPOLOGY_MODE", raising=False)
    captured = {}
    monkeypatch.setattr(discovery, "save_json_atomic", lambda path, payload: captured.update(proposal=payload))
    monkeypatch.setattr(discovery, "detect_languages", lambda *a, **k: pytest.fail("redundant language walk"))
    proposal = discovery.run_discovery(output_path=tmp_path / "proposal.json", write_reports=False)
    assert captured["proposal"] == proposal
    for key, payload in (("DISCOVERY_PATH", proposal), ("OVERRIDES_PATH", {}), ("CONFIG_PATH", {})):
        path = tmp_path / (key + ".json")
        path.write_text(json.dumps(payload), encoding="utf-8")
        monkeypatch.setattr(config_compiler, key, path)
    compiled = config_compiler.compile_runtime_config()
    atlas = {"MAIN": {"files": {"page.tsx": {}}}, "WIDGET": {"files": {"value.ts": {}}}}
    return root, compiled, atlas


@pytest.mark.parametrize("projects,expected,count", [(None, {"MAIN", "WIDGET"}, 2),
    ("MAIN", {"MAIN"}, 1), ("WIDGET", {"WIDGET"}, 1), ("MISSING", set(), 0),
    ("WIDGET,MISSING", {"WIDGET"}, 1)])
def test_real_discovery_preflight_and_run_scope_share_facts(observed_subject, tmp_path, projects, expected, count):
    root, compiled, atlas = observed_subject
    topology = compiled["_repository_topology"]
    fresh = observation.observe_current_repository(root, topology, run_id="run-current")
    external = preflight.build_preflight(root, projects=projects)
    raw = tmp_path / ".raw"
    raw.mkdir()
    (raw / "external_target_preflight.json").write_text(json.dumps(external), encoding="utf-8")
    normal = runtime_scope_authority(dynamic_config=compiled, projects=projects, atlas=atlas,
        project_observation=fresh, observation_run_id="run-current")
    remote = runtime_scope_authority(dynamic_config={"_target_root_override": external["summary"]["analysis_scope"]},
        projects=projects, atlas=atlas, raw_dir=raw)
    for key in ("scope_authority_id", "evidence_status", "effective_runtime_projects", "project_system_kinds",
                "project_system_kind_identity", "project_language_capabilities", "project_language_capability_identity"):
        assert normal[key] == remote[key], key
    assert set(normal["effective_runtime_projects"]) == expected
    assert normal["indexed_source_file_count"] == count
    assert normal["claim_eligible_source_file_count"] == (0 if "MISSING" in (projects or "") else count)
    assert topology["project_candidate_system_kinds"]["MAIN"]["kind"] == "application"
    assert topology["project_candidate_system_kinds"]["WIDGET"]["kind"] == "library"
    assert topology["project_observation"] == fresh.payload()


def test_observation_uses_one_inventory_and_consumer_never_walks(observed_subject, monkeypatch):
    root, compiled, atlas = observed_subject
    calls = []
    original = observation.repository_and_selected_project_inventory
    def counted(*args, **kwargs):
        calls.append(args[0])
        return original(*args, **kwargs)
    monkeypatch.setattr(observation, "repository_and_selected_project_inventory", counted)
    fresh = observation.observe_current_repository(root, compiled["_repository_topology"], run_id="one")
    assert calls == [root]
    monkeypatch.setattr(observation, "repository_and_selected_project_inventory", lambda *a, **k: pytest.fail("consumer rewalk"))
    scope = runtime_scope_authority(dynamic_config=compiled, projects=None, atlas=atlas,
        project_observation=fresh, observation_run_id="one")
    assert scope["evidence_status"] == "COMPLETE_REPOSITORY"


@pytest.mark.parametrize("failure,reason", [
    ("old_run", "project_observation_not_current_for_run"),
    ("serialized", "project_observation_not_current_for_run"),
    ("tampered", "project_observation_identity_mismatch"),
    ("wrong_root", "project_observation_target_mismatch"),
    ("remap", "project_observation_topology_mismatch"),
    ("ownership", "project_observation_topology_mismatch"),
    ("policy", "project_observation_policy_mismatch"),
    ("coverage", "project_observation_coverage_mismatch"),
])
def test_wrong_or_stale_observations_cannot_authorize(observed_subject, monkeypatch, failure, reason):
    root, compiled, atlas = observed_subject
    config = deepcopy(compiled)
    topology = config["_repository_topology"]
    coverage = {"MAIN": "."} if failure == "coverage" else None
    fresh = observation.observe_current_repository(root, topology, projects=coverage, run_id="same")
    run_id = "other" if failure == "old_run" else "same"
    if failure == "serialized":
        fresh = fresh.payload()
    elif failure == "tampered":
        payload = fresh.payload()
        payload["project_system_kinds"]["MAIN"]["kind"] = "library"
        fresh = observation.ProjectObservation(json.dumps(payload), "same")
    elif failure == "wrong_root":
        config["workspace_root"] = str(root.parent)
    elif failure == "remap":
        topology["selected_projects"]["ALIAS"] = topology["selected_projects"].pop("WIDGET")
    elif failure == "ownership":
        topology["project_ownership_exclusions"]["MAIN"].append("new-boundary")
    elif failure == "policy":
        inputs = list(observation.current_observation_inputs())
        inputs[0] = dict(inputs[0], file_count_limit=7)
        monkeypatch.setattr(observation, "current_observation_inputs", lambda: tuple(inputs))
    scope = runtime_scope_authority(dynamic_config=config, projects=None, atlas=atlas,
        project_observation=fresh, observation_run_id=run_id)
    assert scope["evidence_status"] == "INCOMPLETE_EVIDENCE"
    assert reason in scope["incomplete_reasons"]
    assert scope["claim_eligible_source_file_count"] == 0
    assert scope["project_language_capabilities"] == {}


def test_persisted_observation_is_not_a_freshness_token(observed_subject):
    _root, compiled, atlas = observed_subject
    scope = runtime_scope_authority(dynamic_config=compiled, projects=None, atlas=atlas)
    assert scope["project_language_capabilities"] == {}
    assert all(row["kind"] == "unknown" for row in scope["project_system_kinds"].values())


def test_truncation_and_recognized_no_engine_remain_explicit(observed_subject, monkeypatch):
    root, compiled, atlas = observed_subject
    (root / "future.rs").write_text("fn future() {}", encoding="utf-8")
    topology = compiled["_repository_topology"]
    fresh = observation.observe_current_repository(root, topology, run_id="languages")
    scope = runtime_scope_authority(dynamic_config=compiled, projects=None, atlas=atlas,
        project_observation=fresh, observation_run_id="languages")
    capability = scope["project_language_capabilities"]["MAIN"]
    assert capability["status"] == "PARTIAL_ENGINE_COVERAGE"
    assert capability["engine_unavailable_language_families"] == ["rust"]
    assert capability["recognition_does_not_authorize_engine_activation"] is True
    inputs = list(observation.current_observation_inputs())
    inputs[0] = dict(inputs[0], file_count_limit=1)
    monkeypatch.setattr(observation, "current_observation_inputs", lambda: tuple(inputs))
    fresh = observation.observe_current_repository(root, topology, run_id="truncated")
    scope = runtime_scope_authority(dynamic_config=compiled, projects=None, atlas=atlas,
        project_observation=fresh, observation_run_id="truncated")
    assert scope["evidence_status"] == "INCOMPLETE_EVIDENCE"
    assert scope["claim_eligible_source_file_count"] == 0
    assert all(row["kind"] == "unknown" for row in scope["project_system_kinds"].values())


@pytest.mark.parametrize("mode", ["daily", "watchdog_save_pulse", "release_bounded", "explicit_step"])
def test_narrow_execution_modes_do_not_acquire_inventory(monkeypatch, mode):
    monkeypatch.setattr(orchestrator, "DYNAMIC_CONFIG", {})
    monkeypatch.setattr(observation, "observe_current_repository", lambda *a, **k: pytest.fail("narrow mode expanded"))
    assert orchestrator._runtime_project_observation(orchestrator.load_pipeline_execution_policy()["execution_modes"][mode], "narrow") is None


def test_full_mode_uses_current_run_but_external_receipt_never_reobserves(observed_subject, monkeypatch):
    root, compiled, _atlas = observed_subject
    monkeypatch.setattr(orchestrator, "ROOT", root)
    monkeypatch.setattr(orchestrator, "DYNAMIC_CONFIG", compiled)
    monkeypatch.setattr(orchestrator, "get_runtime_project_filter", lambda: ["WIDGET"])
    result = orchestrator._runtime_project_observation({"project_observation": "refresh_static_facts"}, "pipeline-run")
    assert result.run_id == "pipeline-run"
    assert result.payload()["captured_projects"] == {"WIDGET": "packages/widget"}
    monkeypatch.setattr(orchestrator, "DYNAMIC_CONFIG", {"_target_root_override": {}})
    monkeypatch.setattr(observation, "observe_current_repository", lambda *a, **k: pytest.fail("external double walk"))
    assert orchestrator._runtime_project_observation({"project_observation": "refresh_static_facts"}, "pipeline-run") is None


def test_fresh_scope_sqlite_and_oracle_keep_evidence_and_hitl_boundary(observed_subject, tmp_path, monkeypatch):
    from tools.core import artifact_store, config
    from tools.core.analysis_scope_authority import load_scope_authority_for_consumer
    from tools.engines.architecture_oracle import build_repository_composition_blueprint
    from tools.tests.test_atlas_materialization_profile import _sqlite_store
    root, compiled, atlas = observed_subject
    fresh = observation.observe_current_repository(root, compiled["_repository_topology"], run_id="oracle")
    scope = runtime_scope_authority(dynamic_config=compiled, projects=None, atlas=atlas,
        project_observation=fresh, observation_run_id="oracle")
    raw = tmp_path / ".raw"
    store = _sqlite_store(raw)
    monkeypatch.setattr(config, "RAW_DIR", raw)
    monkeypatch.setattr(artifact_store, "STORE", store)
    store._save_payload_to_state_table("analysis_scope_authority", {"scope_authority": scope})
    _artifact, loaded = load_scope_authority_for_consumer(raw)
    assert loaded == scope
    rows = [{"project": project, "file_count": 1, "classification_status": "OBSERVED", "recommended_profile": "MODULAR_FLAT"} for project in atlas]
    # Supplied snapshot isolates composition behavior, not actual Oracle lineage admission.
    composition = build_repository_composition_blueprint(rows, loaded,
        {"status": "BOUND", "atlas_snapshot_id": "fixture-only", "atlas_sha256": "fixture-only"})
    assert composition["classification_status"] == "OBSERVED"
    assert composition["system_kind_counts"] == {"application": 1, "library": 1}
    assert composition["policy_activation_allowed"] is False


def test_external_missing_receipt_cannot_be_bypassed_by_normal_observation(observed_subject, tmp_path):
    root, compiled, atlas = observed_subject
    fresh = observation.observe_current_repository(root, compiled["_repository_topology"], run_id="external")
    scope = runtime_scope_authority(dynamic_config={"_target_root_override": compiled["_repository_topology"]},
        projects=None, atlas=atlas, raw_dir=tmp_path / ".raw", project_observation=fresh, observation_run_id="external")
    assert scope["evidence_status"] == "INCOMPLETE_EVIDENCE"
    assert "external_target_preflight_scope_authority_missing" in scope["incomplete_reasons"]


def test_smoke_discovery_does_not_create_rich_observation(observed_subject, tmp_path, monkeypatch):
    root, _compiled, _atlas = observed_subject
    monkeypatch.setattr(discovery, "observe_current_repository", lambda *a, **k: pytest.fail("smoke full walk"))
    monkeypatch.setattr(discovery, "detect_languages", lambda *a, **k: ([], False))
    result = discovery.run_discovery(profile="entrypoint-smoke", output_path=tmp_path / "smoke.json", write_reports=False)
    assert "project_observation" not in result["_repository_topology"]


def test_unavailable_target_is_not_reported_as_truncated_inventory(observed_subject, tmp_path):
    _root, compiled, atlas = observed_subject
    target = tmp_path / "missing"
    config = dict(compiled, workspace_root=str(target))
    fresh = observation.observe_current_repository(target, compiled["_repository_topology"], run_id="invalid")
    assert fresh.payload()["repository_inventory"][1] is False
    scope = runtime_scope_authority(dynamic_config=config, projects=None, atlas=atlas,
        project_observation=fresh, observation_run_id="invalid")
    assert scope["evidence_status"] == "INCOMPLETE_EVIDENCE"
    assert "project_observation_inventory_unavailable" in scope["incomplete_reasons"]


def test_missing_kind_policy_keeps_unknown_without_enabling_a_new_engine(observed_subject, monkeypatch):
    root, compiled, atlas = observed_subject
    inputs = list(observation.current_observation_inputs())
    inputs[2] = {}
    monkeypatch.setattr(observation, "current_observation_inputs", lambda: tuple(inputs))
    fresh = observation.observe_current_repository(root, compiled["_repository_topology"], run_id="unknown")
    scope = runtime_scope_authority(dynamic_config=compiled, projects=None, atlas=atlas,
        project_observation=fresh, observation_run_id="unknown")
    assert all(row["kind"] == "unknown" and row["authority"] == "system_kind_policy_unavailable"
               for row in scope["project_system_kinds"].values())
    assert all(row["recognition_does_not_authorize_engine_activation"] for row in scope["project_language_capabilities"].values())


def test_admitted_external_observation_survives_runtime_and_discovery_without_rewalk(observed_subject, tmp_path, monkeypatch):
    from tools.core import config
    root, _compiled, _atlas = observed_subject
    payload = preflight.build_preflight(root)
    # This starts after admission; immutable receipt hash/currentness has its own controls.
    monkeypatch.setenv("CODEMAPS_TARGET_ROOT", str(root))
    monkeypatch.setattr(config, "_load_external_target_preflight_receipt", lambda *a: payload)
    external = config._apply_target_root_override({})
    monkeypatch.setattr(discovery, "DYNAMIC_CONFIG", external)
    monkeypatch.setattr(discovery, "observe_current_repository", lambda *a, **k: pytest.fail("admitted facts rewalked"))
    proposal = discovery.run_discovery(output_path=tmp_path / "external-proposal.json", write_reports=False)
    assert proposal["_repository_topology"]["project_observation"] == payload["summary"]["analysis_scope"]["project_observation"]
