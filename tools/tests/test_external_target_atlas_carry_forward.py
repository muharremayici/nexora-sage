"""Synthetic SQLite controls for the native Atlas carry-forward owner chain."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from tools.core import cache_manager as cache
from tools.core import atlas_integrity, external_target_generation as generations
from tools.core.atlas_store_transfer import carry_forward_policy
from tools.core.artifact_store import CorruptPartitionedPayloadError
from tools.tests.test_atlas_materialization_profile import _sqlite_store

SOURCE_RUN = "sage-run-1111111111111111"
DEST_RUN = "sage-run-2222222222222222"


def _bundle(tmp_path, *, partitioned=False, raw_dir=None):
    root = tmp_path / "repo"
    root.mkdir(exist_ok=True)
    text = "export const x = 1;\n"
    path = root / "a.ts"
    path.write_bytes(text.encode("utf8"))
    store = _sqlite_store(raw_dir or tmp_path / "source" / ".raw", inline_limit=4096, part_size=512)
    atlas = {"MAIN": {"root_path": str(root), "project_type": "typescript",
        "files": {"a.ts": {"language": "typescript", "hash": hashlib.md5(text.encode()).hexdigest(),
                          "size": len(text), "mtime": 1700000000, "symbols": []}},
        "dependencies": {"a.ts": []}}}
    if partitioned:
        atlas["MAIN"]["padding"] = "x" * 10000
    store._save_atlas_to_sqlite(atlas)
    store._save_payload_to_state_table("atlas", atlas, source_mtime=1700000000)
    commit = atlas_integrity.build_atlas_commit(atlas, generated_at="2023-11-14T22:13:20Z")
    store._save_payload_to_state_table("atlas_commit", commit, source_mtime=1700000000)
    context = {"scope": {"projects": {"MAIN": str(root)}}, "producer": "synthetic"}
    fingerprints, physical = {"MAIN": "source"}, {"MAIN": "physical"}
    manifest = store.atlas_carry_forward_manifest(carry_forward_policy())
    record = {"completion_authority": cache.CACHE_COMPLETION_AUTHORITY,
        "verified_projects": ["MAIN"], "project_source_fingerprints": fingerprints,
        "verified_atlas_snapshot_id": commit["snapshot_id"],
        "atlas_state_identity": "sqlite:" + commit["atlas_sha256"],
        "atlas_carry_forward_inputs": {"version": "v2", "context": context,
            "physical_inputs": physical, "group_manifest_sha256": atlas_integrity.payload_sha256(manifest),
            "produced_run_id": SOURCE_RUN}}
    store._save_payload_to_state_table(".pipeline_cache", record, source_mtime=1700000000)
    return store, atlas, record, context, fingerprints, physical


def _destination(tmp_path):
    return _sqlite_store(tmp_path / "destination" / ".raw", inline_limit=4096, part_size=512)


def _import(destination, source, record, **kwargs):
    envelope = record["atlas_carry_forward_inputs"]
    return destination.import_atlas_carry_forward(source, carry_forward_policy(),
        expected_manifest=envelope["group_manifest_sha256"],
        expected_cache_sha=atlas_integrity.payload_sha256(record),
        binding={"source_run_id": SOURCE_RUN, "destination_run_id": DEST_RUN},
        recheck=kwargs.pop("recheck", lambda: True), **kwargs)


def _empty(destination):
    with destination.db_manager.get_read_only_connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM files").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM state_payloads WHERE name IN ('atlas','atlas_commit','.pipeline_cache')").fetchone()[0] == 0


@pytest.mark.parametrize("partitioned", [False, True])
def test_transfer_preserves_snapshot_group_without_recapture(tmp_path, monkeypatch, partitioned):
    source, atlas, record, *_ = _bundle(tmp_path, partitioned=partitioned)
    source._save_payload_to_state_table("ts_diagnostics", {"old": "not transferable"})
    destination = _destination(tmp_path)
    destination._save_payload_to_state_table("external_target_preflight", {"current": True})
    before = source.atlas_carry_forward_manifest(carry_forward_policy())
    original_open = Path.open
    def guarded_open(path, *args, **kwargs):
        assert path.name != "a.ts", "transfer must not recapture live target source"
        return original_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", guarded_open)
    result = _import(destination, source, record)
    assert result["status"] == "TRANSFERRED" and result["files"] == 1
    assert result["reused_bytes"] == before["states"]["atlas"]["payload_bytes"]
    assert destination.atlas_carry_forward_manifest(carry_forward_policy()) == before
    cached = destination.read_primary_metadata(".pipeline_cache")
    assert cached["carry_forward"]["destination_run_id"] == DEST_RUN
    assert cached["carry_forward"]["source_run_id"] == SOURCE_RUN
    assert cached["carry_forward"]["materialized_at"] != "2023-11-14T22:13:20Z"
    assert destination.read_primary_metadata("ts_diagnostics") is None
    assert destination.read_primary_metadata("external_target_preflight") == {"current": True}
    with destination.db_manager.get_read_only_connection() as conn:
        row = conn.execute("SELECT content, status, file_id FROM source_snapshots").fetchone()
        assert row["content"] == "export const x = 1;\n" and row["status"] == "ok"
        assert conn.execute("SELECT file_id FROM files").fetchone()[0] == row["file_id"]
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


@pytest.mark.parametrize("mutation", ["part", "missing_part", "snapshot"])
def test_corrupt_group_refuses_without_destination_acceptance(tmp_path, mutation):
    source, _, record, *_ = _bundle(tmp_path, partitioned=True)
    with source.db_manager.get_connection() as conn:
        if mutation == "part":
            conn.execute("UPDATE state_payload_parts SET payload_sha='corrupt' WHERE name='atlas' AND part_index=0")
        elif mutation == "missing_part":
            conn.execute("DELETE FROM state_payload_parts WHERE name='atlas' AND part_index=0")
        else:
            conn.execute("UPDATE source_snapshots SET status='missing'")
        conn.commit()
    destination = _destination(tmp_path)
    with pytest.raises((ValueError, CorruptPartitionedPayloadError)):
        _import(destination, source, record)
    _empty(destination)


@pytest.mark.parametrize("failure", ["anchor_changed", "writer_failed"])
def test_transaction_rolls_back_after_copy(tmp_path, monkeypatch, failure):
    source, _, record, *_ = _bundle(tmp_path)
    destination = _destination(tmp_path)
    if failure == "writer_failed":
        def fail(*args, **kwargs):
            raise ValueError("injected_native_write_failure")
        monkeypatch.setattr(destination, "_write_prepared_state_payload_on_connection", fail)
    with pytest.raises(ValueError):
        _import(destination, source, record, recheck=lambda: failure != "anchor_changed")
    _empty(destination)


def test_destination_or_same_store_cannot_be_overwritten(tmp_path):
    source, _, record, *_ = _bundle(tmp_path)
    with pytest.raises(ValueError, match="same_store"):
        _import(source, source, record)
    destination = _destination(tmp_path)
    destination._save_payload_to_state_table("atlas_commit", {"protected": True})
    with pytest.raises(ValueError, match="destination_state_exists"):
        _import(destination, source, record)
    assert destination.read_primary_metadata("atlas_commit") == {"protected": True}


@pytest.mark.parametrize("mutation", ["none", "legacy", "producer", "source", "physical", "scope", "completion"])
def test_cache_owner_admits_only_exact_complete_inputs(tmp_path, mutation):
    _, _, record, context, fingerprints, physical = _bundle(tmp_path)
    if mutation == "legacy": record.pop("atlas_carry_forward_inputs")
    elif mutation == "producer": context = {**context, "producer": "changed"}
    elif mutation == "source": fingerprints = {"MAIN": "changed"}
    elif mutation == "physical": physical = {"MAIN": "changed"}
    elif mutation == "scope": record["verified_projects"].append("EXTRA")
    elif mutation == "completion": record["completion_authority"] = "unknown"
    reason = cache.evaluate_atlas_carry_forward(record, current_context=context,
        current_fingerprints=fingerprints, physical_inputs=physical, projects={"MAIN"})
    assert (reason == "") == (mutation == "none")


def test_primary_cache_availability_does_not_need_json_shadow(tmp_path, monkeypatch):
    source, _, record, *_ = _bundle(tmp_path)
    monkeypatch.setattr(cache, "_cache_store", lambda: source)
    monkeypatch.setattr(cache, "CACHE_FILE", source._raw_dir / ".pipeline_cache.json")
    assert not cache.CACHE_FILE.exists()
    assert cache._read_cache_record() == record


def test_presence_consumer_uses_effective_scope(tmp_path, monkeypatch):
    from tools.orchestrators import orchestrator
    from tools.core import config, projects_registry
    from tools.engines import generate_atlas
    monkeypatch.setattr(orchestrator, "get_runtime_project_filter", lambda: ["MAIN"])
    monkeypatch.setattr(config, "ROOT", tmp_path)
    calls = []
    def roots(root, selection=None):
        calls.append(selection)
        return {"MAIN": tmp_path} if selection else {"MAIN": tmp_path, "OTHER": tmp_path / "other"}
    monkeypatch.setattr(projects_registry, "resolve_projects", roots)
    monkeypatch.setattr(generate_atlas, "load_previous_atlas", lambda: {"MAIN": {"files": {"a.ts": {}}}})
    assert orchestrator.has_cached_atlas()
    assert calls == [["MAIN"]]


@pytest.mark.parametrize("mode", ["complete", "incomplete", "escaping", "drive_relative"])
def test_context_requires_complete_bounded_workspace_inputs(tmp_path, monkeypatch, mode):
    from tools.core import artifact_store, config
    root = tmp_path / "repo";root.mkdir()
    (root / "tsconfig.json").write_text("{}")
    raw = tmp_path / "generation" / ".raw"
    source = _sqlite_store(raw, inline_limit=4096, part_size=512)
    preflight = {"meta": {"run_id": DEST_RUN}, "target": {"root": str(root), "output_dir": str(raw.parent)},
        "summary": {"target_observation_identity": {"status": "incomplete" if mode == "incomplete" else "complete"},
            "inventory_truncated": False, "analysis_language_counts": {"typescript": 1},
            "analysis_scope": {"effective_runtime_projects": {"MAIN": "."}},
            "config_files": [{"escaping": "../escape.json", "drive_relative": "C:escape.json"}.get(mode, "tsconfig.json")],
            "manifest_files": {}}}
    source._save_payload_to_state_table("external_target_preflight", preflight)
    monkeypatch.setattr(cache, "_cache_store", lambda: source)
    monkeypatch.setattr(cache, "ROOT", root);monkeypatch.setattr(cache, "RAW_DIR", raw)
    monkeypatch.setattr(cache, "resolve_projects", lambda *args: {"MAIN": root})
    monkeypatch.setattr(config, "DYNAMIC_CONFIG", {"variations": {"MAIN": "."}})
    monkeypatch.setattr(cache, "cache_execution_context", lambda: {"synthetic": True})
    monkeypatch.setattr(atlas_integrity, "carry_forward_producer_profile", lambda *args: {"synthetic": True})
    monkeypatch.setenv("CODEMAPS_EXTERNAL_RUN_ID", DEST_RUN);monkeypatch.setenv("CODEMAPS_TARGET_ROOT", str(root))
    for key in carry_forward_policy()["unsupported_environment"]:monkeypatch.delenv(key, raising=False)
    first = cache.atlas_carry_forward_context()
    if mode == "complete":
        assert first is not None
        (root / "tsconfig.json").write_text('{"strict":true}')
        assert cache.atlas_carry_forward_context() != first
    else:
        assert first is None


def test_declared_producer_profile_captures_current_finite_toolchain():
    profile = atlas_integrity.carry_forward_producer_profile(carry_forward_policy())
    assert profile["loaded_code_attested"] is False
    assert "tools/engines/ast_sequencer.cjs" in profile["sources"]
    assert "pyproject.toml" in profile["sources"]
    assert profile["typescript_version"]
    assert set(profile["runtime"]) == {"python", "node"}


def test_native_facade_pins_closed_source_without_promoting_destination(tmp_path, monkeypatch):
    root = tmp_path / "repo";root.mkdir()
    target = tmp_path / "output"
    source_dir = generations.begin_external_target_generation(target, SOURCE_RUN, root)
    source, _, record, context, fingerprints, physical = _bundle(tmp_path, raw_dir=source_dir / ".raw")
    for name, value in {
        "external_target_preflight": {"target": {"root": str(root), "output_dir": str(source_dir)}},
        "pipeline_run_receipt": {"status": "PASS", "run_id": SOURCE_RUN}
    }.items():
        (source._raw_dir / (name + ".json")).write_text(json.dumps(value), encoding="utf8")
    manifest = generations.finalize_external_target_generation(target, SOURCE_RUN, exit_code=0, require_audit=False)
    assert manifest["state"] == "VALIDATED"
    pointer_before = (target / "current.json").read_bytes()
    destination_dir = generations.begin_external_target_generation(target, DEST_RUN, root)
    destination = _sqlite_store(destination_dir / ".raw", inline_limit=4096, part_size=512)
    monkeypatch.setattr(cache, "ROOT", root);monkeypatch.setattr(cache, "RAW_DIR", destination._raw_dir)
    monkeypatch.setattr(cache, "_cache_store", lambda: destination)
    monkeypatch.setattr(cache, "resolve_projects", lambda *args: {"MAIN": root})
    def verified(*args, **kwargs):
        kwargs["physical_inputs"].update(physical)
        return fingerprints
    monkeypatch.setattr(cache, "get_project_source_fingerprints", verified)
    monkeypatch.setattr(cache, "atlas_carry_forward_context", lambda: context)
    monkeypatch.setenv("CODEMAPS_EXTERNAL_RUN_ID", DEST_RUN)
    result = cache.try_external_atlas_carry_forward(context)
    assert result["status"] == "TRANSFERRED", result
    assert result["source_run_id"] == SOURCE_RUN
    assert (target / "current.json").read_bytes() == pointer_before
    assert json.loads((destination_dir / "generation.json").read_text())["state"] == "ACTIVE"


@pytest.mark.parametrize("eligible", [True, False])
def test_completion_emits_optional_envelope_without_weakening_ordinary_cache(tmp_path, monkeypatch, eligible):
    source, atlas, record, context, fingerprints, physical = _bundle(tmp_path)
    commit = source.read_primary_metadata("atlas_commit")
    execution = {"atlas_generator_fingerprint": commit["generator_fingerprint"],
                 "configuration_fingerprint": commit["configuration_fingerprint"], "global_config_mtime": 1}
    monkeypatch.setattr(cache, "_cache_store", lambda: source)
    monkeypatch.setattr(cache, "ROOT", tmp_path / "repo");monkeypatch.setattr(cache, "RAW_DIR", source._raw_dir)
    monkeypatch.setattr(cache, "resolve_projects", lambda *args: {"MAIN": tmp_path / "repo"})
    monkeypatch.setattr(cache, "cache_execution_context", lambda: execution)
    monkeypatch.setattr(cache, "atlas_carry_forward_context", lambda: context)
    monkeypatch.setattr(cache, "_read_cache_record", lambda: None)
    monkeypatch.setattr(cache, "load_raw_artifact_path", lambda *args: commit)
    monkeypatch.setattr(cache, "raw_artifact_content_fingerprint", lambda *args: "sqlite:" + commit["atlas_sha256"])
    monkeypatch.setattr(cache, "load_atlas_data", lambda: atlas)
    def verified(*args, **kwargs):
        kwargs["physical_inputs"].update(physical)
        return fingerprints
    monkeypatch.setattr(cache, "get_project_source_fingerprints", verified)
    if not eligible:
        def unavailable(*args):
            raise ValueError("atlas_carry_snapshot_unavailable")
        monkeypatch.setattr(source, "atlas_carry_forward_manifest", unavailable)
    saved = []
    monkeypatch.setattr(cache, "save_json_atomic", lambda path, value: saved.append(value))
    monkeypatch.setenv("CODEMAPS_EXTERNAL_RUN_ID", DEST_RUN)
    assert cache.update_cache(atlas_completion={k: commit[k] for k in ("snapshot_id", "atlas_sha256")},
                              execution_context=execution, carry_forward_context=context)
    assert saved[-1]["completion_authority"] == cache.CACHE_COMPLETION_AUTHORITY
    assert ("atlas_carry_forward_inputs" in saved[-1]) == eligible


def test_ambient_owner_refuses_even_before_its_first_write(tmp_path):
    source, _, record, *_ = _bundle(tmp_path)
    destination = _destination(tmp_path)
    with destination.db_manager.transaction() as conn:
        assert not conn.in_transaction
        with pytest.raises(ValueError, match="ambient_transaction"):
            _import(destination, source, record)
    _empty(destination)


@pytest.mark.parametrize("mutation", ["group_digest", "cache_digest", "schema"])
def test_changed_identity_or_schema_cannot_accept_partial_copy(tmp_path, mutation):
    source, _, record, *_ = _bundle(tmp_path)
    destination = _destination(tmp_path)
    if mutation == "group_digest":
        record["atlas_carry_forward_inputs"]["group_manifest_sha256"] = "changed"
    elif mutation == "cache_digest":
        record["verified_atlas_snapshot_id"] = "changed"
    else:
        with destination.db_manager.get_connection() as conn:
            conn.execute("ALTER TABLE files ADD COLUMN unexpected TEXT")
    with pytest.raises(ValueError):
        _import(destination, source, record)
    _empty(destination)


@pytest.mark.parametrize("held", [None, False])
def test_transfer_refuses_falsey_ambient_membership(tmp_path, held):
    from tools.core.db import _ambient_connections, tenant_var

    source, _, record, *_ = _bundle(tmp_path)
    destination = _destination(tmp_path)
    manager = destination.db_manager
    assert not manager.has_ambient_connection()
    token = _ambient_connections.set({str(manager.db_path.resolve()): held})
    try:
        assert manager.has_ambient_connection()
        other = _destination(tmp_path / "other")
        assert not other.db_manager.has_ambient_connection()
        tenant = tenant_var.set("other-tenant")
        try:
            assert not manager.has_ambient_connection()
        finally:
            tenant_var.reset(tenant)
        with pytest.raises(ValueError, match="ambient_transaction"):
            _import(destination, source, record)
    finally:
        _ambient_connections.reset(token)
    assert not manager.has_ambient_connection()
    _empty(destination)


def test_transfer_digest_compatibility_preserves_canonical_utf8():
    from tools.core import atlas_transfer_primitives as primitive
    from tools.core import atlas_store_transfer as legacy

    assert legacy.import_atlas_group is primitive.import_atlas_group
    assert legacy.atlas_group_manifest is primitive.atlas_group_manifest
    assert atlas_integrity.payload_sha256 is primitive.payload_sha256
    assert atlas_integrity._canonical_json is primitive._canonical_json
    payload = {"z": [1, False], "a": "ş🚀"}
    expected = '{"a":"ş🚀","z":[1,false]}'.encode("utf-8")
    assert primitive.payload_sha256(payload) == hashlib.sha256(expected).hexdigest()
    assert primitive.payload_sha256(dict(reversed(list(payload.items())))) == primitive.payload_sha256(payload)
