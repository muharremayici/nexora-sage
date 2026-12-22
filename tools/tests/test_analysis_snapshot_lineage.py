from __future__ import annotations

from pathlib import Path

import pytest

from tools.core import analysis_snapshot_lineage, artifact_registry, artifact_store
from tools.core.analysis_snapshot_lineage import receipt_binding, write_lineage_receipt
from tools.core.atlas_integrity import build_atlas_commit
from tools.engines import test_impact_matcher
from tools.engines.quality_gate import (
    _audit_mode_breakdown,
    _extract_project_audit_violations,
    _extract_total_audit_violations,
)


def _atlas(root: Path) -> tuple[dict, dict]:
    atlas = {"MAIN": {"project": {"root": str(root)}, "files": {}}}
    return atlas, build_atlas_commit(atlas)


def test_receipt_binds_exact_producer_content(tmp_path: Path) -> None:
    atlas, commit = _atlas(tmp_path)
    payload = {"Symbol": []}
    receipt = write_lineage_receipt(
        artifact_id="genome",
        producer="tools.engines.nuclear_processor",
        artifact_payload=payload,
        atlas=atlas,
        atlas_commit=commit,
        raw_dir=tmp_path,
    )
    assert receipt["status"] == "COMPLETE"
    binding, snapshot_id, errors = receipt_binding(
        raw_dir=tmp_path,
        artifact_id="genome",
        artifact_payload=payload,
        expected_snapshot_id=commit["snapshot_id"],
    )
    assert (binding, snapshot_id, errors) == ("BOUND", commit["snapshot_id"], [])


def test_receipt_rejects_tampered_content_and_wrong_producer(tmp_path: Path) -> None:
    atlas, commit = _atlas(tmp_path)
    payload = {"Symbol": []}
    write_lineage_receipt(artifact_id="genome", producer="tools.engines.nuclear_processor", artifact_payload=payload, atlas=atlas, atlas_commit=commit, raw_dir=tmp_path)
    binding, _, errors = receipt_binding(raw_dir=tmp_path, artifact_id="genome", artifact_payload={"Changed": []}, expected_snapshot_id=commit["snapshot_id"])
    assert binding == "MISMATCH"
    assert errors == ["artifact_content_hash_mismatch"]

    try:
        write_lineage_receipt(artifact_id="genome", producer="wrong.owner", artifact_payload=payload, atlas=atlas, atlas_commit=commit, raw_dir=tmp_path)
    except ValueError as exc:
        assert "producer mismatch" in str(exc)
    else:
        raise AssertionError("wrong producer must fail")


def test_dependency_mismatch_blocks_downstream_receipt(tmp_path: Path) -> None:
    atlas, commit = _atlas(tmp_path)
    scope = {"scope_authority": {"scope_authority_id": "scope-1"}}
    genome = {"Symbol": []}
    audit = {"summary": {"total": 0}}
    write_lineage_receipt(artifact_id="analysis_scope_authority", producer="tools.orchestrators.orchestrator", artifact_payload=scope, atlas=atlas, atlas_commit=commit, raw_dir=tmp_path)
    write_lineage_receipt(artifact_id="genome", producer="tools.engines.nuclear_processor", artifact_payload=genome, atlas=atlas, atlas_commit=commit, raw_dir=tmp_path)
    write_lineage_receipt(artifact_id="audit_report", producer="tools.engines.audit", artifact_payload=audit, atlas=atlas, atlas_commit=commit, dependency_payloads={"analysis_scope_authority": scope}, raw_dir=tmp_path)
    receipt = write_lineage_receipt(
        artifact_id="quality_gate",
        producer="tools.engines.quality_gate",
        artifact_payload={"passed": True},
        atlas=atlas,
        atlas_commit=commit,
        dependency_payloads={"analysis_scope_authority": scope, "genome": {"tampered": []}, "audit_report": audit},
        raw_dir=tmp_path,
    )
    assert receipt["status"] == "BLOCKED"
    assert "dependency:genome:artifact_content_hash_mismatch" in receipt["errors"]


def test_invalid_atlas_commit_writes_blocked_receipt(tmp_path: Path) -> None:
    atlas, commit = _atlas(tmp_path)
    scope = {"scope_authority": {"scope_authority_id": "scope-1"}}
    write_lineage_receipt(artifact_id="analysis_scope_authority", producer="tools.orchestrators.orchestrator", artifact_payload=scope, atlas=atlas, atlas_commit=commit, raw_dir=tmp_path)
    invalid_commit = dict(commit)
    invalid_commit["atlas_sha256"] = "0" * 64
    receipt = write_lineage_receipt(artifact_id="audit_report", producer="tools.engines.audit", artifact_payload={"summary": {}}, atlas=atlas, atlas_commit=invalid_commit, dependency_payloads={"analysis_scope_authority": scope}, raw_dir=tmp_path)
    assert receipt["status"] == "BLOCKED"
    assert receipt["atlas_snapshot_id"] is None
    assert receipt["errors"] == [
        "atlas_commit_invalid_or_unavailable",
        "dependency:analysis_scope_authority:dependency_payload_missing",
    ]


def test_test_impact_uses_the_supplied_snapshot_inputs(monkeypatch) -> None:
    atlas = {
        "MAIN": {
            "files": {
                "src/value.ts": {"workspace_rel": "src/value.ts"},
                "src/value.test.ts": {"workspace_rel": "src/value.test.ts"},
            }
        }
    }
    circular_deps = {
        "nodes": {"MAIN::src/value.ts": {}, "MAIN::src/value.test.ts": {}},
        "edges": [{"source": "MAIN::src/value.test.ts", "target": "MAIN::src/value.ts"}],
    }
    monkeypatch.setattr(
        test_impact_matcher,
        "load_atlas_data",
        lambda: (_ for _ in ()).throw(AssertionError("injected Atlas must not be reloaded")),
    )

    result = test_impact_matcher.find_impacted_tests(
        "MAIN::src/value.ts",
        atlas=atlas,
        circular_deps=circular_deps,
    )

    assert result["impacted_tests"][0]["file"] == "src/value.test.ts"
    assert result["impacted_tests"][0]["type"] == "Dual Vector Match"


def test_quality_gate_audit_metrics_share_one_payload() -> None:
    payload = {
        "summary": {
            "total": 2,
            "by_project": {"MAIN": 2},
            "rule_taxonomy": {
                "profiles": {"bounded_rule": {"mode": "enforced"}},
                "summary": {"rules": 1},
            },
        },
        "violations": [
            {"rule": "bounded_rule", "project": "MAIN"},
            {"rule": "bounded_rule", "project": "MAIN"},
        ],
    }

    assert _extract_total_audit_violations(payload) == 2
    assert _extract_project_audit_violations(payload) == {"MAIN": 2}
    assert _audit_mode_breakdown(payload)["totals"]["enforced"] == 2


def test_registered_nested_path_is_preserved_under_alternate_storage_root(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        artifact_registry,
        "load_artifact_registry",
        lambda: {
            "path_contract": {"storage_roots": {"managed_runtime_artifact": "output/.raw"}},
            "artifacts": [
                {
                    "id": "nested_proof",
                    "path": "output/.raw/proof/nested.json",
                    "storage_class": "managed_runtime_artifact",
                }
            ],
        },
    )

    assert artifact_registry.artifact_path_for_storage_root(tmp_path, "nested_proof") == tmp_path / "proof" / "nested.json"


def test_current_atlas_commit_read_uses_sqlite_primary_store(tmp_path: Path, monkeypatch) -> None:
    raw_dir = tmp_path / ".raw"
    raw_dir.mkdir()
    expected = {"snapshot_id": "sqlite-primary"}

    class FakeStore:
        def load_raw(self, artifact_id: str, default: object) -> object:
            assert artifact_id == "atlas_commit"
            return expected

    monkeypatch.setattr(analysis_snapshot_lineage, "RAW_DIR", raw_dir)
    monkeypatch.setattr(artifact_store, "STORE", FakeStore())

    assert analysis_snapshot_lineage._load_atlas_commit(raw_dir) == expected


def _parent_handoff_fixture(tmp_path, monkeypatch, mode='inline'):
    from tools.core import atlas_io
    from tools.core.unmanaged_atomic_io import native_filesystem_path

    store = artifact_store.ArtifactStore(raw_dir=tmp_path / '.raw')
    Path(native_filesystem_path(store._raw_dir)).mkdir(parents=True, exist_ok=True)
    store.use_sqlite = True
    store._ensure_schema()
    if mode == 'partitioned':
        store.state_payload_inline_limit_bytes = 128
        store.state_payload_part_size_bytes = 64
    project, file_key = 'MAIN', 'src/value.ts'
    atlas = {project: {'project': {'root': '/authored/project'}, 'files': {
        file_key: {'hash': 'a' * 64, 'workspace_rel': file_key},
        'src/other.ts': {'hash': 'b' * 64, 'tail': 'x' * 600},
    }}}
    # Actual canonical SQLite writer, not a fabricated profile. No shadow write
    # or real generate_atlas/target/compiler execution is part of this fixture.
    profile = store._save_payload_to_state_table('atlas', atlas)
    commit = build_atlas_commit(atlas)
    monkeypatch.setattr(artifact_store, 'ArtifactStore', lambda **_kw: store)
    monkeypatch.setattr(artifact_store, '_record_atlas_primary_read_failure', lambda *_a: None)
    monkeypatch.setattr(store, 'load_raw', lambda *_a, **_k: pytest.fail('full/recovery load'))
    monkeypatch.setattr(analysis_snapshot_lineage, 'load_atlas_commit', lambda *_a: pytest.fail('commit reload'))
    real_read = atlas_io.load_atlas_file_context_with_identity
    calls = []

    def read(*args):
        calls.append(args)
        return real_read(*args)

    monkeypatch.setattr(atlas_io, 'load_atlas_file_context_with_identity', read)
    receiver = analysis_snapshot_lineage.AtlasParentHandoff(project, file_key, max_parent_bytes=profile['state_payload_bytes'])
    token = analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=store._raw_dir)
    return store, atlas, commit, profile, receiver, token, calls


@pytest.mark.parametrize('mode', ['inline', 'partitioned'])
def test_atlas_parent_handoff_stored_correspondence(tmp_path, monkeypatch, mode):
    from dataclasses import FrozenInstanceError
    store, atlas, commit, profile, receiver, token, calls = _parent_handoff_fixture(tmp_path, monkeypatch, mode)
    assert not receiver.observation.available
    analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, token,
        atlas=atlas, atlas_commit=commit, persist_profile=profile)
    assert not receiver.observation.available and receiver.observation.reason == 'producer_not_completed'
    analysis_snapshot_lineage.finish_atlas_parent_handoff(receiver, token)
    result = receiver.observation
    assert result.available and result.reason is None and len(calls) == 1
    assert result.snapshot_id == commit['snapshot_id']
    assert result.atlas_sha256 == profile['state_payload_sha256'] == commit['atlas_sha256']
    assert result.context.identity == 'sqlite:' + result.atlas_sha256
    assert result.persisted_payload_bytes == result.requested_max_parent_bytes == profile['state_payload_bytes']
    assert not result.capture_verified and not result.provider_verified and not result.stored_commit_verified
    assert result.context.logical_charge_bytes <= result.context.limit_bytes
    expected = result.context.file_metadata('MAIN', 'src/value.ts')
    atlas['MAIN']['files']['src/value.ts']['hash'] = 'c' * 64
    copy = result.context.file_metadata('MAIN', 'src/value.ts'); copy['hash'] = 'd' * 64
    assert result.context.file_metadata('MAIN', 'src/value.ts') == expected
    with pytest.raises(FrozenInstanceError):
        result.snapshot_id = 'e' * 64
    assert 'authored' not in repr(result)


@pytest.mark.parametrize('scenario,reason,reads', [
    ('missing_digest', 'writer_identity_unavailable', 0),
    ('bad_digest', 'writer_identity_unavailable', 0),
    ('missing_size', 'writer_identity_unavailable', 0),
    ('boolean_size', 'writer_identity_unavailable', 0),
    ('size_limit', 'parent_payload_limit_exceeded', 0),
    ('wrong_full_parent', 'held_commit_mismatch', 0),
    ('wrong_snapshot', 'held_commit_mismatch', 0),
    ('writer_mismatch', 'writer_parent_mismatch', 0),
    ('missing_project', 'held_selection_unavailable', 0),
    ('missing_file', 'held_selection_unavailable', 0),
    ('stale_primary', 'primary_writer_mismatch', 1),
    ('corrupt_primary', 'primary_context_unavailable', 1),
    ('missing_root', 'primary_context_unavailable', 1),
    ('selection_mismatch', 'primary_selection_mismatch', 1),
    ('selection_limit', 'primary_context_unavailable', 1),
    ('validator_exception', 'parent_correspondence_unavailable', 0),
])
def test_atlas_parent_handoff_refusals(tmp_path, monkeypatch, scenario, reason, reads):
    import json
    from dataclasses import replace
    from tools.core import atlas_io

    store, atlas, commit, profile, receiver, token, calls = _parent_handoff_fixture(tmp_path, monkeypatch)
    if scenario == 'missing_digest': profile.pop('state_payload_sha256')
    elif scenario == 'bad_digest': profile['state_payload_sha256'] = 'G' * 64
    elif scenario == 'missing_size': profile.pop('state_payload_bytes')
    elif scenario == 'boolean_size': profile['state_payload_bytes'] = True
    elif scenario == 'size_limit': receiver._max_parent_bytes = profile['state_payload_bytes'] - 1
    elif scenario == 'wrong_full_parent': atlas['MAIN']['files']['src/other.ts']['hash'] = 'c' * 64
    elif scenario == 'wrong_snapshot': commit['snapshot_id'] = 'f' * 64
    elif scenario == 'writer_mismatch': profile['state_payload_sha256'] = 'e' * 64
    elif scenario in {'missing_project', 'missing_file', 'missing_root'}:
        if scenario == 'missing_project': atlas.clear()
        elif scenario == 'missing_file': atlas['MAIN']['files'].pop('src/value.ts')
        else: atlas['MAIN']['project'].pop('root')
        profile = store._save_payload_to_state_table('atlas', atlas)
        commit = build_atlas_commit(atlas)
    elif scenario == 'stale_primary':
        import copy
        newer = copy.deepcopy(atlas); newer['MAIN']['files']['src/other.ts']['hash'] = 'c' * 64
        store._save_payload_to_state_table('atlas', newer)
    elif scenario == 'corrupt_primary':
        with store.db_manager.get_connection() as conn:
            conn.execute("UPDATE state_payloads SET payload='{}' WHERE name='atlas'")
    elif scenario == 'selection_mismatch':
        read = atlas_io.load_atlas_file_context_with_identity
        def mismatched(*args):
            context = read(*args); body = json.loads(context.metadata_json)
            body['project_metadata']['root'] = '/foreign/project'
            return replace(context, metadata_json=json.dumps(body))
        monkeypatch.setattr(atlas_io, 'load_atlas_file_context_with_identity', mismatched)
    elif scenario == 'selection_limit': store.atlas_staging_file_aggregate_limit_bytes = 1
    elif scenario == 'validator_exception':
        monkeypatch.setattr(analysis_snapshot_lineage, 'validate_atlas_commit',
            lambda *_a: (_ for _ in ()).throw(ValueError('private raw details must not escape')))
    analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, token,
        atlas=atlas, atlas_commit=commit, persist_profile=profile)
    assert not receiver.observation.available and receiver.observation.reason == 'producer_not_completed'
    analysis_snapshot_lineage.finish_atlas_parent_handoff(receiver, token)
    result = receiver.observation
    assert not result.available and result.reason == reason and len(calls) == reads
    assert result.context is None and result.snapshot_id is None and result.persisted_payload_bytes is None
    assert not result.capture_verified and not result.provider_verified
    with pytest.raises(ValueError) as caught:
        analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, token,
            atlas=atlas, atlas_commit=commit, persist_profile=profile)
    assert caught.value.args == ('atlas_parent_handoff_lifecycle',)


@pytest.mark.parametrize('scenario', ['default', 'json_profile', 'dry_run', 'not_started', 'foreign_token', 'reuse', 'foreign_receiver'])
def test_atlas_parent_handoff_lifecycle(tmp_path, monkeypatch, scenario):
    receiver = analysis_snapshot_lineage.AtlasParentHandoff('MAIN', 'src/value.ts', max_parent_bytes=1)
    if scenario in {'default', 'json_profile', 'dry_run'}:
        from tools.core import atlas_io
        monkeypatch.setattr(analysis_snapshot_lineage, 'validate_atlas_commit', lambda *_a: pytest.fail('full-parent validation'))
        monkeypatch.setattr(atlas_io, 'load_atlas_file_context_with_identity', lambda *_a: pytest.fail('primary read'))
    if scenario == 'default':
        assert analysis_snapshot_lineage.begin_atlas_parent_handoff(None, raw_dir=tmp_path) is None
        analysis_snapshot_lineage.complete_atlas_parent_handoff(None, None, atlas=None, atlas_commit=None, persist_profile=None)
        return
    if scenario == 'json_profile':
        token = analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=tmp_path)
        analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, token, atlas={}, atlas_commit={},
            persist_profile={'shadow_write_mode': 'sync'})
        analysis_snapshot_lineage.finish_atlas_parent_handoff(receiver, token)
        assert receiver.observation.reason == 'writer_identity_unavailable'
        return
    if scenario == 'dry_run':
        assert analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=tmp_path, dry_run=True) is None
        assert not receiver.observation.available and receiver.observation.reason == 'dry_run_no_persist'
        with pytest.raises(ValueError): analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=tmp_path)
        return
    if scenario == 'foreign_receiver':
        with pytest.raises(TypeError): analysis_snapshot_lineage.begin_atlas_parent_handoff({}, raw_dir=tmp_path)
        return
    if scenario == 'not_started':
        with pytest.raises(ValueError):
            analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, None, atlas={}, atlas_commit={}, persist_profile={})
        assert receiver.observation.reason == 'producer_not_completed'
        return
    token = analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=tmp_path)
    if scenario == 'foreign_token':
        other = analysis_snapshot_lineage.AtlasParentHandoff('MAIN', 'src/value.ts', max_parent_bytes=1)
        foreign = analysis_snapshot_lineage.begin_atlas_parent_handoff(other, raw_dir=tmp_path)
        with pytest.raises(ValueError):
            analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, foreign, atlas={}, atlas_commit={}, persist_profile={})
        assert receiver.observation.reason == 'producer_not_completed'
    else:
        with pytest.raises(ValueError): analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=tmp_path)
    # A refused foreign token cannot consume the actual invocation's completion.
    analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, token, atlas={}, atlas_commit={}, persist_profile={})
    analysis_snapshot_lineage.finish_atlas_parent_handoff(receiver, token)
    assert receiver.observation.reason == 'writer_identity_unavailable'


@pytest.mark.parametrize('selection,budget', [(('', 'src/a.ts'), 1), (('MAIN', ''), 1), (('MAIN', 'src/a.ts'), 0), (('MAIN', 'src/a.ts'), True)])
def test_atlas_parent_handoff_request_refusal(selection, budget):
    with pytest.raises(ValueError): analysis_snapshot_lineage.AtlasParentHandoff(*selection, max_parent_bytes=budget)


def test_atlas_parent_handoff_engine_wiring_contract():
    """Source wiring only: no claim that a real generation was executed."""
    import ast
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    source = Path(native_filesystem_path(Path(__file__).resolve().parents[1] / 'engines/generate_atlas.py')).read_text(encoding='utf-8-sig')
    function = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == 'generate_atlas')
    assert function.args.kwonlyargs[0].arg == 'atlas_parent_handoff'
    assert isinstance(function.args.kw_defaults[0], ast.Constant) and function.args.kw_defaults[0].value is None
    calls = [n for n in ast.walk(function) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
    begin = [n for n in calls if n.func.id == 'begin_atlas_parent_handoff']
    complete = [n for n in calls if n.func.id == 'complete_atlas_parent_handoff']
    assert len(begin) == len(complete) == 1
    persisted_commit = next(n for n in calls if n.func.id == 'save_json_atomic'
        and 'atlas_commit.json' in ast.unparse(n.args[0]))
    assert begin[0].lineno < persisted_commit.lineno < complete[0].lineno
    assert ast.unparse(complete[0].args[0]) == 'atlas_parent_handoff'
    assert ast.unparse(complete[0].args[1]) == 'parent_handoff_token'
    assert {k.arg: ast.unparse(k.value) for k in complete[0].keywords} == {
        'atlas': 'multi_atlas', 'atlas_commit': 'atlas_commit', 'persist_profile': 'atlas_persist_profile'}
    top_returns = [n for n in function.body if isinstance(n, ast.Return)]
    assert ast.unparse(top_returns[-1].value) == '(multi_atlas, changed_files, dna_changed_files)'
    finish = [n for n in calls if n.func.id == 'finish_atlas_parent_handoff']
    assert len(finish) == 1 and complete[0].lineno < finish[0].lineno < top_returns[-1].lineno
    assert ast.unparse(finish[0].args[1]) == 'parent_handoff_token'



def test_atlas_parent_handoff_late_interruption(tmp_path, monkeypatch):
    store, atlas, commit, profile, receiver, token, calls = _parent_handoff_fixture(tmp_path, monkeypatch)
    with pytest.raises(ValueError): analysis_snapshot_lineage.finish_atlas_parent_handoff(receiver, token)
    analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, token,
        atlas=atlas, atlas_commit=commit, persist_profile=profile)
    # Model a later generation failure: deliberately never finish this receiver.
    assert receiver.observation.reason == 'producer_not_completed'
    assert receiver.observation.context is None and receiver.observation.snapshot_id is None
    assert len(calls) == 1
    with pytest.raises(ValueError):
        analysis_snapshot_lineage.finish_atlas_parent_handoff(receiver, object())
    assert not receiver.observation.available
    with pytest.raises(ValueError): analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=store._raw_dir)



def _source_parent_fixture(tmp_path, monkeypatch, *, mode='inline', kind='ts', scenario=None):
    import hashlib
    from tools.core import atlas_io
    from tools.core.json_io import load_json_object_strict
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.engines.generate_atlas import _load_atlas_source_entry

    root = tmp_path / 'source'
    root.mkdir()
    file_key = 'entry.' + kind
    path = root / file_key
    raw = ("\ufeffexport const before = '😀';\r\n// FIRST_READ_SOURCE_MARKER\r\n").encode('utf-8')
    path.write_bytes(raw)
    real_open = Path.open
    reads = []
    def observed(file, mode='r', *args, **kwargs):
        if file == path and 'r' in mode:
            reads.append(mode)
        return real_open(file, mode, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', observed)
    profile_name = 'private_owned_tsx_text_bridge' if kind == 'tsx' else 'private_owned_text_bridge'
    entry = _load_atlas_source_entry({'full_path': str(path)}, owned_root=root, owned_profile=profile_name)
    captured = entry['_private_owned_source']
    assert reads == ['rb'] and captured.raw == raw and entry['content'] == raw.decode('utf-8')
    policy = load_json_object_strict(Path(__file__).resolve().parents[2] / 'config/analysis_snapshot_lineage_contract.json')['artifacts']['ts_diagnostics'][profile_name]
    selected_key = 'other.ts' if scenario == 'foreign_file' else file_key
    project_root = str(tmp_path / 'foreign') if scenario == 'foreign_root' else str(root)
    if scenario == 'relative_root': project_root = 'relative/root'
    metadata = {'hash': hashlib.sha256(raw).hexdigest(), 'workspace_rel': selected_key}
    if scenario == 'stale_bytes': metadata['hash'] = 'f' * 64
    elif scenario == 'md5': metadata['hash'] = 'a' * 32
    elif scenario == 'missing_hash': metadata.pop('hash')
    atlas = {'MAIN': {'project': {'root': project_root}, 'files': {selected_key: metadata}}}
    store = artifact_store.ArtifactStore(raw_dir=tmp_path / '.raw')
    Path(native_filesystem_path(store._raw_dir)).mkdir(parents=True, exist_ok=True)
    store.use_sqlite = True
    store._ensure_schema()
    if mode == 'partitioned':
        store.state_payload_inline_limit_bytes = 64
        store.state_payload_part_size_bytes = 32
    persist = store._save_payload_to_state_table('atlas', atlas)
    commit = build_atlas_commit(atlas)
    monkeypatch.setattr(artifact_store, 'ArtifactStore', lambda **_kw: store)
    monkeypatch.setattr(artifact_store, '_record_atlas_primary_read_failure', lambda *_a: None)
    receiver = analysis_snapshot_lineage.AtlasParentHandoff('MAIN', selected_key, max_parent_bytes=persist['state_payload_bytes'])
    token = analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=store._raw_dir)
    analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, token, atlas=atlas, atlas_commit=commit, persist_profile=persist)
    if scenario != 'unfinished': analysis_snapshot_lineage.finish_atlas_parent_handoff(receiver, token)
    parent = receiver.observation
    if scenario != 'unfinished': assert parent.available
    # Further relation work must use held inputs; these are not recovery readers.
    monkeypatch.setattr(store, 'load_raw', lambda *_a, **_kw: pytest.fail('full primary reload'))
    monkeypatch.setattr(atlas_io, 'load_atlas_file_context_with_identity', lambda *_a: pytest.fail('selected primary reread'))
    monkeypatch.setattr(analysis_snapshot_lineage, 'load_atlas_commit', lambda *_a: pytest.fail('commit reread'))
    return path, raw, captured, policy, parent, reads


@pytest.mark.parametrize('mode,kind', [('inline', 'ts'), ('partitioned', 'ts'), ('inline', 'tsx'), ('partitioned', 'tsx')])
def test_owned_source_parent_content_relation(tmp_path, monkeypatch, mode, kind):
    import hashlib
    import json
    import subprocess
    from dataclasses import FrozenInstanceError, asdict
    from tools.core.owned_text_bridge import OwnedSourceInput

    path, raw, captured, policy, parent, reads = _source_parent_fixture(tmp_path, monkeypatch, mode=mode, kind=kind)
    # Today's file is deliberately different/absent. First-read truth survives;
    # this is explicitly not a live-source freshness statement.
    if kind == 'tsx': path.unlink()
    else: path.write_text('export const after = 2;\n', encoding='utf-8')
    monkeypatch.setattr(OwnedSourceInput, 'request', lambda *_a: pytest.fail('wire construction'))
    monkeypatch.setattr(subprocess, 'Popen', lambda *_a, **_k: pytest.fail('process launch'))
    result = analysis_snapshot_lineage.bind_owned_source_parent(parent, captured, expected_policy=policy)
    assert result.available and result.reason is None and reads == ['rb']
    assert result.atlas_snapshot_id == parent.snapshot_id and result.atlas_sha256 == parent.atlas_sha256
    assert result.primary_identity == parent.context.identity
    assert (result.project_key, result.file_key) == ('MAIN', 'entry.' + kind)
    assert result.source_sha256 == hashlib.sha256(raw).hexdigest() and result.source_bytes == len(raw)
    assert not result.capture_origin_authenticated and not result.provider_verified
    assert not result.production_admitted and not result.semantic_admitted
    assert 'FIRST_READ_SOURCE_MARKER' not in json.dumps(asdict(result))
    assert 'entry.' not in repr(result) and 'FIRST_READ_SOURCE_MARKER' not in repr(captured)
    with pytest.raises(FrozenInstanceError): result.source_sha256 = '0' * 64


@pytest.mark.parametrize('scenario,reason', [
    ('unfinished', 'parent_not_completed'),
    ('missing_parent', 'parent_not_completed'),
    ('foreign_root', 'capture_selection_mismatch'),
    ('foreign_file', 'capture_selection_mismatch'),
    ('relative_root', 'capture_selection_mismatch'),
    ('stale_bytes', 'capture_content_mismatch'),
    ('md5', 'atlas_sha256_role_unavailable'),
    ('missing_hash', 'atlas_sha256_role_unavailable'),
    ('legacy_capsule', 'owned_capture_unavailable'),
    ('replace_clone', 'owned_capture_unavailable'),
    ('copy_clone', 'owned_capture_unavailable'),
    ('tampered_text', 'owned_input_changed'),
    ('tampered_hash', 'owned_input_changed'),
    ('wrong_policy', 'owned_capture_policy_mismatch'),
    ('widened_policy', 'capture_policy_unavailable'),
    ('enabled_policy', 'owned_policy_invalid'),
    ('missing_context', 'parent_context_unavailable'),
    ('wrong_primary_role', 'parent_context_unavailable'),
])
def test_owned_source_parent_relation_refusals(tmp_path, monkeypatch, scenario, reason):
    import copy
    from dataclasses import replace
    from tools.core.json_io import load_json_object_strict
    from tools.core.owned_text_bridge import OwnedSourceInput

    path, raw, captured, policy, parent, reads = _source_parent_fixture(tmp_path, monkeypatch, scenario=scenario)
    if scenario == 'missing_parent': parent = None
    elif scenario == 'legacy_capsule': captured = OwnedSourceInput(captured.raw, captured.text, captured.source_sha256, captured.policy_json)
    elif scenario == 'replace_clone': captured = replace(captured)
    elif scenario == 'copy_clone': captured = copy.copy(captured)
    elif scenario == 'tampered_text': object.__setattr__(captured, 'text', 'changed')
    elif scenario == 'tampered_hash': object.__setattr__(captured, 'source_sha256', '0' * 64)
    elif scenario == 'wrong_policy':
        policy = load_json_object_strict(Path(__file__).resolve().parents[2] / 'config/analysis_snapshot_lineage_contract.json')['artifacts']['ts_diagnostics']['private_owned_tsx_text_bridge']
    elif scenario == 'widened_policy': policy['max_source_bytes'] += 1
    elif scenario == 'enabled_policy': policy['production_enabled'] = True
    elif scenario == 'missing_context': parent = replace(parent, context=None)
    elif scenario == 'wrong_primary_role': parent = replace(parent, context=replace(parent.context, identity='json:' + parent.atlas_sha256, source='json_primary'))
    result = analysis_snapshot_lineage.bind_owned_source_parent(parent, captured, expected_policy=policy)
    assert not result.available and result.reason == reason and reads == ['rb']
    assert result.source_sha256 is result.source_bytes is result.atlas_snapshot_id is None
    assert not result.production_admitted and not result.semantic_admitted and not result.provider_verified


def test_owned_source_factory_identity_has_no_retention_or_wire_dependency(tmp_path, monkeypatch):
    import json
    import weakref
    from dataclasses import FrozenInstanceError
    from tools.core.json_io import load_json_object_strict
    from tools.core.owned_text_bridge import (capture_owned_source, owned_source_capture_identity, OwnedSourceInput)

    policy = load_json_object_strict(Path(__file__).resolve().parents[2] / 'config/analysis_snapshot_lineage_contract.json')['artifacts']['ts_diagnostics']['private_owned_text_bridge']
    path = tmp_path / 'empty.ts'; path.write_bytes(b'')
    source = capture_owned_source(path, root=tmp_path, policy=policy)
    original_request = OwnedSourceInput.request
    monkeypatch.setattr(OwnedSourceInput, 'request', lambda *_a: pytest.fail('metadata must not build a wire'))
    identity = owned_source_capture_identity(source, expected_policy=policy)
    assert identity.root == tmp_path.as_posix() and identity.file_key == 'empty.ts' and identity.source_bytes == 0
    with pytest.raises(FrozenInstanceError): identity.file_key = 'other.ts'
    # Legacy manually constructed transport capsules remain usable for request
    # building; they do not acquire the new factory-origin relation by copying.
    legacy = OwnedSourceInput(source.raw, source.text, source.source_sha256, source.policy_json)
    frame, body = original_request(legacy, 'legacy')
    assert json.loads(frame) == body and body['source']['sha256'] == source.source_sha256
    ref = weakref.ref(source)
    del source
    assert ref() is None  # identity/origin has no strong cycle back to raw input



def _auxiliary_parent_fixture(tmp_path, monkeypatch, kind='config', mode='inline', scenario=None):
    import json
    from copy import deepcopy
    from tools.core import atlas_io
    from tools.core.atlas_typescript_inputs import capture_auxiliary_inputs
    from tools.core.owned_config_input import capture_owned_config_inputs, capture_owned_extends_inputs
    from tools.core.owned_declaration_input import capture_owned_declaration
    from tools.core.json_io import load_json_object_strict
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.engines.generate_atlas import _load_atlas_source_entry

    root = tmp_path / 'source'; root.mkdir()
    profiles = load_json_object_strict(Path(__file__).resolve().parents[2] / 'config/analysis_snapshot_lineage_contract.json')['artifacts']['ts_diagnostics']
    name = {'declaration':'private_owned_declaration_handoff', 'config':'private_owned_config_handoff',
        'extends':'private_owned_config_extends', 'tsx':'private_owned_tsx_config_handoff'}[kind]
    settings = profiles[name]
    file_key = 'entry.tsx' if kind == 'tsx' else 'entry.ts'
    paths = {file_key: root / file_key, 'types.d.ts': root / 'types.d.ts'}
    paths[file_key].write_bytes(b'export const captured = 1;\r\n')
    paths['types.d.ts'].write_bytes('\ufeffexport interface DTO { value: number }\r\n'.encode('utf-8'))
    if kind == 'extends':
        (root / 'configs').mkdir();paths['tsconfig.json'] = root / 'tsconfig.json';paths['configs/tsconfig.base.json'] = root / 'configs/tsconfig.base.json'
        paths['tsconfig.json'].write_bytes(b'{"extends":"./configs/tsconfig.base.json","files":["entry.ts"]}\r\n')
        paths['configs/tsconfig.base.json'].write_bytes(b'{"compilerOptions":{"strict":true}}\r\n')
    elif kind != 'declaration':
        paths['tsconfig.json'] = root / 'tsconfig.json'
        files = [file_key, 'types.d.ts']
        if kind == 'tsx':
            paths['jsx.d.ts'] = root / 'jsx.d.ts';paths['jsx.d.ts'].write_bytes(b'declare namespace JSX { interface Element {} }\r\n');files.append('jsx.d.ts')
        config = {'files':files, 'compilerOptions':profiles[settings['image_profile']]['compiler_options']}
        paths['tsconfig.json'].write_bytes(('\ufeff' + json.dumps(config) + '\r\n').encode('utf-8'))
    reads = {};original_open = Path.open
    def observed(path, mode='r', *args, **kwargs):
        if path in paths.values() and 'r' in mode: reads[path.name] = reads.get(path.name, 0) + 1
        return original_open(path, mode, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', observed)
    source = _load_atlas_source_entry({'full_path':str(paths[file_key])}, owned_root=root,
        owned_profile='private_owned_tsx_text_bridge' if kind == 'tsx' else 'private_owned_text_bridge')['_private_owned_source']
    if kind == 'declaration': capsule = capture_owned_declaration(paths['types.d.ts'], root=root)
    elif kind == 'extends': capsule = capture_owned_extends_inputs(root=root)
    else: capsule = capture_owned_config_inputs(root=root, profile=name)
    inventory = json.loads(capsule.inventory_json)
    assert all(value == 1 for value in reads.values()) and len(reads) == len(inventory['files']) + 1
    atlas_inventory = deepcopy(inventory)
    if scenario == 'superset':
        extra = root / 'package.json';extra.write_bytes(b'{}')
        extra_inventory = capture_auxiliary_inputs(root, [(str(extra), 'package.json', 'package.json')])
        atlas_inventory['files'].update(extra_inventory['files']);atlas_inventory['selected_files'] += 1;atlas_inventory['bytes_read'] += 2
    if scenario in {'raw_mismatch','host_mismatch','noncanonical','missing_row'}:
        key = next(iter(atlas_inventory['files']));row = atlas_inventory['files'][key]
        if scenario == 'raw_mismatch': row['raw_sha256'] = 'f' * 64
        elif scenario == 'host_mismatch': row['host_text_sha256'] = 'e' * 64
        elif scenario == 'noncanonical': row['canonical_file_path'] = False
        else: atlas_inventory['files'].pop(key);atlas_inventory['selected_files'] -= 1;atlas_inventory['bytes_read'] -= row['size_bytes']
    if scenario == 'foreign_root': atlas_inventory['project_root'] = (tmp_path / 'foreign').as_posix()
    elif scenario == 'partial': atlas_inventory['status'] = 'partial'
    elif scenario == 'omitted': atlas_inventory['omitted_files'] = 1
    atlas = {'MAIN': {'project': {'root':str(root)}, 'files': {file_key:{'hash':source.source_sha256}},
        'typescript_auxiliary_inputs':atlas_inventory}}
    store = artifact_store.ArtifactStore(raw_dir=tmp_path / '.raw');Path(native_filesystem_path(store._raw_dir)).mkdir(parents=True, exist_ok=True)
    store.use_sqlite = True;store._ensure_schema()
    if mode == 'partitioned': store.state_payload_inline_limit_bytes = 128;store.state_payload_part_size_bytes = 64
    persist = store._save_payload_to_state_table('atlas', atlas);commit = build_atlas_commit(atlas)
    monkeypatch.setattr(artifact_store, 'ArtifactStore', lambda **_kw:store)
    monkeypatch.setattr(artifact_store, '_record_atlas_primary_read_failure', lambda *_a:None)
    receiver = analysis_snapshot_lineage.AtlasParentHandoff('MAIN', file_key, max_parent_bytes=persist['state_payload_bytes'], include_auxiliary=scenario != 'not_requested')
    token = analysis_snapshot_lineage.begin_atlas_parent_handoff(receiver, raw_dir=store._raw_dir)
    analysis_snapshot_lineage.complete_atlas_parent_handoff(receiver, token, atlas=atlas, atlas_commit=commit, persist_profile=persist)
    if scenario != 'unfinished': analysis_snapshot_lineage.finish_atlas_parent_handoff(receiver, token)
    parent = receiver.observation
    if scenario != 'unfinished': assert parent.available
    source_result = analysis_snapshot_lineage.bind_owned_source_parent(parent, source,
        expected_policy=profiles['private_owned_tsx_text_bridge' if kind == 'tsx' else 'private_owned_text_bridge'])
    monkeypatch.setattr(atlas_io, 'load_atlas_file_context_with_identity', lambda *_a:pytest.fail('selected primary reread'))
    monkeypatch.setattr(analysis_snapshot_lineage, 'load_atlas_commit', lambda *_a:pytest.fail('commit reread'))
    monkeypatch.setattr(store, 'load_raw', lambda *_a, **_k:pytest.fail('full primary reread'))
    return root, paths, reads, capsule, name, settings, parent, source_result, atlas


@pytest.mark.parametrize('kind,mode', [(k,m) for k in ['declaration','config','extends','tsx'] for m in ['inline','partitioned']])
def test_owned_auxiliary_source_parent_relation(tmp_path, monkeypatch, kind, mode):
    import json,subprocess
    from dataclasses import FrozenInstanceError,asdict
    from tools.core.owned_config_input import OwnedConfigInputs
    from tools.core.owned_declaration_input import OwnedDeclarationInput
    root,paths,reads,capsule,name,settings,parent,source,atlas = _auxiliary_parent_fixture(tmp_path, monkeypatch, kind, mode)
    assert source.available and parent.auxiliary_reason is None
    assert parent.auxiliary_logical_charge_bytes <= parent.context.limit_bytes
    original_rows = parent.auxiliary_inventory()['files']
    detached = parent.auxiliary_inventory();detached['files'].clear()
    assert parent.auxiliary_inventory()['files'] == original_rows
    for path in paths.values(): path.unlink()
    monkeypatch.setattr(OwnedConfigInputs, 'wire_sources', lambda *_a:pytest.fail('config wire'))
    monkeypatch.setattr(OwnedDeclarationInput, 'wire_source', lambda *_a:pytest.fail('declaration wire'))
    monkeypatch.setattr(subprocess, 'Popen', lambda *_a, **_k:pytest.fail('native process'))
    result = analysis_snapshot_lineage.bind_owned_auxiliary_parent(parent, source, capsule, expected_profile=name, expected_policy=settings)
    assert result.available and result.reason is None and all(value == 1 for value in reads.values())
    assert result.atlas_snapshot_id == parent.snapshot_id and result.source_sha256 == source.source_sha256
    assert result.parent_inventory_sha256 == result.captured_inventory_sha256 == capsule.context_sha256
    assert result.file_count == len(original_rows) and result.source_bytes == sum(x['size_bytes'] for x in original_rows.values())
    assert result.files() == original_rows
    copy = result.files();copy.clear();assert result.files() == original_rows
    assert not any(asdict(result)[k] for k in ['capture_origin_authenticated','negative_resolution_authority','provider_verified','production_admitted','semantic_admitted'])
    if 'types.d.ts' in original_rows: assert original_rows['types.d.ts']['raw_sha256'] != original_rows['types.d.ts']['host_text_sha256']
    with pytest.raises(FrozenInstanceError): result.file_count = 99


@pytest.mark.parametrize('scenario,reason', [
    ('not_requested','parent_auxiliary_unavailable'), ('unfinished','parent_not_completed'),
    ('partial','parent_auxiliary_unavailable'), ('omitted','parent_auxiliary_unavailable'),
    ('foreign_root','auxiliary_root_mismatch'), ('raw_mismatch','auxiliary_row_mismatch'),
    ('host_mismatch','auxiliary_row_mismatch'), ('noncanonical','auxiliary_row_mismatch'),
    ('missing_row','auxiliary_row_mismatch'), ('source_snapshot','source_parent_mismatch'),
    ('capsule_clone','auxiliary_capture_unavailable'), ('capsule_legacy','auxiliary_capture_unavailable'),
    ('tampered_raw','auxiliary_input_changed'), ('wrong_policy','auxiliary_policy_mismatch'),
    ('enabled_policy','auxiliary_policy_unavailable'), ('changed_parent_json','parent_auxiliary_mismatch'),
])
def test_owned_auxiliary_parent_refusals(tmp_path, monkeypatch, scenario, reason):
    import json
    from dataclasses import replace
    from types import MappingProxyType
    from tools.core.owned_config_input import OwnedConfigInputs
    root,paths,reads,capsule,name,settings,parent,source,atlas = _auxiliary_parent_fixture(tmp_path, monkeypatch, scenario=scenario)
    if scenario == 'source_snapshot': source = replace(source, atlas_snapshot_id='f' * 64)
    elif scenario == 'capsule_clone': capsule = replace(capsule)
    elif scenario == 'capsule_legacy': capsule = OwnedConfigInputs(capsule.raw_by_name,capsule.inventory_json,capsule.context_sha256,capsule.policy_sha256)
    elif scenario == 'tampered_raw':
        raw = dict(capsule.raw_by_name);raw[next(iter(raw))] = b'changed';object.__setattr__(capsule,'raw_by_name',MappingProxyType(raw))
    elif scenario == 'wrong_policy': settings = {**settings,'claim_boundary':'changed policy'}
    elif scenario == 'enabled_policy': settings = {**settings,'production_enabled':True}
    elif scenario == 'changed_parent_json':
        inventory = parent.auxiliary_inventory();inventory['project_root'] = '/changed'
        parent = replace(parent,auxiliary_inventory_json=json.dumps(inventory))
    result = analysis_snapshot_lineage.bind_owned_auxiliary_parent(parent,source,capsule,expected_profile=name,expected_policy=settings)
    assert not result.available and result.reason == reason and all(value == 1 for value in reads.values())
    assert result.files() is None and result.source_bytes is result.file_count is None
    assert not result.provider_verified and not result.production_admitted and not result.semantic_admitted


def test_owned_auxiliary_parent_positive_superset_and_budget(tmp_path, monkeypatch):
    from dataclasses import replace
    root,paths,reads,capsule,name,settings,parent,source,atlas = _auxiliary_parent_fixture(tmp_path,monkeypatch,scenario='superset')
    result = analysis_snapshot_lineage.bind_owned_auxiliary_parent(parent,source,capsule,expected_profile=name,expected_policy=settings)
    assert result.available and result.parent_inventory_sha256 != result.captured_inventory_sha256
    assert 'package.json' not in result.files() and not result.negative_resolution_authority
    tight = replace(parent.context,limit_bytes=parent.context.logical_charge_bytes + 1)
    refused = analysis_snapshot_lineage._freeze_parent_auxiliary(atlas['MAIN'],tight)
    assert refused == {'auxiliary_reason':'auxiliary_budget_exceeded'}
    assert parent.available and parent.auxiliary_reason is None
    with pytest.raises(ValueError) as caught:
        analysis_snapshot_lineage.AtlasParentHandoff('MAIN','entry.ts',max_parent_bytes=1,include_auxiliary=1)
    assert caught.value.args == ('atlas_parent_handoff_auxiliary_request',)


@pytest.mark.parametrize('kind',['declaration','config','extends'])
def test_owned_auxiliary_legacy_wire_and_weak_lifetime(tmp_path,monkeypatch,kind):
    import weakref,json
    from tools.core.owned_config_input import OwnedConfigInputs
    from tools.core.owned_declaration_input import OwnedDeclarationInput
    root,paths,reads,capsule,name,settings,parent,source,atlas = _auxiliary_parent_fixture(tmp_path,monkeypatch,kind)
    result = analysis_snapshot_lineage.bind_owned_auxiliary_parent(parent,source,capsule,expected_profile=name,expected_policy=settings)
    assert result.available
    if kind == 'declaration':
        legacy = OwnedDeclarationInput(capsule.raw,capsule.inventory_json,capsule.context_sha256,capsule.policy_sha256)
        assert legacy.wire_source() == capsule.wire_source()
    else:
        legacy = OwnedConfigInputs(capsule.raw_by_name,capsule.inventory_json,capsule.context_sha256,capsule.policy_sha256)
        assert legacy.wire_sources() == capsule.wire_sources()
    ref = weakref.ref(capsule);del capsule
    assert ref() is None  # detached result and weak origin retain no raw owner


def _current_receipt_sqlite_fixture(tmp_path):
    from tools.core.unmanaged_atomic_io import native_filesystem_path

    raw_dir = tmp_path / ".raw"
    store = artifact_store.ArtifactStore(raw_dir=raw_dir)
    Path(native_filesystem_path(raw_dir)).mkdir(parents=True, exist_ok=True)
    store.use_sqlite = True
    store._ensure_schema()
    atlas, commit = _atlas(tmp_path)
    store._save_payload_to_state_table("atlas_commit", commit)
    return store, atlas, commit, raw_dir


def test_current_writer_uses_sqlite_commit_despite_conflicting_shadow(tmp_path):
    import json

    _, atlas, commit, raw_dir = _current_receipt_sqlite_fixture(tmp_path)
    shadow = {**commit, "atlas_sha256": "0" * 64}
    (raw_dir / "atlas_commit.json").write_text(json.dumps(shadow), encoding="utf-8")
    payload = {"Symbol": []}

    receipt = analysis_snapshot_lineage.write_current_atlas_lineage(
        artifact_id="genome", producer="tools.engines.nuclear_processor",
        artifact_payload=payload, atlas=atlas, raw_dir=raw_dir)

    assert receipt["status"] == "COMPLETE"
    assert receipt["atlas_snapshot_id"] == commit["snapshot_id"]
    assert receipt_binding(raw_dir=raw_dir, artifact_id="genome",
        artifact_payload=payload, expected_snapshot_id=commit["snapshot_id"]) == (
            "BOUND", commit["snapshot_id"], [])
    assert json.loads((raw_dir / "atlas_commit.json").read_text("utf-8")) == shadow


def test_current_writer_cannot_borrow_valid_shadow_for_stale_primary(tmp_path):
    import json

    store, atlas, commit, raw_dir = _current_receipt_sqlite_fixture(tmp_path)
    other_atlas = {"MAIN": {"project": {"root": str(tmp_path)},
                            "files": {"other.ts": {"hash": "a" * 32}}}}
    store._save_payload_to_state_table("atlas_commit", build_atlas_commit(other_atlas))
    (raw_dir / "atlas_commit.json").write_text(json.dumps(commit), encoding="utf-8")

    receipt = analysis_snapshot_lineage.write_current_atlas_lineage(
        artifact_id="genome", producer="tools.engines.nuclear_processor",
        artifact_payload={"Symbol": []}, atlas=atlas, raw_dir=raw_dir)

    assert receipt["status"] == "BLOCKED"
    assert receipt["atlas_snapshot_id"] is None
    assert "atlas_commit_invalid_or_unavailable" in receipt["errors"]


@pytest.mark.parametrize("tampered", [False, True])
def test_current_writer_preserves_dependency_binding_from_storage(tmp_path, tampered):
    _, atlas, commit, raw_dir = _current_receipt_sqlite_fixture(tmp_path)
    genome = {"Symbol": []}
    write_lineage_receipt(artifact_id="genome",
        producer="tools.engines.nuclear_processor", artifact_payload=genome,
        atlas=atlas, atlas_commit=commit, raw_dir=raw_dir)
    dependency = {"Symbol": [{"changed": True}]} if tampered else genome

    receipt = analysis_snapshot_lineage.write_current_atlas_lineage(
        artifact_id="clone_detector", producer="tools.engines.clone_detector",
        artifact_payload={"clusters": []}, atlas=atlas,
        dependency_payloads={"genome": dependency}, raw_dir=raw_dir)

    assert receipt["status"] == ("BLOCKED" if tampered else "COMPLETE")
    assert receipt["atlas_snapshot_id"] == commit["snapshot_id"]
    assert receipt["errors"] == (
        ["dependency:genome:artifact_content_hash_mismatch"] if tampered else [])
