"""Synthetic opt-in identities, never a target runner or a framework coverage claim."""
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3

import pytest

from tools.core import native_run_log_ingestion as native
from tools.core.analysis_snapshot_lineage import write_lineage_receipt
from tools.core.artifact_registry import artifact_path_for_storage_root
from tools.core.artifact_validator import validate_payload
from tools.core.atlas_integrity import build_atlas_commit
from tools.core.external_generation_locator import capture_current_external_target_generation
from tools.core.native_source_scope import PROFILE, SCOPE, prepare_native_source_scope_context
from tools.tests.test_native_eslint_json import _eslint_fixture, _eslint_message, _eslint_result
from tools.tests.test_native_atlas_review_context import _namespace


def _wire(value):
    return json.dumps(value, ensure_ascii=False).encode('utf-8')


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _case(tmp_path, *, indexed_test=False, runner='vitest'):
    target, bundle, manifest = _eslint_fixture(tmp_path)
    source, test = b'export const value = 1;\r\n', b'import {value} from "../src/module";\r\n'
    for name, data in [('src/module.ts', source), ('tests/module.test.ts', test)]:
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    manifest['source_inputs'] = [dict(path=p, sha256=_sha(b)) for p, b in
        [('src/module.ts', source), ('tests/module.test.ts', test)]]
    rows = [_eslint_result(target / 'src/module.ts', [_eslint_message()]),
        _eslint_result(target / 'tests/module.test.ts', suppressed=[_eslint_message(
            severity=1, suppressions=[{'kind': 'directive', 'justification': 'synthetic'}])])]
    (bundle / 'out.log').write_bytes(_wire(rows))
    manifest['stdout']['sha256'] = _sha(_wire(rows))
    (bundle / 'manifest.json').write_bytes(_wire(manifest))
    files = {'module.ts': dict(hash=_sha(source), workspace_rel='src/module.ts', symbols=[])}
    if indexed_test:
        files['tests/module.test.ts'] = dict(hash=_sha(test), workspace_rel='tests/module.test.ts', symbols=[])
        files['src/module.ts'] = files.pop('module.ts')
    project = {'project': {'root': str(target if indexed_test else target / 'src')}, 'files': files,
        'declared_test_imports': {'version': 1, 'status': 'captured', 'runner': runner,
            'test_root': 'tests', 'test_files': 1,
            'declarations': {'package.json': 'a'*64} if runner == 'jest' else
                {'vitest.config.ts': 'a'*64, 'tsconfig.json': 'b'*64},
            'imports': [dict(test='tests/module.test.ts', test_sha256=_sha(test),
                source='src/module.ts', source_sha256=_sha(source))]}}
    root = tmp_path / 'external-output'
    generation = root / 'generations' / 'owned-001'
    raw, reports = generation / '.raw', generation / 'reports'
    raw.mkdir(parents=True); reports.mkdir()
    ctx = dict(target=target, bundle=bundle, manifest=manifest, atlas={'MAIN': project},
        root=root, generation=generation, raw=raw, database=raw / 'codemaps.db')
    ctx['receipt_path'] = artifact_path_for_storage_root(reports, 'native_run_log_receipt')
    ctx['lineage_path'] = artifact_path_for_storage_root(raw, 'native_run_log_receipt_analysis_snapshot_lineage')
    _store(ctx)
    return ctx


def _store(ctx):
    ctx['commit'] = build_atlas_commit(ctx['atlas'])
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        conn.execute('CREATE TABLE IF NOT EXISTS state_payloads (name TEXT PRIMARY KEY,payload TEXT,'
            'payload_sha TEXT,payload_bytes INTEGER,storage_mode TEXT,generation_id TEXT,'
            'part_count INTEGER,updated_at TEXT)')
        conn.execute('CREATE TABLE IF NOT EXISTS state_payload_parts (name TEXT,generation_id TEXT,'
            'part_index INTEGER,payload BLOB,payload_bytes INTEGER,payload_sha TEXT)')
        for name, data in [('atlas', ctx['atlas']), ('atlas_commit', ctx['commit'])]:
            body = _wire(data)
            conn.execute('INSERT OR REPLACE INTO state_payloads VALUES (?,?,?,?,?,?,?,?)',
                (name, body.decode('utf-8'), _sha(body), len(body), 'inline_json', None, 0, 'synthetic'))
    _namespace(ctx)
    namespace = capture_current_external_target_generation(ctx['root'], expected_target_root=ctx['target'],
        maximum_document_bytes=1000000, maximum_total_bytes=4000000)
    ctx['context'] = prepare_native_source_scope_context(namespace, ctx['target'])


def _ingest(ctx):
    (ctx['bundle'] / 'manifest.json').write_bytes(_wire(ctx['manifest']))
    ctx['commit'] = build_atlas_commit(ctx['atlas'])
    return native.ingest_native_run_logs(target_root=ctx['target'], bundle_root=ctx['bundle'],
        manifest_path='manifest.json', diagnostic_format='eslint_9_39_1_json_v1',
        atlas=ctx['atlas'], atlas_commit=ctx['commit'], atlas_project='MAIN',
        source_scope_profile=PROFILE, native_source_scope_context=ctx['context'])


def _lineage(ctx, receipt):
    return write_lineage_receipt(artifact_id='native_run_log_receipt', producer='tools.ingest_native_run_logs',
        artifact_payload=receipt, atlas=ctx['atlas'], atlas_commit=ctx['commit'], raw_dir=ctx['raw'],
        native_source_scope_context=ctx['context'])


def _matched(ctx, receipt):
    assert validate_payload('native_run_log_receipt', receipt) == []
    source = receipt['atlas_source_correspondence']
    assert source['status'] == 'MATCH', source
    assert source['scope'] == SCOPE
    assert native.native_source_errors(receipt, ctx['atlas'], native_source_scope_context=ctx['context']) == []
    assert _lineage(ctx, receipt)['status'] == 'COMPLETE'
    assert receipt['authority']['historical_execution'] == 'not_verified'
    assert receipt['authority']['atlas_binding'] == 'not_established'
    assert receipt['authority']['release_or_gate_authority'] == 'none'


@pytest.mark.parametrize('prefix', ['', 'src', 'packages/core/src', 'src-two'])
@pytest.mark.parametrize('algorithm', ['md5', 'sha256'])
def test_repository_prefix_and_source_hash_domain(tmp_path, prefix, algorithm):
    ctx = _case(tmp_path)
    name = (prefix + '/' if prefix else '') + 'module.ts'
    raw = b'\xef\xbb\xbfexport const value=1;\r\n'
    path = ctx['target'] / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
    ctx['manifest']['source_inputs'] = [dict(path=name, sha256=_sha(raw))]
    ctx['atlas']['MAIN'] = {'project': {'root': str(ctx['target'] / prefix)},
        'files': {'module.ts': dict(hash=hashlib.new(algorithm, raw).hexdigest(), workspace_rel=name)}}
    receipt = _ingest(ctx); _matched(ctx, receipt)
    row = receipt['atlas_source_correspondence']['sources'][0]
    assert row['file'] == name and row['project_file'] == 'module.ts'
    assert row['hash_basis'] == 'source_snapshot_text' and len(row['observed_hash']) == (32 if algorithm == 'md5' else 64)


@pytest.mark.parametrize('variation', ['foreign', 'relative', 'parent', 'prefix_collision', 'workspace_missing',
    'workspace_wrong', 'hash_missing', 'hash_sampled', 'file_missing', 'other_project'])
def test_mapping_refusals_do_not_guess_or_drop_inputs(tmp_path, variation):
    ctx = _case(tmp_path)
    project = ctx['atlas']['MAIN']; file = project['files']['module.ts']
    if variation == 'foreign': project['project']['root'] = str(ctx['target'].parent / 'another')
    elif variation == 'relative': project['project']['root'] = 'src'
    elif variation == 'parent': project['project']['root'] = str(ctx['target'] / '..' / 'target')
    elif variation == 'prefix_collision': project['project']['root'] = str(ctx['target'] / 'sr')
    elif variation == 'workspace_missing': file.pop('workspace_rel')
    elif variation == 'workspace_wrong': file['workspace_rel'] = 'elsewhere/module.ts'
    elif variation == 'hash_missing': file.pop('hash')
    elif variation == 'hash_sampled': file['hash'] = 'sampled'
    elif variation == 'file_missing': project['files'].clear()
    else: ctx['atlas'] = {'OTHER': project}
    receipt = _ingest(ctx)
    assert validate_payload('native_run_log_receipt', receipt) == []
    assert receipt['atlas_source_correspondence']['status'] != 'MATCH'
    assert len(receipt['inputs']['source']) == 2
    assert _lineage(ctx, receipt)['status'] == 'BLOCKED'


@pytest.mark.parametrize('field', ['repository_root', 'namespace_pointer_sha256', 'generation_manifest_sha256',
    'generation_sqlite_json', 'untyped', 'absent'])
def test_held_context_is_required_and_rechecked(tmp_path, field):
    ctx = _case(tmp_path); receipt = _ingest(ctx)
    if field == 'untyped': context = {'repository_root': str(ctx['target'])}
    elif field == 'absent': context = None
    else:
        value = ctx['target'].parent if field == 'repository_root' else '{}' if field == 'generation_sqlite_json' else '0'*64
        context = replace(ctx['context'], **{field: value})
    assert native.native_source_errors(receipt, ctx['atlas'], native_source_scope_context=context)


@pytest.mark.parametrize('runner', ['jest', 'vitest'])
@pytest.mark.parametrize('indexed', [False, True])
def test_test_role_uses_captured_bytes_without_claiming_ast(tmp_path, runner, indexed):
    ctx = _case(tmp_path, indexed_test=indexed, runner=runner)
    receipt = _ingest(ctx); _matched(ctx, receipt)
    row = receipt['atlas_source_correspondence']['sources'][1]
    assert row['role'] == 'declared_test' and row['role_evidence_sha256']
    assert row['evidence_plane'] == ('atlas_source_text' if indexed else 'atlas_declared_test_bytes')
    assert row['project_file'] == ('tests/module.test.ts' if indexed else None)


@pytest.mark.parametrize('variation', ['absent', 'uncaptured', 'runner', 'config', 'profile',
    'ambiguous', 'missing_hash', 'unsafe_source', 'wrong_witness', 'unrelated_suite'])
def test_suffix_or_partial_catalog_never_proves_test_identity(tmp_path, variation):
    ctx = _case(tmp_path); project = ctx['atlas']['MAIN']; inv = project['declared_test_imports']
    row = inv['imports'][0]
    if variation == 'absent': project.pop('declared_test_imports')
    elif variation == 'uncaptured': inv['status'] = 'unavailable'
    elif variation == 'runner': inv['runner'] = 'unknown'
    elif variation == 'config': inv['declarations'] = {'tsconfig.json': 'b'*64}
    elif variation == 'profile': inv['profile'] = 'universal'
    elif variation == 'ambiguous': inv['imports'].append({**row, 'test_sha256': '0'*64})
    elif variation == 'missing_hash': row.pop('test_sha256')
    elif variation == 'unsafe_source': row['source'] = '../other.ts'
    elif variation == 'wrong_witness': row['source_sha256'] = '0'*64
    else: row['test'] = 'tests/unrelated.test.ts'
    receipt = _ingest(ctx)
    assert validate_payload('native_run_log_receipt', receipt) == []
    assert receipt['atlas_source_correspondence']['status'] != 'MATCH'
    assert _lineage(ctx, receipt)['status'] == 'BLOCKED'


@pytest.mark.parametrize('variation', ['source_text', 'test_bytes', 'declared_test', 'config'])
def test_one_changed_input_blocks_whole_association(tmp_path, variation):
    ctx = _case(tmp_path)
    name = 'src/module.ts' if variation == 'source_text' else 'config.json' if variation == 'config' else 'tests/module.test.ts'
    (ctx['target'] / name).write_bytes(b'changed\r\n')
    if variation == 'declared_test': ctx['manifest']['source_inputs'][1]['sha256'] = _sha(b'changed\r\n')
    receipt = _ingest(ctx)
    assert receipt['atlas_source_correspondence']['status'] != 'MATCH'
    assert _lineage(ctx, receipt)['status'] == 'BLOCKED'


def test_same_input_read_and_original_identities_preserved(tmp_path, monkeypatch):
    ctx = _case(tmp_path); reads = []; original = native._read
    def read(path, *args):
        reads.append(path); return original(path, *args)
    monkeypatch.setattr(native, '_read', read)
    before = deepcopy(ctx['manifest']); receipt = _ingest(ctx)
    for source in before['source_inputs']:
        assert reads.count(ctx['target'] / source['path']) == 1
    assert before == ctx['manifest']
    legacy = native.ingest_native_run_logs(target_root=ctx['target'], bundle_root=ctx['bundle'], manifest_path='manifest.json',
        diagnostic_format='eslint_9_39_1_json_v1')
    assert receipt['identities'] == legacy['identities']
    assert receipt['streams'] == legacy['streams'] and receipt['diagnostic_observations'] == legacy['diagnostic_observations']


def test_metadata_budget_refuses_without_target_io(tmp_path, monkeypatch):
    ctx = _case(tmp_path); receipt = _ingest(ctx)
    from tools.core.native_source_scope import source_scope_errors
    policy = native.source_scope_policy(PROFILE)
    monkeypatch.setattr(Path, 'open', lambda *args, **kwargs: pytest.fail('Pure source recheck attempted IO'))
    assert source_scope_errors(receipt, ctx['atlas'], ctx['context'], policy, metadata_limit=1)


@pytest.mark.parametrize("case", ["invalid_receipt", "current_scope"])
def test_source_validation_owner_compatibility(case, tmp_path):
    from tools.core import native_source_scope as shared
    if case == "invalid_receipt":
        assert native.native_source_errors({}, {}) == ["native_receipt_invalid"]
        assert shared.native_source_errors({}, {}) == ["native_receipt_invalid"]
        return
    ctx = _case(tmp_path)
    receipt = _ingest(ctx)
    assert native.native_source_errors(receipt, ctx["atlas"], native_source_scope_context=ctx["context"]) == []
    assert shared.native_source_errors(receipt, ctx["atlas"], native_source_scope_context=ctx["context"]) == []
    assert _lineage(ctx, receipt)["status"] == "COMPLETE"
