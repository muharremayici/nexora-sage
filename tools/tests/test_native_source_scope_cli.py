"""Synthetic CLI, lineage and private consumption; no real target/tool calls."""
from copy import deepcopy
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess

import pytest

from tools import ingest_native_run_logs as cli
from tools.core import native_eslint_brief as brief
from tools.core import native_run_log_ingestion as native
from tools.core.artifact_validator import validate_payload
from tools.core.atlas_integrity import payload_sha256
from tools.tests.test_native_source_scope import (
    PROFILE, SCOPE, _case, _ingest, _lineage, _wire,
)
from tools.tests.test_native_atlas_review_context import _namespace


def _argv(ctx):
    return ['--target-root', str(ctx['target']), '--bundle-root', str(ctx['bundle']),
        '--manifest', 'manifest.json', '--diagnostic-format', 'eslint_9_39_1_json_v1',
        '--source-binding-profile', PROFILE, '--atlas-target-dir', str(ctx['root']),
        '--atlas-raw-dir', str(ctx['raw']), '--atlas-project', 'MAIN',
        '--output', str(ctx['receipt_path']), '--maximum-atlas-bytes', '1000000',
        '--maximum-atlas-document-bytes', '1000000', '--maximum-atlas-parts', '16',
        '--maximum-atlas-total-bytes', '4000000']


def _remove(argv, flag):
    i = argv.index(flag); del argv[i:i+2]


@pytest.mark.parametrize('variation', ['namespace', 'raw', 'project', 'output', 'bytes', 'document',
    'parts', 'total', 'zero', 'negative', 'huge', 'wildcard'])
def test_v2_cli_options_refuse_before_namespace_or_input_io(tmp_path, monkeypatch, variation):
    ctx = _case(tmp_path); argv = _argv(ctx)
    flags = {'namespace': '--atlas-target-dir', 'raw': '--atlas-raw-dir', 'project': '--atlas-project',
        'output': '--output', 'bytes': '--maximum-atlas-bytes', 'document': '--maximum-atlas-document-bytes',
        'parts': '--maximum-atlas-parts', 'total': '--maximum-atlas-total-bytes'}
    if variation in flags: _remove(argv, flags[variation])
    elif variation == 'wildcard': argv[argv.index('--atlas-project')+1] = '*'
    else: argv[argv.index('--maximum-atlas-bytes')+1] = {'zero': '0', 'negative': '-1', 'huge': '9'*200}[variation]
    from tools.core import external_generation_locator
    def forbidden(*args, **kwargs): pytest.fail('Invalid CLI options attempted input acquisition')
    monkeypatch.setattr(external_generation_locator, 'capture_current_external_target_generation', forbidden)
    monkeypatch.setattr(cli, 'ingest_native_run_logs', forbidden)
    with pytest.raises(SystemExit) as caught: cli.main(argv)
    assert caught.value.code == 2 and not ctx['receipt_path'].exists()


@pytest.mark.parametrize('output_format', ['summary', 'brief'])
def test_v2_cli_uses_current_generation_and_new_companions_only(tmp_path, capsys, output_format):
    ctx = _case(tmp_path); before = {p: p.read_bytes() for p in
        [ctx['database'], ctx['root']/'current.json', ctx['generation']/'generation.json', ctx['bundle']/'manifest.json']}
    assert cli.main(_argv(ctx) + ['--format', output_format]) == 0
    output = capsys.readouterr().out
    receipt = json.loads(ctx['receipt_path'].read_bytes()); lineage = json.loads(ctx['lineage_path'].read_bytes())
    assert receipt['atlas_source_correspondence']['status'] == 'MATCH'
    assert lineage['status'] == 'COMPLETE' and lineage['artifact_sha256'] == payload_sha256(receipt)
    assert SCOPE in output
    assert all(p.read_bytes() == value for p, value in before.items())


@pytest.mark.parametrize('variation', ['occupied', 'foreign_raw'])
def test_v2_cli_never_retags_existing_or_foreign_generation(tmp_path, variation):
    ctx = _case(tmp_path); argv = _argv(ctx)
    if variation == 'occupied': ctx['receipt_path'].write_bytes(b'preserved-old-receipt')
    else: argv[argv.index('--atlas-raw-dir')+1] = str(ctx['root'] / 'foreign' / '.raw')
    with pytest.raises(SystemExit) as caught: cli.main(argv)
    assert caught.value.code == 2
    if variation == 'occupied': assert ctx['receipt_path'].read_bytes() == b'preserved-old-receipt'
    assert not ctx['lineage_path'].exists()


def _held(ctx):
    receipt = _ingest(ctx); lineage = _lineage(ctx, receipt)
    assert lineage['status'] == 'COMPLETE'
    return dict(receipt=receipt, lineage=lineage, atlas=ctx['atlas'], atlas_commit=ctx['commit'],
        project='MAIN', target_root_sha256=receipt['identities']['target_root_sha256'],
        native_source_scope_context=ctx['context'])


def _save(ctx, held):
    for key in ['receipt', 'lineage']:
        ctx[key+'_path'].write_bytes(_wire(held[key]))


def _private(ctx):
    return brief._capture_eslint_review_context(target_dir=ctx['root'], expected_target_root=ctx['target'],
        project='MAIN', maximum_document_bytes=1000000, maximum_total_bytes=4000000,
        maximum_atlas_bytes=1000000, maximum_parts=16)


@pytest.mark.parametrize('indexed', [False, True])
def test_private_view_keeps_evidence_roles_and_nonpromotion(tmp_path, indexed):
    ctx = _case(tmp_path, indexed_test=indexed); held = _held(ctx); _save(ctx, held)
    result = _private(ctx)
    assert result['status'] == 'BOUND', result
    assert 'role=declared_test' in result['brief'] and 'role=indexed_source' in result['brief']
    assert ('evidence=atlas_source_text' if indexed else 'evidence=atlas_declared_test_bytes') in result['brief']
    assert result['authority'] == held['receipt']['authority']
    assert result['scope'] == SCOPE


def test_private_capture_does_not_read_target_or_start_tools(tmp_path, monkeypatch):
    ctx = _case(tmp_path); held = _held(ctx); _save(ctx, held)
    opened = Path.open
    def guarded(path, *args, **kwargs):
        plain = str(path).removeprefix('\\\\?\\')
        assert not plain.startswith(str(ctx['target'])) and not plain.startswith(str(ctx['bundle']))
        return opened(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', guarded)
    def forbidden(*args, **kwargs): pytest.fail('Private view attempted producer or target execution')
    monkeypatch.setattr(native, 'ingest_native_run_logs', forbidden)
    monkeypatch.setattr(subprocess, 'run', forbidden)
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    assert _private(ctx)['status'] == 'BOUND'


@pytest.mark.parametrize('variation', ['role', 'omitted_test', 'source_index', 'context'])
def test_rehashed_receipt_cannot_launder_invalid_source_scope(tmp_path, variation):
    ctx = _case(tmp_path); held = _held(ctx)
    source = held['receipt']['atlas_source_correspondence']
    if variation == 'role': source['sources'][1]['role'] = 'indexed_source'
    elif variation == 'omitted_test': source['sources'].pop()
    elif variation == 'source_index': source['sources'][1]['source_input_index'] = 0
    else: source['context']['namespace_pointer_sha256'] = '0'*64
    held['lineage']['artifact_sha256'] = payload_sha256(held['receipt'])
    result = brief._admit_eslint_review_context(**held)
    assert result['status'] in {'UNAVAILABLE', 'MISMATCH'} and result['brief'] is None


def test_native_primary_is_not_rescued_by_json_companion(tmp_path):
    ctx = _case(tmp_path); held = _held(ctx); _save(ctx, held)
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        conn.execute('INSERT INTO state_payloads VALUES (?,?,?,?,?,?,?,?)',
            (ctx['lineage_path'].stem, '{}', '0'*64, 2, 'inline_json', None, 0, 'synthetic'))
    _namespace(ctx)
    with pytest.raises(ValueError) as caught: _private(ctx)
    assert 'primary' in caught.value.args[0]


def test_legacy_mode_does_not_require_new_optional_schema(tmp_path, monkeypatch):
    ctx = _case(tmp_path)
    original = native.source_scope_policy
    def forbidden(*args): pytest.fail('Legacy path loaded v2 policy')
    monkeypatch.setattr(native, 'source_scope_policy', forbidden)
    receipt = native.ingest_native_run_logs(target_root=ctx['target'], bundle_root=ctx['bundle'],
        manifest_path='manifest.json', diagnostic_format='eslint_9_39_1_json_v1')
    assert 'atlas_source_correspondence' not in receipt
    assert brief.render_eslint_brief(receipt)
    monkeypatch.setattr(native, 'source_scope_policy', original)
    assert native.source_scope_policy(PROFILE)['all_inputs_required']


def test_role_labels_obey_whole_record_budget(tmp_path, monkeypatch):
    ctx = _case(tmp_path)
    results = json.loads((ctx['bundle'] / 'out.log').read_bytes())
    results[0]['messages'][0]['ruleId'] = 'x'*3000
    (ctx['bundle'] / 'out.log').write_bytes(_wire(results))
    from tools.tests.test_native_source_scope import _sha
    ctx['manifest']['stdout']['sha256'] = _sha(_wire(results))
    held = _held(ctx)
    policy = deepcopy(brief._contract()); policy['brief']['limits']['output_characters'] = 2048
    monkeypatch.setattr(brief, '_contract', lambda: policy)
    result = brief._admit_eslint_review_context(**held)
    assert result['status'] == 'BOUND'
    assert len(result['brief']) <= 2048
    assert 'x'*100 not in result['brief']
    assert result['brief'].endswith('\n')
    assert 'role=declared_' not in result['brief'] or 'role=declared_test' in result['brief']


@pytest.mark.parametrize('variation', ['missing_profile_context', 'invalid_raw_plane'])
def test_schema_executes_v2_refusal_guards(tmp_path, variation):
    ctx = _case(tmp_path); receipt = _ingest(ctx)
    source = receipt['atlas_source_correspondence']
    if variation == 'missing_profile_context': source.pop('context')
    else: source['sources'][1]['hash_basis'] = 'source_snapshot_text'
    assert validate_payload('native_run_log_receipt', receipt)
