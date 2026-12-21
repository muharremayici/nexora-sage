"""Held source association controls; synthetic captures never execute target tools."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess

from tools.core import native_eslint_brief as brief
from tools.core.analysis_snapshot_lineage import write_lineage_receipt
from tools.core.atlas_integrity import payload_sha256
from tools.tests.test_native_eslint_json import (
    _eslint_fixture, _eslint_message, _eslint_result, _eslint_run,
)
from tools.tests.test_native_run_log_ingestion import _native_atlas


def _capture(tmp_path, results=None):
    target, bundle, manifest = _eslint_fixture(tmp_path)
    atlas, commit = _native_atlas(target, manifest)
    rows = results(target) if results else [
        _eslint_result(target / '源.ts', [_eslint_message()])]
    receipt = _eslint_run(target, bundle, manifest, rows,
        atlas=atlas, atlas_commit=commit, atlas_project='MAIN')
    lineage = write_lineage_receipt(artifact_id='native_run_log_receipt',
        producer='tools.ingest_native_run_logs', artifact_payload=receipt,
        atlas=atlas, atlas_commit=commit, raw_dir=tmp_path / '.raw')
    assert lineage['status'] == 'COMPLETE'
    return dict(receipt=receipt, lineage=lineage, atlas=atlas, atlas_commit=commit,
        project='MAIN', target_root_sha256=receipt['identities']['target_root_sha256'])


def _admit(ctx):
    return brief._admit_eslint_review_context(**ctx)


def _rebind(ctx):
    # A matching payload digest alone must not launder inconsistent structure.
    ctx['lineage']['artifact_sha256'] = payload_sha256(ctx['receipt'])


def _refused(ctx):
    result = _admit(ctx)
    assert result['status'] in {'UNAVAILABLE', 'MISMATCH'}
    assert result['reason_codes'] and result['brief'] is None
    assert 'authority' not in result and 'receipt_sha256' not in result
    return result


def test_matching_context(tmp_path):
    ctx = _capture(tmp_path)
    view = _admit(ctx)
    assert view['status'] == 'BOUND' and view['reason_codes'] == []
    assert view['project'] == 'MAIN'
    assert view['scope'] == 'analysis_time_declared_source_text_only'
    assert view['atlas_snapshot_id'] == ctx['atlas_commit']['snapshot_id']
    assert view['receipt_sha256'] == payload_sha256(ctx['receipt'])
    assert 'result[0]' in view['brief']


def test_wrong_target(tmp_path):
    ctx = _capture(tmp_path)
    ctx['target_root_sha256'] = '0' * 64
    assert _refused(ctx)['reason_codes'] == ['selected_target_mismatch']


def test_wrong_project(tmp_path):
    ctx = _capture(tmp_path)
    ctx['atlas']['OTHER'] = deepcopy(ctx['atlas']['MAIN'])
    from tools.core.atlas_integrity import build_atlas_commit
    ctx['atlas_commit'] = build_atlas_commit(ctx['atlas'])
    ctx['project'] = 'OTHER'
    assert _refused(ctx)['reason_codes'] == ['selected_project_mismatch']


def test_ambiguous_selection(tmp_path):
    ctx = _capture(tmp_path)
    for project in (None, '*', ['MAIN']):
        ctx['project'] = project
        assert _refused(ctx)['reason_codes'] == ['atlas_context_unavailable']


def test_missing_lineage(tmp_path):
    ctx = _capture(tmp_path)
    ctx['lineage'] = None
    assert _refused(ctx)['status'] == 'UNAVAILABLE'


def test_blocked_lineage(tmp_path):
    ctx = _capture(tmp_path)
    ctx['lineage']['status'] = 'BLOCKED'
    ctx['lineage']['errors'] = ['fixture_unavailable']
    _refused(ctx)


def test_wrong_producer_or_artifact(tmp_path):
    ctx = _capture(tmp_path)
    original = deepcopy(ctx)
    ctx['lineage']['producer'] = 'tools.not_the_registered_producer'
    _refused(ctx)
    ctx = deepcopy(original)
    ctx['lineage']['artifact_id'] = 'not_the_registered_artifact'
    _refused(ctx)


def test_stale_snapshot(tmp_path):
    ctx = _capture(tmp_path)
    original = deepcopy(ctx)
    ctx['lineage']['atlas_snapshot_id'] = '0' * 64
    _refused(ctx)
    ctx = deepcopy(original)
    ctx['receipt']['atlas_source_correspondence']['atlas_snapshot_id'] = '0' * 64
    _rebind(ctx)
    assert _refused(ctx)['reason_codes'] == ['source_snapshot_mismatch']


def test_payload_tamper(tmp_path):
    ctx = _capture(tmp_path)
    ctx['receipt']['identities']['command_sha256'] = '0' * 64
    assert 'artifact_content_hash_mismatch' in _refused(ctx)['reason_codes']


def test_atlas_digest_mismatch(tmp_path):
    ctx = _capture(tmp_path)
    ctx['lineage']['atlas_sha256'] = '0' * 64
    assert _refused(ctx)['reason_codes'] == ['lineage_producer_or_atlas_mismatch']


def test_mutated_atlas(tmp_path):
    ctx = _capture(tmp_path)
    ctx['atlas']['MAIN']['files']['源.ts']['hash'] = '0' * 32
    assert _refused(ctx)['reason_codes'] == ['atlas_commit_mismatch']
    ctx['atlas_commit'] = None
    assert _refused(ctx)['reason_codes'] == ['atlas_context_unavailable']


def test_source_unavailable(tmp_path):
    ctx = _capture(tmp_path)
    del ctx['receipt']['atlas_source_correspondence']
    _rebind(ctx)
    _refused(ctx)
    ctx['receipt']['inputs']['source'] = []
    _rebind(ctx)
    _refused(ctx)


def test_partial_source_inventory(tmp_path):
    ctx = _capture(tmp_path)
    ctx['receipt']['atlas_source_correspondence']['sources'] = []
    _rebind(ctx)
    _refused(ctx)


def test_source_hash_mismatch(tmp_path):
    ctx = _capture(tmp_path)
    ctx['receipt']['atlas_source_correspondence']['sources'][0]['observed_text_hash'] = '0' * 32
    _rebind(ctx)
    assert _refused(ctx)['status'] == 'MISMATCH'


def test_policy_stream_input_joins(tmp_path):
    original = _capture(tmp_path)
    for key in ('parser_contract_sha256', 'run_sha256', 'streams_sha256',
                'input_observation_sha256'):
        ctx = deepcopy(original)
        ctx['receipt']['diagnostic_observations'][key] = '0' * 64
        _rebind(ctx)
        assert _refused(ctx)['reason_codes'] == ['inconsistent_receipt']


def test_result_indexes_counts(tmp_path):
    original = _capture(tmp_path)
    for field in ('source_input_index', 'result_index'):
        ctx = deepcopy(original)
        ctx['receipt']['diagnostic_observations']['file_results'][0][field] = 127
        _rebind(ctx)
        _refused(ctx)
    ctx = deepcopy(original)
    ctx['receipt']['diagnostic_observations']['file_results'][0]['reported_counts']['errorCount'] += 1
    _rebind(ctx)
    _refused(ctx)


def test_active_suppressed(tmp_path):
    ctx = _capture(tmp_path, lambda target: [_eslint_result(target / '源.ts',
        [_eslint_message()], [_eslint_message(suppressions=[
            {'kind': 'directive', 'justification': 'private-reason'}])])])
    text = _admit(ctx)['brief']
    assert 'active=1; suppressed=1' in text
    assert 'active[0]' in text and 'suppressed[0]' in text
    assert 'private-reason' not in text


def test_fatal_null_rule(tmp_path):
    ctx = _capture(tmp_path, lambda target: [_eslint_result(target / '源.ts',
        [{'ruleId': None, 'severity': 2, 'fatal': True, 'message': 'private-error'}])])
    text = _admit(ctx)['brief']
    assert 'rule=null severity=2 fatal=true' in text and 'private-error' not in text


def test_unresolved_identifier(tmp_path):
    ctx = _capture(tmp_path, lambda target: [
        _eslint_result('/private-host/outside.ts', [_eslint_message()])])
    text = _admit(ctx)['brief']
    assert 'unresolved_identifier_sha256=' in text and 'source_now=unknown' in text
    assert 'outside.ts' not in text and '/private-host' not in text


def test_reported_location(tmp_path):
    ctx = _capture(tmp_path)
    text = _admit(ctx)['brief']
    assert 'reported_position={' in text and 'line=1,column=2' in text
    assert 'reported_not_source_verified' in text
    assert 'source-verified' in text and 'not source-verified' in text


def test_authority_nonpromotion(tmp_path):
    ctx = _capture(tmp_path)
    view = _admit(ctx)
    assert view['authority'] == ctx['receipt']['authority']
    assert view['authority']['historical_execution'] == 'not_verified'
    assert view['authority']['atlas_binding'] == 'not_established'
    assert view['authority']['complete_inputs'] == 'not_established'
    assert view['authority']['release_or_gate_authority'] == 'none'
    view['authority']['historical_execution'] = 'changed-view'
    assert ctx['receipt']['authority']['historical_execution'] == 'not_verified'
    ctx['receipt']['authority']['historical_execution'] = 'verified'
    _rebind(ctx)
    _refused(ctx)


def test_empty_not_clean(tmp_path):
    ctx = _capture(tmp_path, lambda target: [])
    view = _admit(ctx)
    assert view['status'] == 'BOUND'
    assert 'active=0; suppressed=0' in view['brief']
    assert 'cleanliness: not_established' in view['brief']
    assert 'never establishes cleanliness' in view['brief']
    ctx['receipt'].pop('diagnostic_observations')
    _rebind(ctx)
    assert _refused(ctx)['reason_codes'] == ['invalid_receipt']


def test_no_io_or_mutation(tmp_path, monkeypatch):
    ctx = _capture(tmp_path)
    original = deepcopy(ctx)
    from tools.core import native_run_log_ingestion as ingestion
    def forbidden(*args, **kwargs):
        raise AssertionError('No target/log/command IO or second ingestion')
    def guard(method):
        def guarded(path, *args, **kwargs):
            assert not str(path).startswith(str(tmp_path))
            return method(path, *args, **kwargs)
        return guarded
    monkeypatch.setattr(ingestion, '_read', forbidden)
    monkeypatch.setattr(ingestion, 'ingest_native_run_logs', forbidden)
    monkeypatch.setattr(subprocess, 'run', forbidden)
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    for name in ('open', 'stat', 'resolve'):
        monkeypatch.setattr(Path, name, guard(getattr(Path, name)))
    assert _admit(ctx)['status'] == 'BOUND'
    assert ctx == original


def test_whole_record_budget(tmp_path):
    ctx = _capture(tmp_path, lambda target: [_eslint_result(target / '源.ts',
        [_eslint_message(), _eslint_message()]) for _ in range(10)])
    view = _admit(ctx)
    text = view['brief']
    assert view['status'] == 'BOUND' and len(text) <= 6000
    assert 'Shown result files: 8/10; omitted result files: 2' in text
    assert 'Shown diagnostic rows: 16/20; omitted diagnostic rows: 4' in text
    child = tmp_path / 'long-identifiers'
    child.mkdir()
    ctx = _capture(child, lambda target: [_eslint_result(target / '源.ts',
        [_eslint_message(ruleId='x' * 3000), _eslint_message()]) for _ in range(10)])
    text = _admit(ctx)['brief']
    assert len(text) <= 6000
    assert 'x' * 3000 in text or 'x' * 100 not in text
    assert text.endswith('.\n') and 'omitted diagnostic rows:' in text
