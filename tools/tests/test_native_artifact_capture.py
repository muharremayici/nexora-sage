"""Synthetic read-only JSON companions; no current target or native execution."""
from copy import deepcopy
from contextlib import closing
from dataclasses import FrozenInstanceError
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess

import pytest

from tools.core import artifact_registry
from tools.core import db
from tools.core import json_io
from tools.core import native_run_log_ingestion as native
from tools.core.atlas_integrity import payload_sha256
from tools.core.unmanaged_atomic_io import native_filesystem_path
from tools.core.json_syntax import DuplicateJSONKeyError
from tools.tests.test_native_eslint_review_context import _capture as captured_fixture


def _wire(value, pretty=False):
    return json.dumps(value, ensure_ascii=False,
        **({'indent': 2} if pretty else {'separators': (',', ':')})).encode('utf-8')


def _fixture(tmp_path):
    inputs = tmp_path / 'fixture-inputs'
    inputs.mkdir()
    held = captured_fixture(inputs)
    root = tmp_path / 'external-output'
    generation = root / 'generations' / 'owned-001'
    raw, reports = generation / '.raw', generation / 'reports'
    raw.mkdir(parents=True)
    reports.mkdir()
    database = raw / 'codemaps.db'
    encoded = _wire(held['atlas'])
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute('CREATE TABLE state_payloads (name TEXT PRIMARY KEY, payload TEXT, '
            'payload_sha TEXT, payload_bytes INTEGER, storage_mode TEXT, '
            'generation_id TEXT, part_count INTEGER, updated_at TEXT)')
        conn.execute('INSERT INTO state_payloads VALUES (?,?,?,?,?,?,?,?)',
            ('atlas', encoded.decode(), hashlib.sha256(encoded).hexdigest(),
             len(encoded), 'inline_json', None, 0, 'synthetic'))
    ctx = dict(root=root, generation=generation, raw=raw, database=database,
        target=inputs / 'target', bundle=inputs / 'bundle',
        receipt=deepcopy(held['receipt']), lineage=deepcopy(held['lineage']))
    ctx['receipt_path'] = artifact_registry.artifact_path_for_storage_root(
        reports, 'native_run_log_receipt')
    ctx['lineage_path'] = artifact_registry.artifact_path_for_storage_root(
        raw, 'native_run_log_receipt_analysis_snapshot_lineage')
    _save_pair(ctx)
    _namespace(ctx)
    return ctx


def _save_pair(ctx):
    ctx['receipt_bytes'] = _wire(ctx['receipt'], pretty=True)
    ctx['lineage_bytes'] = _wire(ctx['lineage'], pretty=True)
    Path(native_filesystem_path(ctx['receipt_path'])).write_bytes(ctx['receipt_bytes'])
    Path(native_filesystem_path(ctx['lineage_path'])).write_bytes(ctx['lineage_bytes'])


def _namespace(ctx):
    sqlite = {'path': '.raw/codemaps.db',
              'sha256': hashlib.sha256(ctx['database'].read_bytes()).hexdigest()}
    manifest = {'meta': {'kind': 'external_target_generation'}, 'run_id': 'owned-001',
        'state': 'VALIDATED', 'target_root': str(ctx['target']), 'sqlite': sqlite}
    ctx['manifest_bytes'] = _wire(manifest)
    pointer = {'meta': {'kind': 'external_target_current_generation'},
        'run_id': 'owned-001', 'generation_path': 'generations/owned-001',
        'generation_manifest_sha256': hashlib.sha256(ctx['manifest_bytes']).hexdigest(),
        'sqlite': sqlite}
    ctx['pointer_bytes'] = _wire(pointer)
    (ctx['generation'] / 'generation.json').write_bytes(ctx['manifest_bytes'])
    (ctx['root'] / 'current.json').write_bytes(ctx['pointer_bytes'])


def _capture(ctx, **limits):
    sizes = [len(ctx[k]) for k in ('pointer_bytes', 'manifest_bytes',
                                   'receipt_bytes', 'lineage_bytes')]
    return native._capture_native_review_artifacts(
        target_dir=ctx['root'], expected_target_root=ctx['target'],
        maximum_document_bytes=limits.get('document', max(sizes)),
        maximum_total_bytes=limits.get('total', sum(sizes)))


def _primary(ctx, mode='inline_json'):
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        conn.execute('INSERT OR REPLACE INTO state_payloads VALUES (?,?,?,?,?,?,?,?)',
            (ctx['lineage_path'].stem, '{"canonical":true}',
             hashlib.sha256(b'{"canonical":true}').hexdigest(), 18,
             mode, None, 0, 'synthetic'))
    _namespace(ctx)


def _error(ctx, code):
    with pytest.raises(ValueError) as caught:
        _capture(ctx)
    assert caught.value.args[0] == code


def test_validated_scope(tmp_path):
    ctx = _fixture(tmp_path)
    pointer = json.loads(ctx['pointer_bytes'])
    pointer['meta']['kind'] = 'another_kind'
    (ctx['root'] / 'current.json').write_bytes(_wire(pointer))
    with pytest.raises(ValueError):
        _capture(ctx)
    _namespace(ctx)
    with pytest.raises(ValueError):
        native._capture_native_review_artifacts(target_dir=ctx['root'],
            expected_target_root=None, maximum_document_bytes=1000,
            maximum_total_bytes=4000)


def test_one_generation(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    original = Path.open
    events = []
    def opened(path, mode='r', *args, **kwargs):
        if mode == 'rb' and path.name in ('current.json', 'generation.json'):
            events.append(path.name)
        return original(path, mode, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', opened)
    result = _capture(ctx)
    assert result.generation == ctx['generation']
    assert events == ['current.json', 'generation.json']


def test_registered_paths(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    def forbidden(*args, **kwargs):
        raise AssertionError('No global artifact path or latest lookup')
    monkeypatch.setattr(artifact_registry, 'artifact_paths', forbidden)
    result = _capture(ctx)
    assert result.receipt == ctx['receipt'] and result.lineage == ctx['lineage']


def test_target_digest(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['receipt']['identities']['target_root_sha256'] = '0' * 64
    _save_pair(ctx)
    _error(ctx, 'native_review_target_mismatch')


def test_capture_identity(tmp_path):
    ctx = _fixture(tmp_path)
    result = _capture(ctx)
    assert result.receipt_file_sha256 == hashlib.sha256(ctx['receipt_bytes']).hexdigest()
    assert result.lineage_file_sha256 == hashlib.sha256(ctx['lineage_bytes']).hexdigest()
    assert result.receipt_payload_sha256 == payload_sha256(ctx['receipt'])
    assert result.receipt_file_sha256 != result.receipt_payload_sha256
    assert result.document_bytes == tuple(len(ctx[k]) for k in
        ('pointer_bytes', 'manifest_bytes', 'receipt_bytes', 'lineage_bytes'))


def test_document_budget(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    original = Path.open
    reads = []
    class Growing:
        def __init__(self, stream): self.stream = stream
        def __enter__(self):
            Path(native_filesystem_path(ctx['receipt_path'])).write_bytes(ctx['receipt_bytes'] + b' ' * 20000)
            return self
        def __exit__(self, *args): return self.stream.__exit__(*args)
        def read(self, size):
            value = self.stream.read(size)
            reads.append((size, len(value)))
            return value
    def opened(path, mode='r', *args, **kwargs):
        stream = original(path, mode, *args, **kwargs)
        return Growing(stream) if mode == 'rb' and path.name == ctx['receipt_path'].name else stream
    monkeypatch.setattr(Path, 'open', opened)
    with pytest.raises(ValueError) as caught:
        _capture(ctx)
    assert caught.value.args[0] == 'bounded_json_byte_budget_exceeded'
    assert len(reads) == 1 and reads[0][0] == reads[0][1]


def test_aggregate_budget(tmp_path):
    ctx = _fixture(tmp_path)
    total = sum(len(ctx[k]) for k in
        ('pointer_bytes', 'manifest_bytes', 'receipt_bytes', 'lineage_bytes'))
    with pytest.raises(ValueError) as caught:
        _capture(ctx, total=total - 1)
    assert caught.value.args[0] == 'bounded_json_byte_budget_exceeded'
    result = _capture(ctx, total=total)
    assert result.total_bytes == total
    with pytest.raises(ValueError):
        _capture(ctx, total=len(ctx['pointer_bytes']) + len(ctx['manifest_bytes']))


def test_json_admission(tmp_path):
    ctx = _fixture(tmp_path)
    for content, kind in [(b'{', json.JSONDecodeError),
                          (b'{"x":1,"x":2}', DuplicateJSONKeyError),
                          (b'[]', ValueError)]:
        Path(native_filesystem_path(ctx['receipt_path'])).write_bytes(content)
        with pytest.raises(kind):
            _capture(ctx)


def test_pair_digest(tmp_path):
    ctx = _fixture(tmp_path)
    original = deepcopy(ctx['lineage'])
    for field, value in (('artifact_sha256', '0' * 64),
                         ('atlas_snapshot_id', '0' * 64),
                         ('producer', 'tools.other_producer')):
        ctx['lineage'] = deepcopy(original)
        ctx['lineage'][field] = value
        _save_pair(ctx)
        _error(ctx, 'native_review_pair_not_bound')


def test_blocked_pair(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['lineage']['status'] = 'BLOCKED'
    ctx['lineage']['errors'] = ['synthetic_unavailable']
    _save_pair(ctx)
    _error(ctx, 'native_review_pair_not_bound')
    ctx['receipt']['summary']['status'] = 'REJECTED'
    _save_pair(ctx)
    with pytest.raises(ValueError):
        _capture(ctx)


def test_missing_report(tmp_path):
    ctx = _fixture(tmp_path)
    Path(native_filesystem_path(ctx['receipt_path'])).unlink()
    with pytest.raises(FileNotFoundError):
        _capture(ctx)


def test_missing_lineage(tmp_path):
    ctx = _fixture(tmp_path)
    Path(native_filesystem_path(ctx['lineage_path'])).unlink()
    with pytest.raises(FileNotFoundError):
        _capture(ctx)


def test_primary_present(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    original = Path.open
    def opened(path, mode='r', *args, **kwargs):
        if mode == 'rb' and path.name in (ctx['receipt_path'].name, ctx['lineage_path'].name):
            raise AssertionError('A primary cannot be bypassed with JSON')
        return original(path, mode, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', opened)
    for mode in ('inline_json', 'partitioned_json_v1'):
        _primary(ctx, mode)
        _error(ctx, 'native_review_primary_present_unsupported')


def test_primary_absent(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    original = json_io._raw_state_connection
    traces = []
    def connected(path):
        connection = original(path)
        connection.set_trace_callback(traces.append)
        return connection
    monkeypatch.setattr(json_io, '_raw_state_connection', connected)
    result = _capture(ctx)
    assert result.primary_observation == 'absent_in_same_read_snapshot'
    assert sum(sql == 'BEGIN' for sql in traces) == 1
    assert sum('SELECT 1 FROM state_payloads' in sql for sql in traces) == 1
    assert not any(word in sql.upper() for sql in traces for word in ('INSERT', 'UPDATE', 'CREATE'))


def test_corrupt_database(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['database'].write_bytes(b'not a SQLite database')
    with pytest.raises(sqlite3.DatabaseError):
        _capture(ctx)


def test_unsupported_schema(tmp_path):
    ctx = _fixture(tmp_path)
    with closing(sqlite3.connect(ctx['database'])) as connection, connection:
        connection.execute('DROP TABLE state_payloads')
    with pytest.raises(sqlite3.DatabaseError):
        _capture(ctx)


def test_read_only(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    original = json_io._raw_state_connection
    def connected(path):
        connection = original(path)
        if connection is None:
            return None
        with closing(connection.cursor()) as cursor:
            with pytest.raises(sqlite3.OperationalError):
                cursor.execute('CREATE TABLE forbidden_write(x)')
        return connection
    monkeypatch.setattr(json_io, '_raw_state_connection', connected)
    assert _capture(ctx).primary_observation == 'absent_in_same_read_snapshot'
    ctx['database'].unlink()
    with pytest.raises(FileNotFoundError):
        _capture(ctx)
    assert not ctx['database'].exists()


def test_no_payload_fetch(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    original = json_io._raw_state_connection
    reads = []
    def authorize(action, table, column, database, trigger):
        if action == sqlite3.SQLITE_READ:
            reads.append((table, column))
            if column == 'payload' or table == 'state_payload_parts':
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    def connected(path):
        connection = original(path)
        connection.set_authorizer(authorize)
        return connection
    monkeypatch.setattr(json_io, '_raw_state_connection', connected)
    _capture(ctx)
    assert reads and all(column != 'payload' for table, column in reads)


def test_scope_redirection(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    monkeypatch.setattr(db, 'get_current_tenant', lambda: 'other-scope')
    def forbidden(*args, **kwargs):
        raise AssertionError('Redirected scope must precede artifact IO')
    monkeypatch.setattr(Path, 'open', forbidden)
    _error(ctx, 'native_review_redirected_scope_unsupported')


def test_preserve_database(tmp_path):
    ctx = _fixture(tmp_path)
    paths = [ctx['database'], ctx['root'] / 'current.json',
             ctx['generation'] / 'generation.json']
    before = {p: p.read_bytes() for p in paths}
    _capture(ctx)
    assert all(p.read_bytes() == value for p, value in before.items())


def test_no_hidden_producers(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    from tools.core import analysis_snapshot_lineage as lineage
    from tools.core import artifact_store
    from tools.core import atlas_io
    def forbidden(*args, **kwargs):
        raise AssertionError('No source/log/producer/writer/Atlas operation')
    monkeypatch.setattr(native, 'ingest_native_run_logs', forbidden)
    monkeypatch.setattr(native, '_read', forbidden)
    monkeypatch.setattr(lineage, 'write_lineage_receipt', forbidden)
    monkeypatch.setattr(artifact_store.ArtifactStore, '_ensure_schema', forbidden)
    monkeypatch.setattr(artifact_store.ArtifactStore, 'save_raw', forbidden)
    monkeypatch.setattr(atlas_io, 'load_atlas_data_with_identity', forbidden)
    monkeypatch.setattr(json_io, 'load_raw_artifact_path', forbidden)
    monkeypatch.setattr(subprocess, 'run', forbidden)
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    original = Path.open
    def opened(path, *args, **kwargs):
        plain = str(path).removeprefix('\\\\?\\')
        assert not plain.startswith(str(ctx['target']))
        assert not plain.startswith(str(ctx['bundle']))
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', opened)
    _capture(ctx)


def test_no_retry(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    from tools.core import external_generation_locator
    original = external_generation_locator.capture_current_external_target_generation
    calls = []
    def observed(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)
    monkeypatch.setattr(external_generation_locator, 'capture_current_external_target_generation', observed)
    Path(native_filesystem_path(ctx['lineage_path'])).unlink()
    with pytest.raises(FileNotFoundError):
        _capture(ctx)
    assert calls == [1] and not Path(native_filesystem_path(ctx['lineage_path'])).exists()


def test_detached_pair(tmp_path):
    ctx = _fixture(tmp_path)
    result = _capture(ctx)
    changed = result.receipt
    changed['authority']['historical_execution'] = 'forged'
    assert result.receipt['authority']['historical_execution'] == 'not_verified'
    assert result.lineage == ctx['lineage']
    with pytest.raises(FrozenInstanceError):
        result.receipt_payload_sha256 = 'forged'


def test_default_compatibility(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    from tools.core.analysis_snapshot_lineage import load_lineage_receipt
    _primary(ctx)
    assert load_lineage_receipt(ctx['raw'], 'native_run_log_receipt') == {'canonical': True}
    _error(ctx, 'native_review_primary_present_unsupported')
    policy = deepcopy(native._contract())
    policy['review_capture']['retry'] = True
    monkeypatch.setattr(native, '_contract', lambda: policy)
    _error(ctx, 'native_review_capture_policy_invalid')
