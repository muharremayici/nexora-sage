"""Private synthetic Atlas/commit handoff; no actual target or MCP route."""
from contextlib import closing, contextmanager
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess

import pytest

from tools.core import atlas_io, db
from tools.core import native_eslint_brief as brief
from tools.core import native_run_log_ingestion as native
from tools.core.artifact_store import ArtifactStore, CorruptPartitionedPayloadError
from tools.core.atlas_integrity import build_atlas_commit, payload_sha256
from tools.core.json_syntax import DuplicateJSONKeyError
from tools.tests.test_native_artifact_capture import _fixture as pair_fixture


def _wire(value, pretty=False):
    return json.dumps(value, ensure_ascii=False,
        **({'indent': 2} if pretty else {'separators': (',', ':')})).encode('utf-8')


def _row(ctx, name, data, mode='inline_json', generation=None, parts=0, size=None, digest=None):
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        conn.execute('INSERT OR REPLACE INTO state_payloads VALUES (?,?,?,?,?,?,?,?)',
            (name, data.decode(), digest or hashlib.sha256(data).hexdigest(),
             len(data) if size is None else size, mode, generation, parts, 'synthetic'))


def _namespace(ctx):
    with closing(sqlite3.connect(ctx['database'])) as conn:
        row = conn.execute('SELECT payload_sha,payload_bytes,storage_mode,generation_id,'
            'part_count,updated_at FROM state_payloads WHERE name="atlas"').fetchone()
    declaration = dict(path='.raw/codemaps.db',
        sha256=hashlib.sha256(ctx['database'].read_bytes()).hexdigest(),
        atlas_payload_sha256=row[0], atlas_payload_bytes=row[1], atlas_storage_mode=row[2],
        atlas_generation_id=row[3] or None, atlas_part_count=row[4], atlas_updated_at=row[5])
    declaration.update(ctx.get('declaration_override', {}))
    manifest = dict(meta={'kind': 'external_target_generation'}, run_id='owned-001',
        state='VALIDATED', target_root=str(ctx['target']), sqlite=declaration)
    ctx['manifest_bytes'] = _wire(manifest)
    pointer = dict(meta={'kind': 'external_target_current_generation'}, run_id='owned-001',
        generation_path='generations/owned-001',
        generation_manifest_sha256=hashlib.sha256(ctx['manifest_bytes']).hexdigest(), sqlite=declaration)
    ctx['pointer_bytes'] = _wire(pointer)
    (ctx['generation'] / 'generation.json').write_bytes(ctx['manifest_bytes'])
    (ctx['root'] / 'current.json').write_bytes(ctx['pointer_bytes'])


def _atlas(ctx, data=None, partitioned=False, manifest_extra=''):
    data = _wire(ctx['atlas'], pretty=True) if data is None else data
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        conn.execute('DELETE FROM state_payload_parts')
    if not partitioned:
        _row(ctx, 'atlas', data)
    else:
        step = max(1, len(data)//3)
        parts = [data[i:i+step] for i in range(0, len(data), step)]
        digest = hashlib.sha256(data).hexdigest()
        manifest = {'__sage_partitioned_payload__': dict(format='partitioned_json_v1',
            generation_id='synthetic-parts', part_count=len(parts),
            payload_bytes=len(data), payload_sha256=digest)}
        if manifest_extra:
            manifest['padding'] = manifest_extra
        _row(ctx, 'atlas', _wire(manifest), 'partitioned_json_v1',
            'synthetic-parts', len(parts), len(data), digest)
        with closing(sqlite3.connect(ctx['database'])) as conn, conn:
            for index, part in enumerate(parts):
                conn.execute('INSERT INTO state_payload_parts VALUES (?,?,?,?,?,?)',
                    ('atlas','synthetic-parts',index,part,len(part),hashlib.sha256(part).hexdigest()))
    _namespace(ctx)


def _fixture(tmp_path, partitioned=False):
    ctx = pair_fixture(tmp_path)
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        ctx['atlas'] = json.loads(conn.execute('SELECT payload FROM state_payloads '
            'WHERE name="atlas"').fetchone()[0])
        conn.execute('CREATE TABLE state_payload_parts (name TEXT,generation_id TEXT,'
            'part_index INTEGER,payload BLOB,payload_bytes INTEGER,payload_sha TEXT)')
    ctx['commit'] = build_atlas_commit(ctx['atlas'])
    _row(ctx, 'atlas_commit', _wire(ctx['commit'], pretty=True))
    _atlas(ctx, partitioned=partitioned)
    return ctx


def _sizes(ctx):
    with closing(sqlite3.connect(ctx['database'])) as conn:
        atlas = conn.execute('SELECT payload_bytes,storage_mode,length(CAST(payload AS BLOB)) '
            'FROM state_payloads WHERE name="atlas"').fetchone()
        commit = conn.execute('SELECT payload_bytes FROM state_payloads '
            'WHERE name="atlas_commit"').fetchone()
    documents = [len(ctx[k]) for k in ('pointer_bytes','manifest_bytes','receipt_bytes','lineage_bytes')]
    overhead = atlas[2] if atlas[1]=='partitioned_json_v1' else 0
    return documents, atlas[0], sum(documents)+atlas[0]+overhead+(commit[0] if commit else 0)


def _kwargs(ctx, **overrides):
    docs, atlas, total = _sizes(ctx)
    result = dict(target_dir=ctx['root'],expected_target_root=ctx['target'],project='MAIN',
        maximum_document_bytes=max(docs + [len(_wire(ctx['commit'], pretty=True))]),
        maximum_total_bytes=total,maximum_atlas_bytes=atlas,maximum_parts=16)
    result.update(overrides)
    return result


def _run(ctx, **overrides):
    return brief._capture_eslint_review_context(**_kwargs(ctx, **overrides))


def _no_decode(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('Refusal must precede Atlas body materialization')
    monkeypatch.setattr(ArtifactStore, '_decode_atlas_stream', forbidden)


def test_inline_context(tmp_path):
    ctx = _fixture(tmp_path)
    result = _run(ctx)
    assert result['status']=='BOUND' and 'result[0]' in result['brief']
    assert result['atlas_snapshot_id']==ctx['lineage']['atlas_snapshot_id']
    assert 'atlas' not in result and 'atlas_commit' not in result


def test_partitioned_context(tmp_path):
    ctx = _fixture(tmp_path, True)
    result = _run(ctx)
    assert result['status']=='BOUND'
    assert result['capture_provenance']['atlas_identity'].startswith('sqlite:')


def test_exact_total(tmp_path):
    ctx = _fixture(tmp_path, True)
    assert _run(ctx)['capture_provenance']['total_input_bytes']==_sizes(ctx)[2]


def test_invalid_limits(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    _no_decode(monkeypatch)
    for key in ('maximum_document_bytes','maximum_total_bytes','maximum_atlas_bytes','maximum_parts'):
        for invalid in (None,False,0,-1):
            with pytest.raises(ValueError) as caught:
                _run(ctx, **{key:invalid})
            assert caught.value.args[0]=='atlas_review_limits_invalid'


def test_atlas_overflow(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path, True)
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='atlas_review_body_budget'):
        _run(ctx, maximum_atlas_bytes=_sizes(ctx)[1]-1)


def test_commit_overflow(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    commit = deepcopy(ctx['commit']);commit['padding']='x'*30000
    _row(ctx,'atlas_commit',_wire(commit))
    _namespace(ctx)
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='atlas_review_commit_budget'):
        _run(ctx)


def test_manifest_overflow(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path, True)
    _atlas(ctx, partitioned=True, manifest_extra='x'*30000)
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='atlas_review_partition_budget'):
        _run(ctx)


def test_part_overflow(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path, True)
    original = ArtifactStore.__init__
    def initialized(store,*args,**kwargs):
        original(store,*args,**kwargs)
        store.state_payload_part_size_bytes=1
    monkeypatch.setattr(ArtifactStore,'__init__',initialized)
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='atlas_review_partition_metadata'):
        _run(ctx)


def test_part_count_overflow(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path, True)
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='atlas_review_partition_budget'):
        _run(ctx, maximum_parts=1)


def test_aggregate_overflow(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='atlas_review_total_budget'):
        _run(ctx, maximum_total_bytes=_sizes(ctx)[2]-1)


def test_inconsistent_lengths(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path, True)
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        conn.execute('UPDATE state_payloads SET payload_bytes=payload_bytes+1 WHERE name="atlas"')
    _namespace(ctx)
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='atlas_review_partition_metadata'):
        _run(ctx)


def test_corrupt_partition(tmp_path):
    ctx = _fixture(tmp_path, True)
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        payload = conn.execute('SELECT payload FROM state_payload_parts WHERE part_index=0').fetchone()[0]
        conn.execute('UPDATE state_payload_parts SET payload=? WHERE part_index=0',
            (b'!'+payload[1:],))
    _namespace(ctx)
    with pytest.raises(CorruptPartitionedPayloadError):
        _run(ctx)


def test_invalid_json(tmp_path):
    ctx = _fixture(tmp_path)
    _atlas(ctx,b'{"a":1,"a":2}')
    with pytest.raises(DuplicateJSONKeyError):
        _run(ctx)
    _atlas(ctx)
    _row(ctx,'atlas_commit',b'[')
    _namespace(ctx)
    with pytest.raises(ValueError):
        _run(ctx)


def test_unsupported_storage(tmp_path):
    ctx = _fixture(tmp_path)
    _row(ctx,'atlas_commit',_wire(ctx['commit']),mode='unknown')
    _namespace(ctx)
    with pytest.raises(ValueError, match='atlas_review_commit_storage_unsupported'):
        _run(ctx)
    _row(ctx,'atlas_commit',_wire(ctx['commit']))
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        conn.execute('ALTER TABLE state_payloads RENAME COLUMN updated_at TO legacy_updated_at')
    with pytest.raises(ValueError, match='atlas_review_schema_unsupported'):
        _run(ctx)


def test_missing_commit(tmp_path):
    ctx = _fixture(tmp_path)
    with closing(sqlite3.connect(ctx['database'])) as conn, conn:
        conn.execute('DELETE FROM state_payloads WHERE name="atlas_commit"')
    _namespace(ctx)
    with pytest.raises(ValueError, match='atlas_review_commit_unavailable'):
        _run(ctx)


def test_row_identity(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    ctx['declaration_override']={'atlas_payload_sha256':'0'*64}
    _namespace(ctx)
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='atlas_review_generation_row_mismatch'):
        _run(ctx)


def test_identity_domains(tmp_path):
    ctx = _fixture(tmp_path)
    result = _run(ctx)
    assert result['status']=='BOUND'
    assert result['capture_provenance']['atlas_identity']!='sqlite:'+ctx['commit']['atlas_sha256']
    assert ctx['commit']['atlas_sha256']==payload_sha256(ctx['atlas'])


def test_commit_snapshot(tmp_path):
    ctx = _fixture(tmp_path)
    commit = deepcopy(ctx['commit']);commit['snapshot_id']='0'*64
    _row(ctx,'atlas_commit',_wire(commit))
    _namespace(ctx)
    result = _run(ctx)
    assert result['status']=='MISMATCH' and result['brief'] is None


def test_source_inventory(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['receipt']['atlas_source_correspondence']['sources'][0]['atlas_hash']='0'*64
    ctx['lineage']['artifact_sha256']=payload_sha256(ctx['receipt'])
    for key in ('receipt','lineage'):
        ctx[key+'_bytes']=_wire(ctx[key],pretty=True)
        ctx[key+'_path'].write_bytes(ctx[key+'_bytes'])
    _namespace(ctx)
    result = _run(ctx)
    assert result['status']=='MISMATCH' and result['brief'] is None
    assert result['reason_codes']==['declared_source_correspondence_mismatch']


def test_target_project(tmp_path):
    ctx = _fixture(tmp_path)
    assert _run(ctx,project='OTHER')['status']=='UNAVAILABLE'
    with pytest.raises(ValueError):
        _run(ctx,expected_target_root=ctx['target'].parent)
    for project in ('*',None,['MAIN']):
        with pytest.raises(ValueError, match='atlas_review_project_required'):
            _run(ctx,project=project)


def test_pointer_replacement(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    original = native._capture_native_review_artifacts
    calls=[]
    def captured(**kwargs):
        value=original(**kwargs);calls.append(1)
        (ctx['root']/'current.json').write_text('{}',encoding='utf-8')
        return value
    monkeypatch.setattr(native,'_capture_native_review_artifacts',captured)
    assert _run(ctx)['status']=='BOUND'
    assert len(calls)==1


def test_same_snapshot(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    with closing(sqlite3.connect(ctx['database'])) as conn:
        conn.execute('PRAGMA journal_mode=WAL')
    _namespace(ctx)
    original = ArtifactStore._decode_atlas_stream
    calls=[]
    def decoded(store,stream):
        value=original(store,stream)
        commit=deepcopy(ctx['commit']);commit['snapshot_id']='0'*64
        _row(ctx,'atlas_commit',_wire(commit))
        calls.append(1)
        return value
    monkeypatch.setattr(ArtifactStore,'_decode_atlas_stream',decoded)
    assert _run(ctx)['status']=='BOUND'
    assert calls==[1]


def test_confined_generation(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    ctx['declaration_override']={'path':'../codemaps.db'}
    _namespace(ctx)
    with pytest.raises(ValueError, match='atlas_review_generation_scope'):
        _run(ctx)
    ctx.pop('declaration_override');_namespace(ctx)
    original=native._capture_native_review_artifacts
    def captured(**kwargs):
        value=original(**kwargs)
        return replace(value,generation=value.generation/'..'/'owned-001')
    monkeypatch.setattr(native,'_capture_native_review_artifacts',captured)
    with pytest.raises(ValueError, match='atlas_review_generation_scope'):
        _run(ctx)


def test_tenant_redirection(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    monkeypatch.setattr(db,'get_current_tenant',lambda:'other-scope')
    _no_decode(monkeypatch)
    with pytest.raises(ValueError, match='native_review_redirected_scope_unsupported'):
        _run(ctx)


def test_resources_closed(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path, True)
    from tools.core.db import SQLiteManager
    from tools.core import artifact_store
    original=SQLiteManager.get_read_only_connection
    connections=[];spools=[]
    @contextmanager
    def opened(manager):
        with original(manager) as conn:
            connections.append(conn)
            yield conn
    spool_factory=artifact_store.tempfile.SpooledTemporaryFile
    def spool(*args,**kwargs):
        value=spool_factory(*args,**kwargs);spools.append(value);return value
    monkeypatch.setattr(SQLiteManager,'get_read_only_connection',opened)
    monkeypatch.setattr(artifact_store.tempfile,'SpooledTemporaryFile',spool)
    assert _run(ctx)['status']=='BOUND'
    _row(ctx,'atlas_commit',b'[');_namespace(ctx)
    with pytest.raises(ValueError):
        _run(ctx)
    assert spools and all(x.closed for x in spools)
    for conn in connections:
        with pytest.raises(sqlite3.ProgrammingError):
            conn.execute('SELECT 1')


def test_no_hidden_work(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    from tools.core import analysis_snapshot_lineage, external_target_generation
    def forbidden(*args,**kwargs):
        raise AssertionError('No producer, writer, default fallback or target command')
    for owner,name in [(native,'ingest_native_run_logs'),(native,'_read'),
            (ArtifactStore,'_ensure_schema'),(ArtifactStore,'save_raw'),
            (analysis_snapshot_lineage,'write_lineage_receipt'),
            (external_target_generation,'finalize_external_target_generation'),
            (atlas_io,'load_atlas_data_with_identity'),(subprocess,'run'),(subprocess,'Popen')]:
        monkeypatch.setattr(owner,name,forbidden)
    opened=Path.open
    def guarded(path,*args,**kwargs):
        plain=str(path).removeprefix('\\\\?\\')
        assert not plain.startswith(str(ctx['target']))
        assert not plain.startswith(str(ctx['bundle']))
        return opened(path,*args,**kwargs)
    monkeypatch.setattr(Path,'open',guarded)
    assert _run(ctx)['status']=='BOUND'


def test_authority_preserved(tmp_path):
    ctx = _fixture(tmp_path)
    result=_run(ctx)
    assert result['status']=='BOUND'
    assert result['authority']==ctx['receipt']['authority']
    assert result['authority']['historical_execution']=='not_verified'
    assert result['authority']['atlas_binding']=='not_established'
    assert result['authority']['complete_inputs']=='not_established'
    assert result['authority']['release_or_gate_authority']=='none'


def test_default_compatibility(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    result=atlas_io.load_atlas_data_with_identity(ctx['raw'])
    assert result.primary_verified and result.data==ctx['atlas']
    captured=native._capture_native_review_artifacts(target_dir=ctx['root'],
        expected_target_root=ctx['target'],maximum_document_bytes=max(_sizes(ctx)[0]),
        maximum_total_bytes=sum(_sizes(ctx)[0]))
    assert captured.primary_observation=='absent_in_same_read_snapshot'
    policy=deepcopy(brief._contract());policy['atlas_review_context']['mcp_enabled']=True
    monkeypatch.setattr(brief,'_contract',lambda:policy)
    with pytest.raises(ValueError, match='atlas_review_policy_invalid'):
        _run(ctx)
