"""Synthetic bounded metadata captures, not target source or runtime proof."""
from copy import deepcopy
from dataclasses import FrozenInstanceError
import hashlib
import json
from pathlib import Path
import sys

import pytest

from tools.core import external_generation_locator as locator
from tools.core import json_io
from tools.core.json_syntax import DuplicateJSONKeyError


def _wire(payload):
    return json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def _fixture(tmp_path):
    root, target = tmp_path / 'output', tmp_path / 'declared-project'
    generation = root / 'generations' / 'owned-001'
    generation.mkdir(parents=True)
    manifest = {'meta': {'kind': 'external_target_generation'}, 'run_id': 'owned-001',
        'state': 'VALIDATED', 'target_root': str(target), 'sqlite': {'sha256': 'fixture'}}
    pointer = {'meta': {'kind': 'external_target_current_generation'},
        'run_id': 'owned-001', 'generation_path': 'generations/owned-001',
        'generation_manifest_sha256': '', 'sqlite': deepcopy(manifest['sqlite'])}
    ctx = dict(root=root, target=target, generation=generation,
               pointer=pointer, manifest=manifest)
    _save(ctx)
    return ctx


def _save(ctx):
    content = _wire(ctx['manifest'])
    (ctx['generation'] / 'generation.json').write_bytes(content)
    ctx['pointer']['generation_manifest_sha256'] = hashlib.sha256(content).hexdigest()
    (ctx['root'] / 'current.json').write_bytes(_wire(ctx['pointer']))


def _capture(ctx, **limits):
    sizes = [len(_wire(ctx['pointer'])), len(_wire(ctx['manifest']))]
    return locator.capture_current_external_target_generation(ctx['root'],
        expected_target_root=ctx['target'],
        maximum_document_bytes=limits.get('document', max(sizes)),
        maximum_total_bytes=limits.get('total', sum(sizes)))


def _refused(ctx, code, **limits):
    with pytest.raises(ValueError) as caught:
        _capture(ctx, **limits)
    assert caught.value.args[0] == code


def _trace(monkeypatch, after_open=None, after_read=None):
    original = Path.open
    events = []
    class Probe:
        def __init__(self, path, stream):
            self.path, self.stream = path, stream
        def __enter__(self):
            if after_open: after_open(self.path)
            return self
        def __exit__(self, *args):
            return self.stream.__exit__(*args)
        def read(self, size):
            value = self.stream.read(size)
            events.append((self.path, size, len(value)))
            if after_read: after_read(self.path)
            return value
    def opened(path, mode='r', *args, **kwargs):
        stream = original(path, mode, *args, **kwargs)
        return Probe(path, stream) if mode == 'rb' else stream
    monkeypatch.setattr(Path, 'open', opened)
    return events


def test_exact_generation(tmp_path):
    ctx = _fixture(tmp_path)
    result = _capture(ctx)
    generation, pointer, reason = locator.resolve_current_external_target_generation(
        ctx['root'], expected_target_root=ctx['target'])
    assert generation == result.generation and result.pointer == pointer
    assert reason == 'validated_current'
    assert result.pointer_sha256 == hashlib.sha256(_wire(ctx['pointer'])).hexdigest()
    assert result.manifest_sha256 == hashlib.sha256(_wire(ctx['manifest'])).hexdigest()
    assert result.total_bytes == len(_wire(ctx['pointer'])) + len(_wire(ctx['manifest']))


def test_per_document_exact_limit(tmp_path):
    path = tmp_path / 'unicode.json'
    content = b'\xef\xbb\xbf' + _wire({'label': '源'})
    path.write_bytes(content)
    result = json_io.load_json_object_bounded_with_identity(path,
        maximum_bytes=len(content), remaining_bytes=len(content))
    assert result.data == {'label': '源'}
    assert result.byte_count == len(content)
    assert result.content_sha256 == hashlib.sha256(content).hexdigest()


def test_per_document_overflow(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    events = _trace(monkeypatch)
    def forbidden(*args, **kwargs):
        raise AssertionError('Overflow must precede decoding')
    monkeypatch.setattr(json_io, 'loads_json_strict', forbidden)
    size = len(_wire(ctx['pointer']))
    _refused(ctx, 'bounded_json_byte_budget_exceeded', document=size - 1)
    assert len(events) == 1 and events[0][1:] == (size, size)


def test_aggregate_overflow(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    events = _trace(monkeypatch)
    first, second = len(_wire(ctx['pointer'])), len(_wire(ctx['manifest']))
    _refused(ctx, 'bounded_json_byte_budget_exceeded', total=first + second - 1)
    assert len(events) == 2
    assert sum(e[2] for e in events) == first + second
    assert events[1][1] == second  # remaining quota plus one overflow byte
    events.clear()
    _refused(ctx, 'bounded_json_byte_budget_exceeded', total=first)
    assert len(events) == 1  # exhausted aggregate never opens the manifest


def test_invalid_limits(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('Invalid limits must precede IO')
    monkeypatch.setattr(Path, 'open', forbidden)
    path = tmp_path / 'missing.json'
    for value in (True, 0, -1, 1.5, '100'):
        for kwargs in ({'maximum_bytes': value, 'remaining_bytes': 100},
                       {'maximum_bytes': 100, 'remaining_bytes': value}):
            with pytest.raises(ValueError) as caught:
                json_io.load_json_object_bounded_with_identity(path, **kwargs)
            assert caught.value.args[0] == 'bounded_json_limits_invalid'
    with pytest.raises(ValueError) as caught:
        json_io.load_json_object_bounded_with_identity(path,
            maximum_bytes=sys.maxsize, remaining_bytes=sys.maxsize)
    assert caught.value.args[0] == 'bounded_json_limit_not_representable'


def test_growing_file(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    current = ctx['root'] / 'current.json'
    original_size = len(_wire(ctx['pointer']))
    def grow(path):
        if path.name == 'current.json':
            current.write_bytes(_wire(ctx['pointer']) + b' ' * 1000)
    events = _trace(monkeypatch, after_open=grow)
    _refused(ctx, 'bounded_json_byte_budget_exceeded', document=original_size)
    assert len(events) == 1 and events[0][2] == original_size + 1


def test_missing_pointer(tmp_path):
    ctx = _fixture(tmp_path)
    (ctx['root'] / 'current.json').unlink()
    with pytest.raises(FileNotFoundError):
        _capture(ctx)


def test_missing_manifest(tmp_path):
    ctx = _fixture(tmp_path)
    path = ctx['generation'] / 'generation.json'
    path.unlink()
    with pytest.raises(FileNotFoundError):
        _capture(ctx)
    path.mkdir()
    with pytest.raises(FileNotFoundError):
        _capture(ctx)


def test_malformed_json(tmp_path):
    ctx = _fixture(tmp_path)
    (ctx['root'] / 'current.json').write_bytes(b'{')
    with pytest.raises(json.JSONDecodeError):
        _capture(ctx)


def test_duplicate_keys(tmp_path):
    ctx = _fixture(tmp_path)
    current = ctx['root'] / 'current.json'
    current.write_bytes(b'{"meta":{},"meta":{}}')
    with pytest.raises(DuplicateJSONKeyError):
        _capture(ctx)
    _save(ctx)
    (ctx['generation'] / 'generation.json').write_bytes(b'{"state":0,"state":1}')
    with pytest.raises(DuplicateJSONKeyError):
        _capture(ctx)


def test_nonobject_root(tmp_path):
    ctx = _fixture(tmp_path)
    for content in (b'[]', b'null', b'3', b'"text"'):
        (ctx['root'] / 'current.json').write_bytes(content)
        _refused(ctx, 'bounded_json_object_required')


def test_pointer_kind(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['pointer']['meta']['kind'] = 'another_kind'
    _save(ctx)
    _refused(ctx, 'current_pointer_kind_invalid')


def test_manifest_kind(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['manifest']['meta']['kind'] = 'another_kind'
    _save(ctx)
    _refused(ctx, 'current_generation_kind_invalid')


def test_run_id_path(tmp_path):
    ctx = _fixture(tmp_path)
    original = deepcopy(ctx['pointer'])
    ctx['pointer']['run_id'] = '../escape'
    _save(ctx)
    _refused(ctx, 'current_run_id_invalid')
    ctx['pointer'] = original
    ctx['pointer']['generation_path'] = 'generations/../escape'
    _save(ctx)
    _refused(ctx, 'current_generation_path_mismatch')


def test_generation_confinement(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    original = Path.resolve
    def redirected(path, *args, **kwargs):
        return tmp_path / 'outside' if path == ctx['generation'] else original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'resolve', redirected)
    with pytest.raises(ValueError):
        _capture(ctx)


def test_target_identity(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    ctx['manifest']['target_root'] = str(tmp_path / 'different-project')
    _save(ctx)
    _refused(ctx, 'current_generation_target_mismatch')
    def forbidden(*args, **kwargs):
        raise AssertionError('Missing expected target must precede read')
    monkeypatch.setattr(Path, 'open', forbidden)
    with pytest.raises(ValueError) as caught:
        locator.capture_current_external_target_generation(ctx['root'],
            expected_target_root=None, maximum_document_bytes=100, maximum_total_bytes=200)
    assert caught.value.args[0] == 'bounded_generation_expected_target_required'


def test_generation_state(tmp_path):
    ctx = _fixture(tmp_path)
    for field, value in (('state', 'COMPLETED'), ('run_id', 'different')):
        original = deepcopy(ctx['manifest'])
        ctx['manifest'][field] = value
        _save(ctx)
        _refused(ctx, 'current_generation_not_validated')
        ctx['manifest'] = original


def test_manifest_digest(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['pointer']['generation_manifest_sha256'] = '0' * 64
    (ctx['root'] / 'current.json').write_bytes(_wire(ctx['pointer']))
    _refused(ctx, 'current_generation_manifest_identity_mismatch')


def test_sqlite_identity(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['pointer']['sqlite'] = {'sha256': 'different'}
    _save(ctx)
    _refused(ctx, 'current_sqlite_identity_mismatch')


def test_manifest_only_diagnostic(tmp_path):
    ctx = _fixture(tmp_path)
    ctx['pointer']['recorded_typescript_diagnostic'] = {'id': 'pointer-only'}
    _save(ctx)
    result = _capture(ctx)
    assert 'recorded_typescript_diagnostic' not in result.pointer
    assert result.pointer_sha256 != hashlib.sha256(result.pointer_json.encode()).hexdigest()
    ctx['manifest']['recorded_typescript_diagnostic'] = {'id': 'verified-manifest'}
    _save(ctx)
    assert _capture(ctx).pointer['recorded_typescript_diagnostic'] == {'id': 'verified-manifest'}


def test_one_capture(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    events = _trace(monkeypatch)
    result = _capture(ctx)
    assert [e[0].name for e in events] == ['current.json', 'generation.json']
    assert [e[2] for e in events] == [result.pointer_bytes, result.manifest_bytes]
    assert sum(e[2] for e in events) == result.total_bytes


def test_pointer_replacement(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    new_pointer = deepcopy(ctx['pointer'])
    new_pointer['run_id'] = 'later'
    new_pointer['generation_path'] = 'generations/later'
    def replace(path):
        if path.name == 'current.json':
            (ctx['root'] / 'current.json').write_bytes(_wire(new_pointer))
    events = _trace(monkeypatch, after_read=replace)
    result = _capture(ctx)
    assert result.generation == ctx['generation'] and result.pointer['run_id'] == 'owned-001'
    assert len(events) == 2  # no second pointer follow or retry


def test_detached_result(tmp_path):
    ctx = _fixture(tmp_path)
    result = _capture(ctx)
    changed = result.pointer
    changed['sqlite']['sha256'] = 'mutated'
    assert result.pointer['sqlite']['sha256'] == 'fixture'
    assert _capture(ctx).pointer == result.pointer
    with pytest.raises(FrozenInstanceError):
        result.pointer_sha256 = 'forged'


def test_default_compatibility(tmp_path, monkeypatch):
    ctx = _fixture(tmp_path)
    def forbidden(*args, **kwargs):
        raise AssertionError('Default resolver must not call bounded mode')
    monkeypatch.setattr(locator, 'capture_current_external_target_generation', forbidden)
    current = ctx['root'] / 'current.json'
    content = _wire(ctx['pointer'])
    current.write_bytes(b'{"run_id":"ignored",' + content[1:])
    generation, pointer, reason = locator.resolve_current_external_target_generation(
        ctx['root'], expected_target_root=ctx['target'])
    assert generation == ctx['generation'] and pointer['run_id'] == 'owned-001'
    assert reason == 'validated_current'


@pytest.mark.parametrize("case", ["aliases", "fresh_lineage", "cold_lower_owners"])
def test_lower_json_dependency_owner_compatibility(case, tmp_path, monkeypatch):
    from tools.core import bounded_json_io as ordinary
    from tools.core import analysis_snapshot_policy as policy
    from tools.core import json_io
    if case == "aliases":
        assert json_io.BoundedJSONObjectRead is ordinary.BoundedJSONObjectRead
        assert json_io.load_json_object_bounded_with_identity is ordinary.load_json_object_bounded_with_identity
        return
    if case == "fresh_lineage":
        path = tmp_path / "lineage.json"
        path.write_text('{"value": 1}', encoding="utf-8")
        monkeypatch.setattr(policy, "CONTRACT_PATH", path)
        first = policy.load_lineage_contract()
        first["value"] = "local mutation"
        assert policy.load_lineage_contract() == {"value": 1}
        path.write_text('[]', encoding="utf-8")
        with pytest.raises(ValueError, match="root must be a JSON object"):
            policy.load_lineage_contract()
        return
    import subprocess
    import sys
    result = subprocess.run(
        [sys.executable, "-B", "-c",
         "import sys; import tools.core.bounded_json_io; import tools.core.analysis_snapshot_policy; "
         "assert 'tools.core.config' not in sys.modules; assert 'tools.core.artifact_store' not in sys.modules"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, result.stderr
