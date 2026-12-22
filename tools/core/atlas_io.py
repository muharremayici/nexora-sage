from __future__ import annotations

from typing import Any, Dict
from pathlib import Path
from dataclasses import dataclass, field
import hashlib
import json

from tools.core.config import RAW_DIR
from tools.core.json_io import load_raw_artifact_path
from tools.core.json_syntax import loads_json_strict, JSONSelectionLimitError, select_json_object_path_with_sha256, select_json_object_paths_with_sha256
from tools.core.unmanaged_atomic_io import native_filesystem_path


def _primary_read_verified(source: str, identity: str | None) -> bool:
    return source in {'sqlite_primary', 'json_primary'} and bool(identity)


@dataclass(frozen=True)
class AtlasRead:
    """Request-bound content provenance, not producer or runtime attestation.

    The data belongs to this read. Do not recertify mutable cached dictionaries
    using a separately read header, or reuse this across requests as freshness.
    """
    data: Dict
    identity: str | None
    source: str
    file_metadata_limit_bytes: int = 0

    @property
    def primary_verified(self) -> bool:
        return _primary_read_verified(self.source, self.identity)

    def file_metadata(self, project: str, rel_path: str) -> dict | None:
        if not self.primary_verified:
            return None
        project_data = self.data.get(project)
        files = project_data.get('files') if isinstance(project_data, dict) else None
        value = files.get(rel_path) if isinstance(files, dict) else None
        if isinstance(value, dict) and (self.file_metadata_limit_bytes < 1 or len(json.dumps(
                value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) > self.file_metadata_limit_bytes):
            raise JSONSelectionLimitError('Atlas file metadata exceeds the current primary read budget.')
        return value if isinstance(value, dict) else None


@dataclass(frozen=True)
class AtlasFileContextRead:
    """Detached metadata from one primary read, not live-source/producer truth.

    Accessors decode fresh copies of the owned immutable JSON. A returned dict
    can never mutate this read or recertify another primary. No packet/semantic
    admission follows from this internal read object. Unavailable reads retain
    no phase observation: costs are unknown, never fabricated as zero.
    """
    metadata_json: str | None = field(repr=False)
    identity: str | None
    source: str
    project_key: str = ''
    file_key: str = ''
    limit_bytes: int | None = None
    selection_phase_bytes: int | None = None
    handoff_phase_bytes: int | None = None

    @property
    def primary_verified(self) -> bool:
        return self.metadata_json is not None and _primary_read_verified(self.source, self.identity)

    @property
    def primary_store_scope_sha256(self) -> str | None:
        """Observed storage namespace, not origin, authorization or freshness."""
        if not self.primary_verified:
            return None
        try:
            body = loads_json_strict(self.metadata_json)
        except (ValueError, TypeError):
            return None
        value = body.get('primary_store_scope_sha256') if isinstance(body, dict) else None
        return value if (type(value) is str and len(value) == 64
                         and all(char in '0123456789abcdef' for char in value)) else None

    @property
    def logical_charge_bytes(self) -> int | None:
        if self.selection_phase_bytes is None or self.handoff_phase_bytes is None:
            return None
        return max(self.selection_phase_bytes, self.handoff_phase_bytes)

    def project_metadata(self, project: str) -> dict | None:
        if not self.primary_verified or project != self.project_key:
            return None
        return loads_json_strict(self.metadata_json)['project_metadata']

    def file_metadata(self, project: str, rel_path: str) -> dict | None:
        if not self.primary_verified or project != self.project_key or rel_path != self.file_key:
            return None
        return loads_json_strict(self.metadata_json)['file_metadata']


def relate_atlas_file_contexts(current: AtlasFileContextRead, observed: AtlasFileContextRead) -> dict:
    """Compare held owner contexts; never acquire or authenticate their origin.

    Both logical reservations plus five result-wire equivalents share the smaller
    existing limit. Even one aliased context is charged twice. Extra parent,
    auxiliary or compiler retention still belongs to the invoking owner.
    """
    return _compare_held_file_contexts(current, observed)


def _compare_held_file_contexts(current, observed, *, current_body=None, reserved=0):
    """Only the selection owner may supply its same-call decoded current body."""
    def unavailable(reason):
        return {'status': 'UNAVAILABLE', 'reason': reason, 'logical_charge_bytes': None,
                'limit_bytes': None, 'origin_authenticated': False, 'production_admitted': False,
                'semantic_admitted': False, 'publication_authority': False}

    contexts = (current, observed)
    if any(type(value) is not AtlasFileContextRead or type(value.metadata_json) is not str
           or not value.primary_verified for value in contexts):
        return unavailable('context_unavailable')
    if any(type(value) is not int or value < 1 for item in contexts
           for value in (item.limit_bytes, item.selection_phase_bytes, item.handoff_phase_bytes)):
        return unavailable('context_budget_unknown')
    limit = min(item.limit_bytes for item in contexts)
    base = reserved + sum(item.logical_charge_bytes for item in contexts)
    if base > limit:
        return unavailable('context_joint_budget_exceeded')
    # A character count is a no-allocation lower bound before UTF-8 encoding.
    if any(5 * len(item.metadata_json) > item.logical_charge_bytes for item in contexts):
        return unavailable('context_cost_underdeclared')
    result = {'status': 'PRIMARY_FILE_CONTEXT_CORRESPONDENCE', 'reason': None,
              'logical_charge_bytes': base, 'limit_bytes': limit, 'origin_authenticated': False,
              'production_admitted': False, 'semantic_admitted': False, 'publication_authority': False}
    try:
        while True:
            total = base + 5 * len(json.dumps(result, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
            if total > limit:
                return unavailable('context_joint_budget_exceeded')
            if total == result['logical_charge_bytes']:
                break
            result['logical_charge_bytes'] = total
        bodies = []
        for index, item in enumerate(contexts):
            if index == 0 and current_body is not None:
                body = current_body
            else:
                if 5 * len(item.metadata_json.encode('utf-8')) > item.logical_charge_bytes:
                    return unavailable('context_cost_underdeclared')
                body = loads_json_strict(item.metadata_json)
            keys = {'project_key', 'file_key', 'project_metadata', 'file_metadata',
                    'primary_identity', 'primary_source', 'primary_store_scope_sha256'}
            if (type(body) is not dict or set(body) != keys
                    or type(body['project_metadata']) is not dict or type(body['file_metadata']) is not dict
                    or type(body['project_metadata'].get('root')) is not str
                    or not body['project_metadata']['root'].strip()):
                return unavailable('context_metadata_invalid')
            if (body['project_key'] != item.project_key or body['file_key'] != item.file_key
                    or body['primary_identity'] != item.identity or body['primary_source'] != item.source):
                return unavailable('context_envelope_mismatch')
            prefix = 'sqlite:' if item.source == 'sqlite_primary' else 'json:'
            scope = body['primary_store_scope_sha256']
            digest = item.identity[len(prefix):] if type(item.identity) is str and item.identity.startswith(prefix) else ''
            if (type(item.project_key) is not str or not item.project_key
                    or type(item.file_key) is not str or not item.file_key
                    or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest)
                    or type(scope) is not str or len(scope) != 64
                    or any(c not in '0123456789abcdef' for c in scope)):
                return unavailable('context_identity_unavailable')
            bodies.append(body)
        left, right = bodies
        if current.source != observed.source:
            return unavailable('backend_mismatch')
        if current.identity != observed.identity:
            return unavailable('primary_identity_mismatch')
        if left['primary_store_scope_sha256'] != right['primary_store_scope_sha256']:
            return unavailable('store_scope_mismatch')
        if (current.project_key, current.file_key) != (observed.project_key, observed.file_key):
            return unavailable('selection_mismatch')
        if left['project_metadata'] != right['project_metadata'] or left['file_metadata'] != right['file_metadata']:
            return unavailable('metadata_mismatch')
        return result
    except (ValueError, TypeError, UnicodeError, RecursionError):
        # Explicit bounded refusal, not a quiet fallback or a raw error echo.
        return {'status': 'UNAVAILABLE', 'reason': 'context_metadata_invalid', 'logical_charge_bytes': None,
                'limit_bytes': None, 'origin_authenticated': False, 'production_admitted': False,
                'semantic_admitted': False, 'publication_authority': False}


_ATLAS_PRIMARY_STORE_SCOPE_DOMAIN = b'SAGE/atlas-primary-store-scope/v1\0'


def _atlas_primary_store_scope(raw_dir, store_raw_dir, source, primary_path, limit):
    """Hash bounded absolute coordinate spellings without another primary read.

    Coordinates come from the selected store and the path used by its backend.
    No resolve/normcase, alias equivalence or concurrent reconfiguration claim
    is added. Only the digest leaves this helper; raw coordinates stay transient.
    """
    coordinates = [str(Path(path).absolute()) for path in (raw_dir, store_raw_dir, primary_path)]
    if any(len(value) > limit for value in coordinates):
        raise JSONSelectionLimitError('Atlas primary scope exceeds the current primary read budget.')
    frame = dict(zip(('requested_raw_namespace', 'store_raw_namespace', 'primary_coordinate'), coordinates))
    frame['backend'] = source
    digest = hashlib.sha256(_ATLAS_PRIMARY_STORE_SCOPE_DOMAIN)
    frame_bytes = len(_ATLAS_PRIMARY_STORE_SCOPE_DOMAIN)
    for piece in json.JSONEncoder(ensure_ascii=False, sort_keys=True, separators=(',', ':')).iterencode(frame):
        encoded = piece.encode('utf-8')
        frame_bytes += len(encoded)
        # Coordinate/JSON/UTF-8 equivalents plus digest string/output. This
        # reservation remains conservative through both existing context phases.
        scope_charge = 3 * frame_bytes + 2 * 64
        if scope_charge > limit:
            raise JSONSelectionLimitError('Atlas primary scope exceeds the current primary read budget.')
        digest.update(encoded)
    return digest.hexdigest(), scope_charge


def _freeze_atlas_file_context(values, identity, source, project, rel_path, paths,
                               selected_bytes, chunk, limit, scope_sha256, scope_charge):
    project_metadata, file_metadata = (values.get(path) for path in paths)
    if (not isinstance(project_metadata, dict) or not isinstance(file_metadata, dict)
            or type(project_metadata.get('root')) is not str or not project_metadata['root'].strip()):
        return AtlasFileContextRead(None, None, 'unavailable')
    body = {'project_key': project, 'file_key': rel_path, 'project_metadata': project_metadata,
            'file_metadata': file_metadata, 'primary_identity': identity, 'primary_source': source,
            'primary_store_scope_sha256': scope_sha256}
    # Bound output while encoding; never materialize an unbounded joined string.
    pieces, wire_bytes = [], 0
    for piece in json.JSONEncoder(ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).iterencode(body):
        wire_bytes += len(piece.encode('utf-8'))
        if wire_bytes > limit:
            raise JSONSelectionLimitError('Atlas context serialization exceeds the current primary read budget.')
        pieces.append(piece)
    wire = ''.join(pieces)
    roster_bytes = len(json.dumps(paths, ensure_ascii=False).encode('utf-8'))
    # Earlier selection raw/parsed/buffer forms and later immutable handoff are
    # different lifetimes. Wire size conservatively bounds parsed equivalents.
    selection_charge = selected_bytes + wire_bytes + roster_bytes + 2 * chunk + scope_charge
    handoff_charge = 5 * wire_bytes + 2 * roster_bytes + scope_charge
    if max(selection_charge, handoff_charge) > limit:
        raise JSONSelectionLimitError('Atlas context handoff exceeds the current primary read budget.')
    return AtlasFileContextRead(wire, identity, source, project, rel_path, limit, selection_charge, handoff_charge)


def _atlas_primary_store(raw_dir: Path):
    """Use the existing default/external target backend rule for every read."""
    from tools.core.artifact_store import ArtifactStore, STORE

    store = STORE if Path(raw_dir).resolve() == RAW_DIR.resolve() else ArtifactStore(raw_dir=raw_dir)
    sqlite_selected = store.use_sqlite if store is STORE else Path(native_filesystem_path(store.db_manager.db_path)).is_file() or store.use_sqlite
    return store, sqlite_selected


def load_atlas_data_with_identity(raw_dir: Path | None = None) -> AtlasRead:
    """Bind content/backend/identity in one read, keeping recovery unverified.

    Default backend choice is owned by STORE. External targets retain their
    existing isolated SQLite precedence; without that store the configured
    JSON backend is primary, otherwise JSON is only compatibility orientation.
    A corrupt primary never promotes a shadow into source evidence.
    """
    from tools.core.artifact_store import STORE, _record_atlas_primary_read_failure

    target_raw_dir = Path(raw_dir or RAW_DIR)
    store, sqlite_selected = _atlas_primary_store(target_raw_dir)
    try:
        if sqlite_selected:
            verified = store.load_sqlite_atlas_data_with_identity()
            if verified is not None:
                payload, identity = verified
                return AtlasRead(payload, identity, 'sqlite_primary', store.atlas_staging_file_aggregate_limit_bytes)
            # Preserve legacy/missing-primary orientation without granting it
            # an identity or causing default STORE's recovery/self-heal write.
            if store is STORE:
                return AtlasRead({}, None, 'unavailable')
            return AtlasRead(load_atlas_data(target_raw_dir), None, 'unverified_orientation')
        path = target_raw_dir / 'atlas.json'
        content = Path(native_filesystem_path(path)).read_bytes()
        payload = loads_json_strict(content.decode('utf-8-sig'))
        if not isinstance(payload, dict):
            raise ValueError('Primary Atlas JSON root must be an object.')
        return AtlasRead(payload, 'json:' + hashlib.sha256(content).hexdigest(), 'json_primary',
                         store.atlas_staging_file_aggregate_limit_bytes)
    except Exception as exc:
        _record_atlas_primary_read_failure(target_raw_dir, exc)
        return AtlasRead({}, None, 'unavailable')


def load_atlas_file_metadata(raw_dir: Path, project: str, rel_path: str) -> dict | None:
    """Select exact primary metadata, respecting the default backend choice.

    SQLite selection retains bounded selected-object memory. Explicit default
    JSON-primary mode must not borrow a residual trace database as its backend.
    """
    store, sqlite_selected = _atlas_primary_store(raw_dir)
    if not sqlite_selected:
        return load_atlas_data_with_identity(raw_dir).file_metadata(project, rel_path)
    return store.load_sqlite_atlas_file_metadata(project, rel_path)


def load_atlas_file_metadata_with_identity(raw_dir: Path, project: str, rel_path: str) -> AtlasRead:
    """Read one exact file plus its same-read primary identity, without recovery.

    The partial AtlasRead owns only this selected object's metadata. Primary
    verification may still scan/spool all bytes; no live-file or producer truth
    is implied. Missing/invalid selection never becomes a verified empty file.
    """
    from tools.core.artifact_store import _record_atlas_primary_read_failure

    if not isinstance(project, str) or not project or not isinstance(rel_path, str) or not rel_path:
        return AtlasRead({}, None, "unavailable")
    store, sqlite_selected = _atlas_primary_store(raw_dir)
    try:
        if sqlite_selected:
            selected = store.load_sqlite_atlas_file_metadata_with_identity(project, rel_path)
            if selected is None:
                return AtlasRead({}, None, "unavailable")
            value, identity = selected
            source = "sqlite_primary"
        else:
            path = Path(native_filesystem_path(Path(raw_dir) / "atlas.json"))
            with path.open("rb") as stream:
                value, digest = select_json_object_path_with_sha256(stream, (project, "files", rel_path),
                    chunk_size=max(1, store.state_payload_part_size_bytes // 4),
                    max_value_bytes=store.atlas_staging_file_aggregate_limit_bytes)
            identity, source = "json:" + digest, "json_primary"
        if isinstance(value, dict):
            return AtlasRead({project: {"files": {rel_path: value}}}, identity, source,
                             store.atlas_staging_file_aggregate_limit_bytes)
    except Exception as exc:
        _record_atlas_primary_read_failure(Path(raw_dir), exc)
    return AtlasRead({}, None, "unavailable")


def load_atlas_file_context_with_identity(raw_dir: Path, project: str, rel_path: str, *,
                                         sqlite_only: bool = False) -> AtlasFileContextRead:
    """Read ordinary project/file context once, without fallback or initialization.

    Verification can scan/spool the primary. No source capture, full-parent
    proof, current target authentication or provider production is performed.
    """
    from tools.core.artifact_store import _record_atlas_primary_read_failure, atlas_file_context_paths
    if type(project) is not str or not project or type(rel_path) is not str or not rel_path:
        return AtlasFileContextRead(None, None, 'unavailable')
    store, sqlite_selected = _atlas_primary_store(raw_dir)
    try:
        if sqlite_only and (not sqlite_selected or not Path(native_filesystem_path(store.db_manager.db_path)).is_file()):
            return AtlasFileContextRead(None, None, "unavailable")
        paths = atlas_file_context_paths(project, rel_path)
        limit = store.atlas_staging_file_aggregate_limit_bytes
        if type(limit) is not int or limit < 1:
            raise JSONSelectionLimitError('Atlas context budget must be a positive integer.')
        chunk = min(max(1, store.state_payload_part_size_bytes // 4), max(1, limit // 8))
        source = 'sqlite_primary' if sqlite_selected else 'json_primary'
        path = Path(native_filesystem_path(store.db_manager.db_path if sqlite_selected
                                         else Path(raw_dir) / 'atlas.json'))
        scope_sha256, scope_charge = _atlas_primary_store_scope(raw_dir, store._raw_dir, source, path, limit)
        if sqlite_selected:
            selected = store.load_sqlite_atlas_file_context_with_identity(project, rel_path)
            if selected is None:
                return AtlasFileContextRead(None, None, 'unavailable')
            values, identity, selected_bytes = selected
        else:
            with path.open('rb') as stream:
                values, digest, selected_bytes = select_json_object_paths_with_sha256(stream, paths,
                    chunk_size=chunk, max_value_bytes=limit)
            identity = 'json:' + digest
        return _freeze_atlas_file_context(values, identity, source, project, rel_path, paths,
                                          selected_bytes, chunk, limit, scope_sha256, scope_charge)
    except Exception as exc:
        _record_atlas_primary_read_failure(Path(raw_dir), exc)
    return AtlasFileContextRead(None, None, 'unavailable')


def _generation_file_coordinates_match(header, row, target_root, project, file_key):
    if not isinstance(header, dict) or not isinstance(row, dict) or type(header.get("root")) is not str:
        return False
    root = Path(header["root"])
    if not root.is_absolute() or not root.is_relative_to(target_root) or ".." in root.parts:
        return False
    if not root.is_dir() or root.resolve(strict=True) != root:
        return False
    workspace_key = (root.relative_to(target_root) / file_key).as_posix()
    return (row.get("project_key") == project and row.get("atlas_rel_path") == file_key
            and row.get("workspace_rel") == workspace_key and row.get("repo_relative_path") == workspace_key
            and row.get("target_ref") == f"{project}::{workspace_key}"
            and row.get("canonical_file_path", True) is True)


ATLAS_SELECTION_ONLY = object()


def _producer_file_relation(handoff, current, current_body, selection, scratch, stored_size):
    """Compare a completed writer handoff against the already-decoded request selection."""
    from tools.core.atlas_handoff_contracts import AtlasParentHandoff

    if handoff is None:
        return {"status": "UNAVAILABLE", "reason": "producer_not_provided"}, 0
    if type(handoff) is not AtlasParentHandoff:
        return {"status": "UNAVAILABLE", "reason": "producer_handoff_required"}, 0
    parent = handoff.observation
    if not parent.available:
        return {"status": "UNAVAILABLE", "reason": "producer_observation_unavailable"}, 0
    observed = parent.context
    if type(observed) is not AtlasFileContextRead or observed is current:
        return {"status": "UNAVAILABLE", "reason": "independent_producer_context_required"}, 0
    if (type(parent.atlas_sha256) is not str or observed.identity != "sqlite:" + parent.atlas_sha256
            or observed.identity != current.identity or type(stored_size) is not int or stored_size <= 0
            or parent.persisted_payload_bytes != stored_size or type(parent.snapshot_id) is not str
            or len(parent.snapshot_id) != 64 or any(c not in "0123456789abcdef" for c in parent.snapshot_id)):
        return {"status": "UNAVAILABLE", "reason": "producer_snapshot_mismatch"}, 0

    matched = {"status": "PRODUCER_FILE_CORRESPONDENCE", "snapshot_id": parent.snapshot_id}
    # The outer response and scope computation also occupy the shared window.
    envelope = {**selection, "producer_relation": matched}
    reserved = scratch + 5 * len(json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if parent.auxiliary_inventory_json is not None:
        # The writer's auxiliary reservation already includes its file context.
        charge = parent.auxiliary_logical_charge_bytes
        held = observed.logical_charge_bytes
        if (type(charge) is not int or type(held) is not int or type(observed.limit_bytes) is not int
                or not held < charge <= observed.limit_bytes):
            return {"status": "UNAVAILABLE", "reason": "producer_auxiliary_budget_unknown"}, 0
        reserved += charge - held
    relation = _compare_held_file_contexts(current, observed, current_body=current_body, reserved=reserved)
    if relation["status"] != "PRIMARY_FILE_CONTEXT_CORRESPONDENCE":
        return {"status": "UNAVAILABLE", "reason": relation["reason"]}, 0
    return matched, relation["limit_bytes"] - relation["logical_charge_bytes"]


def read_generation_file_text_identity(generation: Path, pointer: dict, target_root: Path,
                                       project: str, file_key: str, *, producer_handoff=ATLAS_SELECTION_ONLY,
                                       compiler_payload=ATLAS_SELECTION_ONLY, compiler_context=None,
                                       diagnostic_index=ATLAS_SELECTION_ONLY) -> dict:
    """Internal consumer of a root-validated current generation, selected once by the caller."""
    from tools.core.source_snapshot_integrity import stored_atlas_text_identity

    raw_dir = generation / ".raw"
    storage = pointer.get("sqlite")
    if not isinstance(storage, dict) or storage.get("path") != ".raw/codemaps.db":
        return {"status": "UNAVAILABLE", "reason": "generation_storage_unavailable"}
    if raw_dir.resolve() != raw_dir.absolute():
        return {"status": "UNAVAILABLE", "reason": "generation_store_mismatch"}
    context = load_atlas_file_context_with_identity(raw_dir, project, file_key, sqlite_only=True)
    expected_sha = storage.get("atlas_payload_sha256")
    if not context.primary_verified:
        return {"status": "UNAVAILABLE", "reason": "selected_primary_unavailable"}
    if (type(expected_sha) is not str or len(expected_sha) != 64
            or any(c not in "0123456789abcdef" for c in expected_sha)
            or context.source != "sqlite_primary" or context.identity != "sqlite:" + expected_sha):
        return {"status": "UNAVAILABLE", "reason": "generation_atlas_mismatch"}
    if (context.project_key, context.file_key) != (project, file_key):
        return {"status": "UNAVAILABLE", "reason": "selection_mismatch"}
    if any(type(v) is not int or v <= 0 for v in (context.limit_bytes, context.selection_phase_bytes,
                                                  context.handoff_phase_bytes)):
        return {"status": "UNAVAILABLE", "reason": "context_budget_unknown"}
    limit, held = context.limit_bytes, context.logical_charge_bytes
    wire = context.metadata_json
    if (type(wire) is not str or held >= limit or 5 * len(wire) > held
            or 5 * len(wire.encode("utf-8")) > held):
        return {"status": "UNAVAILABLE", "reason": "context_budget_exceeded"}
    try:
        scope, scratch = _atlas_primary_store_scope(raw_dir, raw_dir, "sqlite_primary",
                            Path(native_filesystem_path(raw_dir / "codemaps.db")), limit - held)
        body = loads_json_strict(wire)
        if (not isinstance(body, dict) or body.get("primary_store_scope_sha256") != scope
                or body.get("primary_identity") != context.identity or body.get("primary_source") != context.source
                or body.get("project_key") != project or body.get("file_key") != file_key):
            return {"status": "UNAVAILABLE", "reason": "generation_store_mismatch"}
        row = body.get("file_metadata")
        if not _generation_file_coordinates_match(body.get("project_metadata"), row, target_root, project, file_key):
            return {"status": "UNAVAILABLE", "reason": "file_coordinates_mismatch"}
        role = stored_atlas_text_identity(row)
        if role["status"] != "observed":
            return {"status": "UNAVAILABLE", "reason": role["reason"]}
        result = {"status": "OBSERVED", "scope": "stored_atlas_text_at_generation_selection",
                  "run_id": pointer["run_id"], "generation_manifest_sha256": pointer["generation_manifest_sha256"],
                  "primary_identity": context.identity, "primary_store_scope_sha256": scope,
                  "project": project, "atlas_rel_path": file_key, "source_text_identity": role}
        remaining = limit - held - scratch
        if (5 * (len(project) + len(file_key)) > remaining
                or 5 * len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > remaining):
            return {"status": "UNAVAILABLE", "reason": "result_budget_exceeded"}
        joint_remaining = 0
        if producer_handoff is not ATLAS_SELECTION_ONLY:
            result["producer_relation"], joint_remaining = _producer_file_relation(
                producer_handoff, context, body, result, scratch, storage.get("atlas_payload_bytes"))
        if compiler_payload is not ATLAS_SELECTION_ONLY:
            from tools.core.atlas_handoff_contracts import held_file_invocation
            from tools.core.atlas_handoff_contracts import compare_recorded_compiler_file
            invocation = held_file_invocation(compiler_context)
            relation = compare_recorded_compiler_file(result, target_root, body["project_metadata"]["root"],
                                                     compiler_payload, invocation, joint_remaining)
            if relation["status"] != "UNAVAILABLE":
                charge = 5 * len(json.dumps({"compiler_relation": relation}, separators=(",", ":")).encode("utf-8"))
                if charge > joint_remaining:
                    relation = {"status": "UNAVAILABLE", "reason": "compiler_result_budget_exceeded"}
                else:
                    joint_remaining -= charge
            result["compiler_relation"] = relation
        if diagnostic_index is not ATLAS_SELECTION_ONLY:
            location = {"status": "UNAVAILABLE", "reason": "compiler_text_not_matched"}
            if result.get("compiler_relation", {}).get("status") == "RECORDED_TEXT_MATCH":
                from tools.core.atlas_handoff_contracts import recorded_diagnostic_location
                location = recorded_diagnostic_location(result, compiler_payload, invocation, diagnostic_index, joint_remaining)
                charge = 5 * len(json.dumps({"diagnostic_location": location}, separators=(",", ":")).encode("utf-8"))
                if charge > joint_remaining:
                    location = {"status": "UNAVAILABLE", "reason": "diagnostic_result_budget_exceeded"}
            result["diagnostic_location"] = location
        if any(x is not ATLAS_SELECTION_ONLY for x in (producer_handoff, compiler_payload, diagnostic_index)):
            if 5 * len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > remaining:
                return {"status": "UNAVAILABLE", "reason": "result_budget_exceeded"}
        return result
    except JSONSelectionLimitError:
        return {"status": "UNAVAILABLE", "reason": "context_budget_exceeded"}
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        return {"status": "UNAVAILABLE", "reason": "stored_context_invalid"}


def load_atlas_declaration_metadata(raw_dir: Path, project: str) -> AtlasRead:
    return _load_atlas_project_plane(raw_dir, project, "declaration_contract_evidence")


def load_atlas_declared_artifact_metadata(raw_dir: Path, project: str) -> AtlasRead:
    return _load_atlas_project_plane(raw_dir, project, "declared_artifact_observations")


def _load_atlas_project_plane(raw_dir: Path, project: str, plane: str) -> AtlasRead:
    """A partial Atlas view of one stored project plane, not live source.

    Both selected backends retain only bounded project metadata. JSON identity
    belongs to the same raw read through EOF, including BOM/newline bytes.
    Respect explicit default JSON even with a residual SQLite database. Never
    replace a missing or corrupt selected primary with another backend.
    """
    from tools.core.artifact_store import _record_atlas_primary_read_failure

    if plane not in {"declaration_contract_evidence", "declared_artifact_observations"}:
        raise ValueError("Unsupported Atlas project plane")
    store, sqlite_selected = _atlas_primary_store(raw_dir)
    try:
        if not sqlite_selected:
            path = Path(native_filesystem_path(Path(raw_dir) / "atlas.json"))
            with path.open("rb") as stream:
                value, digest = select_json_object_path_with_sha256(stream, (project, plane),
                    chunk_size=max(1, store.state_payload_part_size_bytes // 4),
                    max_value_bytes=store.atlas_staging_file_aggregate_limit_bytes)
            return AtlasRead({project: {plane: value}}, "json:" + digest, "json_primary")
        selected = (store.load_sqlite_atlas_declaration_metadata(project) if plane == "declaration_contract_evidence"
            else store.load_sqlite_atlas_declared_artifact_metadata(project))
        if selected is not None:
            value, identity = selected
            return AtlasRead({project: {plane: value}}, identity, "sqlite_primary")
    except Exception as exc:
        _record_atlas_primary_read_failure(Path(raw_dir), exc)
    return AtlasRead({}, None, "unavailable")


def load_atlas_data(raw_dir: Path | None = None) -> Dict:
    """Load Atlas through the SQLite-first artifact store when possible.

    For the default SAGE analysis root, Atlas is a managed raw artifact and the
    store reads SQLite first, using JSON only as the shadow/self-heal fallback.
    External target artifacts use their isolated codemaps.db when present and
    retain the adjacent JSON artifact only as the observable shadow fallback.
    """

    target_raw_dir = raw_dir or RAW_DIR
    if target_raw_dir == RAW_DIR:
        from tools.core.artifact_store import STORE

        data = STORE.load_raw("atlas", {})
    else:
        data = load_raw_artifact_path(target_raw_dir / "atlas.json", {})
    return data if isinstance(data, dict) else {}


def resolve_atlas_data(
    atlas: dict[str, Any] | None = None,
    raw_dir: Path | None = None,
) -> tuple[Dict, str]:
    """Resolve a caller-provided runtime Atlas or fall back to SQLite-first storage.

    A provided payload is only an intra-process transport optimization. Durable
    authority remains the Atlas artifact already committed through ArtifactStore.
    """

    if isinstance(atlas, dict):
        return atlas, "provided_runtime_payload"
    return load_atlas_data(raw_dir), "sqlite_first_artifact_store"




