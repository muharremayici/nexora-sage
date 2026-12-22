from __future__ import annotations
from tools.core.atlas_handoff_contracts import AtlasParentObservation, AtlasParentHandoff

import hashlib
import json
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tools.core.artifact_validator import validate_against_schema
from tools.core.artifact_registry import artifact_metadata, artifact_path_for_storage_root
from tools.core.atlas_integrity import validate_atlas_commit
from tools.core.config import CONFIG_DIR, RAW_DIR, save_json_atomic
from tools.core.json_io import load_json_file, load_json_object_strict, load_raw_artifact_path


from tools.core.analysis_snapshot_policy import CONTRACT_PATH, load_lineage_contract


def payload_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _contract() -> dict[str, Any]:
    return load_lineage_contract(path=CONTRACT_PATH)


def receipt_path(raw_dir: Path, artifact_id: str) -> Path:
    artifact_contract = _contract().get("artifacts", {}).get(artifact_id)
    if not isinstance(artifact_contract, dict):
        raise ValueError(f"analysis snapshot lineage artifact is not registered: {artifact_id}")
    receipt_artifact_id = str(artifact_contract.get("receipt_artifact_id") or "")
    registry = artifact_metadata()
    if receipt_artifact_id not in registry:
        raise ValueError(f"analysis snapshot lineage receipt is not in artifact registry: {receipt_artifact_id}")
    return artifact_path_for_storage_root(raw_dir, receipt_artifact_id)


def load_atlas_commit(raw_dir: Path) -> dict[str, Any]:
    path = raw_dir / "atlas_commit.json"
    if raw_dir.resolve() == RAW_DIR.resolve():
        from tools.core.artifact_store import STORE

        payload = STORE.load_raw("atlas_commit", {})
    elif raw_dir.name == ".raw":
        payload = load_raw_artifact_path(path, {})
    else:
        payload = load_json_file(path, {})
    return payload if isinstance(payload, dict) else {}


def _load_atlas_commit(raw_dir: Path) -> dict[str, Any]:
    """Backward-compatible private alias for older callers and tests."""

    return load_atlas_commit(raw_dir)


def load_lineage_receipt(raw_dir: Path, artifact_id: str) -> dict[str, Any]:
    path = receipt_path(raw_dir, artifact_id)
    if raw_dir.resolve() == RAW_DIR.resolve():
        from tools.core.artifact_store import STORE

        receipt_artifact_id = str(_contract()["artifacts"][artifact_id]["receipt_artifact_id"])
        payload = STORE.load_raw(receipt_artifact_id, {})
    elif raw_dir.name == ".raw":
        payload = load_raw_artifact_path(path, {})
    else:
        payload = load_json_file(path, {})
    return payload if isinstance(payload, dict) else {}


def validate_lineage_receipt(receipt: Any) -> list[str]:
    contract = _contract()
    schema_path = Path(__file__).resolve().parents[2] / str(contract["receipt"]["schema"])
    return validate_against_schema(schema_path, "analysis_snapshot_lineage", receipt)


def receipt_digest_binding(
    *,
    raw_dir: Path,
    artifact_id: str,
    artifact_sha256: str,
    expected_snapshot_id: str,
) -> tuple[str, str | None, list[str]]:
    receipt = load_lineage_receipt(raw_dir, artifact_id)
    return match_lineage_receipt_digest(receipt, artifact_id=artifact_id, artifact_sha256=artifact_sha256,
                                        expected_snapshot_id=expected_snapshot_id)


def match_lineage_receipt_digest(receipt: Any, *, artifact_id: str, artifact_sha256: str,
                                 expected_snapshot_id: str) -> tuple[str, str | None, list[str]]:
    """Validate the receipt already obtained from the consumer's storage backend."""
    errors = validate_lineage_receipt(receipt) if receipt else ["missing_lineage_receipt"]
    observed_snapshot = receipt.get("atlas_snapshot_id") if isinstance(receipt, dict) else None
    if errors:
        return "UNAVAILABLE", observed_snapshot if isinstance(observed_snapshot, str) else None, errors
    if receipt.get("status") != _contract()["receipt"]["complete_status"]:
        return "UNAVAILABLE", observed_snapshot if isinstance(observed_snapshot, str) else None, list(receipt.get("errors") or ["lineage_receipt_blocked"])
    if receipt.get("artifact_id") != artifact_id:
        return "MISMATCH", observed_snapshot if isinstance(observed_snapshot, str) else None, ["artifact_id_mismatch"]
    if not artifact_sha256:
        return "UNAVAILABLE", observed_snapshot if isinstance(observed_snapshot, str) else None, ["artifact_digest_unavailable"]
    if receipt.get("artifact_sha256") != artifact_sha256:
        return "MISMATCH", observed_snapshot if isinstance(observed_snapshot, str) else None, ["artifact_content_hash_mismatch"]
    if observed_snapshot != expected_snapshot_id:
        return "MISMATCH", observed_snapshot if isinstance(observed_snapshot, str) else None, ["atlas_snapshot_id_mismatch"]
    return "BOUND", str(observed_snapshot), []


def receipt_binding(
    *,
    raw_dir: Path,
    artifact_id: str,
    artifact_payload: Any,
    expected_snapshot_id: str,
) -> tuple[str, str | None, list[str]]:
    return receipt_digest_binding(
        raw_dir=raw_dir,
        artifact_id=artifact_id,
        artifact_sha256=payload_sha256(artifact_payload),
        expected_snapshot_id=expected_snapshot_id,
    )


def evaluate_snapshot_bound_inputs(
    *,
    contract_path: Path,
    raw_dir: Path,
    expected_snapshot_id: str,
    payloads: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    contract = load_json_object_strict(contract_path, label=f"snapshot input contract {contract_path.name}")
    rows: list[dict[str, Any]] = []
    usable: dict[str, Any] = {}
    blocked: list[str] = []
    omitted: list[str] = []
    forbidden = [
        str(artifact_id)
        for artifact_id in contract.get("authority", {}).get("forbidden_artifacts", [])
        if payloads.get(str(artifact_id)) is not None
    ]

    for artifact_id, input_contract in contract.get("inputs", {}).items():
        if not isinstance(input_contract, dict):
            continue
        artifact_id = str(artifact_id)
        required = bool(input_contract.get("required"))
        payload = payloads.get(artifact_id)
        binding = "UNAVAILABLE"
        observed_snapshot = None
        errors = ["artifact_missing"]
        if payload is not None and expected_snapshot_id:
            try:
                binding, observed_snapshot, errors = receipt_binding(
                    raw_dir=raw_dir,
                    artifact_id=artifact_id,
                    artifact_payload=payload,
                    expected_snapshot_id=expected_snapshot_id,
                )
            except ValueError as exc:
                errors = [f"lineage_contract_unavailable:{exc}"]
        if binding == "BOUND":
            usable[artifact_id] = payload
        elif required:
            blocked.append(artifact_id)
        else:
            omitted.append(artifact_id)
        rows.append(
            {
                "artifact_id": artifact_id,
                "required": required,
                "decision_use": list(input_contract.get("decision_use") or []),
                "snapshot_binding": binding,
                "bound_snapshot_id": observed_snapshot,
                "errors": sorted(set(str(error) for error in errors)),
                "disposition": "USED" if binding == "BOUND" else ("BLOCKED" if required else "OMITTED"),
            }
        )

    status = "BLOCKED" if blocked or forbidden else ("PARTIAL_CONTEXT" if omitted else "PASS")
    return (
        {
            "status": status,
            "expected_snapshot_id": expected_snapshot_id or None,
            "blocked_inputs": blocked,
            "omitted_inputs": omitted,
            "forbidden_inputs": forbidden,
            "inputs": rows,
            "claim_boundary": str(contract.get("authority", {}).get("rule") or ""),
        },
        usable,
    )


def write_lineage_receipt(
    *,
    artifact_id: str,
    producer: str,
    artifact_payload: Any,
    atlas: dict[str, Any],
    atlas_commit: dict[str, Any],
    dependency_payloads: dict[str, Any] | None = None,
    raw_dir: Path = RAW_DIR,
    native_source_scope_context: Any = None,
) -> dict[str, Any]:
    contract = _contract()
    artifact_contract = contract.get("artifacts", {}).get(artifact_id)
    if not isinstance(artifact_contract, dict):
        raise ValueError(f"analysis snapshot lineage artifact is not registered: {artifact_id}")
    expected_producer = str(artifact_contract.get("producer") or "")
    if producer != expected_producer:
        raise ValueError(f"analysis snapshot lineage producer mismatch for {artifact_id}: {producer!r} != {expected_producer!r}")

    errors: list[str] = []
    source_binding = artifact_contract.get("source_binding")
    if native_source_scope_context is not None and source_binding != "native_declared_source_text_v1":
        raise ValueError("native_scope_context_wrong_artifact")
    if source_binding == "typescript_checked_manifest_v1":
        from tools.core.typescript_source_binding import checked_source_errors

        errors.extend(checked_source_errors(artifact_payload, atlas))
    elif source_binding == "native_declared_source_text_v1":
        from tools.core.native_source_scope import native_source_errors

        errors.extend(native_source_errors(artifact_payload, atlas,
            native_source_scope_context=native_source_scope_context))
        source = artifact_payload.get("atlas_source_correspondence", {})
        if source.get("status") != "MATCH" or source.get("atlas_snapshot_id") != atlas_commit.get("snapshot_id"):
            errors.append("native_source_snapshot_correspondence_unavailable")
    elif source_binding is not None:
        errors.append("unsupported_source_binding_contract")
    atlas_checks = validate_atlas_commit(atlas, atlas_commit) if isinstance(atlas, dict) and isinstance(atlas_commit, dict) else []
    atlas_valid = bool(atlas_checks) and all(bool(row.get("passed")) for row in atlas_checks)
    snapshot_id = str(atlas_commit.get("snapshot_id") or "") if atlas_valid else ""
    if not atlas_valid:
        errors.append("atlas_commit_invalid_or_unavailable")

    dependency_payloads = dependency_payloads or {}
    dependency_rows: list[dict[str, Any]] = []
    for dependency_id in artifact_contract.get("lineage_dependencies", []):
        dependency_id = str(dependency_id)
        dependency_payload = dependency_payloads.get(dependency_id)
        dependency_hash = payload_sha256(dependency_payload)
        binding, _, binding_errors = receipt_binding(
            raw_dir=raw_dir,
            artifact_id=dependency_id,
            artifact_payload=dependency_payload,
            expected_snapshot_id=snapshot_id,
        ) if snapshot_id and dependency_id in dependency_payloads else ("UNAVAILABLE", None, ["dependency_payload_missing"])
        dependency_rows.append(
            {
                "artifact_id": dependency_id,
                "artifact_sha256": dependency_hash,
                "snapshot_binding": binding,
            }
        )
        errors.extend(f"dependency:{dependency_id}:{error}" for error in binding_errors)

    complete_status = str(contract["receipt"]["complete_status"])
    blocked_status = str(contract["receipt"]["blocked_status"])
    receipt = {
        "meta": {
            "kind": "analysis_snapshot_lineage",
            "version": "v1",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
        "artifact_id": artifact_id,
        "producer": producer,
        "status": complete_status if not errors else blocked_status,
        "atlas_snapshot_id": snapshot_id or None,
        "artifact_sha256": payload_sha256(artifact_payload),
        "atlas_sha256": str(atlas_commit.get("atlas_sha256") or "") or None,
        "dependencies": dependency_rows,
        "errors": sorted(set(errors)),
    }
    schema_errors = validate_lineage_receipt(receipt)
    if schema_errors:
        raise ValueError("analysis snapshot lineage receipt failed schema validation: " + "; ".join(schema_errors))
    save_json_atomic(receipt_path(raw_dir, artifact_id), receipt)
    return receipt


def write_current_atlas_lineage(
    *,
    artifact_id: str,
    producer: str,
    artifact_payload: Any,
    atlas: dict[str, Any],
    dependency_payloads: dict[str, Any] | None = None,
    raw_dir: Path = RAW_DIR,
) -> dict[str, Any]:
    atlas_commit = load_atlas_commit(raw_dir)
    return write_lineage_receipt(
        artifact_id=artifact_id,
        producer=producer,
        artifact_payload=artifact_payload,
        atlas=atlas,
        atlas_commit=atlas_commit if isinstance(atlas_commit, dict) else {},
        dependency_payloads=dependency_payloads,
        raw_dir=raw_dir,
    )


def begin_atlas_parent_handoff(receiver: AtlasParentHandoff | None, *, raw_dir: Path,
                               dry_run: bool = False) -> object | None:
    """Consume the explicit receiver before work; default generation is a no-op."""
    if receiver is None:
        return None
    if type(receiver) is not AtlasParentHandoff:
        raise TypeError('atlas_parent_handoff_receiver')
    if receiver._state != 'pending':
        raise ValueError('atlas_parent_handoff_lifecycle')
    receiver._state = 'started'
    receiver._raw_dir = Path(raw_dir)
    if dry_run:
        receiver._state = 'finished'
        receiver._observation = AtlasParentObservation('UNAVAILABLE', 'dry_run_no_persist')
        return None
    receiver._token = object()
    return receiver._token


def complete_atlas_parent_handoff(receiver: AtlasParentHandoff | None, token: object | None,
                                  *, atlas: dict, atlas_commit: dict, persist_profile: dict) -> None:
    """Called by the producer after persistence, before sharing its mutable cache.

    Uses the actual writer profile and existing full-parent validator plus one
    selected primary read. No full-primary reload, commit reload, source open,
    compiler, lineage COMPLETE receipt or provider admission is performed.
    """
    if receiver is None:
        return
    if type(receiver) is not AtlasParentHandoff:
        raise TypeError('atlas_parent_handoff_receiver')
    if receiver._state != 'started' or token is not receiver._token or token is None:
        raise ValueError('atlas_parent_handoff_lifecycle')
    receiver._state = 'evaluated'

    def unavailable(reason: str) -> None:
        receiver._observation = AtlasParentObservation('UNAVAILABLE', reason)

    if type(persist_profile) is not dict:
        unavailable('writer_identity_unavailable')
        return
    digest = persist_profile.get('state_payload_sha256')
    size = persist_profile.get('state_payload_bytes')
    if (type(digest) is not str or len(digest) != 64
            or any(c not in '0123456789abcdef' for c in digest)
            or type(size) is not int or size < 1):
        unavailable('writer_identity_unavailable')
        return
    if size > receiver._max_parent_bytes:
        unavailable('parent_payload_limit_exceeded')
        return
    if type(atlas) is not dict or type(atlas_commit) is not dict:
        unavailable('held_parent_unavailable')
        return
    try:
        checks = validate_atlas_commit(atlas, atlas_commit)
        if not checks or any(check.get('passed') is not True for check in checks):
            unavailable('held_commit_mismatch')
            return
        if atlas_commit.get('atlas_sha256') != digest:
            unavailable('writer_parent_mismatch')
            return
        project_data = atlas.get(receiver._project)
        project = project_data.get('project') if type(project_data) is dict else None
        files = project_data.get('files') if type(project_data) is dict else None
        metadata = files.get(receiver._file_key) if type(files) is dict else None
        if type(project) is not dict or type(metadata) is not dict:
            unavailable('held_selection_unavailable')
            return
        from tools.core.atlas_io import load_atlas_file_context_with_identity

        context = load_atlas_file_context_with_identity(receiver._raw_dir, receiver._project, receiver._file_key)
        if not context.primary_verified:
            unavailable('primary_context_unavailable')
            return
        # state_payload_sha256 is a SQLite writer fact, not a JSON byte identity.
        if context.source != 'sqlite_primary' or context.identity != 'sqlite:' + digest:
            unavailable('primary_writer_mismatch')
            return
        if (context.project_metadata(receiver._project) != project
                or context.file_metadata(receiver._project, receiver._file_key) != metadata):
            unavailable('primary_selection_mismatch')
            return
        auxiliary = _freeze_parent_auxiliary(project_data, context) if receiver._include_auxiliary else {}
        receiver._observation = AtlasParentObservation(
            'PARENT_STORAGE_CORRESPONDENCE', context=context,
            snapshot_id=atlas_commit['snapshot_id'], atlas_sha256=digest,
            persisted_payload_bytes=size, requested_max_parent_bytes=receiver._max_parent_bytes,
            **auxiliary,
        )
    except Exception:
        # No raw parent, path, compiler output or exception detail is exported.
        # An optional failed handoff cannot turn into a successful admission.
        unavailable('parent_correspondence_unavailable')


def finish_atlas_parent_handoff(receiver: AtlasParentHandoff | None, token: object | None) -> None:
    """Publish the detached evaluation only at the producer's normal return.

    A failure after parent persistence/evaluation must leave the receiver
    unavailable. No mutable parent is retained or revalidated at this boundary.
    """
    if receiver is None:
        return
    if type(receiver) is not AtlasParentHandoff:
        raise TypeError('atlas_parent_handoff_receiver')
    if receiver._state != 'evaluated' or token is not receiver._token or token is None:
        raise ValueError('atlas_parent_handoff_lifecycle')
    receiver._state, receiver._token = 'finished', None


@dataclass(frozen=True)
class AtlasSourceParentObservation:
    """Detached single-source content relation; no raw input or provider result."""
    status: str
    reason: str | None = None
    atlas_snapshot_id: str | None = None
    atlas_sha256: str | None = None
    primary_identity: str | None = None
    project_key: str | None = None
    file_key: str | None = field(default=None, repr=False)
    source_sha256: str | None = None
    source_bytes: int | None = None
    bridge_policy_sha256: str | None = None
    capture_origin_authenticated: bool = False
    provider_verified: bool = False
    production_admitted: bool = False
    semantic_admitted: bool = False

    @property
    def available(self) -> bool:
        return self.status == 'SOURCE_PARENT_CONTENT_CORRESPONDENCE'


def bind_owned_source_parent(parent: AtlasParentObservation, captured: Any,
                              *, expected_policy: dict) -> AtlasSourceParentObservation:
    """Relate held first-read bytes to the completed parent's exact selection.

    Private synthetic-only fixed bridge schemas remain mandatory. This adapter
    reads only that fixed schema, not source/Atlas/commit files. It never creates
    a request, resolves a live target, runs a parser/compiler, or admits provider
    facts. Internal objects are not an untrusted report/authentication boundary.
    """
    from tools.core.atlas_io import AtlasFileContextRead
    from tools.core.owned_text_bridge import checked_policy, owned_source_capture_identity, OwnedTextBridgeError

    def unavailable(reason):
        return AtlasSourceParentObservation('UNAVAILABLE', reason)

    if type(parent) is not AtlasParentObservation or not parent.available:
        return unavailable('parent_not_completed')
    context = parent.context
    if (type(context) is not AtlasFileContextRead or not context.primary_verified
            or type(parent.atlas_sha256) is not str or len(parent.atlas_sha256) != 64
            or type(parent.snapshot_id) is not str or len(parent.snapshot_id) != 64
            or context.source != 'sqlite_primary' or context.identity != 'sqlite:' + parent.atlas_sha256):
        return unavailable('parent_context_unavailable')
    try:
        policy = checked_policy(expected_policy)
        schema_path = Path(__file__).resolve().parents[2] / policy['schema']
        if validate_against_schema(schema_path, 'owned_source_parent_policy', policy):
            return unavailable('capture_policy_unavailable')
        identity = owned_source_capture_identity(captured, expected_policy=policy)
        project = context.project_metadata(context.project_key)
        metadata = context.file_metadata(context.project_key, context.file_key)
        if type(project) is not dict or type(metadata) is not dict or type(project.get('root')) is not str:
            return unavailable('parent_selection_unavailable')
        root = Path(project['root'])
        # Lexical spelling only: never resolve/reopen today's disk to recertify
        # yesterday's bytes. No workspace-prefix stripping or alias rewriting.
        if not root.is_absolute() or root.as_posix() != identity.root or context.file_key != identity.file_key:
            return unavailable('capture_selection_mismatch')
        observed = metadata.get('hash')
        if type(observed) is not str or len(observed) != 64 or any(c not in '0123456789abcdef' for c in observed):
            return unavailable('atlas_sha256_role_unavailable')
        if observed != identity.source_sha256:
            return unavailable('capture_content_mismatch')
        return AtlasSourceParentObservation('SOURCE_PARENT_CONTENT_CORRESPONDENCE',
            atlas_snapshot_id=parent.snapshot_id, atlas_sha256=parent.atlas_sha256,
            primary_identity=context.identity, project_key=context.project_key, file_key=context.file_key,
            source_sha256=identity.source_sha256, source_bytes=identity.source_bytes,
            bridge_policy_sha256=identity.policy_sha256)
    except OwnedTextBridgeError as exc:
        return unavailable(exc.args[0])
    except (KeyError, TypeError, ValueError, UnicodeError, OSError):
        return unavailable('source_parent_correspondence_unavailable')


def _freeze_parent_auxiliary(project_data, context):
    """Optional held-parent metadata; share the existing context logical cap.

    Five encoded inventory equivalents reserve the wire/decoded/hash/accessor
    lifetimes alongside selected context. This is not an OS heap measurement.
    A refusal leaves the already verified base parent usable.
    """
    def unavailable(reason):
        return {'auxiliary_reason': reason}
    inventory = project_data.get('typescript_auxiliary_inputs')
    if type(inventory) is not dict:
        return unavailable('auxiliary_inventory_missing')
    limit, base = context.limit_bytes, context.logical_charge_bytes
    if type(limit) is not int or type(base) is not int or base < 0 or base >= limit:
        return unavailable('auxiliary_budget_unavailable')
    pieces, size = [], 0
    try:
        for piece in json.JSONEncoder(ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).iterencode(inventory):
            size += len(piece.encode('utf-8'))
            if base + 5 * size > limit:
                return unavailable('auxiliary_budget_exceeded')
            pieces.append(piece)
        wire = ''.join(pieces)
        detached = json.loads(wire)
        from tools.core.atlas_typescript_inputs import auxiliary_context_identity
        identity = auxiliary_context_identity(detached)
        if (not identity or type(detached.get('files')) is not dict
                or type(detached.get('selected_files')) is not int
                or detached['selected_files'] != len(detached['files'])
                or detached.get('omitted_files') != 0):
            return unavailable('auxiliary_inventory_unavailable')
        return {'auxiliary_inventory_json': wire, 'auxiliary_context_sha256': identity,
            'auxiliary_logical_charge_bytes': base + 5 * size, 'auxiliary_reason': None}
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return unavailable('auxiliary_inventory_unavailable')


@dataclass(frozen=True)
class AtlasAuxiliaryParentObservation:
    """Positive captured-row correspondence, not a complete compiler closure."""
    status: str
    reason: str | None = None
    atlas_snapshot_id: str | None = None
    atlas_sha256: str | None = None
    primary_identity: str | None = None
    source_sha256: str | None = None
    parent_inventory_sha256: str | None = None
    captured_inventory_sha256: str | None = None
    capture_policy_sha256: str | None = None
    file_count: int | None = None
    source_bytes: int | None = None
    files_json: str | None = field(default=None, repr=False)
    capture_origin_authenticated: bool = False
    negative_resolution_authority: bool = False
    provider_verified: bool = False
    production_admitted: bool = False
    semantic_admitted: bool = False

    @property
    def available(self):
        return self.status == 'AUXILIARY_SOURCE_PARENT_CONTENT_CORRESPONDENCE'

    def files(self):
        return json.loads(self.files_json) if self.available and self.files_json is not None else None


def bind_owned_auxiliary_parent(parent, source, captured, *, expected_profile, expected_policy):
    """Use only held parent/source/capsule metadata; no source/primary/wire IO.

    The invoking owner supplies an independently held expected private profile.
    Its fixed schema is metadata IO; raw and BOM-stripped host roles stay
    separate. A parent inventory may be a positive superset of the capture.
    """
    from tools.core.atlas_io import AtlasFileContextRead
    from tools.core.owned_config_input import OwnedConfigInputs, OwnedSuppliedInputs
    from tools.core.owned_declaration_input import OwnedDeclarationInput
    from tools.core.atlas_typescript_inputs import _owned_auxiliary_capture_identity, OwnedAuxiliaryIdentityError, auxiliary_context_identity
    from tools.core.owned_text_bridge import canonical, policy_identity

    def unavailable(reason):
        return AtlasAuxiliaryParentObservation('UNAVAILABLE', reason)
    if type(parent) is not AtlasParentObservation or not parent.available:
        return unavailable('parent_not_completed')
    if (type(source) is not AtlasSourceParentObservation or not source.available
            or type(parent.context) is not AtlasFileContextRead or source.atlas_snapshot_id != parent.snapshot_id
            or source.atlas_sha256 != parent.atlas_sha256 or source.primary_identity != parent.context.identity
            or source.project_key != parent.context.project_key or source.file_key != parent.context.file_key):
        return unavailable('source_parent_mismatch')
    if parent.auxiliary_inventory_json is None:
        return unavailable('parent_auxiliary_unavailable')
    try:
        supplied = type(captured) is OwnedSuppliedInputs
        flags = ('default_enabled','production_enabled','lineage_enabled') if supplied else ('default_enabled','production_enabled','semantic_lineage')
        if (type(expected_policy) is not dict or type(expected_profile) is not str
                or supplied and (expected_profile != 'private_supplied_multifile_image' or expected_policy.get('version') != 'v7-private-supplied-multifile-image')
                or any(expected_policy.get(k) is not False for k in flags)):
            return unavailable('auxiliary_policy_unavailable')
        expected_source = expected_policy.get('atlas_relative_path', expected_policy.get('declared_source_name'))
        if not supplied and source.file_key != expected_source:
            return unavailable('auxiliary_source_selection_mismatch')
        if type(captured) in (OwnedConfigInputs, OwnedSuppliedInputs):
            raw = captured.raw_by_name
        elif type(captured) is OwnedDeclarationInput:
            raw = {expected_policy['auxiliary_atlas_path']: captured.raw}
        else:
            return unavailable('auxiliary_capture_unavailable')
        identity = _owned_auxiliary_capture_identity(captured, raw_by_name=raw,
            expected_profile=expected_profile, expected_policy_sha256=policy_identity(expected_policy))
        # The digest already matched a factory-validated descriptor before this
        # metadata schema read. Keep its path confined to the existing schemas.
        schema = expected_policy.get('schema')
        if (type(schema) is not str or not schema.startswith('config/schemas/')
                or '\\' in schema or '..' in Path(schema).parts or not schema.endswith('.schema.json')
                or validate_against_schema(Path(__file__).resolve().parents[2] / schema, 'owned_auxiliary_parent_policy', expected_policy)):
            return unavailable('auxiliary_policy_unavailable')
        inventory, captured_inventory = parent.auxiliary_inventory(), identity.inventory()
        if auxiliary_context_identity(inventory) != parent.auxiliary_context_sha256:
            return unavailable('parent_auxiliary_mismatch')
        metadata = parent.context.project_metadata(source.project_key)
        root = Path(metadata['root'])
        if (not root.is_absolute() or '..' in root.parts
                or root.as_posix() != inventory.get('project_root')
                or root.as_posix() != captured_inventory.get('project_root')):
            return unavailable('auxiliary_root_mismatch')
        parent_rows, rows = inventory.get('files'), captured_inventory['files']
        if type(parent_rows) is not dict or any(parent_rows.get(key) != value for key,value in rows.items()):
            return unavailable('auxiliary_row_mismatch')
        return AtlasAuxiliaryParentObservation('AUXILIARY_SOURCE_PARENT_CONTENT_CORRESPONDENCE',
            atlas_snapshot_id=parent.snapshot_id, atlas_sha256=parent.atlas_sha256,
            primary_identity=parent.context.identity, source_sha256=source.source_sha256,
            parent_inventory_sha256=parent.auxiliary_context_sha256,
            captured_inventory_sha256=identity.context_sha256, capture_policy_sha256=identity.policy_sha256,
            file_count=len(rows), source_bytes=identity.source_bytes, files_json=canonical(rows))
    except OwnedAuxiliaryIdentityError as exc:
        return unavailable(exc.args[0])
    except (KeyError, TypeError, ValueError, UnicodeError, OSError):
        return unavailable('auxiliary_parent_correspondence_unavailable')

@dataclass(frozen=True)
class PreparedCapturedProviderPacket:
    """Transient private raw transport; packet_json must never enter reports."""
    packet_json: str = field(repr=False)
    packet_sha256: str
    capture_sha256: str
    logical_charge_bytes: int
    wire_bytes: int
    raw_content_bytes: int
    metadata_bytes: int


def _captured_packet_reservation(wire_bytes, raw_bytes, metadata_bytes, limits):
    if any(type(value) is not int or value < 0 for value in (wire_bytes,raw_bytes,metadata_bytes)):
        raise ValueError('captured_packet_cost_unknown')
    charge=6*wire_bytes+4*raw_bytes+4*metadata_bytes
    if metadata_bytes > limits['metadata_bytes'] or charge > limits['image_bytes']:
        raise ValueError('captured_packet_preencode_budget')
    return charge


def prepare_captured_provider_packet(parent, captured_source, captured_auxiliary, *,
                                     package_policy, package_rows, query_context, producer_run_id):
    """Bind actual held captures; native owners still admit packages/compiler.
    No target reads, discovery or Program. Policy/schema reads are metadata IO.
    """
    import base64
    import re
    from pathlib import PurePosixPath
    from tools.core.owned_text_bridge import canonical, policy_identity
    from tools.core.owned_config_input import OwnedSuppliedInputs
    def require(ok, code):
        if not ok:
            raise ValueError(code)
    root = Path(__file__).resolve().parents[2]
    profiles = load_json_object_strict(root / 'config/analysis_snapshot_lineage_contract.json')['artifacts']['ts_diagnostics']
    image_base, package_base = profiles['private_supplied_multifile_image'], profiles['private_supplied_multifile_packages']
    limit = image_base['limits']
    def freeze(value):
        pieces, size = [], 0
        for piece in json.JSONEncoder(ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).iterencode(value):
            size += len(piece.encode('utf-8'))
            require(size <= limit['metadata_bytes'], 'captured_packet_metadata_budget')
            pieces.append(piece)
        return json.loads(''.join(pieces))
    require(type(captured_auxiliary) is OwnedSuppliedInputs, 'captured_packet_capsule_required')
    require(type(producer_run_id) is str and re.fullmatch('[A-Za-z0-9_-]{1,64}',producer_run_id), 'captured_packet_invocation_refused')
    source = bind_owned_source_parent(parent,captured_source,expected_policy=profiles['private_owned_text_bridge'])
    auxiliary = bind_owned_auxiliary_parent(parent,source,captured_auxiliary,
        expected_profile='private_supplied_multifile_image',expected_policy=image_base)
    require(source.available,'captured_packet_source_unavailable')
    require(auxiliary.available,'captured_packet_auxiliary_unavailable')
    held=freeze({'package':package_policy,'rows':package_rows,'context':query_context})
    package,rows,context=held['package'],held['rows'],held['context']
    require(type(rows) is list and 0 < len(rows) <= limit['auxiliary_files'],'captured_packet_package_roster')
    image=freeze(image_base);image['package_policy_sha256']=policy_identity(package)
    paths={'package':package_base['schema'],'image':image_base['schema'],
        'context':image_base['query_context_schema'],'binding':image_base['admission_binding_schema']}
    schemas={key:load_json_object_strict(root/path) for key,path in paths.items()}
    supplied={'version':schemas['binding']['properties']['version']['const'],
        'package_policy_sha256':policy_identity(package),'image_policy_sha256':policy_identity(image),
        'inventory_sha256':package.get('inventory_sha256'),'query_context_sha256':policy_identity(context),
        **{key+'_schema_sha256':policy_identity(value) for key,value in schemas.items()}}
    for key,obj in [('package',package),('image',image),('context',context),('binding',supplied)]:
        require(not validate_against_schema(root/paths[key],key,obj),'captured_packet_descriptor_refused')
    require(context['source_roots']==[source.file_key],'captured_packet_source_roster')
    facts=auxiliary.files();raw=captured_auxiliary.raw_by_name
    def ref(name):
        require(name in facts,'captured_packet_context_unbound')
        row=facts[name]
        return {'raw_sha256':row['raw_sha256'],'host_sha256':row['host_text_sha256'],'bytes':row['size_bytes']}
    require(context['config_ref']==ref('tsconfig.json') and context['project_manifest_ref']==ref('package.json'),'captured_packet_context_unbound')
    require(all(name in facts for name in context['ambient_roots']),'captured_packet_context_unbound')
    package_names,package_wire,targets=set(),[],[]
    for row in rows:
        require(type(row) is dict and 'utf8Base64' not in row and type(row.get('package')) is str and type(row.get('path')) is str,'captured_packet_package_roster')
        name='node_modules/'+row['package']+'/'+row['path']
        require('\\' not in name and ':' not in name and '..' not in PurePosixPath(name).parts
            and str(PurePosixPath(name))==name and name in facts and name not in package_names,'captured_packet_package_mapping')
        fact=facts[name]
        require(row.get('bytes')==fact['size_bytes'] and row.get('raw_sha256')==fact['raw_sha256']
            and row.get('host_text_sha256')==fact['host_text_sha256'],'captured_packet_package_content')
        package_names.add(name);item={**row,'utf8Base64':''};package_wire.append(item);targets.append((item,'utf8Base64',raw[name]))
    require(policy_identity({'pins':package['pins'],'inventory':rows})==package['inventory_sha256'],'captured_packet_package_inventory')
    provider=profiles['private_provider_symbol_observation']
    provider_schemas={key:load_json_object_strict(root/provider['schema' if key=='policy' else key+'_schema']) for key in ['policy','request','expected','observation']}
    capture={'atlas_snapshot_id':parent.snapshot_id,'atlas_sha256':parent.atlas_sha256,'primary_identity':source.primary_identity,
        'source_key':source.file_key,'source_sha256':source.source_sha256,'source_bytes':source.source_bytes,'source_policy_sha256':source.bridge_policy_sha256,
        'parent_auxiliary_context_sha256':auxiliary.parent_inventory_sha256,'captured_auxiliary_context_sha256':auxiliary.captured_inventory_sha256,
        'capture_policy_sha256':auxiliary.capture_policy_sha256,'auxiliary_files':facts}
    first={'path':source.file_key,'role':'source','utf8Base64':''};files=[first];targets.append((first,'utf8Base64',captured_source.raw))
    for name in sorted(raw):
        if name in package_names or name in ('tsconfig.json','package.json'):
            continue
        item={'path':name,'role':'auxiliary','utf8Base64':''};files.append(item);targets.append((item,'utf8Base64',raw[name]))
    packet={'version':'v1-private-captured-provider-packet','capture':capture,'capture_sha256':policy_identity(capture),
        'binding_basis':{'atlas_snapshot_id':parent.snapshot_id,'atlas_sha256':parent.atlas_sha256,'producer_run_id':producer_run_id,'source_sha256':{source.file_key:source.source_sha256}},
        'packages':{'pins':package['pins'],'files':package_wire},'package_policy':package,'image_policy':image,'context':context,
        'schemas':schemas,'expected':supplied,'files':files,'config_base64':'','project_manifest_base64':'',
        'provider_policy':provider,'provider_schemas':provider_schemas}
    targets.extend([(packet,'config_base64',raw['tsconfig.json']),(packet,'project_manifest_base64',raw['package.json'])])
    metadata=len(canonical(packet).encode('utf-8'));require(metadata<=limit['metadata_bytes'],'captured_packet_metadata_budget')
    content=sum(len(value) for _,_,value in targets)
    require(content==source.source_bytes+auxiliary.source_bytes,'captured_packet_roster_overlap')
    wire_size=metadata+sum(4*((len(value)+2)//3) for _,_,value in targets)
    charge=_captured_packet_reservation(wire_size,content,metadata,limit)
    for obj,key,value in targets:
        obj[key]=base64.b64encode(value).decode('ascii')
    wire=canonical(packet);require(len(wire.encode('utf-8'))==wire_size,'captured_packet_wire_cost_mismatch')
    return PreparedCapturedProviderPacket(wire,hashlib.sha256(wire.encode('utf-8')).hexdigest(),packet['capture_sha256'],charge,wire_size,content,metadata)


def prepare_captured_provider_compiler_packet(prepared, *, capsule, expected_inventory, python_residual_bytes):
    """Private managed compiler join. The original v1 ingress remains unchanged."""
    from tools.core.typescript_source_binding import _prepare_owned_compiler_provider_transport
    if (type(prepared) is not PreparedCapturedProviderPacket
            or hashlib.sha256(prepared.packet_json.encode()).hexdigest() != prepared.packet_sha256
            or len(prepared.packet_json.encode()) != prepared.wire_bytes):
        raise ValueError('compiler_join_prepared_packet_required')
    return _prepare_owned_compiler_provider_transport(prepared.packet_json,prepared.raw_content_bytes,
        prepared.logical_charge_bytes,capsule=capsule,expected_inventory=expected_inventory,
        python_residual_bytes=python_residual_bytes,profiles=_contract()['artifacts']['ts_diagnostics'])


@dataclass(frozen=True)
class PreparedPrivateProviderCoordinator:
    """Transient raw handoff plus separate pre-image metadata pins; never persist."""
    packet_json: str = field(repr=False)
    preflight_json: str = field(repr=False)
    packet_sha256: str
    preflight_sha256: str
    phases_json: str


def prepare_private_provider_coordinator(parent, captured_source, captured_auxiliary, *,
        compiler_capsule, expected_compiler_inventory, package_policy, package_rows,
        query_context, producer_run_id, python_residual_bytes):
    """One private preparation owner; no source acquisition, Node or Program."""
    from tools.core.typescript_source_binding import _CompilerLibraryCapsule
    if type(compiler_capsule) is not _CompilerLibraryCapsule:
        raise ValueError('coordinator_compiler_owner_required')
    primary = None
    try:
        inventory = compiler_capsule.metadata()
        if type(expected_compiler_inventory) is not dict or inventory != expected_compiler_inventory:
            raise ValueError('coordinator_inventory_mismatch')
        prepared = prepare_captured_provider_packet(parent,captured_source,captured_auxiliary,
            package_policy=package_policy,package_rows=package_rows,query_context=query_context,
            producer_run_id=producer_run_id)
        joined = prepare_captured_provider_compiler_packet(prepared,capsule=compiler_capsule,
            expected_inventory=inventory,python_residual_bytes=python_residual_bytes)
        limits = _contract()['artifacts']['ts_diagnostics']['private_supplied_multifile_image']['limits']
        expected = {'version':'v1-private-provider-coordinator-preflight',
            'packet_sha256':joined.packet_sha256,'capture_sha256':prepared.capture_sha256,
            'compiler_inventory_sha256':inventory['inventory_sha256'],
            'compiler_inventory_content_sha256':payload_sha256(inventory),
            'compiler_version':inventory['compiler_version'],'compiler_source_sha256':inventory['installed_module_sha256'],
            'producer_run_id':producer_run_id,'wire_bytes':joined.wire_bytes,
            'metadata_limit_bytes':limits['metadata_bytes'],'image_limit_bytes':limits['image_bytes']}
        frame = json.dumps(expected,sort_keys=True,separators=(',',':'),ensure_ascii=False)
        size = len(frame.encode('utf-8'));upstream = json.loads(joined.phases_json)
        graph = 7*joined.wire_bytes+6*size+2*upstream['base_wire_bytes']+4*upstream['base_content_bytes']+2*limits['metadata_bytes']+python_residual_bytes
        preparation = max(upstream[k] for k in ['capture_upper_bound_bytes','build_bytes','native_bytes'])+6*size
        if (upstream['metadata_bytes']+6*size > limits['metadata_bytes']
                or max(graph,preparation) > limits['image_bytes']):
            raise ValueError('coordinator_preparation_budget')
        phases = {'basis':'managed_handoff_and_image_phases_not_heap_or_arbitrary_aliases',
            'upstream':upstream,'preflight_bytes':size,'preparation_bytes':preparation,'graph_handoff_bytes':graph,
            'initial_native_bytes':upstream['native_bytes']+6*size,'image_limit_bytes':limits['image_bytes']}
        return PreparedPrivateProviderCoordinator(joined.packet_json,frame,joined.packet_sha256,
            hashlib.sha256(frame.encode()).hexdigest(),json.dumps(phases,sort_keys=True,separators=(',',':')))
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            try:
                compiler_capsule._require_live()
            except ValueError as error:
                if error.args != ('compiler_library_capsule_disposed',):
                    raise
            else:
                compiler_capsule.dispose()
        except BaseException:
            if primary is None:
                raise
            primary.add_note('private_provider_coordinator_cleanup_failed')


