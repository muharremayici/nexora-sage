"""Shared source/parent handoff types and pure correspondence; no I/O or runtime config."""
from __future__ import annotations
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import posixpath
import re
from typing import Any

_SEMANTIC_OWNER_TOKEN = object()

@dataclass(frozen=True)
class AtlasParentObservation:
    """Internal parent/storage correspondence, never capture/provider attestation.

    The held commit is validated against the held full parent; its persisted
    representation is not reread or certified. The selected context is detached
    from one verified primary read, not a promise of freshness after this call.
    """
    status: str
    reason: str | None = None
    context: Any = field(default=None, repr=False)
    snapshot_id: str | None = None
    atlas_sha256: str | None = None
    persisted_payload_bytes: int | None = None
    requested_max_parent_bytes: int | None = None
    stored_commit_verified: bool = False
    capture_verified: bool = False
    provider_verified: bool = False
    auxiliary_inventory_json: str | None = field(default=None, repr=False)
    auxiliary_context_sha256: str | None = None
    auxiliary_logical_charge_bytes: int | None = None
    auxiliary_reason: str | None = 'not_requested'

    def auxiliary_inventory(self):
        if not self.available or self.auxiliary_inventory_json is None:
            return None
        return json.loads(self.auxiliary_inventory_json)

    @property
    def available(self) -> bool:
        return self.status == 'PARENT_STORAGE_CORRESPONDENCE'

class AtlasParentHandoff:
    """Explicit one-shot receiver for generate_atlas's optional parent handoff.

    max_parent_bytes is a request payload ceiling, not a heap budget or policy
    grant. No callback receives the mutable parent. Type/token checks prevent
    accidental lifecycle mixing; Python callers are not an authentication edge.
    There is deliberately no JSON import or public artifact admission path.
    """
    __slots__ = ('_project', '_file_key', '_max_parent_bytes', '_state', '_token', '_raw_dir', '_observation', '_include_auxiliary')

    def __init__(self, project: str, file_key: str, *, max_parent_bytes: int, include_auxiliary: bool = False):
        if type(project) is not str or not project or type(file_key) is not str or not file_key:
            raise ValueError('atlas_parent_handoff_selection')
        if type(max_parent_bytes) is not int or max_parent_bytes < 1:
            raise ValueError('atlas_parent_handoff_budget')
        if type(include_auxiliary) is not bool:
            raise ValueError('atlas_parent_handoff_auxiliary_request')
        self._include_auxiliary = include_auxiliary
        self._project, self._file_key = project, file_key
        self._max_parent_bytes = max_parent_bytes
        self._state, self._token, self._raw_dir = 'pending', None, None
        self._observation = AtlasParentObservation('UNAVAILABLE', 'producer_not_completed')

    @property
    def observation(self) -> AtlasParentObservation:
        if self._state != 'finished':
            return AtlasParentObservation('UNAVAILABLE', 'producer_not_completed')
        return self._observation

@dataclass(frozen=True, eq=False)
class _SemanticInputContext:
    metadata_json: str = field(repr=False)
    token: object = field(repr=False)
    file_invocation: object = field(default=None, repr=False)

def held_file_invocation(context):
    if type(context) is _SemanticInputContext and context.token is _SEMANTIC_OWNER_TOKEN:
        return context.file_invocation
    return None

# Recorded correspondence for one ordinary Program file; no acquisition or I/O.


def _sha256(value):
    return isinstance(value, str) and len(value) == 64 and re.fullmatch("[0-9a-f]{64}", value) is not None


@dataclass(frozen=True, repr=False)
class _FileInvocation:
    run_id: str
    project: str
    snapshot_id: str
    atlas_sha256: str
    version: str
    library: str
    module: str
    module_sha256: str
    max_rows: int
    generation_id: str
    manifest_sha256: str
    store_sha256: str
    file_key: str


def _file_invocation(parent, run_id, projects, inventory, limit, file_generation):
    """Retain immutable scalar references from the existing pre-invocation owner."""
    if (len(projects) != 1 or inventory.get("version") != "v1" or inventory.get("status") != "captured"
            or inventory.get("authority") != "producer_preinvocation_installation_capture"
            or inventory.get("collector_run_id") != run_id or not _sha256(inventory.get("inventory_sha256"))
            or not _sha256(inventory.get("installed_module_sha256"))
            or any(type(inventory.get(k)) is not str or not inventory[k]
                   for k in ("library_root", "installed_module", "compiler_version"))):
        return None
    if type(file_generation) is not tuple or len(file_generation) != 2:
        return None
    pointer, writer = file_generation
    if type(pointer) is not dict or type(writer) is not AtlasParentHandoff:
        return None
    observation = writer.observation
    storage = pointer.get("sqlite")
    if (not observation.available or observation.snapshot_id != parent["snapshot_id"]
            or observation.atlas_sha256 != parent["atlas_sha256"] or observation.context.project_key != projects[0]
            or not isinstance(storage, dict) or storage.get("atlas_payload_sha256") != observation.atlas_sha256
            or storage.get("atlas_payload_bytes") != observation.persisted_payload_bytes
            or not _sha256(pointer.get("generation_manifest_sha256"))
            or type(pointer.get("run_id")) is not str or not pointer["run_id"]):
        return None
    store_sha256 = observation.context.primary_store_scope_sha256
    if not _sha256(store_sha256):
        return None
    return _FileInvocation(run_id, projects[0], parent["snapshot_id"], parent["atlas_sha256"],
                           inventory["compiler_version"], inventory["library_root"], inventory["installed_module"],
                           inventory["installed_module_sha256"], limit, pointer["run_id"],
                           pointer["generation_manifest_sha256"], store_sha256, observation.context.file_key)


def _unknown(reason):
    return {"status": "UNAVAILABLE", "reason": reason}


def _path_match(path, expected, sensitive):
    """An alias can make two recorded rows ambiguous; never use it as a match."""
    if path == expected:
        return "exact"
    normalized = posixpath.normpath(path.replace("\\", "/"))
    if normalized == expected or (not sensitive and normalized.casefold() == expected.casefold()):
        return "alias"
    return "other"


def _recorded_text(data, context, project_root, key, invocation, budget):
    manifest = data.get("checked_source_manifest")
    if (not isinstance(manifest, dict) or manifest.get("version") != "v1"
            or manifest.get("scope") != "semantic_context_not_snapshot_bound"
            or manifest.get("hash_basis") != "sha256_utf8_source_text"):
        return _unknown("program_manifest_unavailable")
    files, names = manifest.get("files"), manifest.get("program_project_source_files")
    observations = context.get("observations")
    recorded_limit = context.get("observation_limit")
    if (type(recorded_limit) is not int or not 0 < recorded_limit <= invocation.max_rows
            or any(not isinstance(rows, list) or len(rows) > invocation.max_rows for rows in (files, names))
            or not isinstance(observations, list) or len(observations) > recorded_limit):
        return _unknown("compiler_record_limit_or_type")
    total, omitted, local = (manifest.get(k) for k in ("source_files_total", "omitted_files", "program_project_source_files_total"))
    calls = context.get("observed_calls")
    if (any(type(v) is not int or v < 0 for v in (total, omitted, local))
            or len(files) + omitted != total or not len(names) <= local <= total
            or local - len(names) > omitted or len(names) > len(files)):
        return _unknown("program_manifest_counts_invalid")
    if (context.get("observations_complete") is not True or type(context.get("omitted_observations")) is not int
            or context["omitted_observations"] != 0 or type(calls) is not int or calls < len(observations)
            or type(context.get("use_case_sensitive_file_names")) is not bool):
        return _unknown("host_observations_incomplete")
    sensitive = context["use_case_sensitive_file_names"]
    expected_path = (project_root / key).as_posix()
    # Bound path inspection and temporary normalization before allocating scratch.
    def match(path, expected):
        nonlocal budget
        if type(path) is not str or not path or 16 * len(path) > budget:
            return "invalid"
        budget -= 16 * len(path)
        if "\x00" in path:
            return "invalid"
        return _path_match(path, expected, sensitive)

    member = False
    for name in names:
        relation = match(name, key)
        if relation in ("alias", "invalid") or (member and relation == "exact"):
            return _unknown("program_member_ambiguous_or_invalid")
        member |= relation == "exact"
    if not member:
        return _unknown("program_member_not_observed")
    digest = None
    for row in files:
        relation = match(row.get("file") if isinstance(row, dict) else None, key)
        if relation in ("alias", "invalid") or (digest is not None and relation == "exact"):
            return _unknown("program_row_ambiguous_or_invalid")
        if relation == "exact":
            digest = row.get("sha256")
            if not _sha256(digest):
                return _unknown("program_sha256_unavailable")
    if digest is None:
        return _unknown("program_row_missing")
    read_seen = False
    for row in observations:
        if not isinstance(row, dict) or type(row.get("stage")) is not str or type(row.get("operation")) is not str:
            return _unknown("host_observation_invalid")
        if row["stage"] != "compiler" or row["operation"] != "readFile":
            continue
        relation = match(row.get("path"), expected_path)
        if relation in ("alias", "invalid"):
            return _unknown("host_path_ambiguous_or_invalid")
        if relation == "exact":
            value = row.get("value")
            if (row.get("allowed") is not True or row.get("access_status") != "present"
                    or row.get("input_scope") != "workspace" or row.get("io_failure") or row.get("error_code")
                    or not isinstance(value, dict) or value.get("text_sha256") != digest):
                return _unknown("host_read_inconsistent")
            read_seen = True
    return digest if read_seen else _unknown("host_read_not_observed")


def compare_recorded_compiler_file(selection, target, project_root, payload, invocation, budget):
    """Inputs come from the validated Atlas row and independently held invocation respectively."""
    producer = selection.get("producer_relation", {})
    if producer.get("status") != "PRODUCER_FILE_CORRESPONDENCE":
        return _unknown("producer_file_unavailable")
    if not isinstance(invocation, _FileInvocation):
        return _unknown("compiler_owner_unavailable")
    project, key = selection["project"], selection["atlas_rel_path"]
    if (invocation.snapshot_id != producer["snapshot_id"] or selection["primary_identity"] != "sqlite:" + invocation.atlas_sha256
            or project != invocation.project):
        return _unknown("compiler_parent_or_project_mismatch")
    if (invocation.file_key != key or invocation.generation_id != selection["run_id"]
            or invocation.manifest_sha256 != selection["generation_manifest_sha256"]
            or invocation.store_sha256 != selection["primary_store_scope_sha256"]):
        return _unknown("compiler_generation_mismatch")
    if (not isinstance(payload, dict) or payload.get("collector_status") != "OK"
            or type(payload.get("collector_exit_code")) is not int or payload["collector_exit_code"] != 0):
        return _unknown("collector_unsuccessful")
    meta, projects = payload.get("meta"), payload.get("projects")
    if (not isinstance(meta, dict) or meta.get("kind") != "ts_diagnostics" or meta.get("version") != "v1"
            or meta.get("collector_run_id") != invocation.run_id):
        return _unknown("compiler_invocation_mismatch")
    scope = meta.get("execution_scope")
    if (not isinstance(scope, dict) or scope.get("requested_projects") != [project]
            or scope.get("analyzed_projects") != [project] or scope.get("unavailable_requested_projects") != []
            or not isinstance(projects, dict) or len(projects) != 1 or project not in projects):
        return _unknown("compiler_project_scope_mismatch")
    data = projects[project]
    context = data.get("semantic_context") if isinstance(data, dict) else None
    if (not isinstance(context, dict) or data.get("mode") != "semantic" or data.get("status") != "OK"
            or data.get("project") != project or context.get("authority") != "observation_only"
            or context.get("version") != "v1" or context.get("path_basis") != "normalized_absolute_host_paths"
            or context.get("hash_basis") != "sha256_utf8_host_text_and_canonical_json_observations"):
        return _unknown("semantic_context_unavailable")
    root = Path(project_root).as_posix()
    if (data.get("project_root") != root or context.get("workspace_root") != target.as_posix()
            or context.get("project_root") != root or context.get("current_directory") != root):
        return _unknown("compiler_root_mismatch")
    compiler = context.get("compiler")
    if (not isinstance(compiler, dict) or meta.get("compiler_version") != invocation.version
            or compiler.get("version") != invocation.version or compiler.get("library_root") != invocation.library
            or compiler.get("installed_module") != invocation.module
            or compiler.get("installed_module_sha256") != invocation.module_sha256
            or compiler.get("module_hash_basis") != "installed_entry_bytes_read_before_analysis"):
        return _unknown("compiler_installation_mismatch")
    # Temporary path buffers are released before the caller charges the actual output.
    scratch = 16 * (len(key) + len(root) + len(invocation.run_id))
    if budget <= scratch:
        return _unknown("compiler_result_budget_exceeded")
    digest = _recorded_text(data, context, Path(project_root), key, invocation, budget - scratch)
    if isinstance(digest, dict):
        return digest
    status = "RECORDED_TEXT_MATCH" if digest == selection["source_text_identity"]["sha256"] else "RECORDED_TEXT_DIFFERS"
    return {"status": status, "compiler_text_sha256": digest,
            "collector_run_sha256": hashlib.sha256(invocation.run_id.encode("utf-8")).hexdigest()}


def recorded_diagnostic_location(selection, payload, invocation, index, budget):
    """Verify one emitted coordinate in the already matched invocation, without reopening source."""
    relation = selection.get("compiler_relation", {})
    if relation.get("status") != "RECORDED_TEXT_MATCH":
        return _unknown("compiler_text_not_matched")
    if type(index) is not int or index < 0:
        return _unknown("diagnostic_index_invalid")
    project, key = selection["project"], selection["atlas_rel_path"]
    data = payload["projects"][project]
    rows = data.get("diagnostics")
    locations = data.get("program_diagnostic_locations")
    if not isinstance(locations, dict) or locations.get("version") != "v1":
        return _unknown("diagnostic_locations_not_recorded")
    proofs = locations.get("rows")
    summary = data.get("summary")
    if (not isinstance(rows, list) or len(rows) > invocation.max_rows or not isinstance(proofs, list)
            or len(proofs) != len(rows) or not isinstance(summary, dict)
            or type(summary.get("emitted")) is not int or summary["emitted"] != len(rows)):
        return _unknown("diagnostic_inventory_invalid")
    if index >= len(rows):
        return _unknown("diagnostic_not_emitted")
    row, proof = rows[index], proofs[index]
    if not isinstance(row, dict) or row.get("file") != key or not isinstance(proof, dict):
        return _unknown("diagnostic_file_unbound")
    files = data["checked_source_manifest"]["files"]
    slot, offset = proof.get("manifest_index"), proof.get("start_utf16")
    if type(slot) is not int or not 0 <= slot < len(files):
        return _unknown("diagnostic_manifest_index_invalid")
    checked = files[slot]
    digest = relation["compiler_text_sha256"]
    if checked.get("file") != key or checked.get("sha256") != digest:
        return _unknown("diagnostic_file_unbound")
    code, line, column = row.get("code"), row.get("line"), row.get("character")
    if (not isinstance(code, str) or len(code) > 18 or not re.fullmatch(r"TS(?:0|[1-9][0-9]*)", code)
            or type(offset) is not int or not 0 <= offset <= selection["source_text_identity"]["utf8_bytes"]
            or any(type(v) is not int or not 1 <= v <= offset + 1 for v in (line, column))
            or not _sha256(proof.get("coordinate_sha256"))):
        return _unknown("diagnostic_coordinate_invalid")
    # Reserve before serializing caller-selected names. JSON control escapes expand by at most six characters.
    if 30 * (len(invocation.run_id) + len(project) + len(key)) > budget:
        return _unknown("diagnostic_result_budget_exceeded")
    frame = ["program-diagnostic-location-v1", invocation.run_id, project, index, slot, digest, key,
             code, line, column, offset]
    wire = json.dumps(frame, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if 5 * len(wire) > budget:
        return _unknown("diagnostic_result_budget_exceeded")
    if hashlib.sha256(wire).hexdigest() != proof["coordinate_sha256"]:
        return _unknown("diagnostic_coordinate_mismatch")
    return {"status": "RECORDED_DIAGNOSTIC_LOCATION", "diagnostic_index": index, "code": code,
            "line": line, "column_utf16": column, "start_utf16": offset}
