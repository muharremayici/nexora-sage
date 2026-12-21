"""Pure, opt-in repository/project native-input association; never a resolver."""
from __future__ import annotations
from typing import Any
from tools.core.analysis_snapshot_policy import CONTRACT_PATH as SNAPSHOT_CONTRACT_PATH, load_lineage_contract
from tools.core.strict_contract_cache import load_json_object_strict_cached

CONTRACT_PATH = SNAPSHOT_CONTRACT_PATH.parent / "native_run_log_ingestion_contract.json"


from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path

from tools.core.atlas_integrity import payload_sha256
from tools.core.declared_test_imports import captured_test_source_index
from tools.core.external_generation_locator import BoundedGenerationMetadata
from tools.core.json_syntax import loads_json_strict
from tools.core.patch_input import _relative_file
from tools.core.source_snapshot_integrity import source_text_hash

PROFILE = "repository_project_inputs_v2"
SCOPE = "analysis_time_declared_input_roles_only"
_TOKEN = object()


def root_sha256(root):
    return hashlib.sha256(os.path.normcase(str(Path(root))).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class NativeSourceScopeContext:
    generation: Path
    repository_root: Path
    namespace_pointer_sha256: str
    generation_manifest_sha256: str
    generation_sqlite_json: str
    _token: object = field(repr=False)

    @property
    def generation_sqlite(self):
        return loads_json_strict(self.generation_sqlite_json)


def prepare_native_source_scope_context(namespace, expected_repository_root):
    """Use the already validated namespace capture, without another lookup or IO."""
    root = Path(expected_repository_root)
    if (type(namespace) is not BoundedGenerationMetadata or not root.is_absolute()
            or ".." in root.parts or not namespace.pointer_sha256 or not namespace.manifest_sha256):
        raise ValueError("native_scope_context_invalid")
    pointer = namespace.pointer
    if namespace.generation.name != pointer.get("run_id") or not isinstance(pointer.get("sqlite"), dict):
        raise ValueError("native_scope_context_invalid")
    import json
    return NativeSourceScopeContext(namespace.generation, root, namespace.pointer_sha256,
        namespace.manifest_sha256, json.dumps(pointer["sqlite"], sort_keys=True, separators=(",", ":")), _TOKEN)


def _frame(receipt, atlas, project, context, policy):
    if type(context) is not NativeSourceScopeContext or context._token is not _TOKEN:
        raise ValueError("native_scope_context_required")
    if policy.get("profile") != PROFILE:
        raise ValueError("native_scope_policy_invalid")
    repository = context.repository_root
    if root_sha256(repository) != receipt["identities"]["target_root_sha256"]:
        raise ValueError("native_scope_target_mismatch")
    data = atlas.get(project)
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        raise ValueError("native_scope_project_unavailable")
    value = data.get("project", {}).get("root")
    if not isinstance(value, str) or not Path(value).is_absolute() or ".." in Path(value).parts:
        raise ValueError("native_scope_project_root_invalid")
    root = Path(value)
    try:
        relative = root.relative_to(repository)
    except ValueError:
        raise ValueError("native_scope_foreign_project") from None
    prefix = "" if relative == Path(".") else _relative_file(relative.as_posix())
    frame = {"repository_root_sha256": root_sha256(repository), "project_root_sha256": root_sha256(root),
        "project_prefix": prefix, "namespace_pointer_sha256": context.namespace_pointer_sha256,
        "generation_manifest_sha256": context.generation_manifest_sha256,
        "generation_sqlite_identity_sha256": payload_sha256(context.generation_sqlite),
        "binding_policy_sha256": payload_sha256(policy)}
    return data, frame


def _project_key(relative, prefix):
    if prefix and not relative.startswith(prefix + "/"):
        return None
    return _relative_file(relative[len(prefix) + 1:] if prefix else relative)


def _references(receipt, data, frame, metadata_limit):
    inputs = receipt["inputs"]["source"]
    names = [_relative_file(row["path"]) for row in inputs]
    if not names or len(names) > 128 or len(set(names)) != len(names):
        raise ValueError("native_scope_source_inventory")
    if sum(len(name.encode("utf-8")) * 2 + 512 for name in names) > metadata_limit:
        raise ValueError("native_scope_metadata_budget")
    tests = captured_test_source_index(data, names, native_roles=True, metadata_limit=metadata_limit)
    files, prefix = data["files"], frame["project_prefix"]
    references = []
    for index, (name, source) in enumerate(zip(names, inputs)):
        key = _project_key(name, prefix)
        file = files.get(key) if key is not None else None
        test = tests[name]
        test_hash = test.get("test_sha256")
        reason = None
        role, plane, basis, reference, role_digest = "unclassified", "none", "none", None, None
        if "test_sha256" in test:
            for witness, digest in test["witnesses"]:
                witness_key = _project_key(witness, prefix)
                meta = files.get(witness_key) if witness_key is not None else None
                if (not isinstance(meta, dict) or meta.get("workspace_rel") != witness or meta.get("hash") != digest):
                    reason = "native_scope_test_source_witness"
            identity = {k: v for k, v in test.items() if k != "reason"}
            role_digest = payload_sha256(identity)
            if source.get("current_sha256") != test_hash:
                reason = "native_scope_test_bytes_mismatch"
        elif test["reason"] not in ("captured_inventory_unavailable", "suite_not_captured"):
            reason = "native_scope_test_identity_unavailable"
        if isinstance(file, dict):
            reference = file.get("hash")
            if file.get("workspace_rel") != name or source_text_hash("", reference) is None:
                reason = "native_scope_indexed_identity_unavailable"
                reference, role_digest = None, None
            else:
                role = "declared_test" if test_hash else "indexed_source"
                plane, basis = "atlas_source_text", "source_snapshot_text"
        elif test_hash:
            key, role, plane, basis, reference = None, "declared_test", "atlas_declared_test_bytes", "sha256_raw_bytes", test_hash
        else:
            reason = reason or "native_scope_source_unavailable"
        references.append({"source_input_index": index, "file": name, "project_file": key,
            "role": role, "evidence_plane": plane, "hash_basis": basis,
            "reference_hash": reference, "role_evidence_sha256": role_digest,
            "reason_codes": [reason] if reason else []})
    return references


def build_source_scope_association(receipt, captured, atlas, commit, project, context, policy, *, metadata_limit):
    from tools.core.atlas_integrity import validate_atlas_commit
    result = {"profile": PROFILE, "scope": SCOPE, "status": "UNAVAILABLE", "project": project,
        "atlas_snapshot_id": None, "input_observation_sha256": receipt["identities"]["input_observation_sha256"],
        "context": None, "reason_codes": [], "sources": []}
    try:
        data, frame = _frame(receipt, atlas, project, context, policy)
        result["context"] = frame
        if (receipt["summary"].get("current_input_correspondence") != "MATCH"
                or not receipt["inputs"].get("config")
                or any(row.get("status") != "MATCH" for row in receipt["inputs"]["config"])):
            result["reason_codes"].append("native_scope_inputs_not_matched")
        references = _references(receipt, data, frame, metadata_limit)
        for reference, source in zip(references, receipt["inputs"]["source"]):
            index = reference["source_input_index"]
            raw, observed = captured.get(index), None
            reasons = list(reference["reason_codes"])
            if isinstance(raw, bytes):
                if hashlib.sha256(raw).hexdigest() != source.get("current_sha256"):
                    reasons.append("native_scope_current_bytes_mismatch")
                try:
                    if reference["hash_basis"] == "source_snapshot_text":
                        observed = source_text_hash(raw.decode("utf-8"), reference["reference_hash"])
                    elif reference["hash_basis"] == "sha256_raw_bytes":
                        observed = hashlib.sha256(raw).hexdigest()
                except UnicodeError:
                    reasons.append("native_scope_text_unavailable")
            else:
                reasons.append("native_scope_bytes_unavailable")
            status = "UNAVAILABLE" if observed is None or reasons else "MATCH"
            if (source.get("status") != "MATCH" or not source.get("current_sha256")
                    or source.get("current_sha256") != source.get("declared_sha256")
                    or (observed is not None and observed != reference["reference_hash"])):
                status = "MISMATCH"; reasons.append("native_scope_source_mismatch")
            result["sources"].append({**reference, "observed_hash": observed,
                "status": status, "reason_codes": sorted(set(reasons))})
        checks = validate_atlas_commit(atlas, commit) if atlas and commit else []
        if checks and all(row["passed"] for row in checks):
            result["atlas_snapshot_id"] = commit["snapshot_id"]
        else:
            result["reason_codes"].append("atlas_commit_invalid_or_unavailable")
        result["reason_codes"] += [reason for row in result["sources"] for reason in row["reason_codes"]]
        if not result["reason_codes"] and all(row["status"] == "MATCH" for row in result["sources"]):
            result["status"] = "MATCH"
        elif any(row["status"] == "MISMATCH" for row in result["sources"]):
            result["status"] = "MISMATCH"
    except (ValueError, KeyError, TypeError) as exc:
        result["reason_codes"].append(str(exc) if type(exc) is ValueError else "native_scope_structure_unavailable")
    result["reason_codes"] = sorted(set(result["reason_codes"]))
    return result


def source_scope_errors(receipt, atlas, context, policy, *, metadata_limit):
    """Recheck held source/role/context facts, never reopen files or a namespace."""
    errors = []
    try:
        result = receipt["atlas_source_correspondence"]
        data, frame = _frame(receipt, atlas, result["project"], context, policy)
        if (result.get("profile") != PROFILE or result.get("scope") != SCOPE or result.get("context") != frame
                or result.get("status") != "MATCH" or result.get("reason_codes")
                or receipt["summary"]["status"] != "INGESTED"
                or receipt["summary"].get("current_input_correspondence") != "MATCH"
                or not receipt["inputs"].get("config")
                or any(row.get("status") != "MATCH" for row in receipt["inputs"]["config"])
                or result.get("input_observation_sha256") != payload_sha256(receipt["inputs"])):
            errors.append("native_scope_observation_unavailable")
        refs = _references(receipt, data, frame, metadata_limit)
        rows = result.get("sources")
        if not isinstance(rows, list) or len(rows) != len(refs):
            return errors + ["native_scope_source_inventory"]
        for reference, row, source in zip(refs, rows, receipt["inputs"]["source"]):
            expected = {**reference, "observed_hash": reference["reference_hash"], "status": "MATCH"}
            if (row != expected or reference["reason_codes"] or reference["evidence_plane"] == "none"
                    or source.get("status") != "MATCH" or not source.get("current_sha256")
                    or source.get("current_sha256") != source.get("declared_sha256")):
                errors.append("native_scope_source_not_matched")
    except (ValueError, KeyError, TypeError):
        errors.append("native_scope_context_or_structure_unavailable")
    return sorted(set(errors))


def native_ingestion_contract() -> dict[str, Any]:
    contract = load_json_object_strict_cached(CONTRACT_PATH, label="native log ingestion contract")
    limits = contract["limits"]
    keys = ("manifest_bytes", "stream_bytes", "input_bytes", "total_bytes", "input_files", "argv_items")
    if contract["meta"]["version"] != "v1" or any(type(limits[k]) is not int or limits[k] <= 0 for k in keys):
        raise ValueError("Invalid native log ingestion contract")
    normalization = contract["normalization"]
    if any(type(value) is not int or value <= 0 for value in normalization["limits"].values()):
        raise ValueError("Invalid native normalization budget")
    return contract


def source_scope_policy(profile):
    """Optional v2 policy; legacy paths never load its schema/registration."""
    from tools.core.artifact_validator import validate_against_schema
    if profile != PROFILE:
        raise ValueError("native_scope_profile_unsupported")
    contract = native_ingestion_contract()
    policy = contract.get("source_binding_profiles", {}).get(profile)
    if not isinstance(policy, dict) or validate_against_schema(
            CONTRACT_PATH.parent / "schemas/native_source_scope_policy.schema.json", "native_source_scope_policy", policy):
        raise ValueError("native_scope_policy_invalid")
    registration = load_lineage_contract()["artifacts"][contract["artifact_id"]]
    if registration.get("source_binding_profiles", {}).get(profile) != "native_declared_input_roles_v2":
        raise ValueError("native_scope_registration_invalid")
    return policy


def native_source_errors(receipt: dict[str, Any], atlas: dict[str, Any], *, native_source_scope_context=None) -> list[str]:
    """Recheck recorded source correspondence without reopening target files."""
    from tools.core.source_snapshot_integrity import source_text_hash
    from tools.core.artifact_validator import validate_payload
    if validate_payload(native_ingestion_contract()["artifact_id"], receipt):
        return ["native_receipt_invalid"]
    profile = receipt.get("atlas_source_correspondence", {}).get("profile")
    if profile is not None:
        policy = source_scope_policy(profile)
        return source_scope_errors(receipt, atlas, native_source_scope_context, policy,
                                   metadata_limit=native_ingestion_contract()["limits"]["manifest_bytes"])
    errors = []
    result = receipt.get("atlas_source_correspondence", {})
    inputs = receipt.get("inputs", {}).get("source", [])
    project = atlas.get(result.get("project"), {})
    if not isinstance(project, dict):
        return ["atlas_project_unavailable"]
    metadata = project.get("project", {})
    root = metadata.get("root") if isinstance(metadata, dict) else None
    # Recorded lexical identity only; never follow a snapshot-selected path.
    root_valid = (isinstance(root, str) and Path(root).is_absolute()
                  and ".." not in root.replace("\\", "/").split("/"))
    root_hash = root_sha256(Path(root)) if root_valid else None
    if not root_hash or root_hash != receipt.get("identities", {}).get("target_root_sha256"):
        errors.append("atlas_project_root_mismatch_or_unavailable")
    if (receipt.get("summary", {}).get("status") != "INGESTED" or not inputs
            or result.get("scope") != "analysis_time_declared_source_text_only"
            or result.get("input_observation_sha256") != payload_sha256(receipt.get("inputs"))):
        errors.append("native_source_observation_unavailable")
    rows = result.get("sources", [])
    if not isinstance(rows, list) or len(rows) != len(inputs):
        return errors + ["native_source_inventory_mismatch"]
    for index, (row, source) in enumerate(zip(rows, inputs)):
        relative = source.get("path", "").replace("\\", "/")
        files = project.get("files", {})
        file = files.get(relative, {}) if isinstance(files, dict) else {}
        reference = file.get("hash") if isinstance(file, dict) else None
        valid_hash = isinstance(reference, str) and source_text_hash("", reference) is not None
        if (row.get("source_input_index") != index or row.get("file") != relative
                or not valid_hash or row.get("atlas_hash") != reference
                or row.get("observed_text_hash") != reference or row.get("status") != "MATCH"
                or source.get("status") != "MATCH" or not source.get("current_sha256")
                or source.get("current_sha256") != source.get("declared_sha256")):
            errors.append("declared_source_not_atlas_matched")
    return sorted(set(errors))
