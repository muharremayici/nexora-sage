"""Bounded existing-log identity ingestion; no target command is executed."""
from __future__ import annotations

import hashlib
import io
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from tools.core.artifact_validator import validate_against_schema, ensure_valid_payload
from tools.core.artifact_registry import ARTIFACT_SCHEMAS
from tools.core.patch_input import _relative_file
from tools.core.config import CODE_MAPS_DIR, CONFIG_DIR, RAW_DIR
from tools.core.json_syntax import loads_json_strict
from tools.core.strict_contract_cache import load_json_object_strict_cached
from tools.core.target_repository_trust import classify_target_path, target_trust_projection

from tools.core.native_source_scope import CONTRACT_PATH


class _InputError(ValueError):
    """Stable, content-free error code; never echo untrusted input text."""


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _identity(value: Any) -> str:
    from tools.core.atlas_integrity import payload_sha256
    return payload_sha256(value)


def _contained(root: Path, relative: str) -> Path:
    # Reject absolute paths, parent traversal and Windows ADS, on all hosts.
    normalized = relative.replace("\\", "/")
    if (normalized.startswith("/") or ":" in normalized or ".." in normalized.split("/")
            or any(ord(char) < 32 for char in normalized)):
        raise _InputError("path_not_relative_or_contained")
    try:
        result = classify_target_path(root, normalized)
    except (ValueError, OSError, RuntimeError) as exc:
        raise _InputError("path_not_relative_or_contained") from exc
    if not result["contained"]:
        raise _InputError("path_not_relative_or_contained")
    return Path(result["resolved_path"])


def _read(path: Path, limit: int, budget: list[int]) -> bytes:
    # A bounded read also bounds a concurrently grown ordinary file.
    if not path.is_file():
        raise _InputError("file_unavailable")
    try:
        with path.open("rb") as stream:
            content = stream.read(min(limit, budget[0]) + 1)
    except OSError as exc:
        raise _InputError("file_unavailable") from exc
    if len(content) > limit or len(content) > budget[0]:
        raise _InputError("byte_budget_exceeded")
    budget[0] -= len(content)
    return content


def _contract() -> dict[str, Any]:
    from tools.core.native_source_scope import native_ingestion_contract
    return native_ingestion_contract()


def source_scope_policy(profile):
    from tools.core.native_source_scope import source_scope_policy as project_policy
    return project_policy(profile)


def _review_capture_policy():
    contract = _contract()
    policy = contract["review_capture"]
    if validate_against_schema(CODE_MAPS_DIR / contract["review_capture_schema"],
                               "native_review_capture_policy", policy):
        raise ValueError("native_review_capture_policy_invalid")
    return contract, policy


@dataclass(frozen=True)
class NativeReviewArtifactCapture:
    """Companion representation/pair identity, not Atlas or primary authority."""
    generation: Path
    namespace_pointer_sha256: str
    namespace_manifest_sha256: str
    receipt_json: str
    lineage_json: str
    receipt_file_sha256: str
    lineage_file_sha256: str
    receipt_payload_sha256: str
    document_bytes: tuple[int, int, int, int]
    primary_observation: str = "absent_in_same_read_snapshot"
    generation_sqlite_json: str = ""
    native_source_scope_context: Any = None

    @property
    def receipt(self):
        return loads_json_strict(self.receipt_json)

    @property
    def lineage(self):
        return loads_json_strict(self.lineage_json)

    @property
    def generation_sqlite(self):
        return loads_json_strict(self.generation_sqlite_json)

    @property
    def total_bytes(self):
        return sum(self.document_bytes)


def _review_artifact_path(generation, root, artifact_id):
    from tools.core.artifact_registry import artifact_path_for_storage_root
    resolved_root = root.resolve()
    path = artifact_path_for_storage_root(root, artifact_id)
    if (not resolved_root.is_relative_to(generation.resolve())
            or not path.resolve().is_relative_to(resolved_root)):
        raise ValueError("native_review_artifact_scope_mismatch")
    return path


def _capture_native_review_artifacts(
    *, target_dir: Path, expected_target_root: Path,
    maximum_document_bytes: int, maximum_total_bytes: int,
) -> NativeReviewArtifactCapture:
    """Opt-in JSON companions only, with primary absence held through capture.

    Existing writers/default readers are untouched. No actual source/log,
    command, writer, ingestion or Atlas acquisition occurs. All failures escape
    without a partial accepted pair; input paths/SQLite errors are not public UI.
    """
    from tools.core.db import get_current_tenant
    from tools.core.external_generation_locator import capture_current_external_target_generation
    from tools.core.json_io import (
        load_json_object_bounded_with_identity, raw_artifact_primary_presence_snapshot,
    )
    from tools.core.analysis_snapshot_lineage import (
        _contract as lineage_contract, match_lineage_receipt_digest,
    )
    from tools.core.artifact_validator import validate_payload

    if get_current_tenant():
        raise ValueError("native_review_redirected_scope_unsupported")
    contract, _policy = _review_capture_policy()
    namespace = capture_current_external_target_generation(target_dir,
        expected_target_root=expected_target_root,
        maximum_document_bytes=maximum_document_bytes,
        maximum_total_bytes=maximum_total_bytes)
    remaining = maximum_total_bytes - namespace.total_bytes
    if remaining < 1:
        raise ValueError("native_review_byte_budget_exceeded")
    artifact = contract["artifact_id"]
    registration = lineage_contract()["artifacts"][artifact]
    receipt_path = _review_artifact_path(namespace.generation,
        namespace.generation / "reports", artifact)
    lineage_path = _review_artifact_path(namespace.generation,
        namespace.generation / ".raw", registration["receipt_artifact_id"])
    with raw_artifact_primary_presence_snapshot(lineage_path) as present:
        if present:
            raise ValueError("native_review_primary_present_unsupported")
        receipt = load_json_object_bounded_with_identity(receipt_path,
            maximum_bytes=maximum_document_bytes, remaining_bytes=remaining)
        remaining -= receipt.byte_count
        if remaining < 1:
            raise ValueError("native_review_byte_budget_exceeded")
        lineage = load_json_object_bounded_with_identity(lineage_path,
            maximum_bytes=maximum_document_bytes, remaining_bytes=remaining)
        if validate_payload(artifact, receipt.data):
            raise ValueError("native_review_receipt_invalid")
        if receipt.data["summary"]["status"] != "INGESTED":
            raise ValueError("native_review_receipt_rejected")
        expected_root = _digest(os.path.normcase(str(expected_target_root)).encode("utf-8"))
        if receipt.data["identities"]["target_root_sha256"] != expected_root:
            raise ValueError("native_review_target_mismatch")
        source = receipt.data.get("atlas_source_correspondence", {})
        if source.get("status") != "MATCH" or not source.get("atlas_snapshot_id"):
            raise ValueError("native_review_declared_snapshot_unavailable")
        digest = _identity(receipt.data)
        binding, _, _errors = match_lineage_receipt_digest(lineage.data,
            artifact_id=artifact, artifact_sha256=digest,
            expected_snapshot_id=source["atlas_snapshot_id"])
        if binding != "BOUND" or lineage.data["producer"] != registration["producer"]:
            raise ValueError("native_review_pair_not_bound")
        context = None
        if source.get("profile") is not None:
            from tools.core.native_source_scope import prepare_native_source_scope_context
            source_scope_policy(source["profile"])
            context = prepare_native_source_scope_context(namespace, expected_target_root)
        return NativeReviewArtifactCapture(namespace.generation,
            namespace.pointer_sha256, namespace.manifest_sha256,
            _review_json_wire(receipt.data), _review_json_wire(lineage.data),
            receipt.content_sha256, lineage.content_sha256, digest,
            (namespace.pointer_bytes, namespace.manifest_bytes,
             receipt.byte_count, lineage.byte_count),
            generation_sqlite_json=_review_json_wire(namespace.pointer["sqlite"]),
            native_source_scope_context=context)


def _review_json_wire(value):
    """Detached held-value representation; never a file-byte identity."""
    import json
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _mixed_import_fields(line: str) -> tuple[str, str, str] | None:
    # Match only the reporter's finite grammar, not arbitrary warning/error words.
    if not line.startswith("(!) "):
        return None
    body, ending = line[4:], ", dynamic import will not move module into another chunk."
    if not body.endswith(ending) or any(ord(char) < 32 for char in body):
        return None
    module, dynamic_separator, rest = body[:-len(ending)].partition(" is dynamically imported by ")
    dynamic, static_separator, static = rest.partition(" but also statically imported by ")
    if dynamic_separator and static_separator and module.strip() and dynamic.strip() and static.strip():
        return module, dynamic, static
    return None


def _source_identifier_key(identifier: str) -> str | None:
    # String-only comparison: never resolve, open or follow a reported log path.
    if "?" in identifier or "#" in identifier:
        return None
    return os.path.normcase(identifier).replace("\\", "/") if os.name == "nt" else identifier


def _source_correspondence(
    line: str, fields: tuple[str, str, str], receipt: dict[str, Any], declared_sources: dict[str, int],
) -> dict[str, Any]:
    result = {"status": "AMBIGUOUS_FORMAT", "roles": None,
              "input_observation_sha256": receipt["identities"]["input_observation_sha256"]}
    # Reporter identifiers and joined lists are unescaped. Never guess a split.
    if any(line.count(separator) != 1 for separator in
           (" is dynamically imported by ", " but also statically imported by ")):
        return result
    roles = {}
    for role, identifier in zip(("module", "dynamic_importers", "static_importers"), fields):
        if role != "module" and ", " in identifier:
            roles[role] = {"status": "AMBIGUOUS_LIST", "source_input_index": None}
            continue
        index = declared_sources.get(_source_identifier_key(identifier))
        roles[role] = {"status": "DECLARED_SOURCE_INPUT" if index is not None else "UNRESOLVED_IDENTIFIER",
                       "source_input_index": index}
    result.update(status="ASSESSED", roles=roles)
    return result


def _observe_native_warning(
    receipt: dict[str, Any], captured: dict[str, bytes], tool: dict[str, str] | None,
    requested: str, policy: dict[str, Any], declared_sources: dict[str, int],
) -> dict[str, Any]:
    """Observe one declared warning family from the exact already hashed bytes."""
    selected = policy["formats"].get(requested)
    result = {
        "format_id": requested if selected else None, "status": "UNAVAILABLE",
        "reason_code": "input_not_ingested", "coverage": "single_warning_family_only",
        "parser_contract_sha256": _identity(policy),
        "run_sha256": receipt["identities"]["run_sha256"],
        "streams_sha256": receipt["identities"]["streams_sha256"],
        "items": [], "unmatched_nonempty_lines": None, "performance_impact": "not_measured",
    }
    if receipt["summary"]["status"] != "INGESTED":
        return result
    if not selected or tool != selected["tool"] or selected["parser"] != "vite_mixed_import_console_v1":
        result.update(status="UNSUPPORTED_FORMAT", reason_code="format_or_tool_not_supported")
        return result
    limits = policy["limits"]
    items: dict[str, dict[str, Any]] = {}
    unmatched = total_lines = occurrences = 0
    sgr = re.compile(r"\x1b\[[0-9;]*m")
    try:
        # Decode both complete captures before emitting any observation.
        decoded = {stream: content.decode("utf-8") for stream, content in captured.items()}
    except UnicodeError:
        result.update(status="UNREADABLE_FORMAT", reason_code="invalid_utf8")
        return result
    for stream, text in decoded.items():
        for line_number, raw_line in enumerate(io.StringIO(text, newline=None), 1):
            total_lines += 1
            if total_lines > limits["lines"] or len(raw_line) > limits["line_characters"]:
                result.update(status="LIMIT_EXCEEDED", reason_code="normalization_budget_exceeded")
                return result
            line = sgr.sub("", raw_line.rstrip("\r\n"))
            fields = _mixed_import_fields(line)
            if fields is None:
                unmatched += bool(line.strip())
                continue
            occurrences += 1
            if occurrences > limits["occurrences"]:
                result.update(status="LIMIT_EXCEEDED", reason_code="normalization_budget_exceeded")
                return result
            digest = _digest(line.encode("utf-8"))
            item = items.setdefault(digest, {
                "code": selected["code"], "reported_severity": selected["reported_severity"],
                "message_sha256": digest, "occurrences": [],
                "source_correspondence": _source_correspondence(line, fields, receipt, declared_sources),
            })
            item["occurrences"].append({"stream": stream, "line": line_number})
    result.update(status="OBSERVED" if items else "NO_SUPPORTED_OBSERVATIONS",
                  reason_code="supported_family_observed" if items else "supported_family_not_seen",
                  items=list(items.values()), unmatched_nonempty_lines=unmatched)
    return result


def ingest_native_run_logs(
    *, target_root: Path, bundle_root: Path, manifest_path: str,
    trust_class: str | None = None, diagnostic_format: str | None = None,
    atlas: dict[str, Any] | None = None, atlas_commit: dict[str, Any] | None = None,
    atlas_project: str | None = None,
    source_scope_profile: str | None = None, native_source_scope_context: Any = None,
) -> dict[str, Any]:
    """Hash existing files and report declared identities, not executed proof."""
    contract = _contract()
    scope_policy = source_scope_policy(source_scope_profile) if source_scope_profile is not None else None
    if (source_scope_profile is None) != (native_source_scope_context is None) or (scope_policy and not atlas_project):
        raise ValueError("native_scope_options_inconsistent")
    limits = contract["limits"]
    target = Path(target_root).resolve()
    bundle = Path(bundle_root).resolve()
    empty_stream = {"sha256": None, "declared_sha256": None, "byte_count": None, "status": "UNAVAILABLE"}
    receipt = {
        "meta": {"kind": "native_run_log_receipt", "version": "v1"},
        "summary": {"status": "REJECTED", "reason_codes": [], "reported_exit_code": None,
                    "reported_process_outcome": "unavailable", "stream_integrity": "UNAVAILABLE",
                    "current_input_correspondence": "UNAVAILABLE"},
        "identities": {key: None for key in ("manifest_sha256", "run_sha256", "target_root_sha256",
                                            "command_sha256", "tool_sha256", "input_observation_sha256", "streams_sha256")},
        "streams": {"stdout": dict(empty_stream), "stderr": dict(empty_stream)},
        "inputs": {"source": [], "config": []},
        "authority": dict(contract["authority"]),
        "claim_boundary": contract["claim_boundary"],
    }
    summary = receipt["summary"]
    budget = [limits["total_bytes"]]
    captured: dict[str, bytes] = {}
    declared_sources: dict[str, int] = {}
    source_bytes: dict[int, bytes] = {}
    tool = None
    try:
        admission = target_trust_projection(trust_class)["analysis_admission"]
        if admission not in ("allowed", "allowed_with_explicit_boundaries"):
            raise _InputError("trust_class_not_admitted")
        if not target.is_dir() or not bundle.is_dir():
            raise _InputError("root_unavailable")
        manifest_bytes = _read(_contained(bundle, manifest_path), limits["manifest_bytes"], budget)
        try:
            manifest = loads_json_strict(manifest_bytes.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise _InputError("manifest_invalid") from exc
        if validate_against_schema(CODE_MAPS_DIR / contract["manifest_schema"], "native_run_manifest", manifest):
            raise _InputError("manifest_invalid")
        tool = manifest["tool"]
        try:
            declared_root = Path(manifest["target_root"])
            if not declared_root.is_absolute() or declared_root.resolve() != target:
                raise _InputError("target_identity_mismatch")
        except (ValueError, OSError, RuntimeError) as exc:
            raise _InputError("target_identity_mismatch") from exc
        cwd = _contained(target, manifest["cwd"])
        if not cwd.is_dir():
            raise _InputError("cwd_unavailable")
        try:
            start, end = [datetime.fromisoformat(manifest[key].replace("Z", "+00:00"))
                          for key in ("started_at", "finished_at")]
            if start.tzinfo is None or end.tzinfo is None or end < start:
                raise ValueError("invalid time range")
        except ValueError as exc:
            raise _InputError("reported_time_range_invalid") from exc
        if len(manifest["argv"]) > limits["argv_items"]:
            raise _InputError("argv_budget_exceeded")
        if len(manifest["source_inputs"]) + len(manifest["config_inputs"]) > limits["input_files"]:
            raise _InputError("input_file_budget_exceeded")
        # Resolve every declared path before reading any streams/target inputs.
        stream_paths = {key: _contained(bundle, manifest[key]["path"]) for key in ("stdout", "stderr")}
        if stream_paths["stdout"] == stream_paths["stderr"]:
            raise _InputError("stream_identity_collision")
        inputs = [(kind, row, _contained(target, row["path"]))
                  for kind in ("source", "config") for row in manifest[kind + "_inputs"]]
        if len({path for _, _, path in inputs}) != len(inputs):
            raise _InputError("input_identity_collision")
        root_hash = _digest(os.path.normcase(str(target)).encode("utf-8"))
        identities = receipt["identities"]
        identities.update({
            "manifest_sha256": _digest(manifest_bytes),
            "target_root_sha256": root_hash,
            "tool_sha256": _identity(manifest["tool"]),
            "command_sha256": _identity({"argv": manifest["argv"], "cwd": os.path.normcase(str(cwd))}),
            "run_sha256": _identity({"manifest_sha256": _digest(manifest_bytes), "target_root_sha256": root_hash}),
        })
        exit_code = manifest["exit_code"]
        summary["reported_exit_code"] = exit_code
        summary["reported_process_outcome"] = ("not_reported" if exit_code is None else
                                               "reported_exit_zero" if exit_code == 0 else "reported_exit_nonzero")
        for key, path in stream_paths.items():
            content = _read(path, limits["stream_bytes"], budget)
            if diagnostic_format is not None:
                captured[key] = content
            observed = _digest(content)
            declared = manifest[key]["sha256"]
            receipt["streams"][key] = {"sha256": observed, "declared_sha256": declared,
                                      "byte_count": len(content), "status": "MATCH" if observed == declared else "MISMATCH"}
        summary["stream_integrity"] = ("MATCH" if all(row["status"] == "MATCH" for row in receipt["streams"].values())
                                       else "MISMATCH")
        if summary["stream_integrity"] != "MATCH":
            raise _InputError("stream_hash_mismatch")
        for kind, row, path in inputs:
            try:
                content = _read(path, limits["input_bytes"], budget)
                observed = _digest(content)
                if kind == "source" and atlas_project is not None:
                    source_bytes[len(receipt["inputs"]["source"])] = content
                status = "MATCH" if observed == row["sha256"] else "MISMATCH"
            except _InputError as exc:
                if str(exc) != "file_unavailable":
                    raise
                observed, status = None, "UNAVAILABLE"
            receipt["inputs"][kind].append({"path": row["path"], "declared_sha256": row["sha256"],
                                           "current_sha256": observed, "status": status})
            if kind == "source" and diagnostic_format is not None:
                key = _source_identifier_key(str(path))
                if key is not None:
                    declared_sources[key] = len(receipt["inputs"]["source"]) - 1
        rows = receipt["inputs"]["source"] + receipt["inputs"]["config"]
        if any(row["status"] == "MISMATCH" for row in rows):
            correspondence = "MISMATCH"
        elif not receipt["inputs"]["source"] or not receipt["inputs"]["config"] or any(row["status"] != "MATCH" for row in rows):
            correspondence = "INCOMPLETE"
        else:
            correspondence = "MATCH"
        summary["current_input_correspondence"] = correspondence
        identities["input_observation_sha256"] = _identity(receipt["inputs"])
        identities["streams_sha256"] = _identity(receipt["streams"])
        summary["status"] = "INGESTED"
    except _InputError as exc:
        summary["reason_codes"].append(str(exc))
    if diagnostic_format is not None:
        policy = contract["normalization"]
        if policy["formats"].get(diagnostic_format, {}).get("parser") == "eslint_json_result_array_v1":
            from tools.core.native_eslint_json import observe_eslint_json
            observation = observe_eslint_json(receipt, captured, tool, diagnostic_format,
                policy, declared_sources, _source_identifier_key, limits["input_files"])
        else:
            observation = _observe_native_warning(receipt, captured, tool, diagnostic_format,
                                                  policy, declared_sources)
        receipt["diagnostic_observations"] = observation
        if observation["status"] in ("OBSERVED", "NO_SUPPORTED_OBSERVATIONS"):
            receipt["authority"]["diagnostics"] = "bounded_family_observations_only"
    if atlas_project is not None:
        if scope_policy is not None:
            from tools.core.native_source_scope import build_source_scope_association
            receipt["atlas_source_correspondence"] = build_source_scope_association(receipt, source_bytes,
                atlas or {}, atlas_commit or {}, atlas_project, native_source_scope_context, scope_policy,
                metadata_limit=limits["manifest_bytes"])
        else:
            receipt["atlas_source_correspondence"] = _atlas_source_correspondence(
                receipt, source_bytes, atlas if isinstance(atlas, dict) else {},
                atlas_commit if isinstance(atlas_commit, dict) else {}, atlas_project)
    ensure_valid_payload(contract["artifact_id"], receipt)
    return receipt


def native_source_errors(receipt: dict[str, Any], atlas: dict[str, Any], *, native_source_scope_context=None) -> list[str]:
    """Recheck recorded source correspondence without reopening target files."""
    from tools.core.native_source_scope import native_source_errors as recheck
    return recheck(receipt, atlas, native_source_scope_context=native_source_scope_context)


def _atlas_source_correspondence(receipt, captured, atlas, commit, project):
    from tools.core.atlas_integrity import validate_atlas_commit
    from tools.core.source_snapshot_integrity import source_text_hash
    result = {"scope": "analysis_time_declared_source_text_only", "status": "UNAVAILABLE",
              "project": project, "atlas_snapshot_id": None,
              "input_observation_sha256": receipt["identities"]["input_observation_sha256"],
              "reason_codes": [], "sources": []}
    project_data = atlas.get(project, {})
    files = project_data.get("files", {}) if isinstance(project_data, dict) else {}
    if not isinstance(files, dict):
        files = {}
    for index, source in enumerate(receipt["inputs"]["source"]):
        relative = source["path"].replace("\\", "/")
        file = files.get(relative, {})
        reference = file.get("hash") if isinstance(file, dict) else None
        observed = None
        try:
            observed = source_text_hash(captured[index].decode("utf-8"), reference)
        except (KeyError, UnicodeError):
            result["reason_codes"].append("declared_source_text_unavailable")
        status = ("UNAVAILABLE" if observed is None else
                  "MATCH" if observed == reference and source["status"] == "MATCH" else "MISMATCH")
        result["sources"].append({"source_input_index": index, "file": relative,
                                  "atlas_hash": reference if isinstance(reference, str) else None,
                                  "observed_text_hash": observed, "status": status})
    receipt["atlas_source_correspondence"] = result
    checks = validate_atlas_commit(atlas, commit) if atlas and commit else []
    errors = native_source_errors(receipt, atlas) + result["reason_codes"]
    if not checks or not all(row["passed"] for row in checks):
        errors.append("atlas_commit_invalid_or_unavailable")
    else:
        result["atlas_snapshot_id"] = commit["snapshot_id"]
    result["reason_codes"] = sorted(set(errors))
    if not errors:
        result["status"] = "MATCH"
    elif any(row["status"] == "MISMATCH" for row in result["sources"]):
        result["status"] = "MISMATCH"
    return result

_SOURCE_OUTPUT_VERSION = "v1-declared-source-output-correspondence"


@dataclass(frozen=True, slots=True)
class _SourceOutputCorrespondencePolicy:
    source_limit: int
    metadata_limit: int
    receipt_keys: frozenset[str]
    identity_keys: frozenset[str]
    authority_rules: tuple[tuple[str, tuple[str, ...]], ...]
    schema_path: str
    sha256: str


def source_output_correspondence_policy() -> _SourceOutputCorrespondencePolicy:
    """Capture SAGE policy/schema metadata once, outside the pure observer."""
    contract = _contract()
    settings = contract.get("source_output_correspondence")
    if (type(settings) is not dict or set(settings) != {"version", "scope", "schema", "limit_refs"}
            or settings["version"] != _SOURCE_OUTPUT_VERSION
            or settings["scope"] != "supplied_declared_correspondence_only"
            or settings["limit_refs"] != {"source_inputs": "limits.input_files", "metadata_bytes": "limits.manifest_bytes"}):
        raise ValueError("source_output_policy_invalid")
    schema_path = _relative_file(settings["schema"])
    if not schema_path.startswith("config/schemas/") or not schema_path.endswith(".schema.json"):
        raise ValueError("source_output_policy_invalid")
    limits = contract["limits"]
    source_limit, metadata_limit = limits["input_files"], limits["manifest_bytes"]
    if any(type(v) is not int or v <= 0 or v.bit_length() > 63 for v in (source_limit, metadata_limit)):
        raise ValueError("source_output_policy_invalid")
    schema = load_json_object_strict_cached(ARTIFACT_SCHEMAS["native_run_log_receipt"], label="native receipt schema")
    properties = schema["properties"]
    rules = []
    for key, rule in sorted(properties["authority"]["properties"].items()):
        values = (rule["const"],) if "const" in rule else tuple(rule.get("enum", ()))
        if not values or any(type(v) is not str for v in values):
            raise ValueError("source_output_policy_invalid")
        rules.append((key, values))
    if (not rules or set(contract["authority"]) != {key for key, _ in rules}
            or any(contract["authority"][key] not in values for key, values in rules)):
        raise ValueError("source_output_policy_invalid")
    identity_keys = frozenset(properties["identities"]["properties"])
    receipt_keys = frozenset(properties)
    identity = _identity({"settings": settings, "source_limit": source_limit,
                          "metadata_limit": metadata_limit, "authority_rules": rules,
                          "receipt_keys": sorted(receipt_keys), "identity_keys": sorted(identity_keys)})
    return _SourceOutputCorrespondencePolicy(source_limit, metadata_limit, receipt_keys,
                                            identity_keys, tuple(rules), schema_path, identity)


@dataclass(frozen=True, slots=True)
class _SourceOutputConsumerPolicy:
    observer: _SourceOutputCorrespondencePolicy
    character_limit: int
    byte_limit: int


def source_output_consumer_policy() -> _SourceOutputConsumerPolicy:
    """Capture only the explicit consumer's finite settings; old modes ignore them."""
    contract = _contract()
    expected = {
        "version": "v1", "format": "correspondence",
        "scope": "same_invocation_declared_only_output",
        "character_limit_ref": "brief.limits.output_characters",
        "byte_limit_ref": "limits.manifest_bytes",
        "serialization": "compact_json_one_document",
    }
    settings = contract.get("source_output_correspondence_consumer")
    if type(settings) is not dict or settings != expected:
        raise ValueError("source_output_consumer_policy_invalid")
    brief = contract.get("brief")
    limits = brief.get("limits") if type(brief) is dict else None
    characters = limits.get("output_characters") if type(limits) is dict else None
    if type(characters) is not int or characters <= 0 or characters.bit_length() > 63:
        raise ValueError("source_output_consumer_policy_invalid")
    observer = source_output_correspondence_policy()
    return _SourceOutputConsumerPolicy(observer, characters, observer.metadata_limit)


def _source_output_digest(value: Any) -> bool:
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _source_output_path(value: Any, policy: _SourceOutputCorrespondencePolicy) -> str:
    if type(value) is not str or len(value) > policy.metadata_limit:
        raise ValueError("source_output_over_budget")
    return _relative_file(value)


def prepare_source_output_correspondence(
    source_input_index: Any, output_path: Any, declared_output_sha256: Any,
    *, policy: _SourceOutputCorrespondencePolicy,
) -> dict[str, Any]:
    """Admit bounded CLI scalars without touching a target; not evidence."""
    if (type(policy) is not _SourceOutputCorrespondencePolicy
            or any(type(v) is not int or v <= 0 or v.bit_length() > 63
                   for v in (policy.source_limit, policy.metadata_limit))):
        raise ValueError("source_output_policy_invalid")
    index = source_input_index
    if type(index) is str:
        # Bound decimal conversion before int(); never echo user-controlled text.
        if (not index or len(index) > len(str(policy.source_limit))
                or any(c not in "0123456789" for c in index)):
            raise ValueError("source_output_claim_invalid")
        index = int(index)
    if (type(index) is not int or not 0 <= index < policy.source_limit
            or not _source_output_digest(declared_output_sha256)):
        raise ValueError("source_output_claim_invalid")
    return {"version": _SOURCE_OUTPUT_VERSION, "source_input_index": index,
            "output_path": _source_output_path(output_path, policy),
            "declared_output_sha256": declared_output_sha256}


def observe_supplied_source_output_correspondence(
    receipt: dict[str, Any], claim: dict[str, Any], *, policy: _SourceOutputCorrespondencePolicy,
) -> dict[str, Any]:
    """Observe one supplied declaration; no files, producers, mutation or attestation.

    Unselected receipt values/source rows are never copied or traversed. The
    context digest covers selected metadata only, not the complete receipt.
    """
    if (type(policy) is not _SourceOutputCorrespondencePolicy
            or any(type(v) is not int or v <= 0 or v.bit_length() > 63
                   for v in (policy.source_limit, policy.metadata_limit))):
        raise ValueError("source_output_policy_invalid")

    def object_fields(value, allowed, required):
        if (type(value) is not dict or len(value) > len(allowed)
                or any(type(k) is not str for k in value)
                or not set(value) <= allowed or not required <= set(value)):
            raise ValueError("source_output_receipt_invalid")

    fields = {"version", "source_input_index", "target_root_sha256", "output_path", "declared_output_sha256"}
    if (type(claim) is not dict or len(claim) != len(fields)
            or any(type(k) is not str for k in claim) or set(claim) != fields
            or type(claim["version"]) is not str
            or claim["version"] != _SOURCE_OUTPUT_VERSION
            or type(claim["source_input_index"]) is not int
            or not _source_output_digest(claim["target_root_sha256"]) or not _source_output_digest(claim["declared_output_sha256"])):
        raise ValueError("source_output_claim_invalid")
    prepared = prepare_source_output_correspondence(
        claim["source_input_index"], claim["output_path"], claim["declared_output_sha256"],
        policy=policy)
    object_fields(receipt, policy.receipt_keys, {"meta", "identities", "inputs", "authority"})
    meta = receipt["meta"]
    object_fields(meta, {"kind", "version"}, {"kind", "version"})
    if (type(meta["kind"]) is not str or meta["kind"] != "native_run_log_receipt"
            or type(meta["version"]) is not str or meta["version"] != "v1"):
        raise ValueError("source_output_receipt_invalid")
    identities = receipt["identities"]
    object_fields(identities, policy.identity_keys, {"target_root_sha256", "input_observation_sha256"})
    root, observation = identities["target_root_sha256"], identities["input_observation_sha256"]
    if not _source_output_digest(root) or not _source_output_digest(observation) or claim["target_root_sha256"] != root:
        raise ValueError("source_output_receipt_invalid")
    authority = receipt["authority"]
    authority_keys = {key for key, _ in policy.authority_rules}
    object_fields(authority, authority_keys, authority_keys)
    if any(type(authority[key]) is not str or authority[key] not in values
           for key, values in policy.authority_rules):
        raise ValueError("source_output_receipt_invalid")
    inputs = receipt["inputs"]
    object_fields(inputs, {"source", "config"}, {"source"})
    sources = inputs["source"]
    if type(sources) is not list or len(sources) > policy.source_limit:
        raise ValueError("source_output_over_budget")
    index = claim["source_input_index"]
    if not 0 <= index < len(sources):
        raise ValueError("source_output_claim_invalid")
    source = sources[index]
    keys = {"path", "declared_sha256", "current_sha256", "status"}
    object_fields(source, keys, keys)
    if (not _source_output_digest(source["declared_sha256"]) or type(source["status"]) is not str
            or source["status"] not in {"MATCH", "MISMATCH", "UNAVAILABLE"}):
        raise ValueError("source_output_receipt_invalid")
    current = source["current_sha256"]
    if ((source["status"] == "UNAVAILABLE" and current is not None)
            or (source["status"] != "UNAVAILABLE" and not _source_output_digest(current))
            or (source["status"] == "MATCH" and current != source["declared_sha256"])
            or (source["status"] == "MISMATCH" and current == source["declared_sha256"])):
        raise ValueError("source_output_receipt_invalid")
    source_path = _source_output_path(source["path"], policy)
    output_path = prepared["output_path"]
    selected = {"target_root_sha256": root, "input_observation_sha256": observation,
                "source_input_index": index, "source": dict(source)}
    result = {
        "version": _SOURCE_OUTPUT_VERSION,
        "scope": "supplied_declared_correspondence_only", "status": "DECLARED_NOT_ATTESTED",
        "identity_binding": "supplied_receipt_metadata_only", "policy_sha256": policy.sha256,
        "selected_receipt_context_sha256": _identity(selected), "target_root_sha256": root,
        "input_observation_sha256": observation, "source_input_index": index,
        "source": {**source, "path": source_path, "hash_algorithm": "sha256",
                   "identity_basis": "supplied_native_source_row"},
        "output": {"path": output_path, "declared_sha256": claim["declared_output_sha256"]},
        "observed_output_sha256": None, "origin_proven": False,
        "historical_execution_verified": False, "complete_inputs_verified": False,
        "runtime_equivalence": False, "ranking_authority": False, "edit_or_release_authority": False,
    }
    # Only the fixed, prechecked selected fields enter this bounded serialization.
    from tools.core.atlas_transfer_primitives import _canonical_json
    if len(_canonical_json(result).encode("utf-8")) > policy.metadata_limit:
        raise ValueError("source_output_over_budget")
    return result


def _load_native_atlas_review_context(capture, *, maximum_atlas_bytes,
        maximum_document_bytes, maximum_parts, remaining_bytes):
    """Private captured-generation SQLite-only handoff, never a resolver."""
    return _load_captured_generation_atlas(capture.generation, capture.generation_sqlite,
        maximum_atlas_bytes=maximum_atlas_bytes, maximum_document_bytes=maximum_document_bytes,
        maximum_parts=maximum_parts, remaining_bytes=remaining_bytes)


def _load_captured_generation_atlas(generation, declaration, *, maximum_atlas_bytes,
        maximum_document_bytes, maximum_parts, remaining_bytes):
    """One common confined read-only Atlas/commit owner, never a namespace lookup."""
    from tools.core.db import get_current_tenant
    from tools.core.artifact_store import ArtifactStore
    from tools.core.artifact_registry import artifact_path_for_storage_root

    if get_current_tenant():
        raise ValueError("atlas_review_redirected_scope_unsupported")
    raw = generation / '.raw'
    if (generation != generation.resolve() or raw.resolve() != raw
            or raw.resolve() == RAW_DIR.resolve()):
        raise ValueError("atlas_review_generation_scope")
    store = ArtifactStore(raw_dir=raw)
    database = store.db_manager.db_path
    if not database.resolve().is_relative_to(raw):
        raise ValueError("atlas_review_generation_scope")
    if (not isinstance(declaration, dict)
            or declaration.get('path') != database.relative_to(generation).as_posix()):
        raise ValueError("atlas_review_generation_scope")
    commit_path = artifact_path_for_storage_root(raw, 'atlas_commit')
    if commit_path.parent != raw:
        raise ValueError("atlas_review_commit_scope")
    return store.load_sqlite_atlas_review_context(expected_atlas=declaration,
        commit_name=commit_path.stem, maximum_atlas_bytes=maximum_atlas_bytes,
        maximum_document_bytes=maximum_document_bytes, maximum_parts=maximum_parts,
        remaining_bytes=remaining_bytes)
