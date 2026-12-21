from __future__ import annotations
from tools.core.polyglot_imports import (import_binding_admission_current,
    QUALIFIED_IMPORT_CALLS_CURRENT, QUALIFIED_IMPORT_CALLS_PARTIAL)

import logging
import hashlib
import io
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from tools.core.config import CONFIG_DIR, DYNAMIC_CONFIG, RAW_DIR, REPORTS_DIR, ROOT, save_json_atomic, save_text_atomic
from tools.core.json_io import load_json_file, load_text_file
from tools.core.persistence_limits import load_persistence_limits
from tools.core.json_syntax import JSONSelectionLimitError, loads_json_strict, select_json_object_path, select_json_object_paths, _unique_object_pairs
from tools.core.db import SQLiteManager
from tools.core.source_snapshot_integrity import snapshot_hash_algorithms, source_text_hash
from tools.core.audit_finding_facts import (
    AUDIT_FINDINGS_FACT_ARTIFACT,
    AUDIT_FINDINGS_FACT_KEY,
    audit_finding_severity,
    audit_finding_code,
    canonical_audit_finding_message,
    build_canonical_finding_manifest,
    build_scoped_finding_manifest,
    normalize_finding_scope_refs,
)
from tools.core.path_identity import strip_current_directory_prefix
from tools.core.stdio import best_effort_print
from tools.core.unmanaged_atomic_io import native_filesystem_path
from tools.core.search_identifiers import derived_search_identifier_valid
from tools.core.class_member_search import recorded_class_members

logger = logging.getLogger("SAGE.ArtifactStore")

_write_locks: dict[str, threading.Lock] = {}
_write_threads: dict[str, list[threading.Thread]] = {}
_shadow_worker_ids: dict[threading.Thread, str] = {}
_shadow_worker_records: dict[str, dict[str, Any]] = {}
_active_shadow_run_id = ""
_locks_mutex = threading.Lock()
_PROFILED_ARTIFACTS = {"atlas", "genome", "fractal_map", "audit_report", "quality_gate", "state_flow"}
_PROFILE_LOG_THRESHOLD_SECONDS = 0.25
_SHADOW_LIFECYCLE_IDENTITY_LIMIT = 50


def atlas_file_context_paths(project: str, rel_path: str) -> tuple[tuple[str, ...], ...]:
    """One fixed Atlas roster shared by the SQLite and JSON context readers."""
    if type(project) is not str or not project or type(rel_path) is not str or not rel_path:
        raise ValueError('Exact project and ordinary file keys are required.')
    return ((project, 'project'), (project, 'files', rel_path))


class UnsafeScopedAtlasProjectionError(RuntimeError):
    """Raised before a scoped Atlas write could erase unselected project truth."""


class ArtifactPrimaryWriteError(RuntimeError):
    """Raised when the authoritative artifact store cannot commit a payload."""


class CorruptPartitionedPayloadError(RuntimeError):
    """Raised when a partitioned state payload cannot prove complete byte identity."""


def _artifact_profile_log(profile_timings: dict[str, Any]) -> None:
    message = json.dumps(profile_timings, ensure_ascii=False)
    logger.info("[ARTIFACT_STORE_PROFILE] %s", message)


def _record_store_degradation(operation: str, subject: str, exc: BaseException, fallback: str) -> None:
    try:
        from tools.core.honesty_telemetry import record_honesty_event

        record_honesty_event(
            component="artifact_store",
            category="storage_fallback",
            operation=operation,
            subject=subject,
            severity="error",
            reason="SQLite primary storage path failed",
            fallback=fallback,
            claim_impact="artifact_freshness_requires_validation",
            evidence_source="sqlite_exception",
            exception=exc,
        )
    except Exception as telemetry_exc:
        logger.error("[HONESTY] Artifact store degradation telemetry failed: %s", telemetry_exc)


def _record_atlas_primary_read_failure(subject: Path, exc: BaseException) -> None:
    """Observe refused source evidence; telemetry failure cannot enable recovery."""
    try:
        from tools.core.honesty_telemetry import record_honesty_event

        record_honesty_event(component='atlas_io', category='storage_fallback',
            operation='load_atlas_data_with_identity', subject=str(subject),
            reason='Current primary Atlas content could not be verified.',
            fallback='unavailable_primary_atlas', claim_impact='atlas_source_evidence_unavailable', exception=exc)
    except Exception as telemetry_exc:
        logger.error('[HONESTY] Refused Atlas primary read telemetry failed: %s', telemetry_exc)


def _record_store_missing_row_event(name: str, details: dict[str, Any]) -> None:
    try:
        from tools.core.honesty_telemetry import record_honesty_event

        record_honesty_event(
            component="artifact_store",
            category="storage_fallback",
            operation="load_raw_missing_sqlite_row",
            subject=name,
            severity="warning",
            reason="SQLite primary state_payloads row was missing for a managed raw artifact.",
            fallback="shadow_json_read_and_sqlite_self_heal",
            claim_impact="artifact_freshness_self_healed",
            evidence_source="missing_state_payload",
            details=details,
        )
    except Exception as telemetry_exc:
        logger.error("[HONESTY] Artifact missing-row telemetry failed: %s", telemetry_exc)


def _payload_sha(serialized: str | bytes) -> str:
    payload_bytes = serialized if isinstance(serialized, bytes) else serialized.encode("utf-8", errors="replace")
    return hashlib.sha256(payload_bytes).hexdigest()


def _payload_digest(payload: Any) -> str:
    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return _payload_sha(serialized)


def _atlas_payload_counts(payload: dict[str, Any]) -> tuple[int, int, int]:
    """Return canonical project, file and dependency-source counts."""
    project_count = 0
    file_count = 0
    dependency_source_count = 0
    for project_key, project_data in payload.items():
        if project_key == "symbols" or not isinstance(project_data, dict):
            continue
        project_count += 1
        files = project_data.get("files")
        dependencies = project_data.get("dependencies")
        if isinstance(files, dict):
            file_count += sum(1 for metadata in files.values() if isinstance(metadata, dict))
        if isinstance(dependencies, dict):
            dependency_source_count += len(dependencies)
    return project_count, file_count, dependency_source_count


def _source_snapshot_projection_scope() -> dict[str, set[str]] | None:
    """Return the current surgical source snapshot scope, if one is active."""
    raw_scope = DYNAMIC_CONFIG.get("_source_snapshot_projection_scope")
    if not isinstance(raw_scope, dict):
        return None
    scope: dict[str, set[str]] = {}
    for project_key, paths in raw_scope.items():
        if not isinstance(paths, (list, tuple, set)):
            continue
        normalized = {
            str(path).replace("\\", "/").strip("/")
            for path in paths
            if str(path or "").strip()
        }
        scope[str(project_key)] = normalized
    return scope


def _source_snapshot_log(message: str) -> None:
    best_effort_print(f"[source-snapshots] {message}", flush=True)


def _compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _iter_bounded_canonical_json_chunks(value: Any, max_chars: int) -> Iterator[str]:
    """Yield exact canonical JSON in bounded text chunks."""
    chunk_limit = int(max_chars)
    if chunk_limit < 1:
        raise ValueError("Canonical JSON chunk size must be positive.")
    encoder = json.JSONEncoder(ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    buffered_pieces: list[str] = []
    buffered_chars = 0
    for text_piece in encoder.iterencode(value):
        offset = 0
        while offset < len(text_piece):
            available = chunk_limit - buffered_chars
            end = min(len(text_piece), offset + available)
            buffered_pieces.append(text_piece[offset:end])
            buffered_chars += end - offset
            offset = end
            if buffered_chars == chunk_limit:
                yield "".join(buffered_pieces)
                buffered_pieces = []
                buffered_chars = 0
    if buffered_pieces:
        yield "".join(buffered_pieces)


def _candidate_violation_paths(violation: dict[str, Any], project_path: str = "") -> list[str]:
    candidates: list[str] = []
    for key in ("atlas_rel_path", "file", "path", "workspace_rel", "repo_relative_path"):
        value = str(violation.get(key) or "").replace("\\", "/").strip()
        if not value:
            continue
        if "::" in value:
            value = value.split("::", 1)[1]
        for candidate in (value, strip_current_directory_prefix(value)):
            if candidate and candidate not in candidates:
                candidates.append(candidate)
        normalized_project_path = str(project_path or "").replace("\\", "/").strip().strip("/")
        if normalized_project_path and value.startswith(normalized_project_path + "/"):
            stripped = strip_current_directory_prefix(value[len(normalized_project_path) + 1 :])
            if stripped and stripped not in candidates:
                candidates.append(stripped)
        if value.startswith("src/"):
            stripped_src = value[4:]
            if stripped_src and stripped_src not in candidates:
                candidates.append(stripped_src)
    return candidates


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def activate_shadow_write_run(run_id: str) -> None:
    """Bind asynchronous compatibility shadows to one process-local pipeline run."""

    normalized = str(run_id or "").strip()
    if not normalized:
        raise ValueError("Shadow-write run identity must be non-empty.")
    global _active_shadow_run_id
    with _locks_mutex:
        if _active_shadow_run_id and _active_shadow_run_id != normalized:
            raise RuntimeError(
                f"Shadow writes are already bound to another run: {_active_shadow_run_id}"
            )
        _active_shadow_run_id = normalized


def current_shadow_write_run_id() -> str:
    with _locks_mutex:
        return _active_shadow_run_id


def _shadow_lifecycle_snapshot_locked(run_id: str = "") -> dict[str, Any]:
    selected = [
        dict(record)
        for record in _shadow_worker_records.values()
        if not run_id or str(record.get("run_id") or "") == run_id
    ]
    selected.sort(key=lambda record: (float(record.get("started_monotonic") or 0.0), str(record.get("worker_id") or "")))
    public_workers = [
        {
            "worker_id": str(record.get("worker_id") or "not_available"),
            "run_id": str(record.get("run_id") or "not_available"),
            "artifact": str(record.get("artifact") or "not_available"),
            "thread_name": str(record.get("thread_name") or "not_available"),
            "status": str(record.get("status") or "unknown"),
            "started_at": str(record.get("started_at") or "not_available"),
            "completed_at": str(record.get("completed_at") or "not_available"),
            "error_type": str(record.get("error_type") or "none"),
        }
        for record in selected
    ]
    pending = [worker for worker in public_workers if worker["status"] == "running"]
    failed = [worker for worker in public_workers if worker["status"] == "failed"]
    artifacts = sorted({worker["artifact"] for worker in public_workers})
    identities_truncated = (
        len(public_workers) > _SHADOW_LIFECYCLE_IDENTITY_LIMIT
        or len(artifacts) > _SHADOW_LIFECYCLE_IDENTITY_LIMIT
    )
    return {
        "run_id": run_id or "all",
        "started_count": len(public_workers),
        "completed_count": sum(1 for worker in public_workers if worker["status"] == "completed"),
        "failed_count": len(failed),
        "pending_count": len(pending),
        "worker_ids": [
            worker["worker_id"] for worker in public_workers[:_SHADOW_LIFECYCLE_IDENTITY_LIMIT]
        ],
        "artifacts": artifacts[:_SHADOW_LIFECYCLE_IDENTITY_LIMIT],
        "pending_worker_ids": [
            worker["worker_id"] for worker in pending[:_SHADOW_LIFECYCLE_IDENTITY_LIMIT]
        ],
        "workers": public_workers[:_SHADOW_LIFECYCLE_IDENTITY_LIMIT],
        "identity_limit": _SHADOW_LIFECYCLE_IDENTITY_LIMIT,
        "identities_truncated": identities_truncated,
    }


def shadow_write_lifecycle_snapshot(run_id: str = "") -> dict[str, Any]:
    """Return bounded in-process lifecycle metadata without paths or payload content."""

    with _locks_mutex:
        return _shadow_lifecycle_snapshot_locked(str(run_id or "").strip())


def release_shadow_write_run(run_id: str) -> dict[str, Any]:
    """Release one run only after all of its compatibility shadows are terminal."""

    normalized = str(run_id or "").strip()
    global _active_shadow_run_id
    with _locks_mutex:
        snapshot = _shadow_lifecycle_snapshot_locked(normalized)
        if snapshot["pending_count"]:
            raise RuntimeError(
                f"Cannot release shadow-write run {normalized}; "
                f"{snapshot['pending_count']} worker(s) remain active."
            )
        for worker_id in list(_shadow_worker_records):
            if str(_shadow_worker_records[worker_id].get("run_id") or "") == normalized:
                del _shadow_worker_records[worker_id]
        if _active_shadow_run_id == normalized:
            _active_shadow_run_id = ""
        return snapshot


def _complete_shadow_worker(worker_id: str, *, status: str, error_type: str = "none") -> None:
    if not worker_id:
        return
    with _locks_mutex:
        record = _shadow_worker_records.get(worker_id)
        if record is None:
            return
        record["status"] = status
        record["completed_at"] = _utc_now()
        record["error_type"] = str(error_type or "none")


def _prune_finished_shadow_workers_locked() -> None:
    for name in list(_write_threads):
        _write_threads[name] = [thread for thread in _write_threads[name] if thread.is_alive()]
        if not _write_threads[name]:
            del _write_threads[name]
    for thread in list(_shadow_worker_ids):
        if not thread.is_alive():
            worker_id = _shadow_worker_ids.pop(thread)
            record = _shadow_worker_records.get(worker_id)
            if record is not None and str(record.get("status") or "") == "running":
                record["status"] = "failed"
                record["completed_at"] = _utc_now()
                record["error_type"] = "WorkerExitedWithoutTerminalRecord"
    for worker_id in list(_shadow_worker_records):
        record = _shadow_worker_records[worker_id]
        if (
            str(record.get("status") or "") != "running"
            and str(record.get("run_id") or "") != _active_shadow_run_id
        ):
            del _shadow_worker_records[worker_id]


def _bg_write_worker(
    lock: threading.Lock,
    path: Path,
    payload: Any,
    indent: int,
    worker_id: str = "",
) -> None:
    with lock:
        try:
            save_json_atomic(path, payload, indent=indent, bypass_proxy=True)
        except BaseException as e:
            import sys
            print(f"[SQLITE] Background backup write failed for {path.name}: {e}", file=sys.stderr)
            _complete_shadow_worker(worker_id, status="failed", error_type=type(e).__name__)
        else:
            _complete_shadow_worker(worker_id, status="completed")


def flush_shadow_writes_report(timeout: float | None = 10.0, *, run_id: str = "") -> dict[str, Any]:
    """Join selected shadow workers and return privacy-bounded lifecycle evidence."""

    normalized = str(run_id or "").strip()
    started = time.perf_counter()
    with _locks_mutex:
        threads = []
        for bucket in _write_threads.values():
            for thread in bucket:
                if not thread.is_alive():
                    continue
                worker_id = _shadow_worker_ids.get(thread, "")
                record = _shadow_worker_records.get(worker_id, {})
                if normalized and str(record.get("run_id") or "") != normalized:
                    continue
                threads.append(thread)

    if timeout is None:
        for thread in threads:
            thread.join()
    else:
        deadline = time.monotonic() + max(float(timeout), 0.0)
        for thread in threads:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            thread.join(remaining)

    with _locks_mutex:
        _prune_finished_shadow_workers_locked()
        snapshot = _shadow_lifecycle_snapshot_locked(normalized)
        snapshot["global_pending_count"] = sum(
            1
            for record in _shadow_worker_records.values()
            if str(record.get("status") or "") == "running"
        )
    snapshot["complete"] = snapshot["pending_count"] == 0
    snapshot["timed_out"] = bool(timeout is not None and snapshot["pending_count"])
    snapshot["wait_seconds"] = round(time.perf_counter() - started, 3)
    return snapshot


def flush_shadow_writes(timeout: float | None = 10.0) -> bool:
    """Wait for pending JSON shadow exports to finish.

    Runtime reads use SQLite as the primary source of truth, but release and
    parity validators sometimes inspect compatibility shadow JSON files. This
    helper gives those callers a deterministic sync point without making every
    engine block on disk I/O.
    """

    report = flush_shadow_writes_report(timeout=timeout)
    if report["complete"]:
        with _locks_mutex:
            for worker_id in list(_shadow_worker_records):
                if str(_shadow_worker_records[worker_id].get("run_id") or "") == "not_available":
                    del _shadow_worker_records[worker_id]
    return bool(report["complete"])

_RAW_ALIASES = {
    "atlas": "atlas.json",
    "genome": "genome.json",
    "react_ecosystem_analysis": "react_ecosystem_analysis.json",
    "react_runtime_intelligence": "react_runtime_intelligence.json",
    "react_compiler_readiness": "react_compiler_readiness.json",
}

_CONFIG_ALIASES = {
    "codemaps_config": "codemaps.config.json",
    "codemaps_discovery": "codemaps.discovery.json",
    "language_registry": "language_registry.json",
    "framework_capabilities": "framework_capabilities.json",
    "codemaps_adapters": "codemaps.adapters.json",
}


def _safe_resolve(base_dir: Path, name: str) -> Path:
    # Normalize slashes
    cleaned_name = name.replace("\\", "/").lstrip("/")
    # Resolve the path relative to base_dir
    target_path = Path(base_dir / cleaned_name).resolve()
    try:
        # relative_to will raise ValueError if target_path is not inside base_dir
        target_path.relative_to(base_dir.resolve())
    except ValueError:
        raise ValueError(f"Path traversal detected: {name} attempts to escape {base_dir}")
    return target_path


class ArtifactStore:
    """Thin artifact backend boundary.

    Supports Feature-Flag supported Hybrid SQLite (Dual-Write & Shadow Cache).
    Engines can transparently depend on this boundary without changing their logic.
    """

    def __init__(self, raw_dir: Path | None = None):
        # Feature Flag: Checked directly from codemaps.config.json
        self._raw_dir = Path(raw_dir).resolve() if raw_dir is not None else RAW_DIR
        self.use_sqlite = DYNAMIC_CONFIG.get("use_sqlite", False)
        self.backend = "hybrid_sqlite" if self.use_sqlite else "json"
        self.db_manager = SQLiteManager(self._raw_dir / "codemaps.db")
        self._schema_initialized = False
        limits = load_persistence_limits(CONFIG_DIR / "pipeline_execution_policy.json")
        self.state_payload_inline_limit_bytes = limits["state_payload_inline_limit_bytes"]
        self.state_payload_part_size_bytes = limits["state_payload_part_size_bytes"]
        self.atlas_staging_batch_size = limits["atlas_staging_batch_size"]
        self.atlas_staging_file_payload_limit_bytes = limits["atlas_staging_file_payload_limit_bytes"]
        self.atlas_staging_file_aggregate_limit_bytes = limits["atlas_staging_file_aggregate_limit_bytes"]

    def atlas_carry_forward_manifest(self, policy):
        from tools.core.atlas_transfer_primitives import atlas_group_manifest
        return atlas_group_manifest(self, policy)

    def import_atlas_carry_forward(self, source, policy, **admission):
        from tools.core.atlas_transfer_primitives import import_atlas_group
        return import_atlas_group(self, source, policy, **admission)

    def read_primary_metadata(self, name):
        from tools.core.atlas_transfer_primitives import read_small_state
        return read_small_state(self, name)

    def initialize_schema(self) -> None:
        """Initialize SQLite database schema if enabled."""
        if self.use_sqlite:
            try:
                self.db_manager.initialize_schema()
                self._schema_initialized = True
                logger.info("[SQLITE] Relational schema successfully initialized.")
            except Exception as e:
                logger.error(f"[SQLITE] Failed to initialize schema: {e}")

    def _ensure_schema(self) -> None:
        """Create the SQLite schema once before read/write access."""
        if not self.use_sqlite or self._schema_initialized:
            return
        self.db_manager.initialize_schema()
        self._schema_initialized = True

    def raw_path(self, name: str) -> Path:
        from tools.core.db import get_current_tenant
        tenant_id = get_current_tenant()
        base = self._raw_dir.parent / "tenants" / tenant_id / ".raw" if tenant_id else self._raw_dir
        Path(native_filesystem_path(base)).mkdir(parents=True, exist_ok=True)
        filename = _RAW_ALIASES.get(name, f"{name}.json")
        return _safe_resolve(base, filename)

    def config_path(self, name: str) -> Path:
        from tools.core.db import get_current_tenant
        tenant_id = get_current_tenant()
        base = CONFIG_DIR.parent / "tenants" / tenant_id / "config" if tenant_id else CONFIG_DIR
        Path(native_filesystem_path(base)).mkdir(parents=True, exist_ok=True)
        filename = _CONFIG_ALIASES.get(name, f"{name}.json")
        return _safe_resolve(base, filename)

    def report_path(self, name: str, suffix: str = ".md") -> Path:
        from tools.core.db import get_current_tenant
        tenant_id = get_current_tenant()
        base = REPORTS_DIR.parent / "tenants" / tenant_id / "reports" if tenant_id else REPORTS_DIR
        Path(native_filesystem_path(base)).mkdir(parents=True, exist_ok=True)
        filename = name if name.endswith(suffix) else f"{name}{suffix}"
        return _safe_resolve(base, filename)

    @contextmanager
    def _state_payload_stream(self, conn, row):
        """Yield exact primary bytes; partition identity is checked before use."""
        row_keys = set(row.keys())
        storage_mode = str(row["storage_mode"] or "inline_json") if "storage_mode" in row_keys else "inline_json"
        if storage_mode == "inline_json":
            with io.BytesIO(row["payload"].encode("utf-8")) as stream:
                yield stream
            return
        if storage_mode != "partitioned_json_v1":
            raise CorruptPartitionedPayloadError(f"Unsupported state payload storage mode: {storage_mode}")

        manifest = loads_json_strict(row["payload"])
        descriptor = manifest.get("__sage_partitioned_payload__") if isinstance(manifest, dict) else None
        if not isinstance(descriptor, dict) or descriptor.get("format") != "partitioned_json_v1":
            raise CorruptPartitionedPayloadError("Partitioned state payload manifest is missing or invalid.")
        generation_id = str(row["generation_id"] or descriptor.get("generation_id") or "")
        expected_parts = int(row["part_count"] or descriptor.get("part_count") or 0)
        expected_bytes = int(row["payload_bytes"] or descriptor.get("payload_bytes") or 0)
        expected_sha = str(row["payload_sha"] or descriptor.get("payload_sha256") or "")
        if not generation_id or expected_parts < 1 or expected_bytes < 1 or not expected_sha:
            raise CorruptPartitionedPayloadError("Partitioned state payload identity is incomplete.")
        if any(descriptor.get(key) != value for key, value in (
                ("generation_id", generation_id), ("part_count", expected_parts),
                ("payload_bytes", expected_bytes), ("payload_sha256", expected_sha))):
            raise CorruptPartitionedPayloadError("Partitioned manifest and primary row identity disagree.")

        digest = hashlib.sha256()
        actual_bytes = 0
        actual_parts = 0
        spool = tempfile.SpooledTemporaryFile(
            max_size=max(self.state_payload_inline_limit_bytes, self.state_payload_part_size_bytes),
            mode="w+b",
        )
        try:
            cursor = conn.execute(
                """
                SELECT part_index, payload, payload_bytes, payload_sha
                FROM state_payload_parts
                WHERE name = ? AND generation_id = ?
                ORDER BY part_index;
                """,
                (str(row["name"]), generation_id),
            )
            try:
                for part in cursor:
                    if int(part["part_index"]) != actual_parts:
                        raise CorruptPartitionedPayloadError("Partitioned state payload sequence is not contiguous.")
                    part_bytes = bytes(part["payload"])
                    if len(part_bytes) != int(part["payload_bytes"] or 0):
                        raise CorruptPartitionedPayloadError("Partitioned state payload part length mismatch.")
                    if _payload_sha(part_bytes) != str(part["payload_sha"] or ""):
                        raise CorruptPartitionedPayloadError("Partitioned state payload part checksum mismatch.")
                    spool.write(part_bytes)
                    digest.update(part_bytes)
                    actual_bytes += len(part_bytes)
                    actual_parts += 1
            finally:
                cursor.close()
            if actual_parts != expected_parts or actual_bytes != expected_bytes:
                raise CorruptPartitionedPayloadError("Partitioned state payload is incomplete.")
            if digest.hexdigest() != expected_sha:
                raise CorruptPartitionedPayloadError("Partitioned state payload checksum mismatch.")
            spool.seek(0)
            yield spool
        finally:
            if not spool.closed:
                spool.close()

    def _load_state_payload_row(self, conn, row) -> Any:
        storage_mode = str(row["storage_mode"] or "inline_json") if "storage_mode" in row.keys() else "inline_json"
        if storage_mode == "inline_json":
            return json.loads(row["payload"])
        with self._state_payload_stream(conn, row) as stream:
            with io.TextIOWrapper(stream, encoding="utf-8") as text_stream:
                return json.load(text_stream)

    @contextmanager
    def _verified_atlas_stream(self):
        """One read snapshot owns the header, validated body and its identity."""
        if not Path(native_filesystem_path(self.db_manager.db_path)).is_file():
            yield None
            return
        with self.db_manager.get_read_only_connection() as conn:
            conn.execute("BEGIN;")
            with self._verified_atlas_stream_on_connection(conn) as verified:
                yield verified

    @contextmanager
    def _verified_atlas_stream_on_connection(self, conn):
        """Shared verifier; the caller owns the existing read transaction."""
        columns = {row['name'] for row in conn.execute("PRAGMA table_info(state_payloads);")}
        if not {'payload_sha', 'payload_bytes', 'storage_mode', 'generation_id'}.issubset(columns):
            yield None  # Legacy storage remains orientation, not verified source evidence.
            return
        header = conn.execute("""
            SELECT payload_sha, payload_bytes, storage_mode, generation_id,
                   length(CAST(payload AS BLOB)) AS stored_bytes
            FROM state_payloads WHERE name = 'atlas';
            """).fetchone()
        if header is None or not re.fullmatch(r"[0-9a-f]{64}", str(header["payload_sha"] or "")):
            yield None
            return
        if int(header["payload_bytes"] or 0) < 1:
            yield None
            return
        header_limit = (self.state_payload_inline_limit_bytes if header["storage_mode"] == "inline_json"
                        else self.atlas_staging_file_payload_limit_bytes)
        if int(header["stored_bytes"] or 0) > header_limit:
            raise JSONSelectionLimitError("Atlas inline payload/manifest exceeds the current primary read budget.")
        if header["storage_mode"] == "partitioned_json_v1":
            largest = conn.execute("""
                SELECT MAX(length(payload)) FROM state_payload_parts
                WHERE name = 'atlas' AND generation_id = ?;
                """, (header["generation_id"],)).fetchone()[0]
            if largest is not None and int(largest) > self.state_payload_part_size_bytes:
                raise JSONSelectionLimitError("Atlas part exceeds the current primary read budget.")
        row = conn.execute("SELECT * FROM state_payloads WHERE name = 'atlas';").fetchone()
        if header["storage_mode"] == "inline_json":
            encoded = row["payload"].encode("utf-8")
            if len(encoded) != int(row["payload_bytes"]) or _payload_sha(encoded) != row["payload_sha"]:
                raise CorruptPartitionedPayloadError("Inline Atlas payload identity mismatch.")
        with self._state_payload_stream(conn, row) as stream:
            yield stream, 'sqlite:' + header['payload_sha']

    def _decode_atlas_stream(self, stream):
        with io.TextIOWrapper(stream, encoding='utf-8', newline='') as text_stream:
            payload = json.load(text_stream, object_pairs_hook=_unique_object_pairs)
        if not isinstance(payload, dict):
            raise ValueError('Verified Atlas root must be an object.')
        return payload

    def load_sqlite_atlas_data_with_identity(self) -> tuple[dict[str, Any], str] | None:
        """Materialize the exact verified read body without recovery."""
        with self._verified_atlas_stream() as verified:
            if verified is None:
                return None
            stream, identity = verified
            return self._decode_atlas_stream(stream), identity

    def _review_atlas_plan(self, conn, expected, maximum_bytes, document_limit, maximum_parts):
        """Admit actual serialized sizes before any payload fetch or spool."""
        columns = {row['name'] for row in conn.execute("PRAGMA table_info(state_payloads);")}
        if not {'name', 'payload', 'payload_sha', 'payload_bytes', 'storage_mode',
                'generation_id', 'part_count', 'updated_at'}.issubset(columns):
            raise ValueError("atlas_review_schema_unsupported")
        row = conn.execute("""
            SELECT payload_sha, payload_bytes, storage_mode, generation_id,
                   part_count, updated_at, length(CAST(payload AS BLOB)) AS stored_bytes
            FROM state_payloads WHERE name = 'atlas';
            """).fetchone()
        if row is None:
            raise ValueError("atlas_review_primary_unavailable")
        if (type(row['payload_bytes']) is not int or row['payload_bytes'] < 1
                or type(row['part_count']) is not int or row['part_count'] < 0
                or type(row['stored_bytes']) is not int or row['stored_bytes'] < 1
                or not re.fullmatch(r"[0-9a-f]{64}", str(row['payload_sha'] or ""))):
            raise ValueError("atlas_review_metadata_invalid")
        actual = dict(atlas_payload_sha256=row['payload_sha'],
            atlas_payload_bytes=row['payload_bytes'], atlas_storage_mode=row['storage_mode'],
            atlas_generation_id=str(row['generation_id'] or '') or None,
            atlas_part_count=row['part_count'], atlas_updated_at=row['updated_at'])
        if (not isinstance(expected, dict) or any(expected.get(k) != v for k, v in actual.items())
                or type(expected.get('atlas_payload_bytes')) is not int
                or type(expected.get('atlas_part_count')) is not int):
            raise ValueError("atlas_review_generation_row_mismatch")
        mode = row['storage_mode']
        if mode not in {'inline_json', 'partitioned_json_v1'}:
            raise ValueError("atlas_review_storage_unsupported")
        if row['payload_bytes'] > maximum_bytes:
            raise ValueError("atlas_review_body_budget", {'stage': 'atlas_metadata'})
        overhead = 0
        if mode == 'inline_json':
            if (row['payload_bytes'] != row['stored_bytes'] or row['part_count'] != 0
                    or actual['atlas_generation_id'] is not None):
                raise ValueError("atlas_review_metadata_invalid")
            if row['stored_bytes'] > self.state_payload_inline_limit_bytes:
                raise ValueError("atlas_review_inline_budget")
        else:
            if (not actual['atlas_generation_id'] or not 1 <= row['part_count'] <= maximum_parts
                    or row['stored_bytes'] > min(document_limit, self.atlas_staging_file_payload_limit_bytes)):
                raise ValueError("atlas_review_partition_budget", {'stage': 'atlas_metadata'})
            stats = conn.execute("""
                SELECT COUNT(*), COALESCE(SUM(length(CAST(payload AS BLOB))), 0),
                       COALESCE(MAX(length(CAST(payload AS BLOB))), 0)
                FROM state_payload_parts WHERE name = 'atlas' AND generation_id = ?;
                """, (row['generation_id'],)).fetchone()
            if (stats[0] != row['part_count'] or stats[1] != row['payload_bytes']
                    or stats[2] > self.state_payload_part_size_bytes):
                raise ValueError("atlas_review_partition_metadata")
            overhead = row['stored_bytes']
        return actual, row['payload_bytes'] + overhead

    def _review_commit_header(self, conn, name, maximum_bytes):
        row = conn.execute("""
            SELECT payload_sha, payload_bytes, storage_mode, generation_id, part_count,
                   length(CAST(payload AS BLOB)) AS stored_bytes
            FROM state_payloads WHERE name = ?;
            """, (name,)).fetchone()
        if row is None:
            raise ValueError("atlas_review_commit_unavailable")
        if (row['storage_mode'] != 'inline_json' or row['generation_id'] not in (None, '')
                or type(row['part_count']) is not int or row['part_count'] != 0):
            raise ValueError("atlas_review_commit_storage_unsupported")
        if (type(row['payload_bytes']) is not int or row['payload_bytes'] < 1
                or row['payload_bytes'] != row['stored_bytes']
                or not re.fullmatch(r"[0-9a-f]{64}", str(row['payload_sha'] or ""))):
            raise ValueError("atlas_review_commit_metadata")
        if row['payload_bytes'] > min(maximum_bytes, self.state_payload_inline_limit_bytes):
            raise ValueError("atlas_review_commit_budget", {'stage': 'commit_metadata'})
        return row

    def load_sqlite_atlas_review_context(self, *, expected_atlas, commit_name,
            maximum_atlas_bytes, maximum_document_bytes, maximum_parts, remaining_bytes):
        """Private opt-in full Atlas/inline commit, owned by one read snapshot.

        Caps bound admitted serialized inputs, not heap, SQLite internal work,
        canonicalization cost, source authenticity or global latestness.
        """
        limits = (maximum_atlas_bytes, maximum_document_bytes, maximum_parts, remaining_bytes)
        if any(type(value) is not int or value < 1 for value in limits):
            raise ValueError("atlas_review_limits_invalid")
        if not Path(native_filesystem_path(self.db_manager.db_path)).is_file():
            raise FileNotFoundError("atlas_review_database_unavailable")
        with self.db_manager.get_read_only_connection() as conn:
            conn.execute("BEGIN;")
            row_identity, atlas_bytes = self._review_atlas_plan(conn, expected_atlas,
                maximum_atlas_bytes, maximum_document_bytes, maximum_parts)
            commit_header = self._review_commit_header(conn, commit_name, maximum_document_bytes)
            total = atlas_bytes + commit_header['payload_bytes']
            if total > remaining_bytes:
                raise ValueError("atlas_review_total_budget", {'stage': 'context_metadata'})
            with self._verified_atlas_stream_on_connection(conn) as verified:
                if verified is None:
                    raise ValueError("atlas_review_primary_unavailable")
                stream, identity = verified
                atlas = self._decode_atlas_stream(stream)
            commit_row = conn.execute("SELECT payload FROM state_payloads WHERE name = ?;",
                                      (commit_name,)).fetchone()
            encoded = commit_row['payload'].encode('utf-8')
            if (len(encoded) != commit_header['payload_bytes']
                    or _payload_sha(encoded) != commit_header['payload_sha']):
                raise ValueError("atlas_review_commit_integrity")
            commit = loads_json_strict(encoded.decode('utf-8'))
            if not isinstance(commit, dict):
                raise ValueError("atlas_review_commit_type")
            return atlas, commit, {'atlas_identity': identity,
                'commit_identity': 'sqlite:' + commit_header['payload_sha'],
                'atlas_row': row_identity, 'atlas_input_bytes': atlas_bytes,
                'commit_input_bytes': len(encoded), 'total_input_bytes': total}

    def load_sqlite_atlas_file_metadata(self, project: str, rel_path: str) -> dict[str, Any] | None:
        """Read one exact file from canonical primary bytes, never a shadow.

        Verification may spool the whole payload, but only selected metadata is
        materialized. Reuse the same read snapshot and existing storage budgets.
        Missing or legacy unbound identity returns None; corruption/limits raise.
        """
        selected = self.load_sqlite_atlas_file_metadata_with_identity(project, rel_path)
        return selected[0] if selected is not None else None

    def load_sqlite_atlas_file_metadata_with_identity(
        self, project: str, rel_path: str,
    ) -> tuple[dict[str, Any], str] | None:
        """Select file metadata and retain the identity of that verified stream.

        Only the selected object is materialized. Integrity verification can
        still scan/spool the primary; this is not a live-source attestation.
        """
        if not project or not rel_path:
            return None
        with self._verified_atlas_stream() as verified:
            if verified is None:
                return None
            stream, identity = verified
            with io.TextIOWrapper(stream, encoding="utf-8", newline="") as text_stream:
                value = select_json_object_path(text_stream, (project, "files", rel_path),
                    chunk_size=max(1, self.state_payload_part_size_bytes // 4),
                    max_value_bytes=self.atlas_staging_file_aggregate_limit_bytes)
            return (value, identity) if isinstance(value, dict) else None

    def load_sqlite_atlas_file_context_with_identity(self, project: str, rel_path: str) -> tuple[dict, str, int] | None:
        """Select project/file metadata inside one existing verified snapshot."""
        paths = atlas_file_context_paths(project, rel_path)
        limit = self.atlas_staging_file_aggregate_limit_bytes
        if type(limit) is not int or limit < 1:
            raise JSONSelectionLimitError('Atlas context budget must be a positive integer.')
        chunk = min(max(1, self.state_payload_part_size_bytes // 4), max(1, limit // 8))
        with self._verified_atlas_stream() as verified:
            if verified is None:
                return None
            stream, identity = verified
            with io.TextIOWrapper(stream, encoding='utf-8', newline='') as text_stream:
                values, selected_bytes = select_json_object_paths(text_stream, paths,
                    chunk_size=chunk, max_value_bytes=limit)
            return values, identity, selected_bytes

    def load_sqlite_atlas_declaration_metadata(self, project: str) -> tuple[Any, str] | None:
        return self._load_sqlite_atlas_project_plane(project, "declaration_contract_evidence")

    def load_sqlite_atlas_declared_artifact_metadata(self, project: str) -> tuple[Any, str] | None:
        return self._load_sqlite_atlas_project_plane(project, "declared_artifact_observations")

    def _load_sqlite_atlas_project_plane(self, project: str, plane: str) -> tuple[Any, str] | None:
        """Select one project plane and its same-read identity, never a shadow.

        Only selected metadata is materialized; integrity verification still
        scans/spools primary bytes. Missing metadata is not an empty contract.
        """
        if plane not in {"declaration_contract_evidence", "declared_artifact_observations"}:
            raise ValueError("Unsupported Atlas project plane")
        with self._verified_atlas_stream() as verified:
            if verified is None:
                return None
            stream, identity = verified
            with io.TextIOWrapper(stream, encoding="utf-8", newline="") as text_stream:
                value = select_json_object_path(text_stream, (project, plane),
                    chunk_size=max(1, self.state_payload_part_size_bytes // 4),
                    max_value_bytes=self.atlas_staging_file_aggregate_limit_bytes)
            return value, identity

    def load_raw(self, name: str, default: Any = None) -> Any:
        # Trigger path resolution/validation first to prevent path traversal bypass!
        json_path = self.raw_path(name)

        if self.use_sqlite:
            try:
                self._ensure_schema()
                sqlite_payload = None
                sqlite_row_found = False
                sqlite_payload_needs_sha = False
                sqlite_source_mtime = None
                with self.db_manager.get_connection() as conn:
                    row = conn.execute(
                        "SELECT * FROM state_payloads WHERE name = ?;",
                        (name,),
                    ).fetchone()
                    if row:
                        sqlite_payload = self._load_state_payload_row(conn, row)
                        sqlite_row_found = True
                        sqlite_payload_needs_sha = not bool(row["payload_sha"])
                        sqlite_source_mtime = row["source_mtime"]
                if sqlite_row_found:
                    # Close the read connection before a legacy-row self-heal opens
                    # its write transaction; Windows otherwise may retain a DB lock.
                    if sqlite_payload_needs_sha:
                        self._save_payload_to_state_table(
                            name,
                            sqlite_payload,
                            source_mtime=sqlite_source_mtime,
                        )
                    return sqlite_payload
            except Exception as exc:
                logger.warning("[SQLITE] Failed to load raw payload %s from database: %s. Falling back to JSON.", name, exc)
                _record_store_degradation("load_raw", name, exc, "shadow_json_read_and_sqlite_self_heal")

        if not json_path.exists():
            return default

        value = load_json_file(json_path, default, bypass_proxy=True)
        if self.use_sqlite and value is not None and not (isinstance(value, dict) and value.get("placeholder")):
            try:
                if name == "atlas" and isinstance(value, dict):
                    with self.db_manager.transaction():
                        self._save_payload_to_state_table(name, value, source_mtime=float(json_path.stat().st_mtime))
                        self._save_atlas_to_sqlite(value)
                else:
                    self._save_payload_to_state_table(name, value, source_mtime=float(json_path.stat().st_mtime))
                if name == "audit_report" and isinstance(value, dict):
                    self._save_audit_findings_to_sqlite(value)
                    self._save_artifact_facts_to_sqlite(name, value)
                if name == "quality_gate" and isinstance(value, dict):
                    self._save_artifact_facts_to_sqlite(name, value)
                _record_store_missing_row_event(
                    name,
                    {
                        "shadow_path": str(json_path),
                        "shadow_mtime": float(json_path.stat().st_mtime),
                    },
                )
            except Exception as exc:
                logger.error("[SQLITE] Failed to self-heal payload %s into database: %s", name, exc)
        return value

    def raw_metadata(self, name: str) -> dict[str, Any]:
        """Return canonical payload metadata without loading the payload body."""
        json_path = self.raw_path(name)
        if self.use_sqlite:
            try:
                self._ensure_schema()
                with self.db_manager.get_connection() as conn:
                    row = conn.execute(
                        "SELECT payload_sha, payload_bytes, storage_mode, generation_id, part_count, source_mtime, updated_at FROM state_payloads WHERE name = ?;",
                        (name,),
                    ).fetchone()
                if row:
                    return {
                        "truth_source": "sqlite_state_payloads",
                        "payload_sha": str(row["payload_sha"] or ""),
                        "payload_bytes": int(row["payload_bytes"] or 0),
                        "storage_mode": str(row["storage_mode"] or "inline_json"),
                        "generation_id": str(row["generation_id"] or ""),
                        "part_count": int(row["part_count"] or 0),
                        "source_mtime": float(row["source_mtime"] or 0.0),
                        "updated_at": str(row["updated_at"] or ""),
                    }
            except Exception as exc:
                logger.warning("[SQLITE] Failed to load raw metadata %s: %s. Falling back to JSON metadata.", name, exc)
                _record_store_degradation("raw_metadata", name, exc, "shadow_json_metadata")
        if not json_path.exists():
            return {"truth_source": "missing", "payload_sha": "", "source_mtime": 0.0, "updated_at": ""}
        return {
            "truth_source": "shadow_json_fallback",
            "payload_sha": "",
            "source_mtime": float(json_path.stat().st_mtime),
            "updated_at": "",
        }

    def save_raw(self, name: str, payload: Any, indent: int = 2) -> dict[str, Any]:
        profile_start = time.perf_counter()
        profile_timings: dict[str, Any] = {
            "artifact": str(name),
            "sqlite_enabled": bool(self.use_sqlite),
        }
        # Trigger path resolution/validation first!
        self.raw_path(name)
        snapshot_scope = (
            _source_snapshot_projection_scope()
            if self.use_sqlite and name == "atlas" and isinstance(payload, dict)
            else None
        )
        if self.use_sqlite:
            try:
                schema_start = time.perf_counter()
                self._ensure_schema()
                state_start = time.perf_counter()
                if name == "atlas" and isinstance(payload, dict):
                    transaction_start = time.perf_counter()
                    transaction_finalize_start = transaction_start
                    with self.db_manager.transaction():
                        state_write_start = time.perf_counter()
                        reuse_hint = DYNAMIC_CONFIG.get("_atlas_state_payload_reuse")
                        state_profile, reuse_rejected_reason = self._reuse_existing_state_payload_profile(
                            name,
                            reuse_hint,
                        )
                        if state_profile is None:
                            state_profile = self._save_payload_to_state_table(name, payload)
                            state_profile["state_payload_reuse_status"] = (
                                "not_requested"
                                if reuse_rejected_reason == "not_requested"
                                else "rejected"
                            )
                            state_profile["state_payload_reused_bytes"] = 0
                            state_profile["state_payload_reuse_rejected_reason"] = reuse_rejected_reason
                        state_write_seconds = time.perf_counter() - state_write_start
                        relational_start = time.perf_counter()
                        projection_profile = self._save_atlas_to_sqlite(payload)
                        relational_seconds = time.perf_counter() - relational_start
                        transaction_finalize_start = time.perf_counter()
                    transaction_end = time.perf_counter()
                    profile_timings.update(projection_profile)
                    profile_timings["atlas_state_payload_write_seconds"] = round(state_write_seconds, 3)
                    profile_timings["atlas_relational_index_seconds"] = round(relational_seconds, 3)
                    profile_timings["atlas_primary_transaction_seconds"] = round(
                        transaction_end - transaction_start,
                        3,
                    )
                    profile_timings["atlas_transaction_commit_seconds"] = round(
                        transaction_end - transaction_finalize_start,
                        3,
                    )
                    generation_identity = str(state_profile.get("state_payload_generation_id") or "")
                    profile_timings["atlas_materialization_generation_id"] = generation_identity
                    for diagnostic_key in (
                        "atlas_scoped_baseline_diagnostic",
                        "atlas_scoped_fallback_diagnostic",
                    ):
                        diagnostic = profile_timings.get(diagnostic_key)
                        if isinstance(diagnostic, dict):
                            bound_diagnostic = dict(diagnostic)
                            bound_diagnostic["state_payload_generation_id"] = generation_identity
                            profile_timings[diagnostic_key] = bound_diagnostic
                else:
                    state_profile = self._save_payload_to_state_table(name, payload)
                profile_timings["schema_seconds"] = round(state_start - schema_start, 3)
                profile_timings["state_payload_seconds"] = round(time.perf_counter() - state_start, 3)
                profile_timings.update(state_profile)
            except UnsafeScopedAtlasProjectionError:
                raise
            except Exception as exc:
                if snapshot_scope:
                    raise UnsafeScopedAtlasProjectionError(
                        "Scoped Atlas primary transaction failed before commit."
                    ) from exc
                logger.error("[SQLITE] Failed to save raw payload %s to database: %s", name, exc, exc_info=True)
                raise ArtifactPrimaryWriteError(
                    f"SQLite primary artifact write failed for {name}."
                ) from exc

        if self.use_sqlite and name == "audit_report" and isinstance(payload, dict):
            try:
                audit_index_start = time.perf_counter()
                self._save_audit_findings_to_sqlite(payload)
                self._save_artifact_facts_to_sqlite(name, payload)
                profile_timings["audit_relational_index_seconds"] = round(time.perf_counter() - audit_index_start, 3)
                logger.info("[SQLITE] Audit findings successfully indexed in database.")
            except Exception as e:
                logger.error(f"[SQLITE] Failed to populate audit findings table: {e}", exc_info=True)

        if self.use_sqlite and name == "watchdog_audit_report" and isinstance(payload, dict):
            try:
                audit_index_start = time.perf_counter()
                composition = self._compose_scoped_audit_findings_to_sqlite(payload)
                profile_timings["audit_findings_generation"] = composition
                profile_timings["audit_relational_index_seconds"] = round(
                    time.perf_counter() - audit_index_start,
                    3,
                )
            except Exception as exc:
                profile_timings["audit_findings_generation"] = {
                    "status": "BLOCKED",
                    "reason": str(exc),
                }
                logger.warning(
                    "[SQLITE] Scoped Audit finding composition was refused: %s",
                    exc,
                )

        if self.use_sqlite and name == "quality_gate" and isinstance(payload, dict):
            try:
                quality_index_start = time.perf_counter()
                self._save_artifact_facts_to_sqlite(name, payload)
                profile_timings["quality_facts_index_seconds"] = round(time.perf_counter() - quality_index_start, 3)
            except Exception as e:
                logger.error(f"[SQLITE] Failed to populate quality gate artifact facts: {e}", exc_info=True)

        if (
            self.use_sqlite
            and name == "atlas"
            and profile_timings.get("state_payload_reuse_status") == "reused_exact_identity"
        ):
            shadow_path = self.raw_path(name)
            source_mtime = float(profile_timings.get("state_payload_source_mtime") or 0.0)
            shadow_is_current = bool(
                source_mtime > 0.0
                and shadow_path.exists()
                and float(shadow_path.stat().st_mtime) >= source_mtime
            )
            if shadow_is_current:
                profile_timings["shadow_thread_started"] = False
                profile_timings["shadow_write_mode"] = "reused_current_shadow"
                profile_timings["shadow_reuse_basis"] = "shadow_mtime_not_older_than_canonical_generation"
                total_seconds = round(time.perf_counter() - profile_start, 3)
                profile_timings["total_save_raw_seconds"] = total_seconds
                _artifact_profile_log(profile_timings)
                return profile_timings

        # JSON can be deferred only after SQLite has committed the primary payload.
        # JSON-only mode writes synchronously because the file is the authoritative store.
        with _locks_mutex:
            if name not in _write_locks:
                _write_locks[name] = threading.Lock()
            file_lock = _write_locks[name]

        force_sync_shadow = os.environ.get("SAGE_SYNC_SHADOW_WRITES") == "1"
        if not self.use_sqlite:
            try:
                with file_lock:
                    save_json_atomic(self.raw_path(name), payload, indent=indent, bypass_proxy=True)
            except Exception as exc:
                raise ArtifactPrimaryWriteError(
                    f"JSON primary artifact write failed for {name}."
                ) from exc
            profile_timings["shadow_thread_started"] = False
            profile_timings["shadow_write_mode"] = "synchronous_primary_json"
        elif force_sync_shadow:
            _bg_write_worker(file_lock, self.raw_path(name), payload, indent)
            profile_timings["shadow_thread_started"] = False
            profile_timings["shadow_write_mode"] = "synchronous_bounded_process"
        else:
            worker_id = f"shadow-{uuid.uuid4().hex[:16]}"
            run_id = current_shadow_write_run_id() or "not_available"
            thread_name = f"SAGE.SaveBackup.{name}.{worker_id[-6:]}"
            thread = threading.Thread(
                target=_bg_write_worker,
                args=(file_lock, self.raw_path(name), payload, indent, worker_id),
                name=thread_name,
            )
            thread.daemon = False
            with _locks_mutex:
                _prune_finished_shadow_workers_locked()
                _shadow_worker_records[worker_id] = {
                    "worker_id": worker_id,
                    "run_id": run_id,
                    "artifact": str(name),
                    "thread_name": thread_name,
                    "status": "running",
                    "started_at": _utc_now(),
                    "started_monotonic": time.perf_counter(),
                    "completed_at": "not_available",
                    "error_type": "none",
                }
                _write_threads.setdefault(name, []).append(thread)
                _shadow_worker_ids[thread] = worker_id
            try:
                thread.start()
            except Exception as exc:
                _complete_shadow_worker(worker_id, status="failed", error_type=type(exc).__name__)
                with _locks_mutex:
                    _write_threads[name] = [item for item in _write_threads.get(name, []) if item is not thread]
                    if not _write_threads[name]:
                        del _write_threads[name]
                    _shadow_worker_ids.pop(thread, None)
                raise
            profile_timings["shadow_thread_started"] = True
            profile_timings["shadow_write_mode"] = "asynchronous"
            profile_timings["shadow_worker_id"] = worker_id
            profile_timings["shadow_run_id"] = run_id
        total_seconds = round(time.perf_counter() - profile_start, 3)
        profile_timings["total_save_raw_seconds"] = total_seconds
        if name in _PROFILED_ARTIFACTS or total_seconds >= _PROFILE_LOG_THRESHOLD_SECONDS:
            _artifact_profile_log(profile_timings)
        return profile_timings

    def _reuse_existing_state_payload_profile(
        self,
        name: str,
        reuse_hint: Any,
    ) -> tuple[dict[str, Any] | None, str]:
        """Reuse a proven byte-identical canonical state generation."""
        if not isinstance(reuse_hint, dict):
            return None, "not_requested"
        if str(reuse_hint.get("equality_contract") or "") != "exact_previous_atlas_object_equality_v1":
            return None, "equality_contract_mismatch"
        expected_sha = str(reuse_hint.get("expected_payload_sha") or "")
        if not expected_sha:
            return None, "expected_payload_sha_missing"
        with self.db_manager.get_connection() as conn:
            row = conn.execute(
                """
                SELECT payload, payload_sha, payload_bytes, storage_mode, generation_id, part_count, source_mtime
                FROM state_payloads WHERE name = ?;
                """,
                (name,),
            ).fetchone()
        if row is None:
            return None, "state_payload_missing"
        actual_sha = str(row["payload_sha"] or "")
        if actual_sha != expected_sha:
            return None, "payload_sha_mismatch"
        storage_mode = str(row["storage_mode"] or "inline_json")
        if storage_mode not in {"inline_json", "partitioned_json_v1"}:
            return None, "unsupported_storage_mode"
        payload_bytes = int(row["payload_bytes"] or 0)
        if payload_bytes < 1:
            return None, "payload_bytes_missing"
        generation_id = str(row["generation_id"] or "")
        if storage_mode == "partitioned_json_v1" and not generation_id:
            return None, "partitioned_generation_id_missing"
        return {
            "state_payload_chars": len(str(row["payload"])) if storage_mode == "inline_json" else 0,
            "state_payload_chars_status": (
                "observed_inline" if storage_mode == "inline_json" else "not_recomputed_for_reuse"
            ),
            "state_payload_bytes": payload_bytes,
            "state_payload_serialize_seconds": 0.0,
            "state_payload_encode_seconds": 0.0,
            "state_payload_hash_seconds": 0.0,
            "state_payload_sqlite_seconds": 0.0,
            "state_payload_sha256": actual_sha,
            "state_payload_generation_id": generation_id or f"inline-sha256-{actual_sha}",
            "state_payload_storage_mode": storage_mode,
            "state_payload_part_count": int(row["part_count"] or 0),
            "state_payload_part_size_bytes": (
                max(1, int(self.state_payload_part_size_bytes))
                if int(row["part_count"] or 0)
                else 0
            ),
            "state_payload_stream_chunks": 0,
            "state_payload_reuse_status": "reused_exact_identity",
            "state_payload_reused_bytes": payload_bytes,
            "state_payload_reuse_rejected_reason": "none",
            "state_payload_source_mtime": float(row["source_mtime"] or 0.0),
        }, "none"

    def _save_payload_to_state_table(
        self,
        name: str,
        payload: Any,
        source_mtime: float | None = None,
    ) -> dict[str, float | int | str]:
        serialize_start = time.perf_counter()
        inline_limit = max(1, int(self.state_payload_inline_limit_bytes))
        part_size = max(1, int(self.state_payload_part_size_bytes))
        text_slice_size = max(1, part_size // 4)
        spool = tempfile.SpooledTemporaryFile(max_size=inline_limit, mode="w+b")
        payload_digest = hashlib.sha256()
        serialized_chars = 0
        serialized_bytes_count = 0
        serialized_chunk_count = 0
        encode_seconds = 0.0
        for text_piece in _iter_bounded_canonical_json_chunks(payload, text_slice_size):
            serialized_chars += len(text_piece)
            encode_start = time.perf_counter()
            encoded_piece = text_piece.encode("utf-8", errors="replace")
            encode_seconds += time.perf_counter() - encode_start
            spool.write(encoded_piece)
            payload_digest.update(encoded_piece)
            serialized_bytes_count += len(encoded_piece)
            serialized_chunk_count += 1
        serialize_seconds = max(0.0, time.perf_counter() - serialize_start - encode_seconds)
        source_mtime = float(source_mtime if source_mtime is not None else time.time())
        hash_start = time.perf_counter()
        payload_sha = payload_digest.hexdigest()
        hash_seconds = time.perf_counter() - hash_start
        sqlite_start = time.perf_counter()
        storage_mode = "inline_json" if serialized_bytes_count <= inline_limit else "partitioned_json_v1"
        generation_id = "" if storage_mode == "inline_json" else f"payload-{uuid.uuid4().hex}"
        part_count = 0
        try:
            spool.seek(0)
            with self.db_manager.get_connection() as conn:
                part_count = self._write_prepared_state_payload_on_connection(
                    conn, name, spool,
                    storage_mode=storage_mode, generation_id=generation_id,
                    payload_sha=payload_sha, serialized_bytes_count=serialized_bytes_count,
                    part_size=part_size, source_mtime=source_mtime,
                )
        finally:
            spool.close()
        sqlite_seconds = time.perf_counter() - sqlite_start
        return {
            "state_payload_chars": serialized_chars,
            "state_payload_bytes": serialized_bytes_count,
            "state_payload_serialize_seconds": round(serialize_seconds, 3),
            "state_payload_encode_seconds": round(encode_seconds, 3),
            "state_payload_hash_seconds": round(hash_seconds, 3),
            "state_payload_sqlite_seconds": round(sqlite_seconds, 3),
            "state_payload_sha256": payload_sha,
            "state_payload_generation_id": generation_id or f"inline-sha256-{payload_sha}",
            "state_payload_storage_mode": storage_mode,
            "state_payload_part_count": part_count,
            "state_payload_part_size_bytes": part_size if part_count else 0,
            "state_payload_stream_chunks": serialized_chunk_count,
        }

    def _write_prepared_state_payload_on_connection(
        self,
        conn,
        name: str,
        spool,
        *,
        storage_mode: str,
        generation_id: str,
        payload_sha: str,
        serialized_bytes_count: int,
        part_size: int,
        source_mtime: float,
    ) -> int:
        """Persist a prepared, rewound body using the caller's connection.

        Caller owns transaction/commit/rollback, connection and spool lifetime.
        This internal storage operation validates no authority or revision.
        The existing wrapper supplies one matching serialized body/metadata set.
        """
        part_count = 0
        if storage_mode == "inline_json":
            stored_payload = spool.read().decode("utf-8")
        else:
            part_count = (serialized_bytes_count + part_size - 1) // part_size
            stored_payload = _compact_json({
                "__sage_partitioned_payload__": {
                    "format": storage_mode,
                    "generation_id": generation_id,
                    "part_count": part_count,
                    "part_size_bytes": part_size,
                    "payload_bytes": serialized_bytes_count,
                    "payload_sha256": payload_sha,
                }
            })
        conn.execute(
            """
                    INSERT INTO state_payloads (
                        name, payload, payload_sha, payload_bytes, storage_mode,
                        generation_id, part_count, source_mtime, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%d %H:%M:%f', 'now'))
                    ON CONFLICT(name) DO UPDATE SET
                        payload = excluded.payload,
                        payload_sha = excluded.payload_sha,
                        payload_bytes = excluded.payload_bytes,
                        storage_mode = excluded.storage_mode,
                        generation_id = excluded.generation_id,
                        part_count = excluded.part_count,
                        source_mtime = CASE
                            WHEN state_payloads.payload_sha = excluded.payload_sha
                            THEN state_payloads.source_mtime
                            ELSE excluded.source_mtime
                        END,
                        updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now');
                    """,
            (
                name,
                stored_payload,
                payload_sha,
                serialized_bytes_count,
                storage_mode,
                generation_id or None,
                part_count,
                source_mtime,
            ),
        )
        if storage_mode == "inline_json":
            conn.execute("DELETE FROM state_payload_parts WHERE name = ?;", (name,))
        else:
            spool.seek(0)
            for part_index in range(part_count):
                part_bytes = spool.read(part_size)
                if not part_bytes:
                    raise ArtifactPrimaryWriteError("Partitioned payload ended before the declared part count.")
                conn.execute(
                    """
                            INSERT INTO state_payload_parts (
                                name, generation_id, part_index, payload, payload_bytes, payload_sha
                            ) VALUES (?, ?, ?, ?, ?, ?);
                            """,
                    (
                        name,
                        generation_id,
                        part_index,
                        part_bytes,
                        len(part_bytes),
                        _payload_sha(part_bytes),
                    ),
                )
            if spool.read(1):
                raise ArtifactPrimaryWriteError("Partitioned payload exceeded the declared part count.")
            conn.execute(
                "DELETE FROM state_payload_parts WHERE name = ? AND generation_id <> ?;",
                (name, generation_id),
            )
        return part_count

    def begin_atlas_staging_run(self, producer_contract: str) -> str:
        """Open a resumable, non-canonical Atlas generation receipt."""
        if not self.use_sqlite:
            return ""
        self._ensure_schema()
        run_id = f"atlas-stage-{uuid.uuid4().hex}"
        normalized_contract = str(producer_contract)
        with self.db_manager.transaction() as conn:
            # One SQLite authority cannot safely host concurrent canonical Atlas
            # writers. Opening a new writer therefore supersedes every receipt
            # that never reached a terminal state, including older producer
            # contracts left behind by a hard process stop.
            abandoned_runs = conn.execute(
                """
                UPDATE atlas_staging_runs
                SET status = 'FAILED',
                    error_type = 'superseded_interrupted_run',
                    updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')
                WHERE status = 'IN_PROGRESS';
                """
            ).rowcount
            conn.execute(
                """
                INSERT INTO atlas_staging_runs (run_id, status, producer_contract)
                VALUES (?, 'IN_PROGRESS', ?);
                """,
                (run_id, normalized_contract),
            )
        if abandoned_runs:
            logger.warning(
                "[ATLAS_STAGING] Recovered %s interrupted run receipt(s); reusable checkpoints were preserved.",
                abandoned_runs,
            )
        return run_id

    def load_atlas_staging_files(
        self,
        producer_contract: str,
        *,
        stage_kind: str = "atlas_file",
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """Load only checksum-valid provisional files for the current producer contract."""
        if not self.use_sqlite:
            return {}
        self._ensure_schema()
        normalized_contract = str(producer_contract)
        normalized_kind = str(stage_kind)
        staged: dict[tuple[str, str], dict[str, Any]] = {}
        aggregate_limit = max(1, int(self.atlas_staging_file_aggregate_limit_bytes))
        part_size_limit = max(1, int(self.state_payload_part_size_bytes))
        spool_limit = max(1, int(self.atlas_staging_file_payload_limit_bytes))
        with self.db_manager.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT project_key, rel_path, run_id, payload, payload_sha, payload_bytes,
                       storage_mode, generation_id, part_count
                FROM atlas_staging_files
                WHERE producer_contract = ? AND stage_kind = ?
                ORDER BY project_key, rel_path;
                """,
                (normalized_contract, normalized_kind),
            )
            for row in rows:
                project_key = str(row["project_key"])
                rel_path = str(row["rel_path"])
                storage_mode = str(row["storage_mode"] or "inline_json")
                serialized_bytes: bytes | None = None
                corruption_reason = ""
                if storage_mode == "inline_json":
                    serialized = str(row["payload"])
                    serialized_bytes = serialized.encode("utf-8", errors="replace")
                    declared_bytes = int(row["payload_bytes"] or len(serialized_bytes))
                    if len(serialized_bytes) != declared_bytes:
                        corruption_reason = "inline_payload_length_mismatch"
                    elif _payload_sha(serialized_bytes) != str(row["payload_sha"] or ""):
                        corruption_reason = "inline_payload_checksum_mismatch"
                elif storage_mode == "partitioned_json_v1":
                    generation_id = str(row["generation_id"] or "")
                    declared_count = int(row["part_count"] or 0)
                    declared_bytes = int(row["payload_bytes"] or 0)
                    if (
                        not generation_id
                        or declared_count <= 0
                        or declared_bytes <= 0
                        or declared_bytes > aggregate_limit
                    ):
                        corruption_reason = "partition_manifest_mismatch"
                    else:
                        digest = hashlib.sha256()
                        actual_bytes = 0
                        actual_parts = 0
                        spool = tempfile.SpooledTemporaryFile(max_size=spool_limit, mode="w+b")
                        try:
                            part_rows = conn.execute(
                                """
                                SELECT part_index, payload, payload_bytes, payload_sha
                                FROM atlas_staging_file_parts
                                WHERE project_key = ? AND rel_path = ? AND stage_kind = ?
                                  AND generation_id = ? AND run_id = ?
                                  AND producer_contract = ?
                                ORDER BY part_index;
                                """,
                                (
                                    project_key,
                                    rel_path,
                                    normalized_kind,
                                    generation_id,
                                    str(row["run_id"]),
                                    normalized_contract,
                                ),
                            )
                            for part in part_rows:
                                part_index = int(part["part_index"])
                                part_bytes = bytes(part["payload"])
                                if (
                                    part_index != actual_parts
                                    or actual_parts >= declared_count
                                    or not part_bytes
                                    or len(part_bytes) > part_size_limit
                                    or len(part_bytes) != int(part["payload_bytes"] or 0)
                                    or _payload_sha(part_bytes) != str(part["payload_sha"] or "")
                                ):
                                    corruption_reason = "partition_part_integrity_mismatch"
                                    break
                                actual_parts += 1
                                actual_bytes += len(part_bytes)
                                if actual_bytes > aggregate_limit:
                                    corruption_reason = "partition_aggregate_limit_exceeded"
                                    break
                                digest.update(part_bytes)
                                spool.write(part_bytes)
                            if not corruption_reason and (
                                actual_parts != declared_count
                                or actual_bytes != declared_bytes
                                or digest.hexdigest() != str(row["payload_sha"] or "")
                            ):
                                corruption_reason = "partition_document_integrity_mismatch"
                            if not corruption_reason:
                                spool.seek(0)
                                serialized_bytes = spool.read()
                        finally:
                            spool.close()
                else:
                    corruption_reason = "unknown_storage_mode"

                if corruption_reason or serialized_bytes is None:
                    logger.warning(
                        "[ATLAS_STAGING] Ignoring corrupt provisional file %s::%s (%s).",
                        project_key,
                        rel_path,
                        corruption_reason or "missing_payload",
                    )
                    continue
                try:
                    payload = json.loads(serialized_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    logger.warning(
                        "[ATLAS_STAGING] Ignoring invalid provisional JSON %s::%s.",
                        project_key,
                        rel_path,
                    )
                    continue
                if isinstance(payload, dict):
                    staged[(project_key, rel_path)] = payload
        return staged

    def save_atlas_staging_batch(
        self,
        run_id: str,
        producer_contract: str,
        project_key: str,
        entries: list[tuple[str, dict[str, Any]]],
        *,
        stage_kind: str = "atlas_file",
    ) -> dict[str, int]:
        """Checkpoint completed Atlas files; oversized files are atomic bounded parts."""
        if not self.use_sqlite or not run_id or not entries:
            return {"persisted": 0, "partitioned": 0, "skipped_oversize": 0}
        self._ensure_schema()
        inline_limit = max(1, int(self.atlas_staging_file_payload_limit_bytes))
        aggregate_limit = max(inline_limit, int(self.atlas_staging_file_aggregate_limit_bytes))
        part_size = max(1, int(self.state_payload_part_size_bytes))
        max_batch_size = max(1, int(self.atlas_staging_batch_size))
        if len(entries) > max_batch_size:
            raise ValueError(
                f"Atlas staging batch exceeds configured bound: {len(entries)} > {max_batch_size}"
            )

        normalized_project = str(project_key)
        normalized_kind = str(stage_kind)
        normalized_run = str(run_id)
        normalized_contract = str(producer_contract)
        inline_rows: list[tuple[Any, ...]] = []
        partitioned_count = 0
        skipped_oversize = 0
        with _locks_mutex:
            staging_lock = _write_locks.setdefault("atlas_staging", threading.Lock())

        for rel_path, payload in entries:
            serialized = _compact_json(payload)
            serialized_bytes = serialized.encode("utf-8", errors="replace")
            payload_bytes = len(serialized_bytes)
            normalized_path = str(rel_path)
            source_mtime = float(payload.get("mtime") or 0.0)
            source_size = int(payload.get("size") or 0)
            if payload_bytes <= inline_limit:
                inline_rows.append(
                    (
                        normalized_project,
                        normalized_path,
                        normalized_kind,
                        normalized_run,
                        normalized_contract,
                        serialized,
                        _payload_sha(serialized_bytes),
                        payload_bytes,
                        "inline_json",
                        None,
                        0,
                        source_mtime,
                        source_size,
                    )
                )
                continue
            if payload_bytes > aggregate_limit:
                skipped_oversize += 1
                continue

            generation_id = uuid.uuid4().hex
            payload_sha = _payload_sha(serialized_bytes)
            part_count = (payload_bytes + part_size - 1) // part_size
            marker = _compact_json(
                {
                    "__sage_partitioned_staging__": {
                        "format": "partitioned_json_v1",
                        "generation_id": generation_id,
                        "part_count": part_count,
                        "payload_bytes": payload_bytes,
                        "payload_sha256": payload_sha,
                    }
                }
            )
            with staging_lock, self.db_manager.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO atlas_staging_files (
                        project_key, rel_path, stage_kind, run_id, producer_contract,
                        payload, payload_sha, payload_bytes, storage_mode, generation_id,
                        part_count, source_mtime, size_bytes, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'partitioned_json_v1', ?, ?, ?, ?,
                              strftime('%Y-%m-%d %H:%M:%f', 'now'))
                    ON CONFLICT(project_key, rel_path, stage_kind) DO UPDATE SET
                        run_id = excluded.run_id,
                        producer_contract = excluded.producer_contract,
                        payload = excluded.payload,
                        payload_sha = excluded.payload_sha,
                        payload_bytes = excluded.payload_bytes,
                        storage_mode = excluded.storage_mode,
                        generation_id = excluded.generation_id,
                        part_count = excluded.part_count,
                        source_mtime = excluded.source_mtime,
                        size_bytes = excluded.size_bytes,
                        updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now');
                    """,
                    (
                        normalized_project,
                        normalized_path,
                        normalized_kind,
                        normalized_run,
                        normalized_contract,
                        marker,
                        payload_sha,
                        payload_bytes,
                        generation_id,
                        part_count,
                        source_mtime,
                        source_size,
                    ),
                )
                for part_index in range(part_count):
                    offset = part_index * part_size
                    part_bytes = serialized_bytes[offset:offset + part_size]
                    conn.execute(
                        """
                        INSERT INTO atlas_staging_file_parts (
                            project_key, rel_path, stage_kind, generation_id, part_index,
                            run_id, producer_contract, payload, payload_bytes, payload_sha
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            normalized_project,
                            normalized_path,
                            normalized_kind,
                            generation_id,
                            part_index,
                            normalized_run,
                            normalized_contract,
                            part_bytes,
                            len(part_bytes),
                            _payload_sha(part_bytes),
                        ),
                    )
                conn.execute(
                    """
                    DELETE FROM atlas_staging_file_parts
                    WHERE project_key = ? AND rel_path = ? AND stage_kind = ?
                      AND generation_id <> ?;
                    """,
                    (normalized_project, normalized_path, normalized_kind, generation_id),
                )
                conn.execute(
                    """
                    UPDATE atlas_staging_runs
                    SET processed_files = processed_files + 1,
                        updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')
                    WHERE run_id = ?;
                    """,
                    (normalized_run,),
                )
            partitioned_count += 1

        if inline_rows:
            with staging_lock, self.db_manager.transaction() as conn:
                conn.executemany(
                    """
                    INSERT INTO atlas_staging_files (
                        project_key, rel_path, stage_kind, run_id, producer_contract,
                        payload, payload_sha, payload_bytes, storage_mode, generation_id,
                        part_count, source_mtime, size_bytes, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                              strftime('%Y-%m-%d %H:%M:%f', 'now'))
                    ON CONFLICT(project_key, rel_path, stage_kind) DO UPDATE SET
                        run_id = excluded.run_id,
                        producer_contract = excluded.producer_contract,
                        payload = excluded.payload,
                        payload_sha = excluded.payload_sha,
                        payload_bytes = excluded.payload_bytes,
                        storage_mode = excluded.storage_mode,
                        generation_id = excluded.generation_id,
                        part_count = excluded.part_count,
                        source_mtime = excluded.source_mtime,
                        size_bytes = excluded.size_bytes,
                        updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now');
                    """,
                    inline_rows,
                )
                conn.executemany(
                    """
                    DELETE FROM atlas_staging_file_parts
                    WHERE project_key = ? AND rel_path = ? AND stage_kind = ?;
                    """,
                    [(row[0], row[1], row[2]) for row in inline_rows],
                )
                conn.execute(
                    """
                    UPDATE atlas_staging_runs
                    SET processed_files = processed_files + ?,
                        updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')
                    WHERE run_id = ?;
                    """,
                    (len(inline_rows), normalized_run),
                )

        if skipped_oversize:
            with staging_lock, self.db_manager.transaction() as conn:
                conn.execute(
                    """
                    UPDATE atlas_staging_runs
                    SET skipped_oversize_files = skipped_oversize_files + ?,
                        updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')
                    WHERE run_id = ?;
                    """,
                    (skipped_oversize, normalized_run),
                )
        return {
            "persisted": len(inline_rows) + partitioned_count,
            "partitioned": partitioned_count,
            "skipped_oversize": skipped_oversize,
        }

    def record_atlas_staging_reuse(self, run_id: str, reused_files: int) -> None:
        if not self.use_sqlite or not run_id or reused_files <= 0:
            return
        with self.db_manager.get_connection() as conn:
            conn.execute(
                """
                UPDATE atlas_staging_runs
                SET reused_files = reused_files + ?,
                    updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')
                WHERE run_id = ?;
                """,
                (int(reused_files), str(run_id)),
            )

    def finish_atlas_staging_run(self, run_id: str, producer_contract: str, *, status: str, error_type: str = "none") -> None:
        """Finalize a staging receipt; only a completed canonical commit clears provisional files."""
        if not self.use_sqlite or not run_id:
            return
        normalized_status = str(status or "").upper()
        if normalized_status not in {"COMPLETED", "FAILED"}:
            raise ValueError(f"Unsupported Atlas staging terminal status: {status}")
        with self.db_manager.transaction() as conn:
            conn.execute(
                """
                UPDATE atlas_staging_runs
                SET status = ?, error_type = ?, updated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')
                WHERE run_id = ?;
                """,
                (normalized_status, str(error_type or "none"), str(run_id)),
            )
            if normalized_status == "COMPLETED":
                conn.execute(
                    "DELETE FROM atlas_staging_file_parts WHERE producer_contract = ?;",
                    (str(producer_contract),),
                )
                conn.execute(
                    "DELETE FROM atlas_staging_files WHERE producer_contract = ?;",
                    (str(producer_contract),),
                )

    def _save_artifact_facts_to_sqlite(self, name: str, payload: dict[str, Any]) -> None:
        facts: dict[str, Any] = {}
        if name == "audit_report":
            summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
            audit_scope = summary.get("audit_scope") if isinstance(summary.get("audit_scope"), dict) else {}
            by_project = summary.get("by_project") if isinstance(summary.get("by_project"), dict) else {}
            facts["summary.audit_scope"] = audit_scope
            facts["summary.by_project.keys"] = sorted(str(key) for key in by_project.keys())
        elif name == "quality_gate":
            facts["release_gate_status"] = payload.get("release_gate_status")
        else:
            return
        with self.db_manager.get_connection() as conn:
            for key, value in facts.items():
                conn.execute(
                    """
                    INSERT INTO artifact_facts (artifact_name, fact_key, fact_value, updated_at)
                    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(artifact_name, fact_key) DO UPDATE SET
                        fact_value = excluded.fact_value,
                        updated_at = CURRENT_TIMESTAMP;
                    """,
                    (name, key, _compact_json(value)),
                )

    def refresh_atlas_projection(self, atlas: dict[str, Any] | None = None) -> bool:
        """Refresh relational Atlas projections, including source snapshots.

        This is intentionally public for validators and repair commands that
        need to upgrade an existing SQLite database after schema evolution
        without waiting for a full Atlas regeneration.
        """

        if not self.use_sqlite:
            return False
        payload = atlas if isinstance(atlas, dict) else self.load_raw("atlas", {})
        if not isinstance(payload, dict) or not payload:
            return False
        self._ensure_schema()
        self._save_atlas_to_sqlite(payload)
        return True

    def load_config(self, name: str, default: Any = None) -> Any:
        return load_json_file(self.config_path(name), default)

    def save_config(self, name: str, payload: Any, indent: int = 2) -> None:
        save_json_atomic(self.config_path(name), payload, indent=indent)

    def load_report(self, name: str, default: str = "") -> str:
        return load_text_file(self.report_path(name), default)

    def save_report(self, name: str, content: str) -> None:
        save_text_atomic(self.report_path(name), content)

    @staticmethod
    def _insert_atlas_symbol(conn, file_id: int, sym_name: str, sym_info: dict[str, Any]) -> None:
        sym_type = sym_info.get("type", "unknown")
        line = sym_info.get("line", 0)
        char = sym_info.get("char", 0)
        end_line = sym_info.get("end_line", line)
        source_lines = str(sym_info.get("source_lines") or "").strip()
        if not source_lines and line:
            source_lines = f"L{line}-L{end_line or line}"
        export_flags = [sym_info[key] for key in ("exported", "export") if key in sym_info]
        export_status = "unknown"
        if (export_flags and all(type(flag) is bool for flag in export_flags)
                and all(flag == export_flags[0] for flag in export_flags)):
            export_status = "exported" if export_flags[0] else "local"
        conn.execute(
            """
            INSERT INTO symbols (file_id, name, type, line, char, end_line, source_lines, export_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                file_id,
                str(sym_name),
                str(sym_type),
                int(line or 0),
                int(char or 0),
                int(end_line or line or 0),
                source_lines,
                export_status,
            ),
        )

    @staticmethod
    def _project_class_method_search(conn, file_id: int, file_info: dict[str, Any]) -> None:
        """Replace search-only method syntax in the enclosing Atlas transaction.

        File-local evidence is required: global registry fallback cannot supply
        member spans. Unsupported/malformed method records lower coverage instead
        of borrowing the enclosing class span or inventing execution authority.
        """
        conn.execute("DELETE FROM symbol_search_members WHERE file_id = ?;", (file_id,))
        rows, partial = recorded_class_members(file_info, ('method',))
        conn.executemany(
            """INSERT INTO symbol_search_members
               (file_id, declaring_symbol, declaring_line, name, member_name, is_static, line, end_line)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?);""", [(file_id, *row[:-1]) for row in rows])
        conn.execute(
            "UPDATE files SET class_method_search_status = ? WHERE file_id = ?;",
            ("partial_recorded_class_methods" if partial else "recorded_class_methods", file_id),
        )

    @staticmethod
    def _project_class_accessor_search(conn, file_id: int, file_info: dict[str, Any]) -> None:
        """Separate accessor rows/coverage in the same enclosing write transaction."""
        rows, partial = recorded_class_members(file_info, ('getter', 'setter'))
        conn.execute("DELETE FROM symbol_search_accessors WHERE file_id = ?;", (file_id,))
        conn.executemany(
            """INSERT INTO symbol_search_accessors
               (file_id, declaring_symbol, declaring_line, name, member_name, is_static, line, end_line, accessor_kind)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);""", [(file_id, *row) for row in rows])
        conn.execute("UPDATE files SET class_accessor_search_status = ? WHERE file_id = ?;",
            ("partial_recorded_class_accessors" if partial else "recorded_class_accessors", file_id))

    @staticmethod
    def _project_store_action_search(conn, file_id: int, file_info: dict[str, Any]) -> None:
        """Replace recorded direct Zustand action syntax in the Atlas transaction."""
        conn.execute("DELETE FROM symbol_search_actions WHERE file_id = ?;", (file_id,))
        symbols = file_info.get("symbols")
        partial = not isinstance(symbols, list)

        def positive_line(value: Any) -> bool:
            return type(value) is int and value > 0

        for symbol in symbols if isinstance(symbols, list) else []:
            if not isinstance(symbol, dict):
                partial = True
                continue
            if symbol.get("type") != "Variable":
                continue
            parent = symbol.get("name")
            start, end = symbol.get("line"), symbol.get("end_line")
            evidence = symbol.get("initializer_member_evidence")
            if (not derived_search_identifier_valid(parent) or not positive_line(start) or not positive_line(end)
                    or end < start or not isinstance(evidence, dict)
                    or evidence.get("status") != "syntax_observed"
                    or evidence.get("runtime_owner_binding") != "not_established"
                    or evidence.get("lexical_binding") != "unverified"
                    or not isinstance(evidence.get("members"), list)
                    or not isinstance(evidence.get("limitations"), list)):
                partial = True
                continue
            known_factory = any(
                isinstance(member, dict)
                and isinstance(member.get("zustand_setter_call_evidence"), dict)
                and member["zustand_setter_call_evidence"].get("factory_api")
                in {"react_bound_hook", "vanilla_store"}
                for member in evidence["members"]
            )
            if known_factory and any(
                limitation != "call_result_identity_unverified"
                for limitation in evidence["limitations"]
            ):
                partial = True
            for member in evidence["members"]:
                if not isinstance(member, dict):
                    partial = True
                    continue
                if member.get("attribution") != "returned_object_candidate":
                    continue
                setter = member.get("zustand_setter_call_evidence")
                if setter is None:
                    continue
                if isinstance(setter, dict) and setter.get("status") == "not_applicable":
                    continue
                if (isinstance(setter, dict) and setter.get("status") == "observed"
                        and setter.get("calls") == []):
                    continue
                name = member.get("name")
                kind = member.get("kind")
                line, end_line = member.get("line"), member.get("end_line")
                factory_api = setter.get("factory_api") if isinstance(setter, dict) else None
                if (not derived_search_identifier_valid(name) or kind not in {"member", "method"}
                        or not positive_line(line) or not positive_line(end_line)
                        or not start <= line <= end_line <= end
                        or not isinstance(setter, dict) or setter.get("status") != "observed"
                        or not isinstance(setter.get("calls"), list) or not setter["calls"]
                        or setter.get("factory_form") not in {"direct", "curried"}
                        or setter.get("middleware_form") not in {"none", "persist"}
                        or setter.get("binding_scope") != "single_file_lexical_store_factory_parameter"
                        or setter.get("runtime_execution") != "not_established"
                        or factory_api not in {"react_bound_hook", "vanilla_store"}
                        or any(
                            not isinstance(call, dict)
                            or not isinstance(call.get("parameter"), str) or not call["parameter"]
                            or not positive_line(call.get("line")) or not positive_line(call.get("end_line"))
                            or not line <= call["line"] <= call["end_line"] <= end_line
                            or type(call.get("optional")) is not bool
                            for call in setter["calls"]
                        )):
                    partial = True
                    continue
                conn.execute(
                    """INSERT INTO symbol_search_actions
                       (file_id, declaring_symbol, declaring_line, name, member_name, member_kind, factory_api, line, end_line)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);""",
                    (file_id, parent, start, f"{parent}.{name}", name, kind, factory_api, line, end_line),
                )
        conn.execute(
            "UPDATE files SET store_action_search_status = ? WHERE file_id = ?;",
            ("partial_recorded_store_actions" if partial else "recorded_store_actions", file_id),
        )

    @staticmethod
    def _project_direct_import_binding_search(conn, file_id: int, file_info: dict[str, Any]) -> None:
        """Project parser-recorded import syntax without creating symbols or edges."""
        conn.execute("DELETE FROM symbol_search_import_bindings WHERE file_id = ?;", (file_id,))
        if file_info.get("language") not in {"typescript", "javascript"}:
            status = "not_applicable"
        else:
            evidence = file_info.get("direct_import_binding_evidence")
            if not isinstance(evidence, dict) or not isinstance(evidence.get("records"), list):
                status = "unprojected"
            elif evidence.get("status") not in {"observed", "degraded"}:
                status = "unprojected"
            else:
                partial = evidence["status"] != "observed"
                for record in evidence["records"]:
                    if not isinstance(record, dict):
                        partial = True
                        continue
                    name = record.get("localName")
                    imported = record.get("importedName")
                    source = record.get("source")
                    kind = record.get("kind")
                    line, end_line = record.get("line"), record.get("endLine")
                    if (not derived_search_identifier_valid(name)
                            or not isinstance(imported, str)
                            or (imported not in {"default", "*"}
                                and not derived_search_identifier_valid(imported))
                            or not isinstance(source, str) or not source.strip()
                            or kind not in {"default", "named", "namespace"}
                            or (kind == "namespace" and imported != "*")
                            or (kind == "default" and imported != "default")
                            or type(record.get("typeOnly")) is not bool
                            or type(line) is not int or line <= 0
                            or type(end_line) is not int or end_line < line
                            or record.get("bindingScope") != "file_top_level_import_declaration"):
                        partial = True
                        continue
                    conn.execute(
                        """INSERT INTO symbol_search_import_bindings
                           (file_id, name, member_name, raw_source, import_kind, type_only, line, end_line)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?);""",
                        (file_id, name, imported, source, kind, int(record["typeOnly"]), line, end_line),
                    )
                status = "partial_recorded_import_bindings" if partial else "recorded_import_bindings"
        conn.execute(
            "UPDATE files SET import_binding_search_status = ? WHERE file_id = ?;",
            (status, file_id),
        )

    @staticmethod
    def _project_qualified_import_call_search(conn, file_id: int, file_info: dict[str, Any]) -> None:
        """Keep bounded qualified-call syntax outside declaration and graph tables."""
        conn.execute("DELETE FROM symbol_search_qualified_import_calls WHERE file_id = ?;", (file_id,))
        if file_info.get("language") not in {"typescript", "javascript"}:
            status = "not_applicable"
        else:
            binding_evidence = file_info.get("direct_import_binding_evidence")
            symbols = file_info.get("symbols")
            if (not isinstance(binding_evidence, dict)
                    or binding_evidence.get("status") != "observed"
                    or not isinstance(binding_evidence.get("records"), list)
                    or not isinstance(symbols, list)):
                status = "unprojected"
            else:
                bindings = {
                    (row.get("localName"), row.get("source"))
                    for row in binding_evidence["records"]
                    if isinstance(row, dict) and row.get("kind") == "namespace"
                    and row.get("importedName") == "*" and row.get("typeOnly") is False
                    and row.get("bindingScope") == "file_top_level_import_declaration"
                    and isinstance(row.get("localName"), str)
                    and isinstance(row.get("source"), str)
                }
                partial = False
                inserted = 0
                file_loc = file_info.get("loc")

                def project_call(
                    call: dict[str, Any], caller_name: str,
                    caller_line: int, caller_end: int, callsite_scope: str,
                ) -> None:
                    nonlocal partial, inserted
                    receiver, member, source = (
                        call.get("localName"), call.get("member"), call.get("source"))
                    line, end_line = call.get("line"), call.get("end_line")
                    if (not derived_search_identifier_valid(receiver)
                            or not derived_search_identifier_valid(member)
                            or not isinstance(source, str) or not source
                            or call.get("importedName") != "*"
                            or (receiver, source) not in bindings
                            or any(type(value) is not int for value in (line, end_line))
                            or not (caller_line <= line <= end_line <= caller_end)):
                        partial = True
                        return
                    if inserted >= 64:
                        partial = True
                        return
                    conn.execute(
                        """INSERT INTO symbol_search_qualified_import_calls
                           (file_id, name, receiver_name, member_name, raw_source,
                            callsite_scope, caller_symbol, caller_line, line, end_line)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""",
                        (file_id, f"{receiver}.{member}", receiver, member, source,
                         callsite_scope, caller_name, caller_line, line, end_line),
                    )
                    inserted += 1

                for caller in symbols:
                    if not isinstance(caller, dict):
                        partial = True
                        continue
                    if caller.get("type") not in {"Function", "Arrow", "Hook", "Component"}:
                        continue
                    evidence = caller.get("import_call_evidence")
                    if (not import_binding_admission_current(evidence) or evidence.get("status") != "observed"
                            or evidence.get("binding_scope") != "single_file_lexical_import"
                            or not isinstance(evidence.get("calls"), list)):
                        partial = True
                        continue
                    caller_name = caller.get("name")
                    caller_line, caller_end = caller.get("line"), caller.get("end_line")
                    if (not isinstance(caller_name, str) or not caller_name
                            or any(type(value) is not int for value in (caller_line, caller_end))
                            or not (0 < caller_line <= caller_end)):
                        partial = True
                        continue
                    for call in evidence["calls"]:
                        if not isinstance(call, dict):
                            partial = True
                            continue
                        if call.get("kind") != "namespace":
                            continue
                        if call.get("optional") is not False:
                            continue
                        project_call(call, caller_name, caller_line, caller_end,
                                     "indexed_top_level_callable")
                root_evidence = file_info.get("module_root_import_call_evidence")
                if (not import_binding_admission_current(root_evidence)
                        or root_evidence.get("status") != "observed"
                        or root_evidence.get("binding_scope") != "single_file_lexical_import"
                        or root_evidence.get("callsite_scope") != "module_root"
                        or root_evidence.get("runtime_execution") != "not_established"
                        or not isinstance(root_evidence.get("calls"), list)
                        or type(root_evidence.get("omitted")) is not int
                        or root_evidence["omitted"] < 0
                        or type(file_loc) is not int or file_loc < 1):
                    partial = True
                else:
                    root_calls = root_evidence["calls"]
                    if root_evidence["omitted"] or len(root_calls) > 64:
                        partial = True
                    for call in root_calls[:64]:
                        if not isinstance(call, dict):
                            partial = True
                            continue
                        if call.get("kind") != "namespace" or call.get("optional") is not False:
                            partial = True
                            continue
                        project_call(call, "<module-root>", 1, file_loc, "module_root")
                status = QUALIFIED_IMPORT_CALLS_PARTIAL if partial else QUALIFIED_IMPORT_CALLS_CURRENT
        conn.execute(
            "UPDATE files SET qualified_import_call_search_status = ? WHERE file_id = ?;",
            (status, file_id),
        )

    def _assert_scoped_atlas_payload_covers_relational_projects(
        self,
        payload: dict[str, Any],
        snapshot_scope: dict[str, set[str]],
    ) -> None:
        payload_projects = {
            str(project_key)
            for project_key, project_data in payload.items()
            if project_key != "symbols" and isinstance(project_data, dict)
        }
        missing_scope_projects = sorted(set(snapshot_scope) - payload_projects)
        if missing_scope_projects:
            raise UnsafeScopedAtlasProjectionError(
                "Scoped Atlas payload omits requested projects: "
                + ", ".join(missing_scope_projects)
            )
        with self.db_manager.get_connection() as conn:
            db_projects = {
                str(row["project_key"])
                for row in conn.execute("SELECT project_key FROM projects;").fetchall()
            }
        omitted_existing_projects = sorted(db_projects - payload_projects)
        if omitted_existing_projects:
            raise UnsafeScopedAtlasProjectionError(
                "Scoped Atlas payload would erase unselected relational projects: "
                + ", ".join(omitted_existing_projects)
            )

    def _save_scoped_atlas_to_sqlite(
        self,
        payload: dict[str, Any],
        snapshot_scope: dict[str, set[str]],
        project_path_hints: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Update only current-pulse Atlas rows while preserving unrelated proof state."""
        project_payloads = {
            str(project_key): project_data
            for project_key, project_data in payload.items()
            if project_key != "symbols" and isinstance(project_data, dict)
        }
        if not project_payloads or not snapshot_scope:
            return None

        self._assert_scoped_atlas_payload_covers_relational_projects(
            payload,
            snapshot_scope,
        )
        with self.db_manager.get_connection() as conn:
            db_projects = {
                str(row["project_key"])
                for row in conn.execute("SELECT project_key FROM projects;").fetchall()
            }
            db_files: dict[str, set[str]] = {}
            for row in conn.execute("SELECT project_key, rel_path FROM files;").fetchall():
                db_files.setdefault(str(row["project_key"]), set()).add(str(row["rel_path"]).replace("\\", "/"))

            expected_projects = set(project_payloads)
            baseline_diagnostic: dict[str, Any] = {
                "status": "PASS",
                "reason": "relational_baseline_matches_canonical_payload",
                "db_project_count": len(db_projects),
                "payload_project_count": len(expected_projects),
                "missing_db_projects": sorted(expected_projects - db_projects),
                "unexpected_db_projects": sorted(db_projects - expected_projects),
                "file_set_drift": [],
            }
            baseline_valid = db_projects == expected_projects
            if not baseline_valid:
                baseline_diagnostic["status"] = "DRIFT"
                baseline_diagnostic["reason"] = "project_set_mismatch"
            if baseline_valid:
                for project_key, project_data in project_payloads.items():
                    payload_paths = {
                        str(path).replace("\\", "/")
                        for path, meta in (project_data.get("files") or {}).items()
                        if isinstance(meta, dict)
                    }
                    scoped_paths = snapshot_scope.get(project_key, set())
                    db_unscoped = db_files.get(project_key, set()) - scoped_paths
                    payload_unscoped = payload_paths - scoped_paths
                    if db_unscoped != payload_unscoped:
                        missing_in_db = sorted(payload_unscoped - db_unscoped)
                        unexpected_in_db = sorted(db_unscoped - payload_unscoped)
                        baseline_diagnostic["status"] = "DRIFT"
                        baseline_diagnostic["reason"] = "unscoped_file_set_mismatch"
                        baseline_diagnostic["file_set_drift"].append(
                            {
                                "project": project_key,
                                "missing_in_db_count": len(missing_in_db),
                                "unexpected_in_db_count": len(unexpected_in_db),
                                "missing_in_db_samples": missing_in_db[:10],
                                "unexpected_in_db_samples": unexpected_in_db[:10],
                            }
                        )
                        baseline_valid = False
                        break
            self._last_scoped_atlas_baseline_diagnostic = baseline_diagnostic
            if not baseline_valid:
                logger.warning(
                    "[SQLITE] Scoped Atlas projection baseline is incomplete or drifted; "
                    "using full relational rebuild. diagnostic=%s",
                    json.dumps(baseline_diagnostic, ensure_ascii=False, sort_keys=True),
                )
                return None

            for project_key, scoped_paths in snapshot_scope.items():
                project_data = project_payloads.get(project_key)
                if not isinstance(project_data, dict):
                    logger.warning(
                        "[SQLITE] Scoped Atlas project %s is absent from the payload; using full relational rebuild.",
                        project_key,
                    )
                    return None
                project_path = str(project_data.get("root_path") or project_path_hints.get(project_key) or "")
                conn.execute(
                    """
                    INSERT INTO projects (project_key, path, type) VALUES (?, ?, ?)
                    ON CONFLICT(project_key) DO UPDATE SET path = excluded.path, type = excluded.type;
                    """,
                    (project_key, project_path, str(project_data.get("project_type", "typescript"))),
                )
                files_data = project_data.get("files") if isinstance(project_data.get("files"), dict) else {}
                for rel_path in sorted(scoped_paths):
                    normalized_rel = str(rel_path).replace("\\", "/")
                    file_meta = files_data.get(normalized_rel)
                    if not isinstance(file_meta, dict):
                        conn.execute(
                            "DELETE FROM files WHERE project_key = ? AND rel_path = ?;",
                            (project_key, normalized_rel),
                        )
                        continue
                    conn.execute(
                        """
                        INSERT INTO files (project_key, rel_path, language, size_bytes, hash)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(project_key, rel_path) DO UPDATE SET
                            language = excluded.language,
                            size_bytes = excluded.size_bytes,
                            hash = excluded.hash;
                        """,
                        (
                            project_key,
                            normalized_rel,
                            str(file_meta.get("language", "")),
                            int(file_meta.get("size", 0)),
                            str(file_meta.get("hash", "")),
                        ),
                    )

            file_rows = conn.execute("SELECT file_id, project_key, rel_path FROM files;").fetchall()
            file_id_map = {
                "{}::{}".format(row["project_key"], str(row["rel_path"]).replace("\\", "/")): int(row["file_id"])
                for row in file_rows
            }
            existing_dependencies: dict[str, set[str]] = {}
            for row in conn.execute(
                """
                SELECT sf.project_key AS project_key, sf.rel_path AS rel_path, d.import_specifier AS import_specifier
                FROM dependencies d
                JOIN files sf ON sf.file_id = d.source_file_id;
                """
            ).fetchall():
                source_ref = "{}::{}".format(row["project_key"], str(row["rel_path"]).replace("\\", "/"))
                existing_dependencies.setdefault(source_ref, set()).add(str(row["import_specifier"]))

            def resolved_dependency_specifiers(project_key: str, target_list: Any) -> set[str]:
                resolved: set[str] = set()
                for target_rel in target_list or []:
                    if not target_rel:
                        continue
                    target_text = str(target_rel)
                    target_key = target_text if "::" in target_text else f"{project_key}::{target_text}"
                    if target_key in file_id_map:
                        resolved.add(target_text)
                return resolved

            dependency_sources = {
                "{}::{}".format(project_key, str(rel_path).replace("\\", "/"))
                for project_key, paths in snapshot_scope.items()
                for rel_path in paths
                if "{}::{}".format(project_key, str(rel_path).replace("\\", "/")) in file_id_map
            }
            for project_key, project_data in project_payloads.items():
                deps_data = project_data.get("dependencies") if isinstance(project_data.get("dependencies"), dict) else {}
                for rel_path in (project_data.get("files") or {}):
                    source_ref = "{}::{}".format(project_key, str(rel_path).replace("\\", "/"))
                    current = resolved_dependency_specifiers(project_key, deps_data.get(rel_path))
                    if current != existing_dependencies.get(source_ref, set()):
                        dependency_sources.add(source_ref)

            for source_ref in sorted(dependency_sources):
                project_key, rel_path = source_ref.split("::", 1)
                source_id = file_id_map.get(source_ref)
                if not source_id:
                    continue
                conn.execute("DELETE FROM dependencies WHERE source_file_id = ?;", (source_id,))
                project_data = project_payloads[project_key]
                deps_data = project_data.get("dependencies") if isinstance(project_data.get("dependencies"), dict) else {}
                for target_rel in deps_data.get(rel_path, []) or []:
                    if not target_rel:
                        continue
                    target_key = str(target_rel) if "::" in str(target_rel) else f"{project_key}::{target_rel}"
                    target_id = file_id_map.get(target_key)
                    if target_id:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO dependencies (source_file_id, target_file_id, import_specifier)
                            VALUES (?, ?, ?);
                            """,
                            (source_id, target_id, str(target_rel)),
                        )

            for project_key, scoped_paths in snapshot_scope.items():
                project_data = project_payloads[project_key]
                files_data = project_data.get("files") if isinstance(project_data.get("files"), dict) else {}
                global_symbols = project_data.get("symbols") if isinstance(project_data.get("symbols"), list) else []
                for rel_path in sorted(scoped_paths):
                    normalized_rel = str(rel_path).replace("\\", "/")
                    file_id = file_id_map.get(f"{project_key}::{normalized_rel}")
                    file_info = files_data.get(normalized_rel)
                    if not file_id or not isinstance(file_info, dict):
                        continue
                    conn.execute("DELETE FROM symbols WHERE file_id = ?;", (file_id,))
                    self._project_class_method_search(conn, file_id, file_info)
                    self._project_class_accessor_search(conn, file_id, file_info)
                    self._project_store_action_search(conn, file_id, file_info)
                    self._project_direct_import_binding_search(conn, file_id, file_info)
                    self._project_qualified_import_call_search(conn, file_id, file_info)
                    projected_names: set[str] = set()
                    for sym_info in file_info.get("symbols", []) or []:
                        if not isinstance(sym_info, dict):
                            continue
                        sym_name = str(sym_info.get("name") or "").strip()
                        if not sym_name:
                            continue
                        self._insert_atlas_symbol(conn, file_id, sym_name, sym_info)
                        projected_names.add(sym_name)
                    for sym_info in global_symbols:
                        if (
                            isinstance(sym_info, dict)
                            and str(sym_info.get("file") or "").replace("\\", "/") == normalized_rel
                            and str(sym_info.get("name") or "") not in projected_names
                        ):
                            self._insert_atlas_symbol(conn, file_id, str(sym_info.get("name") or ""), sym_info)

            self._save_source_snapshots_to_sqlite(
                conn,
                payload,
                file_id_map,
                project_path_hints,
                snapshot_scope,
            )
        logger.info(
            "[SQLITE] Scoped Atlas projection updated projects=%s files=%s dependency_sources=%s without clearing unrelated findings.",
            len(snapshot_scope),
            sum(len(paths) for paths in snapshot_scope.values()),
            len(dependency_sources),
        )
        canonical_projects, canonical_files, _ = _atlas_payload_counts(payload)
        return {
            "atlas_relational_mode": "scoped",
            "atlas_canonical_project_count": canonical_projects,
            "atlas_canonical_file_count": canonical_files,
            "atlas_relational_project_count": len(expected_projects),
            "atlas_relational_file_count": len(file_id_map),
            "atlas_scoped_projects": len(snapshot_scope),
            "atlas_scoped_files": sum(len(paths) for paths in snapshot_scope.values()),
            "atlas_unselected_canonical_projects": max(0, canonical_projects - len(snapshot_scope)),
            "atlas_dependency_sources_updated": len(dependency_sources),
            "atlas_scoped_baseline_status": str(baseline_diagnostic.get("status") or "UNKNOWN"),
            "atlas_scoped_baseline_reason": str(baseline_diagnostic.get("reason") or "not_available"),
            "atlas_scoped_baseline_diagnostic": dict(baseline_diagnostic),
        }

    def _restore_audit_findings_after_scoped_rebuild(self) -> bool:
        audit_payload = self.load_raw("audit_report", {})
        if not isinstance(audit_payload, dict) or not isinstance(audit_payload.get("violations"), list):
            logger.warning(
                "[SQLITE] Scoped Atlas full fallback could not restore canonical Audit findings; audit_report is unavailable."
            )
            return False
        try:
            self._save_audit_findings_to_sqlite(audit_payload)
        except ValueError as exc:
            logger.warning(
                "[SQLITE] Scoped Atlas fallback kept Audit findings unavailable: %s",
                exc,
            )
            return False
        logger.warning(
            "[SQLITE] Scoped Atlas full fallback restored canonical Audit findings; freshness remains governed by the artifact chain."
        )
        return True

    def _snapshot_relational_findings(self) -> list[dict[str, Any]]:
        """Capture generic findings by stable file identity before a guarded rebuild."""
        with self.db_manager.get_connection() as conn:
            return [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT f.engine_name, p.project_key, p.rel_path, f.severity, f.code, f.message
                    FROM findings f
                    JOIN files p ON p.file_id = f.file_id;
                    """
                ).fetchall()
            ]

    @staticmethod
    def _restore_relational_findings(
        conn,
        file_id_map: dict[str, int],
        findings: list[dict[str, Any]],
    ) -> tuple[int, int]:
        restored = 0
        skipped = 0
        for finding in findings:
            project_key = str(finding.get("project_key") or "")
            rel_path = str(finding.get("rel_path") or "").replace("\\", "/")
            file_id = file_id_map.get(f"{project_key}::{rel_path}")
            if not file_id:
                skipped += 1
                continue
            conn.execute(
                """
                INSERT INTO findings (engine_name, file_id, severity, code, message)
                VALUES (?, ?, ?, ?, ?);
                """,
                (
                    str(finding.get("engine_name") or "unknown"),
                    file_id,
                    str(finding.get("severity") or "warning"),
                    str(finding.get("code") or "unknown"),
                    str(finding.get("message") or ""),
                ),
            )
            restored += 1
        return restored, skipped

    def _save_atlas_to_sqlite(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Project Atlas into SQLite, using a guarded scoped path for save-time updates."""
        project_path_hints = DYNAMIC_CONFIG.get("variations") or DYNAMIC_CONFIG.get("project_path_hints") or {}
        if not isinstance(project_path_hints, dict):
            project_path_hints = {}
        canonical_projects, canonical_files, canonical_dependency_sources = _atlas_payload_counts(payload)
        snapshot_scope = _source_snapshot_projection_scope()
        if snapshot_scope:
            scoped_profile = self._save_scoped_atlas_to_sqlite(payload, snapshot_scope, project_path_hints)
            if scoped_profile:
                return scoped_profile
            preserved_findings = self._snapshot_relational_findings()
            restored_findings, skipped_findings = self._save_full_atlas_to_sqlite(
                payload,
                project_path_hints,
                preserved_findings=preserved_findings,
            )
            restored = self._restore_audit_findings_after_scoped_rebuild()
            diagnostic = dict(
                getattr(
                    self,
                    "_last_scoped_atlas_baseline_diagnostic",
                    {
                        "status": "UNKNOWN",
                        "reason": "scoped_projection_returned_no_profile",
                    },
                )
            )
            return {
                "atlas_relational_mode": "full_fallback",
                "atlas_canonical_project_count": canonical_projects,
                "atlas_canonical_file_count": canonical_files,
                "atlas_relational_project_count": canonical_projects,
                "atlas_relational_file_count": canonical_files,
                "atlas_scoped_projects": len(snapshot_scope),
                "atlas_scoped_files": sum(len(paths) for paths in snapshot_scope.values()),
                "atlas_unselected_canonical_projects": max(0, canonical_projects - len(snapshot_scope)),
                "atlas_dependency_sources_updated": canonical_dependency_sources,
                "atlas_scoped_baseline_status": str(diagnostic.get("status") or "UNKNOWN"),
                "atlas_scoped_baseline_reason": str(diagnostic.get("reason") or "not_available"),
                "atlas_scoped_fallback_diagnostic": diagnostic,
                "atlas_scoped_fallback_findings_preserved": restored_findings,
                "atlas_scoped_fallback_findings_skipped": skipped_findings,
                "atlas_scoped_fallback_audit_findings_restored": restored,
            }
        self._save_full_atlas_to_sqlite(payload, project_path_hints)
        return {
            "atlas_relational_mode": "full",
            "atlas_canonical_project_count": canonical_projects,
            "atlas_canonical_file_count": canonical_files,
            "atlas_relational_project_count": canonical_projects,
            "atlas_relational_file_count": canonical_files,
            "atlas_scoped_projects": 0,
            "atlas_scoped_files": 0,
            "atlas_unselected_canonical_projects": 0,
            "atlas_dependency_sources_updated": canonical_dependency_sources,
            "atlas_scoped_baseline_status": "NOT_APPLICABLE",
            "atlas_scoped_baseline_reason": "full_projection_requested",
        }

    def _save_full_atlas_to_sqlite(
        self,
        payload: dict[str, Any],
        project_path_hints: dict[str, Any],
        preserved_findings: list[dict[str, Any]] | None = None,
    ) -> tuple[int, int]:
        """Rebuild the complete relational Atlas projection."""
        with self.db_manager.get_connection() as conn:
            # Clean start for atomic reliability
            conn.execute("DELETE FROM findings;")
            conn.execute("DELETE FROM dependencies;")
            conn.execute("DELETE FROM symbols;")
            conn.execute("DELETE FROM symbol_search_members;")
            conn.execute("DELETE FROM symbol_search_accessors;")
            conn.execute("DELETE FROM symbol_search_actions;")
            conn.execute("DELETE FROM symbol_search_import_bindings;")
            conn.execute("DELETE FROM symbol_search_qualified_import_calls;")
            conn.execute("DELETE FROM source_snapshots;")
            conn.execute("DELETE FROM files;")
            conn.execute("DELETE FROM projects;")

            # 1. Insert projects
            for proj_key, proj_data in payload.items():
                if proj_key == "symbols" or not isinstance(proj_data, dict):
                    continue
                project_path = str(proj_data.get("root_path") or project_path_hints.get(proj_key) or "")
                conn.execute(
                    "INSERT OR REPLACE INTO projects (project_key, path, type) VALUES (?, ?, ?);",
                    (proj_key, project_path, str(proj_data.get("project_type", "typescript")))
                )

                # 2. Insert files
                files_data = proj_data.get("files", {})
                if isinstance(files_data, dict):
                    for rel_path, file_meta in files_data.items():
                        if not isinstance(file_meta, dict):
                            continue
                        conn.execute(
                            "INSERT OR REPLACE INTO files (project_key, rel_path, language, size_bytes, hash) VALUES (?, ?, ?, ?, ?);",
                            (
                                proj_key,
                                rel_path,
                                str(file_meta.get("language", "")),
                                int(file_meta.get("size", 0)),
                                str(file_meta.get("hash", ""))
                            )
                        )

            # Establish a mapping from relative path keys to file IDs
            file_id_map: dict[str, int] = {}
            for row in conn.execute("SELECT file_id, project_key, rel_path FROM files;").fetchall():
                file_id_map[f"{row['project_key']}::{row['rel_path']}"] = row['file_id']
                file_id_map[f"{row['project_key']}/{row['rel_path']}"] = row['file_id']
                file_id_map[row['rel_path']] = row['file_id']

            self._save_source_snapshots_to_sqlite(
                conn,
                payload,
                file_id_map,
                project_path_hints,
                None,
            )

            # 3. Insert symbols and dependencies
            for proj_key, proj_data in payload.items():
                if proj_key == "symbols" or not isinstance(proj_data, dict):
                    continue

                # Dependencies mapping
                deps_data = proj_data.get("dependencies", {})
                if isinstance(deps_data, dict):
                    for rel_path, target_list in deps_data.items():
                        source_key = f"{proj_key}::{rel_path}"
                        source_id = file_id_map.get(source_key)
                        if not source_id or not isinstance(target_list, list):
                            continue
                        for target_rel in target_list:
                            if not target_rel:
                                continue
                            if "::" in target_rel:
                                target_key = target_rel
                            else:
                                target_key = f"{proj_key}::{target_rel}"

                            target_id = file_id_map.get(target_key)
                            if target_id:
                                conn.execute(
                                    "INSERT OR IGNORE INTO dependencies (source_file_id, target_file_id, import_specifier) VALUES (?, ?, ?);",
                                    (source_id, target_id, str(target_rel))
                                )

                # Symbols mapping
                #
                # The per-file Atlas symbol list is the closest source of truth for
                # editor spans. The global occurrence registry is collision-preserving
                # but may omit line/end_line/source_lines, so it is only a fallback.
                projected_symbols: set[tuple[int, str]] = set()

                files_data = proj_data.get("files", {})
                if isinstance(files_data, dict):
                    for rel_path, file_info in files_data.items():
                        if not isinstance(file_info, dict):
                            continue
                        file_id = file_id_map.get(f"{proj_key}::{rel_path}")
                        if not file_id:
                            continue
                        file_symbols = file_info.get("symbols", [])
                        self._project_class_method_search(conn, file_id, file_info)
                        self._project_class_accessor_search(conn, file_id, file_info)
                        self._project_store_action_search(conn, file_id, file_info)
                        self._project_direct_import_binding_search(conn, file_id, file_info)
                        self._project_qualified_import_call_search(conn, file_id, file_info)
                        if not isinstance(file_symbols, list):
                            continue
                        for sym_info in file_symbols:
                            if not isinstance(sym_info, dict):
                                continue
                            sym_name = str(sym_info.get("name") or "").strip()
                            if not sym_name:
                                continue
                            self._insert_atlas_symbol(conn, file_id, sym_name, sym_info)
                            projected_symbols.add((file_id, sym_name))

                symbols_data = proj_data.get("symbols", [])
                if isinstance(symbols_data, list):
                    for sym_info in symbols_data:
                        if not isinstance(sym_info, dict):
                            continue
                        sym_name = str(sym_info.get("name") or "").strip()
                        if not sym_name:
                            continue
                        rel_path = sym_info.get("file")
                        if not rel_path:
                            continue

                        file_key = f"{proj_key}::{rel_path}"
                        file_id = file_id_map.get(file_key)
                        if not file_id or (file_id, str(sym_name)) in projected_symbols:
                            continue

                        self._insert_atlas_symbol(conn, file_id, str(sym_name), sym_info)

            restored_findings, skipped_findings = self._restore_relational_findings(
                conn,
                file_id_map,
                preserved_findings or [],
            )
        return restored_findings, skipped_findings

    def _save_source_snapshots_to_sqlite(
        self,
        conn,
        payload: dict[str, Any],
        file_id_map: dict[str, int],
        project_path_hints: dict[str, Any],
        snapshot_scope: dict[str, set[str]] | None = None,
    ) -> None:
        """Persist live source text snapshots tied to the current Atlas file IDs.

        Source snapshots are not a replacement for Atlas generation. They give
        downstream source-text analyzers a future SQLite-first read path with
        explicit freshness metadata and honest missing/error statuses.
        """

        max_bytes = int(DYNAMIC_CONFIG.get("source_snapshot_max_bytes", 2_000_000) or 2_000_000)
        identity_algorithms = snapshot_hash_algorithms()
        scope_label = "surgical" if snapshot_scope is not None else "full"
        _source_snapshot_log(f"START projection mode={scope_label}")
        total_snapshots = 0
        status_counts: dict[str, int] = {}
        preserved_unscoped = (
            max(0, len(file_id_map) - sum(len(paths) for paths in snapshot_scope.values()))
            if snapshot_scope is not None
            else 0
        )
        for proj_key, proj_data in payload.items():
            if proj_key == "symbols" or not isinstance(proj_data, dict):
                continue
            raw_project_path = str(proj_data.get("root_path") or project_path_hints.get(proj_key) or "")
            if not raw_project_path:
                continue
            project_root = Path(raw_project_path)
            if not project_root.is_absolute():
                project_root = (ROOT / project_root).resolve()
            else:
                project_root = project_root.resolve()

            files_data = proj_data.get("files", {})
            if not isinstance(files_data, dict):
                continue
            scoped_paths = snapshot_scope.get(str(proj_key), set()) if snapshot_scope is not None else None
            if scoped_paths is not None and not scoped_paths:
                continue
            file_items = (
                [(rel_path, files_data.get(rel_path)) for rel_path in sorted(scoped_paths)]
                if scoped_paths is not None
                else files_data.items()
            )
            _source_snapshot_log(
                f"START project {proj_key} files={len(file_items)}"
                + (f" scoped={len(scoped_paths or set())}" if snapshot_scope is not None else "")
            )
            project_snapshots = 0
            project_status_counts: dict[str, int] = {}

            for rel_path, file_meta in file_items:
                if not isinstance(file_meta, dict):
                    continue
                normalized_rel = str(rel_path).replace("\\", "/")
                file_id = file_id_map.get(f"{proj_key}::{normalized_rel}")
                if not file_id:
                    continue

                status = "ok"
                error = ""
                content = ""
                content_hash = ""
                source_mtime = file_meta.get("mtime")
                size_bytes = int(file_meta.get("size", 0) or 0)
                atlas_hash = str(file_meta.get("hash") or "")

                try:
                    source_path = (project_root / normalized_rel).resolve()
                    source_path.relative_to(project_root)
                    physical_source = Path(native_filesystem_path(source_path))
                    if not physical_source.exists() or not physical_source.is_file():
                        status = "missing"
                    elif physical_source.stat().st_size > max_bytes:
                        status = "too_large"
                        size_bytes = int(physical_source.stat().st_size)
                        source_mtime = float(physical_source.stat().st_mtime)
                    else:
                        with physical_source.open("r", encoding="utf-8", errors="replace", newline="") as source_file:
                            content = source_file.read()
                        actual_hash = source_text_hash(content, atlas_hash, algorithms=identity_algorithms)
                        content_hash = actual_hash or _payload_sha(content)
                        if actual_hash is None:
                            status, error = "identity_unavailable", "Atlas content identity is missing or unsupported"
                        elif actual_hash != atlas_hash:
                            status, error = "content_mismatch", "Source changed after Atlas ingestion"
                        size_bytes = len(content.encode("utf-8", errors="replace"))
                        source_mtime = float(physical_source.stat().st_mtime)
                except Exception as exc:
                    status = "error"
                    error = str(exc)
                    try:
                        from tools.core.honesty_telemetry import record_honesty_event

                        record_honesty_event(
                            component="artifact_store",
                            category="source_snapshot",
                            operation="save_source_snapshot",
                            subject=f"{proj_key}::{normalized_rel}",
                            severity="warning",
                            reason="source snapshot could not be materialized",
                            fallback="metadata_only_snapshot",
                            claim_impact="sqlite_source_snapshot_incomplete",
                            evidence_source="source_snapshot_exception",
                            exception=exc,
                        )
                    except Exception as telemetry_exc:
                        logger.error("[HONESTY] Source snapshot telemetry failed: %s", telemetry_exc)

                project_snapshots += 1
                total_snapshots += 1
                project_status_counts[status] = project_status_counts.get(status, 0) + 1
                status_counts[status] = status_counts.get(status, 0) + 1

                conn.execute(
                    """
                    INSERT INTO source_snapshots (
                        file_id, project_key, rel_path, content, content_hash, source_mtime,
                        size_bytes, encoding, status, error, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(project_key, rel_path) DO UPDATE SET
                        file_id = excluded.file_id,
                        content = excluded.content,
                        content_hash = excluded.content_hash,
                        source_mtime = excluded.source_mtime,
                        size_bytes = excluded.size_bytes,
                        encoding = excluded.encoding,
                        status = excluded.status,
                        error = excluded.error,
                        updated_at = CURRENT_TIMESTAMP;
                    """,
                    (
                        file_id,
                        str(proj_key),
                        normalized_rel,
                        content,
                        content_hash,
                        float(source_mtime or 0.0),
                        size_bytes,
                        "utf-8",
                        status,
                        error,
                    ),
                )
            _source_snapshot_log(
                f"PASS project {proj_key} snapshots={project_snapshots} statuses={project_status_counts}"
            )
        _source_snapshot_log(
            f"PASS projection snapshots={total_snapshots} preserved_unscoped={preserved_unscoped} statuses={status_counts}"
        )

    def _audit_findings_manifest(self, conn) -> dict[str, Any]:
        row = conn.execute(
            """
            SELECT fact_value
            FROM artifact_facts
            WHERE artifact_name = ? AND fact_key = ?;
            """,
            (AUDIT_FINDINGS_FACT_ARTIFACT, AUDIT_FINDINGS_FACT_KEY),
        ).fetchone()
        if row is None:
            return {}
        try:
            payload = json.loads(str(row["fact_value"] or "{}"))
        except (TypeError, ValueError, json.JSONDecodeError):
            return {}
        return payload if isinstance(payload, dict) else {}

    def _write_audit_findings_manifest(self, conn, manifest: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO artifact_facts (artifact_name, fact_key, fact_value, updated_at)
            VALUES (?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(artifact_name, fact_key) DO UPDATE SET
                fact_value = excluded.fact_value,
                updated_at = CURRENT_TIMESTAMP;
            """,
            (
                AUDIT_FINDINGS_FACT_ARTIFACT,
                AUDIT_FINDINGS_FACT_KEY,
                _compact_json(manifest),
            ),
        )

    def _current_atlas_commit_in_transaction(self, conn) -> dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM state_payloads WHERE name = ?;",
            ("atlas_commit",),
        ).fetchone()
        if row is None:
            return {}
        payload = self._load_state_payload_row(conn, row)
        return payload if isinstance(payload, dict) else {}

    def _audit_finding_rows(
        self,
        conn,
        payload: dict[str, Any],
        *,
        allowed_refs: set[str] | None = None,
    ) -> tuple[list[tuple[str, int, str, str, str]], int]:
        violations = payload.get("violations") if isinstance(payload.get("violations"), list) else []
        project_paths = {
            str(row["project_key"]): str(row["path"] or "")
            for row in conn.execute("SELECT project_key, path FROM projects;").fetchall()
        }
        file_id_map = {
            f"{row['project_key']}::{row['rel_path']}": int(row["file_id"])
            for row in conn.execute("SELECT file_id, project_key, rel_path FROM files;").fetchall()
        }
        rows: list[tuple[str, int, str, str, str]] = []
        skipped = 0
        for violation in violations:
            if not isinstance(violation, dict):
                continue
            project_key = str(
                violation.get("project_key") or violation.get("project") or ""
            ).strip()
            raw_file = str(violation.get("file") or violation.get("path") or "").strip()
            if "::" in raw_file and not project_key:
                project_key, raw_file = raw_file.split("::", 1)
            if not project_key:
                skipped += 1
                continue
            file_id = None
            resolved_ref = ""
            for candidate in _candidate_violation_paths(
                violation,
                project_paths.get(project_key, ""),
            ):
                candidate_ref = f"{project_key}::{candidate}"
                file_id = file_id_map.get(candidate_ref)
                if file_id:
                    resolved_ref = candidate_ref
                    break
            if not file_id:
                skipped += 1
                continue
            if allowed_refs is not None and resolved_ref not in allowed_refs:
                raise ValueError(
                    f"Scoped Audit emitted an out-of-scope finding: {resolved_ref}"
                )
            severity = audit_finding_severity(violation)
            code = audit_finding_code(violation)
            message = canonical_audit_finding_message(violation)
            rows.append(("audit_report", file_id, severity, code, message))
        return rows, skipped

    def _save_audit_findings_to_sqlite(self, payload: dict[str, Any]) -> None:
        """Project audit violations into the relational findings table for SQLite-first queues."""
        manifest = build_canonical_finding_manifest(payload)
        with self.db_manager.transaction() as conn:
            current_commit = self._current_atlas_commit_in_transaction(conn)
            if str(current_commit.get("snapshot_id") or "") != manifest["snapshot_id"]:
                raise ValueError(
                    "Canonical Audit findings do not match the committed Atlas snapshot."
                )
            rows, skipped = self._audit_finding_rows(conn, payload)
            if skipped:
                raise ValueError(
                    f"Canonical Audit finding projection has {skipped} unmapped row(s)."
                )
            conn.execute("DELETE FROM findings WHERE engine_name = ?;", ("audit_report",))
            conn.executemany(
                """
                INSERT INTO findings (engine_name, file_id, severity, code, message)
                VALUES (?, ?, ?, ?, ?);
                """,
                rows,
            )
            self._write_audit_findings_manifest(conn, manifest)
            logger.info("[SQLITE] Audit findings projection inserted %s rows.", len(rows))

    def _compose_scoped_audit_findings_to_sqlite(
        self,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Replace exact changed-file findings while preserving the proven baseline."""
        with self.db_manager.transaction() as conn:
            previous = self._audit_findings_manifest(conn)
            current_commit = self._current_atlas_commit_in_transaction(conn)
            manifest = build_scoped_finding_manifest(previous, current_commit, payload)
            changed_refs = set(normalize_finding_scope_refs(manifest["last_changed_files"]))
            deleted_refs = set(normalize_finding_scope_refs(manifest["last_deleted_files"]))
            file_ids = {
                f"{row['project_key']}::{row['rel_path']}": int(row["file_id"])
                for row in conn.execute(
                    "SELECT file_id, project_key, rel_path FROM files;"
                ).fetchall()
            }
            missing_refs = sorted(changed_refs - deleted_refs - set(file_ids))
            if missing_refs:
                raise ValueError(
                    f"Scoped Audit finding targets are absent from current Atlas rows: {missing_refs}"
                )
            rows, skipped = self._audit_finding_rows(
                conn,
                payload,
                allowed_refs=changed_refs,
            )
            if skipped:
                raise ValueError(
                    f"Scoped Audit finding composition has {skipped} unmapped row(s)."
                )
            conn.executemany(
                "DELETE FROM findings WHERE engine_name = ? AND file_id = ?;",
                [
                    ("audit_report", file_ids[ref])
                    for ref in sorted(changed_refs)
                    if ref in file_ids
                ],
            )
            conn.executemany(
                """
                INSERT INTO findings (engine_name, file_id, severity, code, message)
                VALUES (?, ?, ?, ?, ?);
                """,
                rows,
            )
            self._write_audit_findings_manifest(conn, manifest)
        logger.info(
            "[SQLITE] Scoped Audit findings composed files=%s inserted=%s snapshot=%s.",
            len(changed_refs),
            len(rows),
            manifest["snapshot_id"],
        )
        return {
            "status": "COMPOSED",
            "snapshot_id": manifest["snapshot_id"],
            "files_replaced": len(changed_refs),
            "findings_inserted": len(rows),
            "composition_depth": manifest["composition_depth"],
        }

    def backup(self, dest_zip_path: Path | None = None) -> Path:
        """Dump SQLite state payloads to a zip of standard raw JSON files."""
        import zipfile
        import shutil
        import tempfile
        from datetime import datetime

        backup_dir = self._raw_dir / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True)
        if dest_zip_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            dest_zip_path = backup_dir / f"codemaps_backup_{timestamp}.zip"

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            try:
                self._ensure_schema()
                with self.db_manager.get_connection() as conn:
                    rows = conn.execute("SELECT * FROM state_payloads;").fetchall()
                    for row in rows:
                        payload = self._load_state_payload_row(conn, row)
                        with (temp_path / f"{row['name']}.json").open("w", encoding="utf-8") as stream:
                            json.dump(payload, stream, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            except Exception as exc:
                logger.error("[BACKUP] SQLite read failed, falling back to output/.raw JSON files: %s", exc)
                for src_file in self._raw_dir.glob("*.json"):
                    shutil.copy2(src_file, temp_path / src_file.name)

            with zipfile.ZipFile(dest_zip_path, "w", zipfile.ZIP_DEFLATED) as zip_f:
                for file_path in temp_path.glob("*.json"):
                    zip_f.write(file_path, arcname=file_path.name)

        logger.info("[BACKUP] Raw artifact payloads backed up to %s", dest_zip_path)
        return dest_zip_path

    def restore(self, backup_zip_path: Path | None = None) -> bool:
        """Restore SQLite state payloads from a backup zip or active output/.raw JSON files."""
        import zipfile
        import tempfile

        if not self.use_sqlite:
            logger.error("[RESTORE] SQLite is not enabled.")
            return False

        try:
            self._ensure_schema()
        except Exception as exc:
            logger.error("[RESTORE] Schema initialization failed: %s", exc)
            return False

        if backup_zip_path and backup_zip_path.exists():
            with tempfile.TemporaryDirectory() as temp_dir:
                temp_path = Path(temp_dir)
                with zipfile.ZipFile(backup_zip_path, "r") as zip_f:
                    zip_f.extractall(temp_path)
                return self._restore_from_folder(temp_path)

        backup_dir = self._raw_dir / "backups"
        zip_files = sorted(backup_dir.glob("codemaps_backup_*.zip"), key=lambda p: p.stat().st_mtime)
        if zip_files:
            with tempfile.TemporaryDirectory() as temp_dir:
                temp_path = Path(temp_dir)
                with zipfile.ZipFile(zip_files[-1], "r") as zip_f:
                    zip_f.extractall(temp_path)
                return self._restore_from_folder(temp_path)

        return self._restore_from_folder(self._raw_dir)

    def _restore_from_folder(self, folder: Path) -> bool:
        import json

        success = True
        for json_file in folder.glob("*.json"):
            try:
                payload = json.loads(json_file.read_text(encoding="utf-8"))
                if json_file.stem == "atlas" and isinstance(payload, dict):
                    with self.db_manager.transaction():
                        self._save_payload_to_state_table(json_file.stem, payload)
                        self._save_atlas_to_sqlite(payload)
                else:
                    self._save_payload_to_state_table(json_file.stem, payload)
            except Exception as exc:
                logger.error("[RESTORE] Failed to restore payload %s: %s", json_file.name, exc)
                success = False
        return success


STORE = ArtifactStore()


def get_adaptive_timeout(default_val: int = 180) -> int:
    try:
        from tools.core.workload_profile import adaptive_timeout_seconds, build_workload_profile

        profile = STORE.load_raw("workload_profile", default={})
        if not isinstance(profile, dict) or not profile:
            atlas = STORE.load_raw("atlas", default={})
            profile = build_workload_profile(atlas if isinstance(atlas, dict) else {})
        return adaptive_timeout_seconds(profile, default_val)
    except Exception as exc:
        _record_store_degradation("adaptive_timeout", "workload_profile", exc, "default_timeout")
    return default_val
