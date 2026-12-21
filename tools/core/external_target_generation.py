from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tools.core.unmanaged_atomic_io import native_filesystem_path, save_unmanaged_json_atomic

from tools.core.external_generation_locator import (RUN_ID_RE, external_target_output_slug,
    _run_dir, _strict_json, resolve_current_external_target_generation)
INVALID_CURRENT_SENTINEL = ".invalid-current"
GENERATED_RUN_ID_HEX_CHARS = 16
TERMINAL_GENERATION_STATES = {
    "VALIDATED",
    "VALIDATION_FAILED",
    "FAILED",
    "COMPLETED_UNPROMOTED",
}
KNOWN_GENERATION_STATES = TERMINAL_GENERATION_STATES | {"ACTIVE"}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _history_time(value: Any) -> float:
    try:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def new_external_target_run_id(prefix: str = "sage-run") -> str:
    """Create a collision-resistant run id without exhausting Windows path budgets."""
    normalized_prefix = str(prefix or "").strip()
    if not RUN_ID_RE.fullmatch(normalized_prefix):
        raise ValueError("External target generation prefix is invalid")
    run_id = f"{normalized_prefix}-{uuid.uuid4().hex[:GENERATED_RUN_ID_HEX_CHARS]}"
    if not RUN_ID_RE.fullmatch(run_id):
        raise ValueError("Generated external target run_id is invalid")
    return run_id


def _save_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    # External generation manifests and pointers sit outside managed .raw
    # storage, so they must not import the runtime config/SQLite proxy layer.
    save_unmanaged_json_atomic(path, payload)


def external_target_generation_history(
    target_dir: Path,
    *,
    max_manifest_scan: int,
    max_history_entries: int,
) -> dict[str, Any]:
    """Project bounded attempt history without changing current authority."""

    target_dir = Path(target_dir)
    max_manifest_scan = max(1, int(max_manifest_scan))
    max_history_entries = max(4, int(max_history_entries))
    generations_dir = Path(native_filesystem_path(target_dir / "generations"))
    candidates: list[tuple[float, str, Path]] = []
    if generations_dir.is_dir():
        for path in generations_dir.iterdir():
            if not path.is_dir() or path.name == INVALID_CURRENT_SENTINEL:
                continue
            manifest_path = path / "generation.json"
            try:
                modified = manifest_path.stat().st_mtime
            except OSError:
                modified = 0.0
            candidates.append((modified, path.name, path))
    candidates.sort(key=lambda row: (row[0], row[1]), reverse=True)

    current_dir, pointer, current_reason = resolve_current_external_target_generation(target_dir)
    selected = candidates[:max_manifest_scan]
    current_run_id = str(pointer.get("run_id") or "") if current_dir is not None else ""
    if current_run_id and all(row[1] != current_run_id for row in selected):
        current_candidate = next((row for row in candidates if row[1] == current_run_id), None)
        if current_candidate is not None:
            selected = (
                selected[: max_manifest_scan - 1] + [current_candidate]
                if len(selected) >= max_manifest_scan
                else selected + [current_candidate]
            )

    rows: list[dict[str, Any]] = []
    invalid_manifests = 0
    for modified, directory_run_id, run_dir in selected:
        row: dict[str, Any] = {
            "run_id": directory_run_id,
            "manifest_status": "INVALID",
            "state": "UNKNOWN",
            "started_at": None,
            "finished_at": None,
            "validated_at": None,
            "exit_code": None,
            "roles": [],
            "observed_manifest_mtime": datetime.fromtimestamp(
                modified,
                timezone.utc,
            ).isoformat() if modified else None,
        }
        try:
            manifest = _strict_json(run_dir / "generation.json")
            manifest_run_id = str(manifest.get("run_id") or "")
            state = str(manifest.get("state") or "")
            if (
                manifest.get("meta", {}).get("kind") != "external_target_generation"
                or manifest_run_id != directory_run_id
                or not RUN_ID_RE.fullmatch(manifest_run_id)
                or state not in KNOWN_GENERATION_STATES
            ):
                raise ValueError("generation_manifest_identity_invalid")
            row.update({
                "manifest_status": "VALID",
                "state": state,
                "started_at": manifest.get("started_at"),
                "finished_at": manifest.get("finished_at"),
                "validated_at": manifest.get("validated_at"),
                "exit_code": manifest.get("exit_code"),
            })
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            row["manifest_error"] = type(exc).__name__
            invalid_manifests += 1
        rows.append(row)

    valid_rows = [row for row in rows if row["manifest_status"] == "VALID"]
    latest_attempt = max(
        valid_rows,
        key=lambda row: (_history_time(row.get("started_at")), str(row["run_id"])),
        default=None,
    )
    completed_rows = [row for row in valid_rows if row["state"] in TERMINAL_GENERATION_STATES]
    latest_completed = max(
        completed_rows,
        key=lambda row: (_history_time(row.get("finished_at")), str(row["run_id"])),
        default=None,
    )
    validated_rows = [row for row in valid_rows if row["state"] == "VALIDATED"]
    latest_validated = max(
        validated_rows,
        key=lambda row: (_history_time(row.get("validated_at")), str(row["run_id"])),
        default=None,
    )
    role_ids = {
        "latest_attempt": str((latest_attempt or {}).get("run_id") or ""),
        "latest_completed": str((latest_completed or {}).get("run_id") or ""),
        "latest_validated": str((latest_validated or {}).get("run_id") or ""),
        "validated_current": current_run_id,
    }
    for role, run_id in role_ids.items():
        if not run_id:
            continue
        for row in rows:
            if row["run_id"] == run_id:
                row["roles"].append(role)

    ordered = sorted(
        rows,
        key=lambda row: (
            _history_time(row.get("started_at")),
            str(row.get("observed_manifest_mtime") or ""),
            str(row["run_id"]),
        ),
        reverse=True,
    )
    role_run_ids = {run_id for run_id in role_ids.values() if run_id}
    projected = [row for row in ordered if row["run_id"] in role_run_ids]
    projected.extend(
        row
        for row in ordered
        if row["run_id"] not in role_run_ids
        and row["manifest_status"] == "INVALID"
    )
    projected.extend(
        row
        for row in ordered
        if row["run_id"] not in role_run_ids
        and row["manifest_status"] != "INVALID"
    )
    projected = projected[:max_history_entries]
    projected.sort(
        key=lambda row: (
            _history_time(row.get("started_at")),
            str(row.get("observed_manifest_mtime") or ""),
            str(row["run_id"]),
        ),
        reverse=True,
    )
    return {
        "roles": {key: value or None for key, value in role_ids.items()},
        "current_reason": current_reason,
        "history": projected,
        "total_generation_dirs": len(candidates),
        "scanned_generation_dirs": len(selected),
        "omitted_from_scan": max(0, len(candidates) - len(selected)),
        "omitted_from_history": max(0, len(rows) - len(projected)),
        "invalid_manifests": invalid_manifests,
        "role_completeness": "COMPLETE" if len(candidates) <= len(selected) else "BOUNDED_SCAN",
    }


def resolve_external_target_artifact_dir(target_dir: Path) -> tuple[Path, str]:
    """Resolve validated current output, legacy output, or a fail-closed sentinel."""
    target_dir = Path(target_dir)
    generation, _pointer, reason = resolve_current_external_target_generation(target_dir)
    if generation is not None:
        return generation, reason
    if Path(native_filesystem_path(target_dir / "current.json")).is_file():
        return target_dir / "generations" / INVALID_CURRENT_SENTINEL, reason
    return target_dir, "legacy_unversioned"


def begin_external_target_generation(target_dir: Path, run_id: str, target_root: Path) -> Path:
    run_dir = _run_dir(target_dir, run_id)
    if Path(native_filesystem_path(run_dir)).exists():
        raise FileExistsError(f"External target generation already exists: {run_id}")
    _save_json_atomic(run_dir / "generation.json", {
        "meta": {"kind": "external_target_generation", "version": "1.0.0"},
        "run_id": run_id,
        "target_root": str(Path(target_root).resolve()),
        "state": "ACTIVE",
        "started_at": _utc_now(),
        "claim_boundary": "An attempt is not current analysis authority until validated and atomically promoted.",
    })
    return run_dir


def close_external_target_generation_without_promotion(
    target_dir: Path,
    run_id: str,
    *,
    exit_code: int,
    reason: str,
) -> dict[str, Any]:
    """Close a staged writer that is deliberately ineligible for current authority."""
    run_dir = _run_dir(target_dir, run_id)
    manifest_path = run_dir / "generation.json"
    manifest = _strict_json(manifest_path)
    if manifest.get("meta", {}).get("kind") != "external_target_generation":
        raise ValueError("External target generation manifest kind is invalid")
    if str(manifest.get("run_id") or "") != run_id or manifest.get("state") != "ACTIVE":
        raise ValueError("External target generation is not the exact active attempt")
    manifest.update({
        "state": "COMPLETED_UNPROMOTED" if int(exit_code) == 0 else "FAILED",
        "exit_code": int(exit_code),
        "finished_at": _utc_now(),
        "non_promotion_reason": str(reason or "not_current_eligible"),
    })
    _save_json_atomic(manifest_path, manifest)
    return manifest


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(native_filesystem_path(path)).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sqlite_identity(database: Path) -> dict[str, Any]:
    native_database = Path(native_filesystem_path(database))
    if not native_database.is_file():
        raise ValueError("External target SQLite database is missing")
    with closing(sqlite3.connect(native_database)) as conn:
        quick = conn.execute("PRAGMA quick_check;").fetchone()
        if not quick or str(quick[0]).lower() != "ok":
            raise ValueError("External target SQLite quick_check failed")
        row = conn.execute(
            "SELECT payload_sha, payload_bytes, storage_mode, generation_id, part_count, updated_at "
            "FROM state_payloads WHERE name = 'atlas';"
        ).fetchone()
    if row is None or not str(row[0] or ""):
        raise ValueError("External target SQLite lacks an authoritative Atlas payload identity")
    return {
        "path": ".raw/codemaps.db",
        "sha256": _sha256(database),
        "atlas_payload_sha256": str(row[0]),
        "atlas_payload_bytes": int(row[1] or 0),
        "atlas_storage_mode": str(row[2] or ""),
        "atlas_generation_id": str(row[3] or "") or None,
        "atlas_part_count": int(row[4] or 0),
        "atlas_updated_at": str(row[5] or ""),
    }


def finalize_external_target_generation(
    target_dir: Path,
    run_id: str,
    *,
    exit_code: int,
    require_audit: bool = True,
    require_preflight: bool = True,
    typescript_diagnostic=None,
    execution_scope_request=None,
    execution_scope_admission=None,
) -> dict[str, Any]:
    run_dir = _run_dir(target_dir, run_id)
    manifest_path = run_dir / "generation.json"
    if typescript_diagnostic is None:
        manifest = _strict_json(manifest_path)
    else:
        active_bytes = Path(native_filesystem_path(manifest_path)).read_bytes()
        manifest = json.loads(active_bytes)
        active_digest = hashlib.sha256(active_bytes).hexdigest()
    if not isinstance(manifest, dict) or manifest.get("meta", {}).get("kind") != "external_target_generation":
        raise ValueError("External target generation manifest kind is invalid")
    if str(manifest.get("run_id") or "") != run_id or manifest.get("state") != "ACTIVE":
        raise ValueError("External target generation is not the exact active attempt")
    if typescript_diagnostic is not None:
        from tools.core.typescript_diagnostic_receipt import diagnostic_for_promotion
        typescript_diagnostic = diagnostic_for_promotion(typescript_diagnostic, run_id, active_digest)
    manifest["exit_code"] = int(exit_code)
    manifest["finished_at"] = _utc_now()
    if int(exit_code) != 0:
        manifest["state"] = "FAILED"
        _save_json_atomic(manifest_path, manifest)
        return manifest

    raw_dir = run_dir / ".raw"
    required = [raw_dir / "pipeline_run_receipt.json"]
    if require_preflight:
        required.insert(0, raw_dir / "external_target_preflight.json")
    if require_audit:
        required.append(raw_dir / "audit_report.json")
    shadows: list[dict[str, str]] = []
    try:
        scope_shadow = None
        if execution_scope_request is not None or execution_scope_admission is not None:
            from tools.core.external_execution_scope import promotion_requirements
            # One held byte image binds the carrier, parsed receipt and recorded shadow.
            raw_shadow = Path(native_filesystem_path(raw_dir / "pipeline_run_receipt.json")).read_bytes()
            scope_shadow = (json.loads(raw_shadow), hashlib.sha256(raw_shadow).hexdigest())
            require_audit, require_preflight = promotion_requirements(
                execution_scope_request, execution_scope_admission, run_id=run_id,
                canonical_root=manifest["target_root"], shadow_sha256=scope_shadow[1])
            required = [raw_dir / "pipeline_run_receipt.json"]
            if require_preflight:
                required.insert(0, raw_dir / "external_target_preflight.json")
            if require_audit:
                required.append(raw_dir / "audit_report.json")
        for path in required:
            if not Path(native_filesystem_path(path)).is_file():
                raise ValueError(f"Required external target artifact is missing: {path.name}")
            held_scope = scope_shadow if path.name == "pipeline_run_receipt.json" else None
            payload = held_scope[0] if held_scope else _strict_json(path)
            if path.name == "external_target_preflight.json":
                preflight_target = str((payload.get("target") or {}).get("root") or "")
                preflight_output = str((payload.get("target") or {}).get("output_dir") or "")
                if not preflight_target or Path(preflight_target).resolve() != Path(manifest["target_root"]).resolve():
                    raise ValueError("Preflight target identity does not match this generation")
                if not preflight_output or Path(preflight_output).resolve() != run_dir.resolve():
                    raise ValueError("Preflight output identity does not match this generation")
            elif path.name == "pipeline_run_receipt.json":
                if payload.get("status") != "PASS" or payload.get("run_id") != run_id:
                    raise ValueError("Pipeline receipt is not a PASS for this exact generation")
            shadows.append({"path": f".raw/{path.name}", "sha256": held_scope[1] if held_scope else _sha256(path)})
        sqlite_identity = _sqlite_identity(raw_dir / "codemaps.db")
    except (OSError, ValueError, json.JSONDecodeError, sqlite3.Error) as exc:
        manifest["state"] = "VALIDATION_FAILED"
        manifest["validation_error"] = f"{type(exc).__name__}: {exc}"
        _save_json_atomic(manifest_path, manifest)
        return manifest

    # Only the trusted producer channel can supply this field. An existing manifest field is not evidence.
    manifest.pop("recorded_typescript_diagnostic", None)
    if typescript_diagnostic is not None and typescript_diagnostic["atlas_sha256"] == sqlite_identity["atlas_payload_sha256"]:
        manifest["recorded_typescript_diagnostic"] = typescript_diagnostic
    manifest.update({
        "state": "VALIDATED",
        "validated_at": _utc_now(),
        "preflight_status": "VALIDATED" if require_preflight else "SKIPPED_BY_OPERATOR",
        "sqlite": sqlite_identity,
        "validated_shadows": shadows,
    })
    _save_json_atomic(manifest_path, manifest)
    pointer = {
        "meta": {"kind": "external_target_current_generation", "version": "1.0.0"},
        "run_id": run_id,
        "generation_path": f"generations/{run_id}",
        "promoted_at": _utc_now(),
        "preflight_status": manifest["preflight_status"],
        "sqlite": sqlite_identity,
        "generation_manifest_sha256": _sha256(manifest_path),
    }
    _save_json_atomic(Path(target_dir) / "current.json", pointer)
    return manifest

def pin_atlas_carry_forward_source(target_dir: Path, target_root: Path, destination_run_id: str):
    """Pin only an existing closed source; input admission belongs to cache_manager."""
    source, pointer, reason = resolve_current_external_target_generation(target_dir, expected_target_root=target_root)
    if source is None or pointer.get("run_id") == destination_run_id:
        return None, {"reason": reason if source is None else "same_generation"}
    sqlite = pointer.get("sqlite", {})
    if not sqlite.get("sha256") or not sqlite.get("atlas_payload_sha256"):
        return None, {"reason": "source_primary_identity_unavailable"}
    return source, {"source_run_id": pointer["run_id"],
                    "source_manifest_sha256": pointer["generation_manifest_sha256"],
                    "source_sqlite_sha256": sqlite["sha256"],
                    "source_atlas_sha256": sqlite["atlas_payload_sha256"]}

def atlas_carry_source_matches(source: Path, binding: dict) -> bool:
    """A closed store is an anchor, never an executing-writer snapshot."""
    try:
        database = source / ".raw" / "codemaps.db"
        wal = Path(native_filesystem_path(str(database) + "-wal"))
        return (not wal.exists() or wal.stat().st_size == 0) and (
            _sha256(source / "generation.json") == binding["source_manifest_sha256"]
            and _sha256(database) == binding["source_sqlite_sha256"])
    except (OSError, KeyError):
        return False
