"""Validated external generation coordinates; no runtime configuration dependency."""
from __future__ import annotations
import hashlib,json,re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from tools.core.bounded_json_io import load_json_object_bounded_with_identity
from tools.core.json_syntax import loads_json_strict
from tools.core.unmanaged_atomic_io import native_filesystem_path

RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

def external_target_output_slug(target_root: str) -> str:
    """Return the stable, backward-compatible output identity for one target."""

    target_path = Path(target_root)
    stem = target_path.name or "external_target"
    safe = "".join(ch.lower() if ch.isalnum() else "_" for ch in stem).strip("_") or "external_target"
    digest = hashlib.sha256(str(target_path).encode("utf-8")).hexdigest()[:10]
    return f"{safe}_{digest}"

def _run_dir(target_dir: Path, run_id: str) -> Path:
    if not RUN_ID_RE.fullmatch(str(run_id or "")):
        raise ValueError("External target generation run_id is invalid")
    return Path(target_dir) / "generations" / run_id

def _strict_json(path: Path) -> dict[str, Any]:
    payload = json.loads(Path(native_filesystem_path(path)).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return payload

def resolve_current_external_target_generation(
    target_dir: Path,
    *, expected_target_root: Path | None = None,
) -> tuple[Path | None, dict[str, Any], str]:
    """Resolve only a validated, manifest-bound current generation."""
    target_dir = Path(target_dir)
    pointer_path = target_dir / "current.json"
    try:
        pointer = _strict_json(pointer_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return None, {}, f"current_pointer_unavailable:{type(exc).__name__}"
    generation, reason = _generation_coordinates(target_dir, pointer)
    if generation is None:
        return None, pointer, reason
    try:
        manifest_bytes = Path(native_filesystem_path(
            _generation_manifest_path(target_dir, generation))).read_bytes()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("generation.json must contain a JSON object")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return None, pointer, f"current_generation_unavailable:{type(exc).__name__}"
    return _validate_generation(generation, pointer, manifest,
        hashlib.sha256(manifest_bytes).hexdigest(), expected_target_root)


def _generation_coordinates(target_dir, pointer):
    pointer_meta = pointer.get("meta")
    if not isinstance(pointer_meta, dict) or pointer_meta.get("kind") != "external_target_current_generation":
        return None, "current_pointer_kind_invalid"

    run_id = str(pointer.get("run_id") or "")
    if not RUN_ID_RE.fullmatch(run_id):
        return None, "current_run_id_invalid"
    expected_relative = f"generations/{run_id}"
    if str(pointer.get("generation_path") or "").replace("\\", "/") != expected_relative:
        return None, "current_generation_path_mismatch"
    return _run_dir(target_dir, run_id), "generation_coordinates_valid"


def _generation_manifest_path(target_dir, generation):
    generation.resolve().relative_to((target_dir / "generations").resolve())
    return generation / "generation.json"


def _validate_generation(generation, pointer, manifest, manifest_sha256, expected_target_root):
    run_id = str(pointer.get("run_id") or "")
    manifest_meta = manifest.get("meta")
    if not isinstance(manifest_meta, dict) or manifest_meta.get("kind") != "external_target_generation":
        return None, pointer, "current_generation_kind_invalid"
    if manifest.get("state") != "VALIDATED" or str(manifest.get("run_id") or "") != run_id:
        return None, pointer, "current_generation_not_validated"
    expected_manifest_sha = str(pointer.get("generation_manifest_sha256") or "")
    if not expected_manifest_sha or manifest_sha256 != expected_manifest_sha:
        return None, pointer, "current_generation_manifest_identity_mismatch"
    if expected_target_root is not None:
        declared_root = manifest.get("target_root")
        if not isinstance(declared_root, str) or Path(declared_root) != expected_target_root:
            return None, pointer, "current_generation_target_mismatch"
    if pointer.get("sqlite") != manifest.get("sqlite"):
        return None, pointer, "current_sqlite_identity_mismatch"
    # An optional file observation is authoritative only inside the hash-verified manifest.
    pointer.pop("recorded_typescript_diagnostic", None)
    if "recorded_typescript_diagnostic" in manifest:
        pointer["recorded_typescript_diagnostic"] = manifest["recorded_typescript_diagnostic"]
    return generation, pointer, "validated_current"


@dataclass(frozen=True)
class BoundedGenerationMetadata:
    """Captured-generation coordinates, not latest-at-return or run authority.

    Pointer digest identifies the original bytes. pointer_json contains the
    effective metadata after the existing manifest-only observation projection.
    """
    generation: Path
    pointer_json: str
    pointer_sha256: str
    manifest_sha256: str
    pointer_bytes: int
    manifest_bytes: int

    @property
    def pointer(self):
        return loads_json_strict(self.pointer_json)

    @property
    def total_bytes(self):
        return self.pointer_bytes + self.manifest_bytes


def capture_current_external_target_generation(
    target_dir: Path, *, expected_target_root: Path,
    maximum_document_bytes: int, maximum_total_bytes: int,
) -> BoundedGenerationMetadata:
    """Opt-in bounded strict capture; failures never return a partial generation.

    Resolve one pointer only. A later replacement does not cause a retry. The
    caller owns explicit byte limits; existing default resolver calls are not
    redirected here. No actual target source, Atlas, report or command is read.
    """
    if (not isinstance(expected_target_root, Path)
            or not expected_target_root.is_absolute()):
        raise ValueError("bounded_generation_expected_target_required")
    target_dir = Path(target_dir)
    pointer = load_json_object_bounded_with_identity(target_dir / "current.json",
        maximum_bytes=maximum_document_bytes, remaining_bytes=maximum_total_bytes)
    generation, reason = _generation_coordinates(target_dir, pointer.data)
    if generation is None:
        raise ValueError(reason)
    remaining = maximum_total_bytes - pointer.byte_count
    if remaining < 1:
        raise ValueError("bounded_json_byte_budget_exceeded")
    manifest = load_json_object_bounded_with_identity(
        _generation_manifest_path(target_dir, generation),
        maximum_bytes=maximum_document_bytes,
        remaining_bytes=remaining)
    selected, effective, reason = _validate_generation(generation, pointer.data,
        manifest.data, manifest.content_sha256, expected_target_root)
    if selected is None:
        raise ValueError(reason)
    return BoundedGenerationMetadata(selected,
        json.dumps(effective, ensure_ascii=False, separators=(",", ":")),
        pointer.content_sha256, manifest.content_sha256,
        pointer.byte_count, manifest.byte_count)
