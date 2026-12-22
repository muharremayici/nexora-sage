"""Output routing for the common source guards. Source inputs always keep their native roots."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from tools.core.unmanaged_atomic_io import native_filesystem_path

_OPTION = "--source-validation-output="
_ID = re.compile(r"(?:source-readiness|candidate-preflight)-[a-f0-9]{32}")


def _directory(root: Path, identifier: str) -> Path:
    if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
        raise ValueError("invalid_preflight_output_id")
    directory = root / "output/reports/candidate-preflights" / identifier
    if not directory.is_dir() or directory.resolve() != directory:
        raise ValueError("unsafe_preflight_output_directory")
    return directory


def _check_path(path: Path) -> None:
    native = Path(native_filesystem_path(path))
    if (path.resolve() != path or native.is_symlink()
            or (native.exists() and (not native.is_file() or native.stat().st_nlink != 1
                                     or getattr(native.lstat(), "st_file_attributes", 0) & 0x400))):
        raise ValueError("unsafe_preflight_output_file")


def _raw_path(directory: Path, name: str) -> Path:
    if not re.fullmatch(r"[a-z0-9_]+_validation\.json", name):
        raise ValueError("invalid_preflight_output_name")
    raw = directory / ".raw"
    if (raw.resolve() != raw or raw.is_symlink()
            or (raw.exists() and (not raw.is_dir() or getattr(raw.lstat(), "st_file_attributes", 0) & 0x400))):
        raise ValueError("unsafe_preflight_primary_directory")
    for suffix in ("", "-shm", "-wal", "-journal"):
        _check_path(raw / ("codemaps.db" + suffix))
    path = raw / name
    _check_path(path)
    return path


def bind_preflight_outputs(plan: dict, *, root: Path, identifier: str) -> dict:
    """Bind the concrete queue before journaling without changing the registered proof plan."""
    directory = _directory(root, identifier)
    steps = []
    for step in plan["source_validators"]:
        # Additional development-only operations own separate ledger/readback contracts.
        if "registered_step" in step:
            steps.append(step)
            continue
        path = Path(step["raw_artifact"])
        if path.parent != root / "output/.raw":
            raise ValueError("invalid_preflight_output_origin")
        raw = _raw_path(directory, path.name)
        steps.append({**step, "raw_artifact": str(raw),
                      "command": [*step["command"], _OPTION + identifier]})
    return {**plan, "source_validators": steps}


def _destination(path: Path, *, primary: bool) -> Path | None:
    args = sys.argv[1:]
    if not any(arg.startswith(_OPTION.rstrip("=")) for arg in args):
        return None
    if len(args) != 1 or not args[0].startswith(_OPTION):
        raise ValueError("invalid_preflight_output_arguments")
    root = Path(__file__).resolve().parents[2]
    directory = _directory(root, args[0][len(_OPTION):])
    origin = root / ("output/.raw" if primary else "output/reports")
    script = root / "tools" / ("validate_" + path.stem.removesuffix("_validation") + ".py")
    if (path.parent != origin or path.suffix != (".json" if primary else ".md")
            or Path(sys.argv[0]).resolve() != script):
        raise ValueError("preflight_output_owner_mismatch")
    raw = _raw_path(directory, path.with_suffix(".json").name)
    if primary:
        return raw
    report = directory / path.name
    _check_path(report)
    return report


def save_validation_result(path: Path, data: dict) -> None:
    from tools.core.config import save_json_atomic

    destination = _destination(path, primary=True)
    if destination is None:
        return save_json_atomic(path, data)
    from tools.core.artifact_store import ArtifactStore
    from tools.core.json_io import load_raw_artifact_primary_with_identity

    store = ArtifactStore(raw_dir=destination.parent)
    if not store.use_sqlite or store.raw_path(destination.stem) != destination:
        raise ValueError("preflight_primary_store_unavailable")
    if load_raw_artifact_primary_with_identity(destination) is not None:
        raise ValueError("preflight_primary_already_recorded")
    store.save_raw(destination.stem, data)


def save_validation_report(path: Path, text: str) -> None:
    from tools.core.config import save_text_atomic

    destination = _destination(path, primary=False)
    save_text_atomic(destination if destination is not None else path, text)
