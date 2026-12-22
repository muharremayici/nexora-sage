"""Dependency-light ordinary JSON reads; no managed-artifact dispatch or runtime config."""
from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.core.json_syntax import loads_json_strict
from tools.core.unmanaged_atomic_io import native_filesystem_path


def load_unmanaged_json_strict(path: str | Path) -> Any:
    """Preserve the uncached ordinary-file branch; this reader is not size-bounded."""
    return loads_json_strict(Path(native_filesystem_path(path)).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class BoundedJSONObjectRead:
    """One owned capture; the digest describes input bytes, not later data edits."""
    data: dict[str, Any]
    content_sha256: str
    byte_count: int


def load_json_object_bounded_with_identity(
    path: str | Path, *, maximum_bytes: int, remaining_bytes: int,
) -> BoundedJSONObjectRead:
    """Capture ordinary-file bytes once, without proxy, repair or shared cache.

    Limits come from the trusted caller, not from metadata being read. At most
    the effective ceiling plus one overflow-detection byte is delivered. This
    is not a wall-clock, heap, filesystem-adversary or storage-origin proof.
    """
    if any(type(value) is not int or value < 1
           for value in (maximum_bytes, remaining_bytes)):
        raise ValueError("bounded_json_limits_invalid")
    limit = min(maximum_bytes, remaining_bytes)
    if limit >= sys.maxsize:
        raise ValueError("bounded_json_limit_not_representable")
    source = Path(native_filesystem_path(path))
    if not source.is_file():
        raise FileNotFoundError("bounded_json_file_unavailable")
    with source.open("rb") as stream:
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ValueError("bounded_json_byte_budget_exceeded")
    payload = loads_json_strict(content.decode("utf-8-sig"))
    if not isinstance(payload, dict):
        raise ValueError("bounded_json_object_required")
    return BoundedJSONObjectRead(payload, hashlib.sha256(content).hexdigest(), len(content))
