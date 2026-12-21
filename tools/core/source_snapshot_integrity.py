"""Exact-text identity shared by snapshot producers and consumers."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from tools.core.strict_contract_cache import load_json_object_strict_cached


POLICY_PATH = Path(__file__).resolve().parents[2] / "config/source_snapshot_store_policy.json"


def snapshot_hash_algorithms() -> dict[str, str]:
    policy = load_json_object_strict_cached(POLICY_PATH, label="source snapshot identity")
    identity = policy.get("content_identity")
    algorithms = identity.get("digest_algorithms") if isinstance(identity, dict) else None
    if not isinstance(algorithms, dict) or not algorithms:
        raise ValueError("Missing source snapshot digest algorithms")
    for width, algorithm in algorithms.items():
        if not isinstance(algorithm, str) or str(hashlib.new(algorithm).digest_size * 2) != width:
            raise ValueError("Invalid source snapshot digest algorithm")
    return algorithms


def source_text_hash(content: str, reference: str, *, algorithms: dict[str, str] | None = None) -> str | None:
    """Preserve BOM/CRLF; unknown identities never fall back to timestamps."""
    if not isinstance(content, str) or not isinstance(reference, str) or not reference:
        return None
    if any(char not in "0123456789abcdef" for char in reference):
        return None
    allowed = snapshot_hash_algorithms() if algorithms is None else algorithms
    algorithm = allowed.get(str(len(reference)))
    if not algorithm:
        return None
    return hashlib.new(algorithm, content.encode("utf-8")).hexdigest()


def snapshot_content_status(content: str, content_hash: str, atlas_hash: str, *,
                            status: str = "ok", algorithms: dict[str, str] | None = None) -> str:
    if status != "ok":
        return status
    actual = source_text_hash(content, atlas_hash, algorithms=algorithms)
    if actual is None:
        return "identity_unavailable"
    if content_hash != atlas_hash:
        return "atlas_mismatch"
    return "ok" if actual == content_hash else "content_mismatch"


@dataclass(frozen=True, slots=True)
class _FirstReadText:
    """Lives only with the ordinary producer entry; never serialize this object."""
    text: str = field(repr=False)
    sha256: str
    md5: str
    utf8_bytes: int


def prepare_atlas_text_read(buffer_bytes: int) -> int | dict:
    """Resolve the observation contract once, before opening project sources."""
    # A character slice and its UTF-8 encoding can each need four bytes per scalar.
    if type(buffer_bytes) is not int or buffer_bytes < 8:
        return {"status": "unavailable", "reason": "buffer_unavailable"}
    try:
        policy = load_json_object_strict_cached(POLICY_PATH, label="source snapshot identity")
        identity = policy.get("content_identity")
        if (isinstance(identity, dict)
                and identity.get("ordinary_first_read") == "atlas_source_text_v1"
                and identity.get("digest_algorithms") == {"32": "md5", "64": "sha256"}):
            return buffer_bytes // 8
    except (OSError, ValueError):
        return {"status": "unavailable", "reason": "policy_unavailable"}
    return {"status": "unavailable", "reason": "policy_unavailable"}


def observe_atlas_text(text: str, chunk_chars: int | dict | None) -> _FirstReadText | dict:
    if type(chunk_chars) is not int or chunk_chars < 1:
        reason = "policy_unavailable"
        if isinstance(chunk_chars, dict) and chunk_chars.get("reason") == "buffer_unavailable":
            reason = "buffer_unavailable"
        return {"status": "unavailable", "reason": reason}
    try:
        sha = hashlib.sha256()
        legacy = hashlib.md5(usedforsecurity=False)
        byte_count = 0
        for start in range(0, len(text), chunk_chars):
            chunk = text[start:start + chunk_chars].encode("utf-8")
            sha.update(chunk)
            legacy.update(chunk)
            byte_count += len(chunk)
            del chunk
        return _FirstReadText(text, sha.hexdigest(), legacy.hexdigest(), byte_count)
    except (ValueError, MemoryError, OverflowError):
        return {"status": "unavailable", "reason": "digest_unavailable"}



_TEXT_ROLE = {"version": "v1", "role": "atlas_source_text", "raw_disk_identity": "not_observed"}
_OBSERVED_TEXT_FIELDS = {**_TEXT_ROLE, "status": "observed", "algorithm": "sha256",
                         "decoder": "utf8_ignore", "newlines": "preserved"}


def atlas_text_identity_metadata(entry: dict, atlas_hash: str) -> dict:
    """Project only the observation of this exact held string into the file row."""
    captured = entry.get("_first_read_text")
    reason = "observation_unavailable"
    if "_private_owned_source" in entry:
        reason = "private_source"
    elif isinstance(captured, _FirstReadText):
        if entry.get("content") is not captured.text:
            reason = "held_text_changed"
        elif atlas_hash not in (captured.sha256, captured.md5):
            reason = "atlas_hash_mismatch"
        else:
            return {**_OBSERVED_TEXT_FIELDS, "utf8_bytes": captured.utf8_bytes, "sha256": captured.sha256}
    elif isinstance(captured, dict) and captured.get("status") == "unavailable":
        if captured.get("reason") in ("policy_unavailable", "buffer_unavailable", "digest_unavailable"):
            reason = captured["reason"]
    return {**_TEXT_ROLE, "status": "unavailable", "reason": reason}


def stored_atlas_text_identity(row: dict) -> dict:
    """Validate the closed observed role without reading the file or rehashing text."""
    role = row.get("source_text_identity")
    if role is None or (isinstance(role, dict) and role.get("status") == "unavailable"):
        return {"status": "unavailable", "reason": "first_read_unavailable"}
    if type(role) is not dict or set(role) != _OBSERVED_TEXT_FIELDS.keys() | {"sha256", "utf8_bytes"}:
        return {"status": "unavailable", "reason": "first_read_invalid"}
    if any(role[key] != value for key, value in _OBSERVED_TEXT_FIELDS.items()):
        return {"status": "unavailable", "reason": "first_read_invalid"}
    digest, size = role["sha256"], role["utf8_bytes"]
    if (type(size) is not int or size < 0 or not _lower_hex_digest(digest, 64)
            or (size == 0) != (digest == hashlib.sha256(b"").hexdigest())):
        return {"status": "unavailable", "reason": "first_read_invalid"}
    legacy = row.get("hash")
    if legacy != digest:
        if not _lower_hex_digest(legacy, 32):
            return {"status": "unavailable", "reason": "atlas_hash_mismatch"}
        if (size == 0) != (legacy == hashlib.md5(b"", usedforsecurity=False).hexdigest()):
            return {"status": "unavailable", "reason": "atlas_hash_mismatch"}
    return dict(role)


@dataclass(frozen=True, slots=True)
class _FirstReadRaw:
    """Transient raw/text relation; never serialize the capsule or its path/token."""
    text_capture: _FirstReadText = field(repr=False)
    source_path: object = field(repr=False)
    token: object = field(repr=False)
    raw_bytes: int
    sha256: str


@dataclass(slots=True)
class _RawSourceRead:
    """Pure incremental observation; the existing Atlas owner performs all I/O."""
    hasher: object = field(repr=False)
    raw_bytes: int = 0
    failed: bool = False

    def update(self, chunk: bytes) -> None:
        if not self.failed:
            try:
                self.hasher.update(chunk)
                self.raw_bytes += len(chunk)
            except (ValueError, MemoryError, OverflowError):
                self.failed = True
                self.hasher = None

    def bind(self, entry: dict, text_capture: _FirstReadText | dict, token: object) -> _FirstReadRaw | dict:
        if self.failed:
            return {"status": "unavailable", "reason": "digest_unavailable"}
        if not isinstance(text_capture, _FirstReadText):
            return {"status": "unavailable", "reason": "text_observation_unavailable"}
        try:
            return _FirstReadRaw(text_capture, entry["full_path"], token, self.raw_bytes, self.hasher.hexdigest())
        except (ValueError, MemoryError, OverflowError):
            return {"status": "unavailable", "reason": "digest_unavailable"}


def prepare_atlas_raw_read(chunk_bytes: int | dict | None) -> _RawSourceRead | dict:
    """Observe raw bytes only under the separate policy, with an existing buffer."""
    if type(chunk_bytes) is not int or chunk_bytes < 1:
        return {"status": "unavailable", "reason": "buffer_unavailable"}
    try:
        policy = load_json_object_strict_cached(POLICY_PATH, label="source snapshot identity")
        identity = policy.get("content_identity")
        if not isinstance(identity, dict) or identity.get("ordinary_raw_first_read") != "atlas_source_raw_v1":
            return {"status": "unavailable", "reason": "policy_unavailable"}
    except (OSError, ValueError, MemoryError, OverflowError):
        return {"status": "unavailable", "reason": "policy_unavailable"}
    try:
        return _RawSourceRead(hashlib.sha256())
    except (ValueError, MemoryError, OverflowError):
        return {"status": "unavailable", "reason": "digest_unavailable"}


_RAW_ROLE = {"version": "v1", "role": "atlas_source_raw"}
_RAW_UNAVAILABLE_REASONS = (
    "buffer_unavailable", "policy_unavailable", "digest_unavailable", "text_observation_unavailable",
)


def atlas_raw_identity_metadata(entry: dict, atlas_hash: str) -> dict:
    """Project same-acquisition raw bytes, never stat or re-encoded text bytes."""
    captured = entry.get("_first_read_raw")
    reason = "observation_unavailable"
    if "_private_owned_source" in entry:
        reason = "private_source"
    elif isinstance(captured, _FirstReadRaw):
        text = captured.text_capture
        if (entry.get("_first_read_token") is not captured.token
                or entry.get("_first_read_text") is not text
                or entry.get("full_path") != captured.source_path):
            reason = "capture_relation_mismatch"
        elif entry.get("content") is not text.text:
            reason = "held_text_changed"
        elif atlas_hash not in (text.sha256, text.md5):
            reason = "atlas_hash_mismatch"
        else:
            return {**_RAW_ROLE, "status": "observed", "algorithm": "sha256",
                    "acquisition": "same_forward_read", "text_relation": "same_entry_decoded_text",
                    "raw_bytes": captured.raw_bytes, "sha256": captured.sha256,
                    "source_text_sha256": text.sha256}
    elif isinstance(captured, dict) and captured.get("status") == "unavailable":
        if captured.get("reason") in _RAW_UNAVAILABLE_REASONS:
            reason = captured["reason"]
    return {**_RAW_ROLE, "status": "unavailable", "reason": reason}


def stored_atlas_raw_identity(row: dict) -> dict:
    """Closed raw role related to the stored first-read text; no live fallback."""
    unavailable = {"status": "unavailable", "reason": "raw_first_read_unavailable"}
    if type(row) is not dict:
        return unavailable
    role = row.get("source_raw_identity")
    required = {"version", "role", "status", "algorithm", "acquisition", "text_relation",
                "raw_bytes", "sha256", "source_text_sha256"}
    if type(role) is not dict or set(role) != required:
        return unavailable
    expected = {**_RAW_ROLE, "status": "observed", "algorithm": "sha256",
                "acquisition": "same_forward_read", "text_relation": "same_entry_decoded_text"}
    text = stored_atlas_text_identity(row)
    size, digest = role.get("raw_bytes"), role.get("sha256")
    if (any(role[k] != value for k, value in expected.items())
            or text.get("status") != "observed" or role["source_text_sha256"] != text["sha256"]
            or type(size) is not int or not 0 <= size <= 2**53 - 1
            or size < text["utf8_bytes"] or not _lower_hex_digest(digest, 64)
            or (size == 0) != (digest == hashlib.sha256(b"").hexdigest())):
        return unavailable
    return dict(role)


def _lower_hex_digest(value: object, width: int) -> bool:
    return type(value) is str and len(value) == width and all(c in "0123456789abcdef" for c in value)
