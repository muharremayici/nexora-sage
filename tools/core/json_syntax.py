"""Strict JSON syntax without configuration, telemetry or storage dependencies."""
from __future__ import annotations

import hashlib
import json
import io
import re
from typing import Any


class DuplicateJSONKeyError(ValueError):
    """Raised when JSON contains two members with the same object key."""


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKeyError(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def loads_json_strict(content: str) -> Any:
    """Parse JSON without allowing last-key-wins semantic ambiguity."""
    return json.loads(content, object_pairs_hook=_unique_object_pairs)


class JSONSelectionLimitError(ValueError):
    """Selected value or an identity token exceeded the caller-owned budget."""


class _JSONStreamPathSelector:
    """Validate a JSON stream while retaining selected exact object-member paths.

    Unselected strings are scanned in blocks, not collected. Duplicate keys on
    the selected lineage are ambiguous; the selected value uses the strict
    object decoder. No complete object or unselected array is materialized.
    """

    _string_special = re.compile(r'["\\\x00-\x1f]')
    _scalar_end = re.compile(r'[,\]} \t\r\n]')
    _number = re.compile(r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z')

    def __init__(self, stream, chunk_size: int, max_value_bytes: int):
        self.stream, self.chunk_size, self.limit = stream, chunk_size, max_value_bytes
        self.buffer, self.offset = "", 0
        self.capture = None
        self.capture_bytes = 0
        self.selected = None
        self.selections = {}
        self.retained_selected_bytes = 0

    def _peek(self):
        if self.offset == len(self.buffer):
            self.buffer = self.stream.read(self.chunk_size)
            self.offset = 0
        return self.buffer[self.offset:self.offset + 1]

    def _take(self, size):
        piece = self.buffer[self.offset:self.offset + size]
        self.offset += len(piece)
        if self.capture is not None:
            self.capture_bytes += len(piece.encode("utf-8"))
            if self.retained_selected_bytes + self.capture_bytes > self.limit:
                raise JSONSelectionLimitError("Selected JSON value exceeds the storage record budget.")
            self.capture.write(piece)
        return piece

    def _exact(self, size):
        if type(size) is int and size == 1:
            if not self._peek():
                raise ValueError("JSON ended inside a token.")
            return self._take(1)
        parts = []
        while size:
            if not self._peek():
                raise ValueError("JSON ended inside a token.")
            piece = self._take(min(size, len(self.buffer) - self.offset))
            parts.append(piece)
            size -= len(piece)
        return "".join(parts)

    def _space(self):
        while self._peek() and self._peek() in " \t\r\n":
            match = re.search(r'[^ \t\r\n]', self.buffer[self.offset:])
            self._take(match.start() if match else len(self.buffer) - self.offset)

    def _expect(self, token):
        if self._exact(len(token)) != token:
            raise ValueError("Invalid JSON punctuation or literal.")

    def _string(self, keep=False):
        parts, size = [], 0
        def accept(piece):
            nonlocal size
            if keep:
                size += len(piece.encode("utf-8"))
                if size > self.limit:
                    raise JSONSelectionLimitError("JSON identity token exceeds the storage record budget.")
                parts.append(piece)
        self._expect('"')
        accept('"')
        while True:
            if not self._peek():
                raise ValueError("JSON ended inside a string.")
            match = self._string_special.search(self.buffer, self.offset)
            accept(self._take((match.start() if match else len(self.buffer)) - self.offset))
            if match is None:
                continue
            marker = self._exact(1)
            accept(marker)
            if marker == '"':
                return json.loads("".join(parts)) if keep else None
            if marker != "\\":
                raise ValueError("Unescaped JSON control character.")
            escape = self._exact(1)
            accept(escape)
            if escape == "u":
                digits = self._exact(4)
                if any(char not in "0123456789abcdefABCDEF" for char in digits):
                    raise ValueError("Invalid JSON Unicode escape.")
                accept(digits)
            elif escape not in '"\\/bfnrt':
                raise ValueError("Invalid JSON string escape.")

    def _value(self, path):
        self._space()
        if path == () or type(path) is int:
            self.capture, self.capture_bytes = io.StringIO(), 0
            try:
                self._value(None)
                captured = self.capture.getvalue()
                if type(path) is int:
                    self.selections[path] = captured
                    self.retained_selected_bytes += self.capture_bytes
                else:
                    self.selected = captured
            finally:
                self.capture.close()
                self.capture = None
            return
        marker = self._peek()
        if marker == "{":
            self._take(1)
            self._space()
            if self._peek() == "}":
                self._take(1)
                return
            matched = set()
            while True:
                self._space()
                key = self._string(keep=bool(path))
                self._space()
                self._expect(":")
                selected = bool(path) and (key in path if isinstance(path, dict) else key == path[0])
                if selected and key in matched:
                    raise DuplicateJSONKeyError("Duplicate member on the selected JSON path.")
                if selected:
                    matched.add(key)
                child = (path[key] if isinstance(path, dict) else path[1:]) if selected else None
                self._value(child)
                self._space()
                separator = self._exact(1)
                if separator == "}":
                    return
                if separator != ",":
                    raise ValueError("Invalid JSON object separator.")
        elif marker == "[":
            self._take(1)
            self._space()
            if self._peek() == "]":
                self._take(1)
                return
            while True:
                self._value(None)
                self._space()
                separator = self._exact(1)
                if separator == "]":
                    return
                if separator != ",":
                    raise ValueError("Invalid JSON array separator.")
        elif marker == '"':
            self._string()
        elif marker in ("t", "f", "n"):
            self._expect({"t": "true", "f": "false", "n": "null"}[marker])
        elif marker and marker in "-0123456789":
            parts, size = [], 0
            while self._peek():
                match = self._scalar_end.search(self.buffer, self.offset)
                piece = self._take((match.start() if match else len(self.buffer)) - self.offset)
                size += len(piece)
                if size > self.limit:
                    raise JSONSelectionLimitError("JSON numeric token exceeds the storage record budget.")
                parts.append(piece)
                if match:
                    break
            if not self._number.fullmatch("".join(parts)):
                raise ValueError("Invalid JSON number.")
        else:
            raise ValueError("Invalid JSON value.")


def select_json_object_path(stream, path: tuple[str, ...], *, chunk_size: int, max_value_bytes: int) -> Any:
    """Return one member value after validating the entire stream, or None.

    The caller owns chunk/record budgets and stream identity. A matching value
    is never returned early: invalid tails and duplicate selected members fail.
    Unselected duplicate keys are not assessed by this path-specific reader.
    """
    if not path or any(not isinstance(key, str) for key in path):
        raise ValueError("An exact non-empty JSON object-member path is required.")
    if chunk_size < 1 or max_value_bytes < 1:
        raise ValueError("JSON selection budgets must be positive.")
    selector = _JSONStreamPathSelector(stream, chunk_size, max_value_bytes)
    selector._value(path)
    selector._space()
    if selector._peek():
        raise ValueError("Trailing data after the JSON document.")
    return loads_json_strict(selector.selected) if selector.selected is not None else None


def select_json_object_paths(stream, paths: tuple[tuple[str, ...], ...], *,
                             chunk_size: int, max_value_bytes: int) -> tuple[dict, int]:
    """Select a finite nonoverlapping roster with one parser and aggregate cap.

    Returns found values keyed by exact paths and their raw selected UTF-8 byte
    total. Missing paths are absent, distinct from a selected JSON null. The
    byte cap bounds selection, not complete caller handoff or physical heap.
    """
    if (type(paths) is not tuple or not paths or any(type(p) is not tuple or not p
            or any(type(key) is not str for key in p) for p in paths)):
        raise ValueError('Exact non-empty JSON object-member paths are required.')
    if type(chunk_size) is not int or chunk_size < 1 or type(max_value_bytes) is not int or max_value_bytes < 1:
        raise ValueError('JSON selection budgets must be positive integers.')
    if len(json.dumps(paths, ensure_ascii=False).encode('utf-8')) > max_value_bytes:
        raise JSONSelectionLimitError('JSON selection roster exceeds the storage record budget.')
    trie = {}
    for index, path in enumerate(paths):
        branch = trie
        for offset, key in enumerate(path):
            if key in branch and (type(branch[key]) is int or offset == len(path) - 1):
                raise ValueError('Duplicate or overlapping JSON selection paths.')
            if offset == len(path) - 1:
                branch[key] = index
            else:
                branch = branch.setdefault(key, {})
    selector = _JSONStreamPathSelector(stream, chunk_size, max_value_bytes)
    selector._value(trie)
    selector._space()
    if selector._peek():
        raise ValueError('Trailing data after the JSON document.')
    return {paths[i]: loads_json_strict(value) for i, value in selector.selections.items()}, selector.retained_selected_bytes


class _HashingBinaryReader(io.RawIOBase):
    """Hash only bytes delivered to the decoder; do not own the source handle."""

    def __init__(self, source, digest):
        super().__init__()
        self.source, self.digest = source, digest

    def readable(self):
        return True

    def readinto(self, buffer):
        count = self.source.readinto(buffer)
        if count:
            self.digest.update(memoryview(buffer)[:count])
        return count


def select_json_object_path_with_sha256(stream, path: tuple[str, ...], *,
                                       chunk_size: int, max_value_bytes: int) -> tuple[Any, str]:
    """Select bounded metadata and hash the same complete raw UTF-8 JSON read.

    Identity includes any BOM and original newline bytes. Validation reaches
    EOF before returning either a selection or its digest; failures return
    neither. The caller owns the binary stream and its current read position.
    This bounds retained selection memory, not total I/O or file immutability.
    """
    if not path or any(not isinstance(key, str) for key in path):
        raise ValueError("An exact non-empty JSON object-member path is required.")
    if chunk_size < 1 or max_value_bytes < 1:
        raise ValueError("JSON selection budgets must be positive.")
    digest = hashlib.sha256()
    reader = _HashingBinaryReader(stream, digest)
    with io.TextIOWrapper(io.BufferedReader(reader, buffer_size=chunk_size), encoding="utf-8-sig", newline="") as text:
        value = select_json_object_path(text, path, chunk_size=chunk_size, max_value_bytes=max_value_bytes)
    return value, digest.hexdigest()


def select_json_object_paths_with_sha256(stream, paths: tuple[tuple[str, ...], ...], *,
                                        chunk_size: int, max_value_bytes: int) -> tuple[dict, str, int]:
    """Retain roster projections and the digest of that one complete raw read."""
    if type(chunk_size) is not int or chunk_size < 1:
        raise ValueError('JSON selection chunk budget must be a positive integer.')
    digest = hashlib.sha256()
    reader = _HashingBinaryReader(stream, digest)
    with io.TextIOWrapper(io.BufferedReader(reader, buffer_size=chunk_size), encoding='utf-8-sig', newline='') as text:
        values, selected_bytes = select_json_object_paths(text, paths,
            chunk_size=chunk_size, max_value_bytes=max_value_bytes)
    return values, digest.hexdigest(), selected_bytes
