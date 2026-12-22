"""Shared exact-text coordinates and LOC normalization; no storage or engine I/O."""
from bisect import bisect_left
import copy
import hashlib
import re
from typing import Dict

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION, loc_measurement_record_valid


def _utf16_offset_to_utf8_byte_offset(content: str, offset: int) -> int:
    """Translate a JavaScript/TypeScript parser offset into the byte contract."""

    if offset < 0:
        raise ValueError(f"negative UTF-16 offset: {offset}")
    utf16_units = 0
    utf8_bytes = 0
    for char in content:
        if utf16_units == offset:
            return utf8_bytes
        char_units = 2 if ord(char) > 0xFFFF else 1
        if utf16_units + char_units > offset:
            raise ValueError(f"UTF-16 offset splits a surrogate pair: {offset}")
        utf16_units += char_units
        utf8_bytes += len(char.encode("utf-8"))
    if utf16_units == offset:
        return utf8_bytes
    raise ValueError(
        f"UTF-16 offset exceeds source length: offset={offset}, units={utf16_units}"
    )


def _utf16_offsets_to_utf8_byte_offsets(content: str, offsets) -> Dict[int, int]:
    """Resolve many compiler offsets with one bounded pass over source content."""

    requested_set = set()
    for offset in offsets:
        try:
            normalized_offset = int(offset)
        except (TypeError, ValueError):
            continue
        if normalized_offset >= 0:
            requested_set.add(normalized_offset)
    requested = sorted(requested_set)
    if not requested:
        return {}
    if content.isascii():
        return {offset: offset for offset in requested if offset <= len(content)}

    resolved: Dict[int, int] = {}
    requested_index = 0
    utf16_units = 0
    utf8_bytes = 0
    for char in content:
        while requested_index < len(requested) and requested[requested_index] == utf16_units:
            resolved[requested[requested_index]] = utf8_bytes
            requested_index += 1

        char_units = 2 if ord(char) > 0xFFFF else 1
        next_utf16_units = utf16_units + char_units
        while (
            requested_index < len(requested)
            and utf16_units < requested[requested_index] < next_utf16_units
        ):
            # Keep invalid surrogate-splitting offsets unresolved so the canonical
            # single-offset validator raises its existing precise error on use.
            requested_index += 1
        utf16_units = next_utf16_units
        utf8_bytes += len(char.encode("utf-8"))

    while requested_index < len(requested) and requested[requested_index] == utf16_units:
        resolved[requested[requested_index]] = utf8_bytes
        requested_index += 1
    return resolved


SAME_FILE_DIRECT_CALL_COORDINATE_VERSION = "v1-same-file-direct-call-canonical-target"
_DIRECT_CALL_FIELDS = {"status", "calls", "omitted", "limitations", "binding_scope", "runtime_execution"}
_DIRECT_CALL_COORDINATE_FIELDS = {"version", "offset_unit", "source_hash", "ast_contract_version"}


def _same_file_direct_call_shape_valid(evidence):
    if not isinstance(evidence, dict):
        return False
    status = evidence.get("status")
    calls, omitted = evidence.get("calls"), evidence.get("omitted")
    if (not isinstance(status, str) or status not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or evidence.get("binding_scope") != "single_file_lexical_direct_callable"
            or evidence.get("runtime_execution") != "not_established"
            or not isinstance(calls, list) or len(calls) > 64
            or type(omitted) is not int or omitted < 0
            or not isinstance(evidence.get("limitations"), list)
            or any(not isinstance(item, str) for item in evidence["limitations"])):
        return False
    if status == "observed":
        return omitted == 0
    if status == "incomplete_scan":
        return omitted > 0
    return not calls and omitted == 0


def same_file_direct_call_row_valid(row, *, file_size=None, line_count=None):
    """Validate one bounded coordinate row without reading source or guessing units."""
    if (not isinstance(row, dict)
            or set(row) != {"target_symbol", "target_start", "line", "end_line"}
            or not isinstance(row["target_symbol"], str) or not row["target_symbol"]
            or any(type(row[key]) is not int for key in ("target_start", "line", "end_line"))
            or row["target_start"] < 0 or not 1 <= row["line"] <= row["end_line"]):
        return False
    if file_size is not None and (type(file_size) is not int or not 0 <= row["target_start"] < file_size):
        return False
    return line_count is None or (type(line_count) is int and row["end_line"] <= line_count)


def same_file_direct_call_header_current(evidence, *, source_hash):
    """A stored integer becomes usable only with its canonical captured-source header."""
    if (not _same_file_direct_call_shape_valid(evidence)
            or set(evidence) - (_DIRECT_CALL_FIELDS | _DIRECT_CALL_COORDINATE_FIELDS | {"reason"})
            or not isinstance(source_hash, str) or re.fullmatch(r"[0-9a-f]{64}", source_hash) is None
            or evidence.get("version") != SAME_FILE_DIRECT_CALL_COORDINATE_VERSION
            or evidence.get("offset_unit") != "utf8_bytes"
            or evidence.get("source_hash") != source_hash
            or evidence.get("ast_contract_version") != AST_CONTRACT_VERSION):
        return False
    return ("reason" not in evidence or (evidence["status"] == "unavailable"
            and evidence["reason"] == "same_file_direct_call_coordinate_unavailable"))


def same_file_direct_call_evidence_current(evidence, *, source_hash, file_size=None, line_count=None):
    """Shared cache admission; completed unavailable evaluations are not endless retries."""
    return (same_file_direct_call_header_current(evidence, source_hash=source_hash)
            and all(same_file_direct_call_row_valid(row, file_size=file_size, line_count=line_count)
                    for row in evidence["calls"]))


def normalize_same_file_direct_calls(evidence, content, *, compiler_offsets, offset_map=None, context=None):
    """Transport only fresh native compiler facts through the existing coordinate map."""
    identity, size = context if context is not None else (
        hashlib.sha256(content.encode("utf-8")).hexdigest(), len(content.encode("utf-8")))
    header = {"version": SAME_FILE_DIRECT_CALL_COORDINATE_VERSION, "offset_unit": "utf8_bytes",
              "source_hash": identity, "ast_contract_version": AST_CONTRACT_VERSION}
    unavailable = {"status": "unavailable", "calls": [], "omitted": 0,
                   "limitations": ["source_coordinate_validation_failed"],
                   "binding_scope": "single_file_lexical_direct_callable",
                   "runtime_execution": "not_established",
                   "reason": "same_file_direct_call_coordinate_unavailable", **header}
    # A current stored lane is not raw parser input, even when ASCII integers coincide.
    if (not compiler_offsets or not _same_file_direct_call_shape_valid(evidence)
            or set(evidence) != _DIRECT_CALL_FIELDS
            or any(not same_file_direct_call_row_valid(row) for row in evidence["calls"])):
        return unavailable
    offsets = [row["target_start"] for row in evidence["calls"]]
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return unavailable
    normalized = copy.deepcopy(evidence)
    for row in normalized["calls"]:
        row["target_start"] = offset_map[row["target_start"]]
    normalized.update(header)
    if not same_file_direct_call_evidence_current(normalized, source_hash=identity, file_size=size):
        return unavailable
    return normalized


def _normalize_loc_measurement_evidence(raw_symbol, content, offset_map=None, context=None, atlas_source_hash=None):
    """Validate actual parsed text and reuse the existing file-level coordinate map."""
    invalid = {"status": "unavailable", "reason": "loc_measurement_source_or_shape_invalid"}
    record = raw_symbol.get("loc_measurement_evidence")
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    if (not isinstance(record, dict) or record.get("source_hash") != identity
            or not loc_measurement_record_valid(record, raw_symbol, offset_unit="utf16_code_units", valid_span=valid_span)):
        return invalid
    offsets = [span[key] for span in record["spans"].values() for key in ("start", "end")]
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return invalid
    normalized = copy.deepcopy(record)
    for span in normalized["spans"].values():
        span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    normalized.update(offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION,
        atlas_source_hash=atlas_source_hash or hashlib.md5(content.encode("utf-8")).hexdigest())
    return normalized


def _native_utf16_span_validator(content: str):
    """Validate parser spans before the existing batch byte-offset conversion."""
    encoded = content.encode("utf-16-le")
    length = len(encoded) // 2
    # ECMAScript line terminators; CRLF contributes one completed break.
    breaks = [index for index in range(length)
              if encoded[index * 2:index * 2 + 2] in {b"\n\x00", b"\r\x00", b"\x28\x20", b"\x29\x20"}
              and not (encoded[index * 2:index * 2 + 4] == b"\r\x00\n\x00")]

    def valid_span(span, expected_text=None, quoted=False):
        if (not isinstance(span, dict) or set(span) != {"start", "end", "line", "end_line"}
                or any(type(value) is not int for value in span.values())
                or not 0 <= span["start"] < span["end"] <= length):
            return False
        for offset in (span["start"], span["end"]):
            if offset < length and 0xDC00 <= int.from_bytes(encoded[offset * 2:offset * 2 + 2], "little") <= 0xDFFF:
                return False
        if (span["line"] != bisect_left(breaks, span["start"]) + 1
                or span["end_line"] != bisect_left(breaks, span["end"] - 1) + 1):
            return False
        if expected_text is not None:
            token = encoded[span["start"] * 2:span["end"] * 2].decode("utf-16-le")
            if quoted:
                # Finite literal path grammar: no JS escape interpretation here.
                if len(token) < 2 or token[0] not in {"'", '"'} or token[-1] != token[0] or "\\" in token:
                    return False
                token = token[1:-1]
            if token != expected_text:
                return False
        return True

    def trivia_between(start, end, expected):
        if type(start) is not int or type(end) is not int or not 0 <= start <= end <= length:
            return False
        fragment = encoded[start * 2:end * 2].decode("utf-16-le")
        return re.sub(r"/\*.*?\*/|//[^\r\n\u2028\u2029]*|[\s\ufeff]+", "", fragment, flags=re.S) == expected

    valid_span.trivia_between = trivia_between
    return valid_span


def native_loc_measurement_contexts(symbols, content):
    """Validate one actual buffer once, without importing an Atlas producer."""
    if not isinstance(content, str) or not any(isinstance(s, dict) and "loc_measurement_evidence" in s for s in symbols):
        return [None] * len(symbols)
    context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    file_hash = hashlib.md5(content.encode("utf-8")).hexdigest()
    offsets = []
    for symbol in symbols:
        if not isinstance(symbol, dict): continue
        offsets.extend(symbol[key] for key in ("start", "end") if type(symbol.get(key)) is int)
        record = symbol.get("loc_measurement_evidence")
        spans = record.get("spans") if isinstance(record, dict) else None
        if isinstance(spans, dict) and set(spans) == {"declaration", "callable"}:
            for span in spans.values():
                if isinstance(span, dict):
                    offsets.extend(span[key] for key in ("start", "end") if type(span.get(key)) is int)
    offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    contexts = []
    for symbol in symbols:
        if (not isinstance(symbol, dict) or type(symbol.get("start")) is not int or type(symbol.get("end")) is not int
                or symbol["start"] not in offset_map or symbol["end"] not in offset_map):
            contexts.append(None)
            continue
        normalized = {"start": offset_map[symbol["start"]], "end": offset_map[symbol["end"]],
            "line": symbol.get("line"), "end_line": symbol.get("endLine", symbol.get("end_line")),
            "parser_kind": symbol.get("parserKind", symbol.get("parser_kind")),
            "parser_version": symbol.get("parserVersion", symbol.get("parser_version")),
            "loc_measurement_evidence": _normalize_loc_measurement_evidence(symbol, content, offset_map, context, file_hash)}
        contexts.append({"symbol": normalized, "source_hash": file_hash})
    return contexts


def _utf8_span_validator(content: str, spans):
    """Validate stored byte spans with the same native line/token rules.

    Translate only requested boundaries in one source pass, not a full per-byte
    index or a per-record source scan. Invalid UTF-8 boundaries remain unresolved.
    """
    requested = {value for span in spans if isinstance(span, dict)
                 for key in ("start", "end") if type(value := span.get(key)) is int and value >= 0}
    offsets, byte_offset, native_offset = {}, 0, 0
    for char in content:
        if byte_offset in requested:
            offsets[byte_offset] = native_offset
        byte_offset += len(char.encode("utf-8"))
        native_offset += 2 if ord(char) > 0xFFFF else 1
    if byte_offset in requested:
        offsets[byte_offset] = native_offset
    native = _native_utf16_span_validator(content)

    def valid_span(span, expected_text=None, quoted=False):
        if (not isinstance(span, dict) or type(span.get("start")) is not int or type(span.get("end")) is not int
                or span["start"] not in offsets or span["end"] not in offsets):
            return False
        return native({**span, "start": offsets[span["start"]], "end": offsets[span["end"]]}, expected_text, quoted)

    def trivia_between(start, end, expected):
        return (type(start) is int and type(end) is int and start in offsets and end in offsets
                and native.trivia_between(offsets[start], offsets[end], expected))

    valid_span.trivia_between = trivia_between
    return valid_span
