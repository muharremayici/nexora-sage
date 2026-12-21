"""Same-capture exact same-file calls; shared pure guard and transport."""
from copy import deepcopy
import hashlib
import re

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.source_coordinates import (
    _same_file_direct_call_shape_valid, same_file_direct_call_row_valid,
    same_file_direct_call_evidence_current, _native_utf16_span_validator,
    _utf16_offsets_to_utf8_byte_offsets,
)

KEY = "direct_same_file_call_evidence"
PARENT = "same_file_direct_call_evidence"
VERSION = "v1-direct-same-file-call-witness"
COVERAGE = "top_level_callable_body_direct_nonoptional_same_file"
ROW_LIMIT = 64
RAW_PARENT_FIELDS = {"status", "calls", "omitted", "limitations", "binding_scope", "runtime_execution"}
UNSUPPORTED = {"target_binding_unsupported", "target_unbound", "target_declarations_ambiguous",
    "target_foreign_source", "target_callable_body_unavailable", "target_declaration_unsupported",
    "target_top_level_name_ambiguous"}


CALLABLE_INDEX_VERSION = "v1-top-level-direct-const-callables"
CALLABLE_INDEX_SCOPE = "source_file_direct_const_callable_declarations"


def callable_index_coverage_current(evidence, source_hash, *, parser_status):
    """Admit declared JS/TS index scope, never infer coverage from existing rows."""
    if (not isinstance(evidence, dict)
            or set(evidence) != {"version", "scope", "status", "reason", "source_hash",
                                "atlas_source_hash", "ast_contract_version"}
            or evidence.get("version") != CALLABLE_INDEX_VERSION
            or evidence.get("scope") != CALLABLE_INDEX_SCOPE
            or evidence.get("ast_contract_version") != AST_CONTRACT_VERSION
            or not isinstance(source_hash, str) or len(source_hash) not in {32, 64}
            or any(c not in "0123456789abcdef" for c in source_hash)
            or evidence.get("atlas_source_hash") != source_hash):
        return False
    native_hash = evidence.get("source_hash")
    if (not isinstance(native_hash, str) or len(native_hash) != 64
            or any(c not in "0123456789abcdef" for c in native_hash)):
        return False
    return ((evidence.get("status") == "observed" and evidence.get("reason") == ""
             and parser_status == "observed")
            or (evidence.get("status") == "unavailable" and evidence.get("reason") == "parser_unavailable"
                and parser_status == "degraded"))


def _inside(outer, inner):
    return (outer["start"] <= inner["start"] < inner["end"] <= outer["end"]
            and outer["line"] <= inner["line"] <= inner["end_line"] <= outer["end_line"])


def witness_spans(evidence):
    for role in ("owner", "body"):
        if evidence[role] is not None:
            yield evidence[role]
    for row in evidence["records"]:
        yield from row.get("spans", {}).values()


def same_file_target_row_valid(row, valid_span, body):
    """Pure target witness shape; carrier-specific prefix/owner rules remain separate."""
    if (not isinstance(row, dict)
            or set(row) != {"call_index", "status", "reason", "syntax_kind", "initializer_kind", "spans"}
            or type(row["call_index"]) is not int or row["call_index"] < 0
            or row["status"] != "observed" or row["reason"] is not None
            or not isinstance(row["syntax_kind"], str) or not isinstance(row["spans"], dict)):
        return False
    roles = {"call", "callee", "target_declaration", "target_binding"}
    if row["syntax_kind"] == "typescript.SyntaxKind.FunctionDeclaration":
        if row["initializer_kind"] is not None:
            return False
    elif row["syntax_kind"] == "typescript.SyntaxKind.VariableDeclaration":
        if row["initializer_kind"] not in ("typescript.SyntaxKind.ArrowFunction", "typescript.SyntaxKind.FunctionExpression"):
            return False
        roles.add("target_initializer")
    else:
        return False
    spans = row["spans"]
    return (set(spans) == roles and all(valid_span(s) for s in spans.values())
            and all(_inside(spans[a], spans[b]) for a, b in (
                ("call", "callee"), ("target_declaration", "target_binding")))
            and _inside(body, spans["call"])
            and ("target_initializer" not in roles or (
                _inside(spans["target_declaration"], spans["target_initializer"])
                and spans["target_binding"]["end"] <= spans["target_initializer"]["start"])))


def direct_same_file_call_evidence_valid(evidence, parent, outer, valid_span, *,
                                         source_hash, offset_unit, ast_contract_version=None):
    """Authenticate the complete represented parent prefix, including unsupported rows."""
    fields = {"version", "coverage", "status", "reason", "source_hash", "offset_unit",
        "owner", "body", "parent_call_count", "records", "omitted", "runtime_execution"}
    if ast_contract_version is not None:
        fields.add("ast_contract_version")
    if (not isinstance(evidence, dict) or set(evidence) != fields
            or evidence["version"] != VERSION or evidence["coverage"] != COVERAGE
            or not isinstance(source_hash, str) or re.fullmatch(r"[0-9a-f]{64}", source_hash) is None
            or evidence["source_hash"] != source_hash or evidence["offset_unit"] != offset_unit
            or ast_contract_version is not None and evidence["ast_contract_version"] != ast_contract_version
            or evidence["runtime_execution"] != "not_established"
            or not isinstance(evidence["status"], str)
            or not _same_file_direct_call_shape_valid(parent)
            or not all(same_file_direct_call_row_valid(row) for row in parent["calls"])
            or ast_contract_version is None and set(parent) != RAW_PARENT_FIELDS
            or type(evidence["parent_call_count"]) is not int
            or evidence["parent_call_count"] != len(parent["calls"])
            or not isinstance(evidence["records"], list) or len(evidence["records"]) > ROW_LIMIT
            or type(evidence["omitted"]) is not int or evidence["omitted"] < 0):
        return False
    if evidence["status"] == "not_applicable":
        return (evidence["reason"] == "outside_top_level_callable"
                and evidence["owner"] is None and evidence["body"] is None
                and not evidence["records"] and evidence["omitted"] == 0)
    if (not isinstance(outer, dict)
            or any(type(outer.get(k)) is not int for k in ("start", "end", "line"))
            or type(outer.get("endLine", outer.get("end_line"))) is not int
            or not valid_span(evidence["owner"]) or not valid_span(evidence["body"])
            or evidence["owner"] != {"start": outer["start"], "end": outer["end"],
                "line": outer["line"], "end_line": outer.get("endLine", outer.get("end_line"))}
            or not _inside(evidence["owner"], evidence["body"])):
        return False
    if evidence["status"] == "unavailable":
        return (parent["status"] == "unavailable"
                and evidence["reason"] in ("source_parse_diagnostics", "single_file_binding_unavailable")
                and not evidence["records"] and not parent["calls"] and evidence["omitted"] == 0)
    if (evidence["status"] not in {"observed", "incomplete_scan"} or evidence["reason"] is not None
            or parent["status"] != evidence["status"] or evidence["omitted"] != parent["omitted"]
            or len(evidence["records"]) != len(parent["calls"])):
        return False
    previous_start = -1
    for index, (row, call) in enumerate(zip(evidence["records"], parent["calls"])):
        if (not isinstance(row, dict) or type(row.get("call_index")) is not int
                or row["call_index"] != index
                or not evidence["body"]["line"] <= call["line"] <= call["end_line"] <= evidence["body"]["end_line"]):
            return False
        if row.get("status") == "unsupported_shape":
            if (set(row) != {"call_index", "status", "reason"} or not isinstance(row["reason"], str)
                    or row["reason"] not in UNSUPPORTED):
                return False
            continue
        if not same_file_target_row_valid(row, valid_span, evidence["body"]):
            return False
        spans = row["spans"]
        if (spans["call"]["start"] <= previous_start
                or spans["call"]["line"] != call["line"] or spans["call"]["end_line"] != call["end_line"]
                or spans["target_declaration"]["start"] != call["target_start"]):
            return False
        previous_start = spans["call"]["start"]
    return True


def direct_same_file_call_current(evidence, parent, outer, *, source_hash, file_size, line_count):
    def valid_span(span):
        return (isinstance(span, dict) and set(span) == {"start", "end", "line", "end_line"}
                and all(type(v) is int for v in span.values())
                and type(file_size) is int and type(line_count) is int
                and 0 <= span["start"] < span["end"] <= file_size
                and 1 <= span["line"] <= span["end_line"] <= line_count)
    return (same_file_direct_call_evidence_current(parent, source_hash=source_hash,
                file_size=file_size, line_count=line_count)
            and direct_same_file_call_evidence_valid(evidence, parent, outer, valid_span,
                source_hash=source_hash, offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION))


def normalize_direct_same_file_calls(raw_symbol, parent, content, offset_map=None, context=None):
    """Reuse the already-normalized parent and the file's held source/offset map."""
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    invalid = {"version": VERSION, "coverage": COVERAGE, "status": "unavailable",
        "reason": "contract_or_identity_invalid", "source_hash": identity, "offset_unit": "utf8_bytes",
        "ast_contract_version": AST_CONTRACT_VERSION, "owner": None, "body": None,
        "parent_call_count": 0, "records": [], "omitted": 0, "runtime_execution": "not_established"}
    evidence = raw_symbol.get(KEY)
    if (raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or not direct_same_file_call_evidence_valid(evidence, raw_symbol.get(PARENT), raw_symbol, valid_span,
                source_hash=identity, offset_unit="utf16_code_units")):
        return invalid
    normalized = deepcopy(evidence)
    offsets = [span[k] for span in witness_spans(normalized) for k in ("start", "end")]
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(value not in offset_map for value in offsets):
        return invalid
    for span in witness_spans(normalized):
        span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    normalized.update(offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)
    outer = {**raw_symbol, "start": offset_map.get(raw_symbol.get("start")), "end": offset_map.get(raw_symbol.get("end"))}
    if not direct_same_file_call_current(normalized, parent, outer, source_hash=identity,
            file_size=len(content.encode("utf-8")),
            line_count=max(1, len(content.splitlines()) + (1 if content.endswith(("\n", "\r")) else 0))):
        return invalid
    return normalized

# A separate facet over the same admitted base calls. Base-v1 never depends on it.
ARGUMENT_KEY = "direct_same_file_argument_parameter_evidence"
ARGUMENT_VERSION = "v1-same-file-first-argument-parameter-source"
ARGUMENT_COVERAGE = "exact_same_file_call_first_const_argument_first_required_parameter"
ARGUMENT_V2_VERSION = "v2-same-file-first-argument-parameter-source"
ARGUMENT_V2_COVERAGE = "exact_same_file_call_first_const_or_caller_parameter_argument_first_required_parameter"
ARGUMENT_VIEW = "argument_parameter_companion"
ARGUMENT_ROLES = {"argument_reference", "argument_binding", "argument_declaration",
                  "parameter_declaration", "parameter_binding"}
ARGUMENT_REASONS = {"base_call_unavailable", "argument_form_unsupported",
                    "argument_binding_unavailable", "formal_parameter_unsupported"}


def argument_witness_spans(evidence):
    for role in ("owner", "body"):
        if evidence[role] is not None:
            yield evidence[role]
    for row in evidence["records"]:
        yield from row.get("spans", {}).values()


def argument_source_kind(row):
    return row.get("source_binding_kind", row.get("source_const_binding_kind"))


def argument_parameter_row_valid(row, call, owner, body, valid_span, *, version):
    """Admit source declaration association, never supplied/reaching values."""
    if (not isinstance(row, dict) or type(row.get("call_index")) is not int or row["call_index"] < 0):
        return False
    if row.get("status") == "unsupported_shape":
        return (set(row) == {"call_index", "status", "reason"} and type(row.get("reason")) is str
                and row["reason"] in ARGUMENT_REASONS
                and (call["status"] != "observed") == (row["reason"] == "base_call_unavailable"))
    kind_field = "source_const_binding_kind" if version == ARGUMENT_VERSION else "source_binding_kind"
    kinds = {"source_file_const_identifier"} if version == ARGUMENT_VERSION else {
        "source_file_const_identifier", "immediate_caller_required_parameter"}
    if (version not in (ARGUMENT_VERSION, ARGUMENT_V2_VERSION)
            or set(row) != {"call_index", "status", "reason", "argument_index", "formal_parameter_index",
                "argument_name", "parameter_name", kind_field, "spans"}
            or row["status"] != "observed" or row["reason"] is not None or call["status"] != "observed"
            or type(row["argument_index"]) is not int or row["argument_index"] != 0
            or type(row["formal_parameter_index"]) is not int or row["formal_parameter_index"] != 0
            or type(row[kind_field]) is not str or row[kind_field] not in kinds
            or any(type(row[k]) is not str or not row[k] or row[k] != row[k].strip()
                   for k in ("argument_name", "parameter_name"))
            or not isinstance(row["spans"], dict) or set(row["spans"]) != ARGUMENT_ROLES
            or not all(valid_span(s) for s in row["spans"].values())):
        return False
    spans = row["spans"]; target = call["spans"]
    if (not _inside(target["call"], spans["argument_reference"])
            or spans["argument_reference"]["start"] < target["callee"]["end"]
            or not _inside(spans["argument_declaration"], spans["argument_binding"])
            or spans["argument_declaration"]["start"] != spans["argument_binding"]["start"]
            or not _inside(target.get("target_initializer", target["target_declaration"]), spans["parameter_declaration"])
            or not _inside(spans["parameter_declaration"], spans["parameter_binding"])
            or spans["parameter_declaration"]["start"] != spans["parameter_binding"]["start"]):
        return False
    if argument_source_kind(row) == "source_file_const_identifier":
        return (spans["argument_binding"]["end"] < spans["argument_declaration"]["end"]
                and not _inside(owner, spans["argument_declaration"]))
    return (_inside(owner, spans["argument_declaration"])
            and spans["argument_declaration"]["end"] <= body["start"])


def argument_relation_parts(witness):
    """One typed presentation grammar for both caller lanes."""
    spans = witness["spans"]
    parameter = argument_source_kind(witness) == "immediate_caller_required_parameter"
    occurrences = {"argument": ("argument_identifier", spans["argument_reference"]),
        "argument_binding": ("parameter_binding" if parameter else "const_binding", spans["argument_binding"]),
        "argument_declaration": ("parameter_declaration" if parameter else "const_declaration", spans["argument_declaration"]),
        "parameter_declaration": ("parameter_declaration", spans["parameter_declaration"]),
        "parameter_binding": ("parameter_binding", spans["parameter_binding"])}
    links = [("lexical_argument_parameter_binding" if parameter else "lexical_argument_const_binding",
              "argument", "argument_binding"),
        ("declares_binding", "argument_declaration", "argument_binding"),
        ("supplied_argument_position_to_formal_declaration", "argument", "parameter_declaration"),
        ("declares_binding", "parameter_declaration", "parameter_binding")]
    return occurrences, links


def _argument_parameter_shape_valid(evidence, base, valid_span, *,
                                    source_hash, offset_unit, ast_contract_version=None):
    fields = {"version", "coverage", "status", "reason", "source_hash", "offset_unit",
              "owner", "body", "parent_call_count", "records", "omitted", "runtime_execution"}
    if ast_contract_version is not None:
        fields.add("ast_contract_version")
    if (not isinstance(evidence, dict) or set(evidence) != fields
            or (evidence["version"], evidence["coverage"]) not in (
                (ARGUMENT_VERSION, ARGUMENT_COVERAGE), (ARGUMENT_V2_VERSION, ARGUMENT_V2_COVERAGE))
            or evidence["source_hash"] != source_hash or evidence["offset_unit"] != offset_unit
            or evidence["runtime_execution"] != "not_established"
            or ast_contract_version is not None and evidence["ast_contract_version"] != ast_contract_version
            or any(type(evidence[k]) is not type(base[k]) or evidence[k] != base[k]
                   for k in ("status", "reason", "owner", "body", "parent_call_count", "omitted"))
            or not isinstance(evidence["records"], list) or len(evidence["records"]) > ROW_LIMIT
            or len(evidence["records"]) != len(base["records"])):
        return False
    for index, (row, call) in enumerate(zip(evidence["records"], base["records"])):
        if (not isinstance(row, dict) or type(row.get("call_index")) is not int
                or row["call_index"] != index):
            return False
        if not argument_parameter_row_valid(row, call, base["owner"], base["body"], valid_span,
                                            version=evidence["version"]):
            return False
    return True


def argument_parameter_evidence_valid(evidence, base, parent, outer, valid_span, *,
                                      source_hash, offset_unit, ast_contract_version=None):
    return (direct_same_file_call_evidence_valid(base, parent, outer, valid_span,
                source_hash=source_hash, offset_unit=offset_unit, ast_contract_version=ast_contract_version)
            and _argument_parameter_shape_valid(evidence, base, valid_span, source_hash=source_hash,
                offset_unit=offset_unit, ast_contract_version=ast_contract_version))


def argument_parameter_current(evidence, base, parent, outer, *, source_hash, file_size, line_count):
    def valid_span(span):
        return (isinstance(span, dict) and set(span) == {"start", "end", "line", "end_line"}
                and all(type(v) is int for v in span.values())
                and type(file_size) is int and type(line_count) is int
                and 0 <= span["start"] < span["end"] <= file_size
                and 1 <= span["line"] <= span["end_line"] <= line_count)
    return (direct_same_file_call_current(base, parent, outer, source_hash=source_hash,
                file_size=file_size, line_count=line_count)
            and _argument_parameter_shape_valid(evidence, base, valid_span,
                source_hash=source_hash, offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION))


def _argument_native_valid(raw_symbol, context):
    identity, valid_span = context
    evidence = raw_symbol.get(ARGUMENT_KEY)
    if (raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or not argument_parameter_evidence_valid(evidence, raw_symbol.get(KEY), raw_symbol.get(PARENT),
                raw_symbol, valid_span, source_hash=identity, offset_unit="utf16_code_units")):
        return False
    for row in evidence["records"]:
        if row["status"] == "observed":
            spans = row["spans"]
            if (not valid_span(spans["argument_reference"], row["argument_name"])
                    or not valid_span(spans["argument_binding"], row["argument_name"])
                    or not valid_span(spans["parameter_binding"], row["parameter_name"])):
                return False
    return True


def normalize_direct_call_companions(raw_symbol, parent, content, offset_map=None, context=None):
    """One held-text/map handoff; old base normalization has its original API."""
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    base_valid = direct_same_file_call_evidence_valid(raw_symbol.get(KEY), raw_symbol.get(PARENT),
        raw_symbol, valid_span, source_hash=identity, offset_unit="utf16_code_units")
    argument_valid = _argument_native_valid(raw_symbol, context)
    if offset_map is None:
        evidence_spans = list(witness_spans(raw_symbol[KEY])) if base_valid else []
        if argument_valid:
            evidence_spans.extend(argument_witness_spans(raw_symbol[ARGUMENT_KEY]))
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content,
            [s[k] for s in evidence_spans for k in ("start", "end")])
    base = normalize_direct_same_file_calls(raw_symbol, parent, content, offset_map, context)
    result = {KEY: base}
    if ARGUMENT_KEY not in raw_symbol:
        return result
    invalid = {"version": ARGUMENT_VERSION, "coverage": ARGUMENT_COVERAGE, "status": "unavailable",
        "reason": "contract_or_identity_invalid", "source_hash": identity, "offset_unit": "utf8_bytes",
        "ast_contract_version": AST_CONTRACT_VERSION, "owner": None, "body": None,
        "parent_call_count": 0, "records": [], "omitted": 0, "runtime_execution": "not_established"}
    result[ARGUMENT_KEY] = invalid
    if not argument_valid:
        return result
    normalized = deepcopy(raw_symbol[ARGUMENT_KEY])
    spans = list(argument_witness_spans(normalized))
    if any(s[k] not in offset_map for s in spans for k in ("start", "end")):
        return result
    for s in spans:
        s.update(start=offset_map[s["start"]], end=offset_map[s["end"]])
    normalized.update(offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)
    outer = {**raw_symbol, "start": offset_map.get(raw_symbol.get("start")), "end": offset_map.get(raw_symbol.get("end"))}
    if argument_parameter_current(normalized, base, parent, outer, source_hash=identity,
            file_size=len(content.encode("utf-8")),
            line_count=max(1, len(content.splitlines()) + (1 if content.endswith(("\n", "\r")) else 0))):
        result[ARGUMENT_KEY] = normalized
    return result
