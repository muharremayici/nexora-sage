"""Same-capture direct named-import call witnesses; pure guard and transport."""
from copy import deepcopy
import hashlib
import re

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.polyglot_imports import import_binding_admission_current
from tools.core.source_coordinates import (
    _native_utf16_span_validator, _utf16_offsets_to_utf8_byte_offsets,
)

KEY = "direct_named_import_call_evidence"
VERSION = "v1-direct-named-import-call-witness"
COVERAGE = "top_level_callable_body_direct_nonoptional_named_value_import"
ROW_LIMIT = 64
ROLES = {"call", "callee", "import_statement", "import_specifier",
         "import_binding", "imported_name", "module_specifier"}


def _inside(outer, inner):
    return (outer["start"] <= inner["start"] < inner["end"] <= outer["end"]
            and outer["line"] <= inner["line"] <= inner["end_line"] <= outer["end_line"])


def _unsupported(call):
    if call["kind"] != "named":
        return "not_named_import"
    if call["importedName"] == "default":
        return "default_export_slot"
    if call.get("member") is not None:
        return "member_call"
    if call["optional"]:
        return "optional_call"
    if call.get("nested_callable_depth") is not None:
        return "nested_call"
    return None


def witness_spans(evidence):
    """Enumerate only an already admitted, bounded companion's coordinate roles."""
    for key in ("owner", "body"):
        if evidence[key] is not None:
            yield evidence[key]
    for row in evidence["records"]:
        yield from row.get("spans", {}).values()


def direct_named_import_call_evidence_valid(evidence, parent, outer, valid_span, *,
                                          source_hash, offset_unit, ast_contract_version=None):
    """Admit all rows in the bounded parent prefix; no occurrence is sampled first."""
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
            or evidence["reason"] is not None and not isinstance(evidence["reason"], str)
            or not import_binding_admission_current(parent)
            or parent.get("binding_scope") != "single_file_lexical_import"
            or parent.get("runtime_execution") != "not_established"
            or not isinstance(parent.get("status"), str) or parent["status"] not in {"observed", "unavailable", "not_applicable"}
            or not isinstance(parent.get("calls"), list)
            or not isinstance(parent.get("limitations"), list)
            or type(evidence["parent_call_count"]) is not int
            or evidence["parent_call_count"] != len(parent["calls"])
            or not isinstance(evidence["records"], list) or len(evidence["records"]) > ROW_LIMIT
            or type(evidence["omitted"]) is not int or evidence["omitted"] < 0):
        return False
    status, reason = evidence["status"], evidence["reason"]
    if status == "not_applicable":
        return (reason == "outside_top_level_callable" and evidence["owner"] is None
                and evidence["body"] is None and not evidence["records"] and evidence["omitted"] == 0)
    if (not isinstance(outer, dict)
            or any(type(outer.get(k)) is not int for k in ("start", "end", "line"))
            or type(outer.get("endLine", outer.get("end_line"))) is not int
            or not valid_span(evidence["owner"]) or not valid_span(evidence["body"])
            or evidence["owner"] != {"start": outer.get("start"), "end": outer.get("end"),
                "line": outer.get("line"), "end_line": outer.get("endLine", outer.get("end_line"))}
            or not _inside(evidence["owner"], evidence["body"])):
        return False
    if status == "unavailable":
        return (parent.get("status") == "unavailable"
                and reason in {"source_parse_diagnostics", "single_file_binding_unavailable"}
                and not parent["calls"] and not evidence["records"] and evidence["omitted"] == 0)
    if (status not in {"observed", "incomplete_scan"} or reason is not None
            or parent.get("status") != "observed"
            or len(evidence["records"]) != min(ROW_LIMIT, len(parent["calls"]))
            or evidence["omitted"] != max(0, len(parent["calls"]) - ROW_LIMIT)
            or (status == "incomplete_scan") != bool(evidence["omitted"])):
        return False
    previous_start = -1
    for index, row in enumerate(evidence["records"]):
        call = parent["calls"][index]
        if (not isinstance(row, dict) or type(row.get("call_index")) is not int or row["call_index"] != index
                or not isinstance(call, dict)
                or any(not isinstance(call.get(k), str) or not call[k]
                       for k in ("source", "localName", "importedName"))
                or not isinstance(call.get("kind"), str) or call["kind"] not in {"named", "default", "namespace"}
                or call.get("member") is not None and (not isinstance(call["member"], str) or not call["member"])
                or call.get("nested_callable_depth") is not None and (type(call["nested_callable_depth"]) is not int or call["nested_callable_depth"] < 0)
                or type(call.get("optional")) is not bool
                or any(type(call.get(k)) is not int for k in ("line", "end_line"))
                or not evidence["body"]["line"] <= call["line"] <= call["end_line"] <= evidence["body"]["end_line"]):
            return False
        unsupported = _unsupported(call)
        if row.get("status") == "unsupported_shape":
            if (set(row) != {"call_index", "status", "reason"}
                    or not ((unsupported is not None and row["reason"] == unsupported)
                        or unsupported is None and row["reason"] == "unsupported_import_specifier")):
                return False
            continue
        if (unsupported or set(row) != {"call_index", "status", "reason", "binding", "spans"}
                or row["status"] != "observed" or row["reason"] is not None
                or row["binding"] != {k: call[k] for k in ("source", "localName", "importedName", "kind")}
                or not isinstance(row["spans"], dict) or set(row["spans"]) != ROLES
                or not all(valid_span(span) for span in row["spans"].values())):
            return False
        spans = row["spans"]
        if (spans["call"]["line"] != call["line"] or spans["call"]["end_line"] != call["end_line"]
                or spans["call"]["start"] <= previous_start
                or not all(_inside(spans[a], spans[b]) for a, b in (
                    ("call", "callee"), ("import_statement", "import_specifier"),
                    ("import_statement", "module_specifier"), ("import_specifier", "import_binding"),
                    ("import_specifier", "imported_name")))
                or not _inside(evidence["body"], spans["call"])
                or not (spans["import_statement"]["end"] <= evidence["owner"]["start"]
                        or spans["import_statement"]["start"] >= evidence["owner"]["end"])
                or spans["import_specifier"]["end"] > spans["module_specifier"]["start"]):
            return False
        previous_start = spans["call"]["start"]
    return True


def direct_named_import_call_current(evidence, parent, outer, *, source_hash, file_size, line_count):
    """Cache qualification is neither source acquisition nor a fresh binding proof."""
    def valid_span(span):
        return (isinstance(span, dict) and set(span) == {"start", "end", "line", "end_line"}
                and all(type(v) is int for v in span.values())
                and type(file_size) is int and type(line_count) is int
                and 0 <= span["start"] < span["end"] <= file_size
                and 1 <= span["line"] <= span["end_line"] <= line_count)
    return direct_named_import_call_evidence_valid(evidence, parent, outer, valid_span,
        source_hash=source_hash, offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)


def normalize_direct_named_import_calls(raw_symbol, content, offset_map=None, context=None):
    """Use one held capture and the file's existing canonical coordinate map."""
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    invalid = {"version": VERSION, "coverage": COVERAGE, "status": "unavailable",
               "reason": "contract_or_identity_invalid", "source_hash": identity, "offset_unit": "utf8_bytes",
               "ast_contract_version": AST_CONTRACT_VERSION, "owner": None, "body": None,
               "parent_call_count": 0, "records": [], "omitted": 0, "runtime_execution": "not_established"}
    parent = raw_symbol.get("import_call_evidence")
    evidence = parent.get(KEY) if isinstance(parent, dict) else None
    if (raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or not direct_named_import_call_evidence_valid(evidence, parent, raw_symbol, valid_span,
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
    if normalized["status"] == "not_applicable":
        return normalized
    outer = {**raw_symbol, "start": offset_map.get(raw_symbol.get("start")),
             "end": offset_map.get(raw_symbol.get("end"))}
    if not direct_named_import_call_current(normalized, parent, outer, source_hash=identity,
            file_size=len(content.encode("utf-8")),
            line_count=max(1, len(content.splitlines()) + (1 if content.endswith(("\n", "\r")) else 0))):
        return invalid
    return normalized


ARGUMENT_KEY = "direct_named_import_argument_evidence"
ARGUMENT_VERSION = "v1-direct-named-import-inline-arrow-argument"
ARGUMENT_COVERAGE = "exact_direct_named_import_single_inline_arrow_argument"


def import_argument_valid(evidence, base, parent, outer, valid_span, *,
                          source_hash, offset_unit, ast_contract_version=None):
    """Optional syntax only; an invalid child never upgrades or erases its parent."""
    if not direct_named_import_call_evidence_valid(base,parent,outer,valid_span,
            source_hash=source_hash,offset_unit=offset_unit,ast_contract_version=ast_contract_version):
        return False
    if (not isinstance(evidence,dict) or set(evidence)!=set(base)
            or evidence.get("version")!=ARGUMENT_VERSION or evidence.get("coverage")!=ARGUMENT_COVERAGE
            or any(type(evidence.get(k)) is not type(base[k]) or evidence[k]!=base[k]
                   for k in base if k not in {"version","coverage","records"})
            or not isinstance(evidence.get("records"),list) or len(evidence["records"])!=len(base["records"])):
        return False
    for row,call in zip(evidence["records"],base["records"]):
        if not isinstance(row,dict) or type(row.get("call_index")) is not int or row["call_index"]!=call["call_index"]:
            return False
        if row.get("status")=="unsupported_shape":
            reason="base_call_unavailable" if call["status"]!="observed" else "argument_form_unsupported"
            if set(row)!={"call_index","status","reason"} or row["reason"]!=reason:
                return False
            continue
        if (call["status"]!="observed" or set(row)!={"call_index","status","reason","argument_index","argument_binding_kind","spans"}
                or row["status"]!="observed" or row["reason"] is not None
                or type(row["argument_index"]) is not int or row["argument_index"]!=0
                or row["argument_binding_kind"]!="inline_arrow_expression"
                or not isinstance(row["spans"],dict) or set(row["spans"])!={"argument","callback","callback_body"}
                or not all(valid_span(s) for s in row["spans"].values())):
            return False
        spans=row["spans"]
        if (spans["argument"]!=spans["callback"] or not _inside(call["spans"]["call"],spans["argument"])
                or not _inside(spans["callback"],spans["callback_body"])):
            return False
    return True


def import_argument_current(evidence,base,parent,outer,*,source_hash,file_size,line_count):
    def valid(s):
        return (isinstance(s,dict) and set(s)=={"start","end","line","end_line"}
            and all(type(v) is int for v in s.values()) and type(file_size) is int and type(line_count) is int
            and 0<=s["start"]<s["end"]<=file_size and 1<=s["line"]<=s["end_line"]<=line_count)
    return import_argument_valid(evidence,base,parent,outer,valid,source_hash=source_hash,
        offset_unit="utf8_bytes",ast_contract_version=AST_CONTRACT_VERSION)


def import_argument_spans(evidence):
    for k in ("owner","body"):
        if evidence[k] is not None: yield evidence[k]
    for row in evidence["records"]:
        yield from row.get("spans",{}).values()


def normalize_import_argument(raw,content,offset_map=None,context=None):
    identity,valid=context or (hashlib.sha256(content.encode("utf8")).hexdigest(),_native_utf16_span_validator(content))
    parent=raw.get("import_call_evidence",{});base=parent.get(KEY);child=parent.get(ARGUMENT_KEY)
    invalid={"version":ARGUMENT_VERSION,"status":"unavailable","reason":"contract_or_identity_invalid"}
    if (raw.get("parserKind",raw.get("parser_kind"))!="typescript_compiler_api"
            or not import_argument_valid(child,base,parent,raw,valid,source_hash=identity,offset_unit="utf16_code_units")):
        return invalid
    result=deepcopy(child)
    offsets=[s[k] for s in import_argument_spans(result) for k in ("start","end")]
    mapping=offset_map if offset_map is not None else _utf16_offsets_to_utf8_byte_offsets(content,offsets)
    if any(v not in mapping for v in offsets): return invalid
    for s in import_argument_spans(result): s.update(start=mapping[s["start"]],end=mapping[s["end"]])
    result.update(offset_unit="utf8_bytes",ast_contract_version=AST_CONTRACT_VERSION)
    return result
