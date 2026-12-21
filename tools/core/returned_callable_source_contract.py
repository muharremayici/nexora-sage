"""Pure direct-returned-callable witness admission; no acquisition or execution."""
from copy import deepcopy
import hashlib
import re

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.source_direct_call_contract import ROW_LIMIT
from tools.core.source_coordinates import _native_utf16_span_validator, _utf16_offsets_to_utf8_byte_offsets

KEY = "direct_returned_callable_evidence"
LEGACY_VERSION = "v1-direct-returned-callable-source"
IMPLICIT_VERSION = "v2-direct-returned-callable-source"
VERSION = "v3-direct-returned-callable-source"
COVERAGE_KEY = "returned_callable_coverage"
COVERAGE = "source_file_top_level_direct_return_anonymous_callable_own_body_calls"
OWNER_ROLES = ("owner", "body", "return_statement", "return_expression", "callback", "callback_body")
IMPORT_ROLES = {"import_statement", "import_specifier", "import_binding", "imported_name", "module_specifier"}
UNSUPPORTED = {"non_identifier_callee", "optional_call", "not_named_value_import",
               "named_import_binding_unavailable", "same_file_binding_unavailable", "outer_parameter_form_unsupported"}


def _inside(outer, inner):
    return (outer["start"] <= inner["start"] < inner["end"] <= outer["end"]
            and outer["line"] <= inner["line"] <= inner["end_line"] <= outer["end_line"])


def witness_spans(evidence):
    for role in OWNER_ROLES:
        if evidence[role] is not None:
            yield evidence[role]
    for row in evidence["records"]:
        yield from row["spans"].values()
    for binding in evidence.get("outer_parameter_bindings", []):
        yield from binding["spans"].values()


def _return_geometry_valid(evidence, outer, valid_span, version):
    mode = "explicit_statement" if version == LEGACY_VERSION else evidence["return_kind"]
    if version in (IMPLICIT_VERSION, VERSION):
        kind = evidence["owner_callable_kind"]
        if (kind not in ("function_declaration", "arrow", "function_expression")
                or mode not in ("explicit_statement", "implicit_arrow_expression")
                or mode == "implicit_arrow_expression" and kind != "arrow"):
            return False
    roles = OWNER_ROLES if mode == "explicit_statement" else tuple(k for k in OWNER_ROLES if k != "return_statement")
    if (not isinstance(outer, dict)
            or any(type(outer.get(k)) is not int for k in ("start", "end", "line"))
            or type(outer.get("endLine", outer.get("end_line"))) is not int
            or not all(valid_span(evidence[k]) for k in roles)
            or evidence["owner"] != {"start": outer["start"], "end": outer["end"], "line": outer["line"],
                                      "end_line": outer.get("endLine", outer.get("end_line"))}
            or not all(_inside(evidence[a], evidence[b]) for a, b in (
                ("owner", "body"), ("return_expression", "callback"), ("callback", "callback_body")))):
        return False
    if mode == "implicit_arrow_expression":
        return evidence["return_statement"] is None and evidence["body"] == evidence["return_expression"]
    return (all(_inside(evidence[a], evidence[b]) for a, b in (
                ("body", "return_statement"), ("return_statement", "return_expression")))
            and evidence["return_statement"]["start"] < evidence["return_expression"]["start"])


def returned_callable_valid(evidence, outer, valid_span, *, source_hash, offset_unit, ast_contract_version=None):
    """Validate declared historical/current format and source geometry.

    Historical v1 is explicit-only; v2 adds implicit returns. Current admission is v3.
    """
    version = evidence.get("version") if isinstance(evidence, dict) else None
    fields = {"version", "coverage", "status", "reason", "source_hash", "offset_unit", *OWNER_ROLES,
              "callback_kind", "records", "call_count", "omitted", "runtime_execution"}
    if version in (IMPLICIT_VERSION, VERSION):
        fields.update(("return_kind", "owner_callable_kind"))
    if version == VERSION:
        fields.add("outer_parameter_bindings")
    if ast_contract_version is not None:
        fields.add("ast_contract_version")
    if (not isinstance(evidence, dict) or set(evidence) != fields
            or version not in (LEGACY_VERSION, IMPLICIT_VERSION, VERSION) or evidence.get("coverage") != COVERAGE
            or not isinstance(source_hash, str) or re.fullmatch(r"[0-9a-f]{64}", source_hash) is None
            or evidence.get("source_hash") != source_hash or evidence.get("offset_unit") != offset_unit
            or ast_contract_version is not None and evidence.get("ast_contract_version") != ast_contract_version
            or evidence.get("runtime_execution") != "not_established"
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > ROW_LIMIT
            or any(type(evidence.get(k)) is not int or evidence[k] < 0 for k in ("call_count", "omitted"))):
        return False
    status = evidence.get("status")
    if status in ("not_applicable", "unavailable"):
        reasons = ({"owner_shape_unsupported", "direct_return_shape_unsupported"} if status == "not_applicable"
                   else {"source_parse_diagnostics", "single_file_binding_unavailable"})
        return (type(evidence["reason"]) is str and evidence["reason"] in reasons
                and (version == LEGACY_VERSION
                     or evidence["return_kind"] is None and evidence["owner_callable_kind"] is None)
                and all(evidence[k] is None for k in OWNER_ROLES)
                and evidence["callback_kind"] is None and not evidence["records"]
                and (version != VERSION or evidence["outer_parameter_bindings"] == [])
                and evidence["call_count"] == evidence["omitted"] == 0)
    if (status not in ("observed", "incomplete_scan") or evidence["reason"] is not None
            or evidence["callback_kind"] not in ("arrow", "function_expression")
            or not _return_geometry_valid(evidence, outer, valid_span, version)
            or len(evidence["records"]) != min(ROW_LIMIT, evidence["call_count"])
            or evidence["omitted"] != evidence["call_count"] - len(evidence["records"])
            or (status == "incomplete_scan") != bool(evidence["omitted"])):
        return False
    bindings = evidence.get("outer_parameter_bindings", [])
    if not isinstance(bindings, list) or len(bindings) > len(evidence["records"]):
        return False
    names = set(); declarations = set()
    for index, binding in enumerate(bindings):
        if (not isinstance(binding, dict) or set(binding) != {"binding_index", "parameter_name", "spans"}
                or type(binding["binding_index"]) is not int or binding["binding_index"] != index
                or type(binding["parameter_name"]) is not str or not binding["parameter_name"]
                or binding["parameter_name"] != binding["parameter_name"].strip()
                or binding["parameter_name"] in names or not isinstance(binding["spans"], dict)
                or set(binding["spans"]) != {"parameter_declaration", "parameter_binding"}
                or not all(valid_span(span) for span in binding["spans"].values())):
            return False
        spans = binding["spans"]; declaration = spans["parameter_declaration"]; name = spans["parameter_binding"]
        key = (declaration["start"], declaration["end"])
        if (key in declarations or not _inside(evidence["owner"], declaration)
                or not _inside(declaration, name) or declaration["start"] != name["start"]
                or declaration["end"] > evidence["body"]["start"]):
            return False
        names.add(binding["parameter_name"]); declarations.add(key)
    previous = (-1, 0); referenced = set()
    for index, row in enumerate(evidence["records"]):
        if (not isinstance(row, dict) or type(row.get("call_index")) is not int or row["call_index"] != index
                or not isinstance(row.get("spans"), dict)
                or not {"call", "callee"}.issubset(row["spans"])
                or not all(valid_span(span) for span in row["spans"].values())):
            return False
        spans = row["spans"]; position = (spans["call"]["start"], -spans["call"]["end"])
        if (position <= previous or not _inside(evidence["callback_body"], spans["call"])
                or not _inside(spans["call"], spans["callee"])):
            return False
        previous = position
        if row.get("status") == "unsupported_shape":
            if (set(row) != {"call_index", "status", "reason", "spans"}
                    or not isinstance(row["reason"], str) or row["reason"] not in UNSUPPORTED
                    or set(spans) != {"call", "callee"}
                    or row["reason"] == "outer_parameter_form_unsupported" and version != VERSION):
                return False
            continue
        if row.get("status") != "observed" or row.get("reason") is not None:
            return False
        base = {"call_index", "status", "reason", "family", "spans"}
        if row.get("family") == "outer_parameter":
            index = row.get("parameter_binding_index")
            if (version != VERSION or set(row) != base | {"parameter_binding_index", "parameter_name"}
                    or set(spans) != {"call", "callee"} or type(index) is not int
                    or not 0 <= index < len(bindings) or row["parameter_name"] != bindings[index]["parameter_name"]
                    or index not in referenced and index != len(referenced)):
                return False
            referenced.add(index)
        elif row.get("family") == "named_import":
            binding = row.get("binding")
            if (set(row) != base | {"binding"} or set(spans) != {"call", "callee"} | IMPORT_ROLES
                    or not isinstance(binding, dict) or set(binding) != {"source", "localName", "importedName", "kind"}
                    or any(type(v) is not str or not v for v in binding.values())
                    or binding["kind"] != "named" or binding["importedName"] == "default"
                    or not all(_inside(spans[a], spans[b]) for a, b in (
                        ("import_statement", "import_specifier"), ("import_statement", "module_specifier"),
                        ("import_specifier", "import_binding"), ("import_specifier", "imported_name")))
                    or not (spans["import_statement"]["end"] <= evidence["owner"]["start"]
                            or spans["import_statement"]["start"] >= evidence["owner"]["end"])):
                return False
        elif row.get("family") == "same_file":
            if (set(row) != base | {"target_name", "syntax_kind", "initializer_kind"}
                    or type(row.get("target_name")) is not str or not row["target_name"]):
                return False
            roles = {"call", "callee", "target_declaration", "target_binding"}
            if row["syntax_kind"] == "typescript.SyntaxKind.VariableDeclaration":
                roles.add("target_initializer")
                if row["initializer_kind"] not in ("typescript.SyntaxKind.ArrowFunction", "typescript.SyntaxKind.FunctionExpression"):
                    return False
            elif row["syntax_kind"] != "typescript.SyntaxKind.FunctionDeclaration" or row["initializer_kind"] is not None:
                return False
            if (set(spans) != roles or not _inside(spans["target_declaration"], spans["target_binding"])
                    or "target_initializer" in roles and (
                        not _inside(spans["target_declaration"], spans["target_initializer"])
                        or spans["target_binding"]["end"] > spans["target_initializer"]["start"])):
                return False
        else:
            return False
    return len(referenced) == len(bindings)


def returned_callable_current(evidence, outer, *, source_hash, file_size, line_count):
    def valid_span(span):
        return (isinstance(span, dict) and set(span) == {"start", "end", "line", "end_line"}
                and all(type(v) is int for v in span.values()) and type(file_size) is int and type(line_count) is int
                and 0 <= span["start"] < span["end"] <= file_size
                and 1 <= span["line"] <= span["end_line"] <= line_count)
    return (isinstance(evidence, dict) and evidence.get("version") == VERSION
            and returned_callable_valid(evidence, outer, valid_span, source_hash=source_hash,
                                   offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION))


def normalize_returned_callable(raw_symbol, content, offset_map=None, context=None, *, import_context=None):
    if context is None:
        context = (hashlib.sha256(content.encode("utf8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    invalid = {"version": VERSION, "coverage": COVERAGE, "status": "unavailable",
        "reason": "contract_or_identity_invalid", "source_hash": identity, "offset_unit": "utf8_bytes",
        "ast_contract_version": AST_CONTRACT_VERSION, **dict.fromkeys(OWNER_ROLES), "callback_kind": None,
        "return_kind": None, "owner_callable_kind": None,
        "outer_parameter_bindings": [],
        "records": [], "call_count": 0, "omitted": 0, "runtime_execution": "not_established"}
    evidence = raw_symbol.get(KEY)
    if (not isinstance(evidence, dict) or evidence.get("version") != VERSION
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or not returned_callable_valid(evidence, raw_symbol, valid_span, source_hash=identity, offset_unit="utf16_code_units")):
        return invalid
    for row in evidence["records"]:
        if row.get("family") == "outer_parameter":
            binding = evidence["outer_parameter_bindings"][row["parameter_binding_index"]]
            if (not valid_span(row["spans"]["callee"], binding["parameter_name"])
                    or not valid_span(binding["spans"]["parameter_binding"], binding["parameter_name"])):
                return invalid
        elif row.get("family") == "named_import":
            binding = row["binding"]; span = row["spans"]["import_specifier"]
            key = (binding["source"], binding["localName"], binding["importedName"], "named", False,
                   "file_top_level_import_declaration", span["line"], span["end_line"])
            if not isinstance(import_context, dict) or import_context.get(key) != 1:
                return invalid
    result = deepcopy(evidence)
    offsets = [span[k] for span in witness_spans(result) for k in ("start", "end")]
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return invalid
    for span in witness_spans(result):
        span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    result.update(offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)
    return result


def returned_coverage_current(evidence, source_hash, *, parser_status):
    return (isinstance(evidence, dict) and set(evidence) == {"version", "scope", "status", "reason",
                "source_hash", "atlas_source_hash", "ast_contract_version"}
            and evidence.get("version") == VERSION and evidence.get("scope") == COVERAGE
            and evidence.get("ast_contract_version") == AST_CONTRACT_VERSION
            and type(evidence.get("source_hash")) is str and re.fullmatch(r"[0-9a-f]{64}", evidence["source_hash"]) is not None
            and type(source_hash) is str and re.fullmatch(r"[0-9a-f]{32}([0-9a-f]{32})?", source_hash) is not None
            and evidence.get("atlas_source_hash") == source_hash
            and (len(source_hash) != 64 or evidence["source_hash"] == source_hash)
            and ((parser_status == "observed" and evidence.get("status") == "observed" and evidence.get("reason") == "")
                 or (parser_status == "degraded" and evidence.get("status") == "unavailable" and evidence.get("reason") == "parser_unavailable")))


def normalize_returned_coverage(raw_results, content, atlas_source_hash, context=None):
    identity = context.get("identity") if isinstance(context, dict) else None
    identity = identity or hashlib.sha256(content.encode("utf8")).hexdigest()
    result = {"version": VERSION, "scope": COVERAGE, "status": "unavailable", "reason": "contract_or_identity_invalid",
              "source_hash": None, "atlas_source_hash": atlas_source_hash, "ast_contract_version": AST_CONTRACT_VERSION}
    metas = [x for x in raw_results if isinstance(x, dict) and x.get("name") == "__file_meta__"] if isinstance(raw_results, list) else []
    if len(metas) != 1:
        return result
    meta = metas[0]; raw = meta.get("returnedCallableCoverage"); status = meta.get("parserStatus")
    if (meta.get("parserKind") != "typescript_compiler_api" or status not in ("observed", "degraded")
            or not isinstance(raw, dict) or set(raw) != {"version", "scope", "status", "source_hash"}
            or raw.get("version") != VERSION or raw.get("scope") != COVERAGE or raw.get("source_hash") != identity
            or raw.get("status") != ("observed" if status == "observed" else "unavailable_parser")):
        return result
    result.update(status="observed" if status == "observed" else "unavailable", source_hash=identity,
                  reason="" if status == "observed" else "parser_unavailable")
    return result


# Additive scoped carrier. It never changes v3's own-callback call catalogue.
SCOPED_KEY = "direct_returned_callable_scoped_call_evidence"
SCOPED_VERSION = "v1-returned-object-method-same-file-source"
SCOPED_COVERAGE = "direct_returned_callback_explicit_object_method_own_calls"


def scoped_argument_row_valid(row, owner, valid_span):
    from tools.core.source_direct_call_contract import argument_parameter_row_valid, ARGUMENT_V2_VERSION
    base = {k:v for k,v in row.items() if k not in ("owner_index", "target_name", "argument")}
    argument = row.get("argument")
    return (argument_parameter_row_valid(argument, base, owner["spans"]["declaration"],
                owner["spans"]["body"], valid_span, version=ARGUMENT_V2_VERSION)
            and argument["call_index"] == row["call_index"])


def scoped_witness_spans(evidence, valid_span=None):
    for role in ("owner", "callback"):
        if evidence[role] is not None:
            yield evidence[role]
    for owner in evidence["owners"]:
        yield from owner["spans"].values()
    for row in evidence["records"]:
        yield from row["spans"].values()
        argument = row.get("argument")
        if (isinstance(argument, dict) and argument.get("status") == "observed"
                and (valid_span is None or scoped_argument_row_valid(row, evidence["owners"][row["owner_index"]], valid_span))):
            yield from argument.get("spans", {}).values()


def scoped_calls_valid(evidence, root, outer, valid_span, *, source_hash, offset_unit,
                       ast_contract_version=None):
    from tools.core.source_direct_call_contract import (
        UNSUPPORTED, same_file_target_row_valid, argument_parameter_row_valid, ARGUMENT_V2_VERSION,
    )
    fields = {"version", "coverage", "status", "reason", "source_hash", "offset_unit",
        "owner", "callback", "owners", "records", "call_count", "omitted", "runtime_execution"}
    if ast_contract_version is not None:
        fields.add("ast_contract_version")
    if (not isinstance(evidence, dict) or set(evidence) != fields
            or evidence["version"] != SCOPED_VERSION or evidence["coverage"] != SCOPED_COVERAGE
            or evidence["source_hash"] != source_hash or evidence["offset_unit"] != offset_unit
            or ast_contract_version is not None and evidence["ast_contract_version"] != ast_contract_version
            or evidence["runtime_execution"] != "not_established"
            or not returned_callable_valid(root, outer, valid_span, source_hash=source_hash,
                offset_unit=offset_unit, ast_contract_version=ast_contract_version)
            or root.get("version") != VERSION or root.get("status") not in ("observed", "incomplete_scan")
            or any(not isinstance(evidence[k], list) or len(evidence[k]) > ROW_LIMIT for k in ("owners", "records"))
            or any(type(evidence[k]) is not int or evidence[k] < 0 for k in ("call_count", "omitted"))):
        return False
    if evidence["status"] == "unavailable":
        return (evidence["reason"] in ("single_file_binding_unavailable", "contract_or_identity_invalid")
                and evidence["call_count"] == evidence["omitted"] == 0
                and not evidence["owners"] and not evidence["records"]
                and ((evidence["owner"], evidence["callback"]) == (root["owner"], root["callback"])
                     or evidence["owner"] is None and evidence["callback"] is None))
    if (evidence["status"] not in ("observed", "incomplete_scan") or evidence["reason"] is not None
            or evidence["owner"] != root["owner"] or evidence["callback"] != root["callback"]
            or len(evidence["records"]) != min(max(0, ROW_LIMIT-len(root["records"])), evidence["call_count"])
            or evidence["omitted"] != evidence["call_count"]-len(evidence["records"])
            or (evidence["status"] == "incomplete_scan") != bool(evidence["omitted"])):
        return False
    method_spans = set()
    for i, owner in enumerate(evidence["owners"]):
        if (not isinstance(owner, dict) or set(owner) != {"owner_index", "kind", "name", "spans"}
                or type(owner["owner_index"]) is not int or owner["owner_index"] != i
                or owner["kind"] != "returned_object_method" or type(owner["name"]) is not str
                or not owner["name"] or owner["name"] != owner["name"].strip()
                or not isinstance(owner["spans"], dict)
                or set(owner["spans"]) != {"declaration", "body", "object", "return_statement"}
                or not all(valid_span(s) for s in owner["spans"].values())):
            return False
        spans = owner["spans"]; key = (spans["declaration"]["start"], spans["declaration"]["end"])
        if (key in method_spans
                or not _inside(root["callback_body"], spans["return_statement"])
                or not all(_inside(spans[a], spans[b]) for a,b in (
                    ("return_statement", "object"), ("object", "declaration"), ("declaration", "body")))
                or spans["return_statement"]["start"] >= spans["object"]["start"]
                or spans["declaration"]["start"] >= spans["body"]["start"]):
            return False
        method_spans.add(key)
    used = set(); previous = None
    for i,row in enumerate(evidence["records"]):
        if (not isinstance(row, dict) or type(row.get("call_index")) is not int or row["call_index"] != i
                or type(row.get("owner_index")) is not int or not 0 <= row["owner_index"] < len(evidence["owners"])
                or not isinstance(row.get("spans"), dict)):
            return False
        owner = evidence["owners"][row["owner_index"]]; spans = row["spans"]
        base = {k:v for k,v in row.items() if k not in ("owner_index", "target_name", "argument")}
        if row.get("status") == "unsupported_shape":
            if (set(base) != {"call_index", "status", "reason", "spans"}
                    or "target_name" in row or type(row.get("reason")) is not str
                    or row["reason"] not in UNSUPPORTED | {"non_identifier_callee", "optional_call"}
                    or set(spans) != {"call", "callee"} or not all(valid_span(s) for s in spans.values())
                    or not _inside(spans["call"], spans["callee"])
                    or not _inside(owner["spans"]["body"], spans["call"])):
                return False
        elif (not same_file_target_row_valid(base, valid_span, owner["spans"]["body"])
                or type(row.get("target_name")) is not str or not row["target_name"]
                or row["target_name"] != row["target_name"].strip()):
            return False
        if set(row) != set(base) | {"owner_index", "argument"} | ({"target_name"} if row["status"] == "observed" else set()):
            return False
        position = (spans["call"]["start"], -spans["call"]["end"])
        if previous is not None and position <= previous:
            return False
        previous = position; used.add(row["owner_index"])
    return used == set(range(len(evidence["owners"])))


def scoped_calls_current(evidence, root, outer, *, source_hash, file_size, line_count):
    def valid_span(s):
        return (isinstance(s, dict) and set(s) == {"start", "end", "line", "end_line"}
                and all(type(v) is int for v in s.values()) and type(file_size) is int and type(line_count) is int
                and 0 <= s["start"] < s["end"] <= file_size and 1 <= s["line"] <= s["end_line"] <= line_count)
    return scoped_calls_valid(evidence, root, outer, valid_span, source_hash=source_hash,
        offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)


def normalize_scoped_calls(raw_symbol, content, offset_map=None, context=None):
    if context is None:
        context = (hashlib.sha256(content.encode("utf8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    invalid = {"version": SCOPED_VERSION, "coverage": SCOPED_COVERAGE, "status": "unavailable",
        "reason": "contract_or_identity_invalid", "source_hash": identity, "offset_unit": "utf8_bytes",
        "ast_contract_version": AST_CONTRACT_VERSION, "owner": None, "callback": None,
        "owners": [], "records": [], "call_count": 0, "omitted": 0, "runtime_execution": "not_established"}
    evidence = raw_symbol.get(SCOPED_KEY)
    if (raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or not scoped_calls_valid(evidence, raw_symbol.get(KEY), raw_symbol, valid_span,
                source_hash=identity, offset_unit="utf16_code_units")):
        return invalid
    for row in evidence["records"]:
        if row["status"] == "observed" and not valid_span(row["spans"]["callee"], row["target_name"]):
            return invalid
    result = deepcopy(evidence)
    for row in result["records"]:
        argument = row["argument"]
        valid = scoped_argument_row_valid(row, result["owners"][row["owner_index"]], valid_span)
        if valid and argument["status"] == "observed":
            valid = all(valid_span(argument["spans"][role], argument[name])
                for role,name in (("argument_reference","argument_name"), ("argument_binding","argument_name"),
                                  ("parameter_binding","parameter_name")))
        if not valid:
            row["argument"] = {"call_index": row["call_index"], "status": "unavailable",
                               "reason": "contract_or_identity_invalid"}
    spans = list(scoped_witness_spans(result))
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, [s[k] for s in spans for k in ("start","end")])
    if any(s[k] not in offset_map for s in spans for k in ("start","end")):
        return invalid
    for s in spans:
        s.update(start=offset_map[s["start"]], end=offset_map[s["end"]])
    result.update(offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)
    return result


FIRST_FORMAL_KEY = "direct_returned_callable_first_formal_evidence"
FIRST_FORMAL_VERSION = "v1-returned-owner-first-required-formal"


def first_formal_valid(evidence,parent,outer,valid_span,*,source_hash,offset_unit,ast_contract_version=None):
    fields={"version","status","reason","source_hash","offset_unit","owner",
            "formal_parameter_index","parameter_name","spans"}
    if ast_contract_version is not None: fields.add("ast_contract_version")
    if (not isinstance(evidence,dict) or set(evidence)!=fields
            or evidence["version"]!=FIRST_FORMAL_VERSION or evidence["source_hash"]!=source_hash
            or evidence["offset_unit"]!=offset_unit
            or ast_contract_version is not None and evidence["ast_contract_version"]!=ast_contract_version
            or not returned_callable_valid(parent,outer,valid_span,source_hash=source_hash,
                offset_unit=offset_unit,ast_contract_version=ast_contract_version)):
        return False
    ready=parent["status"] in {"observed","incomplete_scan"}
    if evidence["status"]=="not_applicable":
        return (evidence["reason"]==("first_formal_unsupported" if ready else "returned_owner_unavailable")
            and evidence["owner"]==(parent["owner"] if ready else None)
            and evidence["formal_parameter_index"] is None and evidence["parameter_name"] is None and evidence["spans"]=={})
    if (not ready or evidence["status"]!="observed" or evidence["reason"] is not None
            or evidence["owner"]!=parent["owner"] or type(evidence["formal_parameter_index"]) is not int
            or evidence["formal_parameter_index"]!=0 or not isinstance(evidence["parameter_name"],str)
            or not evidence["parameter_name"] or evidence["parameter_name"]!=evidence["parameter_name"].strip() or not isinstance(evidence["spans"],dict)
            or set(evidence["spans"])!={"parameter_declaration","parameter_binding"}
            or not all(valid_span(s) for s in evidence["spans"].values())):
        return False
    declaration=evidence["spans"]["parameter_declaration"];binding=evidence["spans"]["parameter_binding"]
    return (_inside(parent["owner"],declaration) and _inside(declaration,binding)
        and declaration["start"]==binding["start"] and declaration["end"]<=parent["body"]["start"])


def first_formal_current(evidence,parent,outer,*,source_hash,file_size,line_count):
    def valid(s):
        return (isinstance(s,dict) and set(s)=={"start","end","line","end_line"}
            and all(type(v) is int for v in s.values()) and type(file_size) is int and type(line_count) is int
            and 0<=s["start"]<s["end"]<=file_size and 1<=s["line"]<=s["end_line"]<=line_count)
    return first_formal_valid(evidence,parent,outer,valid,source_hash=source_hash,
        offset_unit="utf8_bytes",ast_contract_version=AST_CONTRACT_VERSION)


def first_formal_spans(evidence):
    if evidence["owner"] is not None: yield evidence["owner"]
    yield from evidence["spans"].values()


def normalize_first_formal(raw,content,offset_map=None,context=None):
    identity,valid=context or (hashlib.sha256(content.encode("utf8")).hexdigest(),_native_utf16_span_validator(content))
    child=raw.get(FIRST_FORMAL_KEY);parent=raw.get(KEY)
    invalid={"version":FIRST_FORMAL_VERSION,"status":"unavailable","reason":"contract_or_identity_invalid"}
    if (raw.get("parserKind",raw.get("parser_kind"))!="typescript_compiler_api"
            or not first_formal_valid(child,parent,raw,valid,source_hash=identity,offset_unit="utf16_code_units")
            or child.get("status")=="observed" and not valid(child["spans"]["parameter_binding"],child["parameter_name"])):
        return invalid
    result=deepcopy(child)
    offsets=[s[k] for s in first_formal_spans(result) for k in ("start","end")]
    mapping=offset_map if offset_map is not None else _utf16_offsets_to_utf8_byte_offsets(content,offsets)
    if any(v not in mapping for v in offsets): return invalid
    for s in first_formal_spans(result): s.update(start=mapping[s["start"]],end=mapping[s["end"]])
    result.update(offset_unit="utf8_bytes",ast_contract_version=AST_CONTRACT_VERSION)
    return result
