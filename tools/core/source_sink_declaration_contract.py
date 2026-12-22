"""Pure versioned declaration companion guard over existing Atlas result facts."""
from tools.core.atlas_ast_contract import _local_arrow_result_use_record_valid

SINK_DECLARATION_VERSION = "v1-local-sink-declaration-witness"
SINK_DECLARATION_ANCHORS = ("owner", "owner_binding", "call", "sink_call", "sink_callee", "sink_binding")


def sink_declaration_records_valid(evidence, results, outer, valid_span, *,
                                   source_hash, offset_unit, ast_contract_version=None):
    """Validate the entire companion against exact existing result occurrences."""
    import re
    fields = {"status", "version", "offset_unit", "source_hash", "records", "omitted", "runtime_execution"}
    if ast_contract_version is not None:
        fields.add("ast_contract_version")
    if (not isinstance(evidence, dict) or set(evidence) != fields
            or evidence.get("version") != SINK_DECLARATION_VERSION
            or evidence.get("source_hash") != source_hash
            or not isinstance(source_hash, str) or re.fullmatch(r"[0-9a-f]{64}", source_hash) is None
            or evidence.get("offset_unit") != offset_unit
            or (ast_contract_version is not None and evidence.get("ast_contract_version") != ast_contract_version)
            or evidence.get("runtime_execution") != "not_established"
            or evidence.get("status") not in {"observed", "incomplete_scan"}
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed") != (evidence["omitted"] == 0)
            or not isinstance(results, list) or len(results) > 64
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) != len(results)):
        return False
    def key(spans):
        return tuple(spans[k][v] for k in SINK_DECLARATION_ANCHORS for v in ("start", "end", "line", "end_line"))
    expected = {}
    for result in results:
        if not _local_arrow_result_use_record_valid(result, outer, valid_span):
            return False
        identity = key(result["spans"])
        if identity in expected:
            return False
        expected[identity] = result
    seen = set()
    for row in evidence["records"]:
        if (not isinstance(row, dict) or set(row) != {"syntax_kind", "initializer_kind", "spans"}
                or not isinstance(row["syntax_kind"], str)
                or re.fullmatch(r"typescript\.SyntaxKind\.[A-Za-z][A-Za-z0-9]*", row["syntax_kind"]) is None
                or not isinstance(row["spans"], dict)):
            return False
        spans = row["spans"]
        roles = set(SINK_DECLARATION_ANCHORS) | {"declaration"}
        if row["initializer_kind"] is not None:
            if (not isinstance(row["initializer_kind"], str)
                    or re.fullmatch(r"typescript\.SyntaxKind\.[A-Za-z][A-Za-z0-9]*", row["initializer_kind"]) is None):
                return False
            roles.add("declaration_initializer")
        if set(spans) != roles or not all(valid_span(span) for span in spans.values()):
            return False
        identity = key(spans)
        if identity not in expected or identity in seen:
            return False
        seen.add(identity)
        pairs = [("declaration", "sink_binding")]
        if row["initializer_kind"] is not None:
            pairs.append(("declaration", "declaration_initializer"))
            if spans["sink_binding"]["end"] > spans["declaration_initializer"]["start"]:
                return False
        if not all(spans[a]["start"] <= spans[b]["start"] < spans[b]["end"] <= spans[a]["end"]
                   and spans[a]["line"] <= spans[b]["line"] <= spans[b]["end_line"] <= spans[a]["end_line"]
                   for a, b in pairs):
            return False
    return True



SINK_PARAMETER_USE_VERSION = "v1-local-sink-parameter-forwarding-witness"
SINK_PARAMETER_UNSUPPORTED_REASONS = frozenset({
    "unsupported_declaration_kind", "unsupported_callable_form", "unsupported_body_form",
    "unsupported_callable_modifiers", "unsupported_parameter_form", "unsupported_forward_call",
    "parameter_binding_unavailable",
})
SINK_PARAMETER_USE_ROLES = frozenset({
    "callable", "callable_body", "parameter", "parameter_binding", "statement",
    "forward_call", "forward_callee", "parameter_reference",
})


def sink_parameter_use_records_valid(evidence, declarations, result_lane, outer, valid_span, *,
                                     source_hash, offset_unit, ast_contract_version=None):
    """Align full upstream contracts and every outcome before projecting positions."""
    if not isinstance(result_lane, dict):
        return False
    results = result_lane.get("records")
    if not sink_declaration_records_valid(declarations, results, outer, valid_span,
            source_hash=source_hash, offset_unit=offset_unit, ast_contract_version=ast_contract_version):
        return False
    if (set(result_lane) != set(declarations)
            or result_lane.get("version") != "v1-immediate-async-const-arrow-guarded-result-argument"
            or any(type(result_lane[k]) is not type(declarations[k]) or result_lane[k] != declarations[k]
                   for k in declarations if k not in {"version", "records"})):
        return False
    if (not isinstance(evidence, dict) or set(evidence) != set(declarations)
            or evidence.get("version") != SINK_PARAMETER_USE_VERSION
            or any(type(evidence[k]) is not type(declarations[k]) or evidence[k] != declarations[k]
                   for k in declarations if k not in {"version", "records"})
            or not isinstance(evidence.get("records"), list)
            or len(evidence["records"]) != len(declarations["records"])):
        return False
    def key(spans):
        return tuple(spans[k][v] for k in SINK_DECLARATION_ANCHORS for v in ("start", "end", "line", "end_line"))
    parents = {key(row["spans"]): row for row in declarations["records"]}
    arguments = {key(row["spans"]): row["spans"]["argument"] for row in results}
    seen = set()
    for row in evidence["records"]:
        if not isinstance(row, dict) or not isinstance(row.get("spans"), dict):
            return False
        spans = row["spans"]
        if not set(SINK_DECLARATION_ANCHORS) <= spans.keys() or not all(valid_span(span) for span in spans.values()):
            return False
        identity = key(spans)
        if identity not in parents or identity in seen:
            return False
        seen.add(identity)
        parent = parents[identity]
        if (any(spans.get(k) != v for k, v in parent["spans"].items())
                or spans.get("sink_argument") != arguments[identity]):
            return False
        roles = set(parent["spans"]) | {"sink_argument"}
        if row.get("status") == "unsupported_shape":
            if (set(row) != {"status", "reason", "spans"} or set(spans) != roles
                    or not isinstance(row["reason"], str) or row["reason"] not in SINK_PARAMETER_UNSUPPORTED_REASONS):
                return False
            continue
        if (row.get("status") != "observed"
                or set(row) != {"status", "callable_kind", "statement_kind", "argument_index", "parameter_index", "spans"}
                or set(spans) != roles | SINK_PARAMETER_USE_ROLES
                or type(row["argument_index"]) is not int or row["argument_index"] != 0
                or type(row["parameter_index"]) is not int or row["parameter_index"] != 0
                or not isinstance(row["statement_kind"], str) or row["statement_kind"] not in {"expression", "return"}):
            return False
        kind = row["callable_kind"]
        if kind == "function_declaration":
            if (parent["syntax_kind"] != "typescript.SyntaxKind.FunctionDeclaration"
                    or parent["initializer_kind"] is not None or spans["callable"] != spans["declaration"]):
                return False
        elif kind in ("const_arrow", "const_function_expression"):
            expected = "typescript.SyntaxKind." + ("ArrowFunction" if kind == "const_arrow" else "FunctionExpression")
            if (parent["syntax_kind"] != "typescript.SyntaxKind.VariableDeclaration"
                    or parent["initializer_kind"] != expected
                    or spans["callable"] != spans["declaration_initializer"]):
                return False
        else:
            return False
        pairs = [("declaration", "callable"), ("callable", "callable_body"), ("callable", "parameter"),
                 ("parameter", "parameter_binding"), ("callable_body", "statement"),
                 ("statement", "forward_call"), ("forward_call", "forward_callee"),
                 ("forward_call", "parameter_reference")]
        if (not all(spans[a]["start"] <= spans[b]["start"] < spans[b]["end"] <= spans[a]["end"]
                    and spans[a]["line"] <= spans[b]["line"] <= spans[b]["end_line"] <= spans[a]["end_line"]
                    for a, b in pairs)
                or spans["parameter"]["start"] != spans["parameter_binding"]["start"]
                or spans["parameter"]["end"] > spans["callable_body"]["start"]
                or not spans["callable_body"]["start"] < spans["statement"]["start"]
                or not spans["statement"]["end"] < spans["callable_body"]["end"]
                or spans["forward_call"]["start"] != spans["forward_callee"]["start"]
                or spans["forward_callee"]["end"] >= spans["parameter_reference"]["start"]
                or spans["parameter_reference"]["end"] >= spans["forward_call"]["end"]
                or ((spans["statement"]["start"] == spans["forward_call"]["start"])
                    != (row["statement_kind"] == "expression"))):
            return False
    return True

SINK_FORWARD_TARGET_VERSION = "v1-local-sink-forward-call-target-witness"
SINK_FORWARD_TARGET_REASONS = frozenset({
    "target_unbound", "target_declarations_ambiguous", "target_foreign_source",
    "target_declaration_unsupported", "target_callable_body_unavailable", "target_binding_unsupported",
})


def _sink_anchor_key(spans):
    return tuple(spans[k][v] for k in SINK_DECLARATION_ANCHORS
                 for v in ("start", "end", "line", "end_line"))


def _forward_companion_rows(evidence, parameters, declarations, result_lane, outer, valid_span, *,
                            version, source_hash, offset_unit, ast_contract_version):
    """Own complete header and exact observed-parent alignment for both companions."""
    if (not sink_parameter_use_records_valid(parameters, declarations, result_lane, outer, valid_span,
            source_hash=source_hash, offset_unit=offset_unit, ast_contract_version=ast_contract_version)
            or parameters["status"] != "observed" or parameters["omitted"] != 0
            or not isinstance(evidence, dict) or set(evidence) != set(parameters)
            or evidence.get("version") != version
            or any(type(evidence[k]) is not type(parameters[k]) or evidence[k] != parameters[k]
                   for k in parameters if k not in {"version", "records"})
            or not isinstance(evidence.get("records"), list)):
        return None
    parents = {_sink_anchor_key(row["spans"]): row for row in parameters["records"] if row["status"] == "observed"}
    if len(evidence["records"]) != len(parents):
        return None
    seen = set()
    aligned = []
    for row in evidence["records"]:
        if not isinstance(row, dict) or not isinstance(row.get("spans"), dict):
            return None
        spans = row["spans"]
        if not set(SINK_DECLARATION_ANCHORS) <= spans.keys() or not all(valid_span(span) for span in spans.values()):
            return None
        identity = _sink_anchor_key(spans)
        if identity not in parents or identity in seen:
            return None
        seen.add(identity)
        parent = parents[identity]["spans"]
        if any(spans.get(k) != v for k, v in parent.items()):
            return None
        aligned.append((row, parent))
    return aligned


def sink_forward_target_records_valid(evidence, parameters, declarations, result_lane, outer, valid_span, *,
                                      source_hash, offset_unit, ast_contract_version=None):
    """Align the complete observed-parent set, with target spans in the file plane."""
    aligned = _forward_companion_rows(evidence, parameters, declarations, result_lane, outer, valid_span,
        version=SINK_FORWARD_TARGET_VERSION, source_hash=source_hash, offset_unit=offset_unit,
        ast_contract_version=ast_contract_version)
    if aligned is None:
        return False
    for row, parent in aligned:
        spans = row["spans"]
        if row.get("status") == "unresolved":
            if (set(row) != {"status", "reason", "spans"} or set(spans) != set(parent)
                    or not isinstance(row["reason"], str) or row["reason"] not in SINK_FORWARD_TARGET_REASONS):
                return False
            continue
        if (row.get("status") != "observed" or set(row) != {"status", "syntax_kind", "initializer_kind", "spans"}):
            return False
        roles = set(parent) | {"target_declaration", "target_binding"}
        kind, initializer = row["syntax_kind"], row["initializer_kind"]
        if kind == "typescript.SyntaxKind.FunctionDeclaration":
            if initializer is not None:
                return False
        elif kind == "typescript.SyntaxKind.VariableDeclaration":
            if initializer not in ("typescript.SyntaxKind.ArrowFunction", "typescript.SyntaxKind.FunctionExpression"):
                return False
            roles.add("target_initializer")
        else:
            return False
        if set(spans) != roles:
            return False
        declaration, binding = spans["target_declaration"], spans["target_binding"]
        if not (declaration["start"] <= binding["start"] < binding["end"] <= declaration["end"]
                and declaration["line"] <= binding["line"] <= binding["end_line"] <= declaration["end_line"]):
            return False
        if initializer is not None:
            value = spans["target_initializer"]
            if not (binding["start"] == declaration["start"] and binding["end"] < value["start"]
                    and value["end"] <= declaration["end"]
                    and declaration["line"] <= value["line"] <= value["end_line"] <= declaration["end_line"]):
                return False
        elif declaration["start"] >= binding["start"]:
            return False
    return True


SINK_FORWARD_IMPORT_VERSION = "v1-local-sink-forward-named-import-witness"
SINK_FORWARD_IMPORT_REASONS = {
    "import_binding_unbound", "import_declarations_ambiguous", "import_foreign_source",
    "not_named_value_import", "type_only_import", "import_statement_unsupported",
    "import_binding_unsupported", "import_name_unsupported",
}
SINK_FORWARD_IMPORT_ROLES = {
    "import_statement", "import_specifier", "import_binding", "imported_name", "module_specifier",
}


def sink_forward_import_records_valid(evidence, parameters, declarations, result_lane, outer, valid_span, *,
                                      source_hash, offset_unit, ast_contract_version=None):
    """Qualify local import syntax; never resolve the named foreign export."""
    aligned = _forward_companion_rows(evidence, parameters, declarations, result_lane, outer, valid_span,
        version=SINK_FORWARD_IMPORT_VERSION, source_hash=source_hash, offset_unit=offset_unit,
        ast_contract_version=ast_contract_version)
    if aligned is None:
        return False
    for row, parent in aligned:
        spans = row["spans"]
        if row.get("status") == "unresolved":
            if (set(row) != {"status", "reason", "spans"} or set(spans) != set(parent)
                    or not isinstance(row["reason"], str) or row["reason"] not in SINK_FORWARD_IMPORT_REASONS):
                return False
            continue
        if (row.get("status") != "observed"
                or set(row) != {"status", "syntax_kind", "module_source", "local_name", "imported_name", "aliased", "spans"}
                or row["syntax_kind"] != "typescript.SyntaxKind.ImportSpecifier"
                or any(not isinstance(row[k], str) or not row[k] for k in ("module_source", "local_name", "imported_name"))
                or type(row["aliased"]) is not bool
                or set(spans) != set(parent) | SINK_FORWARD_IMPORT_ROLES):
            return False
        statement, specifier, binding, imported, module = (spans[k] for k in
            ("import_statement", "import_specifier", "import_binding", "imported_name", "module_specifier"))
        def contains(outer, inner):
            return (outer["start"] <= inner["start"] < inner["end"] <= outer["end"]
                    and outer["line"] <= inner["line"] <= inner["end_line"] <= outer["end_line"])
        if (not contains(statement, specifier) or not contains(statement, module)
                or not contains(specifier, binding) or not contains(specifier, imported)
                or not statement["start"] < specifier["start"] < specifier["end"] < module["start"]):
            return False
        if row["aliased"]:
            if not (specifier["start"] == imported["start"] and imported["end"] < binding["start"]
                    and specifier["end"] == binding["end"]):
                return False
        elif not (row["local_name"] == row["imported_name"] and specifier == binding == imported):
            return False
    return True
