"""Finite stored JSON-return syntax; no parser, source or storage acquisition."""
from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.source_relation_projection import source_relation_record

JSON_RETURN_MAX_RECORDS = 64
JSON_RETURN_ROLES = frozenset({"callable", "callable_binding", "body", "fetch", "fetch_binding",
    "json", "json_binding", "response_ref", "return_statement", "return_expression", "selected_expression", "json_ref"})


def json_return_roles(row):
    if not isinstance(row, dict) or type(row.get("return_type_assertion")) is not bool:
        return None
    return JSON_RETURN_ROLES | ({"type_assertion"} if row["return_type_assertion"] else set())


def json_return_stored_problem(evidence, source_hash, valid_span):
    """Validate every recorded return before either sampling or translation."""
    fields = {"status", "scope", "version", "offset_unit", "ast_contract_version", "source_hash",
              "records", "schema_authority", "promise_resolution", "caller_state_binding", "runtime_proof"}
    if not isinstance(evidence, dict) or evidence.get("status") != "observed":
        return "producer_evidence_unavailable"
    if (set(evidence) != fields or evidence["scope"] != "finite_top_level_async_json_return_expression"
            or evidence["version"] != "v1-three-statement-async-json-return"
            or evidence["offset_unit"] != "utf8_bytes" or evidence["ast_contract_version"] != AST_CONTRACT_VERSION
            or evidence["source_hash"] != source_hash or evidence["schema_authority"] != "not_established"
            or evidence["promise_resolution"] != "not_established" or evidence["caller_state_binding"] != "not_established"
            or evidence["runtime_proof"] != "not_performed"):
        return "stored_contract_or_source_invalid"
    records = evidence["records"]
    if not isinstance(records, list):
        return "stored_records_invalid"
    if len(records) > JSON_RETURN_MAX_RECORDS:
        return "consumer_record_budget_exceeded"
    seen = set()
    for row in records:
        if (not isinstance(row, dict) or set(row) != {"callable_name", "callable_kind", "field_path", "return_type_assertion", "spans"}
                or not isinstance(row["callable_name"], str) or not row["callable_name"]
                or row["callable_kind"] not in ("async_function", "const_async_arrow")
                or not isinstance(row["field_path"], list) or any(not isinstance(key, str) for key in row["field_path"])
                or not isinstance(row["spans"], dict) or set(row["spans"]) != json_return_roles(row)):
            return "stored_record_invalid"
        spans = row["spans"]
        if valid_span is None or not all(valid_span(span) for span in spans.values()):
            return "stored_coordinates_invalid"
        if not valid_span(spans["callable_binding"], row["callable_name"]):
            return "stored_callable_witness_invalid"
        containment = [("callable", "callable_binding"), ("callable", "body"), ("body", "fetch"),
            ("body", "json"), ("body", "return_statement"), ("fetch", "fetch_binding"),
            ("json", "json_binding"), ("json", "response_ref"), ("return_statement", "return_expression"),
            ("return_expression", "selected_expression"), ("selected_expression", "json_ref")]
        if row["return_type_assertion"]:
            containment += [("return_expression", "type_assertion"), ("type_assertion", "selected_expression")]
        key = spans["return_statement"]["start"], spans["return_statement"]["end"]
        if (any(not spans[outer]["start"] <= spans[inner]["start"] < spans[inner]["end"] <= spans[outer]["end"]
                for outer, inner in containment)
                or any(spans[left]["end"] > spans[right]["start"] for left, right in
                       [("callable_binding", "body"), ("fetch", "json"), ("json", "return_statement")])
                or key in seen):
            return "stored_relation_invalid"
        seen.add(key)
    return None


def json_return_relation_record(index, row):
    spans = row["spans"]
    item = source_relation_record(index, {
        "json_value": ("value_binding", spans["json_binding"]),
        "selected_return": ("selected_expression", spans["selected_expression"]),
        "return_exit": ("return_statement", spans["return_statement"])},
        [("selects_return_value", "json_value", "selected_return"),
         ("returns_expression", "selected_return", "return_exit")])
    item.update(callable_name=row["callable_name"], callable_kind=row["callable_kind"],
                field_path=list(row["field_path"]), return_type_assertion=row["return_type_assertion"],
                path_basis="producer_recorded_literal_segments")
    return item
