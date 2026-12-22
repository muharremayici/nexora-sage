"""Finite stored response-field syntax contract; no source or storage acquisition."""
from copy import deepcopy

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.source_relation_projection import source_relation_record

# A fixed consumer grammar bound; it does not change the producer's lane.
RESPONSE_FIELD_ROLES = frozenset({"fetch", "json", "sink", "argument", "json_binding", "setter_binding"})
RESPONSE_FIELD_MAX_RECORDS = 64


def response_field_stored_problem(evidence, source_hash, valid_span):
    """Validate all stored response-field syntax before any consumer sampling."""
    fields = {"status", "scope", "version", "offset_unit", "ast_contract_version",
              "source_hash", "records", "schema_authority", "runtime_proof"}
    if not isinstance(evidence, dict) or evidence.get("status") != "observed":
        return "producer_evidence_unavailable"
    if (set(evidence) != fields or evidence["scope"] != "existing_response_field_state_candidates"
            or evidence["version"] != "v1-literal-response-field-state"
            or evidence["offset_unit"] != "utf8_bytes" or evidence["ast_contract_version"] != AST_CONTRACT_VERSION
            or evidence["source_hash"] != source_hash or evidence["schema_authority"] != "not_established"
            or evidence["runtime_proof"] != "not_performed"):
        return "stored_contract_or_source_invalid"
    records = evidence["records"]
    if not isinstance(records, list):
        return "stored_records_invalid"
    if len(records) > RESPONSE_FIELD_MAX_RECORDS:
        return "consumer_record_budget_exceeded"
    seen = set()
    for row in records:
        if (not isinstance(row, dict) or set(row) != {"feature", "field_path", "spans"}
                or not isinstance(row["field_path"], list) or not row["field_path"]
                or any(not isinstance(key, str) for key in row["field_path"])
                or not isinstance(row["spans"], dict) or set(row["spans"]) != RESPONSE_FIELD_ROLES):
            return "stored_record_invalid"
        spans = row["spans"]
        if valid_span is None or not all(valid_span(span) for span in spans.values()):
            return "stored_coordinates_invalid"
        sink = spans["sink"]
        if (row["feature"] != f"React:ExternalResponseFieldState:{sink['line']}:{spans['json']['line']}"
                or spans["fetch"]["end"] > spans["json"]["start"]
                or spans["json"]["end"] > sink["start"]
                or spans["setter_binding"]["end"] > sink["start"]
                or not (spans["json"]["start"] <= spans["json_binding"]["start"]
                        < spans["json_binding"]["end"] <= spans["json"]["end"])
                or not (sink["start"] <= spans["argument"]["start"] < spans["argument"]["end"] <= sink["end"])
                or (sink["start"], sink["end"]) in seen):
            return "stored_relation_invalid"
        seen.add((sink["start"], sink["end"]))
    return None


def response_field_relation_record(index, row):
    spans = row["spans"]
    item = source_relation_record(index, {
        "json_value": ("value_binding", spans["json_binding"]),
        "selected_field": ("literal_field_read", spans["argument"]),
        "state_sink": ("call_argument_sink", spans["sink"])},
        [("reads_field", "json_value", "selected_field"), ("passes_to_sink", "selected_field", "state_sink")])
    item["field_path"] = list(row["field_path"])
    item["path_basis"] = "producer_recorded_literal_segments"
    item["sink_role"] = "recorded_react_state_setter_call"
    item["request_span"] = deepcopy(spans["fetch"])
    return item
