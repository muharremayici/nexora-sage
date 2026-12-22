"""Bounded returned-callable source associations over one held query frame."""
from copy import deepcopy
from typing import NamedTuple

from tools.core.atlas_typescript_inputs import auxiliary_context_identity
from tools.core.returned_callable_source_contract import (
    KEY, COVERAGE_KEY, ROW_LIMIT, returned_callable_current, returned_coverage_current,
)
from tools.core.source_relation_projection import source_relation_record

VIEW = "source_returned_callable_relations"
KINDS = {"Function", "Arrow", "Hook", "Component"}


class ReturnedCallableOrigin(NamedTuple):
    record: dict
    symbol: dict
    symbol_index: int
    evidence: dict
    call: dict
    call_index: int
    parameter_bindings: list | None = None
    parameter_binding_index: int | None = None
    parameter_binding: dict | None = None


class _Exhausted(Exception):
    pass


class _Work:
    def __init__(self, budget, used=0):
        self.budget, self.used = budget, used

    def try_spend(self, count):
        if type(count) is not int or count < 0 or self.used + count > self.budget:
            return False
        self.used += count
        return True

    def spend(self, count):
        if not self.try_spend(count):
            raise _Exhausted


def _span(row):
    return {key: row.get(key) for key in ("start", "end", "line", "end_line")}


def _guard_work(evidence):
    bindings = evidence.get("outer_parameter_bindings")
    return 1 + len(evidence["records"]) + (len(bindings) if isinstance(bindings, list) else 0)


def _view():
    return {"status": "unavailable", "reason": "returned_callable_context_unavailable", "records": [],
        "record_count": None, "shown": 0, "omitted": None, "visited_records": 0,
        "record_count_semantics": "observed_matching_candidates_only_not_all_callers",
        "coverage": "direct_return_anonymous_callable_own_body_identifier_calls",
        "offset_unit": "utf8_bytes", "scan_complete": False, "candidate_completeness": "not_established",
        "whole_graph_completeness": "not_established", "runtime_execution": "not_performed",
        "callback_invocation": "not_established", "outer_invokes_callee": "not_established",
        "capture_value_transfer": "not_established", "mutation_authority": "none", "withheld_reasons": {}}


def _withhold(view, reason):
    reasons = view["withheld_reasons"]
    reasons[reason] = reasons.get(reason, 0) + 1


def _origin_current(origin, files, target):
    if (not isinstance(origin, ReturnedCallableOrigin) or not isinstance(files, dict) or not isinstance(target, dict)
            or any(not isinstance(value, dict) for value in (origin.record, origin.symbol, origin.evidence, origin.call))):
        return False
    ref = target.get("atlas_ref")
    rel = ref.partition("::")[2] if isinstance(ref, str) else None
    symbols = origin.record.get("symbols"); rows = origin.evidence.get("records")
    current = (files.get(rel) is origin.record and isinstance(symbols, list)
            and type(origin.symbol_index) is int and 0 <= origin.symbol_index < len(symbols)
            and symbols[origin.symbol_index] is origin.symbol and origin.symbol.get(KEY) is origin.evidence
            and isinstance(rows, list) and type(origin.call_index) is int
            and 0 <= origin.call_index < len(rows) and rows[origin.call_index] is origin.call
            and origin.call.get("call_index") == origin.call_index)
    if not current:
        return False
    if origin.call.get("family") != "outer_parameter":
        return (origin.parameter_bindings is None and origin.parameter_binding_index is None
                and origin.parameter_binding is None)
    bindings = origin.evidence.get("outer_parameter_bindings"); index = origin.parameter_binding_index
    return (isinstance(bindings, list) and bindings is origin.parameter_bindings and type(index) is int
            and 0 <= index < len(bindings) and bindings[index] is origin.parameter_binding
            and type(origin.call.get("parameter_binding_index")) is int
            and origin.call["parameter_binding_index"] == index)


def prepare_returned_callable_relations(focus, query, *, primary_basis, limit, budget):
    """Reserve bounded endpoint work; only projection can admit a source relation."""
    from tools.core.state_flow import _focus_relation_primary_basis_valid, _focus_import_reference_candidates
    view = _view()
    planned = {"view": view, "entries": [], "context": query, "primary_basis": primary_basis,
               "reserved_records": 0, "scoped_roots": []}
    if (type(limit) is not int or not 0 < limit <= ROW_LIMIT or type(budget) is not int or budget < 1
            or not isinstance(query, dict) or not isinstance(query.get("files"), dict)
            or not isinstance(query.get("project_data"), dict)
            or query["project_data"].get("files") is not query["files"]
            or not isinstance(query.get("file_index"), dict)
            or not isinstance(query.get("returned_importer_rows"), list)
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"
            or not _focus_relation_primary_basis_valid(primary_basis)):
        return planned
    files = query["files"]; selected = query.get("root_symbol"); selected_record = query.get("root_record")
    target = focus.get("target"); project = query.get("project")
    ref = target.get("atlas_ref") if isinstance(target, dict) else None
    if (not isinstance(ref, str) or not ref.startswith(str(project) + "::")
            or files.get(ref.partition("::")[2]) is not selected_record
            or not isinstance(selected, dict) or selected.get("type") not in KINDS
            or project != focus.get("selector", {}).get("project")):
        return planned
    work = _Work(budget); matched = 0; unknown = False; seen = set(); owner_candidates = []
    view.update(status="partial", reason="returned_callable_candidates_require_qualification", record_count=0, omitted=0)
    rows = [(ref.partition("::")[2], selected_record), *query["returned_importer_rows"]]
    try:
        for rel, record in rows:
            work.spend(1)
            if rel in seen:
                continue
            seen.add(rel)
            if files.get(rel) is not record or not isinstance(record, dict):
                unknown = True; _withhold(view, "retained_file_unavailable"); continue
            parser = record.get("parser_evidence", {})
            if (not isinstance(parser, dict) or not returned_coverage_current(record.get(COVERAGE_KEY), record.get("hash"),
                    parser_status=parser.get("status")) or parser.get("status") != "observed"):
                unknown = True; _withhold(view, "current_returned_callable_coverage_unavailable"); continue
            symbols = record.get("symbols")
            if not isinstance(symbols, list):
                unknown = True; _withhold(view, "symbol_inventory_unavailable"); continue
            candidates = []
            for symbol_index, symbol in enumerate(symbols):
                work.spend(1)
                if not isinstance(symbol, dict) or symbol.get("type") not in KINDS:
                    continue
                evidence = symbol.get(KEY)
                calls = evidence.get("records") if isinstance(evidence, dict) else None
                if (not isinstance(calls, list) or len(calls) > ROW_LIMIT
                        or evidence.get("status") not in ("observed", "incomplete_scan", "not_applicable")):
                    unknown = True; _withhold(view, "returned_callable_carrier_unavailable"); continue
                # Authenticate even empty/nonmatching carriers before claiming a
                # completed finite scan. Projection rechecks after qualification.
                work.spend(_guard_work(evidence))
                if not returned_callable_current(evidence, symbol, source_hash=record.get("hash"),
                        file_size=record.get("size"), line_count=record.get("loc")):
                    unknown = True; _withhold(view, "returned_callable_carrier_invalid"); continue
                if record is selected_record and evidence.get("status") in ("observed","incomplete_scan"):
                    # Retain exact roots from this existing scan; inspect the optional lane only after older views fit.
                    planned["scoped_roots"].append((record, symbol, symbol_index, evidence))
                if evidence.get("status") == "incomplete_scan":
                    unknown = True; _withhold(view, "returned_callable_prefix_only")
                for call_index, call in enumerate(calls):
                    work.spend(1)
                    if not isinstance(call, dict) or call.get("status") != "observed":
                        continue
                    family = call.get("family"); spans = call.get("spans")
                    same_file = (family == "same_file" and record is selected_record
                        and call.get("target_name") == selected.get("name") and isinstance(spans, dict)
                        and spans.get("target_declaration") == _span(selected))
                    imported = (family == "named_import" and record is not selected_record
                        and selected.get("exported") is True and selected.get("export_kind") == "named"
                        and isinstance(call.get("binding"), dict)
                        and call["binding"].get("importedName") == selected.get("name"))
                    owner_parameter = (family == "outer_parameter" and record is selected_record and symbol is selected)
                    if not (same_file or imported or owner_parameter):
                        continue
                    matched += 1
                    if ((owner_parameter and len(owner_candidates) >= limit)
                            or (not owner_parameter and len(planned["entries"]) + len(candidates) >= limit)):
                        _withhold(view, "returned_callable_item_limit"); continue
                    workspace = record.get("workspace_rel") or rel
                    endpoint = {"atlas_ref": f"{project}::{rel}", "target_ref": f"{project}::{workspace}",
                        "target_file": workspace, "source_hash": record.get("hash"), "symbol": symbol.get("name")}
                    bindings = evidence["outer_parameter_bindings"] if owner_parameter else None
                    binding_index = call["parameter_binding_index"] if owner_parameter else None
                    entry = {"origin": ReturnedCallableOrigin(record, symbol, symbol_index, evidence, call, call_index,
                                 bindings, binding_index, bindings[binding_index] if owner_parameter else None),
                             "target": endpoint, "target_record": record}
                    (owner_candidates if owner_parameter else candidates).append(entry)
            imported_entries = [e for e in candidates if e["origin"].call.get("family") == "named_import"]
            if imported_entries:
                import_ids = {id(e) for e in imported_entries}
                imports = record.get("import_records")
                if not isinstance(imports, list):
                    unknown = True; _withhold(view, "stored_import_inventory_unavailable")
                    candidates = [e for e in candidates if id(e) not in import_ids]
                else:
                    # The existing module lookup consumes one batch over this file.
                    if len(imports) + len(imported_entries) > budget - work.used:
                        raise _Exhausted
                    modules = _focus_import_reference_candidates(record,
                        [e["origin"].call["binding"] for e in imported_entries], query["file_index"],
                        len(imported_entries), budget-work.used)
                    work.spend(modules["visited_records"])
                    for entry, module in zip(imported_entries, modules["items"]):
                        entry["module"] = module
                    candidates = [e for e in candidates if id(e) not in import_ids or (
                        e.get("module", {}).get("status") == "target_candidate"
                        and e["module"].get("target", {}).get("atlas_ref") == ref)]
                    if len(candidates) < len(imported_entries):
                        unknown = True; _withhold(view, "exact_import_module_association_unavailable")
            planned["entries"].extend(candidates)
        # Preserve older selected-callee witnesses before this new owner role.
        slots = limit - len(planned["entries"])
        planned["entries"].extend(owner_candidates[:slots])
        for _ in owner_candidates[slots:]:
            _withhold(view, "returned_callable_item_limit")
        view["scan_complete"] = not unknown
    except _Exhausted:
        unknown = True; _withhold(view, "returned_callable_shared_work_limit")
    view.update(record_count=matched, omitted=matched, visited_records=work.used)
    # Reserve guard, export and presentation work before acquiring peer endpoints.
    reservation = (work.used + 1 + len({e["target"]["atlas_ref"] for e in planned["entries"]})
                   + sum(3 + _guard_work(e["origin"].evidence) + 48 for e in planned["entries"]))
    if any(e["origin"].call.get("family") == "named_import" for e in planned["entries"]):
        reservation += len(selected_record.get("symbols", []))
    if reservation > budget:
        planned["entries"] = []; unknown = True
        _withhold(view, "returned_callable_qualification_work_limit")
    planned.update(reserved_records=reservation, scope_unknown=unknown)
    return planned


def _returned_relation_record(index, origin, selected, basis, selected_basis):
    witness = origin.call
    spans = witness["spans"]
    parameter = witness["family"] == "outer_parameter"
    implicit = origin.evidence["return_kind"] == "implicit_arrow_expression"
    return_kind = "arrow_expression_body" if implicit else "return_statement"
    return_span = origin.evidence["return_expression"] if implicit else origin.evidence["return_statement"]
    occurrences = {"outer_callable": ("callable_declaration", origin.evidence["owner"]),
        "return_site": (return_kind, return_span),
        "returned_callable": ("anonymous_callable", origin.evidence["callback"]),
        "call": ("call_expression", spans["call"]), "callee": ("identifier_reference", spans["callee"])}
    if not parameter:
        occurrences["target_callable"] = ("callable_declaration", _span(selected))
    links = [("contains_implicit_return_expression" if implicit else "contains_return", "outer_callable", "return_site"),
        ("implicitly_returns_callable" if implicit else "lexically_returns_callable", "return_site", "returned_callable"),
        ("contains_call", "returned_callable", "call"), ("callee_token", "call", "callee")]
    if parameter:
        parameter_spans = origin.parameter_binding["spans"]
        occurrences.update(parameter_declaration=("parameter_declaration", parameter_spans["parameter_declaration"]),
                           parameter_binding=("declaration_binding", parameter_spans["parameter_binding"]))
        links += [("declares_parameter", "outer_callable", "parameter_declaration"),
            ("declares_binding", "parameter_declaration", "parameter_binding"),
            ("lexical_outer_parameter_binding", "callee", "parameter_binding")]
    elif witness["family"] == "named_import":
        occurrences.update(import_binding=("declaration_binding", spans["import_binding"]),
                           module_specifier=("module_literal_token", spans["module_specifier"]))
        links += [("lexical_named_import_binding", "callee", "import_binding"),
            ("declared_module", "import_binding", "module_specifier"),
            ("indexed_import_export_association", "import_binding", "target_callable")]
    else:
        occurrences["target_binding"] = ("declaration_binding", spans["target_binding"])
        links += [("same_file_callable_binding", "callee", "target_binding"),
                  ("declares_callable", "target_binding", "target_callable")]
    record = source_relation_record(index, occurrences, links,
        endpoint_basis={role: selected_basis if role == "target_callable" else basis for role in occurrences})
    record.update(source_call_ordinal=origin.call_index, source_symbol_ordinal=origin.symbol_index,
                  target_family=witness["family"], outer_symbol=origin.symbol["name"])
    if parameter:
        record.update(query_role="selected_outer_owner", parameter_name=witness["parameter_name"],
            source_parameter_binding_index=origin.parameter_binding_index,
            parameter_index_semantics="local_witness_catalogue_not_argument_position")
    else:
        record["target_symbol"] = selected["name"]
    return record


def project_returned_callable_relations(planned, focus, source_statuses, *, primary_basis, primary_matches, budget):
    from tools.core.state_flow import (
        _focus_relation_primary_basis_valid, _focus_relation_source_basis, _focus_direct_export,
    )
    view = deepcopy(planned["view"]); query = planned["context"]
    # Qualification already happened through the existing endpoint owner.
    # Count actual logical requests returned, not the earlier reservation.
    if isinstance(primary_matches, dict):
        view["visited_records"] += len(primary_matches)
    if view["record_count"] is None:
        return view
    files = query["files"]; selected_record = query["root_record"]; selected = query["root_symbol"]
    selected_basis = _focus_relation_source_basis(focus, files, source_statuses, focus.get("target"))
    if (not _focus_relation_primary_basis_valid(primary_basis) or primary_basis != planned["primary_basis"]
            or selected_basis is None or focus.get("source_binding") != "snapshot_and_live_match"
            or type(budget) is not int or budget < planned["reserved_records"]):
        view.update(reason="returned_callable_selected_source_primary_or_budget_unavailable")
        return view
    if planned["entries"] and primary_matches.get(focus["target"]["atlas_ref"]) is not True:
        view.update(reason="returned_callable_selected_primary_unavailable")
        return view
    work = _Work(budget, view["visited_records"]); guards = {}; exports = {}; export_index = {}
    identity = auxiliary_context_identity(query["project_data"].get("typescript_auxiliary_inputs"))
    try:
        for entry in planned["entries"]:
            work.spend(1)
            origin = entry["origin"]; endpoint = entry["target"]; ref = endpoint["atlas_ref"]
            basis = _focus_relation_source_basis(focus, files, source_statuses, endpoint)
            if (not _origin_current(origin, files, endpoint) or primary_matches.get(ref) is not True or basis is None):
                _withhold(view, "returned_callable_origin_or_peer_primary_unavailable"); continue
            key = (ref, origin.symbol_index)
            if key not in guards:
                work.spend(_guard_work(origin.evidence))
                guards[key] = returned_callable_current(origin.evidence, origin.symbol,
                    source_hash=origin.record.get("hash"), file_size=origin.record.get("size"),
                    line_count=origin.record.get("loc"))
            if not guards[key] or origin.call.get("status") != "observed":
                _withhold(view, "returned_callable_exact_witness_unavailable"); continue
            witness = origin.call; spans = witness["spans"]
            parameter = witness["family"] == "outer_parameter"
            if parameter:
                if origin.record is not selected_record or origin.symbol is not selected:
                    _withhold(view, "returned_callable_selected_owner_unavailable"); continue
            elif witness["family"] == "named_import":
                if (not identity or origin.record.get("auxiliary_input_identity") != identity
                        or selected_record.get("auxiliary_input_identity") != identity):
                    _withhold(view, "returned_callable_resolution_context_unavailable"); continue
                export_key = witness["binding"]["importedName"]
                if export_key not in exports:
                    orientation, record, symbol = _focus_direct_export(entry["module"], export_key, files,
                        query["project"], export_index, {selected["name"]}, budget-work.used)
                    work.spend(orientation["visited_records"])
                    exports[export_key] = (orientation, record, symbol)
                orientation, record, symbol = exports[export_key]
                if orientation.get("status") != "target_candidate" or record is not selected_record or symbol is not selected:
                    _withhold(view, "returned_callable_exact_export_unavailable"); continue
            elif (origin.record is not selected_record or witness["target_name"] != selected.get("name")
                    or spans["target_declaration"] != _span(selected)):
                _withhold(view, "returned_callable_same_file_occurrence_unavailable"); continue
            record = _returned_relation_record(len(view["records"]), origin, selected, basis, selected_basis)
            work.spend(2*len(record["nodes"])+len(record["relations"]))
            view["records"].append(record)
    except _Exhausted:
        _withhold(view, "returned_callable_shared_work_limit")
    view.update(shown=len(view["records"]), omitted=view["record_count"]-len(view["records"]),
        visited_records=work.used, basis=dict(primary_basis),
        status="observed" if view["scan_complete"] and len(view["records"]) == view["record_count"] else "partial",
        reason="lexical_return_and_inner_call_association_only")
    if not view["records"] and planned.get("scope_unknown"):
        view.update(status="unavailable", reason="returned_callable_scope_or_work_unavailable")
    return view


def _scoped_relation_record(index, root, owner, row, symbol_index, selected, basis, argument_status):
    from tools.core.source_direct_call_contract import argument_relation_parts
    spans, shape = row["spans"], owner["spans"]
    implicit = root["return_kind"] == "implicit_arrow_expression"
    occurrences = {"outer_callable": ("callable_declaration", root["owner"]),
        "return_site": ("arrow_expression_body" if implicit else "return_statement",
                        root["return_expression"] if implicit else root["return_statement"]),
        "returned_callable": ("anonymous_callable", root["callback"]),
        "object_return": ("return_statement", shape["return_statement"]),
        "returned_object": ("object_literal", shape["object"]),
        "method": ("method_declaration", shape["declaration"]),
        "call": ("call_expression", spans["call"]),
        "callee": ("identifier_reference", spans["callee"]),
        "target_binding": ("declaration_binding", spans["target_binding"])}
    target_role = "outer_callable" if spans["target_declaration"] == root["owner"] else "target_callable"
    if target_role == "target_callable":
        occurrences[target_role] = ("callable_declaration", spans["target_declaration"])
    links = [("contains_implicit_return_expression" if implicit else "contains_return", "outer_callable", "return_site"),
        ("implicitly_returns_callable" if implicit else "lexically_returns_callable", "return_site", "returned_callable"),
        ("contains_return", "returned_callable", "object_return"),
        ("lexically_returns_object", "object_return", "returned_object"),
        ("declares_method", "returned_object", "method"), ("contains_own_body_call", "method", "call"),
        ("callee_token", "call", "callee"), ("same_file_callable_binding", "callee", "target_binding"),
        ("declares_callable", "target_binding", target_role)]
    if argument_status["status"] == "observed":
        added, edges = argument_relation_parts(row["argument"])
        occurrences.update(added); links += edges
    item = source_relation_record(index, occurrences, links, endpoint_basis={k:basis for k in occurrences})
    item.update(source_symbol_ordinal=symbol_index, source_call_ordinal=row["call_index"],
        source_method_ordinal=row["owner_index"], method_index_semantics="local_occurrence_not_runtime_property",
        method_name=owner["name"], argument_binding=deepcopy(argument_status))
    return item


def project_scoped_method_calls(planned, focus, source_statuses, *, primary_basis, primary_matches, limit, budget):
    """Late same-file scoped facet over exact roots retained by the existing scan."""
    from tools.core.returned_callable_source_contract import (
        SCOPED_KEY, SCOPED_COVERAGE, scoped_calls_current, scoped_argument_row_valid,
    )
    from tools.core.state_flow import _focus_relation_primary_basis_valid, _focus_relation_source_basis
    view = {"status": "unavailable", "reason": "scoped_method_context_unavailable", "records": [],
        "record_count": None, "shown": 0, "omitted": None, "visited_records": 0,
        "coverage": SCOPED_COVERAGE, "record_count_semantics": "observed_matching_candidates_only_not_all_callers",
        "runtime_execution": "not_performed",
        "argument_value_transfer": "not_established", "receiver_resolution": "not_established",
        "whole_graph_completeness": "not_established", "mutation_authority": "none", "withheld_reasons": {}}
    if (not isinstance(planned, dict) or type(budget) is not int or budget < 1
            or type(limit) is not int or not 0 < limit <= ROW_LIMIT
            or not _focus_relation_primary_basis_valid(primary_basis) or primary_basis != planned.get("primary_basis")
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"):
        return view
    query = planned["context"]; files = query.get("files"); record = query.get("root_record")
    selected = query.get("root_symbol"); ref = focus.get("target", {}).get("atlas_ref")
    basis = _focus_relation_source_basis(focus, files, source_statuses, focus.get("target"))
    if (basis is None or not isinstance(primary_matches, dict) or primary_matches.get(ref) is not True
            or not isinstance(files, dict) or files.get(str(ref).partition("::")[2]) is not record
            or not isinstance(selected, dict) or not isinstance(record, dict)):
        return view
    symbols = record.get("symbols")
    if not isinstance(symbols, list) or sum(s is selected for s in symbols) != 1:
        return view
    work = _Work(budget); count = 0; unknown = False
    def valid_span(s):
        return (isinstance(s, dict) and set(s) == {"start","end","line","end_line"}
                and all(type(v) is int for v in s.values())
                and 0 <= s["start"] < s["end"] <= record.get("size", -1)
                and 1 <= s["line"] <= s["end_line"] <= record.get("loc", -1))
    try:
        # Bind the selected destination catalogue independently, without a second source/Atlas acquisition.
        work.spend(1)
        destination = selected.get(KEY)
        bindings = destination.get("outer_parameter_bindings") if isinstance(destination, dict) else None
        destination_valid = (isinstance(bindings, list) and len(bindings) <= ROW_LIMIT)
        if destination_valid:
            work.spend(_guard_work(destination))
            destination_valid = returned_callable_current(destination, selected, source_hash=record.get("hash"),
                file_size=record.get("size"), line_count=record.get("loc"))
        for origin_record, symbol, symbol_index, root in planned.get("scoped_roots", []):
            work.spend(1)
            if (origin_record is not record or not isinstance(symbols, list)
                    or not 0 <= symbol_index < len(symbols) or symbols[symbol_index] is not symbol
                    or symbol.get(KEY) is not root):
                unknown = True; _withhold(view, "scoped_root_retained_membership_unavailable"); continue
            evidence = symbol.get(SCOPED_KEY)
            if (not isinstance(evidence, dict) or not isinstance(evidence.get("records"), list)
                    or not isinstance(evidence.get("owners"), list)
                    or max(len(evidence["records"]),len(evidence["owners"])) > ROW_LIMIT):
                unknown = True; _withhold(view, "scoped_carrier_unavailable"); continue
            owners, rows = evidence["owners"], evidence["records"]
            work.spend(_guard_work(root) + 1 + 4*len(owners) + 2*len(rows))
            if (not scoped_calls_current(evidence, root, symbol, source_hash=record.get("hash"),
                    file_size=record.get("size"), line_count=record.get("loc"))
                    or evidence["status"] not in ("observed","incomplete_scan")):
                unknown = True; _withhold(view, "scoped_carrier_invalid_or_unavailable"); continue
            if evidence["omitted"]:
                unknown = True; _withhold(view, "scoped_source_prefix_only")
            for row in rows:
                work.spend(1)
                spans = row["spans"]
                if row["status"] != "observed":
                    _withhold(view, row["reason"]); continue
                if row["target_name"] != selected.get("name") or spans["target_declaration"] != _span(selected):
                    continue
                count += 1
                if len(view["records"]) >= limit:
                    _withhold(view, "scoped_method_item_limit"); continue
                owner = owners[row["owner_index"]]; shape = owner["spans"]
                argument = row["argument"]; matched = []
                argument_valid = scoped_argument_row_valid(row, owner, valid_span)
                if argument_valid and argument["status"] == "observed" and destination_valid:
                    work.spend(len(bindings))
                    matched = [(i,b) for i,b in enumerate(bindings)
                        if b["parameter_name"] == argument["parameter_name"] and all(
                            b["spans"][k] == argument["spans"][k] for k in ("parameter_declaration","parameter_binding"))]
                argument_status = {"status": "unavailable", "reason": "argument_or_returned_parameter_unavailable"}
                if argument_valid and argument["status"] == "unsupported_shape":
                    argument_status["reason"] = argument["reason"]
                if len(matched) == 1:
                    argument_status = {"status": "observed", "argument_index": 0, "formal_parameter_index": 0,
                        "returned_parameter_binding_index": matched[0][0],
                        "catalogue_index_semantics": "local_witness_not_argument_position"}
                item = _scoped_relation_record(len(view["records"]), root, owner, row,
                    symbol_index, selected, basis, argument_status)
                work.spend(2*len(item["nodes"])+len(item["relations"]))
                # Recheck every retained carrier after qualification and before emitting.
                if (symbol.get(SCOPED_KEY) is not evidence or evidence["records"] is not rows
                        or evidence["owners"] is not owners or rows[row["call_index"]] is not row
                        or owners[row["owner_index"]] is not owner or symbol.get(KEY) is not root
                        or symbols[symbol_index] is not symbol or query.get("root_symbol") is not selected
                        or selected.get(KEY) is not destination
                        or destination_valid and (destination.get("outer_parameter_bindings") is not bindings
                            or len(matched) == 1 and bindings[matched[0][0]] is not matched[0][1])
                        or _focus_relation_source_basis(focus, files, source_statuses, focus.get("target")) != basis):
                    unknown = True; _withhold(view, "scoped_retained_membership_changed"); continue
                view["records"].append(item)
    except _Exhausted:
        unknown = True; _withhold(view, "scoped_method_shared_work_limit")
    view.update(status="partial" if unknown or view["withheld_reasons"] else "observed",
        reason="lexical_method_ownership_and_argument_declaration_only", shown=len(view["records"]),
        record_count=None if unknown else count, omitted=None if unknown else count-len(view["records"]),
        visited_records=work.used, basis=dict(primary_basis))
    return view


PARAMETER_USE_PATHS = "parameter_use_paths"
PARAMETER_USE_PROVIDER_PATHS = {
    "scoped_returned_method": ("source_returned_callable_relations", "scoped_method_calls"),
    "ordinary_same_file": ("source_same_file_upstream_relations", "argument_parameter_companion"),
    "imported_inline_arrow": ("source_upstream_relations", "argument_parameter_companion"),
    "workspace_imported_inline_arrow":("source_workspace_import_relations","argument_parameter_companion"),
}


def _parameter_use_parent_valid(row, work):
    from tools.core.source_relation_projection import expand_relation_source_bases
    if not isinstance(row,dict) or type(row.get("record_index")) is not int or row["record_index"]<0:
        return False
    nodes, edges = row.get("nodes"), row.get("relations")
    return (isinstance(nodes,list) and isinstance(edges,list)
            and max(len(nodes),len(edges))<=ROW_LIMIT
            and work.try_spend(1+2*len(nodes)+len(edges))
            and "basis_format" not in row and expand_relation_source_bases(row) is row)


def _scoped_parameter_use_supplies(roots, record, selected, basis, bindings, scoped, work):
    from tools.core.returned_callable_source_contract import SCOPED_KEY, scoped_calls_current, scoped_argument_row_valid
    symbols = record["symbols"]
    guards, supplies, seen = {}, [], set()
    valid_span = lambda s: (isinstance(s,dict) and set(s)=={"start","end","line","end_line"}
        and all(type(v) is int for v in s.values()) and 0<=s["start"]<s["end"]<=record["size"]
        and 1<=s["line"]<=s["end_line"]<=record["loc"])
    for row in scoped["records"]:
        if not _parameter_use_parent_valid(row,work):
            return [], {}, "parameter_use_parent_shape_or_work_unavailable"
        locator=row["record_index"]
        if locator in seen:
            return [], {}, "parameter_use_duplicate_parent"
        seen.add(locator)
        argument=row.get("argument_binding")
        if not isinstance(argument,dict) or argument.get("status")!="observed":
            continue
        ordinal=row.get("source_symbol_ordinal"); call_index=row.get("source_call_ordinal")
        if type(ordinal) is not int or type(call_index) is not int:
            return [], {}, "parameter_use_scoped_origin_unavailable"
        matches=[r for r in roots if isinstance(r,tuple) and len(r)==4 and r[0] is record and r[2]==ordinal]
        if len(matches)!=1:
            return [], {}, "parameter_use_scoped_origin_unavailable"
        _, symbol, _, root = matches[0]
        carrier=symbol.get(SCOPED_KEY)
        if (not 0<=ordinal<len(symbols) or symbols[ordinal] is not symbol or symbol.get(KEY) is not root
                or not isinstance(carrier,dict) or not isinstance(carrier.get("records"),list)
                or not isinstance(carrier.get("owners"),list)):
            return [], {}, "parameter_use_scoped_carrier_unavailable"
        if ordinal not in guards:
            if not work.try_spend(_guard_work(root)+1+4*len(carrier["owners"])+2*len(carrier["records"])):
                return [], {}, "parameter_use_shared_work_limit"
            saved=deepcopy(carrier)
            if (not scoped_calls_current(carrier,root,symbol,source_hash=record["hash"],
                    file_size=record["size"],line_count=record["loc"])
                    or symbol.get(SCOPED_KEY) is not carrier or carrier!=saved):
                return [], {}, "parameter_use_scoped_carrier_unavailable"
            guards[ordinal]=(symbol,root,carrier,saved,deepcopy(root))
        if not 0<=call_index<len(carrier["records"]):
            return [], {}, "parameter_use_scoped_origin_unavailable"
        native=carrier["records"][call_index]; owner=carrier["owners"][native["owner_index"]]
        arg=native.get("argument")
        if (not scoped_argument_row_valid(native,owner,valid_span) or arg.get("status")!="observed"
                or native.get("spans",{}).get("target_declaration")!=_span(selected)
                or not work.try_spend(len(bindings))):
            return [], {}, "parameter_use_argument_or_work_unavailable"
        matches=[i for i,b in enumerate(bindings) if b["spans"]=={
            k:arg["spans"][k] for k in ("parameter_declaration","parameter_binding")}]
        if len(matches)!=1:
            return [], {}, "parameter_use_declaration_unavailable"
        index=matches[0]
        expected={"status":"observed","argument_index":0,"formal_parameter_index":0,
            "returned_parameter_binding_index":index,"catalogue_index_semantics":"local_witness_not_argument_position"}
        if (type(row.get("source_method_ordinal")) is not int
                or any(type(argument.get(k)) is not int for k in (
                    "argument_index", "formal_parameter_index", "returned_parameter_binding_index"))
                or row!=_scoped_relation_record(locator,root,owner,native,ordinal,selected,basis,expected)
                or arg["parameter_name"]!=bindings[index]["parameter_name"]):
            return [], {}, "parameter_use_record_declaration_mismatch"
        occurrence=(ordinal,call_index)
        if any(o==occurrence for o,_,_ in supplies):
            return [], {}, "parameter_use_duplicate_occurrence"
        supplies.append((occurrence,row,index))
    return supplies, guards, None


def _compose_parameter_use_paths(planned, focus, statuses, returned, scoped, *,
                                primary_basis, primary_matches, limit, budget,
                                ordinary=None, ordinary_plan=None, ordinary_matches=None,
                                providers=("scoped_returned_method",), imported_plan=None,
                                imported_matches=None, imported_preflight=None, workspace_supply=None, bundle=None, capture_navigation=False):
    """Late parent references over the same held frame; no acquisition or traversal."""
    from tools.core.returned_callable_source_contract import SCOPED_KEY, scoped_calls_current, scoped_argument_row_valid
    from tools.core.source_relation_projection import expand_relation_source_bases
    from tools.core.state_flow import _focus_relation_primary_basis_valid, _focus_relation_source_basis
    view = {"version":"qualified_parameter_use_paths_v1", "status":"unavailable",
        "reason":"parameter_use_parents_unavailable", "basis_ref":VIEW, "records":[],
        "record_count":None, "shown":0, "omitted":None, "visited_records":0,
        "record_count_semantics":"retained_qualified_parent_pairs_only",
        "runtime_execution":"not_performed", "runtime_value_transfer":"not_established",
        "whole_graph_completeness":"not_established", "mutation_authority":"none", "withheld_reasons":{}}
    work = _Work(budget if type(budget) is int and budget >= 0 else 0)
    def refuse(reason):
        if bundle is not None:
            bundle["imported_supply"]=None;bundle["workspace_supply"]=None
            bundle["workspace_observation"].update(qualification="unavailable",reason=reason)
        view.update(reason=reason, records=[], shown=0, record_count=None, omitted=None, visited_records=work.used)
        return view
    if (type(limit) is not int or not 0 < limit <= ROW_LIMIT or type(budget) is not int or budget < 1
            or not isinstance(focus, dict) or not isinstance(planned, dict)
            or not _focus_relation_primary_basis_valid(primary_basis)
            or planned.get("primary_basis") != primary_basis or focus.get(VIEW) is not returned
            or not isinstance(returned, dict) or returned.get("status") not in ("observed","partial")
            or returned.get("basis") != primary_basis or not isinstance(returned.get("records"),list)
            or len(returned["records"]) > limit
            or not isinstance(providers,(tuple,list)) or not providers
            or any(not isinstance(key,str) or key not in PARAMETER_USE_PROVIDER_PATHS for key in providers)
            or len(set(providers)) != len(providers)
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"):
        return view
    query = planned.get("context")
    if not isinstance(query, dict) or not isinstance(query.get("files"), dict):
        return view
    files = query["files"]
    record, selected = query.get("root_record"), query.get("root_symbol")
    target = focus.get("target", {}); ref = target.get("atlas_ref")
    basis = _focus_relation_source_basis(focus, files, statuses, target)
    if (basis is None or files.get(str(ref).partition("::")[2]) is not record
            or not isinstance(record,dict) or not isinstance(selected,dict)
            or not isinstance(primary_matches,dict) or primary_matches.get(ref) is not True):
        return view
    symbols = record.get("symbols"); evidence = selected.get(KEY)
    if (not isinstance(symbols,list) or sum(s is selected for s in symbols)!=1
            or not isinstance(evidence,dict) or not isinstance(evidence.get("records"),list)
            or not isinstance(evidence.get("outer_parameter_bindings"),list)):
        return view
    bindings = evidence["outer_parameter_bindings"]
    if not work.try_spend(_guard_work(evidence)):
        return refuse("parameter_use_shared_work_limit")
    evidence_before, primary_before = deepcopy(evidence), dict(primary_basis)
    if (not returned_callable_current(evidence, selected, source_hash=record.get("hash"),
            file_size=record.get("size"), line_count=record.get("loc"))
            or selected.get(KEY) is not evidence or evidence != evidence_before
            or evidence.get("outer_parameter_bindings") is not bindings):
        return refuse("parameter_use_selected_carrier_unavailable")
    entries, roots = planned.get("entries"), planned.get("scoped_roots")
    if (not isinstance(entries,list) or not isinstance(roots,list)
            or not work.try_spend(len(entries)+len(roots))):
        return refuse("parameter_use_shared_work_limit")
    entry_refs, root_refs = list(entries), list(roots)
    origins, origin_entries = {}, []
    for entry in entries:
        origin = entry.get("origin") if isinstance(entry,dict) else None
        if isinstance(origin,ReturnedCallableOrigin) and origin.symbol is selected and origin.call.get("family")=="outer_parameter":
            origins.setdefault((origin.symbol_index,origin.call_index),[]).append(origin)
            origin_entries.append((entry, origin))
    parent_views = [returned]
    rows_before = [deepcopy(returned["records"])]
    row_lists = [returned["records"]]
    uses, seen = {}, set()
    for row in returned["records"]:
        if not _parameter_use_parent_valid(row,work):
            return refuse("parameter_use_parent_shape_or_work_unavailable")
        locator = row["record_index"]
        if locator in seen:
            return refuse("parameter_use_duplicate_parent")
        seen.add(locator)
        if row.get("target_family")!="outer_parameter" or row.get("query_role")!="selected_outer_owner":
            continue
        ordinals = (row.get("source_symbol_ordinal"),row.get("source_call_ordinal"))
        matches = origins.get(ordinals,[]) if all(type(i) is int for i in ordinals) else []
        if len(matches)!=1 or not _origin_current(matches[0],files,target):
            return refuse("parameter_use_origin_unavailable")
        origin=matches[0]
        if (type(row.get("source_parameter_binding_index")) is not int
                or row != _returned_relation_record(locator,origin,selected,basis,basis)
                or origin.evidence is not evidence or origin.parameter_bindings is not bindings
                or row["source_parameter_binding_index"] != origin.parameter_binding_index):
            return refuse("parameter_use_record_declaration_mismatch")
        key = origin.parameter_binding_index
        bucket = uses.setdefault(key,[])
        if any(other["source_call_ordinal"]==row["source_call_ordinal"] for other in bucket):
            return refuse("parameter_use_duplicate_occurrence")
        bucket.append(row)
    count, emission_stopped = 0, False
    def retain_pairs(items):
        nonlocal count, emission_stopped
        for supplied_view,_,supply,index in items:
            if not work.try_spend(1):
                emission_stopped=True;break
            candidates=uses.get(index,[]);count+=len(candidates)
            for use in candidates[:max(0,limit-len(view["records"]))]:
                if not work.try_spend(1):
                    emission_stopped=True;break
                view["records"].append({"record_index":len(view["records"]),
                    "supplied":{"view":supplied_view,"record_index":supply["record_index"],
                                "argument_node":"argument","formal_node":"parameter_declaration"},
                    "use":{"view":VIEW,"record_index":use["record_index"],"formal_node":"parameter_declaration",
                           "callee_node":"callee","call_node":"call"}})
            if emission_stopped:break

    supplies, guards, provider_unknown, scoped_ok = [], {}, False, False
    ordinary_admission = None
    workspace_current = None
    if "scoped_returned_method" in providers:
        error = "parameter_use_parents_unavailable"
        if (isinstance(scoped,dict) and returned.get("scoped_method_calls") is scoped
                and scoped.get("status") in ("observed","partial") and scoped.get("basis")==primary_basis
                and isinstance(scoped.get("records"),list) and len(scoped["records"])<=limit):
            local, guards, error = _scoped_parameter_use_supplies(roots,record,selected,basis,bindings,scoped,work)
            if error is None:
                scoped_ok = True
                supplies.extend((".".join(PARAMETER_USE_PROVIDER_PATHS["scoped_returned_method"]),o,r,i) for o,r,i in local)
                row_lists.append(scoped["records"]);rows_before.append(deepcopy(scoped["records"]));parent_views.append(scoped)
        if error is not None:
            if len(providers)==1:
                return refuse(error)
            provider_unknown=True;view["withheld_reasons"][error]=1
    retain_pairs(supplies)
    supplies = []
    if "ordinary_same_file" in providers and not emission_stopped:
        from tools.core.source_reverse_same_file_relations import project_argument_parameter_supplies
        base = focus.get("source_same_file_upstream_relations")
        ordinary_admission = project_argument_parameter_supplies(ordinary_plan,focus,files,statuses,base,ordinary,
            primary_basis=primary_basis,primary_matches=ordinary_matches,
            budget=max(0,work.budget-work.used))
        work.try_spend(ordinary_admission["visited_records"])
        if ordinary_admission["status"] in ("observed","partial"):
            supplies.extend((".".join(PARAMETER_USE_PROVIDER_PATHS["ordinary_same_file"]),o,r,i)
                for o,r,i in ordinary_admission["supplies"])
        else:
            provider_unknown=True;view["withheld_reasons"][ordinary_admission["reason"]]=1
    if not supplies and provider_unknown and not view["records"] and "imported_inline_arrow" not in providers:
        return refuse(next(iter(view["withheld_reasons"])))
    retain_pairs(supplies)
    imported_admission = None
    if "imported_inline_arrow" in providers:
        older=deepcopy(view)
        older.update(status="partial" if provider_unknown or count>len(view["records"])
            or any(v["status"]=="partial" for v in parent_views)
            or ordinary_admission is not None and ordinary_admission["status"]=="partial" else "observed",
            reason="shared_formal_declaration_source_only",record_count=None if provider_unknown else count,
            shown=len(view["records"]),omitted=None if provider_unknown else count-len(view["records"]),visited_records=work.used)
        if bundle is not None:bundle["older_paths"]=older
        fits=bool(uses) and not emission_stopped and len(view["records"])<limit and callable(imported_preflight) and imported_preflight(older)
        if fits:
            from tools.core.source_reverse_import_relations import project_import_argument_supplies
            imported_admission=project_import_argument_supplies(imported_plan,focus,files,statuses,
                focus.get("source_upstream_relations"),primary_basis=primary_basis,
                primary_matches=imported_matches,budget=max(0,work.budget-work.used))
            work.try_spend(imported_admission["visited_records"])
            imported_view=imported_admission["view"]
            if imported_view["status"] in ("observed","partial"):
                if bundle is not None:
                    bundle["imported_supply"]=imported_view
                    bundle["imported_start"]=len(view["records"])
                retain_pairs([(".".join(PARAMETER_USE_PROVIDER_PATHS["imported_inline_arrow"]),o,r,i)
                    for o,r,i in imported_admission["supplies"]])
                if imported_view["status"]=="partial":provider_unknown=True
            else:
                provider_unknown=True;view["withheld_reasons"][imported_view["reason"]]=1
        else:
            if bundle is not None:bundle["withheld_reason"]="import_argument_optional_output_unavailable"
    if emission_stopped:
        provider_unknown=True;view["withheld_reasons"]["parameter_use_shared_work_limit"]=1
    def held_current():
        return not (query.get("root_record") is not record or query.get("root_symbol") is not selected
            or record.get("symbols") is not symbols or selected.get(KEY) is not evidence
            or evidence!=evidence_before or evidence.get("outer_parameter_bindings") is not bindings
            or planned.get("entries") is not entries or planned.get("scoped_roots") is not roots
            or len(entries)!=len(entry_refs) or any(a is not b for a,b in zip(entries,entry_refs))
            or len(roots)!=len(root_refs) or any(a is not b for a,b in zip(roots,root_refs))
            or any(entry.get("origin") is not origin or not _origin_current(origin,files,target)
                   for entry,origin in origin_entries)
            or primary_basis!=primary_before or planned.get("primary_basis")!=primary_before
            or primary_matches.get(ref) is not True or focus.get(VIEW) is not returned
            or scoped_ok and returned.get("scoped_method_calls") is not scoped
            or any(v.get("basis")!=primary_before or v.get("status") not in ("observed","partial")
                   or v.get("records") is not rows or rows!=saved
                   for v,rows,saved in zip(parent_views,row_lists,rows_before))
            or any(symbol.get(SCOPED_KEY) is not c or symbol.get(KEY) is not root or c!=saved or root!=root_saved
                   for symbol,root,c,saved,root_saved in guards.values())
            or _focus_relation_source_basis(focus,files,statuses,target)!=basis)

    if not held_current():
        return refuse("parameter_use_held_membership_changed")
    if ordinary_admission is not None and ordinary_admission["frame"] is not None:
        from tools.core.source_reverse_same_file_relations import _argument_use_frame_current
        if not _argument_use_frame_current(ordinary_admission["frame"],ordinary_plan,focus,files,statuses,
                focus.get("source_same_file_upstream_relations"),ordinary,primary_basis,ordinary_matches):
            return refuse("parameter_use_held_membership_changed")
    if imported_admission is not None and imported_admission.get("frame") is not None:
        from tools.core.source_reverse_import_relations import import_supplies_current
        if not import_supplies_current(imported_admission,imported_plan,focus,files,statuses,
                focus.get("source_upstream_relations"),primary_basis,imported_matches):
            if bundle is not None:
                del view["records"][bundle.get("imported_start",len(view["records"])):]
                bundle["imported_supply"]=None
            provider_unknown=True;view["withheld_reasons"]["import_argument_held_membership_changed"]=1
    observation = bundle.get("workspace_observation") if bundle is not None else None
    if isinstance(observation,dict):
        observation["reason"] = ("workspace_source_item_limit" if len(view["records"])>=limit
            else "workspace_parameter_use_unavailable")
    if "workspace_imported_inline_arrow" in providers and callable(workspace_supply) and uses and not emission_stopped and len(view["records"])<limit:
        older=deepcopy(view)
        older.update(status="partial" if provider_unknown or count>len(view["records"]) or any(v["status"]=="partial" for v in parent_views) else "observed",
            reason="shared_formal_declaration_source_only",record_count=None if provider_unknown else count,
            shown=len(view["records"]),omitted=None if provider_unknown else count-len(view["records"]),visited_records=work.used)
        admission=workspace_supply(older,max(0,work.budget-work.used))
        if admission is not None:
            if not work.try_spend(admission["visited_records"]):
                return refuse("parameter_use_workspace_work_mismatch")
            workspace=admission["view"]
            current=admission.get("current")
            qualified = callable(current) and current() and bool(workspace.get("records"))
            if isinstance(observation,dict):
                observation.update(qualification="qualified" if qualified else "unavailable",
                    reason=workspace.get("reason","workspace_source_unavailable"),
                    withheld_reasons=deepcopy(workspace.get("withheld_reasons",{})))
            if qualified:
                start=len(view["records"]);old_count=count
                retain_pairs([(".".join(PARAMETER_USE_PROVIDER_PATHS["workspace_imported_inline_arrow"]),o,r,i)
                    for o,r,i in admission["supplies"]])
                # This optional dependency bundle settles as a whole; no orphan references.
                if current() and not emission_stopped and len(view["records"])>start and count-old_count<=limit-start:
                    if bundle is not None:
                        bundle["workspace_supply"]=workspace
                        workspace_current = current
                        bundle["workspace_older_paths"]=older
                        observation["reason"]="workspace_bundle_ready"
                    if workspace["status"]=="partial":provider_unknown=True
                else:
                    del view["records"][start:]
                    count=old_count;provider_unknown=True
                    view["withheld_reasons"]["workspace_bundle_not_retained"]=1
                    if isinstance(observation,dict):observation["reason"]="workspace_bundle_not_retained"
            else:
                provider_unknown=True
                view["withheld_reasons"][workspace.get("reason","workspace_source_unavailable")]=1
    view.update(status="partial" if provider_unknown or count>len(view["records"])
                or any(v["status"]=="partial" for v in parent_views)
                or ordinary_admission is not None and ordinary_admission["status"]=="partial"
                else "observed",reason="parameter_use_shared_work_limit" if emission_stopped else "shared_formal_declaration_source_only",
                record_count=None if provider_unknown else count,shown=len(view["records"]),
                omitted=None if provider_unknown else count-len(view["records"]),visited_records=work.used)

    if capture_navigation and bundle is not None and view["records"]:
        from tools.core.source_call_origins import ParameterUseNavigationFrame
        from tools.core.source_reverse_same_file_relations import _argument_use_frame_current
        from tools.core.source_reverse_import_relations import import_supplies_current
        parents = {}
        def keep(provider, child, guard, parent):
            if isinstance(child,dict) and isinstance(parent,dict) and callable(guard):
                parents[".".join(PARAMETER_USE_PROVIDER_PATHS[provider])] = (child,guard,parent)
        if scoped_ok:
            keep("scoped_returned_method",scoped,held_current,returned)
        if ordinary_admission is not None and ordinary_admission.get("frame") is not None:
            keep("ordinary_same_file",ordinary,lambda:_argument_use_frame_current(
                ordinary_admission["frame"],ordinary_plan,focus,files,statuses,
                focus.get("source_same_file_upstream_relations"),ordinary,primary_basis,ordinary_matches),
                focus.get("source_same_file_upstream_relations"))
        if imported_admission is not None and imported_admission.get("frame") is not None:
            keep("imported_inline_arrow",bundle["imported_supply"],lambda:import_supplies_current(
                imported_admission,imported_plan,focus,files,statuses,
                focus.get("source_upstream_relations"),primary_basis,imported_matches),
                focus.get("source_upstream_relations"))
        if workspace_current is not None:
            keep("workspace_imported_inline_arrow",bundle["workspace_supply"]["argument_parameter_companion"],
                workspace_current,bundle["workspace_supply"])
        def rows_cost(rows):
            return 1+sum(1+len(r.get("nodes",[]))+len(r.get("relations",[]))+len(r.get("source_bases",[])) for r in rows)
        guard_cost=1+len(entries)+len(roots)+len(origin_entries)+_guard_work(evidence)+len(guards)
        cost=guard_cost+len(view["records"])+sum(rows_cost(c.get("records",[]))+rows_cost(p.get("records",[]))
                for c,_,p in parents.values())
        # Reserve all copy work first; optional capture cannot erase older paths.
        if work.try_spend(cost):
            captured={key:(child,deepcopy(child.get("records",[])),guard,parent,deepcopy(parent.get("records",[])))
                for key,(child,guard,parent) in parents.items()}
            bundle["navigation_frame"]=ParameterUseNavigationFrame(focus,query,dict(primary_basis),dict(basis),
                {k:selected.get(k) for k in ("start","end","line","end_line")},
                tuple(deepcopy(view["records"])),captured,held_current,guard_cost)
            view["visited_records"]=work.used
    return view



def project_parameter_use_bundle(*args,**kwargs):
    """One composer, with an explicit optional parent output for the new provider."""
    bundle={"navigation_frame":None,"paths":None,"imported_supply":None,"imported_start":None,"older_paths":None,
        "workspace_supply":None,"workspace_older_paths":None,"withheld_reason":None,
        "workspace_observation":{"qualification":"not_attempted","reason":"workspace_provider_not_attempted",
                                 "withheld_reasons":{}}}
    bundle["paths"]=_compose_parameter_use_paths(*args,**kwargs,bundle=bundle)
    return bundle


def project_parameter_use_paths(*args,**kwargs):
    """Compatibility path-only projection; no independent composition algorithm."""
    return project_parameter_use_bundle(*args,**kwargs)["paths"]
