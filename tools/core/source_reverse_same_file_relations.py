"""Exact first-hop same-file callers over retained source-only occurrences."""
from copy import deepcopy
from typing import NamedTuple

from tools.core.source_call_origins import ReverseCallOrigin, retained_parent_indices, retained_call_origin_current
from tools.core.source_direct_call_contract import KEY, PARENT as CARRIER, ROW_LIMIT, direct_same_file_call_current
from tools.core.source_relation_projection import source_relation_record

VIEW = "source_same_file_upstream_relations"
PARENT = "same_file_direct_calls"


def _items(focus):
    lane = focus.get(PARENT)
    rows = lane.get("items") if isinstance(lane, dict) else None
    return rows if isinstance(rows, list) and len(rows) <= ROW_LIMIT else None


def _span(symbol):
    return {k: symbol.get(k) for k in ("start", "end", "line", "end_line")}


def _origin_current(origin, rows, indices, files, focus, record):
    return (retained_call_origin_current(origin, rows, indices, files,
                focus["selector"]["project"], carrier_key=CARRIER)
            and origin.record is record
            and origin.parent.get("reason") == "lexical_same_file_direct_call"
            and all(origin.parent["caller"].get(k) == focus["target"].get(k)
                    for k in ("atlas_ref", "target_ref", "target_file", "source_hash")))


def _sizes(symbol):
    child = symbol.get(KEY); parent = symbol.get(CARRIER)
    rows = child.get("records") if isinstance(child, dict) else None
    calls = parent.get("calls") if isinstance(parent, dict) else None
    if not isinstance(rows, list) or not isinstance(calls, list) or max(len(rows), len(calls)) > ROW_LIMIT:
        return None
    return len(rows), len(calls)


def plan_same_file_relations(focus, files, source_statuses, context, *, primary_basis, limit, budget):
    from tools.core.state_flow import (_focus_relation_primary_basis_valid,
        _focus_relation_source_basis, _focus_relation_span_in_file)
    view = {"status": "unavailable", "reason": "same_file_parent_unavailable", "records": [],
        "record_count": None, "shown": 0, "omitted": None, "visited_records": 0,
        "coverage": "retained_same_file_direct_call_candidates_only", "direction": "upstream",
        "offset_unit": "utf8_bytes", "module_resolution": "not_applicable_same_file",
        "runtime_callable_identity": "not_established", "argument_value_transfer": "not_established",
        "runtime_execution": "not_performed", "whole_graph_completeness": "not_established",
        "mutation_authority": "none", "withheld_reasons": {}}
    planned = {"view": view, "entries": [], "context": context,
               "primary_basis": deepcopy(primary_basis), "reserved_records": 0, "guard_sizes": {}}
    rows = _items(focus); lane = focus.get(PARENT)
    origins = context.get("origins") if isinstance(context, dict) else None
    if (rows is None or not rows or not isinstance(origins, list) or len(origins) > ROW_LIMIT
            or type(limit) is not int or not 0 < limit <= ROW_LIMIT or type(budget) is not int
            or budget < len(rows)+len(origins)
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"
            or not isinstance(lane.get("status"), str) or lane["status"] not in {"observed", "incomplete_scan"}
            or lane["status"] == "observed" and (type(lane.get("omitted")) is not int or lane["omitted"] < 0)
            or lane["status"] == "incomplete_scan" and lane.get("omitted") is not None
            or not _focus_relation_primary_basis_valid(primary_basis)):
        return planned
    view.update(record_count=len(rows), omitted=len(rows), visited_records=len(rows)+len(origins),
                parent_scan_status=lane["status"], parent_omitted=lane.get("omitted"))
    record, selected = context.get("record"), context.get("symbol")
    basis = _focus_relation_source_basis(focus, files, source_statuses, focus.get("target"))
    symbols = record.get("symbols") if isinstance(record, dict) else None
    if (basis is None or not isinstance(selected, dict) or not isinstance(symbols, list)
            or files.get(basis["target_ref"].split("::",1)[1]) is not record
            or not isinstance(selected.get("type"), str) or selected["type"] not in {"Function","Arrow","Hook","Component"}
            or selected.get("name") != focus["target"].get("symbol")
            or selected.get("line") != focus["target"].get("start_line")
            or selected.get("end_line") != focus["target"].get("end_line")
            or not _focus_relation_span_in_file(_span(selected), basis, files)
            or type(record.get("loc")) is not int or selected["end_line"] > record["loc"]):
        view["reason"] = "same_file_selected_source_unavailable"
        return planned
    if view["visited_records"]+len(symbols) > budget:
        view["reason"] = "same_file_metadata_budget_exhausted"
        return planned
    view["visited_records"] += len(symbols)
    positions = [i for i,row in enumerate(symbols) if row is selected]
    if len(positions) != 1:
        view["reason"] = "same_file_selected_membership_unavailable"
        return planned
    planned.update(source_basis=basis, selected_index=positions[0], selected_span=deepcopy(_span(selected)))
    indices = retained_parent_indices(rows); origin_map = {}
    for origin in origins:
        if isinstance(origin, ReverseCallOrigin):
            origin_map.setdefault(id(origin.parent), []).append(origin)
    reserved = view["visited_records"]+len(rows)
    for parent in rows:
        reason = None; candidates = origin_map.get(id(parent), [])
        if len(candidates) != 1 or not _origin_current(candidates[0], rows, indices, files, focus, record):
            reason = "same_file_origin_unavailable"
        elif len(planned["entries"]) >= limit:
            reason = "same_file_item_limit"
        else:
            origin = candidates[0]; sizes = _sizes(origin.symbol)
            if sizes is None:
                reason = "same_file_exact_companion_unavailable"
            else:
                cost = 1  # Final retained-origin check.
                if origin.symbol_index not in planned["guard_sizes"]:
                    cost += 1+sizes[0]+2*sizes[1]  # Child and both existing parent guard passes.
                if reserved+cost > budget:
                    reason = "same_file_scan_budget_exhausted"
                else:
                    reserved += cost; planned["guard_sizes"][origin.symbol_index] = sizes
                    planned["entries"].append({"origin":origin,"parent_index":indices[id(parent)][0],
                        "target":{**parent["caller"],"symbol":origin.symbol["name"]},"target_record":record})
        if reason:
            view["withheld_reasons"][reason] = view["withheld_reasons"].get(reason,0)+1
    planned["reserved_records"] = reserved
    view.update(status="partial", reason="same_file_candidates_require_qualification")
    return planned


def project_same_file_relations(planned, focus, files, source_statuses, *, primary_basis, primary_matches, budget):
    from tools.core.state_flow import _focus_relation_primary_basis_valid, _focus_relation_source_basis
    view = deepcopy(planned["view"]); entries = planned["entries"]
    if not entries:
        return view
    context = planned["context"]; record = context["record"]; selected = context["symbol"]
    rows = _items(focus); lane = focus.get(PARENT, {})
    symbols = record.get("symbols") if isinstance(record,dict) else None
    target = focus.get("target")
    if (rows is None or len(rows) != view["record_count"] or not isinstance(target,dict)
            or not isinstance(selected,dict) or type(budget) is not int or budget < planned["reserved_records"]
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"
            or lane.get("status") != view["parent_scan_status"]
            or type(lane.get("omitted")) is not type(view["parent_omitted"]) or lane.get("omitted") != view["parent_omitted"]
            or not _focus_relation_primary_basis_valid(primary_basis) or primary_basis != planned["primary_basis"]
            or not isinstance(primary_matches, dict) or primary_matches.get(target.get("atlas_ref")) is not True
            or _focus_relation_source_basis(focus, files, source_statuses, focus.get("target")) != planned["source_basis"]
            or files.get(planned["source_basis"]["target_ref"].split("::",1)[1]) is not record
            or not isinstance(symbols,list) or type(planned["selected_index"]) is not int
            or not 0 <= planned["selected_index"] < len(symbols)
            or symbols[planned["selected_index"]] is not selected or _span(selected) != planned["selected_span"]
            or selected.get("name") != target.get("symbol") or selected.get("line") != target.get("start_line")
            or selected.get("end_line") != target.get("end_line")):
        view.update(status="partial", reason="same_file_selected_primary_source_or_budget_unavailable")
        return view
    view["basis"] = {"primary":dict(primary_basis),"source":dict(planned["source_basis"])}
    indices = retained_parent_indices(rows); view["visited_records"] += len(rows); guards = {}
    def withhold(reason):
        view["withheld_reasons"][reason] = view["withheld_reasons"].get(reason,0)+1
    for entry in entries:
        origin = entry["origin"]; view["visited_records"] += 1
        if (type(entry.get("parent_index")) is not int
                or not _origin_current(origin,rows,indices,files,focus,record)
                or indices.get(id(origin.parent)) != [entry["parent_index"]]):
            withhold("same_file_retained_origin_unavailable");continue
        key = origin.symbol_index; sizes = _sizes(origin.symbol)
        if key not in guards:
            cost = 1+sizes[0]+2*sizes[1] if sizes is not None else 0
            if sizes != planned["guard_sizes"][key] or view["visited_records"]+cost > budget:
                guards[key] = False
            else:
                view["visited_records"] += cost
                guards[key] = direct_same_file_call_current(origin.symbol.get(KEY),origin.symbol.get(CARRIER),
                    origin.symbol,source_hash=record.get("hash"),file_size=record.get("size"),line_count=record.get("loc"))
        evidence = origin.symbol.get(KEY)
        if (not guards[key] or origin.call_index >= len(evidence["records"])
                or evidence["records"][origin.call_index]["status"] != "observed"):
            withhold("same_file_exact_call_unavailable");continue
        witness = evidence["records"][origin.call_index]; spans = witness["spans"]
        if (spans["target_declaration"] != planned["selected_span"]
                or origin.call["target_symbol"] != selected.get("name")):
            withhold("same_file_selected_declaration_mismatch");continue
        occurrences = {"caller_callable":("callable_declaration",evidence["owner"]),
            "call":("call_expression",spans["call"]),"callee":("identifier_reference",spans["callee"]),
            "target_declaration":("callable_declaration",spans["target_declaration"]),
            "target_binding":("declaration_binding",spans["target_binding"])}
        links = [("contains_call","caller_callable","call"),("callee_token","call","callee"),
                 ("same_file_callable_binding","callee","target_binding"),
                 ("declares_binding","target_declaration","target_binding")]
        if "target_initializer" in spans:
            occurrences["target_initializer"] = ("callable_initializer",spans["target_initializer"])
            links.append(("initializes_callable","target_declaration","target_initializer"))
        item = source_relation_record(entry["parent_index"], occurrences, links,
            endpoint_basis={key:planned["source_basis"] for key in occurrences})
        item.update(upstream_candidate={"view":PARENT,"item_index":entry["parent_index"]},
                    source_call_ordinal=origin.call_index)
        view["records"].append(item)
    view.update(shown=len(view["records"]), omitted=view["record_count"]-len(view["records"]),
        status="observed" if (len(view["records"])==view["record_count"]
            and view["parent_scan_status"]=="observed" and view["parent_omitted"]==0) else "partial",
        reason="same_file_first_hop_source_binding_only")
    return view


class _ArgumentUseFrame(NamedTuple):
    data: dict


class _ArgumentUseCapture(NamedTuple):
    data: dict


def _argument_native_current(origin, companion, base, record):
    from tools.core.source_direct_call_contract import argument_parameter_current
    return argument_parameter_current(companion, base, origin.symbol.get(CARRIER), origin.symbol,
        source_hash=record.get("hash"), file_size=record.get("size"), line_count=record.get("loc"))


def _argument_relation_record(index, witness, binding_index, parent_record, basis):
    from tools.core.source_direct_call_contract import argument_relation_parts
    occurrences, links = argument_relation_parts(witness)
    item = source_relation_record(index, occurrences, links, endpoint_basis={k:basis for k in occurrences})
    item.update(parent_call={"record_index":parent_record["record_index"],
        "source_call_ordinal":witness["call_index"], "argument_index":0},
        source_call_ordinal=witness["call_index"], argument_index=0, formal_parameter_index=0,
        returned_parameter_binding_index=binding_index, catalogue_index_semantics="local_witness_not_argument_position",
        argument_name=witness["argument_name"], parameter_name=witness["parameter_name"])
    return item


def _argument_use_frame_current(frame, planned, focus, files, statuses, base_view, companion,
                                primary_basis, primary_matches):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY, ARGUMENT_VIEW
    from tools.core.returned_callable_source_contract import KEY as RETURNED_KEY
    from tools.core.state_flow import _focus_relation_source_basis
    from tools.core.source_relation_projection import expand_relation_source_bases
    if type(frame) is not _ArgumentUseFrame or not isinstance(base_view,dict) or not isinstance(companion,dict):
        return False
    f = frame.data
    if (planned.get("_parameter_use_frame") is not frame or planned.get("context") is not f["context"]
            or planned.get("entries") is not f["entries"] or f["context"].get("record") is not f["record"]
            or f["context"].get("symbol") is not f["selected"] or f["record"].get("symbols") is not f["symbols"]
            or type(f["selected_index"]) is not int or not 0<=f["selected_index"]<len(f["symbols"])
            or f["symbols"][f["selected_index"]] is not f["selected"]
            or _span(f["selected"]) != f["selected_span"]
            or f["selected"].get(RETURNED_KEY) is not f["evidence"]
            or f["evidence"] != f["evidence_value"] or f["evidence"].get("outer_parameter_bindings") is not f["bindings"]
            or planned.get("primary_basis") != f["primary"] or primary_basis != f["primary"]
            or not isinstance(primary_matches, dict) or primary_matches.get(f["ref"]) is not True
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"
            or files.get(f["ref"].partition("::")[2]) is not f["record"]
            or _items(focus) is not f["rows"] or f["rows"] != f["row_values"]
            or base_view is not f["base_view"] or focus.get(VIEW) is not base_view
            or base_view.get("status") not in ("observed","partial")
            or companion.get("status") not in ("observed","partial")
            or base_view.get("records") is not f["base_records"] or f["base_records"] != f["base_values"]
            or base_view.get("basis",{}).get("primary") != f["primary"]
            or base_view.get(ARGUMENT_VIEW) is not companion or companion is not f["view"]
            or companion.get("records") is not f["records"] or f["records"] != f["values"]
            or len(f["entries"]) != len(f["entry_refs"])
            or any(a is not b for a,b in zip(f["entries"], f["entry_refs"]))
            or _focus_relation_source_basis(focus, files, statuses, focus.get("target")) != f["basis"]):
        return False
    indices = retained_parent_indices(f["rows"])
    for origin, child, base, carrier, child_value, base_value, carrier_value in f["guards"]:
        if (origin.symbol.get(ARGUMENT_KEY) is not child or origin.symbol.get(KEY) is not base
                or origin.symbol.get(CARRIER) is not carrier or child != child_value
                or base != base_value or carrier != carrier_value):
            return False
    for entry, origin, witness, binding, index, parent, item in f["facts"]:
        if (entry.get("origin") is not origin or type(entry.get("parent_index")) is not int
                or not _origin_current(origin, f["rows"], indices, files, focus, f["record"])
                or indices.get(id(origin.parent)) != [entry["parent_index"]]
                or origin.symbol[ARGUMENT_KEY]["records"][origin.call_index] is not witness
                or f["bindings"][index] is not binding
                or not any(row is parent for row in f["base_records"])
                or not any(row is item for row in f["records"])
                or type(index) is not int
                or any(type(item.get(k)) is not int for k in ("record_index","source_call_ordinal",
                    "argument_index","formal_parameter_index","returned_parameter_binding_index"))
                or any(type(item.get("parent_call",{}).get(k)) is not int
                    for k in ("record_index","source_call_ordinal","argument_index"))
                or type(parent.get("record_index")) is not int or type(parent.get("source_call_ordinal")) is not int
                or type(parent.get("upstream_candidate",{}).get("item_index")) is not int
                or expand_relation_source_bases(parent) is not parent or expand_relation_source_bases(item) is not item
                or item != _argument_relation_record(item["record_index"], witness, index, parent, f["basis"])):
            return False
    return True


def _finish_argument_use_capture(planned, focus, files, statuses, base_view, companion,
                                 primary_basis, primary_matches, budget):
    from tools.core.source_direct_call_contract import ARGUMENT_KEY, ARGUMENT_VIEW
    from tools.core.returned_callable_source_contract import KEY as RETURNED_KEY
    from tools.core.state_flow import _focus_relation_source_basis
    pending = planned.get("_parameter_use_pending") if isinstance(planned,dict) else None
    if type(pending) is not _ArgumentUseCapture or not isinstance(base_view,dict) or not isinstance(companion,dict):
        return 0
    f=pending.data
    if (planned.get("context") is not f["context"] or planned.get("entries") is not f["entries"]
            or f["context"].get("record") is not f["record"] or f["context"].get("symbol") is not f["selected"]
            or f["record"].get("symbols") is not f["symbols"]
            or not 0<=f["selected_index"]<len(f["symbols"]) or f["symbols"][f["selected_index"]] is not f["selected"]
            or _span(f["selected"])!=f["selected_span"] or f["selected"].get(RETURNED_KEY) is not f["evidence"]
            or f["evidence"].get("outer_parameter_bindings") is not f["bindings"]
            or planned.get("primary_basis")!=f["primary"] or primary_basis!=f["primary"]
            or not isinstance(primary_matches,dict) or primary_matches.get(f["ref"]) is not True
            or focus.get("status")!="selected" or focus.get("search_complete") is not True
            or focus.get("source_binding")!="snapshot_and_live_match"
            or files.get(f["ref"].partition("::")[2]) is not f["record"]
            or _items(focus) is not f["rows"] or base_view is not f["base_view"] or focus.get(VIEW) is not base_view
            or base_view.get("records") is not f["base_records"]
            or companion is not f["view"] or companion.get("records") is not f["records"]
            or _focus_relation_source_basis(focus,files,statuses,focus.get("target"))!=f["basis"]):
        return 0
    cost=(1+len(f["evidence"]["records"])+len(f["bindings"])+len(f["rows"])+len(f["entries"])
        +sum(1+2*len(r["nodes"])+len(r["relations"]) for r in f["base_records"]+f["records"])
        +sum(1+len(child["records"])+len(base["records"])+2*len(carrier["calls"])
             for _,child,base,carrier in f["guard_refs"]))
    if type(budget) is not int or cost>budget:
        return 0
    indices=retained_parent_indices(f["rows"])
    for origin,child,base,carrier in f["guard_refs"]:
        if (origin.symbol.get(ARGUMENT_KEY) is not child or origin.symbol.get(KEY) is not base
                or origin.symbol.get(CARRIER) is not carrier):
            return cost
    for entry,origin,witness,binding,index,parent,item in f["facts"]:
        if (entry.get("origin") is not origin or not _origin_current(origin,f["rows"],indices,files,focus,f["record"])
                or origin.symbol[ARGUMENT_KEY]["records"][origin.call_index] is not witness
                or f["bindings"][index] is not binding or type(item.get("record_index")) is not int
                or item!=_argument_relation_record(item["record_index"],witness,index,parent,f["basis"])):
            return cost
    data={**f,"snapshot_work":cost,"evidence_value":deepcopy(f["evidence"]),
          "row_values":deepcopy(f["rows"]),"entry_refs":list(f["entries"]),
          "base_values":deepcopy(f["base_records"]),"values":deepcopy(f["records"]),
          "guards":[(origin,child,base,carrier,deepcopy(child),deepcopy(base),deepcopy(carrier))
                    for origin,child,base,carrier in f["guard_refs"]]}
    planned["_parameter_use_frame"]=_ArgumentUseFrame(data)
    planned.pop("_parameter_use_pending")
    return cost


def project_argument_parameter_supplies(planned, focus, files, statuses, base_view, companion, *,
                                        primary_basis, primary_matches, budget):
    """Fixed native provider over the original late companion; no reprojection or IO."""
    result = {"status":"unavailable", "reason":"ordinary_parameter_use_frame_unavailable",
              "supplies":[], "visited_records":0, "frame":None}
    if type(budget) is not int or budget < 1:
        return result
    spent = _finish_argument_use_capture(planned,focus,files,statuses,base_view,companion,
                                        primary_basis,primary_matches,budget)
    result["visited_records"] = spent
    frame = planned.get("_parameter_use_frame") if isinstance(planned,dict) else None
    if type(frame) is not _ArgumentUseFrame:
        return result
    f = frame.data
    # Reserve both membership passes plus the native guards before examining facts.
    cost = 2*f["snapshot_work"] + sum(1+len(child["records"])+len(base["records"])+2*len(carrier["calls"])
        for _,child,base,carrier,_,_,_ in f["guards"])
    if cost > budget-spent:
        result["reason"] = "ordinary_parameter_use_shared_work_limit"
        return result
    result["visited_records"] = spent+cost
    if not _argument_use_frame_current(frame,planned,focus,files,statuses,base_view,companion,
                                      primary_basis,primary_matches):
        return result
    for origin,child,base,_,_,_,_ in f["guards"]:
        if not _argument_native_current(origin,child,base,f["record"]):
            return result
    if not _argument_use_frame_current(frame,planned,focus,files,statuses,base_view,companion,
                                      primary_basis,primary_matches):
        return result
    result.update(status="partial" if base_view.get("status") != "observed" or companion.get("status") != "observed" else "observed",
        reason="ordinary_retained_argument_formal_source_only", frame=frame,
        supplies=[((origin.symbol_index,origin.call_index,parent["record_index"]),item,index)
                  for _,origin,_,_,index,parent,item in f["facts"]])
    return result


def project_argument_parameter_companion(planned, focus, files, source_statuses, base_view, *,
                                         primary_basis, primary_matches, limit, budget, capture_parameter_use=False, defer_parameter_use_capture=False):
    """Late optional facet; consumes only already qualified, emitted base origins."""
    from tools.core.source_direct_call_contract import ARGUMENT_KEY, ARGUMENT_VIEW, argument_relation_parts
    from tools.core.returned_callable_source_contract import (
        KEY as RETURNED_KEY, COVERAGE_KEY, returned_callable_current, returned_coverage_current,
    )
    from tools.core.state_flow import _focus_relation_primary_basis_valid, _focus_relation_source_basis
    view = {"status": "unavailable", "reason": "argument_parameter_context_unavailable", "records": [],
        "record_count": None, "shown": 0, "omitted": None, "visited_records": 0,
        "coverage": "retained_emitted_same_file_call_occurrences",
        "argument_value_transfer": "not_established", "runtime_callable_identity": "not_established",
        "runtime_execution": "not_performed", "whole_graph_completeness": "not_established",
        "mutation_authority": "none", "withheld_reasons": {}}
    if capture_parameter_use and isinstance(planned,dict):
        planned.pop("_parameter_use_frame", None)
        planned.pop("_parameter_use_pending", None)
    facts = []
    def spend(count):
        if type(count) is not int or count < 0 or view["visited_records"] + count > budget:
            return False
        view["visited_records"] += count
        return True
    def withhold(reason):
        view["withheld_reasons"][reason] = view["withheld_reasons"].get(reason, 0) + 1
    if (not isinstance(planned, dict) or type(budget) is not int or budget < 1
            or type(limit) is not int or not 0 < limit <= ROW_LIMIT
            or not isinstance(base_view, dict) or not isinstance(base_view.get("records"), list)
            or not base_view["records"] or len(base_view["records"]) > ROW_LIMIT
            or base_view.get("basis", {}).get("primary") != primary_basis
            or not _focus_relation_primary_basis_valid(primary_basis)):
        return view
    context = planned["context"]; record = context.get("record"); selected = context.get("symbol")
    target = focus.get("target", {}); rows = _items(focus)
    symbols = record.get("symbols") if isinstance(record, dict) else None
    if (not isinstance(selected, dict) or not isinstance(symbols, list) or rows is None
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"
            or files.get(target.get("atlas_ref", "").partition("::")[2]) is not record
            or type(planned.get("selected_index")) is not int
            or not 0 <= planned["selected_index"] < len(symbols)
            or symbols[planned["selected_index"]] is not selected
            or _span(selected) != planned.get("selected_span")
            or not isinstance(primary_matches, dict) or primary_matches.get(target.get("atlas_ref")) is not True
            or _focus_relation_source_basis(focus, files, source_statuses, target) != planned.get("source_basis")):
        return view
    evidence = selected.get(RETURNED_KEY)
    bindings = evidence.get("outer_parameter_bindings") if isinstance(evidence, dict) else None
    inner_calls = evidence.get("records") if isinstance(evidence, dict) else None
    if (not isinstance(bindings, list) or not isinstance(inner_calls, list)
            or max(len(bindings), len(inner_calls)) > ROW_LIMIT or not bindings
            or not spend(1+len(bindings)+len(inner_calls))
            or not returned_coverage_current(record.get(COVERAGE_KEY), record.get("hash"),
                parser_status=record.get("parser_evidence", {}).get("status"))
            or not returned_callable_current(evidence, selected, source_hash=record.get("hash"),
                file_size=record.get("size"), line_count=record.get("loc"))):
        return view
    indices = retained_parent_indices(rows); admitted = 0; guards = {}
    view.update(status="partial", reason="source_argument_to_formal_declaration_only", record_count=0, omitted=0)
    def guarded(origin, companion, base, records, base_records, parent_calls):
        key = origin.symbol_index
        held = (companion, base, records, base_records, parent_calls)
        if key not in guards:
            if not spend(1+len(records)+len(base_records)+2*len(parent_calls)):
                return None
            guards[key] = (held, _argument_native_current(origin, companion, base, record))
        prior, valid = guards[key]
        return valid and all(a is b for a,b in zip(prior, held))
    emitted = {}
    for parent_record in base_view["records"]:
        if isinstance(parent_record, dict):
            key = (parent_record.get("source_call_ordinal"), parent_record.get("upstream_candidate", {}).get("item_index"))
            emitted.setdefault(key, []).append(parent_record)
    for entry in planned["entries"]:
        if not spend(1):
            withhold("argument_parameter_shared_work_limit"); view["record_count"] = None; break
        origin = entry["origin"]
        parent_records = emitted.get((origin.call_index, entry["parent_index"]), [])
        if len(parent_records) != 1:
            continue
        parent_record = parent_records[0]
        if not _origin_current(origin, rows, indices, files, focus, record):
            withhold("argument_parameter_origin_unavailable"); continue
        base = origin.symbol.get(KEY); companion = origin.symbol.get(ARGUMENT_KEY)
        records = companion.get("records") if isinstance(companion, dict) else None
        base_records = base.get("records") if isinstance(base, dict) else None
        parent_calls = origin.symbol.get(CARRIER, {}).get("calls")
        if (not isinstance(records, list) or not isinstance(base_records, list) or not isinstance(parent_calls, list)
                or max(len(records), len(base_records), len(parent_calls)) > ROW_LIMIT):
            withhold("argument_parameter_coverage_unavailable"); continue
        if not 0 <= origin.call_index < len(records):
            withhold("argument_parameter_carrier_invalid"); continue
        witness = records[origin.call_index]
        spans = witness.get("spans") if isinstance(witness, dict) else None
        if not isinstance(spans, dict):
            valid = guarded(origin, companion, base, records, base_records, parent_calls)
            if valid is None:
                withhold("argument_parameter_shared_work_limit"); view["record_count"] = None; break
            withhold(witness["reason"] if valid and witness["status"] == "unsupported_shape"
                     else "argument_parameter_carrier_invalid")
            continue
        if not spend(len(bindings)):
            withhold("argument_parameter_shared_work_limit"); view["record_count"] = None; break
        matches = [(i, b) for i, b in enumerate(bindings)
            if b["parameter_name"] == witness.get("parameter_name")
            and b["spans"]["parameter_declaration"] == spans.get("parameter_declaration")
            and b["spans"]["parameter_binding"] == spans.get("parameter_binding")]
        if len(matches) != 1:
            withhold("returned_parameter_declaration_mismatch"); continue
        index, binding = matches[0]
        valid = guarded(origin, companion, base, records, base_records, parent_calls)
        if valid is None:
            withhold("argument_parameter_shared_work_limit"); view["record_count"] = None; break
        if not valid:
            withhold("argument_parameter_carrier_invalid"); continue
        if (selected.get(RETURNED_KEY) is not evidence or evidence.get("outer_parameter_bindings") is not bindings
                or bindings[index] is not binding or origin.symbol.get(ARGUMENT_KEY) is not companion
                or companion["records"] is not records or records[origin.call_index] is not witness
                or not _origin_current(origin, rows, indices, files, focus, record)):
            withhold("argument_parameter_retained_membership_unavailable"); continue
        admitted += 1
        if len(view["records"]) >= limit:
            withhold("argument_parameter_item_limit"); continue
        occurrences, links = argument_relation_parts(witness)
        if not spend(2*len(occurrences)+len(links)):
            withhold("argument_parameter_shared_work_limit"); view["record_count"] = None; break
        item = _argument_relation_record(len(view["records"]), witness, index, parent_record, planned["source_basis"])
        view["records"].append(item)
        if capture_parameter_use:
            facts.append((entry, origin, witness, binding, index, parent_record, item))
    if view["record_count"] is not None:
        view.update(record_count=admitted, omitted=admitted-len(view["records"]))
    else:
        view["omitted"] = None
    view.update(shown=len(view["records"]),
        status="observed" if not view["withheld_reasons"] else "partial")
    if capture_parameter_use and facts:
        # Only retain the already-admitted native references here. New snapshot,
        # qualification and pair work belongs after older parents and paths fit.
        origins = {fact[1].symbol_index:fact[1] for fact in facts}
        planned["_parameter_use_pending"] = _ArgumentUseCapture({
            "context":context,"record":record,"selected":selected,"symbols":symbols,
            "selected_index":planned["selected_index"],"selected_span":dict(planned["selected_span"]),
            "evidence":evidence,"bindings":bindings,"primary":dict(primary_basis),
            "basis":dict(planned["source_basis"]),"ref":target["atlas_ref"],"rows":rows,
            "entries":planned["entries"],"base_view":base_view,"base_records":base_view["records"],
            "view":view,"records":view["records"],"facts":facts,
            "guard_refs":[(o,o.symbol[ARGUMENT_KEY],o.symbol[KEY],o.symbol[CARRIER]) for o in origins.values()]})
        if not defer_parameter_use_capture:
            spend(_finish_argument_use_capture(planned,focus,files,source_statuses,base_view,
                view,primary_basis,primary_matches,budget-view["visited_records"]))
    return view
