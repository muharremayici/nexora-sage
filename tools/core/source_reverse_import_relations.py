"""Bounded reverse source associations over retained, query-owned origins."""
from copy import deepcopy
from typing import NamedTuple

from tools.core.source_call_origins import retained_parent_indices, retained_call_origin_current
from tools.core.atlas_typescript_inputs import auxiliary_context_identity
from tools.core.source_import_call_contract import KEY, ARGUMENT_KEY, ROW_LIMIT, direct_named_import_call_current
from tools.core.source_relation_projection import source_relation_record

VIEW = "source_upstream_relations"
PARENT = "upstream_direct_import_calls"


def _items(focus):
    lane = focus.get(PARENT)
    rows = lane.get("items") if isinstance(lane, dict) else None
    return rows if isinstance(rows, list) and len(rows) <= ROW_LIMIT else None


def _indices(rows):
    return retained_parent_indices(rows)


def _origin_current(origin, rows, indices, files, project):
    return (retained_call_origin_current(origin, rows, indices, files, project,
                carrier_key="import_call_evidence")
            and origin.parent.get("reason") == "lexical_direct_named_import_unique_module")


def plan_reverse_import_relations(focus, files, source_statuses, context, *, primary_basis, limit, budget):
    """Bound endpoint work before I/O; reservations are never emitted as visits."""
    from tools.core.state_flow import _focus_relation_primary_basis_valid, _focus_relation_source_basis
    view = {"status": "unavailable", "reason": "reverse_import_parent_unavailable", "records": [],
            "record_count": None, "shown": 0, "omitted": None, "visited_records": 0,
            "coverage": "retained_upstream_named_import_candidates_only", "offset_unit": "utf8_bytes",
            "module_resolution": "stored_snapshot_association_only",
            "live_auxiliary_or_compiler_resolution": "not_established",
            "implementation_body_presence": "not_established", "runtime_callable_identity": "not_established",
            "argument_value_transfer": "not_established", "runtime_execution": "not_performed",
            "whole_graph_completeness": "not_established", "mutation_authority": "none",
            "withheld_reasons": {}}
    planned = {"view": view, "entries": [], "context": context, "primary_basis": primary_basis,
               "reserved_records": 0}
    rows = _items(focus)
    origins = context.get("origins") if isinstance(context, dict) else None
    if (rows is None or not rows or not isinstance(origins, list) or len(origins) > ROW_LIMIT
            or type(limit) is not int or not 0 < limit <= ROW_LIMIT
            or type(budget) is not int or budget < len(rows) + len(origins)
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or not isinstance(focus.get(PARENT, {}).get("status"), str)
            or focus[PARENT]["status"] not in {"observed", "incomplete_scan"}
            or (focus[PARENT]["status"] == "observed" and
                (type(focus[PARENT].get("omitted")) is not int or focus[PARENT]["omitted"] < 0))
            or focus.get("source_binding") != "snapshot_and_live_match"
            or not _focus_relation_primary_basis_valid(primary_basis)):
        return planned
    view.update(record_count=len(rows), omitted=len(rows), visited_records=len(rows)+len(origins),
                parent_scan_status=focus[PARENT].get("status"), parent_omitted=focus[PARENT].get("omitted"))
    target = focus.get("target")
    selected_basis = _focus_relation_source_basis(focus, files, source_statuses, target)
    selected = context.get("symbol"); record = context.get("record")
    identity = auxiliary_context_identity(context.get("auxiliary_inputs"))
    if (selected_basis is None or not isinstance(selected, dict) or not isinstance(record, dict)
            or files.get(target["atlas_ref"].partition("::")[2]) is not record
            or not isinstance(selected.get("type"), str)
            or selected["type"] not in {"Function", "Arrow", "Hook", "Component"}
            or selected.get("exported") is not True or selected.get("export_kind") != "named"
            or not isinstance(selected.get("name"), str) or not selected["name"]
            or not isinstance(record.get("symbols"), list) or not isinstance(context.get("file_index"), dict)
            or not identity or record.get("auxiliary_input_identity") != identity):
        view["reason"] = "reverse_import_selected_source_or_context_unavailable"
        return planned
    planned.update(selected_basis=selected_basis, resolution_identity=identity)
    indices = _indices(rows)
    origin_map = {}
    from tools.core.state_flow import _ReverseImportOrigin
    for origin in origins:
        if isinstance(origin, _ReverseImportOrigin):
            origin_map.setdefault(id(origin.parent), []).append(origin)
    reserved = view["visited_records"] + len(rows)  # Final retained-parent map.
    guard_keys, module_files = set(), set()
    export_reserved = False
    for parent in rows:
        reason = None
        candidates = origin_map.get(id(parent), [])
        if len(candidates) != 1:
            reason = "reverse_import_origin_unavailable"
        else:
            origin = candidates[0]
            if not _origin_current(origin, rows, indices, files, focus["selector"]["project"]):
                reason = "reverse_import_origin_unavailable"
            elif len(planned["entries"]) >= limit:
                reason = "reverse_import_item_limit"
            else:
                endpoint = parent["caller"]
                caller_basis = _focus_relation_source_basis(focus, files, source_statuses, endpoint)
                evidence = origin.symbol.get(KEY)
                imports = origin.record.get("import_records")
                records = evidence.get("records") if isinstance(evidence, dict) else None
                if (caller_basis is None or endpoint["atlas_ref"] == target["atlas_ref"]
                        or origin.record.get("auxiliary_input_identity") != identity):
                    reason = "reverse_import_caller_source_or_context_unavailable"
                elif not isinstance(records, list) or len(records) > ROW_LIMIT or not isinstance(imports, list):
                    reason = "reverse_import_exact_companion_unavailable"
                else:
                    key = (endpoint["atlas_ref"], origin.symbol_index)
                    cost = 2  # Final origin check and module-reference row.
                    if key not in guard_keys:
                        cost += 1 + len(records)
                    if endpoint["atlas_ref"] not in module_files:
                        cost += len(imports)
                    if not export_reserved:
                        cost += len(record["symbols"])
                    if reserved + cost > budget:
                        reason = "reverse_import_scan_budget_exhausted"
                    else:
                        reserved += cost; guard_keys.add(key); module_files.add(endpoint["atlas_ref"])
                        export_reserved = True
                        planned["entries"].append({"origin": origin, "parent_index": indices[id(parent)][0],
                            "target": {**endpoint, "symbol": origin.symbol["name"]},
                            "target_record": origin.record})
        if reason:
            view["withheld_reasons"][reason] = view["withheld_reasons"].get(reason, 0) + 1
    planned["reserved_records"] = reserved
    view.update(status="partial", reason="reverse_import_candidates_require_qualification")
    return planned


def project_reverse_import_relations(planned, focus, files, source_statuses, *, primary_basis, primary_matches, budget, capture_supply=False):
    """Admit whole companions once, then join exact occurrences to the selected export."""
    from tools.core.state_flow import (_focus_relation_primary_basis_valid, _focus_relation_source_basis,
        _focus_import_reference_candidates, _focus_direct_export, _focus_relation_span_in_file)
    view = deepcopy(planned["view"]); rows = _items(focus); context = planned["context"]
    entries = planned["entries"]
    if not entries:
        return view
    if (rows is None or type(budget) is not int or budget < planned["reserved_records"]
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"
            or focus.get(PARENT, {}).get("status") != view["parent_scan_status"]
            or type(focus.get(PARENT, {}).get("omitted")) is not type(view["parent_omitted"])
            or focus[PARENT].get("omitted") != view["parent_omitted"]
            or not _focus_relation_primary_basis_valid(primary_basis) or primary_basis != planned["primary_basis"]
            or not isinstance(primary_matches, dict)
            or auxiliary_context_identity(context.get("auxiliary_inputs")) != planned["resolution_identity"]
            or _focus_relation_source_basis(focus, files, source_statuses, focus.get("target")) != planned["selected_basis"]
            or primary_matches.get(focus["target"]["atlas_ref"]) is not True):
        view.update(status="partial", reason="reverse_import_selected_primary_source_or_budget_unavailable")
        return view
    view["basis"] = dict(primary_basis)
    view["resolution_context_identity"] = planned["resolution_identity"]
    indices = _indices(rows);view["visited_records"] += len(rows)
    groups = {}
    for entry in entries:
        groups.setdefault(entry["target"]["atlas_ref"], []).append(entry)
    export_index, guards = {}, {}
    selected = context["symbol"]; selected_record = context["record"]
    supplied_facts = []
    def withhold(reason, count=1):
        reasons = view["withheld_reasons"];reasons[reason] = reasons.get(reason, 0)+count
    for ref, group in groups.items():
        qualified = []
        for entry in group:
            view["visited_records"] += 1
            origin = entry["origin"]
            basis = _focus_relation_source_basis(focus, files, source_statuses, entry["target"])
            if (not _origin_current(origin, rows, indices, files, focus["selector"]["project"])
                    or indices.get(id(origin.parent)) != [entry["parent_index"]]
                    or primary_matches.get(ref) is not True or basis is None
                    or origin.record.get("auxiliary_input_identity") != planned["resolution_identity"]):
                withhold("reverse_import_retained_caller_or_primary_unavailable");continue
            key = (ref, origin.symbol_index)
            if key not in guards:
                evidence = origin.symbol.get(KEY)
                count = len(evidence["records"]) if isinstance(evidence, dict) and isinstance(evidence.get("records"), list) else 0
                if count > ROW_LIMIT or view["visited_records"] + 1 + count > budget:
                    guards[key] = False
                else:
                    view["visited_records"] += 1+count
                    guards[key] = direct_named_import_call_current(evidence,
                        origin.symbol.get("import_call_evidence"), origin.symbol,
                        source_hash=origin.record.get("hash"), file_size=origin.record.get("size"),
                        line_count=origin.record.get("loc"))
            evidence = origin.symbol.get(KEY)
            if (not guards[key] or evidence.get("status") not in {"observed", "incomplete_scan"}
                    or origin.call_index >= len(evidence["records"])
                    or evidence["records"][origin.call_index]["status"] != "observed"):
                withhold("reverse_import_exact_call_unavailable");continue
            witness = evidence["records"][origin.call_index]
            qualified.append((entry, witness, basis))
        if not qualified:
            continue
        references = [row[1]["binding"] for row in qualified]
        modules = _focus_import_reference_candidates(group[0]["target_record"], references,
            context["file_index"], len(references), max(0, budget-view["visited_records"]))
        view["visited_records"] += modules["visited_records"]
        if modules.get("status") != "observed" or len(modules["items"]) != len(qualified):
            withhold("reverse_import_module_lookup_incomplete", len(qualified));continue
        for (entry, witness, basis), module in zip(qualified, modules["items"]):
            if (module.get("status") != "target_candidate"
                    or module.get("target", {}).get("atlas_ref") != focus["target"]["atlas_ref"]):
                withhold("reverse_import_module_target_unavailable");continue
            orientation, record, symbol = _focus_direct_export(module, witness["binding"]["importedName"],
                files, focus["selector"]["project"], export_index, {selected["name"]},
                max(0, budget-view["visited_records"]))
            view["visited_records"] += orientation["visited_records"]
            span = orientation.get("target", {}).get("callable_span")
            if (orientation.get("status") != "target_candidate" or record is not selected_record or symbol is not selected
                    or not _focus_relation_span_in_file(span, planned["selected_basis"], files)
                    or type(record.get("loc")) is not int or span["end_line"] > record["loc"]
                    or record.get("auxiliary_input_identity") != planned["resolution_identity"]):
                withhold("reverse_import_selected_export_unavailable");continue
            source = witness["spans"]; caller_span = entry["origin"].symbol[KEY]["owner"]
            occurrences = {"caller_callable": ("callable_declaration", caller_span),
                "call": ("call_expression", source["call"]), "callee": ("identifier_reference", source["callee"]),
                "import_binding": ("declaration_binding", source["import_binding"]),
                "module_specifier": ("module_literal_token", source["module_specifier"]),
                "exported_callable": ("callable_declaration", span)}
            record = source_relation_record(entry["parent_index"], occurrences, [
                ("contains_call", "caller_callable", "call"), ("callee_token", "call", "callee"),
                ("lexical_named_import_binding", "callee", "import_binding"),
                ("declared_module", "import_binding", "module_specifier"),
                ("indexed_import_export_association", "import_binding", "exported_callable")],
                endpoint_basis={key: planned["selected_basis"] if key == "exported_callable" else basis
                                for key in occurrences})
            record["upstream_candidate"] = {"view": PARENT, "item_index": entry["parent_index"]}
            record["source_call_ordinal"] = entry["origin"].call_index
            record["binding"] = deepcopy(witness["binding"])
            view["records"].append(record)
            if capture_supply:
                supplied_facts.append((entry, witness, basis, record))
    view.update(shown=len(view["records"]), omitted=view["record_count"]-len(view["records"]),
        status="observed" if (len(view["records"]) == view["record_count"]
            and view["parent_scan_status"] == "observed" and view["parent_omitted"] == 0) else "partial",
        reason="indexed_first_hop_import_call_association_only")
    if (capture_supply and len(context["file_index"]) <= budget
            and all(isinstance(v,list) and len(v)<=ROW_LIMIT for v in context["file_index"].values())
            and sum(len(v) for v in context["file_index"].values())<=budget):
        # Keep only already admitted native inputs. Child guards run late.
        planned["_import_supply_frame"] = _ImportSupplyFrame({
            "planned":planned,"context":context,"rows":rows,"rows_value":deepcopy(rows),
            "entries":entries,"entry_refs":list(entries),"facts":supplied_facts,
            "view":view,"view_value":deepcopy(view),"primary":deepcopy(primary_basis),
            "matches":primary_matches,"matches_value":dict(primary_matches),
            "selected":selected,"record":selected_record,
            "file_index":context["file_index"],"index_value":deepcopy(context["file_index"]),
            "auxiliary_value":deepcopy(context.get("auxiliary_inputs")),
            "imports":[(fact[0]["origin"].record, fact[0]["origin"].record.get("import_records"),
                        deepcopy(fact[0]["origin"].record.get("import_records"))) for fact in supplied_facts],
            "parent_values":[(entry["origin"], witness, deepcopy(witness),deepcopy(parent))
                             for entry,witness,_,parent in supplied_facts]})
    return view


def _native_equal(left,right):
    """JSON source values preserve type; bool is never an integer ordinal."""
    if type(left) is not type(right):return False
    if isinstance(left,dict):
        return left.keys()==right.keys() and all(_native_equal(v,right[k]) for k,v in left.items())
    if isinstance(left,(list,tuple)):
        return len(left)==len(right) and all(_native_equal(a,b) for a,b in zip(left,right))
    return left==right


class _ImportSupplyFrame(NamedTuple):
    data: dict


def _import_frame_current(frame,planned,focus,files,statuses,base,primary,matches):
    from tools.core.state_flow import _focus_relation_source_basis
    from tools.core.source_relation_projection import expand_relation_source_bases
    if type(frame) is not _ImportSupplyFrame or not isinstance(base,dict): return False
    f=frame.data;context=f["context"];selected=f["selected"];record=f["record"]
    if (planned.get("_import_supply_frame") is not frame or planned.get("context") is not context
            or context.get("record") is not record or context.get("symbol") is not selected
            or planned.get("entries") is not f["entries"] or len(f["entries"])!=len(f["entry_refs"])
            or any(a is not b for a,b in zip(f["entries"],f["entry_refs"]))
            or _items(focus) is not f["rows"] or not _native_equal(f["rows"],f["rows_value"])
            or primary!=f["primary"] or planned.get("primary_basis")!=primary
            or matches is not f["matches"] or not _native_equal(matches,f["matches_value"])
            or matches.get(focus.get("target",{}).get("atlas_ref")) is not True
            or focus.get("status")!="selected" or focus.get("search_complete") is not True
            or focus.get("source_binding")!="snapshot_and_live_match"
            or files.get(focus["target"]["atlas_ref"].partition("::")[2]) is not record
            or _focus_relation_source_basis(focus,files,statuses,focus["target"])!=planned.get("selected_basis")
            or auxiliary_context_identity(context.get("auxiliary_inputs"))!=planned.get("resolution_identity")
            or context.get("auxiliary_inputs")!=f["auxiliary_value"]
            or context.get("file_index") is not f["file_index"] or not _native_equal(f["file_index"],f["index_value"])
            or not _native_equal(f["view"],f["view_value"]) or base.get("basis")!=primary
            or base.get("status") not in {"observed","partial"} or not isinstance(base.get("records"),list)
            or any(not isinstance(r,dict) or any(type(r.get(k)) is not int for k in ("record_index","source_call_ordinal")) for r in base["records"])):
        return False
    for entry,_,basis,_ in f["facts"]:
        if (_focus_relation_source_basis(focus,files,statuses,entry["target"])!=basis
                or matches.get(entry["target"]["atlas_ref"]) is not True):
            return False
    indices=_indices(f["rows"]);seen=set()
    for rec,imports,value in f["imports"]:
        if rec.get("import_records") is not imports or not _native_equal(imports,value): return False
    for origin,witness,wvalue,parent_value in f["parent_values"]:
        carrier=origin.symbol.get(KEY)
        if not isinstance(carrier,dict) or not isinstance(carrier.get("records"),list) or not 0<=origin.call_index<len(carrier["records"]):return False
        if (not _origin_current(origin,f["rows"],indices,files,focus["selector"]["project"])
                or origin.symbol.get(KEY,{}).get("records",[])[origin.call_index] is not witness or not _native_equal(witness,wvalue)):
            return False
        candidates=[r for r in base["records"] if r.get("record_index")==parent_value["record_index"]]
        # A wire-trimmed whole suffix is allowed, but duplicate/modified rows are not.
        if len(candidates)>1: return False
        if candidates:
            row=candidates[0]
            if id(row) in seen or expand_relation_source_bases(row) is not row or not _native_equal(row,parent_value):return False
            seen.add(id(row))
    return all(any(_native_equal(r,p) for _,_,_,p in f["facts"]) for r in base["records"])


def _import_argument_relation(index, child, formal, binding_index, origin, parent, caller_basis, selected_basis, parent_view):
    occurrences={k:("anonymous_callable_declaration" if k=="callback_declaration" else
        "callable_body" if k=="callback_body" else "argument_expression",child["spans"]["callback" if k=="callback_declaration" else k])
        for k in ("argument","callback_declaration","callback_body")}
    occurrences.update(parameter_declaration=("formal_parameter",formal["spans"]["parameter_declaration"]),
                       parameter_binding=("declaration_binding",formal["spans"]["parameter_binding"]))
    row=source_relation_record(index,occurrences,[
        ("inline_callback_syntax","argument","callback_declaration"),
        ("contains_body","callback_declaration","callback_body"),
        ("first_argument_formal_source_correspondence","argument","parameter_declaration"),
        ("declares_binding","parameter_declaration","parameter_binding")],
        endpoint_basis={k:selected_basis if k.startswith("parameter_") else caller_basis for k in occurrences})
    row.update(parent_call={"view":parent_view,"record_index":parent["record_index"],"source_call_ordinal":origin.call_index},
        source_symbol_ordinal=origin.symbol_index,source_call_ordinal=origin.call_index,
        argument_binding_kind="inline_arrow_expression",argument_index=0,formal_parameter_index=0,
        returned_parameter_binding_index=binding_index,catalogue_index_semantics="local_witness_not_argument_position")
    return row


def project_import_argument_supplies(planned,focus,files,statuses,base,*,primary_basis,primary_matches,budget):
    """Late optional facet over a native parent; no IO, lookup or second scan."""
    from tools.core.source_import_call_contract import ARGUMENT_KEY, import_argument_current
    from tools.core.returned_callable_source_contract import KEY as RKEY,FIRST_FORMAL_KEY,first_formal_current
    from tools.core.state_flow import _focus_relation_source_basis
    view={"status":"unavailable","reason":"import_argument_parents_unavailable","records":[],
        "record_count":None,"shown":0,"omitted":None,"visited_records":0,"basis":deepcopy(primary_basis),
        "runtime_execution":"not_performed","runtime_value_transfer":"not_established","withheld_reasons":{}}
    result={"view":view,"supplies":[],"frame":None,"visited_records":0}
    frame=planned.get("_import_supply_frame") if isinstance(planned,dict) else None
    if type(frame) is not _ImportSupplyFrame or type(budget) is not int or budget<1:return result
    f=frame.data
    minimum=1+len(f["rows"])+len(f["entries"])+len(f["index_value"])+len(f["facts"])
    if minimum>budget:
        view["reason"]="import_argument_shared_work_limit";return result
    cost=(1+len(f["rows"])+len(f["entries"])+len(f["index_value"])
        +sum(len(v) for v in f["index_value"].values())+sum(len(v or []) for _,_,v in f["imports"])
        +sum(1+len(p.get("nodes",[]))+len(p.get("relations",[])) for _,_,_,p in f["facts"]))
    record=f["record"];selected=f["selected"];root=selected.get(RKEY);formal=selected.get(FIRST_FORMAL_KEY)
    if not isinstance(root,dict) or not isinstance(root.get("outer_parameter_bindings"),list):return result
    bindings=root["outer_parameter_bindings"]
    guards={}; child_cost=1+len(root.get("records",[]))+len(bindings)
    for entry,_,_,_ in f["facts"]:
        origin=entry["origin"];key=(id(origin.record),origin.symbol_index)
        if key not in guards:
            base_guard=origin.symbol.get(KEY);child=origin.symbol.get(ARGUMENT_KEY)
            if (not isinstance(base_guard,dict) or not isinstance(child,dict)
                    or not isinstance(base_guard.get("records"),list) or len(base_guard["records"])>ROW_LIMIT
                    or not isinstance(child.get("records"),list) or len(child["records"])>ROW_LIMIT):return result
            guards[key]=(origin,base_guard,child,deepcopy(child),deepcopy(base_guard))
            child_cost+=1+2*len(base_guard.get("records",[]))
    cost=2*(cost+child_cost+len(bindings)*len(f["facts"]))
    if cost>budget:
        view["reason"]="import_argument_shared_work_limit";return result
    view["visited_records"]=cost;result["visited_records"]=cost
    if not _import_frame_current(frame,planned,focus,files,statuses,base,primary_basis,primary_matches):return result
    saved_formal=deepcopy(formal);saved_root=deepcopy(root)
    if not first_formal_current(formal,root,selected,source_hash=record.get("hash"),
            file_size=record.get("size"),line_count=record.get("loc")) or formal["status"]!="observed":
        view["reason"]="import_argument_first_formal_unavailable";return result
    matched=[i for i,b in enumerate(bindings) if b["spans"]==formal["spans"] and b["parameter_name"]==formal["parameter_name"]]
    if len(matched)!=1:
        view.update(status="observed",reason="first_formal_has_no_retained_use",record_count=0,omitted=0)
        return result
    index=matched[0]
    for origin,parent,child,_,_ in guards.values():
        if not import_argument_current(child,parent,origin.symbol.get("import_call_evidence"),origin.symbol,
                source_hash=origin.record.get("hash"),file_size=origin.record.get("size"),line_count=origin.record.get("loc")):
            view["reason"]="import_argument_native_child_unavailable";return result
    for entry,witness,basis,parent in f["facts"]:
        if not any(_native_equal(r,parent) for r in base["records"]):continue
        origin=entry["origin"];child=origin.symbol[ARGUMENT_KEY]["records"][origin.call_index]
        if child["status"]!="observed":
            view["withheld_reasons"][child["reason"]]=view["withheld_reasons"].get(child["reason"],0)+1;continue
        row=_import_argument_relation(len(view["records"]),child,formal,index,origin,parent,basis,planned["selected_basis"],VIEW)
        view["records"].append(row);result["supplies"].append(((entry["target"]["atlas_ref"],origin.symbol_index,origin.call_index),row,index))
    if (not _import_frame_current(frame,planned,focus,files,statuses,base,primary_basis,primary_matches)
            or selected.get(FIRST_FORMAL_KEY) is not formal or selected.get(RKEY) is not root
            or not _native_equal(formal,saved_formal) or not _native_equal(root,saved_root)
            or any(o.symbol.get(ARGUMENT_KEY) is not c or o.symbol.get(KEY) is not p or not _native_equal(c,cv) or not _native_equal(p,pv)
                   for o,p,c,cv,pv in guards.values())):
        view.update(reason="import_argument_held_membership_changed",records=[]);result["supplies"]=[];return result
    view.update(status="partial" if base["status"]=="partial" or view["withheld_reasons"] else "observed",
        reason="retained_import_argument_first_formal_source_only",record_count=len(view["records"]),
        shown=len(view["records"]),omitted=0)
    result["frame"]=(frame,formal,saved_formal,root,saved_root,guards,view,view["records"],
        list(view["records"]),deepcopy(view),result["supplies"],list(result["supplies"]))
    return result


def import_supplies_current(admission,planned,focus,files,statuses,base,primary,matches):
    if not admission or admission.get("frame") is None:return False
    frame,formal,fvalue,root,rvalue,guards,view,rows,row_refs,view_value,supplies,supply_refs=admission["frame"]
    from tools.core.returned_callable_source_contract import FIRST_FORMAL_KEY,KEY as RKEY
    from tools.core.source_relation_projection import expand_relation_source_bases
    if (admission.get("view") is not view or view.get("records") is not rows or not _native_equal(view,view_value)
            or any(type(view.get(k)) is not int for k in ("shown","record_count","omitted","visited_records"))
            or len(rows)!=len(row_refs) or any(a is not b for a,b in zip(rows,row_refs))
            or admission.get("supplies") is not supplies or len(supplies)!=len(supply_refs)
            or any(a is not b for a,b in zip(supplies,supply_refs))
            or any(expand_relation_source_bases(r) is not r or any(type(r.get(k)) is not int for k in
                ("record_index","source_symbol_ordinal","source_call_ordinal","argument_index","formal_parameter_index",
                 "returned_parameter_binding_index")) or any(type(r.get("parent_call",{}).get(k)) is not int
                    for k in ("record_index","source_call_ordinal")) for r in rows)):
        return False
    return (_import_frame_current(frame,planned,focus,files,statuses,base,primary,matches)
        and frame.data["selected"].get(FIRST_FORMAL_KEY) is formal and _native_equal(formal,fvalue)
        and frame.data["selected"].get(RKEY) is root and _native_equal(root,rvalue)
        and all(o.symbol.get(ARGUMENT_KEY) is c and o.symbol.get(KEY) is p and _native_equal(c,cv) and _native_equal(p,pv)
                for o,p,c,cv,pv in guards.values()))


WORKSPACE_VIEW = "source_workspace_import_relations"


def project_workspace_import_relations(plan, atlas, focus, context, qualify, *, primary_basis, limit, budget):
    """Late typed-selection adapter; no resolver, parser, IO or all-project scan."""
    from tools.core.source_call_origins import ReverseCallOrigin, WorkspaceImportOrigin, WorkspaceSourcePair
    from tools.core.returned_callable_source_contract import KEY as RKEY, FIRST_FORMAL_KEY, first_formal_current, returned_callable_current
    from tools.core.source_import_call_contract import import_argument_current
    from tools.core.workspace_package_source_contract import fingerprint
    view=deepcopy(plan["view"])
    view.update(basis=deepcopy(primary_basis), mutation_authority="none", offset_unit="utf8_bytes",
                record_count_semantics="retained_source_associations_not_complete_call_graph")
    child_view={"status":"unavailable","reason":"workspace_argument_unavailable","records":[],
        "record_count":None,"shown":0,"omitted":None,"visited_records":0,
        "runtime_execution":"not_performed","runtime_value_transfer":"not_established"}
    view["argument_parameter_companion"]=child_view
    result={"view":view,"supplies":[],"visited_records":view["visited_records"],"current":None}
    used=view["visited_records"]
    def spend(count):
        nonlocal used
        if type(count) is not int or count<0 or used+count>budget:return False
        used+=count
        view["visited_records"]=used;result["visited_records"]=used
        return True
    def withhold(reason):
        reasons=view["withheld_reasons"];reasons[reason]=reasons.get(reason,0)+1
    selected=context.get("root_symbol");record=context.get("root_record")
    target=focus.get("target",{});tp=focus.get("selector",{}).get("project")
    files=atlas.get(tp,{}).get("files",{})
    catalogue=plan.get("catalogue")
    selection=plan.get("selection")
    from tools.core.workspace_package_source_contract import query_selection_current
    selection_ok=(query_selection_current(selection) if selection is not None
        else isinstance(catalogue,dict) and fingerprint(catalogue)==plan.get("catalogue_value"))
    if (type(limit) is not int or not 0<limit<=ROW_LIMIT or type(budget) is not int or budget<used
            or focus.get("status")!="selected" or focus.get("search_complete") is not True
            or focus.get("source_binding")!="snapshot_and_live_match"
            or not selection_ok
            or files.get(target.get("atlas_ref","").partition("::")[2]) is not record
            or not isinstance(selected,dict) or not isinstance(record,dict)
            or selected.get("exported") is not True or selected.get("export_kind")!="named"
            or selected.get("type") not in {"Function","Arrow","Hook","Component"}
            or not isinstance(record.get("symbols"),list) or not callable(qualify)):
        return result
    symbols=record["symbols"]
    if not spend(len(symbols)):withhold("workspace_shared_work_limit");return result
    exports=[s for s in symbols if isinstance(s,dict) and s.get("name")==selected.get("name") and s.get("exported")]
    if len(exports)!=1 or exports[0] is not selected:
        withhold("workspace_direct_export_unavailable");return result
    root=selected.get(RKEY);formal=selected.get(FIRST_FORMAL_KEY)
    if not isinstance(root,dict) or not isinstance(root.get("outer_parameter_bindings"),list):return result
    if not spend(2+len(root.get("records",[]))+len(root["outer_parameter_bindings"])):return result
    if (not returned_callable_current(root,selected,source_hash=record.get("hash"),file_size=record.get("size"),line_count=record.get("loc"))
            or not first_formal_current(formal,root,selected,source_hash=record.get("hash"),file_size=record.get("size"),line_count=record.get("loc"))
            or formal.get("status")!="observed"):
        withhold("workspace_first_formal_unavailable");return result
    matched=[i for i,b in enumerate(root["outer_parameter_bindings"]) if b["spans"]==formal["spans"] and b["parameter_name"]==formal["parameter_name"]]
    if len(matched)!=1:
        withhold("workspace_retained_parameter_use_unavailable");return result
    binding_index=matched[0]
    saved_root,saved_formal=deepcopy(root),deepcopy(formal)
    facts=[];parents=[];seen=set();pairs=[]
    for entry in plan["entries"]:
        imports=entry["caller_record"].get("import_records")
        caller_symbols=entry["caller_record"].get("symbols")
        if not isinstance(imports,list) or not isinstance(caller_symbols,list):
            withhold("workspace_caller_metadata_unavailable");continue
        if not spend(2+len(imports)+len(caller_symbols)):
            withhold("workspace_shared_work_limit");break
        pair=qualify(entry)
        if type(pair) is not WorkspaceSourcePair or not callable(pair.current) or not pair.current():
            withhold("workspace_paired_primary_or_source_unavailable");continue
        same=[row for row in imports if isinstance(row,dict) and row.get("raw_source")==entry["import_record"].get("raw_source")]
        if (len(same)!=1 or same[0] is not entry["import_record"] or same[0].get("kind")!="named"
                or same[0].get("name")!=selected["name"]):
            withhold("workspace_named_import_not_unique");continue
        pairs.append(pair)
        for si,symbol in enumerate(caller_symbols):
            if not isinstance(symbol,dict) or symbol.get("type") not in {"Function","Arrow","Hook","Component"}:continue
            base=symbol.get(KEY);arguments=symbol.get(ARGUMENT_KEY);carrier=symbol.get("import_call_evidence")
            rows=base.get("records") if isinstance(base,dict) else None
            if not isinstance(rows,list) or len(rows)>ROW_LIMIT:
                withhold("workspace_exact_call_unavailable");continue
            if not spend(2+4*len(rows)):
                withhold("workspace_shared_work_limit");break
            if not direct_named_import_call_current(base,carrier,symbol,
                    source_hash=entry["caller_record"].get("hash"),file_size=entry["caller_record"].get("size"),line_count=entry["caller_record"].get("loc")):
                withhold("workspace_exact_call_unavailable");continue
            arguments_valid=import_argument_current(arguments,base,carrier,symbol,
                source_hash=entry["caller_record"].get("hash"),file_size=entry["caller_record"].get("size"),line_count=entry["caller_record"].get("loc"))
            for ci,witness in enumerate(rows):
                if (witness.get("status")!="observed" or witness["binding"]["source"]!=same[0]["raw_source"]
                        or witness["binding"]["importedName"]!=selected["name"]):continue
                key=(entry["descriptor"]["caller_ref"],si,ci)
                if key in seen:continue
                seen.add(key)
                if len(view["records"])>=limit:
                    withhold("workspace_source_item_limit");continue
                call=carrier["calls"][ci]
                parent={"status":"target_candidate","reason":"declared_workspace_named_import_source",
                    "caller":pair.caller_target,"caller_symbol":symbol["name"],"call_line":call["line"],
                    "call_end_line":call["end_line"],"runtime_execution":"not_established"}
                origin=ReverseCallOrigin(parent,entry["caller_record"],symbol,si,ci,call)
                wrapped=WorkspaceImportOrigin(origin,pair.caller_project,tp,pair.caller_files,pair.frames)
                parents.append(parent)
                if not retained_call_origin_current(origin,parents,retained_parent_indices(parents),pair.caller_files,
                        pair.caller_project,carrier_key="import_call_evidence"):
                    withhold("workspace_native_membership_unavailable");parents.pop();continue
                spans=witness["spans"]
                occurrences={"caller_callable":("callable_declaration",base["owner"]),
                    "call":("call_expression",spans["call"]),"callee":("identifier_reference",spans["callee"]),
                    "import_binding":("declaration_binding",spans["import_binding"]),
                    "module_specifier":("module_literal_token",spans["module_specifier"]),
                    "exported_callable":("callable_declaration",{"start":selected["start"],"end":selected["end"],
                        "line":selected["line"],"end_line":selected.get("end_line",selected.get("endLine"))})}
                relation=source_relation_record(len(view["records"]),occurrences,[
                    ("contains_call","caller_callable","call"),("callee_token","call","callee"),
                    ("lexical_named_import_binding","callee","import_binding"),
                    ("declared_module","import_binding","module_specifier"),
                    ("declared_workspace_import_export_source_association","import_binding","exported_callable")],
                    endpoint_basis={k:pair.selected_basis if k=="exported_callable" else pair.caller_basis for k in occurrences})
                relation.update(source_symbol_ordinal=si,source_call_ordinal=ci,binding=deepcopy(witness["binding"]))
                view["records"].append(relation)
                if arguments_valid and arguments["records"][ci]["status"]=="observed":
                    child=arguments["records"][ci]
                    row=_import_argument_relation(len(child_view["records"]),child,formal,binding_index,origin,
                        relation,pair.caller_basis,pair.selected_basis,WORKSPACE_VIEW)
                    child_view["records"].append(row);result["supplies"].append((key,row,binding_index))
                else:withhold("workspace_inline_argument_unavailable")
                facts.append((wrapped,pair,base,deepcopy(base),arguments,deepcopy(arguments),deepcopy(carrier)))
    def current():
        if (selected.get(RKEY) is not root or selected.get(FIRST_FORMAL_KEY) is not formal
                or not _native_equal(root,saved_root) or not _native_equal(formal,saved_formal)
                or (selection is not None and not query_selection_current(selection))
                or (selection is None and (fingerprint(catalogue)!=plan["catalogue_value"]
                    or atlas.get(tp,{}).get("project",{}).get("workspace_package_importers") is not catalogue))
                or files.get(target["atlas_ref"].partition("::")[2]) is not record
                or record.get("symbols") is not symbols or sum(s is selected for s in symbols)!=1):
            return False
        indices=retained_parent_indices(parents)
        return all(pair.current() for pair in pairs) and all(
            retained_call_origin_current(w.origin,parents,indices,w.caller_files,w.caller_project,carrier_key="import_call_evidence")
            and w.origin.symbol.get(KEY) is base and _native_equal(base,bvalue)
            and w.origin.symbol.get(ARGUMENT_KEY) is args and _native_equal(args,avalue)
            and _native_equal(w.origin.symbol.get("import_call_evidence"),cvalue)
            for w,pair,base,bvalue,args,avalue,cvalue in facts)
    if not spend(1+len(facts)+len(pairs)) or not current():
        view.update(status="partial",reason="workspace_held_membership_or_work_changed",records=[])
        child_view["records"]=[];result["supplies"]=[];return result
    partial=selection is not None or bool(view["withheld_reasons"]) or catalogue["status"]!="complete"
    view.update(status="partial" if partial else "observed",reason="declared_workspace_source_association_only",
        record_count=len(view["records"]),shown=len(view["records"]),omitted=None if partial else 0)
    child_view.update(status="partial" if partial else "observed",reason="retained_workspace_inline_first_formal_source_only",
        record_count=len(child_view["records"]),shown=len(child_view["records"]),omitted=None if partial else 0)
    result["current"]=current
    return result
