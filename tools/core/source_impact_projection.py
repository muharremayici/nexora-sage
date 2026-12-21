"""Bounded query-time source-call composition; no acquisition or runtime authority."""

from tools.core.source_relation_projection import VIEW, OUTGOING_PATHS, OUTGOING_PATH_VERSION
from collections import deque
from copy import deepcopy

from tools.core.source_call_origins import ReverseCallOrigin
from tools.core.source_reverse_same_file_relations import (
    plan_same_file_relations, project_same_file_relations,
)
from tools.core.source_reverse_import_relations import (
    plan_reverse_import_relations, project_reverse_import_relations,
)
from tools.core.state_flow import (
    _focus_relation_primary_basis_valid, _focus_relation_source_basis, _focus_relation_span_in_file,
    _focus_same_file_direct_calls, _focus_upstream_named_import_calls,
)

_KINDS = {"Function", "Arrow", "Hook", "Component"}


class _Unavailable(Exception):
    pass


class _Exhausted(Exception):
    pass


def _span(row):
    return {key: row.get(key) for key in ("start", "end", "line", "end_line")}


def _empty():
    return {"status": "unavailable", "reason": "source_impact_root_unavailable",
        "direction": "upstream", "requested_depth": 2, "reached_depth": 0,
        "selection_scope": "retained_exact_callable_occurrences", "offset_unit": "utf8_bytes",
        "sources": [], "nodes": [], "records": [], "frontiers": [],
        "record_count": 0, "shown": 0, "omitted": 0, "visited_records": 0,
        "record_count_semantics": "admitted_observed_step_records_only_not_all_callers",
        "whole_graph_completeness": "not_established", "runtime_execution": "not_performed",
        "runtime_path_feasibility": "not_established", "mutation_authority": "none",
        "freshness_scope": "one_primary_frame_and_per_file_observations_not_atomic_live_snapshot"}


class _Query:
    def __init__(self, focus, contexts, query, statuses, primary, qualify, limit, budget):
        self.view = _empty()
        self.focus, self.contexts, self.query = focus, contexts, query
        self.statuses, self.primary, self.qualify = statuses, primary, qualify
        self.limit, self.budget = limit, budget
        self.files = query["files"]
        self.project = query["project"]
        self.sources, self.nodes, self.occurrences, self.edges = {}, {}, {}, set()
        self.root_views = {}
        self.resolution = None

    def spend(self, count):
        if type(count) is not int or count < 0 or self.view["visited_records"] + count > self.budget:
            raise _Exhausted
        self.view["visited_records"] += count

    def frontier(self, node, reason, *, family=None, known=None):
        item = {"node": node, "reason": reason, "known_omitted": known}
        if family is not None:
            item["family"] = family
        if item not in self.view["frontiers"]:
            self.view["frontiers"].append(item)

    def anchor(self, binding):
        target, record, symbol = binding
        probe = {"selector": {"project": self.project}}
        basis = _focus_relation_source_basis(probe, self.files, self.statuses, target)
        if (basis is None or self.files.get(target["atlas_ref"].partition("::")[2]) is not record
                or not isinstance(symbol, dict) or not isinstance(symbol.get("type"), str) or symbol["type"] not in _KINDS
                or symbol.get("name") != target.get("symbol")
                or symbol.get("line") != target.get("start_line")
                or symbol.get("end_line") != target.get("end_line")
                or not _focus_relation_span_in_file(_span(symbol), basis, self.files)):
            raise _Unavailable
        ref = basis["target_ref"]
        if ref not in self.occurrences:
            rows = record.get("symbols")
            if not isinstance(rows, list):
                raise _Unavailable
            self.spend(len(rows))
            index = {}
            for row in rows:
                if not isinstance(row, dict):
                    raise _Unavailable
                if isinstance(row.get("type"), str) and row["type"] in _KINDS:
                    span = _span(row)
                    if not _focus_relation_span_in_file(span, basis, self.files):
                        raise _Unavailable
                    index.setdefault(tuple(span.values()), []).append(row)
            self.occurrences[ref] = index
        rows = self.occurrences[ref].get(tuple(_span(symbol).values()), [])
        self.spend(1)
        if len(rows) != 1 or rows[0] is not symbol:
            raise _Unavailable
        return (tuple(self.primary[k] for k in ("storage_namespace", "primary_source", "primary_identity")),
                tuple(basis[k] for k in ("target_ref", "source_hash", "ast_contract_version")),
                tuple(_span(symbol).values())), basis

    def source(self, basis):
        key = tuple(basis[k] for k in ("target_ref", "source_hash", "ast_contract_version"))
        if key not in self.sources:
            ident = len(self.sources)
            self.sources[key] = ident
            self.view["sources"].append({"id": ident, **basis})
        return self.sources[key]

    def node(self, binding, depth):
        key, basis = self.anchor(binding)
        if key not in self.nodes:
            ident = len(self.nodes)
            self.nodes[key] = ident
            self.view["nodes"].append({"id": ident, "basis": self.source(basis),
                "kind": "callable_declaration", "span": _span(binding[2]),
                "symbol": binding[2]["name"], "observed_depth": depth})
        return key, self.nodes[key], basis

    def held_focus(self, binding):
        self.anchor(binding)
        focus = {"status": "selected", "search_complete": True,
            "selection_scope": "canonical_declaration_occurrence_not_name_search",
            "selector": {"project": self.project, "file": binding[0]["atlas_ref"].partition("::")[2],
                         "symbol": binding[2]["name"], "declaration_span": _span(binding[2])},
            "target": binding[0], "source_binding": "snapshot_and_live_match", "visited_records": 0}
        contexts = {"same_file": {"record": binding[1], "symbol": binding[2], "origins": []},
            "import": {"record": binding[1], "symbol": binding[2], "origins": [],
                       "file_index": self.query["file_index"],
                       "auxiliary_inputs": self.query["project_data"].get("typescript_auxiliary_inputs")}}
        remaining = self.budget - self.view["visited_records"]
        focus["same_file_direct_calls"] = _focus_same_file_direct_calls(
            binding[1], binding[2], binding[0], self.limit, remaining, _deferred_exact=contexts["same_file"])
        self.spend(focus["same_file_direct_calls"]["visited_records"])
        focus["upstream_direct_import_calls"] = _focus_upstream_named_import_calls(
            self.query["importer_rows"], self.query["file_index"], binding[2], binding[0],
            self.project, self.limit, self.budget-self.view["visited_records"], _deferred_exact=contexts["import"])
        self.spend(focus["upstream_direct_import_calls"]["visited_records"])
        return focus, contexts

    def frames(self, focus, contexts, binding, root):
        families = (("same_file", "same_file_direct_calls", "source_same_file_upstream_relations",
                     plan_same_file_relations, project_same_file_relations, "target_declaration"),
                    ("import", "upstream_direct_import_calls", "source_upstream_relations",
                     plan_reverse_import_relations, project_reverse_import_relations, "exported_callable"))
        for family, parent, view_name, plan, project, target_role in families:
            # Retained navigation endpoints are bounded before acquisition. They
            # receive held file/primary observations, never relation authority.
            origins = contexts[family].get("origins", [])
            if not isinstance(origins, list) or len(origins) > self.limit:
                raise _Unavailable
            self.spend(1+len(origins))
            endpoints = []
            for origin in origins:
                if not isinstance(origin, ReverseCallOrigin):
                    continue
                target = origin.parent.get("caller") if isinstance(origin.parent, dict) else None
                if (not isinstance(target, dict) or not isinstance(origin.symbol, dict)
                        or not isinstance(target.get("atlas_ref"), str)
                        or self.files.get(target["atlas_ref"].partition("::")[2]) is not origin.record
                        or not isinstance(origin.symbol.get("name"), str)):
                    continue
                endpoints.append({"target": {**target, "symbol": origin.symbol["name"]},
                                  "target_record": origin.record})
            matches = self.qualify({"entries": endpoints}, focus, binding[1])
            if not isinstance(matches, dict) or matches.get(focus["target"]["atlas_ref"]) is not True:
                raise _Unavailable
            remaining = self.budget-self.view["visited_records"]
            prepared = plan(focus, self.files, self.statuses, contexts[family],
                            primary_basis=self.primary, limit=self.limit, budget=remaining)
            planning_work = prepared["view"]["visited_records"]
            self.spend(planning_work)
            result = project(prepared, focus, self.files, self.statuses,
                primary_basis=self.primary, primary_matches=matches, budget=remaining,
                **({"capture_supply":True} if root and family=="import" and self.query.get("_capture_import_supply") else {}))
            self.spend(result["visited_records"]-planning_work)
            if root:
                self.root_views[view_name] = deepcopy(result)
                if family == "same_file":
                    # Private, request-local late facet; no second caller scan/qualification.
                    self.query["_same_file_argument_plan"] = (prepared, matches)
                elif family == "import":
                    self.query["_import_argument_plan"] = (prepared, matches)
            yield family, parent, result, prepared, target_role

    def run(self):
        root_binding = (self.focus["target"], self.query["root_record"], self.query["root_symbol"])
        self.spend(1)
        if self.qualify({"entries": []}, self.focus, root_binding[1]).get(root_binding[0]["atlas_ref"]) is not True:
            raise _Unavailable
        root_key, root_id, _ = self.node(root_binding, 0)
        self.view.update(primary=deepcopy(self.primary), root=root_id)
        queue = deque([(root_binding, root_key, root_id, 0)])
        expanded = set()
        while queue:
            binding, key, ident, depth = queue.popleft()
            self.spend(1)
            if key in expanded:
                self.frontier(ident, "cycle_or_shared_callable_already_expanded")
                continue
            if depth >= 2:
                self.frontier(ident, "requested_depth_reached")
                continue
            expanded.add(key)
            if len(self.view["records"]) >= self.limit:
                self.frontier(ident, "edge_limit")
                break
            try:
                focus, contexts = ((self.focus, self.contexts) if depth == 0 else self.held_focus(binding))
                for family, parent, frame, prepared, target_role in self.frames(focus, contexts, binding, depth == 0):
                    origins = {(e["parent_index"], e["origin"].call_index): e for e in prepared["entries"]
                               if isinstance(e.get("origin"), ReverseCallOrigin)}
                    if frame.get("status") != "observed":
                        self.frontier(ident, frame.get("reason", "first_hop_unavailable"),
                                      family=family, known=frame.get("omitted"))
                    resolution = frame.get("resolution_context_identity")
                    if family == "import" and frame["records"]:
                        if not resolution or self.resolution not in (None, resolution):
                            self.frontier(ident, "resolution_context_mismatch", family=family)
                            continue
                        self.resolution = resolution
                    for record in frame["records"]:
                        self.spend(1)
                        if (type(record.get("record_index")) is not int
                                or type(record.get("source_call_ordinal")) is not int
                                or record.get("evidence_class") != "recorded_source_syntax"
                                or record.get("runtime_execution") != "not_performed"
                                or record.get("upstream_candidate") != {"view": parent, "item_index": record["record_index"]}):
                            self.frontier(ident, "retained_origin_unavailable", family=family)
                            continue
                        entry = origins.get((record.get("record_index"), record.get("source_call_ordinal")))
                        if entry is None:
                            self.frontier(ident, "retained_origin_unavailable", family=family)
                            continue
                        caller_symbol = entry["origin"].symbol
                        caller_target = {**entry["target"], "start_line": caller_symbol.get("line"),
                                         "end_line": caller_symbol.get("end_line")}
                        caller = (caller_target, entry["target_record"], caller_symbol)
                        nodes = {n["id"]: n for n in record["nodes"]}
                        caller_key, caller_basis = self.anchor(caller)
                        _, callee_basis = self.anchor(binding)
                        frame_basis = frame.get("basis", {})
                        if family == "same_file":
                            frame_basis = frame_basis.get("primary")
                        if (frame_basis != self.primary
                                or nodes["caller_callable"]["kind"] != "callable_declaration"
                                or nodes[target_role]["kind"] != "callable_declaration"
                                or any(n.get("basis") not in (caller_basis, callee_basis)
                                       or not _focus_relation_span_in_file(n.get("span"), n["basis"], self.files)
                                       for n in record["nodes"])
                                or nodes["caller_callable"]["span"] != _span(caller[2])
                                or nodes["caller_callable"]["basis"] != caller_basis
                                or nodes[target_role]["span"] != _span(binding[2])
                                or nodes[target_role]["basis"] != callee_basis):
                            self.frontier(ident, "qualified_occurrence_mismatch", family=family)
                            continue
                        edge_key = (family, caller_key, key, tuple(nodes["call"]["span"].values()), record["source_call_ordinal"])
                        if edge_key in self.edges:
                            continue
                        self.edges.add(edge_key)
                        self.view["record_count"] += 1
                        if len(self.view["records"]) >= self.limit:
                            self.view["omitted"] += 1
                            self.frontier(ident, "edge_limit", family=family)
                            continue
                        _, caller_id, _ = self.node(caller, depth+1)
                        witnesses = [{"role": n["id"], "kind": n["kind"], "basis": self.source(n["basis"]),
                                      "span": deepcopy(n["span"])} for n in record["nodes"]
                                     if n["id"] not in {"caller_callable", target_role}]
                        self.view["records"].append({"caller": caller_id, "callee": ident, "family": family,
                            "source_call_ordinal": record["source_call_ordinal"], "witnesses": witnesses,
                            "provenance": {"parent_view": parent, "record_index": record["record_index"]},
                            "evidence_class": "recorded_source_syntax"})
                        self.view["reached_depth"] = max(self.view["reached_depth"], depth+1)
                        queue.append((caller, caller_key, caller_id, depth+1))
            except _Unavailable:
                self.frontier(ident, "source_primary_or_occurrence_unavailable")
        self.view.update(shown=len(self.view["records"]), status="partial" if self.view["frontiers"] else "observed",
                         reason="bounded_static_source_neighborhood_only")


def project_source_impact(focus, contexts, query, statuses, *, primary_basis, qualify, limit, budget):
    view = _empty()
    if (not isinstance(query, dict) or not isinstance(query.get("files"), dict)
            or not isinstance(query.get("project_data"), dict)
            or query["project_data"].get("files") is not query["files"]
            or not isinstance(focus, dict) or not isinstance(focus.get("target"), dict)
            or not isinstance(contexts, dict) or any(not isinstance(contexts.get(k), dict) for k in ("same_file", "import"))
            or not isinstance(statuses, dict) or not callable(qualify)
            or not all(k in query for k in ("root_record", "root_symbol", "file_index", "importer_rows"))
            or query.get("project") != focus.get("selector", {}).get("project")
            or focus.get("status") != "selected" or focus.get("search_complete") is not True
            or focus.get("source_binding") != "snapshot_and_live_match"
            or not _focus_relation_primary_basis_valid(primary_basis)
            or type(limit) is not int or limit < 1 or type(budget) is not int or budget < 1):
        return view, {}
    worker = _Query(focus, contexts, query, statuses, primary_basis, qualify, limit, budget)
    try:
        worker.run()
    except (_Unavailable, _Exhausted) as exc:
        worker.view.update(status="partial" if worker.view["nodes"] else "unavailable",
            reason="shared_work_limit" if isinstance(exc, _Exhausted) else "source_primary_or_occurrence_unavailable")
        if worker.view["nodes"]:
            worker.frontier(0, worker.view["reason"])
        worker.view["shown"] = len(worker.view["records"])
    return worker.view, worker.root_views


def prune_source_impact(view):
    """Keep a rooted graph after complete edge units are removed by the wire meter."""
    work = 0
    incoming = {}
    for edge in view["records"]:
        work += 1
        incoming.setdefault(edge["callee"], []).append(edge["caller"])
    distances = {view.get("root"): 0}
    queue = deque(distances)
    while queue:
        node = queue.popleft(); work += 1
        for caller in incoming.get(node, []):
            work += 1
            if caller not in distances:
                distances[caller] = distances[node]+1; queue.append(caller)
    reachable = set(distances)
    kept = []
    for edge in view["records"]:
        work += 1
        if edge["callee"] in reachable and edge["caller"] in reachable:
            kept.append(edge)
    view["omitted"] += len(view["records"])-len(kept)
    view["records"] = kept
    view["nodes"] = [node for node in view["nodes"] if node["id"] in reachable]
    work += len(view["nodes"])
    for node in view["nodes"]:
        node["observed_depth"] = distances[node["id"]]
    work += len(view["nodes"])
    source_ids = {node["basis"] for node in view["nodes"]}
    source_ids.update(w["basis"] for edge in kept for w in edge["witnesses"])
    work += len(view["nodes"])+sum(len(edge["witnesses"]) for edge in kept)
    work += len(view["sources"])+len(view["frontiers"])
    view["sources"] = [source for source in view["sources"] if source["id"] in source_ids]
    view["frontiers"] = [f for f in view["frontiers"] if f["node"] in reachable]
    view["shown"] = len(kept)
    view["reached_depth"] = max((node["observed_depth"] for node in view["nodes"]), default=0)
    return work


SOURCE_PATHS = "source_paths"
SOURCE_PATH_VERSION = "qualified_source_impact_paths_v1"


def _retained_impact_root(focus, frame, index):
    """One exact root guard shared by independently admitted navigation families."""
    graph=focus.get(VIEW)
    if (not isinstance(graph,dict) or graph.get("primary")!=frame.primary
            or graph.get("status") not in ("observed","partial")):raise _Unavailable
    nodes=index(graph.get("nodes"),"id");sources=index(graph.get("sources"),"id")
    root=nodes.get(graph.get("root"))
    if (root is None or root.get("kind")!="callable_declaration" or root.get("span")!=frame.root_span
            or type(root.get("basis")) is not int):raise _Unavailable
    basis=sources.get(root["basis"])
    if basis is None or {k:v for k,v in basis.items() if k!="id"}!=frame.root_basis:raise _Unavailable
    return root


def project_source_impact_paths(focus, query, frame, *, limit, budget):
    """Reference existing admitted paths; never add call edges or acquire inputs."""
    from tools.core.source_call_origins import ParameterUseNavigationFrame
    from tools.core.source_relation_projection import expand_relation_source_bases
    from tools.core.source_returned_callable_relations import PARAMETER_USE_PATHS, VIEW as returned_key
    value={"version":SOURCE_PATH_VERSION,"status":"unavailable","reason":"impact_path_native_frame_unavailable",
        "records":[],"shown":0,"omitted":None,"visited_records":0,
        "coverage":"retained_qualified_paths_only_not_all_impacts","runtime_execution":"not_performed",
        "runtime_value_transfer":"not_established","whole_graph_completeness":"not_established","mutation_authority":"none"}
    if (type(frame) is not ParameterUseNavigationFrame or frame.focus is not focus or frame.query is not query
            or type(limit) is not int or limit<1 or type(budget) is not int or budget<1):
        return value
    def spend(count):
        if type(count) is not int or count<0 or value["visited_records"]+count>budget:
            raise _Exhausted
        value["visited_records"]+=count
    def resolve(path):
        result=focus
        for key in path.split("."):
            spend(1)
            if not isinstance(result,dict):raise _Unavailable
            result=result.get(key)
        if not isinstance(result,dict):raise _Unavailable
        return result
    def index(rows,field):
        if not isinstance(rows,(list,tuple)):raise _Unavailable
        spend(1+len(rows));out={}
        for row in rows:
            if not isinstance(row,dict):raise _Unavailable
            key=row.get(field)
            if type(key) is not int or key<0 or key in out:raise _Unavailable
            out[key]=row
        return out
    def record(view,locator,saved=None):
        rows=index(view.get("records"),"record_index")
        row=rows.get(locator)
        if row is None:raise _Unavailable
        spend(1+len(row.get("nodes",[]))+len(row.get("relations",[]))+len(row.get("source_bases",[])))
        if saved is not None and index(saved,"record_index").get(locator)!=row:raise _Unavailable
        return row
    try:
        spend(frame.guard_cost)
        if not callable(frame.current) or not frame.current():raise _Unavailable
        root=_retained_impact_root(focus,frame,index)
        returned=resolve(returned_key);paths=resolve(returned_key+"."+PARAMETER_USE_PATHS)
        if returned.get("basis")!=frame.primary or paths.get("status") not in ("observed","partial"):raise _Unavailable
        admitted=index(frame.paths,"record_index");current=index(paths.get("records"),"record_index")
        guards={};unknown=False
        for locator,path in current.items():
            spend(1)
            if path!=admitted.get(locator):raise _Unavailable
            supplied=path.get("supplied",{});use=path.get("use",{})
            key=supplied.get("view")
            if use.get("view")!=returned_key or key not in frame.parents:raise _Unavailable
            child,saved,guard,parent,parent_saved=frame.parents[key]
            if parent.get("basis")!=frame.primary:raise _Unavailable
            if key not in guards:
                spend(frame.guard_cost+1+len(saved)+len(parent_saved))
                guards[key]=callable(guard) and guard()
            if not guards[key]:
                unknown=True;continue
            if resolve(key) is not child or child.get("status") not in ("observed","partial"):
                unknown=True;continue
            supply=record(child,supplied.get("record_index"),saved)
            parent_call=supply.get("parent_call")
            if isinstance(parent_call,dict):
                parent_view=resolve(parent_call.get("view",""))
                if parent_view is not parent:raise _Unavailable
                record(parent,parent_call.get("record_index"),parent_saved)
            held=record(returned,use.get("record_index"))
            spend(1+len(held.get("nodes",[]))+len(held.get("relations",[]))+len(held.get("source_bases",[])))
            expanded=expand_relation_source_bases(held)
            if expanded is None:raise _Unavailable
            owners=[node for node in expanded["nodes"] if node.get("kind")=="callable_declaration"
                and node.get("basis")==frame.root_basis and node.get("span")==frame.root_span]
            if len(owners)!=1:raise _Unavailable
            if len(value["records"])>=limit:
                unknown=True;break
            value["records"].append({"record_index":len(value["records"]),
                "kind":"qualified_parameter_supply_use_source_path",
                "anchor":{"impact_node":root["id"],"use_owner_node":owners[0]["id"]},
                "path_ref":{"view":returned_key+"."+PARAMETER_USE_PATHS,"record_index":locator}})
        value.update(status="partial" if unknown or paths.get("status")=="partial" else "observed",
            reason="qualified_rooted_source_paths_only",shown=len(value["records"]),
            omitted=None if unknown or paths.get("omitted") is None else paths["omitted"])
        if not value["records"]:value.update(status="unavailable",reason="impact_path_retained_parent_unavailable")
    except (_Unavailable,_Exhausted) as exc:
        value.update(status="unavailable",reason="impact_path_shared_work_limit" if isinstance(exc,_Exhausted)
            else "impact_path_identity_or_parent_unavailable",records=[],shown=0,omitted=None)
    return value




def project_outgoing_source_paths(focus, query, frame, *, limit, budget):
    """Attach retained lexical-owner call candidates without adding BFS edges."""
    from tools.core.source_call_origins import OutgoingCallNavigationFrame
    value={"version":OUTGOING_PATH_VERSION,"status":"unavailable","reason":"outgoing_native_frame_unavailable",
        "records":[],"shown":0,"omitted":None,"visited_records":0,
        "coverage":"retained_nested_source_call_candidates_only","runtime_execution":"not_performed",
        "outer_callable_execution":"not_established","runtime_value_transfer":"not_established",
        "whole_graph_completeness":"not_established","mutation_authority":"none"}
    if (type(frame) is not OutgoingCallNavigationFrame or frame.focus is not focus or frame.query is not query
            or type(limit) is not int or limit<1 or type(budget) is not int or budget<1):return value
    def spend(count):
        if type(count) is not int or count<0 or value["visited_records"]+count>budget:raise _Exhausted
        value["visited_records"]+=count
    def index(rows,field):
        if not isinstance(rows,(list,tuple)):raise _Unavailable
        spend(1+len(rows));out={}
        for row in rows:
            if not isinstance(row,dict):raise _Unavailable
            key=row.get(field)
            if type(key) is not int or key<0 or key in out:raise _Unavailable
            out[key]=row
        return out
    try:
        spend(frame.guard_cost)
        if not callable(frame.current) or not frame.current():raise _Unavailable
        root=_retained_impact_root(focus,frame,index)
        parent=focus.get("source_call_relations")
        if (parent is not frame.parent or parent.get("basis")!=frame.primary
                or parent.get("status") not in ("observed","partial")):raise _Unavailable
        current=index(parent.get("records"),"record_index");saved=index(frame.records,"record_index")
        for locator,row in current.items():
            spend(1+len(row.get("nodes",[]))+len(row.get("relations",[])))
            if row!=saved.get(locator):raise _Unavailable
            owner=row.get("lexical_owner_span")
            if (not isinstance(owner,dict) or owner==frame.root_span
                    or not frame.root_span["start"]<=owner.get("start",-1)<owner.get("end",-1)<=frame.root_span["end"]):
                raise _Unavailable
            if len(value["records"])>=limit:break
            value["records"].append({"record_index":len(value["records"]),"kind":"qualified_nested_source_call_path",
                "anchor":{"impact_node":root["id"]},
                "parent_ref":{"view":"source_call_relations","record_index":locator},
                "ownership":{"kind":"selected_callable_contains_local_const_arrow","owner_span_ref":"lexical_owner_span"},
                "call_node":"call","target_node":"callable"})
        value.update(status="partial" if parent.get("status")=="partial" or len(current)>limit else "observed",
            reason="qualified_nested_lexical_owner_source_calls_only",shown=len(value["records"]),
            omitted=None if parent.get("omitted") is None else parent["omitted"]+max(0,len(current)-limit))
        if not value["records"]:value.update(status="unavailable",reason="outgoing_retained_parent_unavailable")
    except (_Unavailable,_Exhausted) as exc:
        value.update(status="unavailable",reason="outgoing_shared_work_limit" if isinstance(exc,_Exhausted)
            else "outgoing_identity_or_parent_unavailable",records=[],shown=0,omitted=None)
    return value
