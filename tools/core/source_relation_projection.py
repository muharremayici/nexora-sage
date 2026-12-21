"""Language-neutral source relation values; no acquisition or runtime authority."""

VIEW = "source_impact_neighborhood"
OUTGOING_PATHS = "outgoing_source_paths"
OUTGOING_PATH_VERSION = "qualified_outgoing_source_call_paths_v1"
from copy import deepcopy
import json


def source_relation_record(record_index, occurrences, links, *, endpoint_basis=None):
    """Build one source-only occurrence graph from already admitted witnesses.

    Node IDs are local to the record. The enclosing selected-file/source basis
    qualifies same-file nodes; cross-file nodes require an explicit basis each.
    Callers retain grammar, snapshot and source admission.
    """
    if type(record_index) is not int or record_index < 0 or not isinstance(occurrences, dict) or not occurrences:
        raise ValueError("relation_occurrences_invalid")
    if any(not isinstance(key, str) or not key or not isinstance(value, tuple) or len(value) != 2
           or not isinstance(value[0], str) or not value[0] or not isinstance(value[1], dict)
           or set(value[1]) != {"start", "end", "line", "end_line"}
           or any(type(number) is not int for number in value[1].values())
           or not 0 <= value[1]["start"] < value[1]["end"]
           or not 1 <= value[1]["line"] <= value[1]["end_line"]
           for key, value in occurrences.items()):
        raise ValueError("relation_occurrences_invalid")
    if not isinstance(links, list) or not links:
        raise ValueError("relation_links_invalid")
    if any(not isinstance(link, tuple) or len(link) != 3 or not all(isinstance(v, str) and v for v in link)
           or link[1] not in occurrences or link[2] not in occurrences for link in links):
        raise ValueError("relation_endpoint_unavailable")
    if endpoint_basis is not None:
        if (not isinstance(endpoint_basis, dict) or set(endpoint_basis) != set(occurrences)
                or any(not isinstance(basis, dict)
                       or set(basis) != {"target_ref", "source_hash", "ast_contract_version"}
                       or any(not isinstance(value, str) or not value for value in basis.values())
                       or len(basis["source_hash"]) != 64
                       or any(char not in "0123456789abcdef" for char in basis["source_hash"])
                       for basis in endpoint_basis.values())):
            raise ValueError("relation_endpoint_basis_invalid")
    return {"record_index": record_index,
            "nodes": [{"id": role, "kind": kind, "span": deepcopy(span),
                       **({"basis": deepcopy(endpoint_basis[role])} if endpoint_basis is not None else {})}
                      for role, (kind, span) in occurrences.items()],
            "relations": [{"kind": kind, "from": start, "to": end} for kind, start, end in links],
            "evidence_class": "recorded_source_syntax", "runtime_execution": "not_performed"}


SOURCE_BASIS_FORMAT = "record_local_source_bases_v1"


def _source_basis_key(basis):
    if (not isinstance(basis, dict)
            or set(basis) != {"target_ref", "source_hash", "ast_contract_version"}
            or any(not isinstance(value, str) or not value for value in basis.values())
            or len(basis["source_hash"]) != 64
            or any(char not in "0123456789abcdef" for char in basis["source_hash"])):
        return None
    return tuple(basis[key] for key in ("target_ref", "source_hash", "ast_contract_version"))


def _qualified_relation_graph(record):
    nodes, edges = record.get("nodes"), record.get("relations")
    if (record.get("evidence_class") != "recorded_source_syntax"
            or record.get("runtime_execution") != "not_performed"
            or not isinstance(nodes, list) or not nodes or not isinstance(edges, list) or not edges):
        return False
    ids = set()
    for node in nodes:
        if (not isinstance(node, dict) or not isinstance(node.get("id"), str) or not node["id"]
                or node["id"] in ids or not isinstance(node.get("kind"), str) or not node["kind"]):
            return False
        span = node.get("span")
        if (not isinstance(span, dict) or set(span) != {"start", "end", "line", "end_line"}
                or any(type(value) is not int for value in span.values())
                or not 0 <= span["start"] < span["end"]
                or not 1 <= span["line"] <= span["end_line"]):
            return False
        ids.add(node["id"])
    return all(isinstance(edge, dict) and isinstance(edge.get("kind"), str) and edge["kind"]
               and isinstance(edge.get("from"), str) and edge["from"] in ids
               and isinstance(edge.get("to"), str) and edge["to"] in ids for edge in edges)


def expand_relation_source_bases(record):
    """Pure transport decoder; None refuses a malformed qualified whole record."""
    if not isinstance(record, dict):
        return None
    nodes = record.get("nodes")
    compact = "basis_format" in record or "source_bases" in record
    has_inline = isinstance(nodes, list) and any(isinstance(n, dict) and "basis" in n for n in nodes)
    has_refs = isinstance(nodes, list) and any(isinstance(n, dict) and "basis_ref" in n for n in nodes)
    if not compact and not has_inline and not has_refs:
        return record  # Legacy source qualification is never reconstructed.
    if not _qualified_relation_graph(record):
        return None
    if not compact:
        if has_refs or any(_source_basis_key(node.get("basis")) is None for node in nodes):
            return None
        return record
    bases = record.get("source_bases")
    if (record.get("basis_format") != SOURCE_BASIS_FORMAT or has_inline
            or not isinstance(bases, list) or not bases):
        return None
    keys = [_source_basis_key(basis) for basis in bases]
    if any(key is None for key in keys) or len(set(keys)) != len(keys):
        return None
    indices = [node.get("basis_ref") for node in nodes]
    if (any(type(index) is not int or not 0 <= index < len(bases) for index in indices)
            or set(indices) != set(range(len(bases)))):
        return None
    expanded = deepcopy(record)
    expanded.pop("basis_format")
    expanded.pop("source_bases")
    for node, index in zip(expanded["nodes"], indices):
        node.pop("basis_ref")
        node["basis"] = deepcopy(bases[index])
    return expanded


def project_relation_source_bases(record):
    """Share exact source descriptors locally only when the whole value shrinks."""
    inline = expand_relation_source_bases(record)
    if inline is None:
        return None
    if "basis_format" in record or not isinstance(record.get("nodes"), list):
        return record
    if not any("basis" in node for node in record["nodes"] if isinstance(node, dict)):
        return record
    projected = deepcopy(record)
    bases, indices = [], {}
    for node in projected["nodes"]:
        basis = node.pop("basis")
        key = _source_basis_key(basis)
        if key not in indices:
            indices[key] = len(bases)
            bases.append(basis)
        node["basis_ref"] = indices[key]
    projected.update(basis_format=SOURCE_BASIS_FORMAT, source_bases=bases)
    options = {"ensure_ascii": False, "separators": (",", ":")}
    return projected if len(json.dumps(projected, **options)) < len(json.dumps(record, **options)) else record


def project_relation_view_source_bases(focus, view_paths, *, work_limit, with_cost=False):
    """Project only declared relation containers; never mutate canonical query data."""
    if not isinstance(focus, dict) or type(work_limit) is not int or work_limit < 0:
        return None
    result, remaining = focus, work_limit
    def finish(value):
        if not with_cost:
            return value
        return {"value": value, "visited_records": min(work_limit, max(0, work_limit-remaining)),
                "status": "projected" if value is not None else "unavailable"}
    for path in view_paths:
        remaining -= len(path)
        view = result
        for key in path:
            view = view.get(key) if isinstance(view, dict) else None
        if not isinstance(view, dict) or "records" not in view:
            if remaining < 0:
                return finish(None)
            continue
        records = view["records"]
        if not isinstance(records, list):
            return finish(None)
        remaining -= len(records)
        projected = []
        for record in records:
            if not isinstance(record, dict):
                return finish(None)
            remaining -= sum(len(record.get(key, [])) for key in ("nodes", "relations", "source_bases")
                             if isinstance(record.get(key, []), list))
            if remaining < 0:
                return finish(None)
            row = project_relation_source_bases(record)
            if row is None:
                return finish(None)
            projected.append(row)
        if remaining < 0:
            return finish(None)
        if any(left is not right for left, right in zip(records, projected)):
            result = dict(result)
            parent = result
            for key in path[:-1]:
                parent[key] = dict(parent[key])
                parent = parent[key]
            parent[path[-1]] = {**view, "records": projected}
    return finish(result)

def outgoing_navigation_policy(policy):
    """One closed presentation descriptor; no request or source acquisition."""
    views = policy.get("focused_source_views") if isinstance(policy, dict) else None
    if not isinstance(views, dict) or len(views) != 1:
        return None
    key, spec = next(iter(views.items()))
    keys = {"view_id", "mode", "projection", "query_scope", "retained_fields",
            "graph_field", "parent_view", "navigation_field", "navigation_version",
            "record_kind", "source_basis_view_paths", "deferred_views", "agent_rule"}
    if (not isinstance(spec, dict) or set(spec) != keys
            or not isinstance(key, str) or not key or spec["view_id"] != key
            or spec["mode"] != "focused_outgoing_navigation_v1"
            or spec["projection"] != "selected_outgoing_navigation_v1"
            or spec["query_scope"] != "exact_depth_two_brief_no_caller"
            or spec["graph_field"] != VIEW or spec["parent_view"] != "source_call_relations"
            or spec["navigation_field"] != OUTGOING_PATHS
            or spec["navigation_version"] != OUTGOING_PATH_VERSION
            or spec["record_kind"] != "qualified_nested_source_call_path"
            or spec["source_basis_view_paths"] != [[spec["parent_view"]]]
            or not isinstance(spec["agent_rule"], str) or not spec["agent_rule"].strip()):
        return None
    for name in ("retained_fields", "deferred_views"):
        values = spec[name]
        if (not isinstance(values, list) or not values
                or any(not isinstance(v, str) or not v.isidentifier() for v in values)
                or len(values) != len(set(values))):
            return None
    fields = set(spec["retained_fields"])
    if (not {"status", "selector", "visited_records", "analysis_root", "source_binding",
             "source_grounding", "next_action"}.issubset(fields)
            or any(v.endswith("_relations") or v in {VIEW, "requested_source_view"}
                   for v in fields)
            or fields.intersection(spec["deferred_views"])
            or spec["parent_view"] in spec["deferred_views"]):
        return None
    return spec


def project_outgoing_navigation_view(focus, spec, followup, *, work_limit):
    """Project held native data only; preserve whole parents and local IDs.

    Missing staged inputs remain explicit and can improve on a later trial.
    A positive path must close over its exact root and whole source parent.
    This transport check cannot authenticate native admission or wire flags.
    """
    spent = 0
    class Refused(Exception):
        pass
    class Exhausted(Exception):
        pass
    def spend(count=1):
        nonlocal spent
        if spent + count > work_limit:
            spent = work_limit
            raise Exhausted
        spent += count
    def measure(value):
        stack = [value]
        while stack:
            current = stack.pop()
            spend()
            if isinstance(current, dict):
                spend(len(current))
                if any(not isinstance(k, str) for k in current):
                    raise Refused
                stack.extend(current.values())
            elif isinstance(current, (list, tuple)):
                spend(len(current))
                stack.extend(current)
            elif current is not None and type(current) not in (str, bool, int, float):
                raise Refused
    def index(rows, field):
        if not isinstance(rows, list):
            raise Refused
        result = {}
        for row in rows:
            spend()
            key = row.get(field) if isinstance(row, dict) else None
            if type(key) is not int or key < 0 or key in result:
                raise Refused
            result[key] = row
        return result
    def span(value):
        return (isinstance(value, dict) and set(value) == {"start", "end", "line", "end_line"}
                and all(type(v) is int for v in value.values())
                and 0 <= value["start"] < value["end"]
                and 1 <= value["line"] <= value["end_line"])
    if (not isinstance(focus, dict) or not isinstance(spec, dict)
            or type(work_limit) is not int or work_limit < 0 or not isinstance(followup, dict)):
        return None
    try:
        spend()
        result = {k: focus[k] for k in spec["retained_fields"] if k in focus}
        result["mode"] = spec["mode"]
        scope = {"id": spec["view_id"], "rule": spec["agent_rule"],
                 "deferred_not_absent": list(spec["deferred_views"]), "followup": followup}
        result["requested_source_view"] = scope
        graph = focus.get(spec["graph_field"])
        parent = focus.get(spec["parent_view"])
        if isinstance(parent, dict):
            result[spec["parent_view"]] = parent
        graph_view = {"projection": spec["projection"],
                      "ordinary_neighborhood": "deferred_not_absent"}
        result[spec["graph_field"]] = graph_view
        nav = graph.get(spec["navigation_field"]) if isinstance(graph, dict) else None
        root = basis = None
        if isinstance(graph, dict) and graph.get("status") in ("observed", "partial"):
            nodes, bases = index(graph.get("nodes"), "id"), index(graph.get("sources"), "id")
            if type(graph.get("root")) is not int or not isinstance(graph.get("primary"), dict) or not graph["primary"]:
                raise Refused
            root = nodes.get(graph.get("root"))
            if not isinstance(root, dict) or root.get("kind") != "callable_declaration" or not span(root.get("span")):
                raise Refused
            basis = bases.get(root.get("basis")) if type(root.get("basis")) is int else None
            if basis is None or _source_basis_key({k:v for k,v in basis.items() if k != "id"}) is None:
                raise Refused
            graph_view.update(root=graph["root"], nodes=[root], sources=[basis], primary=graph.get("primary"))
        else:
            graph_view.update(status="unavailable", reason=(
                graph.get("reason", "outgoing_graph_not_retained") if isinstance(graph, dict)
                else "outgoing_graph_not_retained"))
        scope["navigation_transport"] = "retained" if isinstance(nav, dict) else "not_retained_not_absent"
        if isinstance(nav, dict):
            graph_view[spec["navigation_field"]] = nav
            records = nav.get("records", [])
            if not isinstance(records, list):
                raise Refused
            if records:
                if (nav.get("version") != spec["navigation_version"]
                        or nav.get("status") not in ("observed", "partial")
                        or root is None or not isinstance(parent, dict)
                        or parent.get("status") not in ("observed", "partial")
                        or parent.get("basis") != graph_view.get("primary")):
                    raise Refused
                parents = index(parent.get("records"), "record_index")
                index(records, "record_index")
                for path in records:
                    spend()
                    ref = path.get("parent_ref", {})
                    row = parents.get(ref.get("record_index")) if type(ref.get("record_index")) is int else None
                    if (path.get("kind") != spec["record_kind"] or path.get("anchor") != {"impact_node": root["id"]}
                            or ref.get("view") != spec["parent_view"] or row is None):
                        raise Refused
                    measure(row)
                    row = expand_relation_source_bases(row)
                    if (row is None or not _qualified_relation_graph(row)
                            or any(_source_basis_key(node.get("basis")) is None for node in row["nodes"])):
                        raise Refused
                    ns = {x["id"]: x for x in row["nodes"]}
                    call, target = ns.get(path.get("call_node")), ns.get(path.get("target_node"))
                    owner = row.get("lexical_owner_span")
                    expected_basis = {k:v for k,v in basis.items() if k != "id"}
                    if (not isinstance(call, dict) or call.get("kind") != "call_expression"
                            or not isinstance(target, dict) or target.get("kind") != "callable_declaration"
                            or call.get("basis") != expected_basis or not span(owner)
                            or path.get("ownership") != {"kind":"selected_callable_contains_local_const_arrow",
                                                        "owner_span_ref":"lexical_owner_span"}
                            or not root["span"]["start"] <= owner["start"] <= call["span"]["start"]
                            < call["span"]["end"] <= owner["end"] <= root["span"]["end"]
                            or owner == root["span"]):
                        raise Refused
        measure(result)
        return {"value": deepcopy(result), "visited_records": spent, "reason": None}
    except (Refused, Exhausted) as exc:
        return {"value": None, "visited_records": spent,
                "reason": "outgoing_view_shared_work_limit" if isinstance(exc, Exhausted)
                else "outgoing_view_reference_unavailable"}


# Format vocabulary: source graphs and identity/unknown fields are excluded.
RELATION_ORIENTATION_FIELDS = frozenset({
    "file_context", "import_candidates", "direct_callees",
    "local_arrow_import_callees", "same_file_direct_calls", "upstream_direct_import_calls",
})


def retain_relation_view(section, fits, *, reason):
    """Fit a display copy without erasing source facts or splitting a record.

    Nested relation children depend on the complete parent selection. If fitting
    removes a parent row, withhold those children as a whole. Acquisition and
    source qualification stay outside this presentation owner.
    """
    retained = deepcopy(section)
    while retained["records"] and not fits(retained):
        retained["records"].pop()
        retained["shown"] -= 1
        if retained["omitted"] is not None:
            retained["omitted"] += 1
        retained.update(status="partial", reason=reason)
        for key, child in list(retained.items()):
            if isinstance(child, dict) and isinstance(child.get("records"), list):
                retained[key] = {"status": "unavailable", "reason": "required_parent_output_withheld",
                                 "records": [], "shown": 0, "omitted": child.get("record_count"),
                                 "record_count": child.get("record_count")}
    return retained
