"""Join file-local syntax observations through the current project's resolved value imports."""
from __future__ import annotations
from tools.core.polyglot_imports import import_binding_admission_current

from collections import Counter
from functools import lru_cache

from tools.core.source_snapshot_integrity import source_text_hash


def observed_hook_mutations(meta, content):
    """Read direct TanStack calls from the indexed hook body, including generic and aliased calls."""
    if not meta or (meta.get("parser_evidence") or {}).get("status") != "observed":
        return []
    calls = []
    for symbol in meta.get("symbols") or []:
        if not isinstance(symbol, dict) or symbol.get("canonical_symbol_type") != "hook":
            continue
        evidence = symbol.get("import_call_evidence") or {}
        if (not import_binding_admission_current(evidence) or evidence.get("status") != "observed"
                or evidence.get("binding_scope") != "single_file_lexical_import"):
            continue
        for call in evidence.get("calls") or []:
            if (isinstance(call, dict) and call.get("source") == "@tanstack/react-query"
                    and call.get("kind") == "named" and call.get("importedName") == "useMutation"
                    and call.get("member") is None and call.get("optional") is False
                    and isinstance(call.get("localName"), str) and call["localName"]
                    and type(call.get("line")) is int and call["line"] > 0):
                calls.append((symbol["name"], call["line"], call["localName"]))
    digest = meta.get("hash")
    if calls and digest and source_text_hash(content, digest) == digest:
        return calls
    return []


def reconcile_hook_mutations(calls, lexical_matches, code, feedback):
    """Merge observations without counting a bare call twice or inferring a UI consumer."""
    rows = list(feedback or [])
    if not calls:
        return len(lexical_matches), rows
    bare_by_line = Counter()
    previous_offset, line = 0, 1
    for match in lexical_matches:
        start = match.start()
        line += code.count("\n", previous_offset, start)
        previous_offset = start
        before = start - 1
        while before >= 0 and code[before].isspace():
            before -= 1
        if before < 0 or code[before] != ".":
            bare_by_line[line] += 1
    confirmed_by_line = Counter(line for _, line, local in calls if local == "useMutation")
    overlap = sum((confirmed_by_line & bare_by_line).values())
    projected = Counter((row.get("hook"), row["line"]) for row in rows)
    for hook, line, _ in calls:
        if projected[hook, line]:
            projected[hook, line] -= 1
        else:
            rows.append({"hook": hook, "line": line, "status": "ui_unverified", "consumers": [],
                         "evidence": "atlas_bound_import_call"})
    return len(lexical_matches) + len(calls) - overlap, rows


def atlas_mutation_feedback(results, source_hash):
    meta = next((r for r in results or [] if isinstance(r, dict) and r.get("name") == "__file_meta__"), {})
    data = meta.get("mutationFeedback")
    if meta.get("parserStatus") == "observed" and _valid_lane(data, source_hash):
        return {"mutation_feedback": data}
    return {}


def _valid_lane(data, source_hash):
    return (isinstance(data, dict) and data.get("version") == 1 and bool(source_hash)
            and data.get("source_hash") == source_hash
            and all(isinstance(data.get(k), list) for k in ("hooks", "consumers", "renderers", "indicators", "slots", "stars")))


def _lane(meta):
    if not isinstance(meta, dict):
        return {}
    data = meta.get("mutation_feedback")
    if not _valid_lane(data, meta.get("hash")) or (meta.get("parser_evidence") or {}).get("status") != "observed":
        return {}
    return data


def _imports(meta, spec, name, kind):
    return {r.get("source") for r in meta.get("import_records", []) if isinstance(r, dict)
            and r.get("raw_source") == spec and r.get("name") == name and r.get("kind") == kind
            and r.get("scope") == "top_level"}


def local_pending_flow(meta):
    """These are file-local bindings; an imported hook's origin may still be unresolved."""
    return _lane(meta).get("pendingFlow", [])


def _pending_export_resolver(files, lanes):
    @lru_cache(maxsize=None)
    def pending_export(path, name, seen):
        # An explicit export wins. A wildcard needs every sibling to rule out ambiguity.
        surface = lanes.get(path, {}).get("pendingExports", {})
        if not surface.get("complete") or path in seen or len(seen) > 4:
            return None
        if name in surface["names"]:
            return [(path, [])]
        found = []
        for star in surface["stars"]:
            targets = _imports(files[path], star["spec"], "*", "reexport_all")
            if not star["spec"].startswith(".") or len(targets) != 1:
                return None
            branch = pending_export(next(iter(targets)), name, (*seen, path))
            if branch is None:
                return None
            for target, trace in branch:
                found.append((target, [{"file": path, "line": star["line"], "role": "reexport", "source_hash": files[path]["hash"]}, *trace]))
                if len(found) > 1:
                    return None
        return found

    return pending_export


def project_rendered_controls(files):
    """Resolve the JSX tag separately from the hook supplying its prop."""
    lanes = {path: lane for path, meta in files.items() if (lane := _lane(meta))}
    resolve = _pending_export_resolver(files, lanes)
    projected = {}
    for caller, lane in lanes.items():
        for site in lane.get("pendingFlow", []):
            ref = site.get("component_import")
            if site["kind"] != "jsx_prop" or not ref or not ref["spec"].startswith("."):
                continue
            row = {"component": site["element"], "owner": site["owner"], "prop": site["prop"],
                   "caller_line": site["site"], "caller_hash": files[caller]["hash"],
                   "caller_override_lines": site["override_lines"], "status": "unverified",
                   "reason": "missing_or_ambiguous_component_export"}
            projected.setdefault(caller, []).append(row)
            paths = _imports(files[caller], ref["spec"], ref["imported"], "named")
            found = resolve(next(iter(paths)), ref["imported"], ()) if len(paths) == 1 else None
            if not found or len(found) != 1:
                continue
            target, links = found[0]
            sites = [s for s in lanes[target].get("controlProps", [])
                     if s["component"] == ref["imported"] and s["prop"] == site["prop"]]
            if not sites:
                row["reason"] = "no_supported_disabled_attribute"
                continue
            del row["reason"]
            row.update(status="source_attributes_observed", file=target, source_hash=files[target]["hash"],
                       reexports=links, sites=sites)
    return projected


def project_mutation_feedback(files):
    """A witness is for one call site. Omitted consumers never establish screen-wide coverage."""
    lanes = {path: lane for path, meta in files.items() if (lane := _lane(meta))}
    projected = {}

    @lru_cache(maxsize=None)
    def terminal(path, name, seen):
        lane = lanes.get(path)
        if not lane or path in seen or len(seen) > 3 or lane.get("mixedStars"):
            return None
        if not lane["stars"]:
            return [(path, [])] if name in files[path].get("exports", []) else []
        if len(lane["stars"]) > 12:
            return None
        endpoints = []
        for star in lane["stars"]:
            targets = _imports(files[path], star["spec"], "*", "reexport_all")
            if len(targets) != 1:
                return None
            candidates = terminal(next(iter(targets)), name, (*seen, path))
            if candidates is None:
                return None
            for target, chain in candidates:
                endpoints.append((target, [witness(path, star["line"], "reexport"), *chain]))
        return endpoints

    def endpoint(origin, spec, name, group, prop=None):
        paths = _imports(files[origin], spec, name, "named")
        if len(paths) != 1:
            return None
        candidates = terminal(next(iter(paths)), name, ())
        if not candidates or len(candidates) != 1:
            return None
        path, links = candidates[0]
        hits = [r for r in lanes[path][group] if r["name"] == name and (prop is None or r.get("prop") == prop)]
        if len(hits) == 1:
            return path, hits[0], links
        return None

    def witness(path, line, role):
        return {"file": path, "line": line, "source_hash": files[path]["hash"], "role": role}

    owners = {}
    for path, lane in lanes.items():
        for hook in lane["hooks"]:
            sites = []
            owners[(path, hook["name"])] = sites
            projected.setdefault(path, []).append({"hook": hook["name"], "line": hook["line"],
                                                   "status": "ui_unverified", "consumers": sites})

    pending_export = _pending_export_resolver(files, lanes)

    def bound_flow(origin, row, kind):
        if not row["spec"].startswith("."):
            return None
        paths = _imports(files[origin], row["spec"], row["imported"], "named")
        if len(paths) != 1:
            return None
        found = pending_export(next(iter(paths)), row["imported"], ())
        if not found or len(found) != 1:
            return None
        target, links = found[0]
        hits = [r for r in lanes[target].get("pendingFlow", []) if r["kind"] == kind
                and r["owner"] == row["imported"] and r["named_export"]]
        if len(hits) == 1:
            return target, hits[0], links
        return None

    tuple_owners = {}
    controllers = {}
    for path, lane in lanes.items():
        for row in lane.get("pendingFlow", []):
            if row["kind"] == "tuple_result":
                record = {"hook": row["owner"], "line": row["call"], "status": "ui_unverified", "consumers": [],
                          "evidence": "atlas_bound_import_call"}
                tuple_owners[path, row["owner"], row["call"]] = record
                projected.setdefault(path, []).append(record)
            elif row["kind"] == "controller_result":
                bound = bound_flow(path, row, "tuple_result")
                if bound:
                    target, result, links = bound
                    trace = [witness(target, result["call"], "mutation_hook")]
                    if "copy" in result:
                        trace.append(witness(target, result["copy"], "mutation_result_spread"))
                    trace.extend([witness(target, result["returned"], "tuple_result_slot_1"), *links,
                                  witness(path, row["binding"], "tuple_pending_binding"),
                                  witness(path, row["returned"], "controller_pending_output")])
                    controllers[path, row["owner"], row["call"]] = ((target, result["owner"], result["call"]), trace)
    for (path, name, _), (key, trace) in controllers.items():
        tuple_owners[key].setdefault("controller_bindings", []).append({
            "file": path, "controller": name, "field": "isPending", "witnesses": trace})
    for path, lane in lanes.items():
        for row in lane.get("pendingFlow", []):
            if row["kind"] != "jsx_prop":
                continue
            bound = bound_flow(path, row, "controller_result")
            if not bound:
                continue
            ctrl_path, ctrl, links = bound
            result = controllers.get((ctrl_path, ctrl["owner"], ctrl["call"]))
            if not result:
                continue
            key, trace = result
            status = "pending_prop_may_be_overridden" if row["may_override"] else "controller_pending_prop_observed"
            if row["element"] == "button" and row["prop"] == "disabled" and not row["may_override"]:
                status = "pending_disabled_control_observed"
            site = {"status": status, "element": row["element"], "prop": row["prop"],
                    "witnesses": [*trace, *links, witness(path, row["binding"], "controller_result_binding"),
                                  witness(path, row["site"], "jsx_pending_prop")]}
            record = tuple_owners[key]
            record["consumers"].append({"component": row["owner"], "file": path, "line": row["call"],
                                        "status": "source_sites_observed", "sites": [site]})
            record["status"] = "source_sites_observed"
    if not owners:
        return projected
    for path, lane in lanes.items():
        for call in lane["consumers"]:
            hook = endpoint(path, call["spec"], call["hook"], "hooks")
            if not hook:
                continue
            owner, definition, links = hook
            consumer = {"component": call["owner"], "file": path, "line": call["line"],
                        "status": "ui_unverified", "sites": []}
            owners[(owner, definition["name"])].append(consumer)
            for site in call["sites"]:
                trace = [witness(owner, definition["line"], "mutation_hook"), *links,
                         witness(path, call["line"], "consumer_call"), witness(path, site["line"], "action_control")]
                slot = site.get("slot")
                if slot:
                    outlet = endpoint(path, slot["spec"], slot["component"], "slots", slot["prop"])
                    if not outlet:
                        continue
                    slot_path, rendered_slot, slot_links = outlet
                    trace.extend([*slot_links, witness(slot_path, rendered_slot["line"], "rendered_slot")])
                if site["kind"] == "prop":
                    render = endpoint(path, site["spec"], site["component"], "renderers", site["prop"])
                    if not render:
                        continue
                    view_path, view, bridge = render
                    marker = endpoint(view_path, view["spec"], view["indicator"], "indicators")
                    if not marker:
                        continue
                    indicator_path, indicator, indicator_bridge = marker
                    trace.extend([*bridge, witness(view_path, view["line"], "conditional_indicator"),
                                  *indicator_bridge, witness(indicator_path, indicator["line"], "loading_text")])
                    status = "pending_indicator_observed"
                elif site["kind"] == "disabled_button":
                    status = "pending_disabled_control_observed"
                elif site["kind"] == "plain_action_button":
                    status = "inspect_plain_action_button"
                else:
                    continue
                consumer["sites"].append({"status": status, "witnesses": trace})
            if consumer["sites"]:
                consumer["status"] = "source_sites_observed"
    for records in projected.values():
        for record in records:
            if any(c["sites"] for c in record["consumers"]):
                record["status"] = "source_sites_observed"
    return projected


def rendered_control_lines(caller_ref, route):
    """Format one stored route, including every uncertainty on the displayed sites."""
    control_lines = []
    origin = f"`{caller_ref}:{route['caller_line']}`"
    prop = f"`{route['component']}.{route['prop']}`"
    if route["status"] != "source_attributes_observed":
        control_lines.append(f"- {origin} {prop} — unverified ({route['reason']})")
        return control_lines
    for site in route["sites"]:
        details = []
        if site.get("declared_on_click"):
            details.append(f"onClick=`{site['declared_on_click']}`")
        for guard in site["guards"]:
            condition = guard.get("condition") or f"condition at L{guard['line']}"
            details.append(f"{condition} is {str(guard['when']).lower()}")
        if site["origin"] == "after_theme_props":
            details.append(f"after useThemeProps at L{site['theme_line']}")
        for label, numbers in (("caller", route["caller_override_lines"]),
                               ("child", site["possible_override_lines"])):
            if numbers:
                details.append(f"{label} spread may override at " + ", ".join(f"L{n}" for n in numbers))
        suffix = f" ({'; '.join(details)})" if details else ""
        control_lines.append(f"- {origin} {prop} → `{site['element']}.disabled` "
                             f"at `{route['file']}:{site['line']}`{suffix}")
    return control_lines
