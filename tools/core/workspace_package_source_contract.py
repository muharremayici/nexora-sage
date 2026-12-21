"""Pure workspace-package snapshot-source model; no acquisition or resolver."""
from __future__ import annotations

import hashlib
import json
from pathlib import PurePath, PurePosixPath

INPUT_VERSION = "v1-declared-workspace-package-inputs"
CANDIDATE_VERSION = "v2-declared-workspace-package-source"
LIMIT_KEYS = ("max_workspace_patterns", "max_members", "max_manifest_bytes",
              "max_captured_manifest_bytes", "max_catalog_metadata_bytes",
              "max_candidate_records", "max_record_bytes", "max_reference_bytes")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def wire_size(value):
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8"))


def relative_path(value, *, dot=False):
    return (type(value) is str and bool(value) and (value == "." and dot or
            value != "." and not any(c in value for c in ("\\\\", ":", "\\0", "?", "#"))
            and not value.startswith("/") and all(p not in ("", ".", "..") for p in value.split("/"))
            and str(PurePosixPath(value)) == value))


def digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def policy_valid(policy):
    return (type(policy) is dict and set(policy) == set(LIMIT_KEYS) | {
        "input_version", "candidate_version", "dependency_sections", "workspace_protocols",
        "source_suffixes", "non_source_suffixes", "excluded_source_directories"}
        and policy.get("input_version") == INPUT_VERSION
        and policy.get("candidate_version") == CANDIDATE_VERSION
        and all(type(policy.get(k)) is int and policy[k] > 0 for k in LIMIT_KEYS)
        and all(type(policy.get(k)) is list and policy[k] and all(type(v) is str and v.startswith(".") for v in policy[k])
                for k in ("source_suffixes", "non_source_suffixes"))
        and type(policy.get("excluded_source_directories")) is list
        and all(type(v) is str and v and "/" not in v and "\\\\" not in v
                for v in policy["excluded_source_directories"])
        and policy.get("dependency_sections") == ["dependencies", "devDependencies"]
        and policy.get("workspace_protocols") == ["workspace:*", "workspace:^", "workspace:~"])


def context_identity(context):
    keys = ("version", "root", "policy_sha256", "declarations", "packages", "projects")
    if context.get("version") in {SELECTED_INPUT_VERSION, *METADATA_INPUT_VERSIONS}:
        keys += ("scope_admission",)
    if context.get("version") in METADATA_INPUT_VERSIONS:
        keys += ("metadata_projection",)
    return fingerprint({k: context[k] for k in keys})


def context_valid(context, policy, *, project=None, admission_policy=None, metadata_policy=None):
    if isinstance(context, dict) and context.get("version") == SHARED_INPUT_VERSION:
        return shared_context_valid(context, policy, project=project, admission_policy=admission_policy, metadata_policy=metadata_policy)
    try:
        if (not policy_valid(policy) or type(context) is not dict or set(context) != ({
            "version", "status", "root", "policy_sha256", "declarations", "packages",
            "projects", "input_identity", "source_project", "metrics"} |
            ({"scope_admission"} if context.get("version") in {SELECTED_INPUT_VERSION, *METADATA_INPUT_VERSIONS} else set()) |
            ({"metadata_projection"} if context.get("version") in METADATA_INPUT_VERSIONS else set()))
            or context["version"] not in {INPUT_VERSION, SELECTED_INPUT_VERSION, METADATA_INPUT_VERSION, MEMBERSHIP_INPUT_VERSION} or context["status"] != "captured"
            or context["policy_sha256"] != fingerprint(policy)
            or not digest(context["input_identity"]) or context_identity(context) != context["input_identity"]
            or type(context["root"]) is not str or not PurePath(context["root"]).is_absolute()
            or "\\\\" in context["root"] or ".." in context["root"].split("/")
            or wire_size(context) > policy["max_catalog_metadata_bytes"]):
            return False
        projects = context["projects"]
        if (type(projects) is not dict or not projects or len(projects) > policy["max_members"]
            or len(set(projects.values())) != len(projects)
            or any(type(k) is not str or not k or any(c in k for c in ("/", "\\\\", "::"))
                   or not relative_path(v, dot=True) for k, v in projects.items())
            or context["source_project"] not in projects
            or project is not None and context["source_project"] != project):
            return False
        declarations = context["declarations"]
        if (type(declarations) is not dict or set(declarations) != {"manifest", "patterns"}
            or type(declarations["patterns"]) is not list
            or not 0 < len(declarations["patterns"]) <= policy["max_workspace_patterns"]
            or declarations["patterns"] != sorted(set(declarations["patterns"]))
            or any(not workspace_pattern_valid(v) or len(v.encode("utf-8")) > policy["max_reference_bytes"]
                   for v in declarations["patterns"])):
            return False
        metrics = context["metrics"]
        metric_keys = {"manifest_reads", "manifest_bytes", "member_entries", "candidate_emitted",
                       "candidate_uninspected", "candidate_file_budget_withheld"}
        if (type(metrics) is not dict or not {"manifest_reads", "manifest_bytes", "member_entries"}.issubset(metrics)
            or not set(metrics).issubset(metric_keys)
            or any(type(v) is not int or v < 0 for v in metrics.values())):
            return False
        packages = context["packages"]
        if type(packages) is not list or not packages or len(packages) > policy["max_members"] + 1:
            return False
        roots = []
        for record in packages:
            if (type(record) is not dict or set(record) != {
                "name", "root", "member", "manifest", "dependencies", "export_mode", "exports"} |
                    ({"dependency_projection"} if context["version"] in METADATA_INPUT_VERSIONS else set())
                or type(record["name"]) is not str or not relative_path(record["root"], dot=True)
                or type(record["member"]) is not bool or wire_size(record) > policy["max_record_bytes"]
                or record["export_mode"] not in ("absent", "exact", "unsupported")
                or type(record["exports"]) is not dict or type(record["dependencies"]) is not dict):
                return False
            if (record["root"] == "." and record["member"] is not False
                or record["root"] != "." and (record["member"] is not True or not record["name"]
                    or not any(workspace_member_matches(p, record["root"]) for p in declarations["patterns"]))
                or record["export_mode"] != "exact" and record["exports"]
                or record["export_mode"] == "exact" and any(
                    not literal_export_key(k) or not literal_export_target(v) for k, v in record["exports"].items())):
                return False
            if context["version"] in METADATA_INPUT_VERSIONS and not dependency_projection_valid(record, policy):
                return False
            roots.append(record["root"])
            manifest = record["manifest"]
            expected = "package.json" if record["root"] == "." else record["root"] + "/package.json"
            if (type(manifest) is not dict or set(manifest) != {"path", "raw_sha256", "size_bytes"}
                or manifest["path"] != expected or not digest(manifest["raw_sha256"])
                or type(manifest["size_bytes"]) is not int
                or not 0 <= manifest["size_bytes"] <= policy["max_manifest_bytes"]):
                return False
            if (any(type(k) is not str or not k or len(k.encode("utf-8")) > policy["max_reference_bytes"]
                    or v not in policy["workspace_protocols"] + ["unsupported"]
                    for k, v in record["dependencies"].items())
                or any(type(k) is not str or len(k.encode("utf-8")) > policy["max_reference_bytes"]
                       or v is not None and (type(v) is not str or len(v.encode("utf-8")) > policy["max_reference_bytes"])
                       for k, v in record["exports"].items())):
                return False
        if len(roots) != len(set(roots)) or roots.count(".") != 1:
            return False
        if context["version"] in METADATA_INPUT_VERSIONS and not metadata_context_valid(context, policy, metadata_policy, admission_policy):
            return False
        root_record = next(row for row in packages if row["root"] == ".")
        return (declarations["manifest"] == root_record["manifest"]
                and (context["version"] in {INPUT_VERSION, METADATA_INPUT_VERSION, MEMBERSHIP_INPUT_VERSION} or
                     admission_valid(context["scope_admission"], context, policy, admission_policy)))
    except (KeyError, ValueError, TypeError, UnicodeError):
        return False


def package_at(context, path):
    if context.get("version")==SHARED_INPUT_VERSION:
        result=None;longest=-1
        for row in context["packages"]:
            root=row["root"];width=0 if root=="." else len(root)
            if (root=="." or path==root or path.startswith(root+"/")) and width>longest:
                result=row;longest=width
    else:
        rows = [r for r in context["packages"] if r["root"] == "." or
                path == r["root"] or path.startswith(r["root"] + "/")]
        result = max(rows, key=lambda r: len(r["root"]) if r["root"] != "." else 0) if rows else None
    if context.get("version") in METADATA_INPUT_VERSIONS and result is not None:
        for root in absent_roots(context):
            if (path == root or path.startswith(root + "/")) and not result["root"].startswith(root + "/"):
                return None
    return result


def source_bases(context, source, caller_path, policy):
    """Literal package route only, over an already validated capture."""
    if (type(source) is not str or not source or not relative_path(source)
        or len(source.encode("utf-8")) > policy["max_reference_bytes"]):
        return None
    parts = source.split("/")
    width = 2 if source.startswith("@") else 1
    if len(parts) < width:
        return None
    name = "/".join(parts[:width])
    found = [r for r in context["packages"] if r["name"] == name]
    caller = package_at(context, caller_path)
    if (len(found) != 1 or not (found[0]["root"] != "." if context.get("version") == SHARED_INPUT_VERSION else found[0]["member"]) or caller is None
        or caller["dependencies"].get(name) not in policy["workspace_protocols"]):
        return None
    package = found[0]
    subpath = "/".join(parts[width:])
    key = "./" + subpath if subpath else "."
    if package["export_mode"] == "absent":
        if not subpath:
            return None
        target = subpath
    elif package["export_mode"] == "exact":
        target = package["exports"].get(key)
        if type(target) is not str or not target.startswith("./"):
            return None
        target = target[2:]
    else:
        return None
    if not relative_path(target) or any(p in policy["excluded_source_directories"] for p in target.split("/")):
        return None
    base = package["root"] + "/" + target if package["root"] != "." else target
    return package, subpath, base


def candidate_valid(candidate, context, policy, *, project, source, caller_path, admission_policy=None, metadata_policy=None):
    try:
        keys = {"version", "source_project", "target_ref", "workspace_rel", "package_name",
                "subpath", "workspace_input_identity", "target_source_hash", "target_ast_contract_version"}
        if (not context_valid(context, policy, project=project, admission_policy=admission_policy, metadata_policy=metadata_policy) or type(candidate) is not dict
            or set(candidate) != keys or candidate["version"] != CANDIDATE_VERSION
            or candidate["source_project"] != project
            or candidate["workspace_input_identity"] != context["input_identity"]
            or not digest(candidate["target_source_hash"])
            or type(candidate["target_ast_contract_version"]) is not str
            or not candidate["target_ast_contract_version"]
            or wire_size(candidate) > policy["max_record_bytes"]):
            return False
        route = source_bases(context, source, caller_path, policy)
        if route is None or candidate["package_name"] != route[0]["name"] or candidate["subpath"] != route[1]:
            return False
        ref = candidate["target_ref"]
        if type(ref) is not str or ref.count("::") != 1:
            return False
        owner, rel = ref.split("::")
        root = context["projects"].get(owner)
        target = candidate["workspace_rel"]
        if context["version"] in {MEMBERSHIP_INPUT_VERSION, SHARED_INPUT_VERSION} and package_at(context, target) != route[0]:
            return False
        if (owner == project or root is None or not relative_path(rel) or not relative_path(target)
            or target != (rel if root == "." else root + "/" + rel)
            or target not in source_spellings(route[2], policy)
            or target.lower().endswith(tuple(policy["non_source_suffixes"]))):
            return False
        owners = [(len(v) if v != "." else 0, k) for k, v in context["projects"].items()
                  if v == "." or target.startswith(v + "/")]
        owners.sort(reverse=True)
        return bool(selected_owner_eligible(context, project, caller_path)
                    and selected_owner_eligible(context, owner, target)
                    and owners and owners[0][1] == owner and
                    (len(owners) == 1 or owners[0][0] != owners[1][0]))
    except (KeyError, ValueError, TypeError, UnicodeError):
        return False

def source_spellings(base, policy):
    """Finite spelling grammar only; never probes or selects physical files."""
    return [base, *(base + suffix for suffix in policy["source_suffixes"]),
            *(base + "/index" + suffix for suffix in policy["source_suffixes"])]


def workspace_pattern_valid(pattern):
    if type(pattern) is not str:
        return False
    stem = pattern[:-2] if pattern.endswith("/*") else pattern
    return (relative_path(stem) and not any(c in stem for c in ("*", "!", "{", "}", "[", "]"))
            and not stem.startswith("."))

def workspace_member_matches(pattern, member):
    if not workspace_pattern_valid(pattern) or not relative_path(member):
        return False
    if not pattern.endswith("/*"):
        return member == pattern
    base = pattern[:-2] + "/"
    return member.startswith(base) and "/" not in member[len(base):]


def literal_export_target(value):
    return (value is None or type(value) is str and value.startswith("./")
            and relative_path(value[2:]) and not any(c in value for c in "*{}[]"))


def literal_export_key(value):
    return (type(value) is str and (value == "." or value.startswith("./") and relative_path(value[2:]))
            and not any(c in value for c in "*{}[]"))


CATALOG_VERSION = "v1-declared-workspace-package-importers"
CATALOG_SCOPE = "recorded_package_source_candidate_imports_only"


def importer_descriptor_valid(row, context, *, target_project):
    if (type(row) is not dict or set(row) != {"caller_ref", "caller_import_record_index",
            "target_ref", "route_fingerprint"} or not digest(row["route_fingerprint"])
            or type(row["caller_import_record_index"]) is not int or row["caller_import_record_index"] < 0):
        return False
    caller, target = row["caller_ref"], row["target_ref"]
    if any(type(ref) is not str or ref.count("::") != 1 for ref in (caller, target)):
        return False
    cp, cr = caller.split("::"); tp, tr = target.split("::")
    return (cp != tp and tp == target_project and cp in context["projects"]
            and tp in context["projects"] and relative_path(cr) and relative_path(tr)
            and selected_owner_eligible(context, cp, cr if context["projects"][cp] == "." else context["projects"][cp]+"/"+cr)
            and selected_owner_eligible(context, tp, tr if context["projects"][tp] == "." else context["projects"][tp]+"/"+tr))


def importer_catalog_valid(catalog, context, policy, *, project, admission_policy=None, metadata_policy=None):
    """Recorded candidate inventory only; never origin or negative-call evidence."""
    try:
        if (not context_valid(context, policy, project=project, admission_policy=admission_policy, metadata_policy=metadata_policy) or type(catalog) is not dict
                or set(catalog) != {"version", "scope", "status", "target_project",
                    "workspace_input_identity", "records", "record_count", "omitted", "withheld_reasons"}
                or catalog["version"] != CATALOG_VERSION or catalog["scope"] != CATALOG_SCOPE
                or catalog["status"] not in {"complete", "partial"} or catalog["target_project"] != project
                or catalog["workspace_input_identity"] != context["input_identity"]
                or type(catalog["records"]) is not list or len(catalog["records"]) > policy["max_candidate_records"]
                or any(not importer_descriptor_valid(r, context, target_project=project) for r in catalog["records"])
                or type(catalog["withheld_reasons"]) is not dict
                or any(type(k) is not str or not k or type(v) is not int or v < 1
                       for k, v in catalog["withheld_reasons"].items())
                or joint_metadata_size(context, catalog) > policy["max_catalog_metadata_bytes"]):
            return False
        keys = [(r["caller_ref"], r["caller_import_record_index"]) for r in catalog["records"]]
        if len(set(keys)) != len(keys):
            return False
        count, omitted = catalog["record_count"], catalog["omitted"]
        if context["version"] in {SELECTED_INPUT_VERSION, *METADATA_INPUT_VERSIONS} and (catalog["status"] != "partial" or count is not None or omitted is not None):
            return False
        if catalog["status"] == "complete":
            return type(count) is int and count == len(keys) and type(omitted) is int and omitted == 0 and not catalog["withheld_reasons"]
        return ((count is None and omitted is None) or type(count) is int and type(omitted) is int
                and omitted >= 0 and count == len(keys) + omitted) and bool(catalog["withheld_reasons"])
    except (ValueError, KeyError, TypeError, UnicodeError):
        return False


def build_importer_catalogs(multi_atlas, policy, *, enabled, admission_policy=None, metadata_policy=None):
    """Use held forward candidates, no source acquisition or module resolution."""
    unavailable = lambda key: {"version": CATALOG_VERSION, "scope": CATALOG_SCOPE,
        "status": "unavailable", "target_project": key, "workspace_input_identity": None,
        "records": [], "record_count": None, "omitted": None,
        "withheld_reasons": {"workspace_catalogue_inputs_unavailable": 1}}
    if not isinstance(multi_atlas,dict):return {}
    contexts = {k: v.get("project", {}).get("workspace_package_sources") if isinstance(v,dict) and isinstance(v.get("project"),dict) else None
                for k, v in multi_atlas.items()}
    if not enabled or not policy or not contexts or any(not context_valid(c, policy, project=k, admission_policy=admission_policy, metadata_policy=metadata_policy) for k, c in contexts.items()):
        return {k: unavailable(k) for k in contexts}
    identities = {c["input_identity"] for c in contexts.values()}
    if len(identities) != 1:
        return {k: unavailable(k) for k in contexts}
    results = {k: {"version": CATALOG_VERSION, "scope": CATALOG_SCOPE, "status": "complete",
        "target_project": k, "workspace_input_identity": c["input_identity"], "records": [],
        "record_count": 0, "omitted": 0, "withheld_reasons": {}} for k, c in contexts.items()}
    uninspected = any(c["metrics"].get("candidate_uninspected", 0)
        or c["metrics"].get("candidate_file_budget_withheld", 0) for c in contexts.values())
    for cp, data in sorted(multi_atlas.items()):
        files=data.get("files")
        if not isinstance(files,dict):
            uninspected=True;continue
        for rel, info in sorted(files.items()):
            imports=info.get("import_records") if isinstance(info,dict) else None
            if not isinstance(imports,list):
                uninspected=True;continue
            for index, row in enumerate(imports):
                candidate = row.get("workspace_source_candidate") if isinstance(row, dict) else None
                if not isinstance(candidate, dict) or candidate.get("version") != CANDIDATE_VERSION:
                    continue
                if not candidate_valid(candidate, contexts[cp], policy, project=cp,
                        source=row.get("raw_source"), caller_path=info.get("workspace_rel"), admission_policy=admission_policy, metadata_policy=metadata_policy):
                    uninspected = True; continue
                tp = candidate["target_ref"].split("::")[0]
                out = results[tp]; out["record_count"] += 1
                descriptor = {"caller_ref": f"{cp}::{rel}", "caller_import_record_index": index,
                    "target_ref": candidate["target_ref"], "route_fingerprint": fingerprint(candidate)}
                out["records"].append(descriptor)
                if len(out["records"]) > policy["max_candidate_records"] or joint_metadata_size(contexts[tp], out) > policy["max_catalog_metadata_bytes"]:
                    out["records"].pop(); out["omitted"] += 1
                    out["status"] = "partial"; out["withheld_reasons"]["catalogue_budget"] = out["omitted"]
    for key, out in results.items():
        if uninspected:
            out.update(status="partial", record_count=None, omitted=None)
            out["withheld_reasons"]["source_candidate_inventory_partial"] = 1
        # Reserve omission metadata as well as records. Never overflow the view.
        while out["records"] and joint_metadata_size(contexts[key], out) > policy["max_catalog_metadata_bytes"]:
            out["records"].pop(); out["status"] = "partial"
            if out["omitted"] is not None: out["omitted"] += 1
            out["withheld_reasons"]["catalogue_budget"] = 1
        if contexts[key]["version"] in {SELECTED_INPUT_VERSION, *METADATA_INPUT_VERSIONS}:
            out.update(status="partial", record_count=None, omitted=None)
            out["withheld_reasons"]["selected_project_scope"] = 1
        if not importer_catalog_valid(out, contexts[key], policy, project=key, admission_policy=admission_policy, metadata_policy=metadata_policy):
            results[key] = unavailable(key)
    return results


SELECTED_INPUT_VERSION = "v2-declared-workspace-package-inputs-selected-scope"
ADMISSION_VERSION = "v1-workspace-selected-source-admission"


def admission_policy_valid(value):
    expected = {"version": ADMISSION_VERSION, "input_version": SELECTED_INPUT_VERSION,
                "claim": "positive_source_associations_only",
                "acquisition": "full_owned_source_walk"}
    return type(value) is dict and value == expected


def _authority_digest(value):
    return digest(value.removeprefix("sha256:")) if type(value) is str else False


def source_capture(project_root, canonicality, files, resolution, auxiliary_identity, recipe, *, surgical=False):
    """Summarize the existing owned walk and rows, never rescan or reparse."""
    unavailable = {"status": "unavailable", "reason": "incomplete_project_acquisition"}
    if (surgical or type(canonicality) is not dict or type(files) is not dict
            or not digest(auxiliary_identity) or not digest(recipe)
            or not isinstance(resolution, dict) or resolution.get("status") != "captured"
            or resolution.get("walk_errors") != 0 or resolution.get("omitted_directories") != 0):
        return unavailable
    observed = {p: r for p, r in files.items() if isinstance(r, dict)
                and r.get("language") in {"typescript", "javascript"}}
    if set(canonicality) != set(observed) or any(v is not True for v in canonicality.values()):
        return unavailable
    rows = []
    for path, row in sorted(observed.items()):
        if (not relative_path(path) or row.get("canonical_file_path") is not True
                or row.get("parser_evidence", {}).get("status") != "observed"
                or not digest(row.get("hash")) or not row.get("ast_contract_version")
                or type(row.get("size")) is not int or row["size"] < 0):
            return unavailable
        rows.append([path, row["hash"], row["ast_contract_version"]])
    return {"status": "complete", "mode": "full_owned_source_walk", "root": project_root,
            "source_count": len(rows), "inventory_sha256": fingerprint(sorted(canonicality)),
            "materialized_sha256": fingerprint(rows), "walk_identity": fingerprint(resolution),
            "auxiliary_identity": auxiliary_identity, "recipe_sha256": recipe}


def admission_valid(value, context, policy, admission_policy):
    """Structural/identity qualification only; native primary binding is separate."""
    try:
        if (not admission_policy_valid(admission_policy) or type(value) is not dict
                or set(value) != {"version", "claim", "policy_sha256", "authority",
                                 "captures", "ownership_exclusions", "producer_recipe", "scope_identity"}
                or value["version"] != ADMISSION_VERSION
                or value["claim"] != admission_policy["claim"]
                or value["policy_sha256"] != fingerprint(admission_policy)
                or not digest(value["producer_recipe"])
                or value["scope_identity"] != fingerprint({k: v for k, v in value.items() if k != "scope_identity"})):
            return False
        authority = value["authority"]
        if (type(authority) is not dict or set(authority) != {
                "contract", "scope_authority_id", "topology_authority_id", "provenance_kind",
                "provenance_run_id", "provenance_identity", "effective_projects"}
                or authority["contract"] != "repository_analysis_scope_authority_v1"
                or any(not _authority_digest(authority[k]) for k in ("scope_authority_id", "topology_authority_id"))
                or authority["provenance_kind"] not in {
                    "external_target_preflight_receipt", "validated_current_project_observation"}
                or type(authority["provenance_run_id"]) is not str
                or not 0 < len(authority["provenance_run_id"].encode()) <= policy["max_reference_bytes"]
                or not _authority_digest(authority["provenance_identity"])):
            return False
        selected, captures, fences = authority["effective_projects"], value["captures"], value["ownership_exclusions"]
        if (type(selected) is not dict or not selected or len(selected) > policy["max_members"]
                or any(context["projects"].get(k) != v for k, v in selected.items())
                or context["source_project"] not in selected
                or type(captures) is not dict or set(captures) != set(selected)
                or type(fences) is not dict or set(fences) != set(selected)):
            return False
        for key, root in selected.items():
            capture = captures[key]
            if (type(capture) is not dict or set(capture) != {
                    "status", "mode", "root", "source_count", "inventory_sha256", "materialized_sha256",
                    "walk_identity", "auxiliary_identity", "recipe_sha256"}
                    or capture["status"] != "complete" or capture["mode"] != admission_policy["acquisition"]
                    or capture["root"] != (PurePath(context["root"]) / root).as_posix()
                    or type(capture["source_count"]) is not int or capture["source_count"] < 0
                    or any(not digest(capture[k]) for k in ("inventory_sha256", "materialized_sha256",
                                                           "walk_identity", "auxiliary_identity", "recipe_sha256"))
                    or capture["recipe_sha256"] != value["producer_recipe"]):
                return False
            if (type(fences[key]) is not list or fences[key] != sorted(set(fences[key]))
                    or len(fences[key]) > policy["max_members"]
                    or any(not relative_path(p) or len(p.encode()) > policy["max_reference_bytes"]
                           or root != "." and not p.startswith(root + "/") for p in fences[key])):
                return False
        return True
    except (ValueError, KeyError, TypeError, UnicodeError):
        return False


def selected_owner_eligible(context, project, path):
    if context.get("version") != SELECTED_INPUT_VERSION and not (context.get("version") in METADATA_INPUT_VERSIONS and context.get("scope_admission") is not None):
        return True
    admission = context["scope_admission"]
    if project not in admission["authority"]["effective_projects"]:
        return False
    owners = [(len(root) if root != "." else 0, key) for key, root in context["projects"].items()
              if root == "." or path == root or path.startswith(root + "/")]
    owners.sort(reverse=True)
    return bool(owners and owners[0][1] == project
                and (len(owners) == 1 or owners[0][0] != owners[1][0])
                and not any(path == p or path.startswith(p + "/")
                            for p in admission["ownership_exclusions"][project]))


# V3 is a sibling of the exact legacy v1/v2 representations.
METADATA_INPUT_VERSION = "v3-declared-workspace-package-inputs"
METADATA_POLICY_VERSION = "v1-workspace-package-metadata-projection"
DEPENDENCY_PROJECTION_VERSION = "v1-workspace-dependency-projection"
SCOPE_VERSION = "v1-workspace-package-source-scope"


def _legacy_metadata_policy_valid(value):
    expected = {"version": METADATA_POLICY_VERSION, "input_version": METADATA_INPUT_VERSION,
                "roster": "qualified_declared_containers",
                "dependency_mode": "explicit_workspace_intents_only",
                "source_scopes": ["unfiltered_legacy", "qualified_selected"],
                "joint_scope_descriptor_budget": True}
    return type(value) is dict and value == expected and value.get("joint_scope_descriptor_budget") is True


def project_dependency_intents(payload, policy):
    """Pure positive observations; omission never establishes no dependency."""
    observations = {}
    for section in policy["dependency_sections"]:
        values = payload.get(section, {})
        if type(values) is not dict:
            raise ValueError("workspace_dependency_invalid")
        for key, value in values.items():
            if type(key) is not str or not key or len(key.encode()) > policy["max_reference_bytes"]:
                raise ValueError("workspace_dependency_invalid")
            intent = value if type(value) is str and value in policy["workspace_protocols"] else "unsupported"
            observations.setdefault(key, set()).add(intent)
    positive, unsupported, conflict = {}, 0, 0
    for key, values in sorted(observations.items()):
        if len(values) != 1:
            conflict += 1
        elif values == {"unsupported"}:
            unsupported += 1
        else:
            positive[key] = next(iter(values))
    return positive, {"version": DEPENDENCY_PROJECTION_VERSION,
        "mode": "explicit_workspace_intents_only", "declared_key_count": len(observations),
        "positive_count": len(positive), "unsupported_count": unsupported, "conflict_count": conflict}


def dependency_projection_valid(record, policy):
    value = record.get("dependency_projection")
    keys = {"version", "mode", "declared_key_count", "positive_count", "unsupported_count", "conflict_count"}
    return (type(value) is dict and set(value) == keys
        and value["version"] == DEPENDENCY_PROJECTION_VERSION
        and value["mode"] == "explicit_workspace_intents_only"
        and all(type(value[k]) is int and value[k] >= 0 for k in keys - {"version", "mode"})
        and value["positive_count"] == len(record["dependencies"])
        and value["declared_key_count"] == sum(value[k] for k in ("positive_count", "unsupported_count", "conflict_count"))
        and all(v in policy["workspace_protocols"] for v in record["dependencies"].values()))


def metadata_context_valid(context, policy, metadata_policy, admission_policy):
    """Closed versioned metadata; no producer or filesystem authority."""
    new = context["version"] == MEMBERSHIP_INPUT_VERSION
    if not metadata_policy_valid(metadata_policy) or metadata_policy["input_version"] != context["version"]:
        return False
    value = context["metadata_projection"]
    probe_key = "directory_observations" if new else "container_probes"
    keys = {"version","policy_sha256",probe_key,"roster_identity",
            "source_scope","producer_recipe","materialized_projects"}
    if (type(value) is not dict or set(value) != keys
            or value["version"] != metadata_policy["version"]
            or value["policy_sha256"] != fingerprint(metadata_policy)
            or value["source_scope"] not in metadata_policy["source_scopes"]
            or not digest(value["producer_recipe"])
            or type(value["materialized_projects"]) is not list
            or not value["materialized_projects"]
            or value["materialized_projects"] != sorted(set(value["materialized_projects"]))
            or any(k not in context["projects"] for k in value["materialized_projects"])
            or context["source_project"] not in value["materialized_projects"]
            or type(value[probe_key]) is not list or len(value[probe_key]) > policy["max_members"]
            or len({r["name"] for r in context["packages"]}) != len(context["packages"])):
        return False
    patterns=context["declarations"]["patterns"]
    members=[r["root"] for r in context["packages"] if r["member"]]
    probes=value[probe_key]
    if probes != sorted(probes,key=lambda r:r["root"]) or len({p["root"] for p in probes})!=len(probes):
        return False
    for probe in probes:
        if (type(probe) is not dict or set(probe) != (
                {"root","manifest","status","matched_patterns","covering_patterns","descendants"} |
                ({"disposition"} if new else set()))
                or not relative_path(probe["root"]) or probe["manifest"] != probe["root"]+"/package.json"
                or probe["root"] in members or probe["status"]!="observed_absent"):
            return False
        for field in ("matched_patterns","covering_patterns","descendants"):
            entries=probe[field]
            if (type(entries) is not list or (not entries and (not new or field=="matched_patterns"))
                    or entries!=sorted(set(entries))
                    or len(entries)>max(policy["max_members"],policy["max_workspace_patterns"])
                    or any(type(p) is not str or len(p.encode())>policy["max_reference_bytes"] for p in entries)):
                return False
        if new:
            if any(len(probe[k].encode())>policy["max_reference_bytes"] for k in ("root","manifest")):
                return False
            disposition="declared_container" if probe["descendants"] and probe["covering_patterns"] else "non_package_at_observed_root"
            if probe["disposition"]!=disposition or bool(probe["descendants"])!=bool(probe["covering_patterns"]):
                return False
        if (any(p not in patterns or not p.endswith("/*") or not workspace_member_matches(p,probe["root"]) for p in probe["matched_patterns"])
                or any(p not in patterns or p in probe["matched_patterns"] for p in probe["covering_patterns"])
                or any(m not in members or not m.startswith(probe["root"]+"/")
                       or not any(workspace_member_matches(p,m) for p in probe["covering_patterns"]) for m in probe["descendants"])
                or any(not any(workspace_member_matches(p,m) for m in probe["descendants"]) for p in probe["covering_patterns"])):
            return False
    if value["roster_identity"]!=fingerprint({"declarations":context["declarations"],
            "manifests":[r["manifest"] for r in context["packages"]],probe_key:probes}):
        return False
    if value["source_scope"]=="unfiltered_legacy":
        return context["scope_admission"] is None
    return (admission_valid(context["scope_admission"],context,policy,admission_policy)
        and sorted(context["scope_admission"]["authority"]["effective_projects"])==value["materialized_projects"]
        and context["scope_admission"]["producer_recipe"]==value["producer_recipe"])


def source_scope_descriptor(context):
    if not isinstance(context, dict) or context.get("version") not in METADATA_INPUT_VERSIONS or context.get("status") != "captured":
        return None
    value = context["metadata_projection"]
    return {"version":SCOPE_VERSION, "origin":"native_workspace_metadata",
        "context_input_identity":context["input_identity"], "root":context["root"],
        "source_scope":value["source_scope"], "producer_recipe":value["producer_recipe"],
        "selection_identity":context["scope_admission"]["scope_identity"] if context["scope_admission"] else None,
        "materialized_projects":list(value["materialized_projects"])}


def source_scope_valid(context, descriptor):
    """Paired readers compare the producer header in the same immutable primary."""
    try:
        if context.get("version") not in METADATA_INPUT_VERSIONS:
            return descriptor is None
        return type(descriptor) is dict and descriptor == source_scope_descriptor(context)
    except (TypeError, KeyError):
        return False


def joint_metadata_size(context, catalogue):
    descriptor = source_scope_descriptor(context)
    return wire_size(context) + wire_size(catalogue) + (wire_size(descriptor) if descriptor else 0)


MEMBERSHIP_INPUT_VERSION = "v4-declared-workspace-package-inputs"
MEMBERSHIP_POLICY_VERSION = "v2-workspace-package-metadata-projection"
SHARED_INPUT_VERSION = "v5-declared-workspace-package-inputs"
SHARED_POLICY_VERSION = "v3-workspace-package-metadata-projection"
METADATA_INPUT_VERSIONS = {METADATA_INPUT_VERSION, MEMBERSHIP_INPUT_VERSION, SHARED_INPUT_VERSION}
FAILURE_VERSION = "v1-workspace-metadata-first-refusal"


def metadata_policy_valid(value):
    expected={"version":MEMBERSHIP_POLICY_VERSION,"input_version":MEMBERSHIP_INPUT_VERSION,
        "roster":"manifest_backed_wildcard_membership","dependency_mode":"explicit_workspace_intents_only",
        "source_scopes":["unfiltered_legacy","qualified_selected"],"joint_scope_descriptor_budget":True,
        "literal_missing":"refuse","parent_fallback":"prevent_at_both_ends",
        "failure_budget_source":"max_record_bytes"}
    return shared_metadata_policy_valid(value) or _legacy_metadata_policy_valid(value) or (
        type(value) is dict and value==expected and value.get("joint_scope_descriptor_budget") is True)


def directory_observations(context):
    return context["metadata_projection"].get("directory_observations",
        context["metadata_projection"].get("container_probes",[]))


class MetadataCaptureRefusal(ValueError):
    """Frozen finite owner facts; no arbitrary exception message is serialized."""
    def __init__(self,reason,observation):
        super().__init__(reason)
        self.observation_json=json.dumps(observation,sort_keys=True,ensure_ascii=False,allow_nan=False)


def failure_observation(reason,stage,*,root=None,manifest=None,pattern_indices=None,
                        declaration_identity=None,counters=None,enumeration_complete=None,budget=None,policy):
    """Pack bounded known facts without changing the primary refusal."""
    refs={}
    for key,value in (("failed_root",root),("expected_manifest",manifest)):
        refs[key]=value if type(value) is str and relative_path(value,dot=True) and len(value.encode())<=policy["max_reference_bytes"] else None
    omitted={k:fingerprint(v) for k,v in (("failed_root",root),("expected_manifest",manifest))
             if v is not None and refs[k] is None}
    counts={k:v if type(v) is int and v>=0 else None for k,v in (counters or {}).items()}
    value={"version":FAILURE_VERSION,"reason":reason,"stage":stage,**refs,
        "omitted_reference_digests":omitted,"declaration_identity":declaration_identity,
        "pattern_indices":pattern_indices,"counters":counts,
        "counter_availability":{k:"known" if v is not None else "unknown" for k,v in counts.items()},
        "enumeration_complete":enumeration_complete,"budget_observation":budget,
        "observation_availability":"complete" if not omitted else "bounded_partial"}
    if wire_size(value)>policy["max_record_bytes"]:
        value.update(pattern_indices=None,observation_availability="bounded_partial")
    if wire_size(value)>policy["max_record_bytes"]:
        value.update(failed_root=None,expected_manifest=None,counters={},counter_availability={},
                     budget_observation=None,observation_availability="unavailable")
    return value


def failure_observation_valid(value,policy):
    try:
        keys={"version","reason","stage","failed_root","expected_manifest","omitted_reference_digests",
              "declaration_identity","pattern_indices","counters","counter_availability",
              "enumeration_complete","budget_observation","observation_availability"}
        if (type(value) is not dict or set(value)!=keys or value["version"]!=FAILURE_VERSION
            or wire_size(value)>policy["max_record_bytes"]
            or value["stage"] not in {"declaration","enumeration","manifest_read","manifest_decode",
                "record_projection","packet_budget","admission"}
            or value["observation_availability"] not in {"complete","bounded_partial","unavailable"}
            or type(value["reason"]) is not str or not value["reason"]
            or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in value["reason"])):
            return False
        if any(v is not None and (not relative_path(v,dot=True) or len(v.encode())>policy["max_reference_bytes"])
               for v in (value["failed_root"],value["expected_manifest"])):
            return False
        if (type(value["counters"]) is not dict or set(value["counters"])!=set(value["counter_availability"])
            or any(v is not None and (type(v) is not int or v<0) for v in value["counters"].values())
            or any(value["counter_availability"][k]!=("known" if v is not None else "unknown") for k,v in value["counters"].items())
            or value["enumeration_complete"] is not None and type(value["enumeration_complete"]) is not bool):
            return False
        budget=value["budget_observation"]
        if budget is not None and (type(budget) is not dict or set(budget)!={"limit_source","observed","limit"}
                or budget["limit_source"] not in LIMIT_KEYS
                or type(budget["observed"]) is not int or budget["observed"]<0
                or type(budget["limit"]) is not int or budget["limit"]<1):
            return False
        indices=value["pattern_indices"]
        return ((indices is None or type(indices) is list and len(indices)<=policy["max_workspace_patterns"]
                 and indices==sorted(set(indices)) and all(type(v) is int and 0<=v<policy["max_workspace_patterns"] for v in indices))
            and (value["declaration_identity"] is None or digest(value["declaration_identity"]))
            and type(value["omitted_reference_digests"]) is dict
            and set(value["omitted_reference_digests"]).issubset({"failed_root","expected_manifest"})
            and all(digest(v) for v in value["omitted_reference_digests"].values()))
    except (TypeError,KeyError,ValueError,UnicodeError):
        return False


# V5 factors only fresh native full-witness observations; old stored views stay exact.
def shared_metadata_policy_valid(value):
    expected={"version":SHARED_POLICY_VERSION,"input_version":SHARED_INPUT_VERSION,
        "roster":"manifest_backed_wildcard_membership","dependency_mode":"explicit_workspace_intents_only",
        "source_scopes":["unfiltered_legacy","qualified_selected"],"joint_scope_descriptor_budget":True,
        "literal_missing":"refuse","parent_fallback":"prevent_at_both_ends","failure_budget_source":"max_record_bytes",
        "record_format":"named_shared_v1","absence_format":"derived_manifest_absence_v1"}
    return type(value) is dict and value==expected and value.get("joint_scope_descriptor_budget") is True


def dependency_header():
    return {"version":DEPENDENCY_PROJECTION_VERSION,"mode":"explicit_workspace_intents_only"}


def compact_package_record(record):
    projection=record["dependency_projection"]
    return {k:record[k] for k in ("name","root","dependencies","export_mode","exports")} | {
        "manifest_sha256":record["manifest"]["raw_sha256"],"manifest_bytes":record["manifest"]["size_bytes"],
        "unsupported_intents":projection["unsupported_count"],"conflicting_intents":projection["conflict_count"]}


def package_manifest(record, *, shared=False):
    return ({"path":"package.json" if record["root"]=="." else record["root"]+"/package.json",
             "raw_sha256":record["manifest_sha256"],"size_bytes":record["manifest_bytes"]} if shared else record["manifest"])


def virtual_record_size(record):
    """Exact default-JSON charge without allocating an expanded roster."""
    removed={k:record[k] for k in ("manifest_sha256","manifest_bytes","unsupported_intents","conflicting_intents")}
    positive=len(record["dependencies"]);unsupported=record["unsupported_intents"];conflict=record["conflicting_intents"]
    added={"member":record["root"]!=".","manifest":package_manifest(record,shared=True),
        "dependency_projection":dependency_header() | {"positive_count":positive,"declared_key_count":positive+unsupported+conflict,
            "unsupported_count":unsupported,"conflict_count":conflict}}
    # Default ', ' separators cancel the braces when merging nonempty objects.
    return wire_size(record)+wire_size(added)-wire_size(removed)


def factor_directory_observations(patterns, members, probes):
    roots=[]
    for probe in probes:
        root=probe["root"]
        matched=sorted(p for p in patterns if workspace_member_matches(p,root))
        covered=sorted(m for m in members if m.startswith(root+"/")
                       and any(workspace_member_matches(p,m) for p in patterns if p not in matched))
        covering=sorted(p for p in patterns if p not in matched
                        and any(workspace_member_matches(p,m) for m in covered))
        expected={"root":root,"manifest":root+"/package.json","status":"observed_absent",
            "matched_patterns":matched,"covering_patterns":covering,"descendants":covered,
            "disposition":"declared_container" if covered and covering else "non_package_at_observed_root"}
        if probe!=expected or any(not p.endswith("/*") for p in matched):
            raise ValueError("workspace_shared_witness_mismatch")
        roots.append(root)
    return roots


def absent_roots(context):
    if context.get("version")==SHARED_INPUT_VERSION:
        return context["metadata_projection"]["absent_roots"]
    return (p["root"] for p in directory_observations(context))


def shared_roster_identity(declarations, packages, roots, header):
    return fingerprint({"declarations":declarations,"packages":packages,"absent_roots":roots,"dependency_projection":header})


def shared_work_profile(context, policy):
    """Shallow visit reservation, not semantic acceptance or a cached proof."""
    try:
        if context.get("version")!=SHARED_INPUT_VERSION:return None
        rows=context["packages"];meta=context["metadata_projection"];patterns=context["declarations"]["patterns"]
        roots=meta["absent_roots"];projects=context["projects"];admit=context["scope_admission"]
        if not isinstance(rows,list) or not isinstance(roots,list) or not isinstance(patterns,list) or not isinstance(projects,dict):
            return None
        if not policy_valid(policy) or len(rows)>policy["max_members"]+1 or len(roots)>policy["max_members"] or len(patterns)>policy["max_workspace_patterns"] or len(projects)>policy["max_members"]:return None
        selected=admit["authority"]["effective_projects"] if admit else {}
        fences=admit["ownership_exclusions"] if admit else {}
        if len(selected)>policy["max_members"] or any(not isinstance(v,list) or len(v)>policy["max_members"] for v in fences.values()):return None
        return {"P":len(rows),"A":len(roots),"W":len(patterns),"J":len(projects),"S":len(selected),
            "F":sum(len(v) for v in fences.values()),"D":sum(len(r["dependencies"]) for r in rows),
            "E":sum(len(r["exports"]) for r in rows)}
    except (KeyError,TypeError,AttributeError):return None


def shared_validation_work(profile):
    p=profile
    return 1+p["J"]+p["W"]+3*p["P"]+2*p["A"]+p["D"]+p["E"]+(p["P"]-1+p["A"])*p["W"]+2*p["S"]+p["F"]


def shared_pair_work(profile, policy):
    p=profile;k=p["P"]+p["A"];b=p["P"]+k
    return 3*shared_validation_work(p)+b+k+3*p["J"]+1+2*len(policy["source_suffixes"])+6


def shared_context_valid(context, policy, *, project=None, admission_policy=None, metadata_policy=None):
    try:
        if (not policy_valid(policy) or not shared_metadata_policy_valid(metadata_policy)
                or set(context)!={"version","status","root","policy_sha256","declarations","packages","projects",
                    "input_identity","source_project","metrics","scope_admission","metadata_projection"}
                or context["status"]!="captured" or context["policy_sha256"]!=fingerprint(policy)
                or not digest(context["input_identity"]) or context_identity(context)!=context["input_identity"]
                or type(context["root"]) is not str or not PurePath(context["root"]).is_absolute()
                or "\\" in context["root"] or ".." in context["root"].split("/")
                or wire_size(context)>policy["max_catalog_metadata_bytes"]):return False
        projects=context["projects"];declaration=context["declarations"];rows=context["packages"];meta=context["metadata_projection"]
        if (type(projects) is not dict or not projects or len(projects)>policy["max_members"]
                or len(set(projects.values()))!=len(projects) or context["source_project"] not in projects
                or project is not None and context["source_project"]!=project
                or any(type(k) is not str or not k or any(c in k for c in ("/","\\","::"))
                       or not relative_path(v,dot=True) for k,v in projects.items())
                or type(declaration) is not dict or set(declaration)!={"manifest","patterns"}):return False
        patterns=declaration["patterns"]
        if (type(patterns) is not list or not 0<len(patterns)<=policy["max_workspace_patterns"]
                or patterns!=sorted(set(patterns)) or any(not workspace_pattern_valid(p) or len(p.encode())>policy["max_reference_bytes"] for p in patterns)
                or type(rows) is not list or not 0<len(rows)<=policy["max_members"]+1):return False
        keys={"name","root","dependencies","export_mode","exports","manifest_sha256","manifest_bytes","unsupported_intents","conflicting_intents"}
        names=set();roots=set();root_manifest=None
        for row in rows:
            if (type(row) is not dict or set(row)!=keys or type(row["name"]) is not str
                    or len(row["name"].encode())>policy["max_reference_bytes"] or not relative_path(row["root"],dot=True)
                    or row["root"]!="." and (not row["name"] or not any(workspace_member_matches(p,row["root"]) for p in patterns))
                    or not digest(row["manifest_sha256"]) or type(row["manifest_bytes"]) is not int
                    or not 0<=row["manifest_bytes"]<=policy["max_manifest_bytes"]
                    or type(row["dependencies"]) is not dict or type(row["exports"]) is not dict
                    or row["export_mode"] not in ("absent","exact","unsupported")
                    or any(type(row[k]) is not int or row[k]<0 for k in ("unsupported_intents","conflicting_intents"))
                    or row["export_mode"]!="exact" and row["exports"]):return False
            if (any(type(k) is not str or not k or len(k.encode())>policy["max_reference_bytes"] or v not in policy["workspace_protocols"] for k,v in row["dependencies"].items())
                    or any(not literal_export_key(k) or not literal_export_target(v) or len(k.encode())>policy["max_reference_bytes"]
                           or v is not None and len(v.encode())>policy["max_reference_bytes"] for k,v in row["exports"].items())
                    or len(package_manifest(row,shared=True)["path"].encode())>policy["max_reference_bytes"]
                    or wire_size(row)>policy["max_record_bytes"] or virtual_record_size(row)>policy["max_record_bytes"]
                    or row["name"] in names or row["root"] in roots):return False
            names.add(row["name"]);roots.add(row["root"])
            if row["root"]==".":root_manifest=package_manifest(row,shared=True)
        if root_manifest!=declaration["manifest"]:return False
        mkeys={"version","policy_sha256","absent_roots","dependency_projection","roster_identity","source_scope","producer_recipe","materialized_projects"}
        if (type(meta) is not dict or set(meta)!=mkeys or meta["version"]!=SHARED_POLICY_VERSION
                or meta["policy_sha256"]!=fingerprint(metadata_policy) or meta["dependency_projection"]!=dependency_header()
                or not digest(meta["producer_recipe"]) or meta["source_scope"] not in metadata_policy["source_scopes"]):return False
        absent=meta["absent_roots"];materialized=meta["materialized_projects"]
        if (type(absent) is not list or absent!=sorted(set(absent)) or len(rows)-1+len(absent)>policy["max_members"]
                or any(not relative_path(r) or r in roots or r in patterns or len((r+"/package.json").encode())>policy["max_reference_bytes"]
                       or not any(p.endswith("/*") and workspace_member_matches(p,r) for p in patterns) for r in absent)
                or type(materialized) is not list or not materialized or materialized!=sorted(set(materialized))
                or any(k not in projects for k in materialized) or context["source_project"] not in materialized
                or meta["roster_identity"]!=shared_roster_identity(declaration,rows,absent,meta["dependency_projection"])):return False
        metrics=context["metrics"]
        allowed={"manifest_reads","manifest_bytes","member_entries","candidate_emitted","candidate_uninspected","candidate_file_budget_withheld"}
        if (type(metrics) is not dict or not {"manifest_reads","manifest_bytes","member_entries"}.issubset(metrics)
                or not set(metrics).issubset(allowed) or any(type(v) is not int or v<0 for v in metrics.values())):return False
        if meta["source_scope"]=="unfiltered_legacy":return context["scope_admission"] is None
        return (admission_valid(context["scope_admission"],context,policy,admission_policy)
                and sorted(context["scope_admission"]["authority"]["effective_projects"])==materialized
                and context["scope_admission"]["producer_recipe"]==meta["producer_recipe"])
    except (KeyError,ValueError,TypeError,UnicodeError,AttributeError):return False


# Query selection is operation-local provenance, never a persisted catalogue.
from dataclasses import dataclass as _query_dataclass

@_query_dataclass(frozen=True)
class QuerySourceSelection:
    envelope_json: str
    namespace_json: str
    alias_json: str
    envelope_sha256: str

def query_source_policy_valid(p):
    expected = {"version":"query_scoped_source_selection_v1", "caller_selector":"source_caller",
        "input_version":SHARED_INPUT_VERSION, "input_bytes_limit":"atlas_staging_file_aggregate_limit_bytes",
        "metadata_bytes_limit":"max_catalog_metadata_bytes", "record_bytes_limit":"max_record_bytes",
        "reference_bytes_limit":"max_reference_bytes", "work_limit":"remaining_focus_scan_limit"}
    return type(p) is dict and p == expected

def query_relative_path(value, *, dot=False):
    return (relative_path(value,dot=dot) and "\\" not in value
        and not any(ord(c)<32 or ord(c)==127 for c in value))


def exact_source_caller(value, policy):
    if (type(value) is not str or value.count("::") != 1
            or not policy_valid(policy) or len(value.encode("utf-8")) > policy["max_reference_bytes"]):
        return None
    project, path = value.split("::")
    return (project, path) if (project and not any(c in project for c in "/\\")
        and query_relative_path(path) and not any(ord(c)<32 or ord(c)==127 for c in project)) else None

def alias_guard_valid(guard, context, p):
    try:
        authority = context["scope_admission"]["authority"]
        if (type(guard) is not dict or set(guard) != {"version","root","workspace_input_identity",
                "preflight_run","preflight_sha256","scopes","input_bytes","input_work"}
                or guard["version"] != "recorded_workspace_alias_guard_v1"
                or guard["root"] != context["root"] or guard["workspace_input_identity"] != context["input_identity"]
                or guard["preflight_run"] != authority["provenance_run_id"]
                or guard["preflight_sha256"] != authority["provenance_identity"]
                or type(guard["input_bytes"]) is not int or guard["input_bytes"] < 1
                or type(guard["input_work"]) is not int or guard["input_work"] < 1
                or type(guard["scopes"]) is not list or len(guard["scopes"]) > p["max_members"]
                or wire_size(guard) > p["max_catalog_metadata_bytes"]):
            return False
        for scope in guard["scopes"]:
            if (type(scope) is not dict or set(scope) != {"scope_root","config_file","base_url","path_aliases"}
                    or not query_relative_path(scope["scope_root"], dot=True)
                    or not query_relative_path(scope["config_file"]) or type(scope["base_url"]) is not str
                    or type(scope["path_aliases"]) is not dict or wire_size(scope) > p["max_record_bytes"]
                    or any(len(scope[k].encode())>p["max_reference_bytes"] for k in ("scope_root","config_file","base_url"))):
                return False
            for key, values in scope["path_aliases"].items():
                if (type(key) is not str or not key or len(key.encode()) > p["max_reference_bytes"]
                        or type(values) is not list or not values
                        or any(type(v) is not str or len(v.encode()) > p["max_reference_bytes"] for v in values)):
                    return False
        return True
    except (TypeError,KeyError,ValueError,AttributeError):
        return False

def query_selection_current(selection):
    try:
        if type(selection) is not QuerySourceSelection:
            return False
        body = json.loads(selection.envelope_json)
        return (fingerprint(body) == selection.envelope_sha256
            and body["version"] == "query_scoped_source_selection_v1"
            and body["namespace_sha256"] == hashlib.sha256(selection.namespace_json.encode()).hexdigest()
            and body["alias_sha256"] == hashlib.sha256(selection.alias_json.encode()).hexdigest())
    except (ValueError,TypeError,KeyError):
        return False


def query_entry_current(entry, primary_identity, selector):
    selection=entry.get("selection")
    if not query_selection_current(selection):
        return False
    body=json.loads(selection.envelope_json)
    expected={"descriptor":entry.get("descriptor"),"candidate":fingerprint(entry.get("candidate")),
        "caller":fingerprint(entry.get("caller_record")),"import":fingerprint(entry.get("import_record"))}
    return (body["primary_identity"]==primary_identity and body["selector"]==selector
        and body["source_caller"]==entry.get("descriptor",{}).get("caller_ref")
        and expected in body["bindings"])
