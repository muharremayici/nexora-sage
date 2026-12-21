"""Static repository-root evidence shared by acquisition and canonical topology.

This leaf reads declarations and root markers; it does not select projects,
classify architecture, load runtime config, or authorize execution.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from tools.core.target_repository_trust import is_target_path_contained as _is_target_path_contained


def workspace_patterns(root: Path, *, path_boundary_state: dict[str, Any] | None = None) -> list[str]:
    patterns: set[str] = set()
    pnpm_workspace = root / "pnpm-workspace.yaml"
    if _is_target_path_contained(root, pnpm_workspace, state=path_boundary_state) and pnpm_workspace.is_file():
        in_packages = False
        package_indent = 0
        for line in pnpm_workspace.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if re.match(r"^packages\s*:\s*$", stripped):
                in_packages = True
                package_indent = len(line) - len(line.lstrip())
                continue
            if in_packages and not line.startswith(" " * (package_indent + 1)):
                in_packages = False
            if in_packages and stripped.startswith("-"):
                pattern = stripped[1:].strip().strip("'\"").rstrip("/")
                if pattern and not pattern.startswith("@"):
                    patterns.add(pattern)

    package_json = root / "package.json"
    if _is_target_path_contained(root, package_json, state=path_boundary_state) and package_json.is_file():
        try:
            payload = json.loads(package_json.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            payload = {}
        patterns.update(workspace_patterns_from_manifest(payload))
    return sorted(patterns)


def main_root_policy_fingerprint(registry: dict[str, Any]) -> str | None:
    """Validate and identify root policy without re-inspecting a target."""
    policy = registry.get("repository_main_root_policy")
    fields = ("source_directories", "workspace_root_files", "router_dependency_sections",
              "router_dependency_names", "router_directories")
    if (not isinstance(policy, dict) or policy.get("contract") != "acquisition_neutral_main_root_v1"
            or any(not isinstance(policy.get(key), list) or not policy[key]
                   or any(not isinstance(value, str) or not value.strip() for value in policy[key])
                   for key in fields)):
        return None
    group = policy.get("router_config_marker_group")
    marker_groups = registry.get("config_file_markers")
    if not isinstance(group, str) or not isinstance(marker_groups, dict):
        return None
    markers = marker_groups.get(group)
    paths = policy["source_directories"] + policy["workspace_root_files"] + policy["router_directories"]
    if (not isinstance(markers, list) or not markers or any(not isinstance(v, str) for v in markers)
            or any(PurePosixPath(p).is_absolute() or ".." in PurePosixPath(p).parts
                   or any(c in p for c in ("\\", ":", "\0")) for p in paths + markers)):
        return None
    return hashlib.sha256(json.dumps(
        {"policy": policy, "router_config_markers": markers}, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()


def resolve_main_project_root(
    root: Path, registry: dict[str, Any], *, path_boundary_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Infer MAIN ownership from confined static facts, never architecture labels."""
    result = {"contract": "acquisition_neutral_main_root_v1", "status": "unresolved",
              "project_relative_path": None, "source_orientation_hint": None,
              "resolution_basis": "main_root_policy_unavailable", "evidence": []}
    identity = main_root_policy_fingerprint(registry)
    if identity is None:
        return result
    result["policy_fingerprint"] = identity
    policy = registry["repository_main_root_policy"]
    markers = registry["config_file_markers"][policy["router_config_marker_group"]]
    paths = policy["source_directories"] + policy["workspace_root_files"] + policy["router_directories"]
    root = Path(root).resolve()
    if not root.is_dir():
        return {**result, "status": "invalid", "resolution_basis": "repository_not_directory"}
    # Check every decision input before reading it. An escaping src link is not
    # evidence that the project should silently be widened to the repo root.
    for relative in paths + markers + ["package.json", "pnpm-workspace.yaml"]:
        if not _is_target_path_contained(root, root / relative, state=path_boundary_state):
            return {**result, "status": "invalid", "resolution_basis": "escaping_root_input"}
    manifest = root / "package.json"
    package = {}
    try:
        if manifest.is_file():
            package = json.loads(manifest.read_text(encoding="utf-8-sig"))
            if not isinstance(package, dict):
                raise ValueError("Package manifest is not an object")
        declarations = package.get("workspaces", [])
        if isinstance(declarations, dict):
            declarations = declarations.get("packages", [])
        if not isinstance(declarations, list) or any(not isinstance(v, str) for v in declarations):
            raise ValueError("Workspace declarations are not literal string patterns")
        patterns = workspace_patterns(root, path_boundary_state=path_boundary_state)
    except (OSError, UnicodeError, ValueError) as exc:
        return {**result, "resolution_basis": "root_manifest_unreadable_or_invalid",
                "evidence": [type(exc).__name__]}
    source = next((p for p in policy["source_directories"] if (root / p).is_dir()), None)
    result["source_orientation_hint"] = source or "."
    evidence = [f"workspace:{pattern}" for pattern in patterns]
    deps = {name for section in policy["router_dependency_sections"]
            for name in (package.get(section) if isinstance(package.get(section), dict) else {})}
    router_markers = [p for p in markers if (root / p).is_file()]
    router_dirs = [p for p in policy["router_directories"] if (root / p).is_dir()]
    tool_files = [p for p in policy["workspace_root_files"] if (root / p).is_file()]
    if patterns:
        selected, basis = ".", "declared_workspace_root"
    elif router_dirs and (deps.intersection(policy["router_dependency_names"]) or router_markers):
        selected, basis = ".", "evidence_backed_router_root"
        evidence += [f"router_directory:{p}" for p in router_dirs]
        evidence += [f"router_config:{p}" for p in router_markers]
        evidence += [f"router_dependency:{p}" for p in deps.intersection(policy["router_dependency_names"])]
    elif tool_files:
        selected, basis = ".", "workspace_tool_root"
        evidence += [f"workspace_tool:{p}" for p in tool_files]
    else:
        selected, basis = source or ".", "source_directory" if source else "repository_root"
        evidence.append(f"directory:{selected}")
    return {**result, "status": "resolved", "project_relative_path": selected,
            "resolution_basis": basis, "evidence": sorted(evidence)}

def workspace_patterns_from_manifest(payload):
    """Shared literal JSON workspace interpretation; legacy discovery stays permissive."""
    value = payload.get("workspaces", []) if isinstance(payload, dict) else []
    values = value.get("packages", []) if isinstance(value, dict) else value
    return sorted({v.strip().rstrip("/") for v in values
                   if isinstance(v, str) and v.strip()}) if isinstance(values, list) else []


def _capture_workspace_package_roster_impl(root, *, read_manifest, policy, version, progress=None):
    """Enumerate finite declared member roots, never a recursive package walk."""
    from tools.core.workspace_package_source_contract import workspace_pattern_valid, workspace_member_matches
    root = Path(root).resolve()
    if (root / "pnpm-workspace.yaml").exists():
        raise ValueError("unsupported_workspace_declaration")
    declaration = read_manifest(root / "package.json")
    value = declaration["payload"].get("workspaces")
    if isinstance(value, dict):
        if set(value) != {"packages"}:
            raise ValueError("unsupported_workspace_declaration")
        value = value["packages"]
    if (type(value) is not list or not value or len(value) > policy["max_workspace_patterns"]
        or any(not workspace_pattern_valid(v) or len(v.encode("utf-8")) > policy["max_reference_bytes"]
               for v in value)):
        raise ValueError("unsupported_workspace_declaration")
    patterns = workspace_patterns_from_manifest(declaration["payload"])
    if progress is not None:
        from tools.core.workspace_package_source_contract import fingerprint
        progress["declaration_identity"]=fingerprint({"manifest":declaration["manifest"],"patterns":patterns})
    members, missing, witnesses = {}, {}, {}
    visited = 0
    for pattern in patterns:
        if progress is not None:
            progress.update(stage="enumeration",pattern_indices=[patterns.index(pattern)],
                            root=pattern[:-2] if pattern.endswith("/*") else pattern,
                            manifest=None)
        base = root / (pattern[:-2] if pattern.endswith("/*") else pattern)
        if not _is_target_path_contained(root, base) or base.resolve() != base:
            raise ValueError("noncanonical_workspace_member")
        if not base.is_dir():
            raise ValueError("workspace_member_unavailable")
        entries = base.iterdir() if pattern.endswith("/*") else (base,)
        matched = False
        for entry in entries:
            visited += 1
            if progress is not None:
                progress["counters"]["visited_entries"]=visited
                progress.update(root=entry.relative_to(root).as_posix(),manifest=None)
            if visited > policy["max_workspace_patterns"] * policy["max_members"]:
                raise ValueError("workspace_roster_budget_exceeded")
            if not entry.is_dir():
                continue
            matched = True
            if entry.resolve() != entry or not _is_target_path_contained(root, entry):
                raise ValueError("noncanonical_workspace_member")
            rel = entry.relative_to(root).as_posix()
            if progress is not None:
                progress.update(root=rel,manifest=rel+"/package.json")
            witnesses.setdefault(rel, set()).add(pattern)
            if rel in missing and not pattern.endswith("/*"):
                raise ValueError("workspace_literal_manifest_unavailable")
            if rel not in members and rel not in missing:
                if len(members) + len(missing) >= policy["max_members"]:
                    raise ValueError("workspace_roster_budget_exceeded")
                try:
                    if progress is not None:
                        progress.update(stage="manifest_read",root=rel,manifest=rel+"/package.json")
                    members[rel] = read_manifest(entry / "package.json")
                    if progress is not None:
                        progress["counters"]["captured_member_manifests"]=len(members)
                except FileNotFoundError as exc:
                    expected = entry / "package.json"
                    if version == "legacy" or not pattern.endswith("/*"):
                        raise
                    # Only the native missing exact path is absence. A dangling
                    # link, vanished directory or unrelated callback failure is not.
                    from tools.core.unmanaged_atomic_io import native_filesystem_path
                    if (exc.errno != 2 or exc.filename is None
                            or Path(exc.filename).absolute() not in {expected, Path(native_filesystem_path(expected))}
                            or entry.resolve() != entry or not entry.is_dir()):
                        raise
                    try:
                        expected.lstat()
                    except FileNotFoundError:
                        missing[rel] = expected.relative_to(root).as_posix()
                        if progress is not None:
                            progress["counters"]["absent_candidates"]=len(missing)
                    else:
                        raise ValueError("noncanonical_workspace_manifest")

        if not matched:
            raise ValueError("workspace_member_unavailable")
    if version == "legacy":
        return declaration, patterns, dict(sorted(members.items())), visited
    if progress is not None:
        progress.update(stage="enumeration",enumeration_complete=True)
    probes = []
    for rel, expected in sorted(missing.items()):
        covered = sorted({member for member in members if member.startswith(rel + "/")
                          and any(workspace_member_matches(p, member)
                                  for p in patterns if p not in witnesses[rel])})
        covering = sorted({p for p in patterns if p not in witnesses[rel]
                           and any(workspace_member_matches(p, member) for member in covered)})
        if (not covered or not covering) and version != "manifest_membership":
            raise ValueError("workspace_container_unqualified")
        if progress is not None:
            progress.update(root=rel,manifest=expected,
                pattern_indices=sorted(patterns.index(p) for p in witnesses[rel]))
        if version=="manifest_membership" and any(len(v.encode())>policy["max_reference_bytes"] for v in (rel,expected)):
            raise ValueError("workspace_reference_budget_exceeded")
        probes.append({"root": rel, "manifest": expected, "status": "observed_absent",
                       "matched_patterns": sorted(witnesses[rel]),
                       "covering_patterns": covering, "descendants": covered} |
                      ({"disposition":"declared_container" if covered and covering else "non_package_at_observed_root"}
                       if version=="manifest_membership" else {}))
    return declaration, patterns, dict(sorted(members.items())), visited, probes


def capture_workspace_package_roster(root, *, read_manifest, policy):
    """Legacy four-tuple contract; missing matched manifests still refuse."""
    return _capture_workspace_package_roster(
        root, read_manifest=read_manifest, policy=policy, version="legacy")


def capture_workspace_package_roster_v2(root, *, read_manifest, policy):
    """Container observations are local to this complete finite acquisition."""
    return _capture_workspace_package_roster(
        root, read_manifest=read_manifest, policy=policy, version="containers")



def _capture_workspace_package_roster(root, *, read_manifest, policy, version):
    if version!="manifest_membership":
        return _capture_workspace_package_roster_impl(root,read_manifest=read_manifest,policy=policy,version=version)
    from tools.core.workspace_package_source_contract import MetadataCaptureRefusal
    progress={"stage":"declaration","root":".","manifest":"package.json",
        "pattern_indices":None,"declaration_identity":None,"enumeration_complete":False,
        "counters":{"visited_entries":0,"captured_member_manifests":0,"absent_candidates":0}}
    try:
        return _capture_workspace_package_roster_impl(root,read_manifest=read_manifest,
            policy=policy,version=version,progress=progress)
    except (OSError,ValueError,TypeError,KeyError) as exc:
        # Only owned explicit codes leave the capture; no arbitrary error text.
        if isinstance(exc,MetadataCaptureRefusal):
            raise
        code=exc.args[0] if type(exc) is ValueError and exc.args else None
        if not isinstance(code,str) or not code.startswith(("workspace_","unsupported_","noncanonical_")) or not all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in code):
            code="workspace_manifest_unavailable" if isinstance(exc,OSError) else "workspace_metadata_invalid"
        if code=="workspace_manifest_invalid":
            progress["stage"]="manifest_decode"
        raise MetadataCaptureRefusal(code,progress) from exc


def capture_workspace_package_roster_v3(root, *, read_manifest, policy):
    """Manifest-backed wildcard membership with bounded first-failure facts."""
    return _capture_workspace_package_roster(
        root,read_manifest=read_manifest,policy=policy,version="manifest_membership")
