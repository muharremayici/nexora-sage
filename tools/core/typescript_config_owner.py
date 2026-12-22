"""Bounded configuration candidates captured before any collector activation."""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Any

from tools.core.atlas_integrity import payload_sha256
from tools.core.atlas_typescript_inputs import (
    POLICY_PATH, auxiliary_input_policy, capture_auxiliary_inputs, valid_directory_name,
)
from tools.core.json_io import load_json_object_strict_cached
from tools.core.jsonc import loads_jsonc


def _candidate_policy() -> tuple[str, dict[str, Any], str]:
    lineage = load_json_object_strict_cached(POLICY_PATH, label="Analysis snapshot lineage")
    diagnostics = lineage["artifacts"]["ts_diagnostics"]
    settings = diagnostics.get("configuration_owner_candidate")
    filename = diagnostics.get("root_config_filename")
    if (not isinstance(settings, dict) or settings.get("version") != "v1"
            or settings.get("scope") != "candidate_metadata_only"
            or settings.get("lookup_order") != ["source_project_root", "workspace_root"]
            or settings.get("membership_authority") is not False
            or not valid_directory_name(filename)
            or Path(filename).suffix.lower() not in {".json", ".jsonc"}):
        raise ValueError("configuration_owner_policy_unavailable")
    limits = auxiliary_input_policy()
    identity = payload_sha256({"selection": settings, "filename": filename, "capture": limits})
    return filename, limits, identity


def _directory(value: Path | str) -> Path:
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("configuration_owner_root_invalid")
    if path.resolve(strict=True) != path.absolute() or not path.is_dir():
        raise ValueError("configuration_owner_root_noncanonical")
    return path.absolute()


def _probe(path: Path, workspace: Path) -> dict[str, Any]:
    row: dict[str, Any] = {"file": path.relative_to(workspace).as_posix()}
    try:
        info = path.lstat()
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(workspace):
            row["status"] = "outside_workspace"
        elif resolved != path:
            row["status"] = "noncanonical_path"
        elif not stat.S_ISREG(info.st_mode):
            row["status"] = "not_regular_file"
        else:
            row.update(status="present", stat_identity={
                "device": info.st_dev, "inode": info.st_ino,
                "size": info.st_size, "mtime_ns": info.st_mtime_ns,
            })
    except FileNotFoundError:
        # lstat succeeds on dangling links. Such a failure is unavailable, not absence.
        try:
            path.lstat()
        except FileNotFoundError:
            row["status"] = "missing"
        except OSError:
            row["status"] = "unavailable"
        else:
            row["status"] = "unavailable"
    except (OSError, RuntimeError):
        row["status"] = "unavailable"
    return row


def capture_config_owner_candidates(
    workspace_root: Path | str, project_roots: dict[str, Path | str], *, capture_id: str,
) -> dict[str, Any]:
    """Capture metadata for explicit project roots, with one read per selected config.

    Lookup absence is scoped to this capture. Candidates grant no membership,
    compiler invocation, cache reuse or semantic diagnostic authority.
    """
    filename, limits, policy_identity = _candidate_policy()
    workspace = _directory(workspace_root)
    if (not isinstance(capture_id, str) or not capture_id
            or not isinstance(project_roots, dict) or not project_roots
            or len(project_roots) > limits["max_files"]
            or any(not isinstance(key, str) or not key for key in project_roots)):
        raise ValueError("configuration_owner_request_invalid")

    projects: dict[str, Any] = {}
    selected: dict[str, Path] = {}
    for project, root_value in sorted(project_roots.items()):
        row: dict[str, Any] = {
            "source_project_id": project, "status": "unavailable",
            "selection_basis": None, "candidate_lookup_observations": [],
            "lookup_scope": "this_capture_only", "unresolved_reasons": [],
        }
        projects[project] = row
        try:
            root = _directory(root_value)
            if not root.is_relative_to(workspace):
                raise ValueError("configuration_owner_source_outside_workspace")
        except (OSError, RuntimeError, TypeError, ValueError):
            row["unresolved_reasons"] = ["source_root_unavailable_or_noncanonical"]
            continue
        row["source_project_root"] = root.as_posix()
        candidates = [root / filename]
        if root != workspace:
            candidates.append(workspace / filename)
        for candidate in candidates:
            observation = _probe(candidate, workspace)
            row["candidate_lookup_observations"].append(observation)
            if observation["status"] == "missing":
                continue
            if observation["status"] != "present":
                row["unresolved_reasons"] = ["config_lookup_" + observation["status"]]
                break
            relative = observation["file"]
            row.update(
                config_workspace_relative_path=relative,
                config_owner_root=candidate.parent.as_posix(),
                selection_basis="project_local" if candidate.parent == root else "workspace_candidate",
            )
            selected[relative] = candidate
            break
        else:
            row["unresolved_reasons"] = ["config_missing"]

    declarations: dict[str, Any] = {}

    def observe_read(relative: str, raw: bytes, entry: dict[str, Any]) -> None:
        try:
            data = loads_jsonc(raw.decode("utf-8-sig"))
            if not isinstance(data, dict):
                raise ValueError("config_object_required")
        except (UnicodeError, ValueError):
            declarations[relative] = {"status": "invalid_json_object"}
            return
        references = data.get("references", [])
        declarations[relative] = {
            "status": "object_observed",
            "declared_fields": sorted(set(data) & {"include", "exclude", "files", "extends", "references"}),
            "declared_reference_count": len(references) if isinstance(references, list) else None,
            "membership_status": "unverified",
            "raw_sha256": entry["raw_sha256"],
        }

    roster = [(str(path), path.name, relative) for relative, path in sorted(selected.items())]
    captured = capture_auxiliary_inputs(workspace, roster, _private_owned_read=observe_read)
    for row in projects.values():
        relative = row.get("config_workspace_relative_path")
        if relative is None:
            continue
        entry = captured["files"].get(relative, {})
        if entry.get("status") != "ok" or entry.get("canonical_file_path") is not True:
            row["unresolved_reasons"] = ["config_capture_unavailable"]
            continue
        declaration = declarations.get(relative, {})
        if declaration.get("status") != "object_observed":
            row["unresolved_reasons"] = ["config_invalid_json_object"]
            continue
        try:
            root = _directory(row["source_project_root"])
            stable_root = root.is_relative_to(_directory(workspace))
        except (OSError, RuntimeError, ValueError):
            stable_root = False
        unchanged = all(
            _probe(workspace / before["file"], workspace) == before
            for before in row["candidate_lookup_observations"]
        )
        if not stable_root or not unchanged:
            row["unresolved_reasons"] = ["config_selection_changed_during_capture"]
            continue
        row.update(
            status="candidate", raw_sha256=entry["raw_sha256"],
            host_text_sha256=entry["host_text_sha256"], size_bytes=entry["size_bytes"],
            config_declarations=declaration,
        )
    if _candidate_policy()[2] != policy_identity:
        raise ValueError("configuration_owner_policy_changed_during_capture")
    available = sum(row["status"] == "candidate" for row in projects.values())
    result = {
        "version": "v1", "scope": "candidate_metadata_only",
        "status": "captured_candidates" if available == len(projects) else "partial",
        "workspace_root": workspace.as_posix(), "capture_id": capture_id,
        "input_policy_identity": policy_identity, "membership_authority": False,
        "projects": projects, "config_inputs": captured,
    }
    result["capture_identity"] = payload_sha256(result)
    return result


def project_config_owner_contexts(
    workspace_root: Path | str, project_roots: dict[str, Path | str], *,
    capture_id: str, surgical_projects=(),
) -> dict[str, Any]:
    """Capture a shared roster once; surgical projects cannot refresh this context."""
    surgical = set(surgical_projects)
    full_roots = {key: root for key, root in project_roots.items() if key not in surgical}
    batch = capture_config_owner_candidates(workspace_root, full_roots, capture_id=capture_id) if full_roots else None
    contexts = {}
    for key in project_roots:
        if key in surgical:
            contexts[key] = {"version": "v1", "scope": "candidate_metadata_only",
                             "status": "unavailable_surgical_scan"}
            continue
        row = batch["projects"][key]
        relative = row.get("config_workspace_relative_path")
        contexts[key] = {
            "version": batch["version"], "scope": batch["scope"],
            "workspace_root": batch["workspace_root"], "capture_id": batch["capture_id"],
            "input_policy_identity": batch["input_policy_identity"], "candidate": row,
            "config_input": batch["config_inputs"]["files"].get(relative),
        }
    return contexts


def config_owner_input_identity(context: Any, project: str, project_root: Path | str) -> str:
    """Stable input identity only; ignores capture IDs and volatile probe timestamps."""
    if not isinstance(context, dict) or "status" in context:
        return ""
    try:
        if (context["version"] != "v1" or context["scope"] != "candidate_metadata_only"
                or not isinstance(context["capture_id"], str) or not context["capture_id"]):
            return ""
        workspace = Path(context["workspace_root"])
        row = context["candidate"]
        source = Path(project_root)
        if (not workspace.is_absolute() or ".." in workspace.parts
                or not source.is_absolute() or ".." in source.parts
                or not source.is_relative_to(workspace)
                or row["source_project_id"] != project
                or row["source_project_root"] != source.as_posix()
                or row["lookup_scope"] != "this_capture_only"):
            return ""
        filename, _limits, policy = _candidate_policy()
        if context["input_policy_identity"] != policy:
            return ""
        candidates = [(source / filename).relative_to(workspace).as_posix()]
        if source != workspace:
            candidates.append(filename)
        lookups = [{"file": item["file"], "status": item["status"]}
                   for item in row["candidate_lookup_observations"]]
        config_input = context["config_input"]
        if row["status"] == "candidate":
            relative = row["config_workspace_relative_path"]
            position = candidates.index(relative)
            expected = [{"file": name, "status": "missing"} for name in candidates[:position]]
            expected.append({"file": relative, "status": "present"})
            selected_root = (workspace / relative).parent
            basis = "project_local" if selected_root == source else "workspace_candidate"
            if (lookups != expected or row["selection_basis"] != basis
                    or row["config_owner_root"] != selected_root.as_posix()
                    or row["unresolved_reasons"] != []
                    or config_input["status"] != "ok"
                    or config_input["canonical_file_path"] is not True
                    or type(config_input["size_bytes"]) is not int or config_input["size_bytes"] < 0
                    or row["size_bytes"] != config_input["size_bytes"]
                    or row["config_declarations"]["status"] != "object_observed"):
                return ""
            for field in ("raw_sha256", "host_text_sha256"):
                value = config_input[field]
                if (not isinstance(value, str) or len(value) != 64
                        or any(char not in "0123456789abcdef" for char in value)
                        or row[field] != value):
                    return ""
            if row["config_declarations"]["raw_sha256"] != config_input["raw_sha256"]:
                return ""
        elif (row["status"] != "unavailable" or row["unresolved_reasons"] != ["config_missing"]
                or row.get("config_workspace_relative_path") is not None
                or row.get("config_owner_root") is not None or row.get("selection_basis") is not None
                or config_input is not None
                or lookups != [{"file": name, "status": "missing"} for name in candidates]):
            return ""
        return payload_sha256({
            "version": "v1", "policy": policy, "workspace_root": workspace.as_posix(),
            "project": project, "source_root": source.as_posix(), "lookups": lookups,
            "config_input": config_input,
        })
    except (KeyError, TypeError, ValueError):
        return ""


def config_owner_matches_live(
    context: Any, project: str, project_root: Path | str, workspace_root: Path | str, read_sha256,
) -> bool:
    """Check declared input paths only; never scan a new config graph for cache reuse."""
    if not config_owner_input_identity(context, project, project_root):
        return False
    try:
        workspace = _directory(workspace_root)
        source = _directory(project_root)
        if context["workspace_root"] != workspace.as_posix() or not source.is_relative_to(workspace):
            return False
        for observation in context["candidate"]["candidate_lookup_observations"]:
            now = _probe(workspace / observation["file"], workspace)
            if now["status"] != observation["status"]:
                return False
        relative = context["candidate"].get("config_workspace_relative_path")
        return relative is None or read_sha256(workspace / relative) == context["config_input"]["raw_sha256"]
    except (OSError, RuntimeError, TypeError, ValueError):
        return False


def collector_config_owner_inputs(atlas: dict[str, Any], projects=None) -> dict[str, Any]:
    """Project only validated, already captured Atlas context into the invocation."""
    selected = set(projects) if projects is not None else set(atlas)
    result = {}
    for key, project in atlas.items():
        if key not in selected or not isinstance(project, dict) or "typescript_config_owner" not in project:
            continue
        context = project["typescript_config_owner"]
        root = project.get("project", {}).get("root", "")
        identity = config_owner_input_identity(context, key, root)
        row = context.get("candidate", {}) if isinstance(context, dict) else {}
        if not identity or row.get("status") != "candidate":
            result[key] = {"status": "unavailable"}
            continue
        entry = context["config_input"]
        result[key] = {
            "version": "v1", "status": "candidate", "project": key,
            "project_root": Path(root).as_posix(), "workspace_root": context["workspace_root"],
            "config_owner_root": row["config_owner_root"],
            "config_file": row["config_workspace_relative_path"],
            "input_identity": identity, "input_policy_identity": context["input_policy_identity"],
            "raw_sha256": entry["raw_sha256"], "host_text_sha256": entry["host_text_sha256"],
            "size_bytes": entry["size_bytes"],
        }
    return result


def config_owner_read_matches(proof: Any, project_atlas: Any) -> bool:
    """Compare recorded text identities without reopening collector-selected paths."""
    if not isinstance(proof, dict) or not isinstance(project_atlas, dict):
        return False
    project = proof.get("project")
    if not isinstance(project, str) or not project:
        return False
    name = project_atlas.get("project", {}).get("name")
    if name is not None and name != project:
        return False
    expected = collector_config_owner_inputs({project: project_atlas}).get(project)
    if not expected or expected.get("status") != "candidate":
        return False
    run_id = proof.get("collector_run_id")
    if not isinstance(run_id, str) or not run_id:
        return False
    expected = {**expected, "status": "matched", "collector_run_id": run_id}
    return proof == expected
