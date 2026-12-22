"""Pure held-Atlas metadata contract for optional syntax-source byte reads."""
from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath

from tools.core.source_snapshot_integrity import stored_atlas_raw_identity

MAX_SAFE = 2**53 - 1
SCOPE = "checked_syntax_source_reads"


def _need(condition):
    if not condition:
        raise ValueError("syntax_source_envelope_invalid")


def _number(value):
    return type(value) is int and 0 <= value <= MAX_SAFE


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _file(value):
    return (type(value) is str and bool(value) and not any(c in value for c in "\\\x00:")
            and not value.startswith("/") and str(PurePosixPath(value)) == value
            and not {".", ".."}.intersection(value.split("/")))


def _root(value):
    return (type(value) is str and bool(value) and "\\" not in value and "\x00" not in value
            and Path(value).is_absolute() and not {".", ".."}.intersection(value.split("/")))


def _policy(policy):
    _need(isinstance(policy, dict) and policy.get("version") == "v1"
          and policy.get("scope") == SCOPE
          and policy.get("activation") == "explicit_internal_request_only"
          and policy.get("qualification") == "explicit_syntax_source_reads_only")


def _entry(value):
    _need(type(value) is dict)
    if value.get("status") == "unavailable":
        _need(set(value) == {"status"})
        return dict(value)
    _need(set(value) == {"status", "role", "raw_bytes", "raw_sha256", "source_text_sha256"}
          and value["status"] == "admitted"
          and value["role"] in ("ordinary", "auxiliary_declaration", "ordinary_and_auxiliary")
          and _number(value["raw_bytes"]) and _digest(value["raw_sha256"])
          and (value["raw_bytes"] == 0) == (value["raw_sha256"] == hashlib.sha256(b"").hexdigest()))
    _need(value["source_text_sha256"] is None if value["role"] == "auxiliary_declaration"
          else _digest(value["source_text_sha256"]))
    return dict(value)


def normalize_source_envelope(value, *, run_id, policy, policy_sha256):
    """No filesystem, storage, policy loading or source acquisition."""
    _policy(policy)
    _need(type(value) is dict and set(value) == {
        "version", "scope", "collector_run_id", "policy_sha256", "read_chunk_bytes", "projects"})
    _need(value["version"] == "v1" and value["scope"] == SCOPE
          and type(run_id) is str and bool(run_id) and value["collector_run_id"] == run_id
          and _digest(policy_sha256) and value["policy_sha256"] == policy_sha256
          and _number(value["read_chunk_bytes"]) and value["read_chunk_bytes"] > 0
          and type(value["projects"]) is dict and bool(value["projects"]))
    result = {**value, "projects": {}}
    total = 0
    for key, project in value["projects"].items():
        _need(type(key) is str and bool(key) and key == key.strip()
              and not any(c in key for c in "/\\:\x00")
              and type(project) is dict and set(project) == {"project_root", "files"}
              and _root(project["project_root"]) and type(project["files"]) is dict)
        files = {}
        for file, entry in project["files"].items():
            _need(_file(file))
            files[file] = _entry(entry)
            if entry["status"] == "admitted":
                total += entry["raw_bytes"] + 1
                _need(total <= MAX_SAFE)
        result["projects"][key] = {"project_root": project["project_root"], "files": files}
    return result


def build_source_envelope(atlas, projects, *, run_id, read_chunk_bytes, policy, policy_sha256, declaration_suffixes):
    """Project current held roles only; invalid ordinary roles cannot be rescued."""
    _need(type(atlas) is dict and type(projects) is list and bool(projects)
          and all(type(key) is str for key in projects) and len(set(projects)) == len(projects)
          and type(declaration_suffixes) is list and bool(declaration_suffixes)
          and all(type(s) is str and s.startswith(".d.") for s in declaration_suffixes))
    result = {"version": "v1", "scope": SCOPE, "collector_run_id": run_id,
              "policy_sha256": policy_sha256, "read_chunk_bytes": read_chunk_bytes, "projects": {}}
    for key in projects:
        project = atlas.get(key)
        _need(type(project) is dict and type(project.get("project")) is dict
              and type(project.get("files", {})) is dict)
        root = project["project"].get("root")
        _need(type(root) is str)
        root = root.replace("\\", "/")
        sources = project.get("files", {})
        aux = project.get("typescript_auxiliary_inputs")
        aux_files = aux.get("files", {}) if type(aux) is dict else {}
        _need(type(aux_files) is dict)
        inventory_ok = (type(aux) is dict and aux.get("version") == "v1"
                        and aux.get("status") in ("captured", "partial")
                        and aux.get("scope") == "owned_walk_positive_inputs_only"
                        and aux.get("negative_resolution_authority") is False
                        and aux.get("project_root") == root)
        files = {}
        _need(all(_file(file) for file in sources.keys() | aux_files.keys()))
        for file in sorted(sources.keys() | aux_files.keys()):
            ordinary = stored_atlas_raw_identity(sources[file]) if file in sources else None
            a = aux_files.get(file)
            aux_ok = (inventory_ok and file.lower().endswith(tuple(declaration_suffixes))
                      and type(a) is dict and a.get("status") == "ok"
                      and a.get("canonical_file_path") is True
                      and _number(a.get("size_bytes")) and _digest(a.get("raw_sha256"))
                      and _digest(a.get("host_text_sha256")))
            valid = ((ordinary is None or ordinary.get("status") == "observed")
                     and (file not in aux_files or aux_ok))
            if ordinary is not None and aux_ok:
                valid = valid and ordinary["raw_bytes"] == a["size_bytes"] and ordinary["sha256"] == a["raw_sha256"]
            if not valid or (ordinary is None and not aux_ok):
                files[file] = {"status": "unavailable"}
                continue
            files[file] = {"status": "admitted",
                "role": ("ordinary_and_auxiliary" if aux_ok else "ordinary") if ordinary is not None else "auxiliary_declaration",
                "raw_bytes": ordinary["raw_bytes"] if ordinary is not None else a["size_bytes"],
                "raw_sha256": ordinary["sha256"] if ordinary is not None else a["raw_sha256"],
                "source_text_sha256": ordinary["source_text_sha256"] if ordinary is not None else None}
        result["projects"][key] = {"project_root": root, "files": files}
    return normalize_source_envelope(result, run_id=run_id, policy=policy, policy_sha256=policy_sha256)


def source_envelope_meta(request, request_sha256):
    return {"version": "v1", "scope": SCOPE, "collector_run_id": request["collector_run_id"],
            "policy_sha256": request["policy_sha256"], "request_sha256": request_sha256}


def source_observations_match(payload, request, request_sha256):
    """Validate resource outcomes, never grant text binding or complete lineage."""
    try:
        if payload["meta"].get("syntax_source_byte_envelope") != source_envelope_meta(request, request_sha256):
            return False
        projects = payload["projects"]
        if type(projects) is not dict or set(projects) != set(request["projects"]):
            return False
        for key, data in projects.items():
            expected = request["projects"][key]
            row = data["source_byte_observation"]
            _need(data.get("project_root") == expected["project_root"] and type(row) is dict
                  and set(row) == {"version", "request_sha256", "status", "selected_files",
                                   "payload_allowance", "io_allowance", "payload_bytes", "io_bytes", "reads", "error"}
                  and row["version"] == "v1" and row["request_sha256"] == request_sha256
                  and row["status"] in ("NOT_STARTED", "COMPLETE", "PARTIAL", "FAILED"))
            names = row["selected_files"]
            _need(type(names) is list and len(set(names)) == len(names)
                  and all(_file(name) and expected["files"].get(name, {}).get("status") == "admitted" for name in names))
            allowance = sum(expected["files"][name]["raw_bytes"] for name in names)
            _need(all(_number(row[k]) for k in ("payload_allowance", "io_allowance", "payload_bytes", "io_bytes"))
                  and row["payload_allowance"] == allowance
                  and row["io_allowance"] == allowance + len(names) <= MAX_SAFE)
            reads = row["reads"]
            _need(type(reads) is list and len(reads) <= len(names))
            for index, read in enumerate(reads):
                _need(type(read) is dict and set(read) == {"file", "raw_bytes", "raw_sha256"}
                      and read["file"] == names[index] and _number(read["raw_bytes"]))
                entry = expected["files"][read["file"]]
                _need(read["raw_bytes"] == entry["raw_bytes"] and read["raw_sha256"] == entry["raw_sha256"])
            _need(row["payload_bytes"] == sum(read["raw_bytes"] for read in reads)
                  and row["payload_bytes"] <= row["io_bytes"] <= row["io_allowance"])
            if row["status"] == "FAILED":
                _need(type(row["error"]) is str and row["error"].startswith("SOURCE_")
                      and data.get("status") != "OK_SYNTAX_ONLY")
            else:
                _need(row["error"] is None and row["io_bytes"] == row["payload_bytes"])
                _need((row["status"] != "COMPLETE" or len(reads) == len(names))
                      and (row["status"] != "PARTIAL" or len(reads) < len(names))
                      and (row["status"] != "NOT_STARTED" or not names and not reads))
            if data.get("status") == "OK_SYNTAX_ONLY":
                _need(row["status"] in ("COMPLETE", "PARTIAL")
                      and [r["file"] for r in data["checked_source_manifest"]["files"]] == [r["file"] for r in reads])
        return True
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return False
