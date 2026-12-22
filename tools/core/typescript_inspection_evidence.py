"""Optional handoff of one recorded TypeScript coordinate from analysis to file inspection."""
from __future__ import annotations

from tools.core.typescript_diagnostic_receipt import _CompletedDiagnostic, diagnostic_for_promotion
import hashlib
import hmac
import json
import secrets
import re
from pathlib import Path
from uuid import uuid4

from tools.core.json_syntax import loads_json_strict
from tools.core.unmanaged_atomic_io import native_filesystem_path, save_unmanaged_json_atomic

CHANNEL_ENV = "SAGE_TS_DIAGNOSTIC_CHANNEL"
FIELD = "recorded_typescript_diagnostic"
# The channel only carries one request or compact observation. Compiler output is never sent to the reader.
MAX_WIRE_BYTES = 16384


def _receipt_wire(receipt):
    return json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def split_file_ref(value):
    if not isinstance(value, str) or len(value) > 2048 or value.count("::") != 1:
        raise ValueError("Expected PROJECT::project/relative/file.ts or .tsx")
    project, key = value.split("::")
    if (not project or project.strip() != project or key.strip() != key
            or any(ch in project for ch in "/\\:") or any(ch in key for ch in "\\:")
            or any(ord(ch) < 32 for ch in value) or any(p in ("", ".", "..") for p in key.split("/"))
            or not key.lower().endswith((".ts", ".tsx")) or key.lower().endswith(".d.ts")):
        raise ValueError("Expected an exact project and ordinary TypeScript file")
    return project, key


def _small_object(path):
    with Path(native_filesystem_path(path)).open("rb") as stream:
        raw = stream.read(MAX_WIRE_BYTES + 1)
    if len(raw) > MAX_WIRE_BYTES:
        raise ValueError("diagnostic_handoff_too_large")
    value = loads_json_strict(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("diagnostic_handoff_invalid")
    return value, hashlib.sha256(raw).hexdigest()


def request_diagnostic(channel, generation, target, file_ref):
    project, key = split_file_ref(file_ref)
    manifest, digest = _small_object(generation / "generation.json")
    if (manifest.get("state") != "ACTIVE" or manifest.get("run_id") != generation.name
            or Path(manifest["target_root"]) != target):
        raise ValueError("diagnostic_generation_not_active")
    request = {"run": generation.name, "active_sha256": digest, "project": project, "file": key,
               "target": str(target), "generation": str(generation), "channel_key": secrets.token_hex(32)}
    save_unmanaged_json_atomic(channel / "request.json", request)
    return request


def begin_diagnostic(channel, raw_dir):
    from tools.core.analysis_snapshot_lineage import AtlasParentHandoff
    from tools.core.artifact_store import STORE

    request, _ = _small_object(channel / "request.json")
    generation = Path(request["generation"])
    if raw_dir.resolve() != (generation / ".raw").resolve() or generation.name != request["run"]:
        raise ValueError("diagnostic_writer_scope_mismatch")
    project, key = split_file_ref(request["project"] + "::" + request["file"])
    return request, AtlasParentHandoff(project, key, max_parent_bytes=STORE.atlas_staging_file_aggregate_limit_bytes)


def collect_diagnostic(channel, request, writer, project_root):
    """Use the completed Atlas writer and independently held pre-launch inputs. Never called on inspection."""
    from tools.core.atlas_io import read_generation_file_text_identity
    from tools.core.source_snapshot_integrity import snapshot_hash_algorithms
    from tools.engines import react_frontier_intelligence as frontier

    parent = writer.observation
    if not parent.available or project_root is None:
        return
    project, key = request["project"], request["file"]
    target, generation = Path(request["target"]), Path(request["generation"])
    from tools.core.runtime_project_scope import project_runtime_atlas
    resolved_root = Path(project_root).resolve()
    if project not in project_runtime_atlas({project: {}})[0] or not resolved_root.is_relative_to(target):
        return
    relative_root = resolved_root.relative_to(target).as_posix()
    storage = {"path": ".raw/codemaps.db", "atlas_payload_sha256": parent.atlas_sha256,
               "atlas_payload_bytes": parent.persisted_payload_bytes}
    # Provisional binding is the ACTIVE manifest's exact bytes. Promotion checks this same digest.
    stage = {"run_id": request["run"], "generation_manifest_sha256": request["active_sha256"], "sqlite": storage}
    run = str(uuid4())
    inventory = frontier.capture_compiler_library_inputs(frontier.CODE_MAPS_DIR, run)
    if inventory.get("status") != "captured":
        return
    commit = {"state": "complete", "snapshot_id": parent.snapshot_id, "atlas_sha256": parent.atlas_sha256}
    context = frontier.hold_semantic_input_context(atlas_commit=commit, collector_run_id=run, projects=[project],
        compiler_inputs=inventory, file_generation=(stage, writer),
        policy_inputs={"lineage": frontier.load_json_object_strict(frontier.CONFIG_DIR / "analysis_snapshot_lineage_contract.json"),
                       "algorithms": snapshot_hash_algorithms()})
    config = channel / "compiler-config.json"
    save_unmanaged_json_atomic(config, {"workspace_root": str(target), "variations": {project: relative_root}})
    payload = frontier._run_ts_collector(run, config, channel / "compiler-result.json", projects=[project], semantic=True)
    if payload.get("collector_status") != "OK":
        return
    rows = payload.get("projects", {}).get(project, {}).get("diagnostics")
    if not isinstance(rows, list):
        return
    index = next((i for i, row in enumerate(rows) if isinstance(row, dict) and row.get("file") == key), None)
    if index is None:
        return
    selected = read_generation_file_text_identity(generation, stage, target, project, key, producer_handoff=writer,
        compiler_payload=payload, compiler_context=context, diagnostic_index=index)
    location = selected.get("diagnostic_location", {})
    if location.get("status") != "RECORDED_DIAGNOSTIC_LOCATION":
        return
    result = {"version": 1, "run": request["run"], "active_sha256": request["active_sha256"],
              "project": project, "file": key, "atlas_sha256": parent.atlas_sha256,
              "snapshot_id": parent.snapshot_id, "store_sha256": selected["primary_store_scope_sha256"],
              "collector_run_sha256": selected["compiler_relation"]["collector_run_sha256"],
              "text_sha256": selected["source_text_identity"]["sha256"], "location": location}
    tag = hmac.digest(bytes.fromhex(request["channel_key"]), _receipt_wire(result), "sha256").hex()
    save_unmanaged_json_atomic(channel / "result.json", {"receipt": result, "tag": tag})


def valid_recorded_diagnostic(value):
    digests = {"active_sha256", "atlas_sha256", "snapshot_id", "store_sha256", "collector_run_sha256", "text_sha256"}
    if (not isinstance(value, dict) or set(value) != digests | {"version", "run", "project", "file", "location"}
            or type(value["version"]) is not int or value["version"] != 1
            or any(not isinstance(value[k], str) or not re.fullmatch("[0-9a-f]{64}", value[k]) for k in digests)):
        return False
    if not all(isinstance(value[k], str) for k in ("run", "project", "file")):
        return False
    try:
        split_file_ref(value["project"] + "::" + value["file"])
    except ValueError:
        return False
    loc = value["location"]
    return (isinstance(loc, dict) and set(loc) == {"status", "code", "line", "column_utf16", "start_utf16", "diagnostic_index"}
            and loc["status"] == "RECORDED_DIAGNOSTIC_LOCATION" and isinstance(loc["code"], str)
            and re.fullmatch(r"TS(?:0|[1-9][0-9]{0,15})", loc["code"]) is not None
            and all(type(loc[k]) is int and loc[k] >= 0 for k in ("start_utf16", "diagnostic_index"))
            and all(type(loc[k]) is int and 1 <= loc[k] <= loc["start_utf16"] + 1 for k in ("line", "column_utf16")))


def completed_diagnostic(channel, request):
    # Only the private response directory created by this invocation is consulted, never a target-supplied path.
    try:
        envelope, _ = _small_object(channel / "result.json")
    except (OSError, ValueError):
        return None
    result = envelope.get("receipt")
    if (not valid_recorded_diagnostic(result) or not isinstance(envelope.get("tag"), str)
            or not re.fullmatch("[0-9a-f]{64}", envelope["tag"])
            or any(result[k] != request[k] for k in ("run", "project", "file", "active_sha256"))):
        return None
    wire = _receipt_wire(result)
    expected = hmac.digest(bytes.fromhex(request["channel_key"]), wire, "sha256").hex()
    return _CompletedDiagnostic(wire) if hmac.compare_digest(envelope["tag"], expected) else None


def inspected_diagnostic(generation, pointer, target, project, key):
    from tools.core.atlas_io import read_generation_file_text_identity
    from tools.core.runtime_project_scope import project_runtime_atlas

    receipt = pointer.get(FIELD)
    if not valid_recorded_diagnostic(receipt):
        return {"status": "UNAVAILABLE", "reason": "generation_diagnostic_not_recorded"}
    if (receipt["run"] != pointer["run_id"] or (project, key) != (receipt["project"], receipt["file"])
            or project not in project_runtime_atlas({project: {}})[0]):
        return {"status": "UNAVAILABLE", "reason": "diagnostic_selection_mismatch"}
    selected = read_generation_file_text_identity(generation, pointer, target, project, key)
    if selected.get("status") != "OBSERVED":
        return {"status": "UNAVAILABLE", "reason": selected.get("reason", "selected_file_unavailable")}
    if (selected["primary_identity"] != "sqlite:" + receipt["atlas_sha256"]
            or selected["source_text_identity"]["sha256"] != receipt["text_sha256"]
            or selected["primary_store_scope_sha256"] != receipt["store_sha256"]):
        return {"status": "UNAVAILABLE", "reason": "diagnostic_snapshot_mismatch"}
    return {**receipt["location"], "project": project, "file": key, "scope": "recorded_analysis_text"}
