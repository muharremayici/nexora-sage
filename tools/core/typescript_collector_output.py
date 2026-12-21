"""Optional native syntax-output transaction; no generic stdio/storage bound."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path

from tools.core.json_syntax import loads_json_strict
from tools.core.unmanaged_atomic_io import native_filesystem_path

SCOPE = "checked_syntax_diagnostic_output"
FIELDS = {
    "max_message_utf8_bytes": "outputMaxMessageBytes",
    "max_message_chain_nodes": "outputMaxChainNodes",
    "max_artifact_utf8_bytes": "outputMaxArtifactBytes",
    "max_json_depth": "outputMaxJsonDepth",
    "json_chunk_bytes": "outputChunkBytes",
}
MAX_SAFE = 2**53 - 1
ERRORS = {
    "OUTPUT_UNICODE", "OUTPUT_JSON_DOMAIN", "OUTPUT_MESSAGE_RESERVATION",
    "OUTPUT_WRITE", "OUTPUT_ARTIFACT_LIMIT", "OUTPUT_IO", "OUTPUT_MESSAGE_SHAPE",
    "OUTPUT_MESSAGE_LIMIT", "OUTPUT_MESSAGE_NODES",
}


def _need(value):
    if not value:
        raise ValueError("syntax_output_invalid")


def _number(value):
    return type(value) is int and 0 <= value <= MAX_SAFE


def _sha(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def output_request(budget, *, run_id, policy, policy_sha256, semantic):
    _need(not semantic and type(run_id) is str and 0 < len(run_id) <= 64
          and all(c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in run_id))
    _need(type(policy) is dict and policy.get("version") == "v1" and policy.get("scope") == SCOPE
          and policy.get("activation") == "explicit_internal_request_only"
          and policy.get("qualification") == "native_artifact_only_not_process_memory")
    _need(type(budget) is dict and set(budget) == set(FIELDS) and _sha(policy_sha256)
          and all(_number(v) and v > 0 for v in budget.values()))
    return {"version": "v1", "scope": SCOPE, "collector_run_id": run_id,
            "policy_sha256": policy_sha256, **budget}


def output_arguments(request):
    args = ["--outputPolicySha256", request["policy_sha256"]]
    for field, argument in FIELDS.items():
        args.extend(["--" + argument, str(request[field])])
    return args


def output_unavailable(reason):
    return {"status": "OUTPUT_UNAVAILABLE", "collector_status": "OUTPUT_UNAVAILABLE",
            "output_status": "UNAVAILABLE", "diagnostic_count_knownness": "unavailable",
            "reason": reason, "summary": {"total_diagnostics": None, "projects_with_errors": None},
            "projects": {}}


def counts_unavailable(payload):
    return (payload.get("output_status") == "UNAVAILABLE"
            and payload.get("diagnostic_count_knownness") == "unavailable"
            and payload.get("collector_status") == "OUTPUT_UNAVAILABLE")


def projected_counts(payload, *, readiness=False):
    if not counts_unavailable(payload):
        return {}
    if readiness:
        return {"typescript_diagnostics_total": None, "typescript_diagnostics_knownness": "unavailable",
                "typescript_output_status": "UNAVAILABLE"}
    return {"ts_diagnostics_total": None, "ts_diagnostics_projects_with_errors": None,
            "ts_diagnostics_knownness": "unavailable", "ts_output_status": "UNAVAILABLE"}


def display_count(value):
    return "unavailable" if value is None else value


def read_output(path: Path, result, request, request_sha256):
    """Select no file after failure. One bounded read, hash and strict parse on success."""
    _need(_sha(request_sha256))
    observed_terminal = None
    try:
        # Fixed terminal shape, two finite enums, safe-integer width and two SHA-256 fields.
        largest = {"kind": "syntax_diagnostic_output", "version": "v1", "status": "COMPLETE",
                   "request_sha256": "f"*64, "bytes": MAX_SAFE, "sha256": "f"*64,
                   "error": max(ERRORS, key=len)}
        ceiling = len(json.dumps(largest, separators=(",", ":"))) + 1
        _need(type(result.stdout) is str and len(result.stdout) <= ceiling)
        terminal = loads_json_strict(result.stdout)
        _need(type(terminal) is dict and set(terminal) == set(largest)
              and terminal["kind"] == largest["kind"] and terminal["version"] == "v1"
              and terminal["request_sha256"] == request_sha256
              and _number(terminal["bytes"]) and _sha(terminal["sha256"]))
        observed_terminal = terminal
        if terminal["status"] == "FAILED":
            _need(result.returncode != 0 and terminal["error"] in ERRORS
                  and terminal["bytes"] <= request["max_artifact_utf8_bytes"])
            outcome = output_unavailable(terminal["error"])
            outcome["native_output_failure"] = {"authority": "terminal_observation_not_artifact_admission", "terminal": terminal}
            return outcome
        _need(terminal["status"] == "COMPLETE" and result.returncode == 0 and terminal["error"] is None
              and 0 < terminal["bytes"] <= request["max_artifact_utf8_bytes"])
        extent = terminal["bytes"]
        raw = bytearray()
        with Path(native_filesystem_path(path)).open("rb") as stream:
            # One sentinel is a probe, outside the accepted artifact-byte extent.
            while len(raw) <= extent:
                part = stream.read(min(request["json_chunk_bytes"], extent + 1 - len(raw)))
                if not part:
                    break
                raw.extend(part)
        _need(len(raw) == extent and hashlib.sha256(raw).hexdigest() == terminal["sha256"]
              and raw.endswith(b"\n"))
        text = raw.decode("utf-8", errors="strict")
        # Enforce nesting before the allocating strict parser; strings do not add depth.
        depth, quoted, escaped = 0, False, False
        for char in text:
            if quoted:
                if escaped: escaped = False
                elif char == "\\": escaped = True
                elif char == '"': quoted = False
            elif char == '"': quoted = True
            elif char in "[{":
                depth += 1
                _need(depth <= request["max_json_depth"])
            elif char in "]}": depth -= 1
        payload = loads_json_strict(text)
        _need(type(payload) is dict and payload["meta"]["collector_run_id"] == request["collector_run_id"]
              and payload["meta"]["syntax_diagnostic_output_budget"] == request
              and type(payload["projects"]) is dict)
        stack = [payload]
        while stack:
            value = stack.pop()
            if isinstance(value, str): value.encode("utf-8", errors="strict")
            elif type(value) is float: _need(math.isfinite(value))
            elif type(value) is dict:
                for key, child in value.items():
                    key.encode("utf-8", errors="strict")
                    stack.append(child)
            elif type(value) is list: stack.extend(value)
        for project in payload["projects"].values():
            _need(type(project) is dict and type(project["diagnostics"]) is list)
            for diagnostic in project["diagnostics"]:
                _need(type(diagnostic) is dict and type(diagnostic["message"]) is str
                      and len(diagnostic["message"].encode("utf-8")) <= request["max_message_utf8_bytes"])
        _need(all(_number(payload["summary"][key]) for key in ["total_diagnostics", "projects_with_errors"]))
        for key in ["native_output_observation", "native_output_failure", "output_status", "diagnostic_count_knownness"]:
            payload.pop(key, None)
        payload["native_output_observation"] = {
            "authority": "invoking_owner_native_wire_not_managed_artifact",
            "request_sha256": request_sha256, "bytes": extent, "sha256": terminal["sha256"],
            "sentinel_probe_maximum": 1,
        }
        return payload
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError, OverflowError):
        outcome = output_unavailable("OUTPUT_OBSERVATION_INVALID")
        if observed_terminal is not None:
            outcome["native_output_failure"] = {"authority": "unverified_terminal_not_artifact_admission", "terminal": observed_terminal}
        return outcome
