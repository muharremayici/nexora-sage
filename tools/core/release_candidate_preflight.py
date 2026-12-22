"""Early consumer preparation, separate from canonical proof/reuse authority."""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import math
import uuid

from tools.core.distribution_test_execution import digest, execution_contract
from tools.core.distribution_test_selection import (
    development_source_check_contract, preflight_relative_path,
    reviewed_consumer_coverage, test_function_catalogue,
)
from tools.core.source_maintainability import require_managed_large_sources
from tools.core.source_state_identity import source_state_identity
from tools.core.subprocess_telemetry import run_observed_subprocess
from tools.core.unmanaged_atomic_io import native_filesystem_path


ROOT = Path(__file__).resolve().parents[2]
AUTHORITY = "preparation_only_no_test_step_reuse_or_publication"

FAMILY_BUDGET_PROFILE = "canonical_family_workload"
FAMILY_COST_INPUT_PATH = "output/.operational/release_family_budget/active_inputs.json"


def preflight_temp_prefix(payload: dict, tests: list[str], file_prefix: str) -> str:
    """Match the deepest selected shard's per-file basetemp without touching a proof path."""
    from tools.core.distribution_test_selection import _partition_contract, _test_token
    from tools.core.release_proof_steps import load_release_proof_steps, materialize_step_command

    _, owners, _ = _partition_contract(payload)
    selected = {owners.get(_test_token(t.split("::", 1)[0])) for t in tests}
    parents = {}
    for step in load_release_proof_steps():
        if step.get("timeout_profile") != FAMILY_BUDGET_PROFILE:
            continue
        command = materialize_step_command(step)
        if any(command.count(flag) != 1 or command.index(flag) + 1 >= len(command)
               for flag in ("--shard", "--basetemp-root")):
            raise ValueError("preflight_family_temp_command")
        family = command[command.index("--shard") + 1]
        base = Path(command[command.index("--basetemp-root") + 1])
        if family in parents or not base.is_absolute() or "$" in str(base):
            raise ValueError("preflight_family_temp_identity")
        parents[family] = (base / family).resolve()
    if not selected or not selected <= parents.keys():
        raise ValueError("preflight_family_temp_missing")
    # Both launches append the same tempfile suffix. On Windows include UTF-16
    # surrogate pairs in the path length. Do not copy a proof invocation ID.
    def width(path):
        return len(str(path).encode("utf-16-le")) // 2

    delta = max(width(parents[f]) for f in selected) - width(Path(tempfile.gettempdir()).resolve())
    return file_prefix + "x" * max(0, delta)


def independent_fixture_consumers(contract: dict) -> dict[str, dict]:
    """Reuse named development selections only for reviewed, disconnected files."""
    files = contract["development_fixture_probes"]["files"]
    candidates = {}
    for row in contract["early_checks"]:
        if row.get("scope") != "development_only" or len(row["test_paths"]) != 1:
            continue
        path = row["test_paths"][0]
        if path not in files:
            continue
        if path in candidates or files[path] != {"imports": [], "probes": []}:
            raise ValueError("ambiguous_independent_fixture_owner")
        candidates[path] = row
    if any(path in item.get("imports", []) for path in candidates for item in files.values()
           if isinstance(item, dict) and isinstance(item.get("imports"), list)):
        raise ValueError("independent_fixture_has_dependents")
    return candidates


def bind_independent_diagnostics(selection: dict, payload: dict, *, root: Path) -> dict:
    """Isolate an exact union of disconnected development checks, before launch."""
    from tools.core.distribution_test_selection import development_fixture_plan

    contract = execution_contract(payload)
    if (selection.get("fixture_probes") or selection.get("unmapped_paths")
            or not selection["selected_tests"] or "development_fixture_probes" not in contract):
        return selection
    approved = independent_fixture_consumers(contract)
    paths = {node.partition("::")[0] for node in selection["selected_tests"]}
    if not paths <= approved.keys():
        return selection
    nodes = {path: approved[path]["development_test_nodes"] for path in paths}
    if sorted(node for group in nodes.values() for node in group) != selection["selected_tests"]:
        return selection
    cache = {}
    probes = development_fixture_plan(paths, payload, root=root, cache=cache)
    for row in probes:
        path = row["path"]
        captured = cache[path]
        if (path not in paths or row["inputs"] or captured["test_imports"]
                or not set(nodes[path]) <= {path + "::" + name for name in captured["tests"]}):
            raise ValueError("independent_fixture_consumer_drift")
        row["tests"] = list(nodes[path])
        row["unselected_functions"] = len(captured["tests"]) - len(nodes[path])
    return dict(selection, fixture_probes=probes)


def collect_fixture_diagnostics(*, root, selection, payload, identity, run_pytest, verbose):
    """Run only the reviewed disposable fixture slice after the source gate.

    Never cross a process/identity/budget failure. Keep the failed diagnostic
    red even when an independent sibling succeeds. No canonical receipts.
    """
    contract = execution_contract(payload)
    policy = contract["candidate_preflight"]
    files = contract["development_fixture_probes"]["files"]
    plan = selection["fixture_probes"]
    if (selection.get("unmapped_paths") or not plan or not identity.get("source")
            or contract["development_fixture_probes"]["isolation"] != "owned_pytest_process_per_file_v1"
            or sorted(t for row in plan for t in row["tests"]) != selection["selected_tests"]):
        raise ValueError("fixture_diagnostic_selection_or_isolation")
    independent = independent_fixture_consumers(contract)
    selected = {row["path"] for row in plan}
    seen = set()
    for row in plan:
        path = row["path"]
        if (path not in files or path in seen or not set(row["inputs"]) <= seen
                or set(row["inputs"]) != selected.intersection(files[path]["imports"])
                or not row["tests"] or row["tests"] not in (
                    [path], [path + "::" + name for name in files[path]["probes"]],
                    independent.get(path, {}).get("development_test_nodes"))):
            raise ValueError("fixture_diagnostic_invalid_order_or_selection")
        seen.add(path)

    deadline = time.monotonic() + policy["test_timeout_seconds"]
    left = policy["output_limit_bytes"]
    blocked, results, groups = set(), [], {}
    stop = None
    for row in plan:
        path = row["path"]
        item = {"path": path, "unselected_functions": row["unselected_functions"]}
        results.append(item)
        if stop:
            item.update(status="NOT_RUN", reason=stop)
            continue
        if blocked.intersection(row["inputs"]):
            item.update(status="BLOCKED", inputs=sorted(blocked.intersection(row["inputs"])))
            blocked.add(path)
            continue
        for source in plan:
            target = root / source["path"]
            if (target.is_symlink() or not target.resolve().is_relative_to(root.resolve())
                    or not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != source["source_sha256"]):
                stop = "fixture_source_changed"
                break
        remaining = deadline - time.monotonic()
        if remaining <= 0 or left <= 0:
            stop = "fixture_shared_budget"
        if stop:
            item.update(status="NOT_RUN", reason=stop)
            continue
        observation = {}
        code = run_pytest(row["tests"], target_fixture=None, collect_only=False, verbose=verbose,
                          basetemp=None, diagnostic=True, identity=identity, observation=observation,
                          development_limits={"timeout_seconds": remaining, "output_limit_bytes": left})
        process = observation.get("process") or {}
        terminal = observation.get("terminal") or {}
        counts = terminal.get("phase_counts") or {}
        failures = observation.get("failures") or []
        size = process.get("output_bytes")
        count = (observation.get("collection") or {}).get("count", 0)
        item.update(status="INCOMPLETE", exit_code=code, collected=count,
                    journal_sha256=observation.get("journal_sha256"), output_bytes=size)
        if (code not in (0, 1) or process.get("returncode") != code or terminal.get("exitstatus") != code
                or process.get("process_capture_complete") is not True or process.get("timed_out") is not False
                or process.get("output_limit_exceeded") is not False or type(size) is not int
                or not 0 <= size <= left or time.monotonic() >= deadline
                or observation.get("status") != "FINISHED" or not observation.get("journal_sha256")
                or terminal.get("omitted_failure_events") != 0 or not count):
            stop = "fixture_incomplete_process_or_budget"
            continue
        left -= size
        if code == 0:
            if failures or counts != {s + ":passed": count for s in ("setup", "call", "teardown")}:
                stop = "fixture_incomplete_cases"
            else:
                item["status"] = "PASSED"
            continue
        if not failures or any(f["test_path"] != path or f["stage"] not in ("call", "setup") for f in failures):
            stop = "fixture_unconfirmed_failure_or_cleanup"
            continue
        item["status"] = "FAILED"
        if any(f["stage"] == "setup" for f in failures):
            blocked.add(path)
        for failure in failures:
            site = failure.get("error_site")
            key = digest([failure["stage"], site if site and site["site_sha256"] else failure["nodeid_sha256"]])
            group = groups.setdefault(key, {"stage": failure["stage"], "site": site,
                                            "first_node_sha256": failure["nodeid_sha256"], "count": 0})
            group["count"] += 1
    if source_state_identity(root) != identity["source"]:
        stop = "fixture_source_changed"
    return {"status": "INCOMPLETE" if stop else "FAILED" if groups else "PASSED",
            "stop": stop, "files": results, "failure_groups": list(groups.values()),
            "canonical_step_completed": False, "publication_authority": False}


def canonical_family_budget_inventory(root: Path, steps: list[dict]) -> dict:
    """Use the test owner's exact inventory and scoped-unit partition, without pytest."""
    from tools.core.json_io import load_json_object_strict
    from tools.core.distribution_test_selection import _resolve_test_partitions_from_payload
    from tools.core.distribution_test_family_units import plan_families

    payload = load_json_object_strict(root / "config/distribution_test_profiles.json",
                                    label="Distribution test inventory")
    partitions, _, _ = _resolve_test_partitions_from_payload(payload, "canonical_all", root=root)
    plans = plan_families(root, payload, "canonical_all", partitions)
    selected = {}
    for step in steps:
        if step.get("timeout_profile") != FAMILY_BUDGET_PROFILE:
            continue
        command = step.get("command", [])
        if (not isinstance(command, list) or command.count("--shard") != 1
                or not any(str(token).replace("\\", "/").endswith("/tools/run_distribution_tests.py")
                           for token in command)
                or command.index("--shard") + 1 >= len(command)
                or command.count("--profile") != 1
                or command.index("--profile") + 1 >= len(command)
                or command[command.index("--profile") + 1] != "canonical_all"):
            raise ValueError("family_budget_requires_canonical_shard_command")
        family = command[command.index("--shard") + 1]
        if family not in plans or family in {row["family"] for row in selected.values()}:
            raise ValueError("family_budget_inventory_missing_or_duplicate")
        plan = plans[family]
        selected[step["id"]] = {"family": family,
            "units": ["unit:" + unit for unit in plan["units"]]
                     + ["file:" + path for path in plan["remaining"]],
            "timeout_floor": step["timeout_seconds"]}
    return selected


def family_budget_plans_from_observations(inventory: dict, observations: dict, policy: dict) -> dict:
    """Compose estimates. Missing roles remain unknown, including scoped units."""
    from tools.core.operational_limits import plan_canonical_family_execution_budget

    rows = {}
    for step_id, selected in inventory.items():
        family = selected["family"]
        costs = observations.get(family, {})
        local_policy = {**policy, "minimum_seconds": max(policy["minimum_seconds"],
                                                        selected["timeout_floor"])}
        plan = plan_canonical_family_execution_budget(selected["units"],
            unit_costs=costs.get("units", {}), fixed_costs=costs.get("fixed_costs", {}),
            policy=local_policy)
        rows[step_id] = {**plan, "family": family, "timeout_floor": selected["timeout_floor"],
                        "inventory_sha256": digest(selected)}
    return rows


def family_budget_readiness_observation(*, root: Path, steps: list[dict], source: dict,
                                       inventory_steps: list[dict] | None = None) -> dict:
    """Early source-bound planning gate; never a test result or reuse admission.

    Read only the explicit cost input and its bounded evidence references. Do not
    scan historical reports, generate tests, or infer missing timing as zero.
    """
    from tools.core.json_io import load_json_object_strict

    policy_path = root / "config/pipeline_execution_policy.json"
    policy = load_json_object_strict(policy_path, label="Pipeline execution policy")
    profile = policy["release_proof_timeout_profiles"][FAMILY_BUDGET_PROFILE]
    inventory = canonical_family_budget_inventory(root, steps if inventory_steps is None else inventory_steps)
    requested = {step["id"] for step in steps if step.get("timeout_profile") == FAMILY_BUDGET_PROFILE}
    if not requested.issubset(inventory):
        raise ValueError("family_budget_requested_step_outside_inventory")
    result = {"status": "INCOMPLETE_COST_EVIDENCE", "authority":
              "planning_only_no_test_reuse_or_publication", "publication_authority": False,
              "source_fingerprint": source.get("fingerprint"), "plans": {}}
    path = root / FAMILY_COST_INPUT_PATH
    if not Path(native_filesystem_path(path)).is_file():
        return {**result, "reasons": ["family_cost_inputs_missing"]}
    if Path(native_filesystem_path(path)).stat().st_size > profile["maximum_input_bytes"]:
        return {**result, "reasons": ["family_cost_inputs_oversized"]}
    inputs = load_json_object_strict(path, label="Family cost planning observations")
    if (inputs.get("schema") != "nexora_release_family_cost_inputs_v1"
            or inputs.get("authority") != result["authority"]
            or inputs.get("source_fingerprint") != result["source_fingerprint"]
            or inputs.get("inventory_sha256") != digest(inventory)
            or inputs.get("policy_sha256") != digest(profile)):
        return {**result, "reasons": ["family_cost_context_mismatch"]}
    observations = inputs.get("families")
    refs = inputs.get("evidence")
    if (not isinstance(observations, dict) or not isinstance(refs, list) or not refs
            or len(refs) > profile["maximum_evidence_files"]):
        return {**result, "reasons": ["family_cost_evidence_missing_or_oversized"]}
    expected_families = {row["family"] for row in inventory.values()}
    if set(observations) != expected_families:
        return {**result, "reasons": ["family_cost_inventory_mismatch"]}
    for selected in inventory.values():
        costs = observations[selected["family"]]
        if (not isinstance(costs, dict) or set(costs) != {"units", "fixed_costs"}
                or not isinstance(costs["units"], dict) or not isinstance(costs["fixed_costs"], dict)
                or set(costs["units"]) - set(selected["units"])
                or set(costs["fixed_costs"]) - set(profile["fixed_cost_roles"])):
            return {**result, "reasons": ["family_cost_inventory_mismatch"]}
        for row in [*costs["units"].values(), *costs["fixed_costs"].values()]:
            if (not isinstance(row, dict) or not isinstance(row.get("basis"), str)
                    or not row["basis"].strip()):
                return {**result, "reasons": ["family_cost_basis_missing"]}
    seen = set()
    total = 0
    for ref in refs:
        if not isinstance(ref, dict):
            return {**result, "reasons": ["invalid_family_cost_reference"]}
        relative = preflight_relative_path(ref.get("path"))
        if (relative in seen or not relative.startswith(("output/reports/", "output/.operational/"))
                or relative == FAMILY_COST_INPUT_PATH):
            return {**result, "reasons": ["invalid_family_cost_reference"]}
        seen.add(relative)
        target = root / relative
        if not target.resolve().is_relative_to(root.resolve()):
            return {**result, "reasons": ["foreign_family_cost_reference"]}
        target = Path(native_filesystem_path(target))
        if not target.is_file():
            return {**result, "reasons": ["family_cost_evidence_missing"]}
        size = target.stat().st_size
        total += size
        if size > profile["maximum_input_bytes"] or total > profile["maximum_evidence_bytes"]:
            return {**result, "reasons": ["family_cost_evidence_oversized"]}
        if hashlib.sha256(target.read_bytes()).hexdigest() != ref.get("sha256"):
            return {**result, "reasons": ["family_cost_evidence_changed"]}
    plans = family_budget_plans_from_observations(inventory, observations, profile)
    if inventory_steps is not None:
        plans = {step_id: row for step_id, row in plans.items() if step_id in requested}
    ready = bool(plans) and all(row["status"] == "BUDGET_PLAN_READY" for row in plans.values())
    return {**result, "status": "BUDGET_PLAN_READY" if ready else "INCOMPLETE_COST_EVIDENCE",
            "plans": plans, "inputs_sha256": digest(inputs), "policy_sha256": digest(profile),
            "evidence_files": len(seen), "evidence_bytes": total,
            "reasons": [] if ready else ["family_cost_roles_missing_or_exceed_policy"],
            "estimate_is_not_runtime_guarantee": True}


class SourceQueueRefusal(ValueError):
    """A recorded queue cannot safely start another source command."""


def write_preparation_receipt(path: Path, receipt: dict) -> Path:
    """Create the receipt once. Only filesystem operations use the native path."""
    native = Path(native_filesystem_path(path))
    with native.open("x", encoding="utf-8") as out:
        json.dump(receipt, out, ensure_ascii=False, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    return native


class SourceReadinessQueue:
    """Single-writer, append-only local preparation; never canonical proof reuse."""

    def __init__(self, root: Path, queue_id: str | None = None, *, review: bool = False):
        self.root = root.resolve()
        if type(review) is not bool:
            raise SourceQueueRefusal("INVALID_QUEUE_MODE")
        self.review = review
        prefix = "review-readiness-" if review else "source-readiness-"
        self.resuming = queue_id is not None
        self.id = queue_id if queue_id is not None else prefix + uuid.uuid4().hex
        if not isinstance(self.id, str) or not re.fullmatch(re.escape(prefix) + r"[a-f0-9]{32}", self.id):
            raise SourceQueueRefusal("INVALID_QUEUE_ID")
        self.base = self.root / "output/reports/candidate-preflights"
        self.directory = self.base / self.id
        self.events: list[dict] = []
        self.results: list[dict] = []
        self.spent = 0.0
        self.attempt = 0
        self.pending_step = None

    def __enter__(self):
        from tools.core.advisory_file_lock import AdvisoryFileLock

        if self.base.resolve() != self.base or not self.base.resolve().is_relative_to(self.root):
            raise SourceQueueRefusal("UNSAFE_QUEUE_STORAGE")
        lock_path = self.base / ".source-readiness.lock"
        if lock_path.is_symlink() or not lock_path.resolve().is_relative_to(self.root):
            raise SourceQueueRefusal("UNSAFE_QUEUE_LOCK")
        self.lock = AdvisoryFileLock(Path(native_filesystem_path(lock_path)))
        if not self.lock.acquire():
            raise SourceQueueRefusal("QUEUE_BUSY")
        try:
            directory = Path(native_filesystem_path(self.directory))
            if directory.is_symlink() or self.directory.resolve() != self.directory:
                raise SourceQueueRefusal("UNSAFE_QUEUE_PATH")
            if self.resuming:
                if not directory.is_dir():
                    raise SourceQueueRefusal("QUEUE_NOT_FOUND")
            else:
                directory.mkdir(exist_ok=False)
            return self
        except BaseException:
            self.lock.release()
            raise

    def __exit__(self, *exc):
        self.lock.release()

    def _file(self, name: str) -> Path:
        if Path(name).name != name or name in {".", ".."}:
            raise SourceQueueRefusal("UNSAFE_QUEUE_FILE")
        path = self.directory / name
        if Path(native_filesystem_path(path)).is_symlink() or not path.resolve().is_relative_to(self.directory.resolve()):
            raise SourceQueueRefusal("UNSAFE_QUEUE_FILE")
        return path

    def _io_file(self, name: str) -> Path:
        return Path(native_filesystem_path(self._file(name)))

    def _append(self, event: str, **values) -> None:
        row = {"seq": len(self.events), "previous_sha256": self.events[-1]["sha256"] if self.events else None,
               "event": event, **values}
        row["sha256"] = digest(row)
        encoded = (json.dumps(row, sort_keys=True) + "\n").encode("utf-8")
        path = self._io_file("source-queue.jsonl")
        size = path.stat().st_size if path.exists() else 0
        if size + len(encoded) > self.limit:
            raise SourceQueueRefusal("QUEUE_JOURNAL_BUDGET")
        with path.open("ab") as out:
            out.write(encoded); out.flush(); os.fsync(out.fileno())
        self.events.append(row)

    def _verify_file(self, reference: dict) -> None:
        path = self._io_file(reference["name"])
        with path.open("rb") as stream:
            content = stream.read(self.limit + 1)
        if len(content) > self.limit or hashlib.sha256(content).hexdigest() != reference["sha256"]:
            raise SourceQueueRefusal("QUEUE_EVIDENCE_CHANGED")

    def _snapshot(self, step: dict, role: str) -> dict | None:
        from tools.core.json_io import load_raw_artifact_primary_with_identity

        primary = load_raw_artifact_primary_with_identity(Path(step["raw_artifact"]))
        if primary is None:
            return None
        payload, identity = primary
        name = f"{self.attempt}-{len(self.results)}-{role}.json"
        content = (json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        if len(content) > self.limit:
            raise SourceQueueRefusal("QUEUE_SNAPSHOT_BUDGET")
        with self._io_file(name).open("xb") as out:
            out.write(content); out.flush(); os.fsync(out.fileno())
        return {"name": name, "sha256": hashlib.sha256(content).hexdigest(), "primary_identity": identity}

    def bind(self, plan: dict, identity: dict) -> None:
        from tools.core.json_syntax import loads_json_strict
        from tools.core.json_io import load_raw_artifact_primary_with_identity

        if (plan.get("mode") == "review_readiness") != self.review:
            raise SourceQueueRefusal("QUEUE_PLAN_MODE_MISMATCH")
        self.limit = plan["policy"]["output_limit_bytes"]
        self.steps = plan["source_validators"]
        frame = {"identity": identity, "plan_sha256": digest(plan)}
        if not self.resuming:
            self._append("queue_created", schema=plan["policy"]["source_queue"]["schema"], frame=frame)
        else:
            try:
                with self._io_file("source-queue.jsonl").open("rb") as stream:
                    content = stream.read(self.limit + 1)
                if len(content) > self.limit or not content.endswith(b"\n"):
                    raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                for line in content.splitlines():
                    row = loads_json_strict(line.decode("utf-8"))
                    if not isinstance(row, dict):
                        raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                    body = {k: v for k, v in row.items() if k != "sha256"}
                    if (row["seq"] != len(self.events) or row["sha256"] != digest(body)
                            or row["previous_sha256"] != (self.events[-1]["sha256"] if self.events else None)):
                        raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                    self.events.append(row)
                if not self.events or self.events[0].get("event") != "queue_created":
                    raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                if self.events[0].get("schema") != plan["policy"]["source_queue"]["schema"]:
                    raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                if self.events[0].get("frame") != frame:
                    raise SourceQueueRefusal("STALE_CONTEXT")
                if identity.get("native_environment_complete") is not True:
                    raise SourceQueueRefusal("INCOMPLETE_ENVIRONMENT")
                active = False
                last_state = None
                for row in self.events[1:]:
                    kind = row["event"]
                    if kind == "attempt_started" and not active:
                        if row["attempt"] != self.attempt + 1:
                            raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                        active = True; self.attempt += 1
                    elif kind == "step_blocked" and active and self.pending_step is None:
                        # Only failed attempts may omit descendants. Never resume past a gap.
                        raise SourceQueueRefusal("FAILED_QUEUE_NO_RETRY")
                    elif kind == "step_started" and active and self.pending_step is None:
                        if row["id"] != self.steps[len(self.results)]["id"]:
                            raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                        if row.get("prior"): self._verify_file(row["prior"])
                        self.pending_step = row["id"]
                    elif kind == "step_finished" and active and row["result"]["id"] == self.pending_step:
                        if row.get("snapshot"): self._verify_file(row["snapshot"])
                        self.results.append(row["result"]); self.pending_step = None
                    elif kind == "attempt_finished" and active:
                        seconds = row["budget_spent_seconds"]
                        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds < 0:
                            raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                        self._verify_file(row["receipt"])
                        self.spent += seconds; active = False; last_state = row["state"]
                    else:
                        raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                if active or self.pending_step is not None:
                    raise SourceQueueRefusal("UNRESOLVED_ATTEMPT")
                if self.review and last_state == "WAITING":
                    raise SourceQueueRefusal("WAITING_NO_AUTOMATIC_REEXECUTION")
                if last_state not in {"PAUSED", "COMPLETE"}:
                    raise SourceQueueRefusal("FAILED_QUEUE_NO_RETRY")
                if (len(self.results) == len(self.steps)) != (last_state == "COMPLETE"):
                    raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID")
                for step, result in zip(self.steps, self.results):
                    primary = load_raw_artifact_primary_with_identity(Path(step["raw_artifact"]))
                    current_status = None
                    if primary is not None and isinstance(primary[0], dict):
                        summary = primary[0].get("summary")
                        current_status = primary[0].get("status", summary.get("status") if isinstance(summary, dict) else None)
                    if (result.get("status") != ("REVIEW_STEP_PASS" if self.review else "SOURCE_VALIDATOR_PASS") or result.get("process", {}).get("returncode") != 0
                            or primary is None or not isinstance(primary[0], dict)
                            or primary[1] != result.get("artifact_primary_identity")
                            or current_status != "PASS"):
                        raise SourceQueueRefusal("QUEUE_EVIDENCE_CHANGED")
                if last_state == "COMPLETE":
                    raise SourceQueueRefusal("ALREADY_RECORDED")
            except (OSError, KeyError, IndexError, TypeError, UnicodeError, ValueError) as exc:
                if isinstance(exc, SourceQueueRefusal): raise
                raise SourceQueueRefusal("QUEUE_JOURNAL_INVALID") from exc
        if self.spent >= plan["policy"]["timeout_seconds"]:
            raise SourceQueueRefusal("QUEUE_TIME_BUDGET")
        self.attempt += 1
        self.receipt_path = self._file("receipt.json" if self.attempt == 1 else f"receipt-{self.attempt}.json")
        self._append("attempt_started", attempt=self.attempt)

    def block_step(self, step: dict, dependencies: list[str]) -> None:
        self._append("step_blocked", id=step["id"], blocked_by=dependencies)

    def start_step(self, step: dict) -> str | None:
        prior = self._snapshot(step, "prior")
        self._append("step_started", id=step["id"], prior=prior)
        self.pending_step = step["id"]
        return prior["primary_identity"] if prior else None

    def finish_step(self, step: dict, result: dict) -> None:
        snapshot = self._snapshot(step, "result")
        if result.get("verified_refusal") and (
                snapshot is None or snapshot["primary_identity"] != result.get("artifact_primary_identity")):
            raise SourceQueueRefusal("QUEUE_RESULT_CONTRADICTION")
        if result.get("status") in {"SOURCE_VALIDATOR_PASS", "REVIEW_STEP_PASS"} and (
                result.get("process", {}).get("returncode") != 0 or snapshot is None
                or snapshot["primary_identity"] != result.get("artifact_primary_identity")):
            raise SourceQueueRefusal("QUEUE_RESULT_CONTRADICTION")
        if self.review and result.get("status") == "REVIEW_STEP_WAITING" and (
                snapshot is None or snapshot["primary_identity"] != result.get("artifact_primary_identity")):
            raise SourceQueueRefusal("QUEUE_RESULT_CONTRADICTION")
        self._append("step_finished", result=result, snapshot=snapshot)
        self.results.append(result); self.pending_step = None

    def finish(self, state: str, seconds: float) -> str:
        name = self.receipt_path.name
        checksum = hashlib.sha256(self._io_file(name).read_bytes()).hexdigest()
        self._append("attempt_finished", state=state, budget_spent_seconds=seconds,
                     receipt={"name": name, "sha256": checksum})
        return checksum


def _relative(value: object) -> str:
    return preflight_relative_path(value)


def _owned_source_validator(step: dict, root: Path) -> dict:
    command, artifact = step.get("command"), step.get("raw_artifact")
    if (not isinstance(command, list) or len(command) != 2 or command[0] != "${python}"
            or not isinstance(command[1], str)
            or not re.fullmatch(r"\$\{code_maps\}/tools/validate_[a-z0-9_]+\.py", command[1])
            or not isinstance(artifact, str)
            or not re.fullmatch(r"\$\{raw\}/[a-z0-9_]+_validation\.json", artifact)):
        raise ValueError("candidate_preflight_requires_owned_source_validator")
    source = root / command[1].removeprefix("${code_maps}/")
    if not source.is_file() or not source.resolve().is_relative_to(root.resolve()):
        raise ValueError("candidate_preflight_source_validator_unavailable")
    artifact_path = root / "output/.raw" / artifact.removeprefix("${raw}/")
    if not artifact_path.resolve().is_relative_to(root.resolve()):
        raise ValueError("candidate_preflight_source_artifact_outside_installation")
    return {"id": step["id"], "command": [sys.executable, str(source)],
            "depends_on": list(step.get("depends_on", [])),
            "raw_artifact": str(artifact_path), "step_contract_sha256": digest(step)}


def _selected_case_budget_observation(nodes: list[str], *, root: Path, cache: dict,
                                      maximum_cases: int) -> dict:
    """Check declared literal cases; native collection still owns actual scope."""
    selected = {}
    for node in nodes:
        path, name = node.split("::", 1)
        selected.setdefault(path, set()).add(name)
    lower_bound, unknown = 0, []
    for path, names in sorted(selected.items()):
        captured = test_function_catalogue(path, root=root, cache=cache)
        # Names remain catalogue-owned. This distinct parameter-metadata read
        # must describe those exact bytes; never import or execute test code.
        raw = (root / path).read_bytes()
        if hashlib.sha256(raw).hexdigest() != captured["source_sha256"]:
            raise ValueError("candidate_preflight_case_source_changed")
        tree = ast.parse(raw.decode("utf-8-sig"))
        bindings = [alias.name == "pytest" for item in tree.body
                    if isinstance(item, ast.Import) for alias in item.names
                    if (alias.asname or alias.name.split(".")[0]) == "pytest"]
        foreign_import = any(isinstance(item, ast.ImportFrom)
                             and any((a.asname or a.name) == "pytest" for a in item.names)
                             for item in tree.body)
        shadowed = any((isinstance(item, ast.Name) and item.id == "pytest"
                        and isinstance(item.ctx, (ast.Store, ast.Del)))
                       or (isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                           and item.name == "pytest") for item in ast.walk(tree))
        canonical_pytest = bindings == [True] and not foreign_import and not shadowed
        definitions = {item.name: item for item in tree.body
                       if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for name in sorted(names):
            count, uncertain = 1, False
            for decorator in definitions[name].decorator_list:
                target = decorator.func if isinstance(decorator, ast.Call) else decorator
                spelling = ast.unparse(target)
                if not canonical_pytest or not spelling.startswith("pytest.mark."):
                    uncertain = True
                elif spelling == "pytest.mark.parametrize":
                    values = (decorator.args[1] if isinstance(decorator, ast.Call)
                              and len(decorator.args) > 1 else next(
                                  (k.value for k in getattr(decorator, "keywords", [])
                                   if k.arg == "argvalues"), None))
                    if (not isinstance(values, (ast.List, ast.Tuple))
                            or any(isinstance(v, ast.Starred) for v in values.elts)):
                        uncertain = True
                    else:
                        # Pytest collects one skipped placeholder for an empty set.
                        count *= max(1, len(values.elts))
            if uncertain:
                unknown.append(path + "::" + name)
            else:
                lower_bound += count
    observation = {"status": "DECLARED_LITERAL_LOWER_BOUND_ONLY",
                   "selected_functions": len(nodes), "literal_case_lower_bound": lower_bound,
                   "maximum_cases": maximum_cases, "unknown_nodes": unknown,
                   "runtime_collection_required": True}
    if lower_bound > maximum_cases:
        raise ValueError("candidate_preflight_case_budget_too_small", {
            "reason": "declared_literal_cases_exceed_cap", "selected_functions": len(nodes),
            "literal_case_lower_bound": lower_bound, "maximum_cases": maximum_cases,
            "unknown_function_count": len(unknown)})
    return observation


def candidate_preflight_plan(payload: dict, *, root: Path = ROOT,
                             development_source_checks: list[str] | None = None) -> dict:
    if "public_projection" in payload:
        raise ValueError("candidate_preflight_requires_maintainer_source")
    contract = execution_contract(payload)
    require_managed_large_sources(root)
    policy = contract.get("candidate_preflight")
    if (not isinstance(policy, dict)
            or set(policy) != {"schema", "protocol", "applies_to", "authority", "always_execute", "timeout_seconds", "test_timeout_seconds", "output_limit_bytes", "maximum_test_nodes", "maximum_cases", "coverage", "source_validator_steps", "source_queue", "work_item_readiness"}
            or policy.get("schema") != "nexora_candidate_preflight_v1"
            or policy.get("protocol") != "owned_empty_pytest_config_no_filters_or_autoload_v1"
            or policy.get("applies_to") != "authoritative_frozen_candidate_full_aggregate"
            or policy.get("authority") != AUTHORITY or policy.get("always_execute") is not True
            or policy.get("coverage") != "reviewed_early_consumers_only"
            or type(policy.get("timeout_seconds")) is not int or not 1 <= policy["timeout_seconds"] <= 600
            or type(policy.get("test_timeout_seconds")) is not int or not 1 <= policy["test_timeout_seconds"] <= 600
            or type(policy.get("output_limit_bytes")) is not int or not 1024 <= policy["output_limit_bytes"] <= 16777216
            or type(policy.get("maximum_test_nodes")) is not int or not 1 <= policy["maximum_test_nodes"] <= 32
            or type(policy.get("maximum_cases")) is not int or not 1 <= policy["maximum_cases"] <= 128):
        raise ValueError("invalid_candidate_preflight_policy")
    if policy["source_queue"] != {"schema": "nexora_source_readiness_queue_v1",
                                  "resume": "exact_complete_context_successful_prefix",
                                  "failed_or_unresolved_attempt": "preserve_and_block_no_retry"}:
        raise ValueError("invalid_source_readiness_queue_policy")
    if policy["work_item_readiness"] != {
            "owner": "tools/core/work_item_readiness.py",
            "registry": "config/sage_work_item_registry.json",
            "phase": "pre_freeze_completion_metadata",
            "runtime_evidence": "required_later_by_canonical_proof"}:
        raise ValueError("invalid_candidate_work_item_readiness_policy")
    dependency_path = root / "config/release_validation_dependency_contract.json"
    dependency_bytes = dependency_path.read_bytes()
    dependency = json.loads(dependency_bytes)
    if (not isinstance(dependency, dict) or not isinstance(dependency.get("authorities"), dict)
            or dependency["authorities"].get("test_inventory") != "config/distribution_test_profiles.json"):
        raise ValueError("candidate_preflight_test_inventory_owner_mismatch")
    if dependency["authorities"].get("proof_steps") != "config/release_proof_steps_contract.json":
        raise ValueError("candidate_preflight_proof_steps_owner_mismatch")
    family_inputs = None
    issues = []
    if "family_runtime_input_capture" in dependency:
        from tools.core.release_test_runtime_inputs import startup_source_errors
        issues = startup_source_errors(root, dependency["family_runtime_input_capture"])
    elif "canonical_family_file_admission" in dependency:
        raise ValueError("candidate_preflight_runtime_policy_missing")
    if "canonical_family_file_admission" in dependency:
        from tools.core.distribution_test_selection import _partition_contract
        from tools.core.release_validation_source_recipe import family_preparation_observation
        order, _, _ = _partition_contract(payload)
        family_inputs = family_preparation_observation(dependency, root=root, family_order=order)
        if family_inputs["errors"]:
            raise ValueError("candidate_preflight_family_inputs", {
                "startup_sources": issues, "families": family_inputs["errors"]})
    if issues:
        raise ValueError("candidate_preflight_startup_sources", issues)
    step_bytes = (root / dependency["authorities"]["proof_steps"]).read_bytes()
    step_contract = json.loads(step_bytes)
    definitions = step_contract.get("steps") if isinstance(step_contract, dict) else None
    ids = policy.get("source_validator_steps")
    if (not isinstance(definitions, list) or not definitions
            or not isinstance(ids, list) or not ids
            or any(not isinstance(value, str) for value in ids) or len(ids) != len(set(ids))):
        raise ValueError("invalid_candidate_preflight_source_validators")
    if any(not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"] for row in definitions):
        raise ValueError("invalid_candidate_preflight_source_validator_definition")
    by_id = {row["id"]: row for row in definitions}
    if len(by_id) != len(definitions):
        raise ValueError("ambiguous_candidate_preflight_source_validator")
    source_validators, preceding = [], set()
    for ident in ids:
        step = by_id.get(ident)
        if (not isinstance(step, dict) or step.get("required") is not True
                or not isinstance(step.get("depends_on", []), list)
                or any(not isinstance(value, str) for value in step.get("depends_on", []))
                or not set(step.get("depends_on", [])) <= preceding):
            raise ValueError("candidate_preflight_source_dependency_missing_or_unordered")
        source_validators.append(_owned_source_validator(step, root))
        preceding.add(ident)
    development = None
    if development_source_checks is not None:
        checks = {row["id"]: row for row in development_source_check_contract(contract)}
        if (not isinstance(development_source_checks, list) or not development_source_checks
                or any(not isinstance(ident, str) or ident not in checks for ident in development_source_checks)
                or len(development_source_checks) != len(set(development_source_checks))):
            raise ValueError("invalid_development_source_check_selection")
        development = []
        for ident in sorted(development_source_checks):
            row = checks[ident]
            step = by_id.get(row["registered_step"])
            if (not isinstance(step, dict) or step.get("required") is not True
                    or not isinstance(step.get("depends_on", []), list)
                    or any(not isinstance(dep, str) or dep not in by_id for dep in step.get("depends_on", []))):
                raise ValueError("invalid_development_source_check_reference")
            descriptor = _owned_source_validator(step, root)
            if any(item["raw_artifact"] == descriptor["raw_artifact"] for item in source_validators):
                raise ValueError("development_source_check_artifact_alias")
            context = {"id": ident, "registered_step": step["id"], "role": row["role"],
                       "canonical_step_completed": False,
                       "canonical_dependencies_not_executed": list(step.get("depends_on", []))}
            development.append(context)
            source_validators.append({**descriptor, **context, "id": "development_" + ident})
    if len({s["raw_artifact"].casefold() for s in source_validators}) != len(source_validators):
        raise ValueError("candidate_preflight_source_artifact_alias")
    nodes, ids, parsed = set(), set(), {}
    freeze_ids, development_only_ids = set(), set()
    consumer_coverage = []
    for row in contract["early_checks"]:
        ident = row.get("id")
        if (not isinstance(ident, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,95}", ident)
                or ident in ids):
            raise ValueError("invalid_candidate_preflight_mapping")
        ids.add(ident)
        for path in row["changed_paths"]:
            _relative(path)
        coverage = reviewed_consumer_coverage(row, root=root, cache=parsed)
        if coverage is not None:
            consumer_coverage.append(coverage)
        if row.get("scope") == "development_only":
            development_only_ids.add(ident)
            continue
        selected = row.get("freeze_test_nodes")
        if (not isinstance(selected, list) or not selected
                or not all(isinstance(node, str) for node in selected)
                or len(selected) != len(set(selected))):
            raise ValueError("invalid_candidate_preflight_mapping")
        freeze_ids.add(ident)
        for node in selected:
            if not isinstance(node, str) or node.count("::") != 1:
                raise ValueError("candidate_preflight_requires_exact_test_functions")
            path, name = node.split("::")
            _relative(path)
            if path not in row["test_paths"] or not re.fullmatch(r"test_[A-Za-z0-9_]{1,160}", name):
                raise ValueError("candidate_preflight_node_outside_reviewed_consumer")
            source = root / path
            if not source.resolve().is_relative_to(root.resolve()) or not source.is_file():
                raise ValueError("candidate_preflight_consumer_unavailable")
            if path not in parsed:
                try:
                    test_function_catalogue(path, root=root, cache=parsed)
                except ValueError:
                    raise ValueError("candidate_preflight_consumer_parse_unavailable") from None
            if name not in parsed[path]["functions"]:
                raise ValueError("candidate_preflight_consumer_function_missing")
            nodes.add(node)
    if not nodes or len(nodes) > policy["maximum_test_nodes"]:
        raise ValueError("candidate_preflight_selection_budget")
    case_budget = _selected_case_budget_observation(
        sorted(nodes), root=root, cache=parsed, maximum_cases=policy["maximum_cases"])
    plan = {"schema": policy["schema"], "authority": AUTHORITY, "policy": policy,
            "selected_nodes": sorted(nodes), "mapping_ids": sorted(freeze_ids),
            "coverage": policy["coverage"], "profile_sha256": digest(payload),
            "dependency_contract_sha256": hashlib.sha256(dependency_bytes).hexdigest(),
            "proof_steps_contract_sha256": hashlib.sha256(step_bytes).hexdigest(),
            "source_validators": source_validators,
            "canonical_test_step_reuse": False, "publication_authority": False,
            "case_budget_observation": case_budget}
    if "artifact_provenance_index" in by_id:
        provenance = by_id["artifact_provenance_index"]
        if (provenance.get("required") is not True or provenance.get("fresh_artifact_required") is not True
                or provenance.get("command") != [
                    "${python}", "${code_maps}/tools/generate_artifact_provenance_index.py", "--candidate"]
                or provenance.get("raw_artifact") != "${raw}/artifact_provenance_index.json"):
            raise ValueError("invalid_candidate_provenance_step")
        # The pipeline contract guard owns the proof DAG and timeout profiles.
        # Keep mutable inventory counts out of the queue and pytest launch keys.
        guard = next((row for row in source_validators if row["id"] == "pipeline_execution_contract"), None)
        if guard is None:
            raise ValueError("candidate_provenance_requires_pipeline_guard")
        guard["measure_candidate_provenance"] = True
    if family_inputs is not None:
        plan["family_input_readiness"] = family_inputs
    if consumer_coverage:
        plan["reviewed_consumer_coverage"] = consumer_coverage
    if development_only_ids:
        plan["development_only_mapping_ids"] = sorted(development_only_ids)
    if development is not None:
        plan["development_source_checks"] = development
    return plan


def manual_sample_readiness_observation() -> dict:
    """Render just the two workspace-sensitive packets using their proof owners."""
    from tools import generate_agent_surface_manual_seal_pack as pack
    from tools import generate_agent_surface_quality_review as quality

    policy = pack.load_agent_surface_seal_contract()["manual_agent_review_evidence_policy"]
    evidence = pack._manual_evidence_map()
    rows = []
    for sample in (quality.sample_state_flow_for_review(), quality.sample_missing_watchdog_for_review()):
        name = sample["name"]
        checked = quality._review_named_sample(sample)
        binding = {}
        status, _ = pack._manual_evidence_status(
            name, sample, evidence.get(name, {}), policy, portability_observation=binding,
        )
        rows.append({"sample": name, "quality_passed": checked["passed"],
                     "review_status": status, "packet_sha256": pack._packet_sha256(sample), **binding})
    return {"status": "MANUAL_SAMPLES_READY" if all(
                row["quality_passed"] and row["review_status"] == "current" for row in rows
            ) else "MANUAL_SAMPLE_REVIEW_REQUIRED",
            "samples": rows, "publication_authority": False}


def work_item_readiness_observation(*, root: Path) -> dict:
    """Read lifecycle SSoT; do not run a validator or consume its prior verdict."""
    from tools.core.json_io import load_json_object_strict
    from tools.core.work_item_readiness import assess_work_item_preparation

    registry_path = root / "config/sage_work_item_registry.json"
    if not registry_path.resolve().is_relative_to(root.resolve()):
        raise ValueError("candidate_work_item_registry_outside_installation")
    registry = load_json_object_strict(registry_path)
    return {**assess_work_item_preparation(registry, root=root),
            "registry": "config/sage_work_item_registry.json",
            "registry_semantic_sha256": digest(registry)}


def source_validator_observation(step: dict, *, cwd: Path, env: dict[str, str], limits: dict,
                                 prior_identity: str | None = "") -> dict:
    """Only a new, explicit SQLite FAIL can permit independent diagnostics."""
    from tools.core.json_io import load_raw_artifact_primary_with_identity
    result = {"id": step["id"], "status": "SOURCE_VALIDATOR_FAIL",
              "artifact_primary_identity": None, "artifact_status": None}
    if step.get("measure_candidate_provenance"):
        from tools.generate_artifact_provenance_index import preparation_observation

        deadline = time.monotonic() + limits["timeout_seconds"]
        measurement = preparation_observation(cwd, deadline)
        result["artifact_provenance_workload"] = measurement
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("candidate_preflight_execution_deadline")
        if measurement["fits"] is not True:
            result["process"] = {"started": False, "returncode": None, "output_bytes": 0}
            result["refusal"] = "artifact_provenance_workload_exceeds_budget"
            return result
        limits = {**limits, "timeout_seconds": remaining}
    process = supervise_preflight(step["command"], cwd=cwd, env=env, limits=limits)
    result["process"] = process
    complete_refusal = (type(process["returncode"]) is int and process["returncode"] == 1
                        and process.get("process_capture_complete") is True
                        and process.get("timed_out") is False and process.get("output_limit_exceeded") is False)
    if process["returncode"] != 0 and not complete_refusal:
        return result
    try:
        primary = load_raw_artifact_primary_with_identity(Path(step["raw_artifact"]))
        if primary is not None:
            payload, identity = primary
            status = payload.get("status", payload.get("summary", {}).get("status")) if isinstance(payload, dict) else None
            result.update(artifact_primary_identity=identity, artifact_status=status)
            if isinstance(identity, str) and re.fullmatch(r"sqlite:[a-f0-9]{64}", identity):
                if status == "PASS" and process["returncode"] == 0:
                    result["status"] = "SOURCE_VALIDATOR_PASS"
                elif (complete_refusal and status == "FAIL" and identity != prior_identity
                      and (prior_identity is None or re.fullmatch(r"sqlite:[a-f0-9]{64}", prior_identity))
                      and payload.get("summary", {}).get("status", "FAIL") == "FAIL"):
                    result["verified_refusal"] = True
    except Exception as exc:
        return {**result, "status": "SOURCE_VALIDATOR_FAIL", "artifact_error_type": type(exc).__name__}
    return result


def required_fixture_observation(payload: dict, test_paths, *, root: Path, deadline: float) -> dict:
    """Acquire current required fixture inputs; never install or borrow old receipts."""
    from tools.core.react_typings_fixture import (
        ReactFixtureInputError, fixture_declaration, read_react_typings_fixture,
    )

    try:
        spec = fixture_declaration(payload)
        private = payload.get('classification', {}).get('overrides', {}).get('private_maintainer', [])
        if spec['consumer_test_path'] not in private:
            raise ReactFixtureInputError('fixture_consumer_not_private')
        if spec['consumer_test_path'] not in test_paths:
            return {'status': 'FIXTURE_INPUTS_NOT_APPLICABLE',
                    'canonical_test_step_reuse': False, 'publication_authority': False}
        return read_react_typings_fixture(root, payload=payload, materialize=False,
                                         deadline=deadline)['observation']
    except ReactFixtureInputError as exc:
        return {'status': 'FIXTURE_INPUTS_FAIL', 'reason': str(exc), 'inputs': getattr(exc, 'inputs', []),
                'canonical_test_step_reuse': False, 'publication_authority': False}


def supervise_preflight(command: list[str], *, cwd: Path, env: dict[str, str], limits: dict) -> dict:
    """Shared bounded process control only; the separate journal owns test evidence.

    Raw-observer diagnostics retain their no-test-admission authority. No stdout
    payload or stream digest is interpreted as a pytest result or reuse receipt.
    """
    observed = run_observed_subprocess(command, cwd=cwd, env=env,
        label="candidate-preflight", timeout=limits["timeout_seconds"],
        raw_observation=True, log=lambda message: print("[candidate-preflight] " + message, flush=True))
    size = observed.stdout.bytes_seen + observed.stderr.bytes_seen
    overflow = size > limits["output_limit_bytes"]
    code = (124 if observed.timed_out else 125 if overflow or not observed.capture_complete
            else observed.returncode)
    return {"returncode": code, "timed_out": observed.timed_out,
            "output_limit_exceeded": overflow, "output_bytes": size,
            "seconds": observed.duration_seconds, "raw_output_published": False,
            "process_observer_authority": observed.authority,
            "process_observer_policy_sha256": observed.policy_sha256,
            "process_observer_module_sha256": observed.observer_module_sha256,
            "process_capture_complete": observed.capture_complete,
            "stdout_sha256": observed.stdout.sha256, "stderr_sha256": observed.stderr.sha256,
            "canonical_test_step_reuse": False, "publication_authority": False}
