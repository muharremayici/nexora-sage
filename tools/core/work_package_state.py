"""Shared read-only work-package state and confined dirty-source identity.

Receipt collection and transition orchestration consume this leaf service;
it must not import either consumer or execute a transition.
"""
from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path, PurePosixPath
from typing import Any

from tools.core.config import CODE_MAPS_DIR, CONFIG_DIR
from tools.core.json_io import load_json_object_strict
from tools.core.governance_trace import fingerprint
from tools.core.source_layer_classifier import classify_source_layer


LEDGER_PATH = CONFIG_DIR / "sage_active_work_package.json"
LOOP_CONTRACT_PATH = CONFIG_DIR / "sage_development_loop_contract.json"


def scope_warning_is_valid(scope: dict[str, Any], policy: dict[str, Any]) -> bool:
    """Carryover work and policy-selected roadmap scopes need a human-readable boundary."""
    mode = scope.get("mode")
    required = mode is not None and (
        mode == policy.get("published_carryover_development_mode")
        or (mode == policy.get("roadmap_delivery_mode") and "operator_warning" in policy.get("future_scope_requires", []))
    )
    warning = scope.get("operator_warning")
    return not required or (isinstance(warning, str) and bool(warning.strip()))


def pending_validations_are_explicit(pending: Any, prefix: Any) -> bool:
    return (isinstance(prefix, str) and bool(prefix) and isinstance(pending, list)
            and all(isinstance(path, str) and path.startswith(prefix) and len(path) > len(prefix)
                    for path in pending))


def load_ledger(path: Path = LEDGER_PATH) -> dict[str, Any]:
    return load_json_object_strict(path, label="SAGE active work package ledger")


def package_from_ledger(ledger: dict[str, Any]) -> dict[str, Any]:
    package = ledger.get("active_package")
    if not isinstance(package, dict):
        raise ValueError("SAGE active work package ledger must contain active_package")
    return package


def active_work_package(*, ledger_path: Path = LEDGER_PATH) -> dict[str, Any]:
    return package_from_ledger(load_ledger(ledger_path))


def work_package_evidence_applicability(
    package: dict[str, Any], receipt_contract: dict[str, Any]
) -> dict[str, Any]:
    """Project the existing closeout applicability policy without I/O or authority."""
    closeout_policy = (
        receipt_contract.get("closeout_policy")
        if isinstance(receipt_contract.get("closeout_policy"), dict)
        else {}
    )
    closure_records = package.get("closure", {}).get("evidence", {})
    closure_records = closure_records if isinstance(closure_records, dict) else {}
    release_scope = package.get("release_scope") if isinstance(package.get("release_scope"), dict) else {}
    release_mode = str(release_scope.get("mode") or "")
    applicability_profiles = (
        closeout_policy.get("evidence_applicability_by_release_mode")
        if isinstance(closeout_policy.get("evidence_applicability_by_release_mode"), dict)
        else {}
    )
    applicability_profile = applicability_profiles.get(release_mode)
    applicability_errors: list[str] = []
    applicability_profile_known = isinstance(applicability_profile, dict)
    if not applicability_profile_known:
        applicability_profile = {}
        applicability_errors.append(f"unknown_release_mode:{release_mode or '<missing>'}")
    all_machine_groups = {
        str(item) for item in receipt_contract.get("evidence_requirements", {}) if str(item)
    }
    required_machine_groups = sorted(
        str(item)
        for item in applicability_profile.get("required_evidence_groups", [])
        if str(item)
    )
    not_applicable_reasons = (
        applicability_profile.get("not_applicable_evidence_groups")
        if isinstance(applicability_profile.get("not_applicable_evidence_groups"), dict)
        else {}
    )
    not_applicable_groups = {
        str(evidence_id): str(reason)
        for evidence_id, reason in not_applicable_reasons.items()
        if str(evidence_id) and str(reason)
    }
    if applicability_profile_known and set(required_machine_groups) & set(not_applicable_groups):
        applicability_errors.append("evidence_group_is_both_required_and_not_applicable")
    if applicability_profile_known and set(required_machine_groups) | set(not_applicable_groups) != all_machine_groups:
        applicability_errors.append("release_mode_does_not_classify_every_machine_group")
    expected_not_applicable = str(
        closeout_policy.get("explicit_not_applicable_closure_status") or ""
    )
    for evidence_id in sorted(not_applicable_groups):
        record = closure_records.get(evidence_id)
        status = str(record.get("status") or "") if isinstance(record, dict) else ""
        if not expected_not_applicable or status != expected_not_applicable:
            applicability_errors.append(
                f"explicit_not_applicable_closure_status_missing:{evidence_id}"
            )
    return {
        "release_mode": release_mode or None,
        "status": "VALID" if not applicability_errors else "BLOCKED",
        "errors": sorted(set(applicability_errors)),
        "required_machine_groups": required_machine_groups,
        "not_applicable_machine_groups": not_applicable_groups,
    }


def project_work_package_operation_plan(
    package: dict[str, Any],
    receipt_contract: dict[str, Any],
    observed_operations: dict[str, dict[str, Any]],
    mutation_preflight: dict[str, Any],
) -> dict[str, Any]:
    """Inventory required receipt evidence, including groups with no matching receipt."""
    applicability = work_package_evidence_applicability(package, receipt_contract)
    requirements = receipt_contract.get("evidence_requirements", {})
    groups = {}
    for evidence_id in applicability["required_machine_groups"]:
        raw_required = requirements.get(evidence_id)
        required = [str(item) for item in raw_required if str(item)] if isinstance(raw_required, list) else []
        observed = [item for item in required if item in observed_operations]
        groups[evidence_id] = {
            "required_operations": required,
            "matching_operations": observed,
            "missing_receipt_operations": [item for item in required if item not in observed_operations],
            "references": [deepcopy(observed_operations[item]) for item in observed],
        }
    required = sorted({item for row in groups.values() for item in row["required_operations"]})
    matching = [item for item in required if item in observed_operations]
    missing = [item for item in required if item not in observed_operations]
    return {
        "version": "v1",
        "status": ("BLOCKED" if applicability["errors"] else
                   "REQUIREMENTS_RESOLVED" if missing else "EVIDENCE_MATCHED_REVIEW_REQUIRED"),
        "applicability": applicability,
        "groups": groups,
        "required_operations": required,
        "matching_operations": matching,
        "missing_receipt_operations": missing,
        "mutation_preflight": deepcopy(mutation_preflight),
        "may_execute": False,
        "may_skip_tests": False,
        "may_mutate_closure": False,
        "publication_authority": False,
        "claim_boundary": (
            "Current receipt-evidence inventory only, not a complete risk-scaled test plan. "
            "Missing receipts do not prove non-execution and do not order a rerun. "
            "Matching receipts remain source/artifact-bound observations, not closure, approval or seal."
        ),
    }


def _inherited_dirty_source_path(relative: str, root: Path) -> Path:
    pure = PurePosixPath(relative)
    if (
        "\\" in relative
        or pure.is_absolute()
        or not pure.parts
        or any(part in {"", ".", ".."} for part in pure.parts)
        or ":" in pure.parts[0]
    ):
        raise ValueError(f"Invalid inherited dirty path: {relative}")
    base = root.resolve()
    source = base.joinpath(*pure.parts)
    resolved = source.resolve()
    if base not in resolved.parents or source.is_symlink():
        raise ValueError(f"Inherited dirty path is linked or outside SAGE: {relative}")
    return source


def inherited_dirty_baseline_is_well_formed(
    package: dict[str, Any], policy: dict[str, Any]
) -> bool:
    baseline = package.get("inherited_dirty_baseline")
    if not isinstance(baseline, dict) or baseline.get("version") != policy.get("version"):
        return False
    files = baseline.get("files")
    if not isinstance(files, dict):
        return False
    if baseline.get("status") == policy.get("legacy_unknown_status"):
        return files == {} and bool(str(baseline.get("reason") or "").strip())
    if baseline.get("status") != policy.get("captured_status"):
        return False
    declared = {str(item).replace("\\", "/") for item in package.get("affected_contracts", [])}
    for relative, digest in files.items():
        if not isinstance(relative, str) or relative != relative.replace("\\", "/"):
            return False
        pure = PurePosixPath(relative)
        if (
            pure.is_absolute()
            or not pure.parts
            or any(part in {"", ".", ".."} for part in pure.parts)
            or ":" in pure.parts[0]
            or relative in declared
            or not isinstance(digest, str)
            or (
                digest != policy.get("missing_identity")
                and re.fullmatch(r"[0-9a-f]{64}", digest) is None
            )
        ):
            return False
    return True



def inherited_dirty_file_identity(relative: str, *, root: Path = CODE_MAPS_DIR) -> str:
    """Return a confined source hash or a stable deleted-file tombstone."""
    source = _inherited_dirty_source_path(relative, root)
    if not source.exists():
        return "missing"
    if not source.is_file():
        raise ValueError(f"Inherited dirty path is not a file: {relative}")
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _closure_contract() -> dict[str, Any]:
    loop = load_json_object_strict(LOOP_CONTRACT_PATH, label="SAGE development loop contract")
    contract = loop.get("package_closure")
    if not isinstance(contract, dict):
        raise ValueError("SAGE development loop must contain package_closure")
    return contract


def package_closure_is_complete(
    package: dict[str, Any],
    closure_contract: dict[str, Any] | None = None,
) -> bool:
    contract = closure_contract if closure_contract is not None else _closure_contract()
    required = [str(item) for item in contract.get("required", []) if str(item)]
    validation = contract.get("validation") if isinstance(contract.get("validation"), dict) else {}
    completion_statuses = {
        str(item)
        for item in validation.get("completion_evidence_statuses", [])
        if str(item)
    }
    closure = package.get("closure") if isinstance(package.get("closure"), dict) else {}
    evidence = closure.get("evidence") if isinstance(closure.get("evidence"), dict) else {}
    return bool(required) and bool(completion_statuses) and (
        package.get("status") == "closed"
        and closure.get("status") == "closed"
        and all(
            isinstance(evidence.get(item), dict)
            and str(evidence[item].get("status") or "") in completion_statuses
            for item in required
        )
    )


def successor_matches_selection(
    successor: dict[str, Any],
    selection: dict[str, Any],
) -> bool:
    """Require one exact machine-selected package seed before ledger transition."""
    if (
        selection.get("status") != "SELECTED"
        or selection.get("transition_validation_eligible") is not True
    ):
        return False
    selected_id = str(selection.get("selected_work_item_id") or "")
    seed = (
        selection.get("selected_package_seed")
        if isinstance(selection.get("selected_package_seed"), dict)
        else {}
    )
    seed_scope = seed.get("release_scope") if isinstance(seed.get("release_scope"), dict) else {}
    successor_scope = (
        successor.get("release_scope")
        if isinstance(successor.get("release_scope"), dict)
        else {}
    )
    scope_fields = (
        "mode",
        "roadmap_phase",
        "concrete_release",
        "does_not_expand_current_release_claims",
    )
    return (
        bool(selected_id)
        and [str(item) for item in successor.get("work_item_ids", []) if str(item)]
        == [selected_id]
        and [str(item) for item in seed.get("work_item_ids", []) if str(item)]
        == [selected_id]
        and str(successor.get("execution_wave") or "")
        == str(seed.get("execution_wave") or "")
        and all(successor_scope.get(field) == seed_scope.get(field) for field in scope_fields)
    )


def publication_reconciliation_issues(
    work_items: list[dict[str, Any]],
    reconciliations: Any,
    *,
    roadmap_releases: set[str],
    package_history: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    """Check reviewed delivery receipts, not live GitHub state or release authority."""
    if not isinstance(reconciliations, list):
        return [{"issue": "publication_reconciliations_must_be_a_list"}]
    items = {str(row.get("id") or ""): row for row in work_items}
    issues: list[dict[str, str]] = []
    seen_releases: set[str] = set()
    seen_items: set[str] = set()
    published: dict[str, dict[str, Any]] = {}
    for receipt in reconciliations:
        if not isinstance(receipt, dict):
            issues.append({"issue": "invalid_publication_reconciliation"})
            continue
        release = str(receipt.get("release") or "")
        ids = receipt.get("reconciled_work_item_ids")
        if (
            release not in roadmap_releases
            or release in seen_releases
            or receipt.get("status") != "published"
            or not isinstance(ids, list)
            or not ids
            or any(not isinstance(item_id, str) or not item_id for item_id in ids)
            or any(
                not isinstance(receipt.get(field), str) or not receipt[field].strip()
                for field in (
                    "canonical_source_commit", "clean_delivery_commit", "public_commit",
                    "source_registry_git_blob", "published_at", "release_url", "evidence",
                )
            )
        ):
            issues.append({"release": release, "issue": "invalid_publication_reconciliation"})
            continue
        seen_releases.add(release)
        published[release] = receipt
        for item_id in ids:
            row = items.get(item_id)
            if item_id in seen_items:
                issues.append({"id": item_id, "issue": "duplicate_first_delivery"})
            seen_items.add(item_id)
            if row is None:
                issues.append({"id": item_id, "issue": "publication_references_unknown_work"})
            elif row.get("status") != "closed" or row.get("delivered_release") != release:
                issues.append({"id": item_id, "issue": "published_work_not_reconciled"})
    # The exact frozen ready rows exclude their preparation owner. A closed,
    # publication-bound preparation package has a separate accounting duty;
    # neither a wider open parent nor a merely technical closure proves it done.
    closure_contract = _closure_contract() if package_history else None
    completed = {row["id"]: row for row in (package_history or [])
        if isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"]
        and isinstance(row.get("published_completion_reference"), dict)
        and all(isinstance(row["published_completion_reference"].get(key), str)
                and row["published_completion_reference"][key] for key in ("path", "sha256"))
        and package_closure_is_complete(row, closure_contract)}
    for item_id, row in items.items():
        boundary = row.get("candidate_boundary")
        if not isinstance(boundary, dict) or boundary.get("concrete_release_selected") is not True:
            continue
        release = str(boundary.get("concrete_release") or "")
        package_id = row.get("active_package_id")
        package = completed.get(package_id) if isinstance(package_id, str) else None
        receipt = published.get(release)
        if not package or not receipt or item_id not in package.get("work_item_ids", []):
            continue
        selection = boundary.get("selection")
        selected = selection.get("selected_delivery_ids") if isinstance(selection, dict) else None
        scope = package.get("release_scope")
        history_release = scope.get("concrete_release") if isinstance(scope, dict) else None
        if (history_release != release or not isinstance(selected, list) or not selected
                or any(not isinstance(value, str) or not value for value in selected)
                or len(set(selected)) != len(selected)
                or set(selected) != set(receipt["reconciled_work_item_ids"])):
            issues.append({"id": item_id, "issue": "published_preparation_scope_not_reconciled"})
        elif row.get("status") != "closed" or row.get("delivered_release") != release:
            issues.append({"id": item_id, "issue": "published_preparation_not_reconciled"})
    return issues


def verified_published_package_completion_binding(
    package: dict[str, Any], policy: dict[str, Any], *, root: Path
) -> dict[str, Any]:
    """Verify existing local publication accounting, never activation or authority."""
    if policy.get("version") != "v1" or not policy.get("ready_status"):
        raise ValueError("published activation policy invalid")
    scope = package.get("release_scope", {})
    release = scope.get("concrete_release")
    if (
        package.get("status") != "in_progress"
        or scope.get("mode") not in policy.get("accepted_release_modes", [])
        or not release or scope.get("does_not_expand_current_release_claims") is not True
    ):
        raise ValueError("published predecessor scope invalid")
    reference = package.get(policy.get("reference_field", ""))
    if not isinstance(reference, dict) or not isinstance(reference.get("path"), str):
        raise ValueError("missing completion reference")
    path = _inherited_dirty_source_path(reference["path"], root)
    completion_bytes = path.read_bytes()
    digest = hashlib.sha256(completion_bytes).hexdigest()
    if digest != reference.get("sha256"):
        raise ValueError("completion content changed")
    checkpoint = json.loads(completion_bytes.decode("utf-8"))
    if not isinstance(checkpoint, dict):
        raise ValueError("publication checkpoint must be an object")
    registry = load_json_object_strict(
        _inherited_dirty_source_path(policy["publication_registry"], root), label="Publication registry"
    )
    records = registry.get("publication_reconciliations", [])
    if not isinstance(records, list):
        raise ValueError("publication reconciliations must be a list")
    matches = [row for row in records if isinstance(row, dict) and row.get("release") == release]
    if len(matches) != 1:
        raise ValueError("one reconciled publication required")
    publication = matches[0]
    completion = checkpoint.get("completion", {})
    if not isinstance(completion, dict):
        raise ValueError("publication completion must be an object")
    for key, actual in (
        ("release", completion.get("release")),
        ("status", completion.get("status")),
        ("public_commit", completion.get("public_commit")),
        ("canonical_source_commit", checkpoint.get("canonical_source")),
        ("clean_delivery_commit", checkpoint.get("clean_delivery")),
        ("completion_observation_sha256", completion.get("observation_sha256")),
    ):
        if not publication.get(key) or publication[key] != actual:
            raise ValueError(f"publication completion mismatch: {key}")
    if publication.get("status") != "published":
        raise ValueError("publication incomplete")
    observation = publication.get("completion_observation_sha256")
    if not isinstance(observation, str) or len(observation) != 64 or any(c not in "0123456789abcdef" for c in observation):
        raise ValueError("publication observation identity invalid")
    for key in ("canonical_source_commit", "clean_delivery_commit", "public_commit", "source_registry_git_blob"):
        value = publication.get(key)
        if not isinstance(value, str) or len(value) != 40 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("publication identity invalid")
    ids = publication.get("reconciled_work_item_ids")
    if not isinstance(ids, list) or not ids or any(not isinstance(x, str) for x in ids) or len(ids) != len(set(ids)):
        raise ValueError("publication delivery scope invalid")
    item_rows = registry.get("work_items", [])
    if not isinstance(item_rows, list):
        raise ValueError("publication work registry invalid")
    items = {row.get("id"): row for row in item_rows if isinstance(row, dict) and isinstance(row.get("id"), str)}
    if len(items) != len(item_rows):
        raise ValueError("publication work identities invalid or duplicated")
    if any(items.get(x, {}).get("status") != "closed" or items[x].get("delivered_release") != release for x in ids):
        raise ValueError("publication delivery not reconciled")
    return publication


def _scope_amendment_paths(value: object) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(path, str) for path in value):
        raise ValueError("scope_amendment_invalid_paths")
    for path in value:
        pure = PurePosixPath(path)
        if (not pure.parts or pure.is_absolute() or path != pure.as_posix()
                or "\\" in path or any(part in {".", ".."} for part in pure.parts)
                or ":" in pure.parts[0]):
            raise ValueError("scope_amendment_invalid_paths")
    if len(value) != len(set(value)):
        raise ValueError("scope_amendment_duplicate_paths")
    return value


def _build_scope_amendment_snapshot(
    *,
    package: dict[str, Any],
    requested_paths: list[str],
    approved_path_identities: dict[str, str],
    expected_binding: dict[str, str],
    expected_baseline_identity: str,
    expected_package_snapshot_identity: str,
    receipt_contract: dict[str, Any],
    current_binding: dict[str, str],
    root: Path,
) -> dict[str, Any]:
    """Plan exact, already-approved ownership changes; never write or grant authority.

    Identities are caller-supplied freshness constraints, not proof of approval.
    An authorized writer must recheck them against its live ledger before applying
    the returned package copy. Historical baseline hashes are never recaptured.
    """
    if not isinstance(package, dict):
        raise ValueError("scope_amendment_invalid_package")
    snapshot = deepcopy(package)
    snapshot_identity = fingerprint(snapshot)
    if expected_package_snapshot_identity != snapshot_identity:
        raise ValueError("scope_amendment_stale_package_snapshot")
    contract = receipt_contract
    closeout = contract.get("closeout_policy")
    if not isinstance(closeout, dict):
        raise ValueError("scope_amendment_baseline_policy_invalid")
    policy = closeout.get("inherited_dirty_baseline")
    scope_policy = closeout.get("changed_file_scope")
    if (not isinstance(policy, dict) or not isinstance(scope_policy, dict)
            or any(not isinstance(policy.get(key), str) or not policy[key]
                   for key in ("version", "captured_status", "missing_identity"))):
        raise ValueError("scope_amendment_baseline_policy_invalid")
    if (policy.get("hash_algorithm") != "sha256"
            or any(not isinstance(scope_policy.get(key), list) or not scope_policy[key]
                   or any(not isinstance(item, str) or not item for item in scope_policy[key])
                   for key in ("excluded_source_layers", "unknown_source_layers"))):
        raise ValueError("scope_amendment_baseline_policy_invalid")
    declared = _scope_amendment_paths(snapshot.get("affected_contracts"))
    baseline = snapshot.get("inherited_dirty_baseline")
    if (not inherited_dirty_baseline_is_well_formed(snapshot, policy)
            or baseline.get("status") != policy["captured_status"]):
        raise ValueError("scope_amendment_baseline_invalid_or_unknown")
    if expected_baseline_identity != fingerprint(baseline):
        raise ValueError("scope_amendment_stale_baseline")
    requested = _scope_amendment_paths(deepcopy(requested_paths))
    if not isinstance(approved_path_identities, dict):
        raise ValueError("scope_amendment_exact_approved_paths_required")
    approved_path_identities = deepcopy(approved_path_identities)
    expected_binding = deepcopy(expected_binding)
    approved = _scope_amendment_paths(list(approved_path_identities))
    if set(requested) != set(approved):
        raise ValueError("scope_amendment_exact_approved_paths_required")
    binding = current_binding
    if (not isinstance(expected_binding, dict) or expected_binding != binding):
        raise ValueError("scope_amendment_stale_package_or_source")
    excluded = set(scope_policy.get("excluded_source_layers", []))
    unknown = set(scope_policy.get("unknown_source_layers", []))
    for path in requested:
        expected = approved_path_identities[path]
        if (not isinstance(expected, str) or (expected != policy["missing_identity"]
                and re.fullmatch(r"[0-9a-f]{64}", expected) is None)):
            raise ValueError("scope_amendment_invalid_path_identity")
        source = _inherited_dirty_source_path(path, root)
        layer, _ = classify_source_layer(source.resolve(), root=root.resolve())
        if layer in excluded or layer in unknown:
            raise ValueError("scope_amendment_path_not_governed")
        if inherited_dirty_file_identity(path, root=root) != expected:
            raise ValueError("scope_amendment_stale_path")
    updated = deepcopy(snapshot)
    added = sorted(set(requested) - set(declared))
    updated["affected_contracts"].extend(added)
    historical = updated["inherited_dirty_baseline"]["files"]
    transferred = {path: historical.pop(path) for path in sorted(requested) if path in historical}
    if not inherited_dirty_baseline_is_well_formed(updated, policy):
        raise ValueError("scope_amendment_result_invalid")
    return {
        "meta": {"kind": "work_package_scope_amendment_plan", "version": "v1"},
        "ready": True,
        "package_binding_before": binding,
        "package_snapshot_identity_before": snapshot_identity,
        "baseline_identity_before": expected_baseline_identity,
        "requested_paths": sorted(requested),
        "approved_path_identities": deepcopy(approved_path_identities),
        "added_affected_paths": added,
        "transferred_inherited_entries": transferred,
        "package_after": updated,
        "may_write_ledger": False,
        "may_infer_human_authority": False,
        "publication_authority": False,
    }
