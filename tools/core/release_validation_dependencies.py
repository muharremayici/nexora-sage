"""Fail-closed semantic source closure for release-proof receipt reuse.

This module is an invalidation helper only.  It does not skip proof steps and it
does not grant machine, human, release, or publication authority.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
from functools import cache
from pathlib import Path, PureWindowsPath
from typing import Any, Callable, Mapping

from tools.core.config import CODE_MAPS_DIR
from tools.core.source_layer_classifier import classify_source_layer
from tools.core.source_state_identity import source_state_identity
from tools.core.release_source_index import build_local_python_module_index


CONTRACT_PATH = CODE_MAPS_DIR / "config" / "release_validation_dependency_contract.json"
SCHEMA_PATH = CODE_MAPS_DIR / "config" / "schemas" / "release_validation_dependency_contract.schema.json"

_DISPOSITIONS = {
    "semantic_closure_reviewed",
    "same_invocation_shared_producer",
    "always_fresh",
    "global_source_fingerprint_until_mapped",
}
_DYNAMIC_IMPORT_CALLS = {
    "__import__",
    "exec",
    "eval",
    "import_module",
    "run_module",
    "run_path",
    "spec_from_file_location",
}
_LITERAL_MODULE_IMPORT_CALLS = {"__import__", "import_module"}
_REQUIRED_SEMANTIC_REUSE_ENGINE_PATHS = {
    "tools/core/release_proof_resume.py",
    "tools/core/release_proof_steps.py",
    "tools/run_release_proof_bundle.py",
    "tools/core/release_validation_dependencies.py",
    "tools/core/release_validation_source_recipe.py",
    "tools/core/distribution_test_selection.py",
    "tools/core/release_source_index.py",
    "tools/doctrine_compiler.py",
    "config/release_validation_dependency_contract.json",
    "config/schemas/release_validation_dependency_contract.schema.json",
}
_REVIEWED_SEMANTIC_CLOSURE_FLOORS = {
    "source_layer_classification_policy_validation": {
        "exact_paths": {
            "tools/validate_source_layer_classification_policy.py",
            "tools/core/source_layer_classifier.py",
            "tools/core/source_layer_classification_policy.py",
            "tools/core/source_layer_taxonomy.py",
            "config/source_layer_taxonomy.json",
            "config/source_layer_classification_policy.json",
        },
        "contract_path_expansions": {
            (
                "config/source_layer_classification_policy.json",
                "/exact_path_rules/*/path",
                "path",
            )
        },
    },
    "next_boundary_policy_core": {
        "exact_paths": {
            "tools/validate_next_boundary_policy_core.py",
            "tools/engines/next_boundary_analyzer.py",
            "config/next_boundary_policy.json",
        },
        "source_text_only_paths": {"tools/engines/next_boundary_analyzer.py"},
        "startup_configuration_tree": "config_full_tree_v1",
        "contract_path_expansions": set(),
    },
}

_COMPLETED_POLICY_KEY = "reviewed_completed_dependency_policy_identity"
_COMPLETED_POLICY_DESCRIPTOR = {
    "schema": "nexora_reviewed_step_dependency_policy_identity_v1",
    "authority": "completed_identity_only_no_gate_or_checkpoint_relaxation",
    "scope": "reviewed_semantic_closures_only",
}
_SCOPED_FIXTURE_DESCRIPTOR = {
    **_COMPLETED_POLICY_DESCRIPTOR, "schema": "nexora_reviewed_step_dependency_policy_identity_v2",
}
_SCOPED_LAUNCH_DESCRIPTOR = {
    **_COMPLETED_POLICY_DESCRIPTOR, "schema": "nexora_reviewed_step_dependency_policy_identity_v3",
}
# Closed role classification, not a second engine inventory. Only these test
# execution components can lose their *implicit* byte dependency. A validator
# reading any of them still binds the file via its actual source closure.
_FAMILY_EXECUTION_ENGINES = frozenset({
    "tools/core/distribution_test_selection.py",
    "tools/core/release_test_runtime_inputs.py",
    "tools/core/runtime_input_read_lease.py",
    "tools/core/distribution_test_readset.py",
    "tools/core/distribution_test_file_reuse.py",
    "tools/core/distribution_test_family_evidence.py",
    "tools/core/windows_process_arguments.py",
})
_DEPENDENCY_CONTRACT_RELATIVE = "config/release_validation_dependency_contract.json"
_FULL_STARTUP = "config_full_tree_v1"
_REVIEWED_STARTUP = "reviewed_config_inputs_v1"
# Common inputs of config import, doctrine compilation, classification and
# output persistence. Step reviews can extend this floor but never subtract it.
_STARTUP_INPUTS = (
    "config/codemaps.config.json", "config/codemaps.discovery.json",
    "config/codemaps.overrides.json", "config/codemaps.adapters.json",
    "config/architecture_doctrine.json", "config/doctrines/manifest.json",
    "config/architecture_profiles.json", "config/language_registry.json",
    "config/framework_capabilities.json", "config/runtime_config_compiler_contract.json",
    "config/source_layer_classification_policy.json", "config/source_layer_taxonomy.json",
    "config/artifact_registry.json", "config/pipeline_execution_policy.json",
)


def reviewed_input_shape_sha256(closure: Mapping[str, Any]) -> str:
    """Bind every reviewed input declaration, separately from mutable data bytes."""
    return canonical_sha256({key: value for key, value in closure.items()
                             if key != "reviewed_input_contract"})


def reviewed_program_sha256(paths: set[Path], *, root: Path,
                            captured: Mapping[Path, bytes] | None = None) -> str:
    """Review executable Python bytes, never execute a module to infer its reads."""
    rows = []
    for path in sorted(paths):
        if path.suffix == ".py":
            source = path.read_bytes() if captured is None else captured[path]
            raw = source.decode("utf-8-sig").replace("\r\n", "\n")
            rows.append({"path": path.relative_to(root).as_posix(),
                         "sha256_utf8_lf": hashlib.sha256(raw.encode("utf-8")).hexdigest()})
    return canonical_sha256(rows) if rows else ""


def _reviewed_input_floor(step_id: str, closure: Mapping[str, Any], step: Mapping[str, Any]):
    """Legacy floors stay intact; additional scopes need a bound input review.

    This protocol admits only exact Python commands with conservative config
    startup coverage. Test families, native programs and variable arguments need
    their own complete reviewed protocols; a version label cannot grant admission.
    """
    legacy = _REVIEWED_SEMANTIC_CLOSURE_FLOORS.get(step_id)
    if legacy is not None:
        return legacy
    review = closure.get("reviewed_input_contract")
    schema = review.get("schema") if isinstance(review, Mapping) else None
    extended = schema == "nexora_reviewed_python_step_inputs_v2"
    review_fields = {"schema", "entrypoint", "input_shape_sha256", "program_sha256"}
    if extended:
        review_fields.add("command_sha256")
    if (not isinstance(review, Mapping)
            or set(review) != review_fields
            or schema not in {"nexora_reviewed_python_step_inputs_v1", "nexora_reviewed_python_step_inputs_v2"}
            or review.get("input_shape_sha256") != reviewed_input_shape_sha256(closure)
            or not isinstance(review.get("program_sha256"), str)
            or len(review["program_sha256"]) != 64
            or any(c not in "0123456789abcdef" for c in review["program_sha256"])):
        return None
    entry = _safe_relative_path(review.get("entrypoint"))
    command = step.get("command")
    exact, text = closure.get("exact_paths"), closure.get("source_text_only_paths", [])
    if (not isinstance(exact, list) or not exact or not isinstance(text, list)
            or any(not isinstance(path, str) for path in exact + text)
            or len(exact) != len(set(exact)) or len(text) != len(set(text))
            or not set(text) <= set(exact)):
        return None
    python_token, root_token = "$" + "{python}", "$" + "{code_maps}/"
    startup = closure.get("startup_configuration_tree")
    scoped = extended and startup == _REVIEWED_STARTUP
    if "recursive_python_text_roots" in closure:
        roots = closure["recursive_python_text_roots"]
        if (not scoped or not isinstance(roots, list) or not 1 <= len(roots) <= 64
                or any(not isinstance(item, str) or not item or item == "."
                       or _safe_relative_path(item) != item for item in roots)
                or len(set(roots)) != len(roots)):
            return None
    if (not entry or not entry.endswith(".py")
            or not isinstance(command, list) or len(command) < 2
            or command[0] not in ("python", python_token)
            or entry not in exact or entry in text
            or (startup != _FULL_STARTUP and not scoped)
            or (scoped and not any(path.startswith("config/") for path in exact))
            or any(not isinstance(token, str) or not token for token in command)):
        return None
    if extended:
        direct = command[1] in (entry, root_token + entry)
        module = (len(command) >= 3 and command[1] == "-m"
                  and command[2] == entry.removesuffix(".py").replace("/", "."))
        expansions = closure.get("contract_path_expansions")
        if (not (direct or module)
                or review.get("command_sha256") != canonical_sha256(command)
                or not isinstance(expansions, list)
                or closure.get("require_contract_path_expansions") is not bool(expansions)
                or closure.get("expanded_path_role") != "source_text"):
            return None
        selectors = set()
        for expansion in expansions:
            if not _closed_manifest_selector_valid(expansion) or ("source_files" in expansion and not scoped):
                return None
            selectors.add((expansion["contract"], expansion["json_pointer"], expansion["path_field"]))
        if len(selectors) != len(expansions):
            return None
        return {"exact_paths": {entry}, "contract_path_expansions": selectors,
                "source_text_only_paths": set(text), "startup_configuration_tree": startup,
                "manifest_selector_protocol": "closed_json_pointer_paths_v1"}
    if (len(command) != 2 or command[1] not in (entry, root_token + entry)
            or closure.get("contract_path_expansions") != []
            or closure.get("require_contract_path_expansions") is not False
            or "expanded_path_role" in closure):
        return None
    return {"exact_paths": {entry}, "contract_path_expansions": set(),
            "source_text_only_paths": set(text),
            "startup_configuration_tree": "config_full_tree_v1"}


def reviewed_completed_policy_descriptor_valid(value: Any) -> bool:
    return isinstance(value, Mapping) and dict(value) in (
        _COMPLETED_POLICY_DESCRIPTOR, _SCOPED_FIXTURE_DESCRIPTOR, _SCOPED_LAUNCH_DESCRIPTOR,
    )


def dependency_policy_is_current(context: Any) -> bool:
    """One structural gate for native consumers; local input refusals stay local."""
    return (isinstance(context, Mapping)
            and context.get("structurally_complete", context.get("complete")) is True
            and not context.get("contract_errors", []))


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    ).hexdigest()


def _load_json(path: Path, *, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} is unreadable: {type(exc).__name__}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"{label} must be a JSON object")
    return payload


def load_release_validation_dependency_contract(
    path: Path | None = None,
) -> dict[str, Any]:
    return _load_json(path or CONTRACT_PATH, label="release validation dependency contract")


def _safe_relative_path(value: Any) -> str | None:
    text = str(value or "").strip()
    candidate = Path(text)
    if (
        not text
        or "\\" in text
        or ":" in text
        or bool(PureWindowsPath(text).root)
        or candidate.is_absolute()
        or ".." in candidate.parts
        or candidate.as_posix() != text
    ):
        return None
    return text


def _resolve_under_root(root: Path, relative: str) -> Path | None:
    safe = _safe_relative_path(relative)
    if safe is None:
        return None
    root_resolved = root.resolve()
    candidate = (root_resolved / safe).resolve()
    if candidate == root_resolved or root_resolved not in candidate.parents:
        return None
    return candidate


def _foreign_contracts(root: Path, contract: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    authorities = contract.get("authorities")
    if not isinstance(authorities, Mapping):
        raise ValueError("dependency contract authorities are missing")
    rows: dict[str, dict[str, Any]] = {}
    for key in ("proof_steps", "proof_scope", "source_layers", "source_classification", "test_inventory"):
        relative = _safe_relative_path(authorities.get(key))
        path = _resolve_under_root(root, relative or "")
        if path is None or not path.is_file():
            raise ValueError(f"dependency authority is missing or unsafe: {key}")
        rows[key] = _load_json(path, label=f"dependency authority {key}")
    return rows


def _proof_domain_map(scope_contract: Mapping[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    domains = scope_contract.get("domains")
    if not isinstance(domains, list):
        return result
    for domain in domains:
        if not isinstance(domain, Mapping):
            continue
        domain_id = str(domain.get("id") or "")
        for step_id in domain.get("step_ids", []) if isinstance(domain.get("step_ids"), list) else []:
            text = str(step_id or "")
            if text in result:
                result[text] = ""
            else:
                result[text] = domain_id
    return result


def disposition_by_step(contract: Mapping[str, Any]) -> dict[str, str]:
    rows = contract.get("step_dispositions")
    if not isinstance(rows, Mapping):
        return {}
    result: dict[str, str] = {}
    for disposition, step_ids in rows.items():
        if disposition not in _DISPOSITIONS or not isinstance(step_ids, list):
            continue
        for step_id in step_ids:
            text = str(step_id or "")
            if text in result:
                result[text] = "duplicate"
            else:
                result[text] = str(disposition)
    return result


def validate_dependency_contract(
    contract: Mapping[str, Any],
    *,
    root: Path = CODE_MAPS_DIR,
) -> list[str]:
    errors: list[str] = []
    if "family_runtime_input_capture" in contract:
        from tools.core.release_test_runtime_inputs import startup_source_errors

        try:
            errors.extend(startup_source_errors(root, contract["family_runtime_input_capture"]))
        except (OSError, ValueError):
            errors.append("family_runtime_input_policy_invalid")
        for step_id in contract.get("validation", {}).get("engine_test_shard_step_ids", []):
            if contract.get("source_recipes", {}).get(step_id, {}).get("runtime_input_contract") != "/family_runtime_input_capture":
                errors.append(f"family_runtime_input_binding_missing:{step_id}")
    elif "canonical_family_file_admission" in contract:
        errors.append("family_runtime_input_policy_missing")
    if "canonical_family_file_admission" in contract or "canonical_family_native_fixture_inputs" in contract:
        from tools.core.distribution_unit_input_identity import validate_canonical_file_policy as file_admission_policy, validate_native_contract
        try:
            file_admission_policy(contract)
            validate_native_contract(contract.get("canonical_family_native_fixture_inputs"))
        except (ValueError, TypeError):
            errors.append("canonical_family_file_admission_policy_invalid")
    if "canonical_family_file_admission" in contract:
        for step_id in contract.get("validation", {}).get("engine_test_shard_step_ids", []):
            if step_id not in contract.get("step_dispositions", {}).get("always_fresh", []):
                errors.append(f"canonical_file_aggregate_requires_current_inputs:{step_id}")
    if _COMPLETED_POLICY_KEY in contract and not reviewed_completed_policy_descriptor_valid(
        contract[_COMPLETED_POLICY_KEY]
    ):
        errors.append("reviewed_completed_dependency_policy_identity_invalid")
    if "canonical_test_unit_admission" in contract:
        from tools.core.distribution_unit_input_identity import validate_canonical_unit_policy as validate_unit_admission

        try:
            validate_unit_admission(contract["canonical_test_unit_admission"], contract.get("diagnostic_test_unit_pilots"))
        except ValueError:
            errors.append("canonical_test_unit_admission_policy_invalid")
    if "persisted_test_unit_reuse" in contract:
        from tools.core.distribution_unit_input_identity import validate_persisted_unit_policy as validate_policy

        try:
            validate_policy(contract["persisted_test_unit_reuse"], contract.get("diagnostic_test_unit_pilots"))
        except ValueError:
            errors.append("persisted_test_unit_reuse_policy_invalid")
    meta = contract.get("meta") if isinstance(contract.get("meta"), Mapping) else {}
    if meta.get("kind") != "release_validation_dependency_contract":
        errors.append("meta.kind_invalid")
    if meta.get("version") != "v1":
        errors.append("meta.version_invalid")
    if meta.get("authority") != "reuse_invalidation_only_no_release_or_publication_authority":
        errors.append("meta.authority_invalid")
    projection_policy = contract.get("completed_dependency_input_projection")
    if "completed_dependency_input_projection" in contract and (
        not isinstance(projection_policy, Mapping)
        or set(projection_policy) != {"version", "authority", "default_role"}
        or not isinstance(projection_policy.get("version"), str)
        or not projection_policy.get("version")
        or projection_policy.get("authority") != "completed_identity_only_no_gate_or_checkpoint_relaxation"
        or projection_policy.get("default_role") != "full_evidence"
    ):
        errors.append("completed_dependency_input_projection_invalid")
    try:
        foreign = _foreign_contracts(root, contract)
    except ValueError as exc:
        return [*errors, f"foreign_authority:{exc}"]

    proof_steps = foreign["proof_steps"].get("steps")
    proof_steps = proof_steps if isinstance(proof_steps, list) else []
    step_rows = {
        str(row.get("id") or ""): row
        for row in proof_steps
        if isinstance(row, Mapping) and str(row.get("id") or "")
    }
    if len(step_rows) != len(proof_steps):
        errors.append("proof_steps_not_unique_or_complete")
    domain_map = _proof_domain_map(foreign["proof_scope"])
    if set(domain_map) != set(step_rows) or any(not value for value in domain_map.values()):
        errors.append("proof_domain_partition_mismatch")

    validation = contract.get("validation") if isinstance(contract.get("validation"), Mapping) else {}
    required_dispositions = validation.get("required_dispositions")
    if not isinstance(required_dispositions, list) or set(map(str, required_dispositions)) != _DISPOSITIONS:
        errors.append("required_dispositions_mismatch")
    rows = contract.get("step_dispositions")
    if not isinstance(rows, Mapping) or set(map(str, rows)) != _DISPOSITIONS:
        errors.append("step_disposition_groups_mismatch")
    flattened: list[str] = []
    if isinstance(rows, Mapping):
        for disposition in sorted(_DISPOSITIONS):
            values = rows.get(disposition)
            if not isinstance(values, list) or len(values) != len(set(map(str, values))):
                errors.append(f"step_disposition_invalid:{disposition}")
                continue
            flattened.extend(map(str, values))
    if len(flattened) != len(set(flattened)):
        errors.append("step_dispositions_overlap")
    if set(flattened) != set(step_rows):
        errors.append("step_dispositions_not_exact_proof_step_partition")

    disposition_map = disposition_by_step(contract)
    shared_steps = {
        step_id
        for step_id, row in step_rows.items()
        if isinstance(row.get("evidence_from_dependency"), Mapping)
    }
    declared_shared = {
        step_id
        for step_id, disposition in disposition_map.items()
        if disposition == "same_invocation_shared_producer"
    }
    if shared_steps != declared_shared:
        errors.append("same_invocation_step_set_mismatch")
    reuse = foreign["proof_scope"].get("evidence_reuse")
    fresh_domains = {
        str(value)
        for value in (reuse.get("always_fresh_domains", []) if isinstance(reuse, Mapping) else [])
    }
    expected_fresh = {
        step_id for step_id, domain_id in domain_map.items() if domain_id in fresh_domains
    }
    declared_fresh = {
        step_id for step_id, disposition in disposition_map.items() if disposition == "always_fresh"
    }
    incremental_families = set(validation.get("engine_test_shard_step_ids", [])) if contract.get("canonical_family_file_admission") else set()
    expected_fresh.update(incremental_families)
    if expected_fresh != declared_fresh:
        errors.append("always_fresh_step_set_mismatch")
    if (
        validation.get("engine_test_sharding_status")
        != "deterministic_exact_union_proof_family_steps_active_global_reuse_disabled"
    ):
        errors.append("engine_test_sharding_status_invalid")
    aggregate_step_id = str(validation.get("engine_test_aggregate_step_id") or "")
    partition = foreign["test_inventory"].get("partition")
    execution_order = (
        partition.get("execution_order") if isinstance(partition, Mapping) else None
    )
    expected_shards = (
        [f"engine_contract_tests_{family}" for family in map(str, execution_order)]
        if isinstance(execution_order, list)
        else []
    )
    declared_shards = validation.get("engine_test_shard_step_ids")
    if aggregate_step_id != "engine_contract_tests":
        errors.append("engine_test_aggregate_step_id_invalid")
    if not expected_shards or declared_shards != expected_shards:
        errors.append("engine_test_shard_step_ids_invalid")
    if disposition_map.get("engine_contract_tests") != "global_source_fingerprint_until_mapped":
        errors.append("engine_contract_tests_must_remain_global_until_semantic_shard_closures_exist")
    for shard_step_id in expected_shards:
        if disposition_map.get(shard_step_id) != ("always_fresh" if shard_step_id in incremental_families else "global_source_fingerprint_until_mapped"):
            errors.append(
                f"engine_test_shard_must_remain_global_until_semantic_closure_exists:{shard_step_id}"
            )

    engine_paths = contract.get("semantic_reuse_engine_paths")
    if not isinstance(engine_paths, list) or len(engine_paths) != len(set(map(str, engine_paths))):
        errors.append("semantic_reuse_engine_paths_invalid")
    else:
        declared_engine_paths = {str(value) for value in engine_paths}
        if not _REQUIRED_SEMANTIC_REUSE_ENGINE_PATHS.issubset(declared_engine_paths):
            errors.append("semantic_reuse_engine_paths_incomplete")
        for value in engine_paths:
            relative = _safe_relative_path(value)
            path = _resolve_under_root(root, relative or "")
            if relative is None or path is None:
                errors.append(f"semantic_reuse_engine_path_unsafe:{value}")
            elif not path.is_file():
                errors.append(f"semantic_reuse_engine_path_missing:{relative}")

    taxonomy_rows = foreign["source_layers"].get("layers")
    taxonomy_ids = {
        str(row.get("id") or "")
        for row in (taxonomy_rows if isinstance(taxonomy_rows, list) else [])
        if isinstance(row, Mapping) and str(row.get("id") or "")
    }
    closures = contract.get("semantic_closures")
    closures = closures if isinstance(closures, Mapping) else {}
    reviewed = validation.get("reviewed_semantic_step_ids")
    reviewed_ids = {str(value) for value in reviewed} if isinstance(reviewed, list) else set()
    declared_reviewed = {
        step_id for step_id, disposition in disposition_map.items() if disposition == "semantic_closure_reviewed"
    }
    if reviewed_ids != declared_reviewed or set(map(str, closures)) != reviewed_ids:
        errors.append("reviewed_semantic_step_set_mismatch")
    if not set(_REVIEWED_SEMANTIC_CLOSURE_FLOORS) <= reviewed_ids:
        errors.append("reviewed_semantic_step_hard_floor_mismatch")
    for step_id in sorted(reviewed_ids):
        row = closures.get(step_id)
        if not isinstance(row, Mapping):
            errors.append(f"semantic_closure_missing:{step_id}")
            continue
        hard_floor = _reviewed_input_floor(step_id, row, step_rows.get(step_id, {}))
        if not isinstance(hard_floor, Mapping):
            errors.append(f"semantic_closure_hard_floor_missing:{step_id}")
            continue
        if row.get("review_status") != "reviewed":
            errors.append(f"semantic_closure_not_reviewed:{step_id}")
        if row.get("proof_domain") != domain_map.get(step_id):
            errors.append(f"semantic_closure_proof_domain_mismatch:{step_id}")
        if "dependency_input_roles" in row:
            roles = row["dependency_input_roles"]
            if not isinstance(roles, Mapping) or any(
                not isinstance(key, str) or not key or not isinstance(role, str) or not role
                for key, role in roles.items()
            ):
                errors.append(f"semantic_closure_dependency_input_roles_invalid:{step_id}")
        if row.get("transitive_local_python_imports") is not True:
            errors.append(f"semantic_closure_transitive_imports_required:{step_id}")
        needs_expansions = bool(hard_floor.get("contract_path_expansions"))
        if row.get("require_contract_path_expansions") is not needs_expansions:
            errors.append(f"semantic_closure_contract_expansions_required:{step_id}")
        if row.get("startup_configuration_tree") != hard_floor.get("startup_configuration_tree"):
            errors.append(f"semantic_closure_startup_inputs_invalid:{step_id}")
        text_paths = row.get("source_text_only_paths", [])
        if (not isinstance(text_paths, list)
                or any(not isinstance(path, str) for path in text_paths)
                or set(text_paths) != hard_floor.get("source_text_only_paths", set())
                or len(text_paths) != len(set(text_paths))):
            errors.append(f"semantic_closure_text_input_roles_invalid:{step_id}")
        allowed_layers = row.get("allowed_source_layers")
        allowed = {str(value) for value in allowed_layers} if isinstance(allowed_layers, list) else set()
        if not allowed or not allowed.issubset(taxonomy_ids):
            errors.append(f"semantic_closure_layer_foreign_key_invalid:{step_id}")
        exact_paths = row.get("exact_paths")
        if not isinstance(exact_paths, list) or not exact_paths:
            errors.append(f"semantic_closure_exact_paths_missing:{step_id}")
        else:
            declared_exact_paths = {str(value) for value in exact_paths}
            required_exact_paths = {
                str(value) for value in hard_floor.get("exact_paths", set())
            }
            for missing_path in sorted(required_exact_paths - declared_exact_paths):
                errors.append(
                    f"semantic_closure_required_seed_missing:{step_id}:{missing_path}"
                )
            for value in exact_paths:
                relative = _safe_relative_path(value)
                path = _resolve_under_root(root, relative or "")
                if relative is None or path is None:
                    errors.append(f"semantic_closure_path_unsafe:{step_id}:{value}")
                # Availability is an invocation-local input observation below.
                # One missing input must not revoke unrelated reviewed receipts.
        expansions = row.get("contract_path_expansions")
        if not isinstance(expansions, list) or (needs_expansions and not expansions):
            errors.append(f"semantic_closure_expansion_missing:{step_id}")
            continue
        if not needs_expansions and expansions:
            errors.append(f"semantic_closure_expansion_not_reviewed:{step_id}")
        declared_expansions = {
            (
                str(expansion.get("contract") or ""),
                str(expansion.get("json_pointer") or ""),
                str(expansion.get("path_field") or ""),
            )
            for expansion in expansions
            if isinstance(expansion, Mapping)
        }
        required_expansions = {
            tuple(str(part) for part in expansion)
            for expansion in hard_floor.get("contract_path_expansions", set())
        }
        for missing_expansion in sorted(required_expansions - declared_expansions):
            errors.append(
                "semantic_closure_required_expansion_missing:"
                f"{step_id}:{'|'.join(missing_expansion)}"
            )
        for expansion in expansions:
            if not isinstance(expansion, Mapping):
                errors.append(f"semantic_closure_expansion_invalid:{step_id}")
                continue
            relative = _safe_relative_path(expansion.get("contract"))
            path = _resolve_under_root(root, relative or "")
            if (relative is None or path is None
                    or (row.get("startup_configuration_tree") != _REVIEWED_STARTUP and not path.is_file())):
                errors.append(f"semantic_closure_expansion_contract_invalid:{step_id}")
            if hard_floor.get("manifest_selector_protocol") == "closed_json_pointer_paths_v1":
                if not _closed_manifest_selector_valid(expansion):
                    errors.append(f"semantic_closure_expansion_selector_invalid:{step_id}")
            elif expansion.get("json_pointer") != "/exact_path_rules/*/path" or expansion.get("path_field") != "path":
                errors.append(f"semantic_closure_expansion_selector_invalid:{step_id}")
    from tools.core.release_validation_source_recipe import validate_source_recipes
    errors.extend(validate_source_recipes(
        contract.get("source_recipes", {}), domain_map, disposition_map,
        family_context={"steps": step_rows, "inventory": foreign["test_inventory"],
                        "step_ids": validation.get("engine_test_shard_step_ids", []),
                        "file_admission_enabled": bool(incremental_families)}))
    errors.extend(native_observation_binding_errors(contract.get("source_recipes", {}), domain_map, step_rows))
    return sorted(set(errors))


def native_observation_binding_errors(recipes, domains, steps):
    """Validate cross-step observation relationships under the existing graph owner."""
    if not isinstance(recipes, Mapping):
        return []  # validate_source_recipes already refuses this input; do not mask it.
    if not isinstance(domains, Mapping) or not isinstance(steps, Mapping):
        return ["source_recipe_observation_graph_unavailable"]

    def step_row(step_id):
        row = steps.get(step_id)
        return row if isinstance(row, Mapping) else {}

    errors = []
    for step_id, recipe in recipes.items():
        if not isinstance(recipe, Mapping) or recipe.get("kind") != "source_input_recipe_v1":
            continue
        binding = recipe.get("native_observation_binding")
        if (not isinstance(binding, Mapping) or set(binding) != {"version", "prerequisite_step_id"}
                or binding.get("version") != "v1" or not isinstance(binding.get("prerequisite_step_id"), str)):
            continue  # The source-recipe owner reports malformed descriptor fields.
        prerequisite_id = binding["prerequisite_step_id"]
        consumer, prerequisite = step_row(step_id), step_row(prerequisite_id)
        roots = recipe.get("executable_python_roots", [])
        roots = set(roots) if isinstance(roots, list) and all(isinstance(p, str) for p in roots) else set()
        for row in (consumer, prerequisite):
            command = row.get("command", [])
            command = command if isinstance(command, list) else []
            scripts = {part for part in command if isinstance(part, str) and part.endswith(".py")}
            allowed = roots | {chr(36) + "{code_maps}/" + path for path in roots}
            if not scripts or not scripts.issubset(allowed):
                errors.append(f"source_recipe_observation_executable_unbound:{step_id}")
        pending, visited = [prerequisite_id], set()
        while pending:
            current = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            dependencies = step_row(current).get("depends_on", [])
            if isinstance(dependencies, list):
                pending.extend(value for value in dependencies if isinstance(value, str))
        if prerequisite_id == step_id or step_id in visited:
            errors.append(f"source_recipe_observation_cycle:{step_id}")
        dependencies = consumer.get("depends_on", [])
        modes = consumer.get("dependency_failure_modes", {})
        if not consumer or not prerequisite:
            errors.append(f"source_recipe_observation_step_missing:{step_id}")
        elif (not isinstance(dependencies, list) or prerequisite_id not in dependencies
              or not isinstance(modes, Mapping) or modes.get(prerequisite_id, "blocking") != "blocking"):
            errors.append(f"source_recipe_observation_dependency_not_blocking:{step_id}")
        if (consumer.get("fresh_artifact_required") is not True
                or prerequisite.get("fresh_artifact_required") is not True
                or not consumer.get("raw_artifact") or not prerequisite.get("raw_artifact")):
            errors.append(f"source_recipe_observation_fresh_artifact_required:{step_id}")
        # A prerequisite may legitimately validate SAGE itself while the consumer
        # validates SAGE-on-repository behavior; retain each declared proof domain.
        if not domains.get(prerequisite_id) or not domains.get(step_id):
            errors.append(f"source_recipe_observation_domain_unknown:{step_id}")
    return sorted(set(errors))


def _module_index(root: Path) -> dict[str, Path]:
    return build_local_python_module_index(
        root, excluded_parts={".git", ".tmp", "node_modules", "output", "__pycache__"})


def _module_name(path: Path, root: Path) -> tuple[str, bool]:
    relative = path.relative_to(root).with_suffix("")
    parts = list(relative.parts)
    is_package = bool(parts and parts[-1] == "__init__")
    if is_package:
        parts.pop()
    return ".".join(parts), is_package


def _relative_import_base(
    source_module: str,
    *,
    is_package: bool,
    level: int,
    module: str | None,
) -> str:
    parts = source_module.split(".") if is_package else source_module.split(".")[:-1]
    parent_hops = max(0, int(level or 0) - 1)
    if parent_hops:
        parts = parts[:-parent_hops]
    if module:
        parts.extend(str(module).split("."))
    return ".".join(part for part in parts if part)


def _call_name(node: ast.Call) -> str:
    target = node.func
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ""


def _literal_module_import(node: ast.Call) -> str | None:
    if _call_name(node) not in _LITERAL_MODULE_IMPORT_CALLS or not node.args:
        return None
    target = node.args[0]
    if (
        isinstance(target, ast.Constant)
        and isinstance(target.value, str)
        and target.value
        and not target.value.startswith(".")
    ):
        return target.value
    return None


def _package_initializers(path: Path, *, root: Path, index: Mapping[str, Path]) -> tuple[set[Path], list[str]]:
    initializers: set[Path] = set()
    risks: list[str] = []
    for parent in path.parents:
        if parent == root:
            break
        initializer = parent / "__init__.py"
        if initializer == path:
            continue
        try:
            mode = initializer.stat().st_mode
        except FileNotFoundError:
            package = ".".join(parent.relative_to(root).parts)
            shadow = index.get(package)
            if shadow is not None and shadow.name != "__init__.py":
                risks.append(f"namespace_parent_shadowed_by_module:{package}")
            continue
        except OSError as exc:
            risks.append(f"package_initializer_unavailable:{type(exc).__name__}")
            continue
        if not stat.S_ISREG(mode):
            risks.append(f"package_initializer_not_regular:{initializer.relative_to(root).as_posix()}")
        else:
            initializers.add(initializer)
    return initializers, risks



def _local_namespace_package_exists(
    module: str, *, root: Path, module_index: Mapping[str, Path],
) -> bool:
    """A real confined namespace directory can supply a module, its parent cannot."""
    parts = module.split(".")
    if not parts or any(not part.isidentifier() for part in parts):
        return False
    for end in range(1, len(parts) + 1):
        parent = module_index.get(".".join(parts[:end]))
        if parent is not None and parent.name != "__init__.py":
            return False
    relative = "/".join(parts)
    try:
        path = _resolve_under_root(root, relative)
        return path == root / relative and path.is_dir()
    except (OSError, RuntimeError):
        return False


def _local_python_import_closure(
    seeds: set[Path],
    *,
    root: Path,
    module_index: Mapping[str, Path] | None = None,
    import_nodes: dict[str, tuple[ast.AST, ...]] | None = None,
    captured_program: dict[Path, bytes] | None = None,
) -> tuple[set[Path], list[str]]:
    index = dict(module_index or _module_index(root))
    pending = sorted((path for path in seeds if path.suffix == ".py"), reverse=True)
    visited: set[Path] = set()
    risks: list[str] = []
    while pending:
        path = pending.pop()
        if path in visited:
            continue
        try:
            resolved = _resolve_under_root(root, path.relative_to(root).as_posix())
        except (OSError, RuntimeError):
            resolved = None
        if resolved is None or resolved != path:
            risks.append(f"local_import_outside_or_aliased_root:{path.relative_to(root).as_posix()}")
            continue
        visited.add(path)
        initializers, package_risks = _package_initializers(path, root=root, index=index)
        pending.extend(initializers - visited)
        risks.extend(package_risks)
        try:
            source = path.read_bytes()
            if captured_program is not None:
                captured_program[path] = source
            digest = hashlib.sha256(source).hexdigest()
            nodes = import_nodes.get(digest) if import_nodes is not None else None
            if nodes is None:
                tree = ast.parse(source.decode("utf-8"), filename=path.as_posix())
                nodes = tuple(node for node in ast.walk(tree)
                              if isinstance(node, (ast.Import, ast.ImportFrom))
                              or (isinstance(node, ast.Call) and _call_name(node) in _DYNAMIC_IMPORT_CALLS))
                if import_nodes is not None:
                    import_nodes[digest] = nodes
        except (OSError, UnicodeError, SyntaxError) as exc:
            risks.append(f"python_parse_failed:{path.relative_to(root).as_posix()}:{type(exc).__name__}")
            continue
        source_module, is_package = _module_name(path, root)
        for node in nodes:
            if isinstance(node, ast.Call) and _call_name(node) in _DYNAMIC_IMPORT_CALLS:
                literal_module = _literal_module_import(node)
                if literal_module:
                    target = index.get(literal_module)
                    if target is not None:
                        if target not in visited:
                            pending.append(target)
                    elif literal_module.startswith("tools"):
                        risks.append(
                            "unresolved_local_import:"
                            f"{path.relative_to(root).as_posix()}:{literal_module}"
                        )
                else:
                    risks.append(
                        f"dynamic_import_risk:{path.relative_to(root).as_posix()}:"
                        f"{getattr(node, 'lineno', 0)}:{_call_name(node)}"
                    )
            candidates: list[tuple[str, bool]] = []
            if isinstance(node, ast.Import):
                candidates.extend((alias.name, True) for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                base = (
                    _relative_import_base(
                        source_module,
                        is_package=is_package,
                        level=node.level,
                        module=node.module,
                    )
                    if node.level
                    else str(node.module or "")
                )
                if base:
                    candidates.append((base, bool(node.level or base.startswith("tools"))))
                    candidates.extend(
                        (f"{base}.{alias.name}", False)
                        for alias in node.names
                        if alias.name != "*"
                    )
                elif node.level:
                    risks.append(
                        f"unresolved_local_import:{path.relative_to(root).as_posix()}:{getattr(node, 'lineno', 0)}"
                    )
            for module, required_local in candidates:
                target = index.get(module)
                if target is not None and target not in visited:
                    pending.append(target)
                elif required_local and module.startswith("tools") and module not in index:
                    if not _local_namespace_package_exists(module, root=root, module_index=index):
                        risks.append(
                            f"unresolved_local_import:{path.relative_to(root).as_posix()}:{module}"
                        )
    return visited, sorted(set(risks))


def _closed_manifest_selector_valid(expansion: Any) -> bool:
    """Validate the finite JSON selector declared by a pinned v2 input review."""
    if (not isinstance(expansion, Mapping)
            or not {"contract", "json_pointer", "path_field"} <= set(expansion)
            or set(expansion) - {"contract", "json_pointer", "path_field", "path_template", "source_files"}
            or _safe_relative_path(expansion.get("contract")) is None):
        return False
    if "source_files" in expansion and (
            expansion["source_files"] not in ("*.py", "**/*.py")
            or "path_template" in expansion or expansion["path_field"] != "*"
            or not isinstance(expansion["json_pointer"], str)
            or "*" in expansion["json_pointer"].rsplit("/", 1)[0]):
        return False
    template = expansion.get("path_template", "{value}")
    if (not isinstance(template, str) or len(template) > 1024 or template.count("{value}") != 1
            or "{" in template.replace("{value}", "") or "}" in template.replace("{value}", "")
            or _safe_relative_path(template.replace("{value}", "member")) is None):
        return False
    pointer = expansion.get("json_pointer")
    if (not isinstance(pointer, str) or not pointer.startswith("/")
            or len(pointer) > 1024 or len(pointer.split("/")) > 33
            or re.search(r"~(?![01])", pointer)):
        return False
    parts = pointer.split("/")[1:]
    return (all(part and ("*" not in part or part == "*") for part in parts)
            and expansion.get("path_field") == parts[-1].replace("~1", "/").replace("~0", "~"))


def _closed_manifest_values(payload: Any, pointer: str) -> list[Any]:
    """Select declared values without evaluating code or inferring path roles."""
    values = [payload]
    wildcard_branch = False
    for token in pointer.split("/")[1:]:
        part = token.replace("~1", "/").replace("~0", "~")
        selected = []
        for value in values:
            if part == "*" and isinstance(value, dict):
                selected.extend(value[key] for key in sorted(value))
            elif part == "*" and isinstance(value, list):
                selected.extend(value)
            elif isinstance(value, dict) and part in value:
                selected.append(value[part])
            elif (isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]*", part)
                  and int(part) < len(value)):
                selected.append(value[int(part)])
            else:
                # Heterogeneous manifest rows may omit the selected field.
                # The complete manifest bytes remain an input. Missing roots
                # still refuse; present non-path values refuse at acquisition.
                if not wildcard_branch:
                    raise ValueError("closed_manifest_pointer_missing_or_wrong_type")
        values = selected
        wildcard_branch = wildcard_branch or part == "*"
    return values


def _checked_input(root: Path, relative: str) -> Path:
    """Keep lexical identity, including intermediate directories, for every input."""
    if not isinstance(relative, str) or relative in ("", ".") or _safe_relative_path(relative) != relative:
        raise ValueError("reviewed_input_unsafe")
    current = root
    for part in Path(relative).parts:
        current = current / part
        state = current.lstat()
        if stat.S_ISLNK(state.st_mode) or getattr(state, "st_file_attributes", 0) & 0x400:
            raise ValueError("reviewed_input_alias")
    return current


def _python_source_members(root: Path, values: list[Any], pattern: str) -> set[Path]:
    """Mirror only the two reviewed Python scan forms, without glob error suppression."""
    if not values or pattern not in ("*.py", "**/*.py") or len(values) > 2048:
        raise ValueError("source_scan_declaration_invalid")
    pending = {_checked_input(root, value) for value in values}
    visited: set[Path] = set()
    members: set[Path] = set()
    total_bytes = entries_seen = 0
    while pending:
        directory = pending.pop()
        visited.add(directory)
        with os.scandir(directory) as entries:
            for entry in entries:
                entries_seen += 1
                if entries_seen > 8192:
                    raise ValueError("source_scan_entry_limit")
                state = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(state.st_mode) or getattr(state, "st_file_attributes", 0) & 0x400:
                    raise ValueError("source_scan_alias")
                path = Path(entry.path)
                if stat.S_ISDIR(state.st_mode):
                    if path.match("*.py"):
                        raise ValueError("source_scan_nonregular_member")
                    if pattern == "**/*.py" and path not in visited:
                        pending.add(path)
                elif path.match("*.py"):
                    if not stat.S_ISREG(state.st_mode):
                        raise ValueError("source_scan_nonregular_member")
                    members.add(path)
                    total_bytes += state.st_size
                    if len(members) > 2048 or total_bytes > 64 * 1024 * 1024:
                        raise ValueError("source_scan_input_limit")
    if not members:
        raise ValueError("source_scan_empty")
    return members


def _expanded_paths(
    closure: Mapping[str, Any],
    *,
    root: Path,
) -> tuple[set[Path], list[str]]:
    paths: set[Path] = set()
    reasons: list[str] = []
    expansions = closure.get("contract_path_expansions")
    if "recursive_python_text_roots" in closure:
        try:
            paths.update(_python_source_members(root, closure["recursive_python_text_roots"], "**/*.py"))
        except (ValueError, OSError):
            reasons.append("literal_python_source_tree_unavailable")
    for expansion in expansions if isinstance(expansions, list) else []:
        if not isinstance(expansion, Mapping):
            reasons.append("contract_path_expansion_invalid")
            continue
        relative = _safe_relative_path(expansion.get("contract"))
        contract_path = _resolve_under_root(root, relative or "")
        if contract_path is None or not contract_path.is_file():
            reasons.append(f"contract_path_expansion_missing:{relative or 'unsafe'}")
            continue
        paths.add(contract_path)
        extended = (isinstance(closure.get("reviewed_input_contract"), Mapping)
                    and closure["reviewed_input_contract"].get("schema") == "nexora_reviewed_python_step_inputs_v2")
        if extended and not _closed_manifest_selector_valid(expansion):
            reasons.append(f"contract_path_expansion_selector_unsupported:{relative}")
            continue
        if extended:
            try:
                _checked_input(root, expansion["contract"])
            except (OSError, ValueError):
                reasons.append(f"contract_path_expansion_unsafe:{relative}")
                continue
        if not extended and (expansion.get("json_pointer") != "/exact_path_rules/*/path" or expansion.get("path_field") != "path"):
            reasons.append(f"contract_path_expansion_selector_unsupported:{relative}")
            continue
        try:
            payload = _load_json(contract_path, label=f"expansion contract {relative}")
        except ValueError as exc:
            reasons.append(f"contract_path_expansion_unreadable:{relative}:{exc}")
            continue
        if extended:
            try:
                values = _closed_manifest_values(payload, expansion["json_pointer"])
                if "source_files" in expansion:
                    parent = expansion["json_pointer"].rsplit("/", 1)[0]
                    roots = _closed_manifest_values(payload, parent) if parent else [payload]
                    if len(roots) != 1 or not isinstance(roots[0], list) or roots[0] != values:
                        raise ValueError("source_scan_expected_list")
                    paths.update(_python_source_members(root, values, expansion["source_files"]))
                    continue
            except (ValueError, OSError):
                reasons.append(f"contract_path_expansion_rows_missing:{relative}")
                continue
        else:
            rows = payload.get("exact_path_rules")
            if not isinstance(rows, list):
                reasons.append(f"contract_path_expansion_rows_missing:{relative}")
                continue
            values = [row.get("path") if isinstance(row, Mapping) else None for row in rows]
        for value in values:
            if extended and not isinstance(value, str):
                reasons.append("expanded_path_value_not_string")
                continue
            if extended and isinstance(value, str):
                if not value or _safe_relative_path(value) != value:
                    reasons.append(f"expanded_path_unsafe:{value}")
                    continue
                # This is literal substitution in a reviewed path declaration,
                # never format evaluation, command construction or code loading.
                value = expansion.get("path_template", "{value}").replace("{value}", value)
            expanded_relative = _safe_relative_path(value)
            expanded = _resolve_under_root(root, expanded_relative or "")
            if expanded_relative is None or expanded is None:
                reasons.append(f"expanded_path_unsafe:{value}")
            elif not expanded.is_file():
                reasons.append(f"expanded_path_missing:{expanded_relative}")
            elif extended:
                try:
                    paths.add(_checked_input(root, expanded_relative))
                except (ValueError, OSError):
                    reasons.append(f"expanded_path_unsafe:{expanded_relative}")
            else:
                paths.add(expanded)
    return paths, sorted(set(reasons))


def _file_rows(paths: set[Path], *, root: Path,
               captured: dict[str, bytes] | None = None,
               program: Mapping[Path, bytes] | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(paths, key=lambda item: item.relative_to(root).as_posix()):
        content = program[path] if program is not None and path in program else path.read_bytes()
        if captured is not None:
            captured[path.relative_to(root).as_posix()] = content
        rows.append(
            {
                "path": path.relative_to(root).as_posix(),
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
            }
        )
    return rows


def _reviewed_completed_policy_material(step_id, payload, engine_rows):
    """Project implicit policy inputs after validation. Raw reads always bind."""
    projected = dict(payload)
    descriptor = payload[_COMPLETED_POLICY_KEY]
    native_key = "canonical_family_native_fixture_inputs"
    validation = payload["validation"]
    independent = (
        step_id in payload["semantic_closures"]
        and step_id not in validation.get("engine_test_shard_step_ids", ())
        and step_id != validation.get("engine_test_aggregate_step_id")
        and step_id not in payload.get("source_recipes", {})
    )
    launch = payload.get("family_runtime_input_capture")
    scoped_launch = independent and descriptor == _SCOPED_LAUNCH_DESCRIPTOR and launch is not None
    if scoped_launch:
        # Keep the inventory, authority, protocol, limits and future fields.
        # All actual pins passed the current startup gate before projection.
        projected["family_runtime_input_capture"] = {
            **launch, "startup_source_modules": sorted(launch["startup_source_modules"]),
        }
    if (independent and descriptor in (_SCOPED_FIXTURE_DESCRIPTOR, _SCOPED_LAUNCH_DESCRIPTOR)
            and native_key in payload):
        # These rows select child inputs only inside canonical family execution.
        # Whole-policy validity is checked before projection. Preserve the format,
        # unrecognized controls and the presence of the native policy itself.
        projected[native_key] = {key: value for key, value in payload[native_key].items()
                                 if key not in {"programs", "inputs", "owned_source_programs"}}
    for key in ("semantic_closures", "source_recipes"):
        if key in payload:
            rows = payload[key]
            projected[key] = {step_id: rows[step_id]} if step_id in rows else {}
    projected["step_dispositions"] = {
        disposition: [step_id] if step_id in values else []
        for disposition, values in payload["step_dispositions"].items()
    }
    projected["validation"] = dict(payload["validation"], reviewed_semantic_step_ids=[step_id])
    policy_sha256 = canonical_sha256(projected)
    rows = []
    for row in engine_rows:
        path = row["path"]
        if path == _DEPENDENCY_CONTRACT_RELATIVE:
            rows.append({"path": path, "role": "reviewed_completed_policy_projection",
                         "sha256": policy_sha256})
        elif scoped_launch and path in _FAMILY_EXECUTION_ENGINES:
            rows.append({"path": path, "role": "family_execution_only"})
        else:
            rows.append(row)
    return {
        "policy_sha256": policy_sha256,
        "engine_sha256": canonical_sha256({
            "identity_schema": descriptor["schema"],
            "semantic_dependency_contract_sha256": policy_sha256, "files": rows,
        }),
    }


def resolve_local_python_import_closure(
    exact_paths: list[str] | tuple[str, ...] | set[str],
    *,
    root: Path = CODE_MAPS_DIR,
) -> dict[str, Any]:
    """Resolve one fail-closed local Python import closure for another owner.

    This is intentionally a source-identity helper, not evidence or release
    authority.  Unsafe/missing seeds, unresolved local imports, dynamic imports
    and parse failures remain explicit blocking reasons for the caller.
    """

    root = root.resolve()
    seeds: set[Path] = set()
    reasons: list[str] = []
    for value in exact_paths:
        relative = _safe_relative_path(value)
        path = _resolve_under_root(root, relative or "")
        if relative is None or path is None:
            reasons.append(f"closure_seed_unsafe:{value}")
        elif not path.is_file():
            reasons.append(f"closure_seed_missing:{relative}")
        elif path.suffix != ".py":
            reasons.append(f"closure_seed_not_python:{relative}")
        else:
            seeds.add(path)

    resolved: set[Path] = set()
    if seeds and not reasons:
        resolved, import_reasons = _local_python_import_closure(seeds, root=root)
        reasons.extend(import_reasons)
    try:
        rows = _file_rows(resolved, root=root) if resolved else []
    except OSError as exc:
        rows = []
        reasons.append(f"closure_file_identity_unavailable:{type(exc).__name__}")
    return {
        "status": "BLOCKED" if reasons else "COMPLETE",
        "paths": [row["path"] for row in rows],
        "files": rows,
        "content_sha256": canonical_sha256(rows),
        "reasons": sorted(set(reasons)),
        "authority": "source_dependency_identity_only_no_evidence_or_release_authority",
    }


def _global_fallback(
    step_id: str,
    disposition: str,
    reasons: list[str],
    *,
    root: Path,
    contract_sha256: str,
    fallback_fingerprint: Callable[[], str] | None = None,
) -> dict[str, Any]:
    fingerprint = (fallback_fingerprint() if fallback_fingerprint is not None
                   else str(source_state_identity(root).get("fingerprint") or ""))
    return {
        "step_id": step_id,
        "disposition": disposition,
        "reuse_eligible": False,
        "identity_mode": "global_source_fingerprint_execute",
        "source_dependency_sha256": fingerprint,
        "semantic_dependency_contract_sha256": contract_sha256,
        "closure": {"paths": [], "layers": [], "file_count": 0},
        "reasons": sorted(set(reasons)) or ["global_source_fingerprint_required"],
    }


def _completed_dependency_input_plan(step_id, closure, payload, root, contract_sha256):
    """Compile optional reviewed roles; unknown coverage retains full evidence."""
    if "dependency_input_roles" not in closure:
        return None  # Legacy declarations incur no extra authority read.
    plan = {
        "mode": "full_evidence", "roles": {}, "reasons": [],
        "semantic_dependency_contract_sha256": contract_sha256,
        "dependency_contract_sha256": "",
    }
    try:
        relative = _safe_relative_path(payload["authorities"]["proof_steps"])
        path = _resolve_under_root(root, relative or "")
        steps = _load_json(path, label="dependency role steps")["steps"] if path else []
        step = next(row for row in steps if row.get("id") == step_id)
        dependencies = step.get("depends_on", [])
        plan["roles"] = {dependency: "full_evidence" for dependency in dependencies}
        plan["dependency_contract_sha256"] = canonical_sha256({
            "depends_on": dependencies,
            "dependency_failure_modes": step.get("dependency_failure_modes", {}),
        })
    except (OSError, ValueError, TypeError, KeyError, StopIteration, AttributeError):
        plan["reasons"] = ["dependency_role_step_unavailable"]
        return plan
    policy = payload.get("completed_dependency_input_projection")
    roles = closure["dependency_input_roles"]
    if not isinstance(policy, Mapping) or policy.get("version") != "v1":
        plan["reasons"] = ["dependency_role_protocol_absent_or_unsupported"]
    elif not isinstance(roles, Mapping) or set(roles) != set(dependencies):
        plan["reasons"] = ["dependency_roles_not_exact_direct_dependency_set"]
    elif any(role not in {"full_evidence", "prerequisite_only"} for role in roles.values()):
        plan["reasons"] = ["dependency_role_unclassified_or_unsupported"]
    else:
        from tools.core.release_proof_steps import dependency_failure_mode

        try:
            nonblocking = any(
                role == "prerequisite_only" and dependency_failure_mode(step, dependency) != "blocking"
                for dependency, role in roles.items())
        except ValueError:
            plan["reasons"] = ["dependency_failure_policy_unavailable"]
            return plan
        if any(role == "prerequisite_only" and disposition_by_step(payload).get(dependency) == "same_invocation_shared_producer"
               for dependency, role in roles.items()):
            plan["reasons"] = ["same_invocation_dependency_retains_full_evidence"]
        elif nonblocking:
            plan["reasons"] = ["advisory_dependency_retains_full_evidence"]
        else:
            plan.update(mode="reviewed_prerequisite_roles_v1", roles=dict(roles),
                        reasons=["reviewed_direct_dependency_roles_complete"])
    return plan


def _startup_configuration_paths(root: Path, profile: str = _FULL_STARTUP) -> tuple[set[Path], list[str], list[str]]:
    """Bind conservative startup data without running its compiler or loaders."""
    if any(value and (key.startswith("CODEMAPS_TARGET_") or key in {
            "CODEMAPS_TOPOLOGY_MODE", "CODEMAPS_EXTERNAL_RUN_ID"})
           for key, value in os.environ.items()):
        return set(), [], ["startup_external_context_not_reviewed"]
    config = root / "config"
    files: set[Path] = set()
    directories: list[str] = []
    if profile not in (_FULL_STARTUP, _REVIEWED_STARTUP):
        return set(), [], ["startup_configuration_profile_invalid"]
    scoped = profile == _REVIEWED_STARTUP
    pending = [] if scoped else [config]
    total_bytes = 0
    try:
        if scoped:
            files.update(_checked_input(root, name) for name in _STARTUP_INPUTS)
        while pending:
            directory = pending.pop()
            state = directory.lstat()
            if stat.S_ISLNK(state.st_mode) or getattr(state, "st_file_attributes", 0) & 0x400:
                return set(), [], ["startup_configuration_alias_not_reviewed"]
            directories.append(directory.relative_to(root).as_posix())
            if len(directories) + len(files) > 2048:
                return set(), [], ["startup_configuration_inventory_budget_exceeded"]
            with os.scandir(directory) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    state = path.lstat()
                    if (stat.S_ISLNK(state.st_mode)
                            or getattr(state, "st_file_attributes", 0) & 0x400):
                        return set(), [], ["startup_configuration_alias_not_reviewed"]
                    if stat.S_ISDIR(state.st_mode):
                        pending.append(path)
                    elif stat.S_ISREG(state.st_mode):
                        files.add(path)
                        total_bytes += state.st_size
                    else:
                        return set(), [], ["startup_configuration_nonregular_input"]
                    if len(pending) + len(directories) + len(files) > 2048 or total_bytes > 64 * 1024 * 1024:
                        return set(), [], ["startup_configuration_inventory_budget_exceeded"]
        manifest = config / "doctrines/manifest.json"
        if manifest in files:
            data = _load_json(manifest, label="startup doctrine manifest")
            rows = data.get("active_doctrines")
            if not isinstance(rows, list) or not rows or len(rows) > 2048:
                return set(), [], ["startup_doctrine_manifest_invalid"]
            for row in rows:
                value = row.get("path") if isinstance(row, Mapping) else None
                relative = _safe_relative_path(value)
                if scoped and relative and relative == value:
                    files.add(_checked_input(root, "config/doctrines/" + relative))
                elif scoped:
                    return set(), [], ["startup_doctrine_manifest_invalid"]
                target = (manifest.parent / relative).resolve() if relative else None
                if target not in files:
                    return set(), [], ["startup_doctrine_member_unavailable_or_unconfined"]
        if scoped:
            for path in files:
                state = path.lstat()
                if not stat.S_ISREG(state.st_mode):
                    return set(), [], ["startup_configuration_nonregular_input"]
                total_bytes += state.st_size
                if len(files) > 2048 or total_bytes > 64 * 1024 * 1024:
                    return set(), [], ["startup_configuration_inventory_budget_exceeded"]
    except (OSError, ValueError, UnicodeError) as exc:
        return set(), [], [f"startup_configuration_unavailable:{type(exc).__name__}"]
    return files, sorted(directories), []


def reviewed_source_inputs_current(projection: Mapping[str, Any], *, root: Path) -> dict[str, Any]:
    """Refuse reuse and baseline creation if mutable startup inputs drifted."""
    closure = projection.get("closure", {})
    if not isinstance(closure, Mapping):
        return {"matches": False, "reasons": ["reviewed_input_rows_missing"]}
    profile = closure.get("startup_configuration_tree", _FULL_STARTUP)
    paths, directories, reasons = _startup_configuration_paths(root, profile)
    if reasons:
        return {"matches": False, "reasons": reasons}
    try:
        expected = closure.get("paths", [])
        if not isinstance(expected, list) or not expected or any(not isinstance(row, Mapping) for row in expected):
            return {"matches": False, "reasons": ["reviewed_input_rows_missing"]}
        if profile == _REVIEWED_STARTUP:
            if not isinstance(closure.get("contract_path_expansions"), list):
                return {"matches": False, "reasons": ["reviewed_selectors_missing"]}
            expanded, errors = _expanded_paths(closure, root=root)
            if errors or _input_membership(paths, expanded, root) != closure.get("membership_sha256"):
                return {"matches": False, "reasons": errors or ["reviewed_membership_changed"]}
            paths.update(expanded)
        for row in expected:
            path = (_checked_input(root, row.get("path", "")) if profile == _REVIEWED_STARTUP
                    else _resolve_under_root(root, row.get("path", "")))
            if path is None:
                return {"matches": False, "reasons": ["reviewed_input_path_unavailable"]}
            paths.add(path)
        matches = (_file_rows(paths, root=root) == expected
                   and directories == closure.get("startup_configuration_directories"))
    except (OSError, ValueError, UnicodeError) as exc:
        return {"matches": False, "reasons": [f"reviewed_input_recheck_unavailable:{type(exc).__name__}"]}
    return {"matches": matches, "reasons": [] if matches else ["reviewed_source_inputs_changed"]}


def _input_membership(startup: set[Path], expanded: set[Path], root: Path) -> str:
    return canonical_sha256([sorted(path.relative_to(root).as_posix() for path in group)
                             for group in (startup, expanded)])


def _resolve_reviewed_step_dependency_identity(
    step_id: str,
    *,
    root: Path,
    payload: Mapping[str, Any],
    disposition: str,
    contract_sha256: str,
    module_index: Mapping[str, Path],
    fallback_fingerprint: Callable[[], str],
    completed_policy: Mapping[str, str] | None = None,
    import_nodes: dict[str, tuple[ast.AST, ...]] | None = None,
) -> dict[str, Any]:
    closures = payload.get("semantic_closures")
    closure = closures.get(step_id) if isinstance(closures, Mapping) else None
    if not isinstance(closure, Mapping):
        return _global_fallback(
            str(step_id),
            disposition,
            ["semantic_closure_missing"],
            root=root,
            contract_sha256=contract_sha256,
            fallback_fingerprint=fallback_fingerprint,
        )
    paths: set[Path] = set()
    reasons: list[str] = []
    startup = closure.get("startup_configuration_tree")
    for value in closure.get("exact_paths", []) if isinstance(closure.get("exact_paths"), list) else []:
        relative = _safe_relative_path(value)
        path = _resolve_under_root(root, relative or "")
        if relative is None or path is None:
            reasons.append(f"exact_path_unsafe:{value}")
        elif not path.is_file():
            reasons.append(f"exact_path_missing:{relative}")
        elif startup == _REVIEWED_STARTUP:
            try:
                paths.add(_checked_input(root, value))
            except (ValueError, OSError):
                reasons.append(f"exact_path_unsafe:{value}")
        else:
            paths.add(path)
    expanded, expansion_reasons = _expanded_paths(closure, root=root)
    paths.update(expanded)
    reasons.extend(expansion_reasons)
    text_paths = {root / value for value in closure.get("source_text_only_paths", [])}
    if closure.get("expanded_path_role") == "source_text":
        # Manifest members are read as data. A real import from an execution
        # root still traverses them and contributes to the reviewed program.
        # A tree may include its own validator. Explicit execution seeds
        # keep their role even when the program also reads them as text.
        text_paths.update(expanded - {root / value for value in closure.get("exact_paths", [])})
    program_paths = {path for path in paths - text_paths if path.suffix == ".py"}
    # One observation per executable supplies imports, the reviewed program
    # pin and file identity. Consumption still rechecks the live filesystem.
    captured_program: dict[Path, bytes] = {}
    if closure.get("transitive_local_python_imports") is True and not reasons:
        # Observed source text remains content-bound; only execution roots
        # seed import traversal. A real import can still reach a text input.
        imported, import_reasons = _local_python_import_closure(
            paths - text_paths,
            root=root,
            module_index=module_index,
            import_nodes=import_nodes,
            captured_program=captured_program,
        )
        paths.update(imported)
        program_paths.update(path for path in imported if path.suffix == ".py")
        reasons.extend(import_reasons)

    review = closure.get("reviewed_input_contract")
    if isinstance(review, Mapping) and not reasons:
        try:
            # Text-only source is still bound as data, and is never executed.
            if reviewed_program_sha256(program_paths, root=root, captured=captured_program) != review.get("program_sha256"):
                reasons.append("reviewed_program_changed_requires_input_review")
        except (KeyError, OSError, ValueError, UnicodeError) as exc:
            reasons.append(f"reviewed_program_unavailable:{type(exc).__name__}")

    startup_directories: list[str] = []
    membership = {}
    if startup is not None:
        startup_paths, startup_directories, startup_reasons = _startup_configuration_paths(root, startup)
        paths.update(startup_paths)
        reasons.extend(startup_reasons)
        if startup == _REVIEWED_STARTUP:
            membership = {
                "startup_configuration_tree": startup,
                "membership_sha256": _input_membership(startup_paths, expanded, root),
                "contract_path_expansions": closure["contract_path_expansions"],
                "reviewed_input_contract": {"schema": review["schema"]},
            }
            if "recursive_python_text_roots" in closure:
                membership["recursive_python_text_roots"] = list(closure["recursive_python_text_roots"])

    allowed_layers = {str(value) for value in closure.get("allowed_source_layers", [])}
    observed_layers: set[str] = set()
    for path in paths:
        layer, _ = classify_source_layer(path, root=root)
        observed_layers.add(layer)
        if layer == "unknown_or_review":
            reasons.append(f"closure_path_has_unknown_owner:{path.relative_to(root).as_posix()}")
        elif layer not in allowed_layers:
            reasons.append(
                f"closure_path_layer_not_declared:{path.relative_to(root).as_posix()}:{layer}"
            )
    if reasons:
        return _global_fallback(
            str(step_id),
            disposition,
            reasons,
            root=root,
            contract_sha256=contract_sha256,
            fallback_fingerprint=fallback_fingerprint,
        )

    try:
        rows = _file_rows(paths, root=root, program=captured_program)
    except (OSError, ValueError) as exc:
        return _global_fallback(step_id, disposition, [f"closure_input_unavailable:{type(exc).__name__}"],
                                root=root, contract_sha256=contract_sha256,
                                fallback_fingerprint=fallback_fingerprint)
    semantic_payload = {
            "step_id": step_id,
            "disposition": disposition,
            "dependency_contract_sha256": contract_sha256,
            "proof_domain": closure.get("proof_domain"),
            "review_status": closure.get("review_status"),
            "layers": sorted(observed_layers),
            "files": rows,
            "startup_configuration_directories": startup_directories,
            **membership,
        }
    semantic_identity = canonical_sha256(semantic_payload)
    result = {
        "step_id": step_id,
        "disposition": disposition,
        "reuse_eligible": True,
        "current_input_recheck_required": startup is not None,
        "identity_mode": "semantic_closure_content_identity",
        "source_dependency_sha256": semantic_identity,
        "semantic_dependency_contract_sha256": contract_sha256,
        "closure": {
            "paths": rows,
            "layers": sorted(observed_layers),
            "file_count": len(rows),
            "source_text_only_paths": list(closure.get("source_text_only_paths", [])),
            "startup_configuration_directories": startup_directories,
            **membership,
        },
        "reasons": ["reviewed_semantic_closure_complete"],
    }
    plan = _completed_dependency_input_plan(step_id, closure, payload, root, contract_sha256)
    if plan is not None:
        result["completed_dependency_input_plan"] = plan
    if completed_policy is not None:
        # Raw source/config rows are identical in both identities. In particular,
        # a full config-tree read still binds the raw dependency contract bytes.
        result["completed_policy_identity"] = {
            "schema": payload[_COMPLETED_POLICY_KEY]["schema"], "step_id": step_id,
            **completed_policy,
            "source_sha256": canonical_sha256({
                **semantic_payload,
                "dependency_contract_sha256": completed_policy["policy_sha256"],
                "identity_schema": payload[_COMPLETED_POLICY_KEY]["schema"],
            }),
        }
    return result


def build_release_validation_dependency_context(
    *,
    root: Path = CODE_MAPS_DIR,
    contract: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile all reviewed semantic closures once for one proof invocation."""
    @cache
    def fallback_fingerprint() -> str:
        # A local refusal forces execution. Every refused step can bind the
        # same whole-source observation during this one context compilation.
        return str(source_state_identity(root).get("fingerprint") or "")

    payload = dict(contract or load_release_validation_dependency_contract())
    contract_sha256 = canonical_sha256(payload)
    errors = validate_dependency_contract(payload, root=root)
    dispositions = disposition_by_step(payload)
    engine_rows: list[dict[str, Any]] = []
    captured_engine: dict[str, bytes] = {}
    if not errors:
        resolved_engine_paths: set[Path] = set()
        for value in payload.get("semantic_reuse_engine_paths", []):
            relative = _safe_relative_path(value)
            path = _resolve_under_root(root, relative or "")
            if relative is None or path is None or not path.is_file():
                errors.append(f"semantic_reuse_engine_path_unavailable:{value}")
            else:
                resolved_engine_paths.add(path)
        if not errors:
            engine_rows = _file_rows(resolved_engine_paths, root=root, captured=captured_engine)
    if not errors and _COMPLETED_POLICY_KEY in payload:
        from jsonschema import Draft202012Validator
        from jsonschema.exceptions import SchemaError, ValidationError

        try:
            captured_policy = json.loads(captured_engine[_DEPENDENCY_CONTRACT_RELATIVE])
            if canonical_sha256(captured_policy) != contract_sha256:
                errors.append("reviewed_completed_policy_capture_mismatch")
            schema = json.loads(captured_engine["config/schemas/release_validation_dependency_contract.schema.json"])
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(schema).validate(payload)
        except (SchemaError, ValidationError):
            errors.append("reviewed_completed_policy_schema_invalid")
        except (KeyError, ValueError, UnicodeError):
            errors.append("reviewed_completed_policy_capture_unavailable")
    engine_sha256 = (
        canonical_sha256(
            {
                "semantic_dependency_contract_sha256": contract_sha256,
                "files": engine_rows,
            }
        )
        if engine_rows and not errors
        else ""
    )
    # Structural policy/engine failures remain global. Input availability or a
    # stale program review is local to the affected step; keep the complete
    # diagnostic summary without poisoning other independently reviewed scopes.
    contract_errors = list(errors)
    structurally_complete = not errors and bool(engine_sha256)
    reviewed_identities: dict[str, dict[str, Any]] = {}
    if not errors:
        module_index = _module_index(root)
        # Cache parsing only. Re-read bytes and resolve package ownership for
        # every closure. No filesystem observation escapes this invocation.
        import_nodes: dict[str, tuple[ast.AST, ...]] = {}
        for step_id, disposition in sorted(dispositions.items()):
            if disposition != "semantic_closure_reviewed":
                continue
            identity = _resolve_reviewed_step_dependency_identity(
                step_id,
                root=root,
                payload=payload,
                disposition=disposition,
                contract_sha256=contract_sha256,
                module_index=module_index,
                fallback_fingerprint=fallback_fingerprint,
                import_nodes=import_nodes,
                completed_policy=(
                    _reviewed_completed_policy_material(step_id, payload, engine_rows)
                    if _COMPLETED_POLICY_KEY in payload else None
                ),
            )
            if "completed_policy_identity" in identity:
                completed = identity["completed_policy_identity"]
                completed.update(
                    full_contract_sha256=contract_sha256,
                    full_engine_sha256=engine_sha256,
                    full_source_sha256=identity["source_dependency_sha256"],
                )
                completed["binding_sha256"] = canonical_sha256(completed)
            reviewed_identities[step_id] = identity
            if identity.get("reuse_eligible") is not True:
                errors.extend(
                    f"semantic_closure_incomplete:{step_id}:{reason}"
                    for reason in identity.get("reasons", [])
                )
    valid_engine_sha = len(engine_sha256) == 64 and all(
        character in "0123456789abcdef" for character in engine_sha256
    )
    result = {
        "complete": not errors and valid_engine_sha,
        "structurally_complete": structurally_complete and valid_engine_sha,
        "contract_errors": sorted(set(contract_errors)),
        "source_root": str(root.resolve()),
        "semantic_dependency_contract_sha256": contract_sha256,
        "semantic_reuse_engine_sha256": engine_sha256,
        "step_dispositions": dispositions,
        "reviewed_step_identities": reviewed_identities,
        "errors": sorted(set(errors)),
    }
    if dependency_policy_is_current(result):
        bindings = {
            step_id: recipe["native_observation_binding"]["prerequisite_step_id"]
            for step_id, recipe in payload.get("source_recipes", {}).items()
            if isinstance(recipe, Mapping) and "native_observation_binding" in recipe
        }
        if bindings:
            result["native_observation_bindings"] = bindings
    if _COMPLETED_POLICY_KEY in payload:
        result[_COMPLETED_POLICY_KEY] = payload[_COMPLETED_POLICY_KEY]
    return result


def resolve_step_dependency_identity(
    step_id: str,
    *,
    root: Path = CODE_MAPS_DIR,
    contract: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    payload = dict(contract or load_release_validation_dependency_contract())
    context = build_release_validation_dependency_context(root=root, contract=payload)
    contract_sha256 = str(context.get("semantic_dependency_contract_sha256") or "")
    disposition = disposition_by_step(payload).get(str(step_id), "undeclared")
    errors = list(context.get("contract_errors", context.get("errors")) or [])
    if errors:
        return _global_fallback(
            str(step_id),
            disposition,
            [f"dependency_contract_invalid:{error}" for error in errors],
            root=root,
            contract_sha256=contract_sha256,
        )
    reviewed = context.get("reviewed_step_identities")
    if disposition == "semantic_closure_reviewed" and isinstance(reviewed, Mapping):
        identity = reviewed.get(str(step_id))
        if isinstance(identity, Mapping):
            return dict(identity)
    return _global_fallback(
        str(step_id),
        disposition,
        [
            "same_invocation_shared_evidence_required"
            if disposition == "same_invocation_shared_producer"
            else "fresh_execution_required"
            if disposition == "always_fresh"
            else "semantic_closure_not_reviewed"
            if disposition == "global_source_fingerprint_until_mapped"
            else "step_disposition_unknown"
        ],
        root=root,
        contract_sha256=contract_sha256,
    )


def observe_release_source_recipe(
    step_id: str, *, root: Path = CODE_MAPS_DIR, contract: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Observe a disabled recipe without granting native receipt reuse."""
    from tools.core.release_validation_source_recipe import (
        is_family_source_recipe, observe_family_source_recipe, observe_source_recipe, source_recipe_context_reasons,
    )
    selected = load_release_validation_dependency_contract() if contract is None else contract
    errors = [*validate_dependency_contract(selected, root=root), *source_recipe_context_reasons()]
    recipes = selected.get("source_recipes", {})
    recipe = recipes.get(step_id) if isinstance(recipes, Mapping) else None
    if is_family_source_recipe(recipe):
        return observe_family_source_recipe(step_id, root=root, contract=selected, errors=errors,
                                            python_resolver=resolve_local_python_import_closure)
    recipe = recipe if not errors else None
    closure = resolve_local_python_import_closure(recipe["executable_python_roots"], root=root) if recipe else None
    result = observe_source_recipe(step_id, root=root, recipe=recipe, python_closure=closure, errors=errors)
    if recipe and "native_observation_binding" in recipe:
        result["dependency_contract_sha256"] = canonical_sha256(selected)
    return result
