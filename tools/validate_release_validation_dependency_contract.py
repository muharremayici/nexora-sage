"""Validate release-proof semantic dependency and fail-closed reuse ownership."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.core.artifact_validator import ensure_against_schema
from tools.core.config import RAW_DIR, save_json_atomic
from tools.core.release_validation_dependencies import (
    CONTRACT_PATH,
    SCHEMA_PATH,
    disposition_by_step,
    load_release_validation_dependency_contract,
    build_release_validation_dependency_context,
    canonical_sha256,
    validate_dependency_contract,
)
from tools.core.release_validation_source_recipe import is_family_source_recipe, family_preparation_observation


REPORT_PATH = RAW_DIR / "release_validation_dependency_contract_validation.json"


def _check(check_id: str, ok: bool, details: Any) -> dict[str, Any]:
    return {"id": check_id, "ok": bool(ok), "details": details}


def run_validation(*, root: Path = ROOT) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    try:
        contract = load_release_validation_dependency_contract(
            root / "config" / "release_validation_dependency_contract.json"
        )
        ensure_against_schema(
            root
            / "config"
            / "schemas"
            / "release_validation_dependency_contract.schema.json",
            "release_validation_dependency_contract",
            contract,
        )
        checks.append(_check("contract_schema_valid", True, str(SCHEMA_PATH.relative_to(ROOT))))
    except Exception as exc:
        contract = {}
        checks.append(_check("contract_schema_valid", False, f"{type(exc).__name__}: {exc}"))

    if contract:
        errors = validate_dependency_contract(contract, root=root)
        checks.append(_check("contract_semantics_valid", not errors, errors or "semantic contract ok"))
        dispositions = disposition_by_step(contract)
        proof_contract = json.loads(
            (root / "config" / "release_proof_steps_contract.json").read_text(
                encoding="utf-8"
            )
        )
        expected_step_count = len(proof_contract.get("steps", []))
        counts: dict[str, int] = {}
        for disposition in dispositions.values():
            counts[disposition] = counts.get(disposition, 0) + 1
        family_recipes = {
            step_id: recipe for step_id, recipe in contract.get("source_recipes", {}).items()
            if is_family_source_recipe(recipe)
        }
        checks.append(_check(
            "family_recipe_observations_do_not_admit_reuse",
            all(recipe.get("native_reuse_enabled") is False
                and dispositions.get(step_id) == ("always_fresh" if contract.get("canonical_family_file_admission") else "global_source_fingerprint_until_mapped")
                and (not contract.get("canonical_family_file_admission") or recipe.get("runtime_input_contract") == "/family_runtime_input_capture")
                for step_id, recipe in family_recipes.items()),
            {"declared_family_observers": len(family_recipes)},
        ))
        declared_input_errors = family_preparation_observation(contract, root=root)["errors"]
        checks.append(_check("family_declared_inputs_are_available_without_execution",
                             not declared_input_errors, declared_input_errors))
        checks.append(
            _check(
                "all_release_steps_have_one_explicit_disposition",
                len(dispositions) == expected_step_count and "duplicate" not in counts,
                {
                    "step_count": len(dispositions),
                    "expected_step_count": expected_step_count,
                    "counts": counts,
                },
            )
        )
        checks.append(
            _check(
                "engine_suite_stays_global_until_exact_shards_exist",
                dispositions.get("engine_contract_tests")
                == "global_source_fingerprint_until_mapped",
                dispositions.get("engine_contract_tests"),
            )
        )
        try:
            dependency_context = build_release_validation_dependency_context(root=root, contract=contract)
            reviewed_steps = {
                step_id: dependency_context.get("reviewed_step_identities", {}).get(step_id, {})
                for step_id in contract["validation"]["reviewed_semantic_step_ids"]
            }
            if "reviewed_completed_dependency_policy_identity" in contract:
                checks.append(_check(
                    "reviewed_completed_policy_projection_is_bound",
                    dependency_context.get("complete") is True and bool(reviewed_steps) and all(
                        isinstance((projected := reviewed.get("completed_policy_identity")), dict)
                        and projected.get("step_id") == step_id
                        and projected.get("full_contract_sha256") == dependency_context.get("semantic_dependency_contract_sha256")
                        and projected.get("full_engine_sha256") == dependency_context.get("semantic_reuse_engine_sha256")
                        and projected.get("full_source_sha256") == reviewed.get("source_dependency_sha256")
                        and projected.get("binding_sha256") == canonical_sha256({
                            key: value for key, value in projected.items() if key != "binding_sha256"
                        })
                        for step_id, reviewed in reviewed_steps.items()),
                    {"scope": "reviewed_completed_identity_only", "steps": sorted(reviewed_steps)},
                ))
            checks.append(
                _check(
                    "reviewed_leaf_semantic_closure_is_complete",
                    dependency_context.get("complete") is True and bool(reviewed_steps) and all(
                        reviewed.get("reuse_eligible") is True
                        and reviewed.get("identity_mode") == "semantic_closure_content_identity"
                        and int((reviewed.get("closure") or {}).get("file_count") or 0) > 0
                        for reviewed in reviewed_steps.values()),
                    {step_id: {
                        "reuse_eligible": reviewed.get("reuse_eligible"),
                        "identity_mode": reviewed.get("identity_mode"),
                        "file_count": (reviewed.get("closure") or {}).get("file_count"),
                        "reasons": reviewed.get("reasons"),
                    } for step_id, reviewed in reviewed_steps.items()},
                )
            )
        except Exception as exc:
            checks.append(
                _check(
                    "reviewed_leaf_semantic_closure_is_complete",
                    False,
                    f"{type(exc).__name__}: {exc}",
                )
            )

    failed = [row["id"] for row in checks if not row["ok"]]
    return {
        "meta": {
            "kind": "release_validation_dependency_contract_validation",
            "version": "v1",
            "source": str(CONTRACT_PATH.relative_to(ROOT)),
            "authority": "validation_only_no_release_or_publication_authority",
        },
        "status": "PASS" if not failed else "FAIL",
        "summary": {
            "total_checks": len(checks),
            "passed_checks": len(checks) - len(failed),
            "failed_checks": failed,
        },
        "checks": checks,
    }


def main() -> int:
    payload = run_validation()
    save_json_atomic(REPORT_PATH, payload, indent=2)
    print(json.dumps(payload["summary"], ensure_ascii=False))
    return 0 if payload["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
