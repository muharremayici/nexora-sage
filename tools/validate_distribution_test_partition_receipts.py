"""Validate and combine isolated distribution-test family receipts.

The family runners remain the owners of pytest execution. This validator is a
small, fail-closed join: it proves that one current PASS receipt exists for
every family and that their ordered paths are the exact selected profile union.
It grants no release or publication authority.
"""

from __future__ import annotations

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import run_distribution_tests as distribution_tests


RECEIPT_SCHEMA = "nexora_sage_distribution_test_partition_receipt_v1"
COMPOSED_SCHEMA = "nexora_sage_distribution_test_partition_receipt_v2"
RECEIPT_AUTHORITY = "test_evidence_only_no_release_or_publication_authority"


def _load_receipt_with_identity(path: Path) -> tuple[dict[str, Any], dict[str, str]]:
    from tools.core.json_io import load_raw_artifact_primary_with_identity
    from tools.core.json_syntax import loads_json_strict
    from tools.core.unmanaged_atomic_io import native_filesystem_path

    store = distribution_tests._managed_receipt_store(path)
    if store is not None and store.use_sqlite:
        read = load_raw_artifact_primary_with_identity(path)
        if read is None:
            raise ValueError(f"Shard receipt primary is missing: {path}")
        payload, identity = read
        content_sha256 = identity.removeprefix("sqlite:")
        truth_source = "sqlite_primary"
    else:
        content = Path(native_filesystem_path(path)).read_bytes()
        payload = loads_json_strict(content.decode("utf-8"))
        content_sha256 = hashlib.sha256(content).hexdigest()
        truth_source = "json_primary" if store is not None else "explicit_json_file"
    if not isinstance(payload, dict):
        raise ValueError(f"Shard receipt must be an object: {path}")
    return payload, {"sha256": content_sha256, "truth_source": truth_source}


def _load_receipt(path: Path) -> dict[str, Any]:
    return _load_receipt_with_identity(path)[0]


def _validated_shard_row(
    family: str,
    expected_tests: list[str],
    payload: Mapping[str, Any],
    *,
    selected_profile: str,
    partition_contract_sha256: str,
    profile_payload: Mapping[str, Any] | None = None,
    current_runtime_image: dict | None = None,
    runtime_validation=None,
) -> dict[str, Any]:
    errors: list[str] = []
    composed = payload.get("schema") == COMPOSED_SCHEMA
    if payload.get("schema") not in {RECEIPT_SCHEMA, COMPOSED_SCHEMA}:
        errors.append("schema")
    if payload.get("authority") != RECEIPT_AUTHORITY:
        errors.append("authority")
    if payload.get("status") != "PASS":
        errors.append("status")
    if payload.get("profile") != selected_profile:
        errors.append("profile")
    if payload.get("collect_only") is not False:
        errors.append("collect_only")
    if payload.get("partition_contract_sha256") != partition_contract_sha256:
        errors.append("partition_contract_sha256")
    if payload.get("exact_profile_union") is not False:
        errors.append("exact_profile_union")
    if payload.get("selected_test_count") != len(expected_tests):
        errors.append("selected_test_count")
    expected_union_sha256 = distribution_tests._canonical_sha256(expected_tests)
    if payload.get("selected_test_union_sha256") != expected_union_sha256:
        errors.append("selected_test_union_sha256")

    shards = payload.get("shards")
    if not isinstance(shards, list) or len(shards) != 1 or not isinstance(shards[0], Mapping):
        errors.append("single_shard")
        shard: Mapping[str, Any] = {}
    else:
        shard = shards[0]
    if shard.get("id") != family:
        errors.append("shard_id")
    if shard.get("status") != "PASS" or shard.get("returncode") != 0:
        errors.append("shard_execution")
    if shard.get("test_count") != len(expected_tests):
        errors.append("shard_test_count")
    if shard.get("test_paths") != expected_tests:
        errors.append("shard_test_paths")
    if shard.get("test_paths_sha256") != expected_union_sha256:
        errors.append("shard_test_paths_sha256")
    if composed and (type(payload.get("selected_test_count")) is not int
                     or type(shard.get("test_count")) is not int or type(shard.get("returncode")) is not int):
        errors.append("composed_count_or_exit_type")
    if composed and selected_profile != "canonical_all":
        errors.append("composed_receipt_requires_canonical_profile")
    if not composed and "unit_composition" in shard:
        errors.append("legacy_receipt_cannot_admit_units")
    if errors:
        raise ValueError(f"Shard receipt mismatch for {family}: {','.join(sorted(errors))}")
    current_profile = dict(profile_payload) if profile_payload is not None else None
    if selected_profile == "canonical_all":
        current_profile = current_profile if current_profile is not None else distribution_tests._load_profile()
        if any(current_profile.get("profiles", {}).get(selected_profile, {}).get(key) is not None
               for key in ("execution_units_contract", "execution_runtime_contract")):
            from tools.core.distribution_test_family_units import plan_families

            required = plan_families(distribution_tests.ROOT, current_profile, selected_profile, {family: expected_tests})
            if family in required and not composed:
                raise ValueError("Current canonical profile requires unit-composition evidence")
    result = {
        "id": family,
        "status": "PASS",
        "returncode": 0,
        "test_count": len(expected_tests),
        "test_paths_sha256": expected_union_sha256,
        "test_paths": expected_tests,
    }
    if composed:
        from tools.core.distribution_test_family_units import validate_composition

        result["unit_evidence"] = validate_composition(distribution_tests.ROOT,
            current_profile,
            family, expected_tests, shard.get("unit_composition"), runtime_validation=runtime_validation,
            **({"current_runtime_image": current_runtime_image} if current_runtime_image is not None else {}))
        result["unit_composition"] = shard["unit_composition"]
    return result


def combine_partition_receipts(
    profile_payload: Mapping[str, Any],
    profile_name: str,
    shard_receipts: Mapping[str, Mapping[str, Any]],
    *,
    source_receipts: Mapping[str, Mapping[str, str]] | None = None,
    current_runtime_image: dict | None = None,
    runtime_validation=None,
) -> dict[str, Any]:
    partitions, _, selected_profile = distribution_tests._resolve_test_partitions_from_payload(
        dict(profile_payload), profile_name
    )
    expected_families = list(partitions)
    if list(shard_receipts) != expected_families:
        raise ValueError(
            "Shard receipt order/set mismatch: "
            f"expected={expected_families}:actual={list(shard_receipts)}"
        )
    partition_sha256 = distribution_tests._canonical_sha256(profile_payload["partition"])
    shard_rows = [
        _validated_shard_row(
            family,
            partitions[family],
            shard_receipts[family],
            selected_profile=selected_profile,
            partition_contract_sha256=partition_sha256,
            profile_payload=profile_payload,
            current_runtime_image=current_runtime_image,
            runtime_validation=runtime_validation,
        )
        for family in expected_families
    ]
    selected_union = [path for family in expected_families for path in partitions[family]]
    receipt: dict[str, Any] = {
        "schema": COMPOSED_SCHEMA if any("unit_composition" in row for row in shard_rows) else RECEIPT_SCHEMA,
        "status": "PASS",
        "authority": RECEIPT_AUTHORITY,
        "profile": selected_profile,
        "collect_only": False,
        "partition_contract_sha256": partition_sha256,
        "selected_test_union_sha256": distribution_tests._canonical_sha256(selected_union),
        "selected_test_count": len(selected_union),
        "exact_profile_union": True,
        "shards": shard_rows,
    }
    if source_receipts is not None:
        receipt["source_receipts"] = [
            {
                "id": family,
                "path": source_receipts[family]["path"],
                "sha256": source_receipts[family]["sha256"],
                "truth_source": source_receipts[family].get("truth_source", "not_available"),
            }
            for family in expected_families
        ]
    return receipt


def _parse_shard_receipts(values: list[str]) -> dict[str, Path]:
    rows: dict[str, Path] = {}
    raw_root = (ROOT / "output" / ".raw").resolve()
    for value in values:
        family, separator, raw_path = value.partition("=")
        if not separator or not family or not raw_path or family in rows:
            raise ValueError(f"Invalid or duplicate --shard-receipt: {value}")
        path = Path(raw_path)
        if not path.is_absolute():
            path = ROOT / path
        path = path.resolve()
        try:
            path.relative_to(raw_root)
        except ValueError as exc:
            raise ValueError(f"Shard receipt escapes output/.raw: {value}") from exc
        # SQLite-primary receipts need no compatibility shadow; the read owns absence.
        rows[family] = path
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="auto")
    parser.add_argument("--shard-receipt", action="append", default=[])
    parser.add_argument("--receipt", required=True)
    args = parser.parse_args()

    output_path = Path(args.receipt)
    if not output_path.is_absolute():
        output_path = ROOT / output_path
    try:
        paths = _parse_shard_receipts(args.shard_receipt)
        payloads, source_rows = {}, {}
        for family, path in paths.items():
            payload, identity = _load_receipt_with_identity(path)
            payloads[family] = payload
            source_rows[family] = {"path": path.relative_to(ROOT).as_posix(), **identity}
        profile = distribution_tests._load_profile()
        _, _, selected = distribution_tests._resolve_test_partitions_from_payload(profile, args.profile)
        from tools.core.distribution_test_family_units import runtime_policy
        policy = runtime_policy(ROOT, profile, selected)
        scope = nullcontext(None)
        if policy is not None:
            from tools.core.release_test_runtime_inputs import SharedFamilyRuntimeInputs
            scope = SharedFamilyRuntimeInputs(ROOT, policy,
                progress=lambda phase: print("[distribution-test-receipts] runtime_input_phase=" + phase, flush=True))
        runtime_started = time.monotonic()
        with scope as current_runtime:
            union_started = time.monotonic()
            validation = None
            if current_runtime is not None and os.name == "nt":
                from tools.core.distribution_test_family_evidence import RuntimeImageValidation
                validation = RuntimeImageValidation(ROOT, current_runtime.before, current_runtime.lease)
            try:
                with validation if validation is not None else nullcontext():
                    receipt = combine_partition_receipts(
                        profile, args.profile, payloads, source_receipts=source_rows,
                        current_runtime_image=current_runtime.before if current_runtime is not None else None,
                        runtime_validation=validation,
                    )
            finally:
                if current_runtime is not None:
                    timing = {"capture_seconds": round(union_started - runtime_started, 3),
                              "validation_seconds": round(time.monotonic() - union_started, 3)}
                    if validation is not None:
                        timing.update(validation.metrics())
                    print("[distribution-test-receipts] runtime_validation=" + json.dumps(timing), flush=True)
    except (OSError, ValueError, json.JSONDecodeError, KeyError, sqlite3.Error) as exc:
        receipt = {
            "schema": RECEIPT_SCHEMA,
            "status": "FAIL",
            "authority": RECEIPT_AUTHORITY,
            "profile": args.profile,
            "collect_only": False,
            "exact_profile_union": False,
            "errors": [str(exc)],
            "shards": [],
        }
    distribution_tests._write_json_atomic(output_path, receipt)
    print(
        f"[distribution-test-receipts] status={receipt['status']} "
        f"shards={len(receipt['shards'])} tests={receipt.get('selected_test_count', 0)}",
        flush=True,
    )
    return 0 if receipt["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
