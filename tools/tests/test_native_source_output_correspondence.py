"""Supplied metadata only; no target producer or origin authority."""
import builtins
import copy
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
import socket
import subprocess

import pytest

from tools.core import native_run_log_ingestion as owner
from tools.core.artifact_validator import validate_against_schema
from tools.core.config import CODE_MAPS_DIR


@pytest.fixture(scope="module")
def policy():
    return owner.source_output_correspondence_policy()


def receipt():
    return {
        "meta": {"kind": "native_run_log_receipt", "version": "v1"},
        "identities": {"target_root_sha256": "a" * 64, "input_observation_sha256": "b" * 64},
        "inputs": {"source": [{"path": "src/input.ts", "declared_sha256": "c" * 64,
                               "current_sha256": "c" * 64, "status": "MATCH"}]},
        "authority": dict(owner._contract()["authority"]),
    }


def claim():
    return {"version": "v1-declared-source-output-correspondence", "source_input_index": 0,
            "target_root_sha256": "a" * 64, "output_path": "out/output.js",
            "declared_output_sha256": "d" * 64}


def observe(policy, source=None, declaration=None):
    return owner.observe_supplied_source_output_correspondence(
        receipt() if source is None else source, claim() if declaration is None else declaration,
        policy=policy)


def assert_boundary(result):
    assert result["status"] == "DECLARED_NOT_ATTESTED"
    assert result["identity_binding"] == "supplied_receipt_metadata_only"
    assert result["observed_output_sha256"] is None
    for field in ("origin_proven", "historical_execution_verified", "complete_inputs_verified",
                  "runtime_equivalence", "ranking_authority", "edit_or_release_authority"):
        assert result[field] is False


def test_one_pair_is_only_a_declaration(policy):
    result = observe(policy)
    assert_boundary(result)
    assert result["source_input_index"] == 0
    assert result["output"] == {"path": "out/output.js", "declared_sha256": "d" * 64}
    assert validate_against_schema(CODE_MAPS_DIR / policy.schema_path, "correspondence", result) == []


def test_equal_digests_are_not_derivation(policy):
    declared = claim()
    declared["declared_output_sha256"] = "c" * 64
    result = observe(policy, declaration=declared)
    assert result["source"]["declared_sha256"] == result["output"]["declared_sha256"]
    assert_boundary(result)


def test_missing_current_bytes_stay_unavailable(policy):
    value = receipt()
    value["inputs"]["source"][0].update(current_sha256=None, status="UNAVAILABLE")
    result = observe(policy, value)
    assert result["source"]["current_sha256"] is None
    assert result["source"]["status"] == "UNAVAILABLE"
    assert_boundary(result)


def test_supplied_match_is_not_historical_execution(policy):
    result = observe(policy)
    assert result["source"]["status"] == "MATCH"
    assert result["source"]["identity_basis"] == "supplied_native_source_row"
    assert result["source"]["hash_algorithm"] == "sha256"
    assert_boundary(result)


def test_core_does_not_infer_language_or_folder_role(policy):
    for source_path, output_path in [("src/x.ts", "dist/x.js"), ("dist/manual.py", "src/x.bin"),
                                     ("inputs/a.rs", "build/a.wasm")]:
        value, declared = receipt(), claim()
        value["inputs"]["source"][0]["path"] = source_path
        declared["output_path"] = output_path
        result = observe(policy, value, declared)
        assert result["source"]["path"] == source_path
        assert result["output"]["path"] == output_path
        assert_boundary(result)


def test_only_selected_source_row_is_visited(policy):
    class Unvisited:
        def __repr__(self):
            raise AssertionError("unselected payload traversed")
    value, declared = receipt(), claim()
    value["inputs"]["source"].insert(0, Unvisited())
    declared["source_input_index"] = 1
    result = observe(policy, value, declared)
    assert result["source_input_index"] == 1
    assert result["source"]["path"] == "src/input.ts"


def test_inputs_are_unchanged_and_policy_is_frozen(policy):
    value, declared = receipt(), claim()
    before = copy.deepcopy((value, declared))
    observe(policy, value, declared)
    assert (value, declared) == before
    with pytest.raises(FrozenInstanceError):
        policy.source_limit = 0


def test_context_digest_covers_selected_metadata_only(policy):
    value = receipt()
    first = observe(policy, value)
    value["streams"] = object()  # explicitly unselected; not a full receipt digest
    assert observe(policy, value)["selected_receipt_context_sha256"] == first["selected_receipt_context_sha256"]
    value["inputs"]["source"][0]["path"] = "src/other.ts"
    assert observe(policy, value)["selected_receipt_context_sha256"] != first["selected_receipt_context_sha256"]


def test_boolean_negative_and_out_of_range_indices_refuse(policy):
    for index in (False, -1, 1, 10**30):
        declared = claim()
        declared["source_input_index"] = index
        with pytest.raises(ValueError):
            observe(policy, declaration=declared)


def test_root_and_selected_identity_mismatch_refuse(policy):
    for where in ("wrong_root", "malformed_root", "missing_observation"):
        value, declared = receipt(), claim()
        if where == "wrong_root":
            declared["target_root_sha256"] = "e" * 64
        elif where == "malformed_root":
            value["identities"]["target_root_sha256"] = "not-a-digest"
        else:
            value["identities"]["input_observation_sha256"] = None
        with pytest.raises(ValueError):
            observe(policy, value, declared)


def test_digest_domains_are_not_relabelled(policy):
    for field in ("source", "output"):
        value, declared = receipt(), claim()
        if field == "source":
            value["inputs"]["source"][0]["declared_sha256"] = "c" * 32
        else:
            declared["declared_output_sha256"] = "d" * 40
        with pytest.raises(ValueError):
            observe(policy, value, declared)


def test_lexical_path_refusals_do_not_resolve_files(policy):
    paths = ("/outside", "C:/outside", "//host/share", "https://host/x", "../x",
             "out/../x", "out/*", "out/x\x00", "out/" + chr(0xD800))
    for path in paths:
        declared = claim()
        declared["output_path"] = path
        with pytest.raises(ValueError):
            observe(policy, declaration=declared)


def test_bad_selected_row_and_inconsistent_status_refuse(policy):
    changes = ({}, {"current_sha256": None}, {"status": "UNKNOWN"},
               {"status": "UNAVAILABLE"}, {"status": "MISMATCH"})
    for change in changes:
        value = receipt()
        if not change:
            value["inputs"]["source"][0] = {}
        else:
            value["inputs"]["source"][0].update(change)
        with pytest.raises(ValueError):
            observe(policy, value)


def test_unknown_claim_and_authority_promotion_refuse(policy):
    for field in ("origin_proven", "executed", "source_map"):
        declared = claim()
        declared[field] = True
        with pytest.raises(ValueError):
            observe(policy, declaration=declared)
    value = receipt()
    value["authority"]["historical_execution"] = "verified"
    with pytest.raises(ValueError):
        observe(policy, value)


def test_malformed_policy_capture_refuses(monkeypatch, policy):
    baseline = copy.deepcopy(owner._contract())
    for change in ("version", "scope", "refs", "boolean_limit"):
        damaged = copy.deepcopy(baseline)
        if change == "version":
            damaged["source_output_correspondence"]["version"] = "v999"
        elif change == "scope":
            damaged["source_output_correspondence"]["scope"] = "trusted_production"
        elif change == "refs":
            damaged["source_output_correspondence"]["limit_refs"]["source_inputs"] = "limits.stream_bytes"
        else:
            damaged["limits"]["input_files"] = True
        with monkeypatch.context() as scoped:
            scoped.setattr(owner, "_contract", lambda: damaged)
            with pytest.raises(ValueError):
                owner.source_output_correspondence_policy()
    with pytest.raises(ValueError):
        owner.observe_supplied_source_output_correspondence(receipt(), claim(), policy={})
    with pytest.raises(ValueError):
        observe(replace(policy, metadata_limit=-1))


def test_count_string_and_encoded_envelope_budgets_refuse(policy):
    value = receipt()
    value["inputs"]["source"] *= policy.source_limit + 1
    with pytest.raises(ValueError, match="source_output_over_budget"):
        observe(policy, value)
    for count in (policy.metadata_limit, policy.metadata_limit + 1):
        declared = claim()
        declared["output_path"] = "x" * count
        with pytest.raises(ValueError, match="source_output_over_budget"):
            observe(policy, declaration=declared)


def test_selected_objects_and_wide_containers_refuse(policy):
    class Custom(dict):
        pass
    with pytest.raises(ValueError):
        observe(policy, Custom(receipt()))
    value = receipt()
    value.update({str(i): None for i in range(len(policy.receipt_keys) + 1)})
    with pytest.raises(ValueError):
        observe(policy, value)
    value = receipt()
    value["inputs"]["source"][0]["path"] = object()
    with pytest.raises(ValueError):
        observe(policy, value)


def test_observer_has_no_io_or_second_policy_capture(policy, monkeypatch):
    value, declared = receipt(), claim()
    def forbidden(*args, **kwargs):
        raise AssertionError("pure observer crossed an IO/producer boundary")
    with monkeypatch.context() as scoped:
        for name in ("_contract", "load_json_object_strict_cached", "_read", "_contained"):
            scoped.setattr(owner, name, forbidden)
        scoped.setattr(builtins, "open", forbidden)
        scoped.setattr(Path, "open", forbidden)
        scoped.setattr(Path, "resolve", forbidden)
        scoped.setattr(subprocess, "run", forbidden)
        scoped.setattr(socket, "socket", forbidden)
        result = observe(policy, value, declared)
    assert_boundary(result)


def test_no_batch_wildcard_or_embedded_source_map_is_accepted(policy):
    with pytest.raises(ValueError):
        observe(policy, declaration=[claim()])
    for field in ("pairs", "sourcesContent", "mapping"):
        declared = claim()
        declared[field] = ["untrusted"]
        with pytest.raises(ValueError):
            observe(policy, declaration=declared)


def test_supporting_schema_executes_negative_authority_and_shape_guards(policy):
    original = observe(policy)
    for field in ("origin_proven", "historical_execution_verified", "complete_inputs_verified",
                  "runtime_equivalence", "ranking_authority", "edit_or_release_authority"):
        for bad in (True, 0):
            damaged = copy.deepcopy(original)
            damaged[field] = bad
            assert validate_against_schema(CODE_MAPS_DIR / policy.schema_path, "correspondence", damaged)
    for damage in ("extra", "missing", "nested"):
        damaged = copy.deepcopy(original)
        if damage == "extra":
            damaged["build_verified"] = True
        elif damage == "missing":
            damaged.pop("selected_receipt_context_sha256")
        else:
            damaged["output"]["origin"] = "original"
        assert validate_against_schema(CODE_MAPS_DIR / policy.schema_path, "correspondence", damaged)


def test_existing_atlas_binding_never_becomes_origin_authority(policy):
    value = receipt()
    value["atlas_source_correspondence"] = {"status": "MATCH", "atlas_snapshot_id": "e" * 64}
    value["authority"]["diagnostics"] = "bounded_family_observations_only"
    result = observe(policy, value)
    assert "atlas_snapshot_id" not in result
    assert_boundary(result)
