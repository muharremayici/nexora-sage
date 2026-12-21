"""Canonical snapshot policy paths and projections; no runtime configuration."""
from __future__ import annotations

from pathlib import Path

from tools.core.bounded_json_io import load_unmanaged_json_strict
from tools.core.strict_contract_cache import load_json_object_strict_cached
from tools.core.workspace_package_source_contract import policy_valid, query_source_policy_valid

CONTRACT_PATH = Path(__file__).resolve().parents[2] / "config/analysis_snapshot_lineage_contract.json"


def load_lineage_contract(*, path=None, label="analysis snapshot lineage contract"):
    """Keep lineage's fresh object semantics separate from cached workspace projections."""
    source = CONTRACT_PATH if path is None else Path(path)
    value = load_unmanaged_json_strict(source)
    if not isinstance(value, dict):
        raise ValueError(f"{label} root must be a JSON object: {source}")
    return value


def workspace_package_policy():
    """The producer-owned optional view; missing policy withholds this route."""
    document = load_json_object_strict_cached(CONTRACT_PATH, label="Analysis snapshot lineage")
    policy = document["artifacts"]["ts_diagnostics"].get("workspace_package_sources")
    return policy if policy_valid(policy) else None


def workspace_query_source_policy():
    value = load_json_object_strict_cached(CONTRACT_PATH, label="Analysis snapshot lineage")[
        "artifacts"]["ts_diagnostics"].get("workspace_package_query_sources")
    return value if query_source_policy_valid(value) else None
