
"""Schema-owned Atlas transfer; cache_manager owns input admission."""
from __future__ import annotations

import re

from tools.core.atlas_transfer_primitives import (
    payload_sha256, _q, read_small_state, _table_shape, _rows, _manifest,
    verified_atlas_group, atlas_group_manifest, import_atlas_group,
)
from tools.core.config import CONFIG_DIR
from tools.core.json_io import load_json_object_strict_cached

def carry_forward_policy():
    p = load_json_object_strict_cached(CONFIG_DIR / "pipeline_execution_policy.json").get("external_target_atlas_carry_forward")
    if (not isinstance(p, dict) or p.get("version") != "v1" or p.get("envelope_version") != "v2"
            or p.get("supported_backend") != "sqlite_primary"
            or p.get("admission_model") != "ordinary_declared_local_toolchain_not_loaded_code_attestation"):
        raise ValueError("atlas_carry_policy_unavailable")
    for field in ("state_names", "tables", "excluded_tables", "source_roots", "conditional_import_leaves",
                  "node_roots", "node_builtin_modules", "toolchain_files", "policy_files",
                  "runtime_config_fields", "runtime_metadata_fields", "unsupported_environment", "source_languages"):
        if not isinstance(p.get(field), list) or not p[field] or len(p[field]) != len(set(p[field])):
            raise ValueError("atlas_carry_policy_invalid")
    if not {"projects", "files", "source_snapshots"}.issubset(p["tables"]):
        raise ValueError("atlas_carry_required_table_roles_missing")
    if set(p["tables"]) & set(p["excluded_tables"]):
        raise ValueError("atlas_carry_table_roles_overlap")
    if p["state_names"] != ["atlas", "atlas_commit", ".pipeline_cache"]:
        raise ValueError("atlas_carry_state_roles_invalid")
    if any(not isinstance(x, str) or not re.fullmatch("[a-z_]+", x) for x in p["tables"] + p["excluded_tables"]):
        raise ValueError("atlas_carry_table_role_invalid")
    for k in ("maximum_source_files", "maximum_source_bytes", "maximum_runtime_file_bytes", "maximum_workspace_file_bytes", "maximum_workspace_total_bytes"):
        if type(p.get(k)) is not int or p[k] < 1:
            raise ValueError("atlas_carry_budget_invalid")
    return p
