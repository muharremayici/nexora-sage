"""Finite data/native input sets for the existing family recipe observer.

This owner expands declarations only. It never imports tests, invokes a native
tool, attests a complete read set or grants evidence reuse.
"""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat

KIND = "test_family_input_recipe_v3"
MAX_FILES = 4096
MAX_ENTRIES = 16384
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_FILE_BYTES = 32 * 1024 * 1024
ROLES = {"source_text_input", "fixture_data_input", "native_source_input", "startup_data_input"}


def relative_input_path(value) -> bool:
    if not isinstance(value, str) or not value or value.strip() != value:
        return False
    path = PurePosixPath(value)
    return ("\\" not in value and ":" not in value and "\x00" not in value
            and not path.is_absolute() and not PureWindowsPath(value).drive
            and ".." not in path.parts and path.as_posix() == value and value != ".")


def validate_input_sets(rows):
    if not isinstance(rows, list) or not 1 <= len(rows) <= 16:
        return ["family_input_sets_invalid"]
    errors, seen = [], set()
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"directory", "suffixes", "role"}
                or not relative_input_path(row.get("directory")) or not isinstance(row.get("role"), str) or row["role"] not in ROLES
                or not isinstance(row.get("suffixes"), list) or not row["suffixes"]
                or len(row["suffixes"]) > 16 or len(set(map(str, row["suffixes"]))) != len(row["suffixes"])
                or any(not isinstance(s, str) or re.fullmatch(r"\.[a-z0-9]{1,12}", s) is None
                       for s in row["suffixes"])):
            errors.append("family_input_set_invalid")
            continue
        key = (row["directory"].casefold(), row["role"])
        if key in seen:
            errors.append("family_input_set_duplicate")
        seen.add(key)
    return sorted(set(errors))


def expand_input_sets(root, rows):
    """Enumerate finite paths; reject incomplete scans, aliases and foreign roots.

    Nonmatching files do not become semantic inputs. New matching paths and
    removals change the membership. Readers must re-expand after byte capture.
    """
    errors = validate_input_sets(rows)
    if errors:
        raise ValueError(errors[0])
    root = Path(root).resolve(strict=True)
    total_entries, roles, membership, spelling = 0, {}, [], {}
    for row in rows:
        directory = root / row["directory"]
        if directory.resolve(strict=True) != directory or root not in directory.parents:
            raise ValueError("family_input_set_aliased_or_escaping")
        pending, selected = [directory], []
        while pending:
            current = pending.pop()
            if not stat.S_ISDIR(current.lstat().st_mode):
                raise ValueError("family_input_set_not_directory")
            with os.scandir(current) as stream:
                entries = sorted(stream, key=lambda e: e.name)
            for entry in entries:
                total_entries += 1
                if total_entries > MAX_ENTRIES:
                    raise ValueError("family_input_set_entry_limit")
                path = current / entry.name
                relative = path.relative_to(root).as_posix()
                # Junction/reparse aliases must also be refused, including
                # nonmatching entries; no hidden walk through another root.
                if (entry.is_symlink() or path.resolve(strict=True) != path):
                    raise ValueError("family_input_set_aliased_or_escaping")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    if path.suffix not in row["suffixes"]:
                        continue
                    if not relative_input_path(relative):
                        raise ValueError("family_input_set_path_invalid")
                    previous = spelling.get(relative.casefold())
                    if previous is not None and previous != relative:
                        raise ValueError("family_input_set_ambiguous")
                    spelling[relative.casefold()] = relative
                    roles.setdefault(relative, set()).add(row["role"])
                    selected.append(relative)
                    if len(roles) > MAX_FILES:
                        raise ValueError("family_input_set_file_limit")
                else:
                    raise ValueError("family_input_set_nonregular")
        if not selected:
            raise ValueError("family_input_set_empty")
        membership.append({**row, "paths": sorted(selected)})
    return {"membership": membership, "roles": {p: sorted(v) for p, v in sorted(roles.items())}}


def canonical_execution_inputs(execution):
    """Project shared launch policy for both file admission and family observation.

    A reviewed development selector is never used for a canonical shard.
    Keep unknown fields and modes. A test reading the profile directly still
    binds its raw bytes through the ordinary read set.
    """
    shared = {k: v for k, v in execution.items() if k not in {"early_checks", "candidate_preflight"}}
    probes = shared.get("development_fixture_probes")
    if (type(probes) is dict and set(probes) == {"scope", "isolation", "files"}
            and probes["scope"] == "development_only"
            and probes["isolation"] == "owned_pytest_process_per_file_v1"):
        del shared["development_fixture_probes"]
    return shared


def family_policy_projection(step_id, contract, inventory, selected, step):
    """Partial observation policy; never a native completed-reuse identity.

    Keep unknown/shared fields. Only documented other-consumer rows and the
    preparation-only selector are omitted; raw digests remain provenance.
    """
    shared = {k: v for k, v in contract.items() if k not in {
        "source_recipes", "semantic_closures", "step_dispositions", "validation"}}
    validation = contract["validation"]
    shared["validation"] = {k: v for k, v in validation.items() if k != "reviewed_semantic_step_ids"}
    shared["own_reviewed_membership"] = step_id in validation["reviewed_semantic_step_ids"]
    shared["own_dispositions"] = sorted(k for k, ids in contract["step_dispositions"].items() if step_id in ids)
    shared["own_recipe"] = contract["source_recipes"][step_id]
    shared["own_semantic_closure"] = contract["semantic_closures"].get(step_id)
    family = shared["own_recipe"]["family"]
    classification = inventory["classification"]
    partition = inventory["partition"]
    projected_inventory = {k: v for k, v in inventory.items() if k not in {
        "classification", "partition", "profiles", "test_execution"}}
    projected_inventory["classification"] = {k: v for k, v in classification.items() if k != "overrides"}
    projected_inventory["selected_classifications"] = {
        path: name for name, paths in classification["overrides"].items()
        for path in paths if path in selected}
    projected_inventory["partition"] = {k: v for k, v in partition.items() if k != "families"}
    projected_inventory["own_family"] = partition["families"][family]
    projected_inventory["own_profile"] = inventory["profiles"][shared["own_recipe"]["profile"]]
    projected_inventory["test_execution"] = canonical_execution_inputs(inventory["test_execution"])
    return {"kind": "partial_family_input_policy_v1", "shared_dependency_policy": shared,
            "inventory_policy": projected_inventory, "own_step": step}

