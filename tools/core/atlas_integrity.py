from __future__ import annotations
from tools.core.atlas_transfer_primitives import _canonical_json, payload_sha256

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ATLAS_COMMIT_KIND = "nexora.atlas_commit"
ATLAS_COMMIT_VERSION = "v1"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_files(paths: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted((item for item in paths if item.exists() and item.is_file()), key=lambda item: item.as_posix()):
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def configuration_fingerprint() -> str:
    from tools.core.config import (
        CONFIG_FILE,
        DISCOVERY_FILE,
        DOCTRINE_FILE,
        DOCTRINE_MANIFEST_FILE,
        OVERRIDES_FILE,
    )
    return _sha256_files(
        [CONFIG_FILE, DISCOVERY_FILE, OVERRIDES_FILE, DOCTRINE_FILE, DOCTRINE_MANIFEST_FILE]
    )


def atlas_producer_policy_identity(root: Path | None = None) -> dict[str, str]:
    """Capture the installed producer-owned view, not unrelated query policy.

    Invalid optional navigation stays unavailable and raw-byte-bound. Other I/O
    errors propagate: an unreadable input cannot become stable cache evidence.
    """
    from tools.core.import_occurrence_evidence import occurrence_policy
    from tools.core.json_syntax import loads_json_strict
    from tools.core.unmanaged_atomic_io import native_filesystem_path

    base = root if root is not None else Path(__file__).resolve().parents[2]
    path = base / "config" / "agent_surface_contract.json"
    model = {"model": "atlas-producer-policy-v1"}
    try:
        raw = Path(native_filesystem_path(path.resolve())).read_bytes()
    except FileNotFoundError:
        return {**model, "status": "unavailable", "raw_sha256": "missing"}
    try:
        document = loads_json_strict(raw.decode("utf-8-sig"))
        # The shared decoder rejects duplicate keys; JSON's non-finite extension
        # is invalid even outside the selected view. This uses the held capture.
        json.dumps(document, allow_nan=False)
        policy = occurrence_policy(document["audit_import_subject_evidence"])
        lineage = base / "config" / "analysis_snapshot_lineage_contract.json"
        lineage_view = loads_json_strict(Path(native_filesystem_path(lineage.resolve())).read_text(encoding="utf-8-sig"))["artifacts"]["ts_diagnostics"]
        package_view = lineage_view.get("workspace_package_sources")
        catalog_view = lineage_view.get("workspace_package_source_importers")
        policy = {"import_occurrence": policy, "workspace_package_sources": package_view,
                  "workspace_package_source_importers": catalog_view,
                  "workspace_package_source_scope_admission": lineage_view.get("workspace_package_source_scope_admission"),
                  "workspace_package_source_metadata_projection": lineage_view.get("workspace_package_source_metadata_projection"),
                  "workspace_package_source_metadata_projection_v2": lineage_view.get("workspace_package_source_metadata_projection_v2"),
                  "workspace_package_source_metadata_projection_v3": lineage_view.get("workspace_package_source_metadata_projection_v3")}
        return {**model, "status": "validated", "policy_sha256": payload_sha256(policy)}
    except (ValueError, TypeError, KeyError, UnicodeError):
        return {**model, "status": "unavailable", "raw_sha256": hashlib.sha256(raw).hexdigest()}


def generator_fingerprint() -> str:
    root = Path(__file__).resolve().parents[2]
    source_hash = _sha256_files(
        [
            root / "tools" / "engines" / "generate_atlas.py",
            root / "tools" / "core" / "source_direct_call_contract.py",
            root / "tools" / "core" / "source_import_call_contract.py",
            root / "tools" / "engines" / "ast_sequencer.cjs",
            root / "tools" / "engines" / "returned_callable_source.cjs",
            root / "tools" / "core" / "returned_callable_source_contract.py",
            root / "tools" / "engines" / "ast_sequencer_python.py",
            root / "tools" / "engines" / "ast_sequencer_java.py",
            root / "tools" / "engines" / "ast_sequencer_go.py",
            root / "tools" / "engines" / "ast_sequencer_cs.py",
            root / "tools" / "core" / "polyglot_imports.py",
            root / "tools" / "core" / "import_occurrence_evidence.py",
            root / "tools" / "core" / "atlas_integrity.py",
            root / "tools" / "core" / "json_syntax.py",
            root / "tools" / "core" / "unmanaged_atomic_io.py",
            root / "tools" / "core" / "path_engine.py",
            root / "tools" / "core" / "language_agnostic_symbols.py",
            root / "tools" / "core" / "package_contracts.py",
            root / "tools" / "core" / "workspace_package_source_contract.py",
            root / "tools" / "core" / "language_registry.py",
            root / "tools" / "core" / "manifest_declaration_links.py",
            root / "tools" / "core" / "manifest_source_links.py",
            root / "tools" / "core" / "declared_artifact_inputs.py",
            root / "tools" / "core" / "patch_input.py",
            root / "tools" / "core" / "target_repository_trust.py",
            root / "tools" / "core" / "atlas_typescript_inputs.py",
            root / "tools" / "core" / "typescript_config_owner.py",
            root / "tools" / "core" / "repository_topology.py",
            root / "tools" / "core" / "repository_root.py",
            root / "tools" / "core" / "source_snapshot_integrity.py",
            root / "config" / "source_snapshot_store_policy.json",
            root / "config" / "analysis_snapshot_lineage_contract.json",
            root / "config" / "language_registry.json",
            root / "config" / "language_agnostic_symbols.json",
        ]
    )
    # Hash owned policy bytes without calling downstream runtime consumers:
    # atlas_typescript_inputs already depends on this identity module.
    return payload_sha256({"model": "atlas-generator-v2", "sources": source_hash,
                           "producer_policy": atlas_producer_policy_identity(root)})

def atlas_counts(atlas: dict[str, Any]) -> dict[str, int]:
    projects = 0
    files = 0
    symbols = 0
    dependency_edges = 0
    for project_key, project_data in atlas.items():
        if project_key == "symbols" or not isinstance(project_data, dict):
            continue
        projects += 1
        project_files = project_data.get("files", {}) or {}
        project_dependencies = project_data.get("dependencies", {}) or {}
        files += len(project_files) if isinstance(project_files, dict) else 0
        if isinstance(project_files, dict):
            symbols += sum(
                len(file_data.get("symbols", []) or [])
                for file_data in project_files.values()
                if isinstance(file_data, dict)
            )
        if isinstance(project_dependencies, dict):
            dependency_edges += sum(
                len(targets or []) for targets in project_dependencies.values() if isinstance(targets, list)
            )
    return {
        "projects": projects,
        "files": files,
        "symbols": symbols,
        "dependency_edges": dependency_edges,
    }


def source_fingerprint(atlas: dict[str, Any]) -> str:
    inventory: list[dict[str, Any]] = []
    for project_key, project_data in sorted(atlas.items()):
        if project_key == "symbols" or not isinstance(project_data, dict):
            continue
        for rel_path, file_data in sorted((project_data.get("files", {}) or {}).items()):
            if not isinstance(file_data, dict):
                continue
            inventory.append(
                {
                    "project": project_key,
                    "file": rel_path,
                    "content_identity": file_data.get("hash")
                    or file_data.get("fingerprint")
                    or file_data.get("dna")
                    or "",
                    "size": int(file_data.get("size", 0) or 0),
                }
            )
    return payload_sha256(inventory)


def _normalized_changed_file_refs(values: list[str] | None) -> list[str]:
    normalized: set[str] = set()
    for value in values or []:
        text = str(value or "").replace("\\", "/").strip()
        if "::" not in text:
            continue
        project, rel_path = text.split("::", 1)
        project = project.strip()
        rel_path = rel_path.strip("/")
        if project and rel_path:
            normalized.add(f"{project}::{rel_path}")
    return sorted(normalized)


def build_atlas_commit(
    atlas: dict[str, Any],
    *,
    generation_mode: str = "full",
    generated_at: str | None = None,
    atlas_sha256: str | None = None,
    parent_snapshot_id: str | None = None,
    changed_files: list[str] | None = None,
    deleted_files: list[str] | None = None,
) -> dict[str, Any]:
    candidate_hash = str(atlas_sha256 or "").lower()
    atlas_hash = (
        candidate_hash
        if len(candidate_hash) == 64 and all(char in "0123456789abcdef" for char in candidate_hash)
        else payload_sha256(atlas)
    )
    config_hash = configuration_fingerprint()
    generator_hash = generator_fingerprint()
    source_hash = source_fingerprint(atlas)
    snapshot_id = hashlib.sha256(
        f"{atlas_hash}:{config_hash}:{generator_hash}:{source_hash}".encode("utf-8")
    ).hexdigest()
    projects = sorted(
        key for key, value in atlas.items() if key != "symbols" and isinstance(value, dict)
    )
    commit = {
        "meta": {
            "kind": ATLAS_COMMIT_KIND,
            "version": ATLAS_COMMIT_VERSION,
            "generated_at": generated_at or _utc_now(),
            "generator": "tools.engines.generate_atlas",
        },
        "state": "complete",
        "snapshot_id": snapshot_id,
        "generation_mode": str(generation_mode or "full"),
        "atlas_sha256": atlas_hash,
        "source_fingerprint": source_hash,
        "configuration_fingerprint": config_hash,
        "generator_fingerprint": generator_hash,
        "projects": projects,
        "counts": atlas_counts(atlas),
    }
    normalized_changed_files = _normalized_changed_file_refs(changed_files)
    normalized_deleted_files = _normalized_changed_file_refs(deleted_files)
    if not set(normalized_deleted_files).issubset(normalized_changed_files):
        raise ValueError("Deleted Atlas refs must be a subset of changed refs.")
    parent = str(parent_snapshot_id or "").strip()
    if str(generation_mode or "") == "surgical" and parent and normalized_changed_files:
        commit["generation_transition"] = {
            "kind": "scoped_delta",
            "parent_snapshot_id": parent,
            "changed_files": normalized_changed_files,
            "changed_files_sha256": payload_sha256(normalized_changed_files),
            "deleted_files": normalized_deleted_files,
            "deleted_files_sha256": payload_sha256(normalized_deleted_files),
        }
    return commit


def validate_atlas_commit(atlas: dict[str, Any], commit: dict[str, Any]) -> list[dict[str, Any]]:
    expected = build_atlas_commit(
        atlas,
        generation_mode=str(commit.get("generation_mode") or "full"),
        generated_at=str((commit.get("meta") or {}).get("generated_at") or "validation"),
    )

    def check(name: str, passed: bool, expected_value: Any, actual_value: Any) -> dict[str, Any]:
        return {
            "name": name,
            "passed": bool(passed),
            "expected": expected_value,
            "actual": actual_value,
        }

    meta = commit.get("meta", {}) if isinstance(commit.get("meta"), dict) else {}
    transition = commit.get("generation_transition")
    transition_checks: list[dict[str, Any]] = []
    if isinstance(transition, dict):
        changed_files = _normalized_changed_file_refs(transition.get("changed_files"))
        deleted_files = _normalized_changed_file_refs(transition.get("deleted_files"))
        deleted_fields_present = (
            "deleted_files" in transition or "deleted_files_sha256" in transition
        )
        deleted_fields_valid = (
            not deleted_fields_present
            or (
                transition.get("deleted_files", []) == deleted_files
                and transition.get("deleted_files_sha256") == payload_sha256(deleted_files)
            )
        )
        transition_valid = (
            commit.get("generation_mode") == "surgical"
            and transition.get("kind") == "scoped_delta"
            and bool(str(transition.get("parent_snapshot_id") or "").strip())
            and bool(changed_files)
            and transition.get("changed_files") == changed_files
            and transition.get("changed_files_sha256") == payload_sha256(changed_files)
            and set(deleted_files).issubset(changed_files)
            and deleted_fields_valid
        )
        transition_checks.append(
            check(
                "atlas_generation_transition",
                transition_valid,
                "valid_scoped_delta",
                transition,
            )
        )
    return [
        check("atlas_commit_kind", meta.get("kind") == ATLAS_COMMIT_KIND, ATLAS_COMMIT_KIND, meta.get("kind")),
        check("atlas_commit_version", meta.get("version") == ATLAS_COMMIT_VERSION, ATLAS_COMMIT_VERSION, meta.get("version")),
        check("atlas_commit_complete", commit.get("state") == "complete", "complete", commit.get("state")),
        check("atlas_payload_hash", commit.get("atlas_sha256") == expected["atlas_sha256"], expected["atlas_sha256"], commit.get("atlas_sha256")),
        check("atlas_source_fingerprint", commit.get("source_fingerprint") == expected["source_fingerprint"], expected["source_fingerprint"], commit.get("source_fingerprint")),
        check(
            "atlas_configuration_fingerprint",
            commit.get("configuration_fingerprint") == expected["configuration_fingerprint"],
            expected["configuration_fingerprint"],
            commit.get("configuration_fingerprint"),
        ),
        check(
            "atlas_generator_fingerprint",
            commit.get("generator_fingerprint") == expected["generator_fingerprint"],
            expected["generator_fingerprint"],
            commit.get("generator_fingerprint"),
        ),
        check("atlas_project_set", commit.get("projects") == expected["projects"], expected["projects"], commit.get("projects")),
        check("atlas_counts", commit.get("counts") == expected["counts"], expected["counts"], commit.get("counts")),
        check("atlas_snapshot_id", commit.get("snapshot_id") == expected["snapshot_id"], expected["snapshot_id"], commit.get("snapshot_id")),
        *transition_checks,
    ]


def carry_forward_producer_profile(policy):
    """Finite conservative dependency projection for the declared local toolchain.

    This binds installed inputs, not resident-code or hostile-host attestation.
    Conditional diagnostic callbacks are outside this ordinary Atlas profile.
    """
    import ast
    import importlib.metadata
    import os
    import re
    import shutil
    import sys
    from tools.core.config import CODE_MAPS_DIR
    from tools.core.unmanaged_atomic_io import native_filesystem_path

    base = CODE_MAPS_DIR.resolve()
    raw_files, identities = {}, {}
    total = 0

    def read(relative, *, runtime=False):
        nonlocal total
        p = Path(relative) if runtime else base / relative
        if not p.is_absolute() or p.resolve(strict=True) != p.absolute() or not p.is_file():
            raise ValueError("atlas_carry_noncanonical_producer_input")
        limit = policy["maximum_runtime_file_bytes"] if runtime else policy["maximum_source_bytes"]
        with Path(native_filesystem_path(p)).open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("atlas_carry_producer_budget")
        if not runtime:
            total += len(raw)
            if total > policy["maximum_source_bytes"]:
                raise ValueError("atlas_carry_producer_budget")
        return raw, {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}

    def package_initializers(module):
        parts = module.split(".")
        return ["/".join(parts[:i]) + "/__init__.py" for i in range(1, len(parts))]
    queue = list(policy["source_roots"])
    for path in list(queue):
        queue.extend(p for p in package_initializers(path.removesuffix(".py").replace("/", ".")) if (base / p).is_file())
    leaves = set(policy["conditional_import_leaves"])
    while queue:
        relative = queue.pop()
        if relative in identities:
            continue
        if len(identities) >= policy["maximum_source_files"]:
            raise ValueError("atlas_carry_source_closure_budget")
        raw, identities[relative] = read(relative)
        if relative in leaves:
            continue
        tree = ast.parse(raw.decode("utf-8-sig"))
        for node in ast.walk(tree):
            modules = ([x.name for x in node.names] if isinstance(node, ast.Import)
                       else ([node.module] + [node.module + "." + x.name for x in node.names]
                             if isinstance(node, ast.ImportFrom) and node.module and not node.level else []))
            if isinstance(node, ast.ImportFrom) and node.level:
                raise ValueError("atlas_carry_relative_python_import_unsupported")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"import_module", "spec_from_file_location"}:
                raise ValueError("atlas_carry_dynamic_producer_import")
            for module in modules:
                if module.startswith("tools."):
                    path = module.replace(".", "/") + ".py"
                    if (base / path).is_file():
                        queue.append(path)
                    queue.extend(p for p in package_initializers(module) if (base / p).is_file())
    queue = list(policy["node_roots"])
    while queue:
        relative = queue.pop()
        if relative in identities:
            continue
        if len(identities) >= policy["maximum_source_files"]:
            raise ValueError("atlas_carry_source_closure_budget")
        raw, identities[relative] = read(relative)
        text = raw.decode("utf8")
        requires = list(re.finditer(r"require\(\s*(['\"])([^'\"\n]+)\1\s*\)", text))
        if len(requires) != len(re.findall(r"\brequire\s*\(", text)):
            raise ValueError("atlas_carry_dynamic_node_import")
        for match in requires:
            module = match.group(2)
            if module.startswith("."):
                path = (base / relative).parent / module
                if not path.suffix:
                    path = path.with_suffix(".js")
                path = path.resolve(strict=True)
                queue.append(path.relative_to(base).as_posix())
            elif module != "typescript" and module.removeprefix("node:") not in policy["node_builtin_modules"]:
                raise ValueError("atlas_carry_node_dependency_unsupported")
    for relative in policy["policy_files"] + policy["toolchain_files"]:
        if relative not in identities:
            raw_files[relative], identities[relative] = read(relative)
    package = json.loads(raw_files["tools/engines/node_modules/typescript/package.json"])
    manifest = json.loads(raw_files["tools/engines/package.json"])
    lock = json.loads(raw_files["tools/engines/package-lock.json"])
    if (package.get("version") != manifest.get("dependencies", {}).get("typescript")
            or lock.get("packages", {}).get("node_modules/typescript", {}).get("version") != package.get("version")):
        raise ValueError("atlas_carry_toolchain_lock")
    runtime = {}
    for role, name in (("python", sys.executable), ("node", shutil.which("node"))):
        if not name:
            raise ValueError("atlas_carry_runtime_unavailable")
        # Runtime launchers may be symlinks. Fingerprint the same resolved
        # executable we report while retaining strict source-input validation.
        executable = Path(name).resolve(strict=True)
        _, info = read(str(executable), runtime=True)
        runtime[role] = {"path": executable.as_posix(), **info}
    # Distribution records describe the supported ordinary installation model,
    # never loaded-code attestation or permission to execute target code.
    import tomllib
    metadata_raw, identities["pyproject.toml"] = read("pyproject.toml")
    distributions = {}
    for requirement in tomllib.loads(metadata_raw.decode("utf8"))["project"].get("dependencies", []):
        name = re.split(r"[<>=!~;\[ ]", requirement, maxsplit=1)[0]
        dist = importlib.metadata.distribution(name)
        record = dist.read_text("RECORD")
        if not record:
            raise ValueError("atlas_carry_distribution_record_unavailable")
        distributions[name] = {"version": dist.version, "record_sha256": hashlib.sha256(record.encode("utf8")).hexdigest()}
    return {"model": policy["admission_model"], "sources": identities, "runtime": runtime,
            "python_version": sys.version, "distributions": distributions,
            "typescript_version": package["version"], "loaded_code_attested": False}
