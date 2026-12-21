from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
from typing import Any, Iterable

from tools.core.path_engine import to_posix_path
from tools.core.path_identity import strip_current_directory_prefix
from tools.core.atlas_typescript_inputs import auxiliary_input_policy
from tools.core.language_registry import extensions_for_language, non_source_compound_suffixes


PACKAGE_ENTRY_FIELDS = (
    "exports",
    "main",
    "module",
    "browser",
    "types",
    "typings",
    "bin",
    "typesVersions",
    "sideEffects",
)


def _string_values(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [item for value in node.values() for item in _string_values(value)]
    if isinstance(node, list):
        return [item for value in node for item in _string_values(value)]
    return []


def _script_source_extensions() -> tuple[str, ...]:
    return tuple(sorted(set(extensions_for_language("typescript")) | set(extensions_for_language("javascript"))))


def _ordinary_source_file(path: Path, compound_suffixes: tuple[str, ...]) -> bool:
    return not path.name.lower().endswith(compound_suffixes) and path.is_file()


def _existing_source_entry_patterns(package_dir: Path, package_rel: str, exports: Any) -> set[str]:
    """Project package-export keys onto source files when physical evidence exists.

    Published targets commonly point at generated distribution files while the
    analyzed checkout contains source files. Export keys express the public
    subpath contract without guessing a package name.
    """
    if not isinstance(exports, dict):
        return set()

    patterns: set[str] = set()

    def scoped(value: str) -> str:
        return strip_current_directory_prefix(
            to_posix_path(f"{package_rel}/{value}" if package_rel else value)
        )

    # Only script suffixes change here; preserve existing non-script coverage.
    source_extensions = (*_script_source_extensions(), ".py", ".go", ".java", ".cs")
    compound_suffixes = tuple(non_source_compound_suffixes())
    for raw_key in exports:
        key = str(raw_key or "").strip()
        if key == ".":
            for relative in ("src/index", "index"):
                if any(_ordinary_source_file(package_dir / f"{relative}{extension}", compound_suffixes) for extension in source_extensions):
                    patterns.add(scoped(f"{relative}.*"))
            continue
        if not key.startswith("./"):
            continue
        subpath = key[2:]
        if "*" in subpath:
            for prefix in ("src", ""):
                relative_pattern = f"{prefix}/{subpath}".strip("/")
                if any(_ordinary_source_file(candidate, compound_suffixes) for extension in source_extensions
                       for candidate in package_dir.glob(f"{relative_pattern}{extension}")):
                    patterns.add(scoped(f"{relative_pattern}.*"))
            continue
        for prefix in ("src", ""):
            relative = f"{prefix}/{subpath}".strip("/")
            if any(_ordinary_source_file(package_dir / f"{relative}{extension}", compound_suffixes) for extension in source_extensions):
                patterns.add(scoped(f"{relative}.*"))
    return patterns


def _existing_compiled_entry_source_patterns(
    package_dir: Path,
    package_rel: str,
    manifest: dict[str, Any],
) -> set[str]:
    """Retain physical source candidates, not native resolver winner selection."""
    patterns: set[str] = set()
    source_extensions = _script_source_extensions()
    compound_suffixes = tuple(non_source_compound_suffixes())
    stem_suffixes = sorted(set(source_extensions) | set(compound_suffixes), key=lambda value: (-len(value), value))

    def scoped(value: str) -> str:
        return strip_current_directory_prefix(
            to_posix_path(f"{package_rel}/{value}" if package_rel else value)
        )

    for field in ("main", "module", "browser", "bin"):
        for raw_value in _string_values(manifest.get(field)):
            candidate = to_posix_path(str(raw_value or "").strip())
            candidate = candidate[2:] if candidate.startswith("./") else candidate
            if not candidate or "*" in candidate or candidate.startswith("../"):
                continue
            stem = next((candidate[:-len(suffix)] for suffix in stem_suffixes if candidate.endswith(suffix)), candidate)
            stem_variants = {stem}
            parts = stem.split("/")
            if parts and parts[0] in {"dist", "build", "lib"}:
                stripped = parts[1:]
                if stripped and stripped[0] in {"dev", "prod", "types"}:
                    stripped = stripped[1:]
                if stripped:
                    stem_variants.add("/".join(stripped))
            for stem_variant in stem_variants:
                for relative in (stem_variant, f"src/{stem_variant}"):
                    for extension in source_extensions:
                        source_path = package_dir / f"{relative}{extension}"
                        if _ordinary_source_file(source_path, compound_suffixes):
                            patterns.add(scoped(f"{relative}{extension}"))
    return patterns


def _type_entry_policy() -> tuple[dict[str, Any], str]:
    settings = auxiliary_input_policy()["package_type_entry_evidence"]
    if not isinstance(settings, dict) or settings.get("version") != "v1":
        raise ValueError("Invalid package type-entry evidence policy")
    for key in ("max_nodes", "max_records", "max_depth"):
        if type(settings.get(key)) is not int or settings[key] < 1:
            raise ValueError(f"Invalid package type-entry evidence budget: {key}")
    encoded = json.dumps(settings, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return settings, hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def unavailable_type_entry_evidence(manifest: str, reason: str) -> dict[str, Any]:
    """Do not relabel old manifest observations after an unavailable capture."""
    return {"version": "v1", "status": "unavailable", "source_manifest": manifest,
        "source_hash": None, "hash_basis": "sha256_raw_bytes", "policy_sha256": None,
        "scope": "literal_type_fields_and_explicit_type_conditions", "records": [], "shown_count": 0,
        "omitted_count": None, "reasons": [reason], "runtime_execution": "not_established"}


def _type_entry_evidence(root: Path, manifest: str, data: bytes, payload: dict[str, Any],
                         duplicate_keys: bool, auxiliary: Any, policy: Any) -> dict[str, Any]:
    """Literal observations only; neither package resolution nor schema validity."""
    result = unavailable_type_entry_evidence(manifest, "auxiliary_inputs_unavailable")

    def unavailable(reason: str) -> dict[str, Any]:
        result["reasons"] = [reason]
        return result

    if not isinstance(auxiliary, dict):
        return unavailable("auxiliary_inputs_unavailable")
    if (auxiliary.get("version") != "v1" or auxiliary.get("status") not in {"captured", "partial"}
            or auxiliary.get("scope") != "owned_walk_positive_inputs_only"
            or auxiliary.get("negative_resolution_authority") is not False
            or auxiliary.get("project_root") != root.as_posix()):
        return unavailable("auxiliary_scope_unavailable")
    entries = auxiliary.get("files")
    entry = entries.get(manifest) if isinstance(entries, dict) else None
    if (not isinstance(entry, dict) or entry.get("status") != "ok"
            or entry.get("canonical_file_path") is not True
            or type(entry.get("size_bytes")) is not int or entry["size_bytes"] != len(data)):
        return unavailable("manifest_input_unavailable")
    digest = hashlib.sha256(data).hexdigest()
    if entry.get("raw_sha256") != digest:
        return unavailable("manifest_input_mismatch")
    if duplicate_keys:
        return unavailable("duplicate_manifest_keys")
    settings, policy_identity = policy
    result.update(status="observed", source_hash=digest, policy_sha256=policy_identity, omitted_count=0, reasons=[])
    reasons: set[str] = set()
    records = result["records"]

    def children(node: Any, path: list[Any], order: list[int]):
        items = node.items() if isinstance(node, dict) else enumerate(node)
        for ordinal, (key, value) in enumerate(items):
            if not path and key not in {"types", "typings", "typesVersions", "exports"}:
                continue
            yield value, [*path, key], [*order, ordinal]

    # Iterator frames avoid recursion and eager expansion of large arrays.
    stack = [iter(children(payload, [], []))]
    visited = 0
    while stack:
        try:
            node, path, order = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        if visited >= settings["max_nodes"]:
            reasons.add("node_budget_exceeded")
            break
        visited += 1
        if isinstance(node, (dict, list)):
            if node and len(path) >= settings["max_depth"]:
                reasons.add("depth_budget_exceeded")
            elif node:
                stack.append(iter(children(node, path, order)))
            continue
        field = path[0]
        conditions: list[str] = []
        subpath = None
        selector = None
        if field == "exports":
            keys = [key for key in path[1:] if isinstance(key, str)]
            conditions = [key for key in keys if not key.startswith(".")]
            if not any(key == "types" or key.startswith("types@") for key in conditions):
                continue
            subpath = next((key for key in keys if key.startswith(".")), ".")
        elif field == "typesVersions":
            selector = path[1] if len(path) > 1 and isinstance(path[1], str) else None
            subpath = path[2] if len(path) > 2 and isinstance(path[2], str) else None
        if not isinstance(node, str):
            reasons.add("nonliteral_type_value")
            continue
        if len(records) >= settings["max_records"]:
            reasons.add("record_budget_exceeded")
            break
        records.append({"field_path": path, "sibling_order": order, "condition_path": conditions,
            "subpath": subpath, "version_selector": selector, "target_literal": node,
            "resolution_status": "not_evaluated"})
    result.update(shown_count=len(records), reasons=sorted(reasons))
    if reasons:
        result.update(status="partial", omitted_count=None)
    return result


def _decode_manifest(data: bytes) -> tuple[Any, bool]:
    duplicate_keys = False

    def manifest_object(pairs):
        nonlocal duplicate_keys
        result = {}
        for key, value in pairs:
            duplicate_keys |= key in result
            result[key] = value
        return result

    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=manifest_object), duplicate_keys


def read_enclosing_package_entry(workspace_root: Path, project_root: Path) -> dict | None:
    """Capture the literal root entry from a directly enclosing workspace manifest."""
    try:
        workspace = Path(workspace_root).resolve(strict=True)
        project = Path(project_root).absolute()
        if project.parent != workspace or project.resolve(strict=True) != project:
            return None
        manifest = workspace / "package.json"
        if manifest.resolve(strict=True) != manifest or not manifest.is_file():
            return None
        limit = auxiliary_input_policy()["max_file_bytes"]
        with manifest.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            return None
        payload, duplicate_keys = _decode_manifest(data)
        if duplicate_keys or not isinstance(payload, dict):
            return None
        target = payload.get("exports")
        if isinstance(target, dict) and set(target) == {"."}:
            target = target["."]
        if not isinstance(target, str) or not target.startswith("./"):
            return None
        parts = target[2:].split("/")
        if len(parts) < 2 or parts[0] != project.name:
            return None
        if any(
            not part or part.lower() in {".", "..", "node_modules"} or part.endswith((" ", "."))
            or any(char in '\\:*?[]"<>|#%' or ord(char) < 32 for char in part)
            for part in parts
        ):
            return None
        source = workspace.joinpath(*parts)
        if source.suffix.lower() not in _script_source_extensions():
            return None
        if source.resolve(strict=True) != source or not _ordinary_source_file(source, tuple(non_source_compound_suffixes())):
            return None
        for directory in source.parents:
            if directory == workspace:
                break
            try:
                (directory / "package.json").lstat()
            except FileNotFoundError:
                continue
            return None  # A nearer package owns this path.
    except (OSError, ValueError, RuntimeError):
        return None
    return {
        "workspace_manifest": "package.json", "manifest_sha256": hashlib.sha256(data).hexdigest(),
        "exports_target": target, "project_file": "/".join(parts[1:]),
    }


def bind_enclosing_package_entry(contracts: dict, files: dict, entry: dict | None) -> dict:
    """Refresh just the enclosing package's contribution against the final Atlas inventory."""
    current = entry if entry and entry["project_file"] in files else None
    previous = contracts.get("enclosing_package_entry")
    if previous == current:
        return contracts
    result = dict(contracts)
    patterns = set(contracts.get("entry_patterns", []))
    if previous:
        old_path = previous["project_file"]
        if not any(old_path in p.get("entry_patterns", []) for p in contracts.get("packages", [])):
            patterns.discard(old_path)
        result.pop("enclosing_package_entry")
    if current:
        patterns.add(current["project_file"])
        result["enclosing_package_entry"] = current
    result["entry_patterns"] = sorted(patterns)
    return result


def build_package_public_contracts(project_root: Path, manifest_paths: Iterable[Path], *,
                                   auxiliary_inputs: dict[str, Any] | None = None) -> dict[str, Any]:
    root = Path(project_root).resolve()
    packages: list[dict[str, Any]] = []
    aggregate_patterns: set[str] = set()
    type_policy = _type_entry_policy() if auxiliary_inputs is not None else None
    for manifest_path in sorted({Path(path).resolve() for path in manifest_paths}, key=lambda item: item.as_posix()):
        try:
            manifest_path.relative_to(root)
            manifest_data = manifest_path.read_bytes()
            # Decode only a leading UTF-8 BOM; evidence still hashes manifest_data.
            payload, duplicate_keys = _decode_manifest(manifest_data)
        except (OSError, ValueError, TypeError):
            continue
        if not isinstance(payload, dict):
            continue
        package_dir = manifest_path.parent
        package_rel = to_posix_path(os.path.relpath(package_dir, root))
        package_rel = "" if package_rel == "." else package_rel
        patterns: set[str] = set()
        for field in PACKAGE_ENTRY_FIELDS:
            for raw_value in _string_values(payload.get(field)):
                candidate = str(raw_value or "").strip()
                if not candidate or candidate.startswith("#") or "://" in candidate:
                    continue
                candidate = candidate[2:] if candidate.startswith("./") else candidate
                candidate = to_posix_path(candidate)
                if not candidate or candidate.startswith("../"):
                    continue
                combined = strip_current_directory_prefix(
                    to_posix_path(f"{package_rel}/{candidate}" if package_rel else candidate)
                )
                if combined:
                    patterns.add(combined)
                    aggregate_patterns.add(combined)
        source_entry_patterns = _existing_source_entry_patterns(
            package_dir,
            package_rel,
            payload.get("exports"),
        )
        source_entry_patterns.update(
            _existing_compiled_entry_source_patterns(package_dir, package_rel, payload)
        )
        patterns.update(source_entry_patterns)
        aggregate_patterns.update(source_entry_patterns)
        packages.append(
            {
                "manifest": to_posix_path(os.path.relpath(manifest_path, root)),
                "package_root": package_rel,
                "name": str(payload.get("name") or ""),
                "entry_patterns": sorted(patterns),
                "source_entry_patterns": sorted(source_entry_patterns),
                "type_entry_evidence": _type_entry_evidence(root,
                    to_posix_path(os.path.relpath(manifest_path, root)), manifest_data, payload,
                    duplicate_keys, auxiliary_inputs, type_policy),
            }
        )
    return {
        "source": "package_manifests",
        "entry_patterns": sorted(aggregate_patterns),
        "packages": packages,
    }

def workspace_package_policy():
    """The producer-owned optional view; missing policy withholds this route."""
    from tools.core.analysis_snapshot_policy import workspace_package_policy as project_policy
    return project_policy()


def workspace_importer_catalog_policy():
    """Independent optional producer view; existing route-policy identity stays intact."""
    from tools.core.atlas_typescript_inputs import POLICY_PATH
    from tools.core.json_io import load_json_object_strict_cached
    from tools.core.workspace_package_source_contract import CATALOG_VERSION
    value = load_json_object_strict_cached(POLICY_PATH, label="Analysis snapshot lineage")["artifacts"]["ts_diagnostics"].get("workspace_package_source_importers")
    expected = {"version": CATALOG_VERSION, "source_policy": "workspace_package_sources",
        "record_limit_source": "max_candidate_records", "metadata_budget_source": "max_catalog_metadata_bytes",
        "joint_context_catalogue_budget": True}
    return value if value == expected and type(value.get("joint_context_catalogue_budget")) is bool else None


def workspace_scope_admission_policy():
    """Load the one optional selected-scope producer contract."""
    from tools.core.atlas_typescript_inputs import POLICY_PATH
    from tools.core.json_io import load_json_object_strict_cached
    from tools.core.workspace_package_source_contract import admission_policy_valid
    value = load_json_object_strict_cached(POLICY_PATH, label="Analysis snapshot lineage")[
        "artifacts"]["ts_diagnostics"].get("workspace_package_source_scope_admission")
    return value if admission_policy_valid(value) else None




from dataclasses import dataclass as _dataclass


def workspace_metadata_policy(*, input_version="v3-declared-workspace-package-inputs"):
    """One explicit sibling policy view; no local substitute policy."""
    from tools.core.atlas_typescript_inputs import POLICY_PATH
    from tools.core.json_io import load_json_object_strict_cached
    from tools.core.workspace_package_source_contract import metadata_policy_valid
    sections={"v3-declared-workspace-package-inputs":"workspace_package_source_metadata_projection",
              "v4-declared-workspace-package-inputs":"workspace_package_source_metadata_projection_v2",
              "v5-declared-workspace-package-inputs":"workspace_package_source_metadata_projection_v3"}
    if input_version not in sections:
        return None
    value = load_json_object_strict_cached(POLICY_PATH, label="Analysis snapshot lineage")[
        "artifacts"]["ts_diagnostics"].get(sections[input_version])
    return value if metadata_policy_valid(value) else None


@_dataclass(frozen=True)
class WorkspacePackageInputs:
    """Immutable operation-local data; never a persisted raw-packet cache."""
    root: str
    binding_json: str
    policy_sha256: str
    metadata_policy_sha256: str
    payload_json: str
    metrics_json: str
    status: str
    reason: str | None = None
    input_version: str = "v3-declared-workspace-package-inputs"
    failure_json: str | None = None
    accounting_json: str | None = None


def _capture_workspace_data(root, policy, metrics, metadata_policy=None, observation=None):
    from tools.core.repository_root import capture_workspace_package_roster, capture_workspace_package_roster_v2, capture_workspace_package_roster_v3
    from tools.core.workspace_package_source_contract import (
        wire_size, project_dependency_intents, literal_export_key, literal_export_target)
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    from tools.core.workspace_package_source_contract import MEMBERSHIP_INPUT_VERSION
    shared = metadata_policy is not None and metadata_policy["input_version"]=="v5-declared-workspace-package-inputs"
    modern = shared or metadata_policy is not None and metadata_policy["input_version"]==MEMBERSHIP_INPUT_VERSION
    capture_roster = capture_workspace_package_roster_v3 if modern else (
        capture_workspace_package_roster_v2 if metadata_policy else capture_workspace_package_roster)
    held = {}
    def read_manifest(path):
        path = Path(path).absolute()
        if path.resolve() != path or not path.is_relative_to(root):
            raise ValueError("noncanonical_workspace_manifest")
        if path in held:
            return held[path]
        remaining = policy["max_captured_manifest_bytes"] - metrics["manifest_bytes"]
        limit = min(policy["max_manifest_bytes"], remaining)
        if limit <= 0:
            raise ValueError("workspace_manifest_budget_exceeded")
        metrics["manifest_reads"] += 1
        with Path(native_filesystem_path(path)).open("rb") as stream:
            data = stream.read(limit + 1)
        metrics["manifest_bytes"] += len(data)
        if len(data) > limit:
            raise ValueError("workspace_manifest_budget_exceeded")
        try:
            payload, duplicate = _decode_manifest(data)
            if duplicate or type(payload) is not dict:
                raise ValueError("workspace_manifest_invalid")
            json.dumps(payload, allow_nan=False)
        except (ValueError,UnicodeError) as exc:
            if modern:
                raise ValueError("workspace_manifest_invalid") from exc
            raise
        held[path] = {"payload": payload, "manifest": {
            "path": path.relative_to(root).as_posix(), "raw_sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data)}}
        return held[path]

    roster = capture_roster(
        root, read_manifest=read_manifest, policy=policy)
    declaration, patterns, members, visited = roster[:4]
    probes = roster[4] if metadata_policy else []
    metrics["member_entries"] = visited
    records = []
    if observation is not None:
        observation.update(enumeration_complete=True,
            counters={"visited_entries":visited,"captured_member_manifests":len(members),
                      "absent_candidates":len(probes),"projected_records":0})
    for relative, captured in [(".", declaration), *members.items()]:
        payload = captured["payload"]
        if observation is not None:
            observation.update(stage="record_projection",root=relative,manifest=captured["manifest"]["path"])
        name = payload.get("name", "")
        if type(name) is not str or (relative != "." and not name) or len(name.encode("utf-8")) > policy["max_reference_bytes"]:
            raise ValueError("workspace_package_name_unavailable")
        dependencies = {}
        if metadata_policy is None:
            for section in policy["dependency_sections"]:
                values = payload.get(section, {})
                if type(values) is not dict:
                    raise ValueError("workspace_dependency_invalid")
                for key, value in values.items():
                    intent = value if type(value) is str and value in policy["workspace_protocols"] else "unsupported"
                    if key in dependencies and dependencies[key] != intent:
                        intent = "unsupported"
                    dependencies[key] = intent
        projection = None
        if metadata_policy:
            dependencies, projection = project_dependency_intents(payload, policy)
        exports = payload.get("exports")
        mode, targets = ("absent" if "exports" not in payload else "unsupported"), {}
        from tools.core.workspace_package_source_contract import literal_export_key, literal_export_target
        if type(exports) is str and literal_export_target(exports):
            mode, targets = "exact", {".": exports}
        elif type(exports) is dict and all(literal_export_key(k) and literal_export_target(v)
                                          for k, v in exports.items()):
            mode, targets = "exact", exports
        record = {"name": name, "root": relative, "member": relative != ".",
                  "manifest": captured["manifest"], "dependencies": dependencies,
                  "export_mode": mode, "exports": targets}
        if projection is not None:
            record["dependency_projection"] = projection
        record_bytes = wire_size(record)
        if record_bytes > policy["max_record_bytes"]:
            if observation is not None:
                observation["budget"]={"limit_source":"max_record_bytes","observed":record_bytes,"limit":policy["max_record_bytes"]}
            raise ValueError("workspace_package_record_budget_exceeded")
        if shared:
            from tools.core.workspace_package_source_contract import compact_package_record
            record=compact_package_record(record)
        records.append(record)
        if observation is not None:
            observation["counters"]["projected_records"]=len(records)

    if metadata_policy and len({r["name"] for r in records}) != len(records):
        raise ValueError("workspace_package_names_ambiguous")
    declarations={"manifest":declaration["manifest"],"patterns":patterns}
    if shared:
        from tools.core.workspace_package_source_contract import factor_directory_observations,dependency_header
        roots=factor_directory_observations(patterns,members,probes)
        return {"declarations":declarations,"packages":records,"absent_roots":roots,"dependency_projection":dependency_header()}
    return {"declarations":declarations,"packages":records,("directory_observations" if modern else "container_probes"):probes}


def capture_workspace_package_inputs(workspace_root, *, base_policy, metadata_policy, operation_binding):
    """One metadata-only owner; a refused packet never exposes partial input."""
    from tools.core.workspace_package_source_contract import (
        policy_valid,metadata_policy_valid,fingerprint,digest,wire_size,MEMBERSHIP_INPUT_VERSION,
        MetadataCaptureRefusal,failure_observation)
    root=Path(workspace_root).resolve()
    metrics={"manifest_reads":0,"manifest_bytes":0,"member_entries":0}
    reason,payload,failed,account=None,{},None,None
    version=metadata_policy.get("input_version") if type(metadata_policy) is dict else None
    shared=version=="v5-declared-workspace-package-inputs"
    modern=shared or version==MEMBERSHIP_INPUT_VERSION
    observation={"stage":"admission","root":None,"manifest":None,"pattern_indices":None,
        "declaration_identity":None,"enumeration_complete":None,"counters":{}}
    binding=json.dumps(operation_binding,sort_keys=True,allow_nan=False)
    try:
        if not policy_valid(base_policy) or not metadata_policy_valid(metadata_policy):
            raise ValueError("workspace_metadata_policy_unavailable")
        if type(operation_binding) is not dict or not digest(operation_binding.get("producer_recipe")):
            raise ValueError("workspace_metadata_binding_invalid")
        payload=_capture_workspace_data(root,base_policy,metrics,metadata_policy,observation if modern else None)
        size=wire_size(payload)
        if shared:account=workspace_byte_accounting(payload,base_policy,stage="packet",observed_size=size)
        if size>base_policy["max_catalog_metadata_bytes"]:
            observation.update(stage="packet_budget",root=None,manifest=None,
                budget={"limit_source":"max_catalog_metadata_bytes","observed":size,"limit":base_policy["max_catalog_metadata_bytes"]})
            raise ValueError("workspace_metadata_budget_exceeded")
    except (ValueError,TypeError,KeyError,OSError) as exc:
        reason=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
        if modern and policy_valid(base_policy):
            if isinstance(exc,MetadataCaptureRefusal):
                observation=json.loads(exc.observation_json)
            elif not isinstance(reason,str) or not reason.startswith(("workspace_","unsupported_","noncanonical_")) or not all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in reason):
                reason="workspace_metadata_invalid"
            counters=dict(observation.get("counters",{}))
            counters.update(manifest_open_attempts=metrics["manifest_reads"],delivered_manifest_bytes=metrics["manifest_bytes"])
            if "visited_entries" in counters:
                metrics["member_entries"]=counters["visited_entries"]
            failed=failure_observation(reason,observation["stage"],root=observation.get("root"),
                manifest=observation.get("manifest"),pattern_indices=observation.get("pattern_indices"),
                declaration_identity=observation.get("declaration_identity"),counters=counters,
                enumeration_complete=observation.get("enumeration_complete"),budget=observation.get("budget"),
                policy=base_policy)
            payload={}
    return WorkspacePackageInputs(root.as_posix(),binding,fingerprint(base_policy),
        fingerprint(metadata_policy),json.dumps(payload,ensure_ascii=False,allow_nan=False),
        json.dumps(metrics,sort_keys=True),"READY_METADATA_ONLY" if reason is None else "UNAVAILABLE",reason,
        version or "v3-declared-workspace-package-inputs",json.dumps(failed,sort_keys=True) if failed is not None else None,
        json.dumps(account,sort_keys=True) if account is not None else None)


def workspace_metadata_summary(packet):
    """One bounded summary for native logging and metadata-only observation."""
    if type(packet) is not WorkspacePackageInputs:
        raise ValueError("workspace_metadata_packet_required")
    return {"input_version":packet.input_version,"status":packet.status,"reason":packet.reason,
        "metrics":json.loads(packet.metrics_json),
        "first_failure":json.loads(packet.failure_json) if packet.failure_json else None} | (
        {"byte_accounting":json.loads(packet.accounting_json) if packet.accounting_json else None}
        if packet.input_version=="v5-declared-workspace-package-inputs" else {})


def build_workspace_package_contexts(workspace_root, project_roots, multi_atlas, *, bounded=False, scope_inputs=None, metadata_inputs=None, operation_binding=None):
    """One bounded declaration/member acquisition shared after project workers."""
    from tools.core.repository_root import capture_workspace_package_roster
    from tools.core.workspace_package_source_contract import (
        INPUT_VERSION, SELECTED_INPUT_VERSION, ADMISSION_VERSION, admission_policy_valid,
        context_identity, context_valid, fingerprint, wire_size)
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    policy = workspace_package_policy()
    metrics = {"manifest_reads": 0, "manifest_bytes": 0, "member_entries": 0}
    reason = "workspace_policy_unavailable"
    final_account=None
    final_floor=None
    root = Path(workspace_root).resolve()
    try:
        admission_policy = workspace_scope_admission_policy() if bounded else None
        if policy is None or bounded and (not admission_policy_valid(admission_policy) or not scope_inputs):
            raise ValueError("unavailable_bounded_scope" if bounded else reason)
        metadata_policy = workspace_metadata_policy(input_version=metadata_inputs.input_version) if type(metadata_inputs) is WorkspacePackageInputs else None
        if metadata_inputs is not None:
            if (type(metadata_inputs) is not WorkspacePackageInputs
                    or metadata_inputs.root != root.as_posix()
                    or metadata_inputs.binding_json != json.dumps(operation_binding,sort_keys=True,allow_nan=False)
                    or metadata_inputs.policy_sha256 != fingerprint(policy)
                    or metadata_inputs.metadata_policy_sha256 != fingerprint(metadata_policy)):
                raise ValueError("workspace_metadata_handoff_mismatch")
            metrics = json.loads(metadata_inputs.metrics_json)
            if metadata_inputs.status != "READY_METADATA_ONLY":
                raise ValueError(metadata_inputs.reason or "workspace_metadata_unavailable")
            data = json.loads(metadata_inputs.payload_json)
        else:
            data = _capture_workspace_data(root, policy, metrics)
        declaration, patterns, records = data["declarations"], data["declarations"]["patterns"], data["packages"]
        shared=metadata_inputs is not None and metadata_inputs.input_version=="v5-declared-workspace-package-inputs"
        from tools.core.workspace_package_source_contract import package_manifest
        projects = dict(scope_inputs["projects"]) if bounded else {}
        for key, path in project_roots.items():
            path = Path(path).absolute()
            if path.resolve() != path or not path.is_relative_to(root):
                raise ValueError("workspace_project_unavailable")
            relative_root = path.relative_to(root).as_posix()
            if bounded and projects.get(key) != relative_root:
                raise ValueError("selected_scope_identity_mismatch")
            projects[key] = relative_root
            auxiliary = multi_atlas[key].get("typescript_auxiliary_inputs", {}).get("files", {})
            for record in records:
                manifest=package_manifest(record,shared=shared)
                manifest_path = root / manifest["path"]
                captured = {"manifest":manifest}
                if manifest_path.is_relative_to(path):
                    local = manifest_path.relative_to(path).as_posix()
                    entry = auxiliary.get(local)
                    owned = not bounded or not any(
                        captured["manifest"]["path"] == fence or captured["manifest"]["path"].startswith(fence + "/")
                        for fence in scope_inputs["ownership_exclusions"][key])
                    if bounded and owned and entry is None:
                        raise ValueError("workspace_auxiliary_identity_mismatch")
                    # Only compare files this project's owned walk actually captured.
                    if entry is not None and (entry.get("status") != "ok"
                            or entry.get("raw_sha256") != captured["manifest"]["raw_sha256"]):
                        raise ValueError("workspace_auxiliary_identity_mismatch")
        base = {"version": INPUT_VERSION, "status": "captured", "root": root.as_posix(),
                "policy_sha256": fingerprint(policy), "declarations": {
                    "manifest": declaration["manifest"], "patterns": patterns},
                "packages": records, "projects": projects, "metrics": metrics}
        if bounded:
            fences = {k: list(v) for k, v in scope_inputs["ownership_exclusions"].items()}
            for key, selected_root in scope_inputs["authority"]["effective_projects"].items():
                for record in records:
                    member_root = record["root"]
                    if member_root != selected_root and member_root != "." and (
                            selected_root == "." or member_root.startswith(selected_root + "/")):
                        fences[key].append(member_root)
                fences[key] = sorted(set(fences[key]))
            admission = {k: scope_inputs[k] for k in ("authority", "captures", "producer_recipe")}
            admission.update(version=ADMISSION_VERSION, claim=admission_policy["claim"],
                             policy_sha256=fingerprint(admission_policy), ownership_exclusions=fences)
            admission["scope_identity"] = fingerprint(admission)
            base.update(version=SELECTED_INPUT_VERSION, scope_admission=admission)
        if metadata_inputs is not None:
            from tools.core.workspace_package_source_contract import METADATA_INPUT_VERSION, METADATA_POLICY_VERSION, MEMBERSHIP_INPUT_VERSION
            # Detect auxiliary contradictions with observed absence; no re-open.
            probe_key = "absent_roots" if shared else "directory_observations" if metadata_inputs.input_version==MEMBERSHIP_INPUT_VERSION else "container_probes"
            for probe in data[probe_key]:
                for key,path in project_roots.items():
                    path = Path(path).absolute()
                    manifest_path = root / (probe+"/package.json" if shared else probe["manifest"])
                    if manifest_path.is_relative_to(path):
                        entry = multi_atlas[key].get("typescript_auxiliary_inputs",{}).get("files",{}).get(
                            manifest_path.relative_to(path).as_posix())
                        if entry is not None and entry.get("status") != "missing":
                            raise ValueError("workspace_container_observation_drift")
            projection = {"version":metadata_policy["version"],"policy_sha256":fingerprint(metadata_policy),
                probe_key:data[probe_key],
                "roster_identity":fingerprint({"declarations":data["declarations"],
                    "manifests":[package_manifest(r,shared=shared) for r in records] if not shared else [],probe_key:data[probe_key]}),
                "source_scope":"qualified_selected" if bounded else "unfiltered_legacy",
                "producer_recipe":operation_binding["producer_recipe"],
                "materialized_projects":sorted(project_roots)}
            if shared:
                from tools.core.workspace_package_source_contract import shared_roster_identity
                projection["dependency_projection"]=data["dependency_projection"]
                projection["roster_identity"]=shared_roster_identity(data["declarations"],records,data["absent_roots"],data["dependency_projection"])
            base.update(version=metadata_inputs.input_version, metadata_projection=projection)
            base.setdefault("scope_admission",None)
        base["input_identity"] = context_identity(base)
        result = {key: {**base, "source_project": key} for key in project_roots}
        if shared:
            for value in result.values():
                final_account=workspace_byte_accounting(value,policy,stage="context")
                from tools.core.workspace_package_source_contract import source_scope_descriptor
                final_floor=final_account["known_floor"] if final_account else wire_size(value)+wire_size(source_scope_descriptor(value))
                if final_floor>policy["max_catalog_metadata_bytes"]:
                    raise ValueError("workspace_context_budget_exceeded")
        if not all(context_valid(value, policy, project=key, admission_policy=admission_policy, metadata_policy=metadata_policy) for key, value in result.items()):
            raise ValueError("workspace_context_invalid_or_oversize")
        return result
    except (OSError, ValueError, TypeError, KeyError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        late_failure=None
        if final_floor is not None:
            from tools.core.workspace_package_source_contract import failure_observation
            late_failure=failure_observation(reason,"admission",counters={
                "manifest_open_attempts":metrics["manifest_reads"],"delivered_manifest_bytes":metrics["manifest_bytes"]},
                budget={"limit_source":"max_catalog_metadata_bytes","observed":final_floor,"limit":policy["max_catalog_metadata_bytes"]}
                       if final_floor>policy["max_catalog_metadata_bytes"] else None,policy=policy)
        return {key: {"version": metadata_inputs.input_version if type(metadata_inputs) is WorkspacePackageInputs else INPUT_VERSION,
                      "status":"unavailable","reason":reason,"metrics":dict(metrics)} |
                      ({"first_failure":late_failure or (json.loads(metadata_inputs.failure_json) if metadata_inputs.failure_json else None)}
                       if type(metadata_inputs) is WorkspacePackageInputs and metadata_inputs.input_version in {"v4-declared-workspace-package-inputs","v5-declared-workspace-package-inputs"} else {}) |
                      ({"byte_accounting":final_account or (json.loads(metadata_inputs.accounting_json) if metadata_inputs.accounting_json else None)}
                       if type(metadata_inputs) is WorkspacePackageInputs and metadata_inputs.input_version=="v5-declared-workspace-package-inputs" else {})
                for key in project_roots}


def workspace_byte_accounting(payload, policy, *, stage, catalogue=None, observed_size=None):
    """Bounded cost facts from held inputs; default JSON charge, no acquisition."""
    from tools.core.workspace_package_source_contract import wire_size,virtual_record_size,source_scope_descriptor,fingerprint
    packet=stage=="packet"
    meta=payload if packet else payload["metadata_projection"]
    rows=payload["packages"];roots=meta["absent_roots"]
    parts={"declarations":wire_size(payload["declarations"]),"shared_dependency_header":wire_size(meta["dependency_projection"]),
        "package_rows":wire_size(rows),"absence_roots":wire_size(roots),"packet_structure":None,
        "context_added_fields":None,"source_scope":None,"catalogue":None,"extra_materialized_views":0}
    size=wire_size(payload) if observed_size is None else observed_size
    if packet:parts["packet_structure"]=size-sum(v for v in parts.values() if v is not None)
    else:
        scope=source_scope_descriptor(payload)
        parts["source_scope"]=wire_size(scope) if scope is not None else 0
        parts["context_added_fields"]=size-sum(v for k,v in parts.items() if v is not None and k!="source_scope")
        if catalogue is not None:parts["catalogue"]=wire_size(catalogue)
    known=size+(parts["source_scope"] or 0)+(parts["catalogue"] or 0)
    encoded=[wire_size(r) for r in rows]
    virtual=[virtual_record_size(r) for r in rows]
    value={"version":"v1-workspace-metadata-byte-accounting","stage":stage,"normative_format":"json_default_utf8_v1",
        "limit_source":"max_catalog_metadata_bytes","limit":policy["max_catalog_metadata_bytes"],
        "observed_total":size if packet or catalogue is not None else None,"known_floor":known,
        "full_joint_qualified":not packet and catalogue is not None and catalogue.get("status") in {"complete","partial"} and known<=policy["max_catalog_metadata_bytes"],
        "components":parts,"row_count":len(rows),"absent_count":len(roots),
        "max_encoded_row_bytes":max(encoded,default=0),
        "max_virtual_row_bytes":max(virtual,default=0),
        "max_row_index":max(range(len(rows)),key=lambda i:encoded[i],default=None)}
    if not packet and catalogue is not None:value["observed_total"]=known
    if wire_size(value)>policy["max_record_bytes"]:
        value={k:value[k] for k in ("version","stage","normative_format","limit_source","limit",
                                   "observed_total","known_floor","full_joint_qualified")} | {
            "detail_omitted":True,"detail_sha256":fingerprint(value)}
        if wire_size(value)>policy["max_record_bytes"]:value.pop("detail_sha256")
        if wire_size(value)>policy["max_record_bytes"]:return None

    return value
