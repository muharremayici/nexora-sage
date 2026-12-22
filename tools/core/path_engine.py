from __future__ import annotations

import json
import os
from pathlib import Path
import re

from tools.core.config import DYNAMIC_CONFIG, ENVIRONMENT, PRIMARY_ALIAS, normalize_path
from tools.core.language_registry import index_files, language_extensions
from tools.core.path_identity import strip_current_directory_prefix
from tools.core.target_repository_trust import is_target_path_contained


_NEAREST_CONFIG_ROOT_CACHE: dict[tuple[str, str], str] = {}
_WORKSPACE_PACKAGE_ROOT_CACHE: dict[str, dict[str, tuple[tuple[str, tuple[str, ...]], ...]]] = {}
_GO_MODULE_ROOT_CACHE: dict[tuple[str, str], dict[str, tuple[str, ...]]] = {}


def reset_path_resolution_caches() -> None:
    _NEAREST_CONFIG_ROOT_CACHE.clear()
    _WORKSPACE_PACKAGE_ROOT_CACHE.clear()
    _GO_MODULE_ROOT_CACHE.clear()


def to_posix_path(path: str) -> str:
    return normalize_path(path)


def to_os_path(path: str) -> str:
    normalized = to_posix_path(path)
    return normalized.replace("/", os.sep)


def resolve_internal_import(source: str, rel_path: str, alias: str | None = None) -> str:
    source = source or ""
    rel_path = to_posix_path(rel_path)
    alias = alias or PRIMARY_ALIAS or "@/"

    if source.startswith(alias):
        return to_posix_path(source[len(alias):])
    if source.startswith("@/"):
        return to_posix_path(source[2:])
    if source.startswith("."):
        current_dir = os.path.dirname(to_os_path(rel_path))
        resolved = os.path.normpath(os.path.join(current_dir, source))
        return to_posix_path(resolved)
    return ""


def expand_module_candidates(path: str) -> list[str]:
    normalized = to_posix_path(path)
    if not normalized:
        return []
    candidates = [normalized]
    for ext in sorted(language_extensions()):
        candidates.append(f"{normalized}{ext}")
    for index_file in index_files():
        candidates.append(f"{normalized}/{index_file}")
    return candidates


def expand_filesystem_candidates(path: str, *, language: str | None = None) -> list[str]:
    if not path:
        return []
    # TypeScript ESM commonly writes the emitted extension in source imports.
    # Preserve an existing exact file and refuse an ambiguous source spelling.
    if language in {"typescript", "javascript"}:
        base, suffix = os.path.splitext(path)
        source_suffixes = {".js": (".ts", ".tsx", ".jsx"),
                           ".jsx": (".tsx",),
                           ".mjs": (".mts",), ".cjs": (".cts",)}.get(suffix.lower())
        if source_suffixes is not None:
            matches = [base + extension for extension in source_suffixes
                       if os.path.isfile(base + extension)]
            return [path, *matches] if len(matches) == 1 else [path]
    candidates = [path]
    for ext in sorted(language_extensions()):
        candidates.append(f"{path}{ext}")
    
    for index_file in index_files():
        candidates.append(os.path.join(path, index_file))
    return candidates


def _workspace_package_roots(project_root: str) -> dict[str, tuple[tuple[str, tuple[str, ...]], ...]]:
    root = os.path.abspath(project_root)
    cached = _WORKSPACE_PACKAGE_ROOT_CACHE.get(root)
    if cached is not None:
        return cached

    skip_dirs = set(ENVIRONMENT.get("skip_dirs", []) or [])
    package_roots: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
    for current_root, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in skip_dirs)
        if "package.json" not in filenames:
            continue
        manifest_path = os.path.join(current_root, "package.json")
        try:
            with open(manifest_path, "r", encoding="utf-8-sig") as handle:
                manifest = json.load(handle)
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        package_name = manifest.get("name") if isinstance(manifest, dict) else None
        if isinstance(package_name, str) and package_name.strip():
            exports = manifest.get("exports")
            if isinstance(exports, dict) and any(str(key).startswith(".") for key in exports):
                exported_subpaths = tuple(sorted(str(key) for key in exports if str(key).startswith(".")))
            elif exports is not None:
                exported_subpaths = (".",)
            else:
                exported_subpaths = (".",)
            package_roots.setdefault(package_name.strip(), []).append(
                (current_root, exported_subpaths)
            )

    resolved = {
        name: tuple(
            sorted(
                (os.path.normpath(path), exported_subpaths)
                for path, exported_subpaths in roots
            )
        )
        for name, roots in package_roots.items()
    }
    _WORKSPACE_PACKAGE_ROOT_CACHE[root] = resolved
    return resolved


def _resolve_workspace_package_import(source: str, project_root: str) -> str:
    package_roots = _workspace_package_roots(project_root)
    matching_names = [
        name
        for name in package_roots
        if source == name or source.startswith(f"{name}/")
    ]
    if not matching_names:
        return ""

    package_name = max(matching_names, key=len)
    entries = package_roots[package_name]
    if len(entries) != 1:
        return ""

    package_root, exported_subpaths = entries[0]
    subpath = source[len(package_name):].lstrip("/\\")
    export_key = f"./{subpath}" if subpath else "."
    if export_key not in exported_subpaths:
        return ""
    candidate_bases = []
    if subpath:
        candidate_bases.extend(
            [
                os.path.join(package_root, "src", to_os_path(subpath)),
                os.path.join(package_root, to_os_path(subpath)),
            ]
        )
    else:
        candidate_bases.extend(
            [
                os.path.join(package_root, "src", "index"),
                os.path.join(package_root, "index"),
            ]
        )

    for candidate_base in candidate_bases:
        for candidate in expand_filesystem_candidates(candidate_base):
            if os.path.isfile(candidate):
                return to_posix_path(os.path.relpath(candidate, project_root))
    return ""


def _go_module_roots(project_root: str, current_file_dir: str) -> dict[str, tuple[str, ...]]:
    """Return Go modules on the caller's bounded ancestor path.

    Go imports are module-qualified, so joining the complete import text to the
    repository root loses valid internal edges. The module declaration is the
    source of truth; no repository-name or hosting-provider heuristic is used.
    Walking only ancestors avoids a second repository crawl during Atlas while
    preserving the ordinary Go rule that a file belongs to its nearest module.
    """
    root = os.path.abspath(project_root)
    current = os.path.abspath(current_file_dir or project_root)
    try:
        if os.path.commonpath([root, current]) != root:
            return {}
    except ValueError:
        return {}
    cache_key = (root, current)
    cached = _GO_MODULE_ROOT_CACHE.get(cache_key)
    if cached is not None:
        return cached

    discovered: dict[str, list[str]] = {}
    cursor = current if os.path.isdir(current) else os.path.dirname(current)
    while True:
        manifest_path = os.path.join(cursor, "go.mod")
        try:
            with open(manifest_path, "r", encoding="utf-8-sig") as handle:
                content = handle.read()
        except FileNotFoundError:
            content = ""
        except (OSError, UnicodeError):
            content = ""
        match = re.search(r"(?m)^\s*module\s+([^\s]+)\s*$", content)
        if match:
            module_name = match.group(1).strip()
            if module_name:
                discovered.setdefault(module_name, []).append(os.path.normpath(cursor))
        if cursor == root:
            break
        parent = os.path.dirname(cursor)
        if parent == cursor or os.path.commonpath([root, parent]) != root:
            break
        cursor = parent

    resolved = {
        module_name: tuple(sorted(set(module_roots)))
        for module_name, module_roots in discovered.items()
    }
    _GO_MODULE_ROOT_CACHE[cache_key] = resolved
    return resolved


def _resolve_go_module_import(source: str, project_root: str, current_file_dir: str) -> str:
    module_roots_by_name = _go_module_roots(project_root, current_file_dir)
    matching_modules = [
        module_name
        for module_name in module_roots_by_name
        if source == module_name or source.startswith(f"{module_name}/")
    ]
    if not matching_modules:
        return ""

    module_name = max(matching_modules, key=len)
    module_roots = module_roots_by_name[module_name]
    if len(module_roots) != 1:
        return ""
    module_root = module_roots[0]
    subpath = source[len(module_name):].lstrip("/\\")
    candidate_abs = os.path.join(module_root, to_os_path(subpath)) if subpath else module_root
    if os.path.isdir(candidate_abs):
        return to_posix_path(os.path.relpath(candidate_abs, project_root))
    for candidate in expand_filesystem_candidates(candidate_abs):
        if os.path.isfile(candidate):
            return to_posix_path(os.path.relpath(candidate, project_root))
    return ""


def _scoped_alias_map(current_file_dir: str, project_root: str, *, strict: bool = False) -> dict[str, str]:
    scopes = ENVIRONMENT.get("scoped_path_aliases", []) or []
    if not current_file_dir or not project_root or not isinstance(scopes, list):
        return {}
    project_abs = os.path.abspath(project_root)
    current_abs = os.path.abspath(current_file_dir)
    try:
        current_rel = to_posix_path(os.path.relpath(current_abs, project_abs)).strip("/")
    except ValueError:
        return {}

    matches = []
    for scope in scopes:
        if not isinstance(scope, dict):
            continue
        scope_root = to_posix_path(str(scope.get("scope_root") or ".")).strip("/") or "."
        if scope_root != "." and current_rel != scope_root and not current_rel.startswith(f"{scope_root}/"):
            continue
        matches.append(scope)
    matches.sort(key=lambda item: len(to_posix_path(str(item.get("scope_root") or ".")).split("/")), reverse=True)
    if not matches:
        return {}

    selected = matches[0]
    if strict and sum(item.get("scope_root", ".") == selected.get("scope_root", ".") for item in matches) != 1:
        return {}
    if strict and (not isinstance(selected.get("path_aliases"), dict)
            or any(not isinstance(selected.get(key, "."), str) or os.path.isabs(selected.get(key, "."))
                   for key in ("scope_root", "base_url"))):
        return {}
    scope_root = to_os_path(str(selected.get("scope_root") or "."))
    base_url = to_os_path(str(selected.get("base_url") or "."))
    alias_map: dict[str, str] = {}
    for alias_key, alias_targets in (selected.get("path_aliases") or {}).items():
        if not isinstance(alias_targets, list) or not alias_targets:
            if strict:
                return {}
            continue
        if strict and (not isinstance(alias_key, str) or not alias_key
                or len(alias_targets) != 1 or not isinstance(alias_targets[0], str) or not alias_targets[0]
                or os.path.isabs(alias_targets[0]) or alias_key.count("*") > 1
                or any(token in alias_key.rstrip("*") for token in ("*", "?", "[", "\\", "::"))
                or "*" in alias_targets[0].removesuffix("/*")):
            return {}
        clean_alias = str(alias_key)[:-1] if str(alias_key).endswith("*") else str(alias_key)
        clean_target = strip_current_directory_prefix(str(alias_targets[0]).replace("/*", "")).strip("/") or "."
        target_abs = os.path.abspath(os.path.join(project_abs, scope_root, base_url, to_os_path(clean_target)))
        try:
            if os.path.commonpath((project_abs, target_abs)) != project_abs:
                if strict:
                    return {}
                continue
        except ValueError:
            if strict:
                return {}
            continue
        alias_map[clean_alias] = to_posix_path(os.path.relpath(target_abs, project_abs))
    return alias_map


def get_alias_map(current_file_dir: str = "", project_root: str = "") -> dict[str, str]:
    scoped = _scoped_alias_map(current_file_dir, project_root)
    if scoped:
        return scoped
    path_aliases = ENVIRONMENT.get("path_aliases", {}) or {}
    if not path_aliases:
        target_override = DYNAMIC_CONFIG.get("_target_root_override", {})
        if isinstance(target_override, dict) and target_override.get("enabled"):
            return {}
        return {"@/": "src"}

    alias_map = {}
    for alias_key, alias_targets in path_aliases.items():
        if not alias_targets:
            continue
        clean_alias = alias_key[:-1] if alias_key.endswith("*") else alias_key
        clean_target = strip_current_directory_prefix(alias_targets[0].replace("/*", "")).strip("/")
        alias_map[clean_alias] = clean_target or "."
    return alias_map or {"@/": "src"}


def resolve_project_import(source: str, current_file_dir: str, workspace_root: str, project_root: str, alias_map: dict[str, str] | None = None, language: str = "typescript", *, declared_alias_only: bool = False) -> str:
    source = source or ""
    if declared_alias_only and (not source or source.startswith(".") or os.path.isabs(source)
            or any(token in source for token in ("\\", "::", "?", "#", "\x00"))
            or any(part in {"", ".", ".."} for part in source.split("/")) or not alias_map):
        return source
    
    # [Polyglot] Python Module Resolution (e.g. "my_package.utils")
    if language == "python" and not source.startswith(".") and not os.path.isabs(source):
        # Convert dots to paths and check project root
        dot_path = source.replace(".", os.sep)
        candidate_abs = os.path.join(project_root, dot_path)
        for candidate in expand_filesystem_candidates(candidate_abs):
            if os.path.isfile(candidate):
                return to_posix_path(os.path.relpath(candidate, project_root))
    if language == "go" and not source.startswith(".") and not os.path.isabs(source):
        go_module_target = _resolve_go_module_import(source, project_root, current_file_dir)
        if go_module_target:
            return go_module_target
    if language in {"java", "csharp", "go"} and not source.startswith(".") and not os.path.isabs(source):
        package_path = source.replace(".", os.sep).replace("/", os.sep)
        candidate_abs = os.path.join(project_root, package_path)
        for candidate in expand_filesystem_candidates(candidate_abs):
            if os.path.isfile(candidate):
                return to_posix_path(os.path.relpath(candidate, project_root))

    if not declared_alias_only and language in {"typescript", "javascript"} and not source.startswith("."):
        workspace_package_target = _resolve_workspace_package_import(source, project_root)
        if workspace_package_target:
            return workspace_package_target

    alias_map = alias_map or get_alias_map(current_file_dir, project_root)

    sorted_aliases = sorted(alias_map.items(), key=lambda item: len(item[0]), reverse=True)

    def _source_matches_alias(value: str, alias_value: str) -> bool:
        if not alias_value:
            return False
        if value == alias_value:
            return True
        if value.startswith(alias_value):
            # Boundary-aware matching avoids accidental partial captures.
            next_idx = len(alias_value)
            if alias_value.endswith("/"):
                return True
            if next_idx < len(value) and value[next_idx] in {"/", "\\"}:
                return True
        return False

    def _candidate_bases_for_alias(rel_target: str) -> list[str]:
        rel_target_norm = to_os_path(rel_target)
        return [
            os.path.join(project_root, rel_target_norm),
            os.path.join(workspace_root, rel_target_norm),
        ]

    def _nearest_config_root(start_dir: str, stop_root: str) -> str | None:
        cache_key = (os.path.normpath(start_dir), os.path.normpath(stop_root))
        cached = _NEAREST_CONFIG_ROOT_CACHE.get(cache_key)
        if cached:
            return cached

        current = os.path.normpath(start_dir)
        stop = os.path.normpath(stop_root)
        config_markers = ("tsconfig.json", "jsconfig.json", "tsconfig.app.json")

        while True:
            if any(os.path.exists(os.path.join(current, marker)) for marker in config_markers):
                _NEAREST_CONFIG_ROOT_CACHE[cache_key] = current
                return current
            if current == stop:
                break
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent

        _NEAREST_CONFIG_ROOT_CACHE[cache_key] = ""
        return None

    def _heuristic_alias_candidate_bases(alias_value: str, rel_target: str) -> list[str]:
        """
        Universal fallback for alias-based imports when static alias map is stale
        against a specific project's tsconfig/jsconfig.
        """
        candidates = []
        # Common monorepo/app conventions where "@/" may point to project root.
        if alias_value.startswith("@"):
            candidates.extend(
                [
                    project_root,
                    os.path.join(project_root, "src"),
                    os.path.join(project_root, "app"),
                ]
            )
            nearest_cfg_root = _nearest_config_root(current_file_dir, project_root)
            if nearest_cfg_root:
                candidates.extend(
                    [
                        nearest_cfg_root,
                        os.path.join(nearest_cfg_root, "src"),
                        os.path.join(nearest_cfg_root, "app"),
                    ]
                )
        # If alias target is not root, still probe project root as fallback.
        if rel_target not in {"", ".", "./"}:
            candidates.append(project_root)

        deduped = []
        seen = set()
        for candidate in candidates:
            norm = os.path.normpath(candidate)
            if norm in seen:
                continue
            seen.add(norm)
            deduped.append(norm)
        return deduped

    matched_alias_entries: list[tuple[str, str, str]] = []
    declared_candidates = set()
    matching_length = max((len(alias) for alias in alias_map if _source_matches_alias(source, alias)), default=0)
    for alias, rel_target in sorted_aliases:
        if not _source_matches_alias(source, alias):
            continue
        if declared_alias_only and len(alias) != matching_length:
            continue

        source_tail = source[len(alias):].lstrip("/\\")
        matched_alias_entries.append((alias, rel_target, source_tail))
        candidate_roots = ([os.path.join(project_root, to_os_path(rel_target))] if declared_alias_only
                           else _candidate_bases_for_alias(rel_target))
        for base_root in candidate_roots:
            resolved_base = os.path.join(base_root, source_tail.replace("/", os.sep))
            for candidate in expand_filesystem_candidates(resolved_base, language=language):
                if os.path.isfile(candidate):
                    if declared_alias_only:
                        canonical = os.path.realpath(candidate)
                        if is_target_path_contained(workspace_root, canonical):
                            declared_candidates.add(canonical)
                        continue
                    return to_posix_path(os.path.relpath(candidate, project_root))

    if declared_alias_only:
        return (to_posix_path(os.path.relpath(next(iter(declared_candidates)), project_root))
                if len(declared_candidates) == 1 else source)

    # Alias matched but static map couldn't resolve path; apply conservative
    # project-root fallbacks to reduce false negatives.
    for alias, rel_target, source_tail in matched_alias_entries:
        for base_root in _heuristic_alias_candidate_bases(alias, rel_target):
            resolved_base = os.path.join(base_root, source_tail.replace("/", os.sep))
            for candidate in expand_filesystem_candidates(resolved_base, language=language):
                if os.path.isfile(candidate):
                    return to_posix_path(os.path.relpath(candidate, project_root))

    if source.startswith("."):
        resolved_base = os.path.abspath(os.path.join(current_file_dir, source.replace("/", os.sep)))
        for candidate in expand_filesystem_candidates(resolved_base, language=language):
            if os.path.isfile(candidate):
                return to_posix_path(os.path.relpath(candidate, project_root))
    return source


def _workspace_alias_source_candidate(source: str, current_file_dir: str, workspace_root: str,
                                      source_project: str, projects: dict, *, language="typescript") -> dict | None:
    """Adapt the existing declared-alias resolver to selected project ownership, not graph authority."""
    if language not in {"typescript", "javascript"} or source_project not in projects:
        return None
    root = os.path.realpath(workspace_root)
    current = os.path.realpath(current_file_dir)
    source_root = os.path.realpath(projects[source_project])
    if (not is_target_path_contained(root, current)
            or not is_target_path_contained(root, source_root)
            or not is_target_path_contained(source_root, current)):
        return None
    aliases = _scoped_alias_map(current_file_dir, workspace_root, strict=True)
    resolved = resolve_project_import(source, current_file_dir, root, root, aliases,
                                      language, declared_alias_only=True)
    if resolved == source:
        return None
    target = os.path.realpath(os.path.join(root, to_os_path(resolved)))
    if not is_target_path_contained(root, target):
        return None
    owners = []
    for key, value in projects.items():
        project_root = os.path.realpath(value)
        if is_target_path_contained(root, project_root) and is_target_path_contained(project_root, target):
            owners.append((len(project_root), str(key), project_root))
    owners.sort(reverse=True)
    if (not owners or owners[0][1] == source_project
            or len(owners) > 1 and owners[0][0] == owners[1][0]):
        return None
    _, target_project, target_root = owners[0]
    if not target_project or any(token in target_project for token in ("::", "/", "\\")):
        return None
    rel = to_posix_path(os.path.relpath(target, target_root))
    return {"version": "v1-declared-workspace-alias-source", "source_project": source_project,
            "target_ref": f"{target_project}::{rel}", "workspace_rel": to_posix_path(os.path.relpath(target, root))}

def workspace_import_source_candidate(source: str, current_file_dir: str, workspace_root: str,
                                      source_project: str, projects: dict, *, language="typescript",
                                      package_context=None, source_index=None, package_policy=None,
                                      admission_policy=None, metadata_policy=None, scoped_alias_maps=None) -> dict | None:
    """One optional source route; held package metadata never changes graph resolution."""
    if package_context is None:
        return _workspace_alias_source_candidate(source, current_file_dir, workspace_root,
                                                source_project, projects, language=language)
    from tools.core.workspace_package_source_contract import (
        CANDIDATE_VERSION, candidate_valid, context_valid, source_bases, source_spellings)
    if language not in {"typescript", "javascript"} or not context_valid(
            package_context, package_policy, project=source_project,
            admission_policy=admission_policy, metadata_policy=metadata_policy) or not isinstance(source_index, dict):
        return None
    root = Path(workspace_root).absolute()
    current = Path(current_file_dir).absolute()
    if not current.is_relative_to(root) or root.as_posix() != package_context["root"]:
        return None
    caller_path = current.relative_to(root).as_posix()
    # An explicit alias (including an unsupported/ambiguous one) must not fall
    # through to a competing package interpretation.
    for scope in (ENVIRONMENT.get("scoped_path_aliases", []) or []) if scoped_alias_maps is None else scoped_alias_maps:
        scope_root = str(scope.get("scope_root") or ".") if isinstance(scope, dict) else ""
        if scope_root == "." or caller_path == scope_root or caller_path.startswith(scope_root + "/"):
            for key in (scope.get("path_aliases") or {}) if isinstance(scope, dict) else ():
                prefix = str(key).removesuffix("*").rstrip("/")
                if source == prefix or source.startswith(prefix + "/"):
                    return None
    route = source_bases(package_context, source, caller_path, package_policy)
    if route is None:
        return None
    matches = [item for spelling in source_spellings(route[2], package_policy)
               for item in source_index.get(spelling, [])]
    if len(matches) != 1:
        return None
    owner, rel, row = matches[0]
    candidate = {"version": CANDIDATE_VERSION, "source_project": source_project,
                 "target_ref": f"{owner}::{rel}", "workspace_rel": row.get("workspace_rel"),
                 "package_name": route[0]["name"], "subpath": route[1],
                 "workspace_input_identity": package_context["input_identity"],
                 "target_source_hash": row.get("hash"),
                 "target_ast_contract_version": row.get("ast_contract_version")}
    return candidate if candidate_valid(candidate, package_context, package_policy,
        project=source_project, source=source, caller_path=caller_path,
        admission_policy=admission_policy, metadata_policy=metadata_policy) else None
