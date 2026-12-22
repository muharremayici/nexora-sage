"""
Smart Cache Manager determines if the source files have changed since the last run.
Allows the pipeline to skip extracting engines and reuse previous JSON artifacts.
"""
import os
import io
import time
import hashlib
import codecs
import sqlite3
from pathlib import Path
import tools.core.config as runtime_config
from tools.core.config import ROOT, RAW_DIR, SOURCE_EXTENSIONS, SKIP_DIRS, CONFIG_FILE, DISCOVERY_FILE, CONFIG_DIR, save_json_atomic
from tools.core.atlas_io import load_atlas_data
from tools.core.atlas_integrity import generator_fingerprint as atlas_generator_fingerprint
from tools.core.atlas_integrity import configuration_fingerprint, payload_sha256, source_fingerprint
from tools.core.atlas_typescript_inputs import auxiliary_context_identity, auxiliary_input_policy
from tools.core.typescript_config_owner import config_owner_input_identity, config_owner_matches_live
from tools.core.json_io import load_json_file, load_raw_artifact_path, raw_artifact_content_fingerprint
from tools.core.repository_topology import (
    configured_project_ownership_exclusions, is_project_owned_path, prune_owned_walk_dirs,
)
from tools.core.source_files import is_analysis_source_file
from tools.core.source_snapshot_integrity import snapshot_hash_algorithms
from tools.core.projects_registry import resolve_projects
from tools.core.logger import logger

CACHE_FILE = RAW_DIR / ".pipeline_cache.json"
CACHE_COMPLETION_AUTHORITY = "committed_atlas_inputs_v1"


def _raise_walk_error(error):
    raise error


def _atlas_input_references(project, root, source_paths, auxiliary_paths):
    """Return ingestion identities only for the exact live owned inventory."""
    if not isinstance(project, dict):
        return None
    inventory = project.get("typescript_auxiliary_inputs", {})
    files = project.get("files")
    if (not auxiliary_context_identity(inventory)
            or inventory.get("project_root") != root.as_posix()
            or not isinstance(files, dict) or set(files) != source_paths
            or not isinstance(inventory.get("files"), dict)
            or set(inventory["files"]) != auxiliary_paths):
        return None
    if any(not isinstance(row, dict) or row.get("status") != "ok"
           for row in inventory["files"].values()):
        return None
    return files, inventory["files"]


def get_project_source_fingerprints(projects=None, *, expected_atlas=None, configuration_owner_inputs=None, physical_inputs=None):
    """One existing walk/read pass; optional Atlas binding never blesses new inputs."""
    project_roots = projects if isinstance(projects, dict) else resolve_projects(ROOT)
    auxiliary_suffixes = tuple(auxiliary_input_policy()["file_suffixes"])
    ownership = configured_project_ownership_exclusions(
        resolve_projects(ROOT) | project_roots, root=ROOT, dynamic_config=runtime_config.DYNAMIC_CONFIG,
    )
    algorithms = snapshot_hash_algorithms()
    owners = configuration_owner_inputs
    if owners is None:
        owners = {key: value["typescript_config_owner"]
                  for key, value in (expected_atlas or {}).items()
                  if isinstance(value, dict) and "typescript_config_owner" in value}
    if not isinstance(owners, dict):
        owners = {}
    configured_paths = set()
    for key, root in project_roots.items():
        context = owners.get(key)
        if config_owner_input_identity(context, key, Path(root).resolve()):
            relative = context["candidate"].get("config_workspace_relative_path")
            if relative:
                configured_paths.add(Path(context["workspace_root"]) / relative)
    config_hashes = {}
    config_bytes = {}
    config_bytes_read = 0

    def read_config_hash(path):
        nonlocal config_bytes_read
        if path not in config_hashes:
            limits = auxiliary_input_policy()
            remaining = limits["max_total_bytes"] - config_bytes_read
            limit = min(limits["max_file_bytes"], remaining)
            if limit <= 0:
                raise ValueError("Configuration verification byte budget exceeded")
            with open(path, "rb") as handle:
                content = handle.read(limit + 1)
            config_bytes_read += len(content)
            if len(content) > limit:
                raise ValueError("Configuration verification byte budget exceeded")
            config_bytes[path] = content
            config_hashes[path] = hashlib.sha256(content).hexdigest()
        return config_hashes[path]

    results = {}
    for pkey, project_root in project_roots.items():
        digest = hashlib.sha256()
        root_path = os.fspath(project_root)
        resolved_root = Path(root_path).resolve()
        excluded = ownership.get(pkey, [])
        digest.update(payload_sha256({
            "root": resolved_root.as_posix(),
            "excluded": [path.as_posix() for path in excluded],
        }).encode("ascii"))
        entries = []
        physical_digest = hashlib.sha256()
        try:
            for walk_root, dirs, files in os.walk(root_path, onerror=_raise_walk_error):
                if physical_inputs is not None:
                    directory = Path(walk_root)
                    if directory.resolve(strict=True) != directory.absolute():
                        raise ValueError("Noncanonical source directory")
                    physical_digest.update(directory.relative_to(resolved_root).as_posix().encode("utf8"))
                    physical_digest.update(b"\0")
                prune_owned_walk_dirs(walk_root, dirs, skipped_names=SKIP_DIRS, excluded_roots=excluded)
                dirs.sort()
                if physical_inputs is not None:
                    for name in dirs:
                        directory = Path(walk_root) / name
                        if directory.resolve(strict=True) != directory.absolute() or not directory.is_dir():
                            raise ValueError("Noncanonical admitted source directory")
                for filename in sorted(files):
                    path = os.path.join(walk_root, filename)
                    rel_path = os.path.relpath(path, root_path).replace("\\", "/")
                    if physical_inputs is not None:
                        physical_path = Path(path)
                        if physical_path.resolve(strict=True) != physical_path.absolute():
                            raise ValueError("Noncanonical source entry")
                        physical_digest.update(payload_sha256({"path": rel_path, "kind": physical_path.lstat().st_mode & 0o170000}).encode("ascii"))
                    if ((is_analysis_source_file(rel_path) or rel_path.lower().endswith(auxiliary_suffixes))
                            and is_project_owned_path(resolved_root, rel_path, excluded_roots=excluded)):
                        entries.append((rel_path, path))
            references = None
            if expected_atlas is not None:
                references = _atlas_input_references(
                    expected_atlas.get(pkey), resolved_root,
                    {rel for rel, _ in entries if is_analysis_source_file(rel)},
                    {rel for rel, _ in entries if rel.lower().endswith(auxiliary_suffixes)},
                )
                if references is None:
                    raise ValueError("Atlas source/auxiliary inventory does not cover live owned inputs")
            for rel_path, path in sorted(entries):
                digest.update(rel_path.encode("utf-8", errors="surrogatepass"))
                digest.update(b"\0")
                source_hash = None
                reference = ""
                if references is not None and rel_path in references[0]:
                    row = references[0][rel_path]
                    reference = row.get("hash") if isinstance(row, dict) else None
                    if (not isinstance(reference, str) or not reference
                            or any(c not in "0123456789abcdef" for c in reference)
                            or str(len(reference)) not in algorithms):
                        raise ValueError("Atlas source identity is unavailable")
                    source_hash = hashlib.new(algorithms[str(len(reference))])
                raw_hash = hashlib.sha256()
                decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
                cached_content = config_bytes.get(Path(path))
                handle = io.BytesIO(cached_content) if cached_content is not None else open(path, "rb")
                with handle:
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        digest.update(chunk)
                        raw_hash.update(chunk)
                        if source_hash is not None:
                            decoder.decode(chunk)
                            source_hash.update(chunk)
                if Path(path) in configured_paths:
                    config_hashes[Path(path)] = raw_hash.hexdigest()
                if source_hash is not None:
                    decoder.decode(b"", final=True)
                    if source_hash.hexdigest() != reference:
                        raise ValueError("Live source differs from completed Atlas")
                if references is not None and rel_path in references[1]:
                    if raw_hash.hexdigest() != references[1][rel_path].get("raw_sha256"):
                        raise ValueError("Live auxiliary input differs from completed Atlas")
                digest.update(b"\0")
            if pkey in owners:
                context = owners[pkey]
                identity = config_owner_input_identity(context, pkey, resolved_root)
                if (not identity or not config_owner_matches_live(
                        context, pkey, resolved_root, ROOT, read_config_hash)):
                    raise ValueError("Configuration owner inputs differ from completed Atlas")
                digest.update(b"configuration_owner\0")
                digest.update(identity.encode("ascii"))
            results[str(pkey)] = digest.hexdigest()
            if physical_inputs is not None:
                physical_inputs[str(pkey)] = physical_digest.hexdigest()
        except (OSError, ValueError) as exc:
            logger.warning("[CACHE] No complete input identity for %s: %s", pkey, exc)
            results[str(pkey)] = ""
            if physical_inputs is not None:
                physical_inputs[str(pkey)] = ""
    return results


def _project_mtimes_from_atlas(atlas=None):
    """Return per-project max mtime from the SQLite-first Atlas artifact."""
    payload = atlas if isinstance(atlas, dict) else load_atlas_data()
    if not isinstance(payload, dict) or not payload:
        return {}
    results = {}
    for pkey, project_payload in payload.items():
        if pkey == "symbols" or not isinstance(project_payload, dict):
            continue
        files = project_payload.get("files", {})
        if not isinstance(files, dict):
            continue
        max_mtime = 0.0
        for file_meta in files.values():
            if not isinstance(file_meta, dict):
                continue
            try:
                mtime = float(file_meta.get("mtime") or 0.0)
            except (TypeError, ValueError):
                mtime = 0.0
            if mtime > max_mtime:
                max_mtime = mtime
        results[str(pkey)] = max_mtime
    return results

def get_project_mtimes():
    """Returns a dictionary mapping project names to their maximum modification time."""
    atlas_mtimes = _project_mtimes_from_atlas()
    if atlas_mtimes:
        logger.info("[FAST] [CACHE] Project mtimes resolved from SQLite-first Atlas metadata.")
        return atlas_mtimes

    projects = resolve_projects(ROOT)
    results = {}
    
    for pkey, p_path in projects.items():
        if not os.path.exists(p_path): continue
        max_mtime = 0.0
        for root, dirs, files in os.walk(p_path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for file in files:
                if any(file.endswith(ext) for ext in SOURCE_EXTENSIONS):
                    fpath = os.path.join(root, file)
                    try:
                        mtime = os.path.getmtime(fpath)
                    except OSError:
                        logger.warning(f"[FAST] [CACHE] Source disappeared during cache scan: {fpath}")
                        continue
                    if mtime > max_mtime:
                        max_mtime = mtime
        results[pkey] = max_mtime
    
    return results

def get_config_mtime():
    """Returns the maximum modification time for relevant config files."""
    max_mtime = 0.0
    policy_files = (
        CONFIG_FILE,
        DISCOVERY_FILE,
        CONFIG_DIR / "architecture_doctrine.json",
        CONFIG_DIR / "architecture_profiles.json",
        CONFIG_DIR / "codemaps.overrides.json",
        CONFIG_DIR / "react_runtime_policy.json",
        CONFIG_DIR / "react_universal_analysis_doctrine.json",
    )
    for cfg_path in policy_files:
        if cfg_path.exists():
            mtime = os.path.getmtime(cfg_path)
            if mtime > max_mtime:
                max_mtime = mtime
    return max_mtime

def get_stale_projects(force=False, *, invalidation_reason=""):
    """
    Returns a list of project keys that need re-scanning.
    If global config changed, returns ALL projects.
    """
    all_projects = list(resolve_projects(ROOT).keys())
    
    if force:
        reason = str(invalidation_reason or "force").strip().lower()
        if reason == "refresh":
            logger.info(
                "[FAST] [CACHE] '--refresh' requested. All projects stale; "
                "normal execution profile and applicability gates remain active."
            )
        else:
            logger.info("[FAST] [CACHE] '--force' flag provided. All projects stale.")
        return all_projects
        
    cache_data = _read_cache_record()
    if cache_data is None:
        logger.info("[FAST] [CACHE] No cache found. All projects stale.")
        return all_projects
        
    try:
        if cache_data.get("completion_authority") != CACHE_COMPLETION_AUTHORITY:
            logger.info("[CACHE] Missing completed Atlas authority. Invalidating legacy cache.")
            return all_projects
        current_commit = load_raw_artifact_path(RAW_DIR / "atlas_commit.json", {})
        if (not isinstance(current_commit, dict) or current_commit.get("state") != "complete"
                or current_commit.get("snapshot_id") != cache_data.get("verified_atlas_snapshot_id")
                or raw_artifact_content_fingerprint(RAW_DIR / "atlas.json")
                != cache_data.get("atlas_state_identity")):
            logger.info("[CACHE] Atlas completion identity changed. Invalidating cache.")
            return all_projects
        cached_mtimes = cache_data.get("project_mtimes", {})
        cached_config_mtime = cache_data.get("global_config_mtime", 0)
        cached_atlas_generator = str(cache_data.get("atlas_generator_fingerprint") or "")
        current_atlas_generator = atlas_generator_fingerprint()
        if not cached_atlas_generator or cached_atlas_generator != current_atlas_generator:
            logger.info("[FAST] [CACHE] Atlas producer fingerprint changed or is missing. Invalidating all project caches.")
            return all_projects
        
        current_config_mtime = get_config_mtime()
        cached_context = cache_data.get("execution_context", {})
        if (current_config_mtime != cached_config_mtime
                or not isinstance(cached_context, dict)
                or cached_context.get("configuration_fingerprint") != configuration_fingerprint()):
            logger.info("[FAST] [CACHE] Runtime Configuration changed! Invalidating all project caches.")
            return all_projects
            
        current_mtimes = get_project_mtimes()
        stale = []
        for pkey, mtime in current_mtimes.items():
            if mtime > cached_mtimes.get(pkey, 0):
                stale.append(pkey)

        cached_fingerprints = cache_data.get("project_source_fingerprints", {})
        if not isinstance(cached_fingerprints, dict):
            logger.info("[FAST] [CACHE] Source fingerprints changed schema or are missing. Invalidating all project caches.")
            return all_projects
        runtime_projects = resolve_projects(ROOT, runtime_config.PROJECT_FILTER)
        unchanged_projects = {
            key: path
            for key, path in runtime_projects.items()
            if key not in stale
        }
        owner_inputs = cache_data.get("configuration_owner_inputs")
        options = {"configuration_owner_inputs": owner_inputs} if isinstance(owner_inputs, dict) and owner_inputs else {}
        current_fingerprints = get_project_source_fingerprints(unchanged_projects, **options)
        for pkey, fingerprint in current_fingerprints.items():
            if not fingerprint or fingerprint != str(cached_fingerprints.get(pkey) or ""):
                stale.append(pkey)
        
        if not stale:
            logger.info("[FAST] [CACHE] All projects are frozen/cached. skipping heavy scans! [LAUNCH]")
        else:
            logger.info(f"[FAST] [CACHE] Stale projects detected: {stale}")
            
        return stale
    except Exception as e:
        logger.warning(f"Failed to read cache: {e}. Defaulting to all projects.")
        return all_projects

def cache_execution_context():
    """Small producer/config fence captured before analysis, not a source rescan."""
    return {
        "atlas_generator_fingerprint": atlas_generator_fingerprint(),
        "configuration_fingerprint": configuration_fingerprint(),
        "global_config_mtime": get_config_mtime(),
    }


def _project_atlas_input_identity(project_key, project):
    identity = {
        "sources": source_fingerprint({project_key: project}),
        "auxiliary": auxiliary_context_identity(project.get("typescript_auxiliary_inputs", {})),
        "root": project.get("project", {}).get("root"),
    }
    if "typescript_config_owner" in project:
        identity["configuration_owner"] = config_owner_input_identity(
            project["typescript_config_owner"], project_key, project.get("project", {}).get("root", ""),
        )
    return payload_sha256(identity)


def completed_atlas_identity():
    """Capture this generation immediately after Atlas returns, before consumers."""
    commit = load_raw_artifact_path(RAW_DIR / "atlas_commit.json", {})
    if not isinstance(commit, dict) or commit.get("state") != "complete":
        return None
    return {key: commit.get(key) for key in ("snapshot_id", "atlas_sha256")}


def update_cache(changed_files=None, *, atlas_completion=None, execution_context=None, failed_steps=(), carry_forward_context=None):
    """Publish only live identities bound to the committed Atlas of this run.

    A cached/no-Atlas run leaves its existing baseline untouched. The existing
    completion walk also verifies Atlas inputs, so edits during execution remain
    stale. A cache receipt is not compiler-semantic or negative-resolution proof.
    """
    if (not isinstance(atlas_completion, dict) or failed_steps
            or not isinstance(execution_context, dict)):
        logger.info("[CACHE] Completion has no successful fresh Atlas authority; baseline unchanged.")
        return False
    if execution_context != cache_execution_context():
        logger.warning("[CACHE] Producer/config changed during execution; baseline unchanged.")
        return False
    commit_path = RAW_DIR / "atlas_commit.json"
    atlas_path = RAW_DIR / "atlas.json"
    commit = load_raw_artifact_path(commit_path, {})
    meta = commit.get("meta", {}) if isinstance(commit, dict) else {}
    if (not isinstance(commit, dict) or commit.get("state") != "complete"
            or not isinstance(meta, dict) or meta.get("kind") != "nexora.atlas_commit"
            or meta.get("version") != "v1"
            or not commit.get("snapshot_id")
            or atlas_completion != {key: commit.get(key) for key in ("snapshot_id", "atlas_sha256")}
            or commit.get("generator_fingerprint") != execution_context["atlas_generator_fingerprint"]
            or commit.get("configuration_fingerprint") != execution_context["configuration_fingerprint"]):
        logger.warning("[CACHE] Completed Atlas commit is missing or has different inputs.")
        return False
    state_identity = raw_artifact_content_fingerprint(atlas_path)
    atlas = load_atlas_data()
    atlas_hash = (state_identity.removeprefix("sqlite:") if state_identity.startswith("sqlite:")
                  else payload_sha256(atlas))
    if not atlas or atlas_hash != commit.get("atlas_sha256"):
        logger.warning("[CACHE] Atlas payload does not match its complete commit.")
        return False
    fingerprint_scope = resolve_projects(ROOT, runtime_config.PROJECT_FILTER)
    physical = {} if carry_forward_context is not None else None
    verified = get_project_source_fingerprints(fingerprint_scope, expected_atlas=atlas, **({"physical_inputs": physical} if physical is not None else {}))
    verified = {key: value for key, value in verified.items() if value}
    if not verified:
        logger.warning("[CACHE] No project matched completed Atlas inputs; baseline unchanged.")
        return False
    # A concurrent artifact replacement or configuration change invalidates the
    # whole observation. Ordinary source edits after their read remain detectable
    # against the old, Atlas-bound digest on the next lookup.
    if (state_identity != raw_artifact_content_fingerprint(atlas_path)
            or commit != load_raw_artifact_path(commit_path, {})
            or execution_context != cache_execution_context()):
        logger.warning("[CACHE] Atlas/config changed during completion verification.")
        return False
    previous_cache = _read_cache_record() or {}
    if not isinstance(previous_cache, dict):
        previous_cache = {}
    all_projects = resolve_projects(ROOT)
    project_identities = {
        key: _project_atlas_input_identity(key, atlas[key])
        for key in all_projects if isinstance(atlas.get(key), dict)
    }
    previous_fingerprints = previous_cache.get("project_source_fingerprints", {})
    previous_project_identities = previous_cache.get("project_atlas_input_identities", {})
    reusable_previous = (
        previous_cache.get("completion_authority") == CACHE_COMPLETION_AUTHORITY
        and previous_cache.get("execution_context") == execution_context
        and isinstance(previous_fingerprints, dict)
        and isinstance(previous_project_identities, dict)
    )
    source_fingerprints = {
        key: value for key, value in previous_fingerprints.items()
        if key in project_identities and key not in fingerprint_scope
        and previous_project_identities.get(key) == project_identities[key]
    } if reusable_previous else {}
    source_fingerprints.update(verified)
    cache_record = {
        "project_mtimes": _project_mtimes_from_atlas(atlas),
        "project_source_fingerprints": source_fingerprints,
        "configuration_owner_inputs": {
            key: atlas[key]["typescript_config_owner"] for key in source_fingerprints
            if "typescript_config_owner" in atlas[key]
        },
        "project_atlas_input_identities": {key: project_identities[key] for key in source_fingerprints},
        "global_config_mtime": execution_context["global_config_mtime"],
        "atlas_generator_fingerprint": execution_context["atlas_generator_fingerprint"],
        "execution_context": execution_context,
        "completion_authority": CACHE_COMPLETION_AUTHORITY,
        "verified_atlas_snapshot_id": commit["snapshot_id"],
        "atlas_state_identity": state_identity,
        "verified_projects": sorted(verified),
        "timestamp": time.time(),
        "source": "committed_atlas_verified_inputs",
        "changed_files_count": len(changed_files or []),
    }
    if (carry_forward_context is not None and physical and all(physical.values())
            and set(verified) == set(fingerprint_scope) and set(atlas) - {"symbols"} == set(fingerprint_scope)
            and carry_forward_context == atlas_carry_forward_context()):
        from tools.core.atlas_store_transfer import carry_forward_policy
        try:
            manifest = _cache_store().atlas_carry_forward_manifest(carry_forward_policy())
            cache_record["atlas_carry_forward_inputs"] = {
                "version": "v2", "context": carry_forward_context, "physical_inputs": physical,
                "group_manifest_sha256": payload_sha256(manifest),
                "produced_run_id": os.environ.get("CODEMAPS_EXTERNAL_RUN_ID"),
            }
        except (ValueError, TypeError) as exc:
            logger.info("[ATLAS_CARRY] completion envelope unavailable: %s", type(exc).__name__)
    save_json_atomic(CACHE_FILE, cache_record)
    logger.info("[CACHE] Completed Atlas input baseline updated for %s project(s).", len(verified))
    return True



def _cache_store():
    from tools.core.artifact_store import STORE
    return STORE

def _read_cache_record():
    """Primary availability is not JSON shadow existence."""
    store = _cache_store()
    if store.use_sqlite and CACHE_FILE.parent.resolve() == store._raw_dir.resolve():
        try:
            return store.read_primary_metadata(".pipeline_cache")
        except (OSError, ValueError, sqlite3.Error) as exc:
            logger.info("[ATLAS_CARRY] cache primary unavailable: %s", type(exc).__name__)
            return None
    return load_json_file(CACHE_FILE, {}) if CACHE_FILE.is_file() else None

def atlas_carry_forward_context():
    """A stable input projection, never a new target traversal or execution."""
    import os
    from tools.core.atlas_store_transfer import carry_forward_policy
    from tools.core.atlas_integrity import carry_forward_producer_profile
    try:
        p = carry_forward_policy()
        if (p.get("enabled") is not True or not _cache_store().use_sqlite
                or not os.environ.get("CODEMAPS_EXTERNAL_RUN_ID")
                or not os.environ.get("CODEMAPS_TARGET_ROOT")
                or any(os.environ.get(key) for key in p["unsupported_environment"])):
            return None
        preflight = _cache_store().read_primary_metadata("external_target_preflight")
        if not isinstance(preflight, dict):
            return None
        summary = preflight.get("summary", {})
        if not isinstance(summary, dict) or not isinstance(preflight.get("meta"), dict) or not isinstance(preflight.get("target"), dict):
            return None
        scope = summary.get("analysis_scope", {})
        if not isinstance(scope, dict):
            return None
        if (summary.get("target_observation_identity", {}).get("status") != "complete"
                or summary.get("inventory_truncated") is not False
                or preflight.get("meta", {}).get("run_id") != os.environ["CODEMAPS_EXTERNAL_RUN_ID"]
                or Path(preflight.get("target", {}).get("root", "")).resolve() != ROOT.resolve()
                or Path(preflight.get("target", {}).get("output_dir", "")).resolve() != RAW_DIR.parent.resolve()
                or not set(summary.get("analysis_language_counts", {})).issubset(p["source_languages"])):
            return None
        roots = resolve_projects(ROOT, runtime_config.PROJECT_FILTER)
        declared = scope.get("effective_runtime_projects")
        if not roots or not isinstance(declared, dict) or set(roots) != set(declared):
            return None
        if any((ROOT / declared[k]).resolve() != root.resolve() for k, root in roots.items()):
            return None
        cfg = runtime_config.DYNAMIC_CONFIG
        if set(cfg) - set(p["runtime_config_fields"]) - set(p["runtime_metadata_fields"]):
            return None
        manifests = summary.get("manifest_files", {})
        if not isinstance(manifests, dict) or not all(isinstance(v, list) for v in manifests.values()):
            return None
        paths = set(summary.get("config_files", []))
        paths.update(x for group in manifests.values() for x in group)
        inputs, total = {}, 0
        for relative in sorted(paths):
            if not isinstance(relative, str):
                return None
            path = ROOT / relative
            if (Path(relative).is_absolute() or Path(relative).drive or ".." in Path(relative).parts
                    or not path.resolve(strict=True).is_relative_to(ROOT.resolve())
                    or path.resolve(strict=True) != path.absolute() or not path.is_file()):
                return None
            with open(path, "rb") as stream:
                raw = stream.read(p["maximum_workspace_file_bytes"] + 1)
            total += len(raw)
            if len(raw) > p["maximum_workspace_file_bytes"] or total > p["maximum_workspace_total_bytes"]:
                return None
            inputs[relative] = hashlib.sha256(raw).hexdigest()
        producer = carry_forward_producer_profile(p)
        return {"version": p["envelope_version"], "model": p["admission_model"],
                "policy": payload_sha256(p), "producer": payload_sha256(producer),
                "execution": cache_execution_context(),
                "runtime_config": payload_sha256({key: cfg.get(key) for key in p["runtime_config_fields"]}),
                "scope": {"target_root": ROOT.resolve().as_posix(),
                          "projects": {k: v.resolve().as_posix() for k, v in sorted(roots.items())},
                          "topology": scope.get("topology_authority_id"),
                          "authority": scope.get("scope_authority_id")},
                "workspace_inputs": inputs}
    except (OSError, ValueError, KeyError, TypeError, LookupError, ImportError) as exc:
        logger.info("[ATLAS_CARRY] input context unavailable: %s", type(exc).__name__)
        return None

def evaluate_atlas_carry_forward(cache, *, current_context, current_fingerprints, physical_inputs, projects):
    """The cache owner's exact-match rule; no artifact transfer or actor grant."""
    envelope = cache.get("atlas_carry_forward_inputs") if isinstance(cache, dict) else None
    if not isinstance(envelope, dict) or envelope.get("version") != "v2":
        return "legacy_or_missing_envelope"
    if not current_context or envelope.get("context") != current_context:
        return "input_context_mismatch"
    if (cache.get("completion_authority") != CACHE_COMPLETION_AUTHORITY
            or sorted(projects) != sorted(cache.get("verified_projects", []))
            or set(cache.get("project_source_fingerprints", {})) != set(projects)
            or not envelope.get("group_manifest_sha256")):
        return "scope_or_completion_mismatch"
    if (not current_fingerprints or any(not v for v in current_fingerprints.values())
            or current_fingerprints != cache.get("project_source_fingerprints")
            or physical_inputs != envelope.get("physical_inputs")
            or set(physical_inputs) != set(projects) or any(not v for v in physical_inputs.values())):
        return "source_or_physical_inputs_changed"
    return ""

def try_external_atlas_carry_forward(context):
    """Called only by the compiled child under its existing native lock."""
    import os
    import time
    from tools.core.artifact_store import ArtifactStore, CorruptPartitionedPayloadError
    from tools.core.atlas_store_transfer import carry_forward_policy
    from tools.core.external_target_generation import pin_atlas_carry_forward_source, atlas_carry_source_matches
    started = time.monotonic()
    if context is None:
        return {"status": "MISS", "reason": "current_input_context_unavailable"}
    try:
        p = carry_forward_policy()
        target_dir = RAW_DIR.parent.parent.parent
        source_dir, binding = pin_atlas_carry_forward_source(target_dir, ROOT, os.environ.get("CODEMAPS_EXTERNAL_RUN_ID", ""))
        if source_dir is None:
            return {"status": "MISS", "reason": binding.get("reason")}
        source = ArtifactStore(raw_dir=source_dir / ".raw")
        cache = source.read_primary_metadata(".pipeline_cache")
        envelope = cache.get("atlas_carry_forward_inputs", {}) if isinstance(cache, dict) else {}
        if envelope.get("version") != p["envelope_version"]:
            return {"status": "REFUSED", "reason": "legacy_or_missing_envelope"}
        if envelope.get("context") != context:
            return {"status": "REFUSED", "reason": "input_context_mismatch"}
        if not atlas_carry_source_matches(source_dir, binding):
            return {"status": "REFUSED", "reason": "source_anchor_changed"}
        commit = source.read_primary_metadata("atlas_commit")
        if (not isinstance(commit, dict) or commit.get("state") != "complete"
                or commit.get("snapshot_id") != cache.get("verified_atlas_snapshot_id")
                or cache.get("atlas_state_identity") != "sqlite:" + commit.get("atlas_sha256", "")
                or sorted(commit.get("projects", [])) != sorted(context["scope"]["projects"])):
            return {"status": "REFUSED", "reason": "source_commit_mismatch"}
        previous_origin = cache.get("carry_forward")
        if (previous_origin and previous_origin.get("destination_run_id") != binding["source_run_id"]
                or not previous_origin and envelope.get("produced_run_id") != binding["source_run_id"]):
            return {"status": "REFUSED", "reason": "source_origin_mismatch"}
        roots = resolve_projects(ROOT, runtime_config.PROJECT_FILTER)
        physical = {}
        fingerprints = get_project_source_fingerprints(roots,
            configuration_owner_inputs=cache.get("configuration_owner_inputs"), physical_inputs=physical)
        verified_at = time.monotonic()
        reason = evaluate_atlas_carry_forward(cache, current_context=context, current_fingerprints=fingerprints,
                                             physical_inputs=physical, projects=roots)
        if reason:
            return {"status": "REFUSED", "reason": reason}
        logger.info("[ATLAS_CARRY] state=ADMITTED source=%s destination=%s",
                    binding["source_run_id"], os.environ["CODEMAPS_EXTERNAL_RUN_ID"])
        binding = {**binding, "destination_run_id": os.environ["CODEMAPS_EXTERNAL_RUN_ID"],
                   "input_context_sha256": payload_sha256(context)}
        result = _cache_store().import_atlas_carry_forward(source, p,
            expected_manifest=envelope["group_manifest_sha256"], expected_cache_sha=payload_sha256(cache),
            binding=binding,
            recheck=lambda: atlas_carry_forward_context() == context and atlas_carry_source_matches(source_dir, binding))
        return {**result, "source_run_id": binding["source_run_id"], "input_verification_seconds": round(verified_at - started, 3),
                "transfer_seconds": round(time.monotonic() - verified_at, 3),
                "seconds": round(time.monotonic() - started, 3)}
    except (OSError, ValueError, KeyError, TypeError, CorruptPartitionedPayloadError) as exc:
        return {"status": "REFUSED", "reason": str(exc)[:180]}

