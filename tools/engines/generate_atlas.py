from tools.core.polyglot_imports import import_binding_admission_reusable, import_binding_admission_current
import os
import json
import re
import hashlib
import codecs
import io
import copy
import concurrent.futures
import queue
import sys
from bisect import bisect_left
from pathlib import Path
from time import perf_counter
from typing import Dict, List

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.core.config import CONFIG_FILE, ROOT, RAW_DIR, SOURCE_EXTENSIONS, SKIP_DIRS, normalize_path, ensure_output_dir, save_json_atomic, DYNAMIC_CONFIG
from tools.core.artifact_validator import ensure_valid_payload
from tools.core.analysis_snapshot_lineage import begin_atlas_parent_handoff, complete_atlas_parent_handoff, finish_atlas_parent_handoff
from tools.engines.react_mutation_feedback import atlas_mutation_feedback
from tools.core.declared_test_imports import KEY as TEST_IMPORT_KEY, capture_inventory, store_inventory
from tools.core.atlas_ast_contract import (
    _call_result_alias_invocation_record_valid,
    _direct_optional_alias_record_valid,
    _nested_callback_alias_record_valid,
    _optional_rest_alias_record_valid,
    PARAMETER_CONFIG_CALLBACK_VERSION,
    PARAMETER_CONFIG_CALLBACK_ROLES,
    _parameter_config_callback_record_valid,
    RETURNED_PARAMETER_OPTIONAL_VERSION,
    RETURNED_CALLBACK_ANCHOR_FIELDS,
    RETURNED_CALLBACK_ANCHOR_ROLES,
    _returned_parameter_anchor,
    _returned_parameter_optional_record_valid,
    RETURNED_PARAMETER_CONTEXT_VERSION,
    RETURNED_PARAMETER_CONTEXT_VARIANTS,
    RETURNED_PARAMETER_CONTEXT_COMMON_ROLES,
    _returned_parameter_context_roles,
    _returned_parameter_context_record_valid,
    RETURNED_PARAMETER_UNBRACED_VERSION,
    _returned_parameter_unbraced_roles,
    _returned_parameter_unbraced_record_valid,
    AST_CONTRACT_VERSION,
    SAFE_PARSE_SUCCESS_VERSION,
    SAFE_PARSE_SUCCESS_ROLES,
    safe_parse_success_record_valid,
    EFFECT_SAFE_PARSE_VERSION,
    EFFECT_SAFE_PARSE_ROLES,
    effect_safe_parse_record_valid,
    EFFECT_SAFE_PARSE_MERGE_VERSION,
    EFFECT_SAFE_PARSE_MERGE_ROLES,
    effect_safe_parse_merge_record_valid,
    _jsx_callback_record_valid,
    _call_result_property_binding_record_valid,
    _returned_local_callback_record_valid,
    _local_arrow_sibling_record_valid,
    _local_arrow_result_use_record_valid,
)
from tools.core.source_direct_call_contract import (
    CALLABLE_INDEX_VERSION, CALLABLE_INDEX_SCOPE, callable_index_coverage_current,
    KEY as DIRECT_SAME_CALL_KEY, direct_same_file_call_evidence_valid,
    direct_same_file_call_current, normalize_direct_same_file_calls,
    witness_spans as same_file_witness_spans,
    ARGUMENT_KEY as DIRECT_ARGUMENT_KEY, argument_parameter_evidence_valid, argument_parameter_current,
    argument_witness_spans, normalize_direct_call_companions,
)
from tools.core.returned_callable_source_contract import (
    KEY as RETURNED_CALLABLE_KEY, COVERAGE_KEY as RETURNED_COVERAGE_KEY,
    SCOPED_KEY, scoped_calls_valid, scoped_calls_current, normalize_scoped_calls, scoped_witness_spans,
    returned_callable_valid, returned_callable_current, normalize_returned_callable,
    FIRST_FORMAL_KEY, first_formal_valid, first_formal_current, first_formal_spans, normalize_first_formal,
    returned_coverage_current, normalize_returned_coverage, witness_spans as returned_callable_spans,
)
from tools.core.source_import_call_contract import (
    KEY as DIRECT_IMPORT_CALL_KEY, direct_named_import_call_evidence_valid,
    direct_named_import_call_current, normalize_direct_named_import_calls, witness_spans,
    ARGUMENT_KEY as IMPORT_ARGUMENT_KEY, import_argument_valid, import_argument_current,
    import_argument_spans, normalize_import_argument,
)
from tools.core.source_sink_declaration_contract import (SINK_DECLARATION_VERSION, sink_declaration_records_valid,
    SINK_PARAMETER_USE_VERSION, sink_parameter_use_records_valid, SINK_FORWARD_TARGET_VERSION, sink_forward_target_records_valid,
    SINK_FORWARD_IMPORT_VERSION, sink_forward_import_records_valid)
from tools.core.json_io import load_json_file, raw_artifact_content_fingerprint
from tools.core.wiring_source_observations import normalize_wiring_source_observations
from tools.core.import_occurrence_evidence import normalize_import_occurrences
from tools.core.safeparse_early_return_contract import (
    EARLY_RETURN_VERSION, EARLY_RETURN_ROLES, early_return_roles, early_return_record_valid,
)
from tools.core.factory_return_contract import (
    RESOLVER_FACTORY_VERSION, RESOLVER_FACTORY_SCOPE, resolver_factory_roles, resolver_factory_record_valid,
    FACTORY_RETURN_VERSION, factory_return_record_valid, factory_return_roles, factory_parameter_coverage_valid,
    FACTORY_ARGUMENT_VERSION, factory_argument_record_valid, factory_argument_roles, factory_argument_parent_valid,
)
from tools.core.source_coordinates import (
    _utf16_offset_to_utf8_byte_offset, _utf16_offsets_to_utf8_byte_offsets,
    _native_utf16_span_validator, _normalize_loc_measurement_evidence,
    normalize_same_file_direct_calls, same_file_direct_call_evidence_current,
)
from tools.core.path_engine import get_alias_map, reset_path_resolution_caches, resolve_project_import, to_posix_path, workspace_import_source_candidate
from tools.core.polyglot_imports import (
    extract_direct_import_binding_evidence,
    extract_module_root_import_call_evidence,
    extract_go_qualified_imports,
    extract_imports as extract_polyglot_imports,
    extract_typescript_import_evidence,
)
from tools.core.source_files import count_source_lines, is_analysis_source_file
from tools.core.language_registry import extension_language_map, extensions_for_language, language_for_extension, structure_extensions
from tools.core.language_agnostic_symbols import canonical_symbol_type, normalization_profile_for_language
from tools.core.projects_registry import resolve_runtime_projects
from tools.core.repository_topology import (
    is_project_owned_path,
    project_owned_path_identity,
    configured_project_ownership_exclusions,
    prune_owned_walk_dirs,
)
from tools.core.logger import logger
from tools.core.state_flow import summarize_state_flow_features
from tools.core.state_flow_import_index import build_resolved_module_importer_index
from tools.core.atlas_integrity import atlas_producer_policy_identity, build_atlas_commit, payload_sha256, source_fingerprint, validate_atlas_commit
from tools.core.typescript_config_owner import project_config_owner_contexts
from tools.core.analysis_snapshot_lineage import load_atlas_commit
from tools.core.workload_profile import (
    ast_batch_strategy,
    atlas_project_worker_count as resolve_atlas_project_worker_count,
    build_workload_profile,
)
from tools.core.package_contracts import (
    bind_enclosing_package_entry, build_package_public_contracts, read_enclosing_package_entry,
    unavailable_type_entry_evidence,
)
from tools.core.manifest_declaration_links import build_manifest_declaration_links
from tools.core.manifest_source_links import build_manifest_source_link_index, attach_manifest_source_links
from tools.core.declared_artifact_inputs import collect_declared_artifacts
from tools.core.atlas_typescript_inputs import (
    ResolutionInputCapture, auxiliary_context_identity, auxiliary_input_policy, capture_auxiliary_inputs,
    declaration_input_paths, build_declaration_contract_evidence,
)
from tools.core.source_snapshot_integrity import (
    atlas_raw_identity_metadata, atlas_text_identity_metadata, observe_atlas_text,
    prepare_atlas_raw_read, prepare_atlas_text_read, source_text_hash,
)
from tools.core.honesty_telemetry import record_honesty_event
from tools.core.operational_limits import atlas_batch_sequencer_timeout_seconds
from tools.core.subprocess_telemetry import run_observed_subprocess
from tools.core.node_ast_worker import NodeAstWorkerError, NodeAstWorkerSession
from tools.core.owned_text_bridge import capture_owned_source

# Paths
CODE_MAPS_DIR = Path(__file__).resolve().parent.parent.parent


def _load_atlas_source_entry(entry: Dict, *, owned_root: Path | None = None,
                             owned_profile: str = 'private_owned_text_bridge',
                             text_read_window: int | dict | None = None) -> Dict | None:
    """Existing source-read owner; private capture requires an explicit fixture root.

    The normal path keeps its historical decoding and skip/telemetry semantics.
    The explicit private path does not write Atlas, staging or raw artifacts.
    """
    if owned_root is None and owned_profile != 'private_owned_text_bridge':
        raise ValueError('owned_root_required')
    if owned_root is not None:
        if text_read_window is not None:
            raise ValueError('mixed_ordinary_and_private_source')
        if owned_profile not in ('private_owned_text_bridge', 'private_owned_tsx_text_bridge'):
            raise ValueError('owned_profile_refused')
        from tools.core.json_io import load_json_object_strict
        from tools.core.artifact_validator import ensure_against_schema
        policy = load_json_object_strict(CODE_MAPS_DIR / "config/analysis_snapshot_lineage_contract.json")[
            "artifacts"]["ts_diagnostics"][owned_profile]
        ensure_against_schema(CODE_MAPS_DIR / policy["schema"], "owned_text_bridge", policy)
        captured = capture_owned_source(entry["full_path"], root=owned_root, policy=policy)
        return {**dict(entry), "content": captured.text, "_private_owned_source": captured}
    raw_observation = prepare_atlas_raw_read(text_read_window)
    chunk_bytes = (text_read_window if type(text_read_window) is int and text_read_window > 0
                   else io.DEFAULT_BUFFER_SIZE)
    try:
        # One forward acquisition supplies both raw identity and the historical
        # UTF-8-ignore text. Chunking is buffering, not a file-size admission cap.
        decoder = codecs.getincrementaldecoder('utf-8')(errors='ignore')
        with open(entry["full_path"], 'rb') as source, io.StringIO() as decoded:
            while chunk := source.read(chunk_bytes):
                if not isinstance(raw_observation, dict):
                    raw_observation.update(chunk)
                decoded.write(decoder.decode(chunk))
            decoded.write(decoder.decode(b'', final=True))
            content = decoded.getvalue()
    except Exception as exc:
        record_honesty_event(
            component="generate_atlas", category="caught_error", operation="load_source_entry",
            subject=str(entry.get("full_path")), reason="source entry could not be loaded for Atlas sequencing",
            fallback="skip_source_entry", claim_impact="atlas_incomplete_until_rerun", exception=exc)
        return None
    text_capture = observe_atlas_text(content, text_read_window)
    token = object()
    raw_capture = (raw_observation if isinstance(raw_observation, dict)
                   else raw_observation.bind(entry, text_capture, token))
    return {**entry, "content": content, "_first_read_text": text_capture,
            "_first_read_raw": raw_capture, "_first_read_token": token}


class SizeBoundedDict(dict):
    def __init__(self, max_size=10, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.max_size = max_size
        self._keys_order = list(self.keys())

    def __setitem__(self, key, value):
        if key in self:
            self._keys_order.remove(key)
        self._keys_order.append(key)
        super().__setitem__(key, value)
        if len(self) > self.max_size:
            oldest = self._keys_order.pop(0)
            super().pop(oldest, None)

    def pop(self, key, default=None):
        if key in self._keys_order:
            self._keys_order.remove(key)
        return super().pop(key, default)

    def clear(self):
        self._keys_order.clear()
        super().clear()


GLOBAL_ATLAS_CACHE = SizeBoundedDict(max_size=10)
PYTHON_SEQUENCER = Path(__file__).resolve().parent / "ast_sequencer_python.py"
JAVA_SEQUENCER = Path(__file__).resolve().parent / "ast_sequencer_java.py"
CS_SEQUENCER = Path(__file__).resolve().parent / "ast_sequencer_cs.py"
GO_SEQUENCER = Path(__file__).resolve().parent / "ast_sequencer_go.py"
STD_EXPORT_RE = re.compile(r"export\s+(?:type\s+)?(?:function|class|const|let|var|interface|type)\s+([a-zA-Z0-9_]+)")
NAMED_EXPORT_RE = re.compile(r"export\s+(?:type\s+)?\{(.*?)\}", re.DOTALL)
EXPORT_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
STRUCTURE_FILE_EXTENSIONS = tuple(sorted(structure_extensions()))
AST_FILE_EXTENSIONS = tuple(sorted(SOURCE_EXTENSIONS))
STATIC_NAMED_IMPORT_RE = re.compile(
    r"import\s+(?:type\s+)?(?:[A-Za-z_$][A-Za-z0-9_$]*\s*,\s*)?\{(.*?)\}\s+from\s+['\"](.+?)['\"]",
    re.DOTALL,
)
STATIC_NAMESPACE_IMPORT_RE = re.compile(
    r"import\s+(?:type\s+)?(?:[A-Za-z_$][A-Za-z0-9_$]*\s*,\s*)?\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+['\"](.+?)['\"]"
)
REEXPORT_NAMED_RE = re.compile(r"export\s+(?:type\s+)?\{(.*?)\}\s+from\s+['\"](.+?)['\"]", re.DOTALL)
DYNAMIC_MEMBER_RE = re.compile(
    r"import\(\s*['\"](.+?)['\"]\s*\)\s*\.then\(\s*\(?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)?\s*=>[\s\S]*?\b\2\.([A-Za-z_][A-Za-z0-9_]*)",
    re.DOTALL
)


def _decode_node_batch_response(
    stdout: str,
    *,
    request_id: str,
    expected_paths: set[str],
) -> tuple[dict, dict, str | None]:
    try:
        decoded = json.loads(stdout.strip() or "{}")
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}, {}, "malformed_json"
    if not isinstance(decoded, dict):
        return {}, {}, "response_not_object"
    batch_meta = decoded.get("batchMeta", {})
    response_results = decoded.get("results", {})
    if not isinstance(batch_meta, dict) or not isinstance(response_results, dict):
        return {}, {}, "response_envelope_invalid"
    if str(batch_meta.get("requestId") or "") != request_id:
        return {}, batch_meta, "request_identity_mismatch"
    expected_count = len(expected_paths)
    if (
        int(batch_meta.get("filesRequested", -1) or -1) != expected_count
        or int(batch_meta.get("filesReported", -1) or -1) != expected_count
    ):
        return {}, batch_meta, "response_count_mismatch"
    if set(response_results) != expected_paths:
        return {}, batch_meta, "response_file_set_mismatch"
    return response_results, batch_meta, None


FINGERPRINT_CHUNK_SIZE = 4096


from tools.core.typescript_registry_contract import (
    registry_source_policy, registry_spans, registry_lane_problem,
    registry_member_policy, registry_member_spans, registry_member_lane_problem,
)


class AtlasStagingWriteError(RuntimeError):
    """Raised when resumable Atlas checkpoints cannot be persisted safely."""


def atlas_staging_producer_contract() -> str:
    """Fingerprint every producer/config surface that can change staged AST semantics."""
    digest = hashlib.sha256()
    digest.update(AST_CONTRACT_VERSION.encode("utf-8"))
    producer_paths = [
        Path(__file__),
        CODE_MAPS_DIR / "tools" / "engines" / "ast_sequencer.cjs",
        CODE_MAPS_DIR / "tools" / "engines" / "returned_callable_source.cjs",
        CODE_MAPS_DIR / "tools" / "core" / "returned_callable_source_contract.py",
        PYTHON_SEQUENCER,
        JAVA_SEQUENCER,
        CS_SEQUENCER,
        GO_SEQUENCER,
        CODE_MAPS_DIR / "tools" / "core" / "config.py",
        CODE_MAPS_DIR / "tools" / "core" / "source_files.py",
        CODE_MAPS_DIR / "tools" / "core" / "atlas_ast_contract.py",
        CODE_MAPS_DIR / "tools" / "core" / "search_identifiers.py",
        CODE_MAPS_DIR / "tools" / "core" / "safeparse_early_return_contract.py",
        CODE_MAPS_DIR / "tools" / "core" / "factory_return_contract.py",
        CODE_MAPS_DIR / "tools" / "core" / "typescript_registry_contract.py",
        CODE_MAPS_DIR / "config" / "declarative_registry_review_contract.json",
        CODE_MAPS_DIR / "tools" / "core" / "source_coordinates.py",
        CODE_MAPS_DIR / "tools" / "core" / "source_direct_call_contract.py",
        CODE_MAPS_DIR / "tools" / "core" / "wiring_source_observations.py",
        CODE_MAPS_DIR / "tools" / "core" / "language_registry.py",
        CODE_MAPS_DIR / "tools" / "core" / "language_agnostic_symbols.py",
        CODE_MAPS_DIR / "tools" / "core" / "polyglot_imports.py",
        CODE_MAPS_DIR / "tools" / "core" / "import_occurrence_evidence.py",
        CODE_MAPS_DIR / "tools" / "core" / "atlas_integrity.py",
        CODE_MAPS_DIR / "tools" / "core" / "json_syntax.py",
        CODE_MAPS_DIR / "tools" / "core" / "unmanaged_atomic_io.py",
        CODE_MAPS_DIR / "tools" / "core" / "path_engine.py",
        CODE_MAPS_DIR / "tools" / "core" / "state_flow.py",
        CODE_MAPS_DIR / "tools" / "core" / "repository_topology.py",
        CODE_MAPS_DIR / "tools" / "core" / "repository_root.py",
        CODE_MAPS_DIR / "tools" / "core" / "projects_registry.py",
        CODE_MAPS_DIR / "tools" / "core" / "atlas_typescript_inputs.py",
        CODE_MAPS_DIR / "tools" / "core" / "manifest_declaration_links.py",
        CODE_MAPS_DIR / "tools" / "core" / "manifest_source_links.py",
        CODE_MAPS_DIR / "tools" / "core" / "declared_artifact_inputs.py",
        CODE_MAPS_DIR / "tools" / "core" / "patch_input.py",
        CODE_MAPS_DIR / "tools" / "core" / "target_repository_trust.py",
        CODE_MAPS_DIR / "tools" / "core" / "package_contracts.py",
        CODE_MAPS_DIR / "tools" / "core" / "workspace_package_source_contract.py",
        CODE_MAPS_DIR / "tools" / "core" / "source_snapshot_integrity.py",
        CODE_MAPS_DIR / "config" / "source_snapshot_store_policy.json",
        Path(CONFIG_FILE),
        Path(CONFIG_FILE).parent / "architecture_doctrine.json",
        Path(CONFIG_FILE).parent / "language_registry.json",
        Path(CONFIG_FILE).parent / "language_agnostic_symbols.json",
    ]
    for producer_path in producer_paths:
        resolved = producer_path.resolve()
        digest.update(resolved.as_posix().encode("utf-8", errors="replace"))
        if resolved.exists():
            digest.update(resolved.read_bytes())
        else:
            digest.update(b"<missing>")
    digest.update(payload_sha256(auxiliary_input_policy()).encode("ascii"))
    digest.update(payload_sha256(atlas_producer_policy_identity(CODE_MAPS_DIR)).encode("ascii"))
    return f"atlas-staging-v2:{digest.hexdigest()}"


def scoped_change_ref(project_key: str, rel_path: str) -> str:
    """Return the canonical cross-project change node consumed downstream."""
    normalized = str(rel_path or "").replace("\\", "/").strip("/")
    return f"{str(project_key or '').strip()}::{normalized}"


def _raw_import_sources_not_in_records(raw_imports, records):
    """Return raw import specifiers that have no rich import record yet."""
    seen_raw_sources = {
        str(record.get("raw_source") or "")
        for record in records or []
        if isinstance(record, dict)
    }
    return [
        str(source)
        for source in raw_imports or []
        if isinstance(source, str) and source and source not in seen_raw_sources
    ]


def _strip_comments_for_scan(content: str) -> str:
    """
    Remove line/block comments before regex-based import/export scanning.
    Prevents commented legacy code from being interpreted as live exports.
    """
    without_blocks = re.sub(r"/\*.*?\*/", "", content, flags=re.DOTALL)
    without_lines = re.sub(r"//.*?$", "", without_blocks, flags=re.MULTILINE)
    return without_lines

def _sanitize_named_export_token(raw_token: str) -> str:
    token = str(raw_token or "").strip().rstrip(";")
    if not token:
        return ""
    if token.startswith("type "):
        token = token[5:].strip()
    token = token.split(" as ")[-1].strip().rstrip(";")
    if not token:
        return ""
    if not EXPORT_IDENTIFIER_RE.fullmatch(token):
        return ""
    return token


def _extract_named_exports(content: str) -> list[str]:
    named_matches = NAMED_EXPORT_RE.findall(content)
    exports: list[str] = []
    for nm in named_matches:
        no_block_comments = re.sub(r"/\*.*?\*/", "", nm, flags=re.DOTALL)
        no_comments = re.sub(r"//.*", "", no_block_comments)
        for token in no_comments.split(","):
            cleaned = _sanitize_named_export_token(token)
            if cleaned:
                exports.append(cleaned)
    return exports


def _extract_exports_for_language(scan_content: str, language: str, ast_symbols: list[dict]) -> list[str]:
    language_norm = str(language or "").lower()
    if language_norm in {"typescript", "javascript", "vue"}:
        std_exports = STD_EXPORT_RE.findall(scan_content)
        named_exports = _extract_named_exports(scan_content)
        return sorted(list(set(std_exports + named_exports)))

    exportable_types = {"function", "class", "variable", "constant"}
    exports = []
    for symbol in ast_symbols:
        if not isinstance(symbol, dict):
            continue
        if not bool(symbol.get("exported")):
            continue
        symbol_type = str(symbol.get("type") or "").lower()
        if symbol_type not in exportable_types:
            continue
        name = str(symbol.get("name") or "").strip()
        if name and EXPORT_IDENTIFIER_RE.fullmatch(name):
            exports.append(name)
    return sorted(set(exports))

def cached_atlas_covers_projects(atlas_data: Dict[str, Dict], expected_projects) -> bool:
    if not atlas_data:
        return False
    expected = {str(project) for project in expected_projects}
    cached = set(atlas_data.keys())
    return expected.issubset(cached)


def previous_atlas_required_for_generation(
    stale_projects,
    expected_projects,
    *,
    bounded_projection: bool,
) -> bool:
    """Keep prior document truth only when this run cannot replace its full scope."""

    if bounded_projection or stale_projects is None:
        return True
    stale = {str(project) for project in stale_projects}
    expected = {str(project) for project in expected_projects}
    return not expected.issubset(stale)


def atlas_state_payload_reuse_hint(
    previous_atlas: object,
    current_atlas: object,
    canonical_fingerprint: str,
) -> dict[str, str]:
    """Authorize state reuse only for exact prior/current object equality."""
    if not isinstance(previous_atlas, dict) or not previous_atlas:
        return {}
    if not isinstance(current_atlas, dict) or previous_atlas != current_atlas:
        return {}
    fingerprint = str(canonical_fingerprint or "")
    if not fingerprint.startswith("sqlite:"):
        return {}
    payload_sha = fingerprint.split(":", 1)[1].strip()
    if not payload_sha:
        return {}
    return {
        "expected_payload_sha": payload_sha,
        "equality_contract": "exact_previous_atlas_object_equality_v1",
    }


def preserve_unselected_bounded_projects(
    atlas: Dict[str, Dict],
    previous_atlas: Dict[str, Dict],
    *,
    bounded_projection: bool,
) -> list[str]:
    """Carry excluded project truth through any bounded canonical generation."""
    if not bounded_projection or not isinstance(previous_atlas, dict):
        return []
    preserved: list[str] = []
    for project_key, project_data in previous_atlas.items():
        if project_key == "symbols" or project_key in atlas or not isinstance(project_data, dict):
            continue
        atlas[project_key] = copy.deepcopy(project_data)
        preserved.append(str(project_key))
    return sorted(preserved)


def bounded_atlas_snapshot_scope(
    atlas: Dict[str, Dict],
    selected_projects,
    surgical_files_by_project,
    *,
    project_filter_active: bool,
) -> dict[str, list[str]] | None:
    if surgical_files_by_project:
        return {
            str(project_key): sorted(
                str(path).replace("\\", "/").strip("/") for path in paths
            )
            for project_key, paths in surgical_files_by_project.items()
        }
    if not project_filter_active:
        return None
    return {
        str(project_key): sorted(
            str(path).replace("\\", "/").strip("/")
            for path in ((atlas.get(project_key) or {}).get("files") or {})
        )
        for project_key in selected_projects
    }


def apply_global_semantic_bridge(
    atlas_by_project: Dict[str, Dict],
    *,
    mutable_project_keys: set[str] | None = None,
) -> int:
    global_api_registry: dict[str, str] = {}
    for project_key, atlas in atlas_by_project.items():
        for rel_path, file_data in (atlas.get("files") or {}).items():
            for feature in file_data.get("features", []):
                if feature.startswith("route_path:"):
                    global_api_registry[feature.split(":", 1)[1]] = (
                        f"{project_key}::{rel_path}"
                    )

    linked = 0
    for project_key, atlas in atlas_by_project.items():
        if mutable_project_keys is not None and project_key not in mutable_project_keys:
            continue
        for rel_path, file_data in (atlas.get("files") or {}).items():
            for candidate in file_data.get("api_candidates", []):
                target_id = global_api_registry.get(candidate)
                if not target_id or target_id == f"{project_key}::{rel_path}":
                    continue
                dependencies = atlas.setdefault("dependencies", {}).setdefault(rel_path, [])
                if target_id not in dependencies:
                    dependencies.append(target_id)
                    linked += 1
                    logger.info(
                        "[GLOBAL BRIDGE] Linked %s::%s -> %s via route %s",
                        project_key,
                        rel_path,
                        target_id,
                        candidate,
                    )
    return linked


def atlas_generation_mode(effective_stale_projects, project_keys, surgical_files) -> str:
    if surgical_files:
        return "surgical"
    if effective_stale_projects is None:
        return "full"
    if set(effective_stale_projects) >= set(project_keys):
        return "full"
    return "incremental"


def _parser_evidence_is_reusable(evidence) -> bool:
    """Reuse real parser observations, including empty files and syntax diagnostics."""
    return (
        isinstance(evidence, dict)
        and evidence.get("reported_by_adapter") is True
        and evidence.get("status") in {"observed", "degraded"}
        and bool(evidence.get("parser_kind"))
        and evidence.get("parser_kind") != "unavailable"
    )


def file_contract_is_current(file_data: Dict) -> bool:
    if not isinstance(file_data, dict):
        return False
    if file_data.get("ast_contract_version") != AST_CONTRACT_VERSION:
        return False
    if str(file_data.get("atlas_rel_path", "")).lower().endswith((".test.tsx", ".spec.tsx")):
        parser = file_data.get("parser_evidence")
        if isinstance(parser, dict) and parser.get("status") == "observed":
            lane = file_data.get("render_assertion_evidence")
            if (not isinstance(lane, dict) or type(lane.get("version")) is not int
                    or lane["version"] != 1 or lane.get("source_hash") != file_data.get("hash")
                    or not isinstance(lane.get("records"), list) or type(lane.get("omitted")) is not int):
                return False
    if "literal_registry_evidence" in file_data:
        try:
            _, policy_hash, _ = registry_source_policy()
        except (OSError, ValueError):
            return False
        lane = file_data["literal_registry_evidence"]
        if not isinstance(lane, dict) or lane.get("policy_sha256") != policy_hash:
            return False
    if not _parser_evidence_is_reusable(file_data.get("parser_evidence")):
        return False
    if file_data.get("language") in {"typescript", "javascript"}:
        if not callable_index_coverage_current(
                file_data.get("callable_index_coverage"), file_data.get("hash"),
                parser_status=file_data["parser_evidence"]["status"]):
            return False
        if not returned_coverage_current(file_data.get(RETURNED_COVERAGE_KEY), file_data.get("hash"),
                                         parser_status=file_data["parser_evidence"]["status"]):
            return False
        root_calls = file_data.get("module_root_import_call_evidence")
        if (not import_binding_admission_reusable(root_calls)
                or root_calls.get("callsite_scope") != "module_root"
                or not isinstance(root_calls.get("calls"), list)
                or type(root_calls.get("omitted")) is not int):
            return False
    required_file_keys = {
        "project_key",
        "atlas_rel_path",
        "workspace_rel",
        "repo_relative_path",
        "target_ref",
    }
    if not required_file_keys.issubset(file_data.keys()):
        return False

    symbols = file_data.get("symbols", [])
    if not isinstance(symbols, list):
        return False

    for symbol in symbols:
        if not isinstance(symbol, dict):
            return False
        required_keys = {
            "exported",
            "export_kind",
            "modifiers",
            "extends",
            "implements",
            "members",
            "member_details",
            "module_specifier",
            "exported_names",
            "dependency_imports",
            "dynamic_imports",
            "ui_dependencies",
            "architectural_markers",
            "runtime_contract",
            "runtime_contract_kind",
            "state_flow",
            "logic_dna",
            "semantic_signature",
            "canonical_symbol_type",
            "framework_tags",
            "normalization_profile",
            "semantic_depth",
            "logic_dna_kind",
            "normalization_confidence",
            "parser_kind",
            "parser_version",
        }
        if not required_keys.issubset(symbol.keys()):
            return False
        if (file_data.get("language") in {"typescript", "javascript"}
                and symbol.get("parser_kind") == "typescript_compiler_api"
                and symbol.get("type") in {"Function", "Arrow", "Hook", "Component"}
                and not same_file_direct_call_evidence_current(
                    symbol.get("same_file_direct_call_evidence"), source_hash=file_data.get("hash"),
                    file_size=file_data.get("size"), line_count=file_data.get("loc"))):
            return False
        if file_data.get("language") in {"typescript", "javascript"}:
            members = symbol.get("member_details", [])
            if not isinstance(members, list):
                return False
            carriers = [symbol, *members]
            initializer = symbol.get("initializer_member_evidence")
            if isinstance(initializer, dict):
                if not isinstance(initializer.get("members", []), list):
                    return False
                carriers.extend(initializer.get("members", []))
            for carrier in carriers:
                if not isinstance(carrier, dict):
                    continue
                calls = carrier.get("import_call_evidence")
                if isinstance(calls, dict) and not import_binding_admission_reusable(calls):
                    return False
                local_calls = carrier.get("local_arrow_import_call_evidence")
                if (isinstance(local_calls, dict) and local_calls.get("records")
                        and not import_binding_admission_current(calls)):
                    return False
            if (symbol.get("parser_kind") == "typescript_compiler_api"
                    and symbol.get("type") in {"Function", "Arrow", "Hook", "Component"}
                    and not import_binding_admission_reusable(symbol.get("import_call_evidence"))):
                return False
        if (file_data.get("language") in {"typescript", "javascript"}
                and symbol.get("parser_kind") == "typescript_compiler_api"
                and symbol.get("type") in {"Function", "Arrow", "Hook", "Component"}
                and not returned_callable_current(symbol.get(RETURNED_CALLABLE_KEY), symbol,
                    source_hash=file_data.get("hash"), file_size=file_data.get("size"),
                    line_count=file_data.get("loc"))):
            return False
        calls = symbol.get("import_call_evidence")
        # Only positive generic carriers or an explicitly stored new child require
        # this additive capability. Missing empty legacy carriers are not upgraded.
        if (file_data.get("language") in {"typescript", "javascript"}
                and symbol.get("parser_kind") == "typescript_compiler_api"
                and symbol.get("type") in {"Function", "Arrow", "Hook", "Component"}
                and (DIRECT_IMPORT_CALL_KEY in symbol and import_binding_admission_current(calls)
                     or isinstance(calls, dict) and calls.get("calls"))):
            if not direct_named_import_call_current(symbol.get(DIRECT_IMPORT_CALL_KEY), calls, symbol,
                    source_hash=file_data.get("hash"), file_size=file_data.get("size"),
                    line_count=file_data.get("loc")):
                return False
        if IMPORT_ARGUMENT_KEY in symbol and not import_argument_current(
                symbol[IMPORT_ARGUMENT_KEY],symbol.get(DIRECT_IMPORT_CALL_KEY),calls,symbol,
                source_hash=file_data.get("hash"),file_size=file_data.get("size"),line_count=file_data.get("loc")):
            return False
        if FIRST_FORMAL_KEY in symbol and not first_formal_current(
                symbol[FIRST_FORMAL_KEY],symbol.get(RETURNED_CALLABLE_KEY),symbol,
                source_hash=file_data.get("hash"),file_size=file_data.get("size"),line_count=file_data.get("loc")):
            return False
        same_file_parent = symbol.get("same_file_direct_call_evidence")
        if (file_data.get("language") in {"typescript", "javascript"}
                and symbol.get("parser_kind") == "typescript_compiler_api"
                and symbol.get("type") in {"Function", "Arrow", "Hook", "Component"}
                and (DIRECT_SAME_CALL_KEY in symbol
                     or isinstance(same_file_parent, dict) and same_file_parent.get("calls"))):
            if not direct_same_file_call_current(symbol.get(DIRECT_SAME_CALL_KEY), same_file_parent, symbol,
                    source_hash=file_data.get("hash"), file_size=file_data.get("size"),
                    line_count=file_data.get("loc")):
                return False
        if SCOPED_KEY in symbol and not scoped_calls_current(
                symbol[SCOPED_KEY], symbol.get(RETURNED_CALLABLE_KEY), symbol,
                source_hash=file_data.get("hash"), file_size=file_data.get("size"), line_count=file_data.get("loc")):
            return False
        if DIRECT_ARGUMENT_KEY in symbol and not argument_parameter_current(
                symbol[DIRECT_ARGUMENT_KEY], symbol.get(DIRECT_SAME_CALL_KEY), same_file_parent, symbol,
                source_hash=file_data.get("hash"), file_size=file_data.get("size"), line_count=file_data.get("loc")):
            return False
        results = symbol.get("local_arrow_result_use_evidence")
        # Only files with complete, nonempty guarded-result facts need this additive lane.
        # Old/incomplete/unsupported files must not become an endless reparse loop.
        if (isinstance(results, dict) and results.get("status") == "observed" and results.get("records")
                and results.get("omitted") == 0):
            def valid_span(span):
                return (isinstance(span, dict) and set(span) == {"start", "end", "line", "end_line"}
                        and all(type(v) is int for v in span.values())
                        and type(file_data.get("size")) is int and type(file_data.get("loc")) is int
                        and 0 <= span["start"] < span["end"] <= file_data["size"]
                        and 1 <= span["line"] <= span["end_line"] <= file_data["loc"])
            if not sink_declaration_records_valid(symbol.get("local_arrow_sink_declaration_evidence"),
                    results["records"], symbol, valid_span, source_hash=file_data.get("hash"),
                    offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION):
                return False
            if not sink_parameter_use_records_valid(symbol.get("local_arrow_sink_parameter_use_evidence"),
                    symbol["local_arrow_sink_declaration_evidence"], results, symbol, valid_span,
                    source_hash=file_data.get("hash"), offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION):
                return False
            parameters = symbol["local_arrow_sink_parameter_use_evidence"]
            if (any(row["status"] == "observed" for row in parameters["records"])
                    and not sink_forward_target_records_valid(symbol.get("local_arrow_sink_forward_target_evidence"),
                        parameters, symbol["local_arrow_sink_declaration_evidence"], results, symbol, valid_span,
                        source_hash=file_data.get("hash"), offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)):
                return False
            if (any(row["status"] == "observed" for row in parameters["records"])
                    and not sink_forward_import_records_valid(symbol.get("local_arrow_sink_forward_import_evidence"),
                        parameters, symbol["local_arrow_sink_declaration_evidence"], results, symbol, valid_span,
                        source_hash=file_data.get("hash"), offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)):
                return False
    return True






def _normalize_polyglot_symbol(
    raw_symbol: Dict,
    content: str,
    language: str = "typescript",
    *,
    utf16_offset_map=None,
    normalization_profile_context=None,
    canonical_type_cache=None,
    local_call_context=None,
    jsx_import_context=None,
    loc_atlas_source_hash=None,
    same_file_direct_call_context=None,
) -> Dict:
    """Normalize TS/JS and polyglot sequencer outputs into the Atlas symbol contract."""
    name = str(raw_symbol.get("name") or "anonymous")
    raw_type = str(raw_symbol.get("type") or raw_symbol.get("kind") or "Meta")
    type_map = {
        "Method": "Function",
        "Func": "Function",
        "Struct": "Class",
        "Enum": "Class",
        "Property": "Variable",
        "Package": "Meta",
        "Namespace": "Meta",
    }
    symbol_type = type_map.get(raw_type, raw_type)
    allowed_types = {
        "Variable",
        "Component",
        "Hook",
        "Arrow",
        "Class",
        "Function",
        "DefaultExport",
        "Interface",
        "TypeDefinition",
        "ReExportedSymbol",
        "ProxyExport",
        "LocalReExport",
        "Meta",
    }
    if symbol_type not in allowed_types:
        symbol_type = "Meta"

    location = raw_symbol.get("location") if isinstance(raw_symbol.get("location"), dict) else {}
    parser_kind_hint = str(
        raw_symbol.get("parserKind") or raw_symbol.get("parser_kind") or ""
    ).strip()
    compiler_offsets = (
        language in {"typescript", "javascript"}
        and parser_kind_hint == "typescript_compiler_api"
    )
    if compiler_offsets:
        raw_start = raw_symbol.get("start")
        raw_end = raw_symbol.get("end")
        if raw_start in (None, "") or raw_end in (None, ""):
            raise ValueError("TypeScript compiler symbol is missing start or end offset")
        try:
            start = int(raw_start)
            end = int(raw_end)
        except (TypeError, ValueError) as exc:
            raise ValueError("TypeScript compiler symbol has a non-integer offset") from exc
        if end < start:
            raise ValueError(
                f"TypeScript compiler symbol end precedes start: start={start}, end={end}"
            )
    else:
        start = raw_symbol.get("start", location.get("line", 1))
        end = raw_symbol.get("end", start)
        try:
            start = int(start or 1)
        except (TypeError, ValueError):
            start = 1
        try:
            end = int(end or start)
        except (TypeError, ValueError):
            end = start
        if end < start:
            end = start
    raw_line = raw_symbol.get("line", location.get("line"))
    raw_end_line = raw_symbol.get("endLine", raw_symbol.get("end_line", location.get("end_line")))
    raw_source_lines = raw_symbol.get("sourceLines", raw_symbol.get("source_lines", ""))
    if compiler_offsets:
        start = (
            utf16_offset_map[start]
            if utf16_offset_map is not None and start in utf16_offset_map
            else _utf16_offset_to_utf8_byte_offset(content, start)
        )
        end = (
            utf16_offset_map[end]
            if utf16_offset_map is not None and end in utf16_offset_map
            else _utf16_offset_to_utf8_byte_offset(content, end)
        )
    try:
        line = int(raw_line if raw_line not in (None, "") else start)
    except (TypeError, ValueError):
        line = start
    try:
        end_line = int(raw_end_line if raw_end_line not in (None, "") else end)
    except (TypeError, ValueError):
        end_line = end
    if line <= 0:
        line = start
    if end_line < line:
        end_line = max(line, end)
    source_lines = str(raw_source_lines or f"L{line}-L{end_line}")

    signature = str(raw_symbol.get("signature") or raw_symbol.get("detail") or name)
    dna = str(raw_symbol.get("dna") or "")
    if not dna:
        dna = hashlib.sha1(f"{name}:{symbol_type}:{start}:{signature}".encode("utf-8")).hexdigest()[:16]
    logic_dna = str(raw_symbol.get("logicDna") or raw_symbol.get("logic_dna") or "")
    if not logic_dna:
        logic_dna = hashlib.sha256(f"{name}:{symbol_type}:{signature}".encode("utf-8")).hexdigest()
    semantic_signature = str(raw_symbol.get("semanticSignature") or raw_symbol.get("semantic_signature") or signature)
    canonical_type_hint = (
        raw_symbol.get("canonicalSymbolType")
        or raw_symbol.get("canonical_symbol_type")
    )
    if canonical_type_hint:
        canonical_type = str(canonical_type_hint)
    elif canonical_type_cache is not None:
        canonical_cache_key = (language, raw_type)
        if canonical_cache_key not in canonical_type_cache:
            canonical_type_cache[canonical_cache_key] = canonical_symbol_type(
                raw_type,
                language=language,
            )
        canonical_type = str(canonical_type_cache[canonical_cache_key])
    else:
        canonical_type = str(canonical_symbol_type(raw_type, language=language))
    framework_tags = raw_symbol.get("frameworkTags", raw_symbol.get("framework_tags", []))
    if not isinstance(framework_tags, list):
        framework_tags = []
    framework_tags = [str(tag).strip() for tag in framework_tags if isinstance(tag, str) and str(tag).strip()]
    if normalization_profile_context is None:
        default_profile_name, default_profile = normalization_profile_for_language(language)
    else:
        default_profile_name, default_profile = normalization_profile_context
    normalization_profile = str(
        raw_symbol.get("normalizationProfile")
        or raw_symbol.get("normalization_profile")
        or default_profile_name
    )
    semantic_depth = str(raw_symbol.get("semanticDepth") or raw_symbol.get("semantic_depth") or default_profile.get("semantic_depth") or "unavailable")
    logic_dna_kind = str(raw_symbol.get("logicDnaKind") or raw_symbol.get("logic_dna_kind") or default_profile.get("logic_dna_kind") or "unavailable")
    normalization_confidence = str(raw_symbol.get("normalizationConfidence") or raw_symbol.get("normalization_confidence") or default_profile.get("normalization_confidence") or "none")
    parser_kind = str(raw_symbol.get("parserKind") or raw_symbol.get("parser_kind") or default_profile.get("parser_kind") or "unknown")
    parser_version = str(raw_symbol.get("parserVersion") or raw_symbol.get("parser_version") or default_profile.get("parser_version") or "unknown")

    dependencies = raw_symbol.get("dependencies")
    if not isinstance(dependencies, list):
        dependencies = raw_symbol.get("symbols_referenced", [])
    if not isinstance(dependencies, list):
        dependencies = []
    features = raw_symbol.get("features", [])
    if not isinstance(features, list):
        features = []
    returned_anchor = (_normalize_returned_local_callbacks(
        raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context)
        if "returned_local_callback_evidence" in raw_symbol else None)

    measurement = (_normalize_loc_measurement_evidence(raw_symbol, content, utf16_offset_map, local_call_context, loc_atlas_source_hash)
        if "loc_measurement_evidence" in raw_symbol else None)
    same_file_parent = (normalize_same_file_direct_calls(
        raw_symbol["same_file_direct_call_evidence"], content, compiler_offsets=compiler_offsets,
        offset_map=utf16_offset_map, context=same_file_direct_call_context)
        if "same_file_direct_call_evidence" in raw_symbol else None)
    return {
        **({"loc_measurement_evidence": measurement} if measurement is not None else {}),
        "name": name,
        "type": symbol_type,
        "signature": signature,
        "dna": dna,
        "dna_short": dna[:16],
        "logic_dna": logic_dna,
        "logic_dna_short": logic_dna[:16],
        "semantic_signature": semantic_signature,
        "canonical_symbol_type": canonical_type,
        "framework_tags": framework_tags,
        "normalization_profile": normalization_profile,
        "semantic_depth": semantic_depth,
        "logic_dna_kind": logic_dna_kind,
        "normalization_confidence": normalization_confidence,
        "parser_kind": parser_kind,
        "parser_version": parser_version,
        "start": start,
        "end": end,
        "line": line,
        "end_line": end_line,
        "source_lines": source_lines,
        "dependencies": dependencies,
        "features": features,
        "exported": bool(raw_symbol.get("exported", not name.startswith("_"))),
        "export_kind": raw_symbol.get("exportKind", raw_symbol.get("export_kind", "local")),
        "modifiers": raw_symbol.get("modifiers", []) if isinstance(raw_symbol.get("modifiers", []), list) else [],
        "extends": raw_symbol.get("extends", []) if isinstance(raw_symbol.get("extends", []), list) else [],
        "implements": raw_symbol.get("implements", []) if isinstance(raw_symbol.get("implements", []), list) else [],
        "members": raw_symbol.get("members", []) if isinstance(raw_symbol.get("members", []), list) else [],
        "member_details": raw_symbol.get("memberDetails", raw_symbol.get("member_details", [])),
        "initializer_member_evidence": raw_symbol.get("initializerMemberEvidence", raw_symbol.get("initializer_member_evidence")),
        "import_call_evidence": ({key: value for key, value in raw_symbol["import_call_evidence"].items()
            if key not in {DIRECT_IMPORT_CALL_KEY, IMPORT_ARGUMENT_KEY, "local_arrow_import_call_evidence", "local_arrow_result_use_evidence", "local_arrow_sink_declaration_evidence", "local_arrow_sink_parameter_use_evidence", "local_arrow_sink_forward_target_evidence", "local_arrow_sink_forward_import_evidence"}}
            if isinstance(raw_symbol.get("import_call_evidence"), dict) else raw_symbol.get("import_call_evidence")),
        **({DIRECT_IMPORT_CALL_KEY: normalize_direct_named_import_calls(
            raw_symbol, content, utf16_offset_map, local_call_context)}
           if compiler_offsets and isinstance(raw_symbol.get("import_call_evidence"), dict)
           and DIRECT_IMPORT_CALL_KEY in raw_symbol["import_call_evidence"] else {}),
        **({IMPORT_ARGUMENT_KEY: normalize_import_argument(raw_symbol, content, utf16_offset_map, local_call_context)}
           if compiler_offsets and isinstance(raw_symbol.get("import_call_evidence"),dict)
           and IMPORT_ARGUMENT_KEY in raw_symbol["import_call_evidence"] else {}),
        **({"response_json_callable_kind": raw_symbol["responseJsonCallableKind"]}
           if compiler_offsets and "responseJsonCallableKind" in raw_symbol else {}),
        **({"local_arrow_import_call_evidence": _normalize_local_arrow_import_calls(
            raw_symbol, content, utf16_offset_map, local_call_context)}
           if isinstance(raw_symbol.get("import_call_evidence"), dict)
           and "local_arrow_import_call_evidence" in raw_symbol["import_call_evidence"] else {}),
        **({"local_arrow_result_use_evidence": _normalize_local_arrow_import_calls(
            raw_symbol, content, utf16_offset_map, local_call_context, result_use=True)}
           if isinstance(raw_symbol.get("import_call_evidence"), dict)
           and "local_arrow_result_use_evidence" in raw_symbol["import_call_evidence"] else {}),
        **({"local_arrow_sink_declaration_evidence": _normalize_sink_declarations(
            raw_symbol, content, utf16_offset_map, local_call_context)}
           if isinstance(raw_symbol.get("import_call_evidence"), dict)
           and "local_arrow_sink_declaration_evidence" in raw_symbol["import_call_evidence"] else {}),
        **({"local_arrow_sink_parameter_use_evidence": _normalize_sink_parameter_uses(
            raw_symbol, content, utf16_offset_map, local_call_context)}
           if isinstance(raw_symbol.get("import_call_evidence"), dict)
           and "local_arrow_sink_parameter_use_evidence" in raw_symbol["import_call_evidence"] else {}),
        **({"local_arrow_sink_forward_target_evidence": _normalize_sink_forward_targets(
            raw_symbol, content, utf16_offset_map, local_call_context)}
           if isinstance(raw_symbol.get("import_call_evidence"), dict)
           and "local_arrow_sink_forward_target_evidence" in raw_symbol["import_call_evidence"] else {}),
        **({"local_arrow_sink_forward_import_evidence": _normalize_sink_forward_imports(
            raw_symbol, content, utf16_offset_map, local_call_context)}
           if isinstance(raw_symbol.get("import_call_evidence"), dict)
           and "local_arrow_sink_forward_import_evidence" in raw_symbol["import_call_evidence"] else {}),
        **({"event_emitter_singleton_evidence": raw_symbol["event_emitter_singleton_evidence"]}
           if isinstance(raw_symbol.get("event_emitter_singleton_evidence"), dict) else {}),
        **({"factory_source_evidence": raw_symbol["factory_source_evidence"]}
           if isinstance(raw_symbol.get("factory_source_evidence"), dict) else {}),
        **({"class_instance_event_call_evidence": raw_symbol["class_instance_event_call_evidence"]}
           if isinstance(raw_symbol.get("class_instance_event_call_evidence"), dict) else {}),
        **({"same_file_store_action_call_evidence": raw_symbol["same_file_store_action_call_evidence"]}
           if isinstance(raw_symbol.get("same_file_store_action_call_evidence"), dict) else {}),
        **({"same_file_direct_call_evidence": same_file_parent}
           if "same_file_direct_call_evidence" in raw_symbol else {}),
        **(normalize_direct_call_companions(
            raw_symbol, same_file_parent, content, utf16_offset_map, local_call_context)
           if DIRECT_SAME_CALL_KEY in raw_symbol else {}),
        **({"local_arrow_sibling_call_evidence": _normalize_local_arrow_sibling_calls(
            raw_symbol, content, utf16_offset_map, local_call_context)}
           if "local_arrow_sibling_call_evidence" in raw_symbol else {}),
        **({SCOPED_KEY: normalize_scoped_calls(raw_symbol, content, utf16_offset_map, local_call_context)}
           if SCOPED_KEY in raw_symbol else {}),
        **({RETURNED_CALLABLE_KEY: normalize_returned_callable(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context)}
           if RETURNED_CALLABLE_KEY in raw_symbol else {}),
        **({FIRST_FORMAL_KEY: normalize_first_formal(raw_symbol, content, utf16_offset_map, local_call_context)}
           if FIRST_FORMAL_KEY in raw_symbol else {}),
        **({"returned_local_callback_evidence": returned_anchor}
           if "returned_local_callback_evidence" in raw_symbol else {}),
        **({"returned_callback_parameter_optional_call_evidence": _normalize_returned_callback_parameter_optional(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context,
            _normalized_anchor=returned_anchor)}
           if "returned_callback_parameter_optional_call_evidence" in raw_symbol else {}),
        **({"returned_callback_parameter_context_call_evidence": _normalize_returned_callback_parameter_context(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context,
            _normalized_anchor=returned_anchor)}
           if "returned_callback_parameter_context_call_evidence" in raw_symbol else {}),
        **({"returned_callback_parameter_unbraced_if_call_evidence": _normalize_returned_callback_parameter_unbraced(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context,
            _normalized_anchor=returned_anchor)}
           if "returned_callback_parameter_unbraced_if_call_evidence" in raw_symbol else {}),
        **({"call_result_property_binding_evidence": _normalize_call_result_property_bindings(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context)}
           if "call_result_property_binding_evidence" in raw_symbol else {}),
        **({"call_result_alias_invocation_evidence": _normalize_call_result_alias_invocations(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context)}
           if "call_result_alias_invocation_evidence" in raw_symbol else {}),
        **({"call_result_optional_alias_invocation_evidence": _normalize_call_result_alias_invocations(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context, _optional=True)}
           if "call_result_optional_alias_invocation_evidence" in raw_symbol else {}),
        **({"call_result_nested_callback_alias_invocation_evidence": _normalize_call_result_alias_invocations(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context, _nested=True)}
           if "call_result_nested_callback_alias_invocation_evidence" in raw_symbol else {}),
        **({"parameter_config_callback_forwarding_evidence": _normalize_parameter_config_callbacks(
            raw_symbol, content, utf16_offset_map, local_call_context)}
           if "parameter_config_callback_forwarding_evidence" in raw_symbol else {}),
        **({"call_result_optional_rest_alias_invocation_evidence": _normalize_call_result_alias_invocations(
            raw_symbol, content, utf16_offset_map, local_call_context, import_context=jsx_import_context, _optional_rest=True)}
           if "call_result_optional_rest_alias_invocation_evidence" in raw_symbol else {}),
        **{key: _normalize_jsx_callback_evidence(raw_symbol, content, key, utf16_offset_map, local_call_context,
                                               import_context=jsx_import_context)
           for key in ("jsx_prop_callback_evidence", "jsx_parameter_callback_call_evidence") if key in raw_symbol},
        **({"store_hook_selector_evidence": raw_symbol["store_hook_selector_evidence"]}
           if isinstance(raw_symbol.get("store_hook_selector_evidence"), dict) else {}),
        "module_specifier": raw_symbol.get("moduleSpecifier", raw_symbol.get("module_specifier", "")),
        "exported_names": raw_symbol.get("exportedNames", raw_symbol.get("exported_names", [])),
        "dependency_imports": raw_symbol.get("dependencyImports", raw_symbol.get("dependency_imports", [])),
        "dynamic_imports": raw_symbol.get("dynamicImports", raw_symbol.get("dynamic_imports", [])),
        "ui_dependencies": raw_symbol.get("uiDependencies", raw_symbol.get("ui_dependencies", [])),
        "architectural_markers": raw_symbol.get("architecturalMarkers", raw_symbol.get("architectural_markers", [])),
        "runtime_contract": bool(raw_symbol.get("runtimeContract", raw_symbol.get("runtime_contract", False))),
        "runtime_contract_kind": str(raw_symbol.get("contractKind", raw_symbol.get("runtime_contract_kind", "")) or ""),
        "state_flow": summarize_state_flow_features(features),
    }


def _normalize_polyglot_symbols(
    raw_symbols: List[Dict],
    content: str,
    language: str,
    *,
    normalization_profile_context=None,
    canonical_type_cache=None,
    file_evidence_context=None,
) -> List[Dict]:
    """Normalize a file's symbols without rescanning the source for every offset."""

    if not raw_symbols:
        return []
    requested_offsets = []
    local_call_context = None
    has_local_calls = False
    has_same_file_direct_calls = False
    if language in {"typescript", "javascript"}:
        for raw_symbol in raw_symbols:
            if not isinstance(raw_symbol, dict):
                continue
            parser_kind = str(
                raw_symbol.get("parserKind") or raw_symbol.get("parser_kind") or ""
            ).strip()
            if parser_kind != "typescript_compiler_api":
                continue
            if raw_symbol.get("name") == "__file_meta__":
                registry_lane = raw_symbol.get("literalRegistryEvidence")
                if isinstance(registry_lane, dict) and registry_lane.get("records"):
                    has_local_calls = True
                    try:
                        registry_policy, _, _ = registry_source_policy()
                    except (OSError, ValueError):
                        registry_policy = None
                    for span in registry_spans(registry_lane, registry_policy["limits"]) if registry_policy else ():
                        if isinstance(span, dict):
                            requested_offsets.extend(span.get(part) for part in ("start", "end") if type(span.get(part)) is int)
                member_lane = raw_symbol.get("literalRegistryMemberEvidence")
                if isinstance(member_lane, dict) and member_lane.get("records"):
                    has_local_calls = True
                    try:
                        member_policy, _, _ = registry_member_policy()
                    except (OSError, ValueError):
                        member_policy = None
                    for span in registry_member_spans(member_lane, member_policy['limits']) if member_policy else ():
                        if isinstance(span, dict):
                            requested_offsets.extend(span.get(part) for part in ("start", "end") if type(span.get(part)) is int)
                for key, roles in (("clientSafeParseSuccessEvidence", SAFE_PARSE_SUCCESS_ROLES),
                        ("effectSafeParseCallbackEvidence", EFFECT_SAFE_PARSE_ROLES),
                        ("effectSafeParseMergeEvidence", EFFECT_SAFE_PARSE_MERGE_ROLES),
                        ("safeParseEarlyReturnEvidence", None),
                        ("factoryReturnConstructionEvidence", None), ("factoryArgumentConstEvidence", None), ("resolverFactoryEvidence", None)):
                    lane = raw_symbol.get(key)
                    records = lane.get("records") if isinstance(lane, dict) else None
                    if isinstance(records, list) and 0 < len(records) <= 64:
                        has_local_calls = True
                        for row in records:
                            spans = row.get("spans") if isinstance(row, dict) else None
                            selected_roles = (resolver_factory_roles(row) if key == "resolverFactoryEvidence" else early_return_roles(row) if key == "safeParseEarlyReturnEvidence" else factory_argument_roles(row) if key == "factoryArgumentConstEvidence" else factory_return_roles(row)) if roles is None else roles
                            if isinstance(spans, dict) and set(spans) == selected_roles:
                                requested_offsets.extend(span.get(part) for span in spans.values() if isinstance(span, dict)
                                    for part in ("start", "end") if type(span.get(part)) is int)
            for field in ("start", "end"):
                raw_offset = raw_symbol.get(field)
                try:
                    requested_offsets.append(int(raw_offset))
                except (TypeError, ValueError):
                    # Preserve the canonical per-symbol validation error.
                    continue
            if RETURNED_CALLABLE_KEY in raw_symbol:
                has_local_calls = True
                if local_call_context is None:
                    local_call_context = (hashlib.sha256(content.encode("utf-8")).hexdigest(),
                                          _native_utf16_span_validator(content))
                returned = raw_symbol[RETURNED_CALLABLE_KEY]
                if returned_callable_valid(returned, raw_symbol, local_call_context[1],
                        source_hash=local_call_context[0], offset_unit="utf16_code_units"):
                    requested_offsets.extend(span[k] for span in returned_callable_spans(returned)
                                             for k in ("start", "end"))
            if SCOPED_KEY in raw_symbol and local_call_context is not None:
                scoped = raw_symbol[SCOPED_KEY]
                if scoped_calls_valid(scoped, raw_symbol.get(RETURNED_CALLABLE_KEY), raw_symbol, local_call_context[1],
                        source_hash=local_call_context[0], offset_unit="utf16_code_units"):
                    requested_offsets.extend(span[k] for span in scoped_witness_spans(scoped, local_call_context[1])
                                             for k in ("start", "end"))
            if FIRST_FORMAL_KEY in raw_symbol and local_call_context is not None:
                formal=raw_symbol[FIRST_FORMAL_KEY]
                if first_formal_valid(formal,raw_symbol.get(RETURNED_CALLABLE_KEY),raw_symbol,local_call_context[1],
                        source_hash=local_call_context[0],offset_unit="utf16_code_units"):
                    requested_offsets.extend(s[k] for s in first_formal_spans(formal) for k in ("start","end"))
            if "same_file_direct_call_evidence" in raw_symbol:
                has_same_file_direct_calls = True
                has_local_calls = True
                direct_lane = raw_symbol["same_file_direct_call_evidence"]
                direct_rows = direct_lane.get("calls") if isinstance(direct_lane, dict) else None
                if isinstance(direct_rows, list) and len(direct_rows) <= 64:
                    requested_offsets.extend(row["target_start"] for row in direct_rows
                        if isinstance(row, dict) and type(row.get("target_start")) is int
                        and row["target_start"] >= 0)
            if DIRECT_SAME_CALL_KEY in raw_symbol:
                has_local_calls = True
                if local_call_context is None:
                    local_call_context = (hashlib.sha256(content.encode("utf-8")).hexdigest(),
                                          _native_utf16_span_validator(content))
                direct = raw_symbol[DIRECT_SAME_CALL_KEY]
                if direct_same_file_call_evidence_valid(direct, raw_symbol.get("same_file_direct_call_evidence"),
                        raw_symbol, local_call_context[1], source_hash=local_call_context[0],
                        offset_unit="utf16_code_units"):
                    requested_offsets.extend(span[k] for span in same_file_witness_spans(direct) for k in ("start", "end"))
                    argument = raw_symbol.get(DIRECT_ARGUMENT_KEY)
                    if argument_parameter_evidence_valid(argument, direct, raw_symbol.get("same_file_direct_call_evidence"),
                            raw_symbol, local_call_context[1], source_hash=local_call_context[0],
                            offset_unit="utf16_code_units"):
                        requested_offsets.extend(span[k] for span in argument_witness_spans(argument) for k in ("start", "end"))
            measurement = raw_symbol.get("loc_measurement_evidence")
            if isinstance(measurement, dict):
                has_local_calls = True
                spans = measurement.get("spans")
                if isinstance(spans, dict) and set(spans) == {"declaration", "callable"}:
                    for span in spans.values():
                        if isinstance(span, dict):
                            requested_offsets.extend(span[key] for key in ("start", "end") if type(span.get(key)) is int)
            call_evidence = raw_symbol.get("import_call_evidence")
            if isinstance(call_evidence, dict) and DIRECT_IMPORT_CALL_KEY in call_evidence:
                has_local_calls = True
                if local_call_context is None:
                    local_call_context = (hashlib.sha256(content.encode("utf-8")).hexdigest(),
                                          _native_utf16_span_validator(content))
                direct = call_evidence[DIRECT_IMPORT_CALL_KEY]
                if direct_named_import_call_evidence_valid(direct, call_evidence, raw_symbol,
                        local_call_context[1], source_hash=local_call_context[0], offset_unit="utf16_code_units"):
                    requested_offsets.extend(span[k] for span in witness_spans(direct) for k in ("start", "end"))
                    child=call_evidence.get(IMPORT_ARGUMENT_KEY)
                    if import_argument_valid(child,direct,call_evidence,raw_symbol,local_call_context[1],
                            source_hash=local_call_context[0],offset_unit="utf16_code_units"):
                        requested_offsets.extend(s[k] for s in import_argument_spans(child) for k in ("start","end"))
            for key in ("jsx_prop_callback_evidence", "jsx_parameter_callback_call_evidence"):
                lane = raw_symbol.get(key)
                if not isinstance(lane, dict):
                    continue
                has_local_calls = True
                records = lane.get("records")
                if isinstance(records, list) and len(records) <= 64:
                    for row in records:
                        spans = row.get("spans") if isinstance(row, dict) else None
                        if isinstance(spans, dict) and len(spans) <= 14:
                            for span in spans.values():
                                if isinstance(span, dict):
                                    requested_offsets.extend(span[field] for field in ("start", "end")
                                        if type(span.get(field)) is int)
            for lane, roles in (("local_arrow_import_call_evidence", 5), ("local_arrow_result_use_evidence", 12),
                                ("local_arrow_sink_declaration_evidence", (7, 8)),
                                ("local_arrow_sink_parameter_use_evidence", (8, 9, 16, 17)),
                                ("local_arrow_sink_forward_target_evidence", (16, 17, 18, 19, 20)),
                                ("local_arrow_sink_forward_import_evidence", (21, 22)),
                                ("local_arrow_sibling_call_evidence", 9), ("returned_local_callback_evidence", 18),
                                ("returned_callback_parameter_optional_call_evidence", 35),
                                ("returned_callback_parameter_context_call_evidence", None),
                                ("returned_callback_parameter_unbraced_if_call_evidence", None),
                                ("call_result_property_binding_evidence", 14), ("call_result_alias_invocation_evidence", 17),
                                ("call_result_optional_alias_invocation_evidence", 18),
                                ("call_result_nested_callback_alias_invocation_evidence", 25),
                                ("parameter_config_callback_forwarding_evidence", 27),
                                ("call_result_optional_rest_alias_invocation_evidence", 29)):
                parent = raw_symbol if lane in {"local_arrow_sibling_call_evidence", "returned_local_callback_evidence",
                                               "returned_callback_parameter_optional_call_evidence",
                                               "returned_callback_parameter_context_call_evidence",
                                               "returned_callback_parameter_unbraced_if_call_evidence",
                                               "call_result_property_binding_evidence", "call_result_alias_invocation_evidence",
                                               "call_result_optional_alias_invocation_evidence",
                                               "call_result_nested_callback_alias_invocation_evidence",
                                               "parameter_config_callback_forwarding_evidence",
                                               "call_result_optional_rest_alias_invocation_evidence"} else call_evidence
                local_calls = parent.get(lane) if isinstance(parent, dict) else None
                if isinstance(local_calls, dict):
                    has_local_calls = True
                    records = local_calls.get("records")
                    if isinstance(records, list) and len(records) <= 64:
                        for row in records:
                            spans = row.get("spans") if isinstance(row, dict) else None
                            if isinstance(spans, dict) and ((len(spans) in roles if isinstance(roles, tuple) else len(spans) == roles) if roles is not None else
                                    set(spans) == ((_returned_parameter_unbraced_roles(row)
                                        if lane == "returned_callback_parameter_unbraced_if_call_evidence"
                                        else _returned_parameter_context_roles(row)) or set())):
                                for span in spans.values():
                                    if isinstance(span, dict):
                                        requested_offsets.extend(span[key] for key in ("start", "end")
                                            if type(span.get(key)) is int)

    offset_map = _utf16_offsets_to_utf8_byte_offsets(content, requested_offsets)
    # Reuse native direct-import identity; do not parse imports or resolve modules again.
    jsx_import_context = None
    metas = [row for row in raw_symbols if isinstance(row, dict) and row.get("name") == "__file_meta__"]
    bindings = metas[0].get("directImportBindings") if len(metas) == 1 else None
    if (len(metas) == 1 and metas[0].get("parserStatus") == "observed"
            and isinstance(bindings, list) and len(bindings) <= 10000):
        jsx_import_context = {}
        for binding in bindings:
            if (not isinstance(binding, dict)
                    or any(not isinstance(binding.get(key), str) or not binding[key]
                           for key in ("source", "localName", "importedName", "kind", "bindingScope"))
                    or type(binding.get("typeOnly")) is not bool
                    or any(type(binding.get(key)) is not int for key in ("line", "endLine"))):
                jsx_import_context = None
                break
            identity_key = tuple(binding[key] for key in ("source", "localName", "importedName", "kind", "typeOnly", "bindingScope", "line", "endLine"))
            jsx_import_context[identity_key] = jsx_import_context.get(identity_key, 0) + 1
    if local_call_context is None and has_local_calls:
        local_call_context = (hashlib.sha256(content.encode("utf-8")).hexdigest(),
                              _native_utf16_span_validator(content))
    if file_evidence_context is not None and local_call_context is not None:
        file_evidence_context.update(identity=local_call_context[0], valid_span=local_call_context[1], offset_map=offset_map)
    same_file_direct_call_context = ((local_call_context[0], len(content.encode("utf-8")))
        if has_same_file_direct_calls and local_call_context is not None else None)
    loc_atlas_source_hash = (_atlas_text_hash(content)
        if any(isinstance(row, dict) and "loc_measurement_evidence" in row for row in raw_symbols) else None)
    if normalization_profile_context is None:
        normalization_profile_context = normalization_profile_for_language(language)
    if canonical_type_cache is None:
        canonical_type_cache = {}
    return [
        _normalize_polyglot_symbol(
            raw_symbol,
            content,
            language=language,
            utf16_offset_map=offset_map,
            normalization_profile_context=normalization_profile_context,
            canonical_type_cache=canonical_type_cache,
            local_call_context=local_call_context,
            jsx_import_context=jsx_import_context,
            loc_atlas_source_hash=loc_atlas_source_hash,
            same_file_direct_call_context=same_file_direct_call_context,
        )
        for raw_symbol in raw_symbols
    ]


def _symbol_occurrence_dependencies(symbol: Dict) -> List[str]:
    """Return only dependencies owned by one compact symbol occurrence."""

    dependencies = symbol.get("dependencies", [])
    if not isinstance(dependencies, list):
        dependencies = []
    normalized = []
    for dependency in dependencies:
        value = str(dependency or "").strip()
        if value and value not in normalized:
            normalized.append(value)
    module_specifier = str(symbol.get("module_specifier") or "").strip()
    if module_specifier and module_specifier not in normalized:
        normalized.append(module_specifier)
    return normalized


def _build_project_symbol_occurrences(files: Dict[str, Dict]) -> List[Dict]:
    """Build the collision-preserving project index without file-level fanout."""

    occurrences = []
    for rel_path, file_data in files.items():
        if not isinstance(file_data, dict):
            continue
        for symbol in file_data.get("symbols", []) or []:
            if not isinstance(symbol, dict):
                continue
            occurrence = {
                "name": symbol.get("name"),
                "type": symbol.get("type"),
                "file": rel_path,
                "dependencies": _symbol_occurrence_dependencies(symbol),
            }
            for coordinate in ("line", "char", "end_line", "source_lines"):
                if symbol.get(coordinate) is not None:
                    occurrence[coordinate] = symbol[coordinate]
            occurrences.append(occurrence)
    return occurrences


def _atlas_text_hash(content: str) -> str:
    """Return the canonical source hash stored in Atlas file records."""

    return hashlib.md5(content.encode("utf-8")).hexdigest()


def _live_atlas_text_hash(path: str, reference: str = "") -> str | None:
    """Hash live source with the same decoding contract used by Atlas enrichment."""

    with open(path, "r", encoding="utf-8", errors="ignore", newline="") as source_file:
        content = source_file.read()
    return source_text_hash(content, reference) if reference else _atlas_text_hash(content)


def _parser_strategy_for_language(language: str) -> str:
    return {
        "typescript": "node-ast",
        "javascript": "node-ast",
        "python": "python-ast",
        "java": "java-regex",
        "csharp": "cs-regex",
        "go": "go-regex",
    }.get(str(language or "").strip().lower(), "unavailable")


def _callable_index_coverage(raw_results, content, atlas_source_hash, context=None):
    """Bind one native scope observation to the held text and canonical file hash."""
    result = {"version": CALLABLE_INDEX_VERSION, "scope": CALLABLE_INDEX_SCOPE,
              "status": "unavailable", "reason": "contract_or_identity_invalid",
              "source_hash": None, "atlas_source_hash": atlas_source_hash,
              "ast_contract_version": AST_CONTRACT_VERSION}
    if not isinstance(raw_results, list):
        return result
    metas = [row for row in raw_results if isinstance(row, dict) and row.get("name") == "__file_meta__"]
    if len(metas) != 1:
        return result
    meta = metas[0]
    raw = meta.get("callableIndexCoverage")
    parser_status = meta.get("parserStatus")
    if (meta.get("parserKind") != "typescript_compiler_api" or parser_status not in {"observed", "degraded"}
            or not isinstance(raw, dict) or set(raw) != {"version", "scope", "status", "source_hash"}
            or raw.get("version") != CALLABLE_INDEX_VERSION or raw.get("scope") != CALLABLE_INDEX_SCOPE
            or raw.get("status") != ("observed" if parser_status == "observed" else "unavailable_parser")):
        return result
    identity = context.get("identity") if isinstance(context, dict) else None
    if identity is None:
        identity = hashlib.sha256(content.encode("utf-8")).hexdigest()
    if raw.get("source_hash") != identity:
        return result
    result.update(status="observed" if parser_status == "observed" else "unavailable",
                  reason="" if parser_status == "observed" else "parser_unavailable", source_hash=identity)
    if not callable_index_coverage_current(result, atlas_source_hash, parser_status=parser_status):
        result.update(status="unavailable", reason="contract_or_identity_invalid", source_hash=None)
    return result


def _file_parser_evidence(raw_results, language: str) -> Dict[str, object]:
    """Project stable parser evidence owned by one source file."""

    reported = isinstance(raw_results, list)
    meta = next(
        (
            item
            for item in raw_results or []
            if isinstance(item, dict) and item.get("name") == "__file_meta__"
        ),
        {},
    )
    status = str(meta.get("parserStatus") or meta.get("parser_status") or "").strip().lower()
    if status not in {"observed", "degraded", "unavailable"}:
        status = "degraded" if reported else "unavailable"
    return {
        "strategy": _parser_strategy_for_language(language),
        "status": status,
        "reported_by_adapter": reported,
        "parser_kind": str(
            meta.get("parserKind") or meta.get("parser_kind") or "unavailable"
        ),
        "semantic_depth": str(
            meta.get("semanticDepth") or meta.get("semantic_depth") or "unavailable"
        ),
        "parser_diagnostic_count": int(
            meta.get("parserDiagnosticCount") or meta.get("parser_diagnostic_count") or 0
        ),
        "error_family": meta.get("errorFamily", meta.get("error_family")),
        "error_type": meta.get("errorType", meta.get("error_type")),
    }


def _structured_output_evidence(raw_results) -> Dict[str, object]:
    """Carry bounded AST candidates; older scan coverage is not a clean scan."""
    meta = next(
        (item for item in raw_results or []
         if isinstance(item, dict) and item.get("name") == "__file_meta__"),
        {},
    )
    candidates = meta.get("structuredOutputCandidates")
    omitted = meta.get("structuredOutputCandidatesOmitted")
    scope = "xml_template_or_imported_mime_helper_candidate"
    if (meta.get("parserStatus") != "observed"
            or meta.get("structuredOutputScanStatus") != "observed"
            or meta.get("structuredOutputScanVersion") != "v3-xml-mime-helper-argument-candidate"
            or not isinstance(candidates, list) or len(candidates) > 16
            or type(omitted) is not int or omitted < 0
            or any(not isinstance(row, dict)
                   or row.get("kind") != "xml_template_interpolation_candidate"
                   or row.get("sink") not in {
                       "xml_http_response", "xml_file_write", "xml_mime_helper_call_unverified",
                   }
                   or type(row.get("line")) is not int or row["line"] < 1
                   or row.get("proof_status") != "needs_format_native_round_trip"
                   or row.get("evidence_scope") not in {
                       "direct_template_to_literal_xml_sink",
                       "same_file_const_template_to_literal_xml_sink",
                       "direct_template_to_xml_mime_helper_call",
                       "same_file_const_template_to_xml_mime_helper_call",
                   }
                   or ((row.get("sink") == "xml_mime_helper_call_unverified")
                       != (row.get("evidence_scope") in {
                           "direct_template_to_xml_mime_helper_call",
                           "same_file_const_template_to_xml_mime_helper_call",
                       }))
                   or not isinstance(row.get("interpolation_contexts"), list)
                   or not row["interpolation_contexts"]
                   or type(row.get("interpolation_count")) is not int
                   or row["interpolation_count"] < len(row["interpolation_contexts"])
                   or any(context not in {"element_text", "attribute_value", "cdata"}
                          for context in row["interpolation_contexts"])
                   for row in candidates)):
        return {"status": "unavailable", "scope": scope,
                "candidates": [], "omitted": 0}
    return {
        "status": "partial_budget" if omitted else "observed",
        "scope": scope,
        "candidates": candidates,
        "omitted": omitted,
    }








def _normalize_jsx_callback_evidence(raw_symbol, content, key, offset_map=None, context=None, *, import_context=None):
    """Use the file's shared native span/hash context and batch byte map."""
    child = key == "jsx_parameter_callback_call_evidence"
    version = "v1-jsx-object-parameter-inline-call" if child else "v1-jsx-named-import-const-arrow-prop"
    base = {"status": "unavailable", "version": version, "offset_unit": "utf8_bytes",
            "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None,
            "records": [], "omitted": None, "runtime_execution": "not_established"}
    evidence = raw_symbol.get(key)
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    if (not isinstance(evidence, dict)
            or set(evidence) != {"status", "version", "offset_unit", "source_hash", "records", "omitted", "runtime_execution"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != version or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or not isinstance(evidence.get("status"), str)
            or evidence["status"] not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in {"unavailable", "not_applicable"} and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "jsx_callback_contract_or_identity_invalid"}
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    seen = set()
    for row in evidence["records"]:
        if not _jsx_callback_record_valid(row, outer, valid_span, child=child, source_span_validator=valid_span):
            return {**base, "reason": "jsx_callback_record_or_spans_invalid"}
        if not child:
            binding = row["spans"]["import_binding"]
            identity_key = (row["source"], row["localName"], row["importedName"], "named", False,
                            "file_top_level_import_declaration", binding["line"], binding["end_line"])
            if not isinstance(import_context, dict) or import_context.get(identity_key) != 1:
                return {**base, "reason": "jsx_callback_direct_import_identity_unavailable"}
        site = row["spans"]["call" if child else "attribute"]
        unique = (site["start"], site["end"])
        if unique in seen:
            return {**base, "reason": "jsx_callback_duplicate"}
        seen.add(unique)
    offsets = [span[field] for row in evidence["records"] for span in row["spans"].values() for field in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "jsx_callback_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for span in row["spans"].values(): span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}




def _normalize_call_result_property_bindings(raw_symbol, content, offset_map=None, context=None, *, import_context=None):
    """Reuse the native source/import identity and one file-level UTF16 conversion."""
    base = {"status": "unavailable", "version": "v1-direct-named-import-const-object-binding",
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None,
            "records": [], "omitted": None, "runtime_execution": "not_established"}
    evidence = raw_symbol.get("call_result_property_binding_evidence")
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    if (not isinstance(evidence, dict)
            or set(evidence) != {"status", "version", "offset_unit", "source_hash", "records", "omitted", "runtime_execution"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != base["version"] or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or not isinstance(evidence.get("status"), str)
            or evidence["status"] not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in {"unavailable", "not_applicable"} and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "call_result_binding_contract_or_identity_invalid"}
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    seen = set()
    for row in evidence["records"]:
        if not _call_result_property_binding_record_valid(row, outer, valid_span, source_span_validator=valid_span):
            return {**base, "reason": "call_result_binding_record_or_spans_invalid"}
        binding = row["spans"]["import_binding"]
        import_key = (row["source"], row["localName"], row["importedName"], "named", False,
                      "file_top_level_import_declaration", binding["line"], binding["end_line"])
        if not isinstance(import_context, dict) or import_context.get(import_key) != 1:
            return {**base, "reason": "call_result_binding_direct_import_identity_unavailable"}
        site = row["spans"]["binding_element"]
        unique = (site["start"], site["end"])
        if unique in seen:
            return {**base, "reason": "call_result_binding_duplicate"}
        seen.add(unique)
    offsets = [span[key] for row in evidence["records"] for span in row["spans"].values() for key in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "call_result_binding_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for span in row["spans"].values(): span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}










def _normalize_call_result_alias_invocations(raw_symbol, content, offset_map=None, context=None, *, import_context=None, _nested=False, _optional_rest=False, _optional=False):
    """Normalize source-only call sites with the existing batched offsets/import identity."""
    version = "v1-literal-object-arrow-const-property-alias-invocation" if _nested else "v1-immediate-const-property-alias-invocation"
    validator = _nested_callback_alias_record_valid if _nested else _call_result_alias_invocation_record_valid
    key = "call_result_nested_callback_alias_invocation_evidence" if _nested else "call_result_alias_invocation_evidence"
    if _optional:
        version = "v1-immediate-const-property-optional-alias-invocation"
        validator = _direct_optional_alias_record_valid
        key = "call_result_optional_alias_invocation_evidence"
    if _optional_rest:
        version = "v1-import-result-object-callback-optional-rest-alias"
        validator = _optional_rest_alias_record_valid
        key = "call_result_optional_rest_alias_invocation_evidence"
    base = {"status": "unavailable", "version": version,
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None,
            "records": [], "omitted": None, "runtime_execution": "not_established"}
    evidence = raw_symbol.get(key)
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    if (not isinstance(evidence, dict)
            or set(evidence) != {"status", "version", "offset_unit", "source_hash", "records", "omitted", "runtime_execution"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != base["version"] or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or not isinstance(evidence.get("status"), str)
            or evidence["status"] not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in {"unavailable", "not_applicable"} and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "alias_invocation_contract_or_identity_invalid"}
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    seen = set()
    for row in evidence["records"]:
        if not validator(row, outer, valid_span, source_span_validator=valid_span):
            return {**base, "reason": "alias_invocation_record_or_spans_invalid"}
        binding = row["spans"]["import_binding"]
        import_key = (row["source"], row["localName"], row["importedName"], "named", False,
                      "file_top_level_import_declaration", binding["line"], binding["end_line"])
        if not isinstance(import_context, dict) or import_context.get(import_key) != 1:
            return {**base, "reason": "alias_invocation_direct_import_identity_unavailable"}
        site = row["spans"]["invocation"]
        unique = (site["start"], site["end"])
        if unique in seen:
            return {**base, "reason": "alias_invocation_duplicate"}
        seen.add(unique)
    offsets = [span[key] for row in evidence["records"] for span in row["spans"].values() for key in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "alias_invocation_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for span in row["spans"].values(): span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}






def _normalize_parameter_config_callbacks(raw_symbol, content, offset_map=None, context=None):
    """Additive source lane reusing one file coordinate conversion; no import repair."""
    base = {"status": "unavailable", "version": PARAMETER_CONFIG_CALLBACK_VERSION,
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION,
            "source_hash": None, "records": [], "omitted": None, "runtime_execution": "not_established"}
    evidence = raw_symbol.get("parameter_config_callback_forwarding_evidence")
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    if (not isinstance(evidence, dict)
            or set(evidence) != {"status", "version", "offset_unit", "source_hash", "records", "omitted", "runtime_execution"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != base["version"] or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or evidence.get("status") not in ("observed", "incomplete_scan", "unavailable", "not_applicable")
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in ("unavailable", "not_applicable") and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "parameter_callback_contract_or_identity_invalid"}
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    seen = set()
    for row in evidence["records"]:
        if not _parameter_config_callback_record_valid(row, outer, valid_span, source_span_validator=valid_span):
            return {**base, "reason": "parameter_callback_record_or_spans_invalid"}
        site = row["spans"]["invocation"]
        unique = (site["start"], site["end"])
        if unique in seen: return {**base, "reason": "parameter_callback_duplicate"}
        seen.add(unique)
    offsets = [span[key] for row in evidence["records"] for span in row["spans"].values() for key in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "parameter_callback_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for span in row["spans"].values(): span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}




def _normalize_returned_local_callbacks(raw_symbol, content, offset_map=None, context=None, *, import_context=None):
    """Reuse the file's native identity and 18-role batch conversion."""
    base = {"status": "unavailable", "version": "v1-local-react-usecallback-returned-shorthand",
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None,
            "records": [], "omitted": None, "runtime_execution": "not_established"}
    evidence = raw_symbol.get("returned_local_callback_evidence")
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    if (not isinstance(evidence, dict)
            or set(evidence) != {"status", "version", "offset_unit", "source_hash", "records", "omitted", "runtime_execution"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != base["version"] or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or not isinstance(evidence.get("status"), str)
            or evidence["status"] not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in {"unavailable", "not_applicable"} and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "returned_callback_contract_or_identity_invalid"}
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    seen = set()
    for row in evidence["records"]:
        if not _returned_local_callback_record_valid(row, outer, valid_span, source_span_validator=valid_span):
            return {**base, "reason": "returned_callback_record_or_spans_invalid"}
        binding = row["spans"]["import_binding"]
        import_key = ("react", row["localName"], "useCallback", "named", False,
                      "file_top_level_import_declaration", binding["line"], binding["end_line"])
        if not isinstance(import_context, dict) or import_context.get(import_key) != 1:
            return {**base, "reason": "returned_callback_direct_import_identity_unavailable"}
        unique = (row["spans"]["property"]["start"], row["spans"]["property"]["end"])
        if unique in seen:
            return {**base, "reason": "returned_callback_duplicate"}
        seen.add(unique)
    offsets = [span[key] for row in evidence["records"] for span in row["spans"].values() for key in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "returned_callback_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for span in row["spans"].values(): span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}








def _normalize_returned_callback_parameter_optional(raw_symbol, content, offset_map=None, context=None, *, import_context=None,
                                                    _normalized_anchor=None):
    """Validate the separate 35-role lane against a complete independently admitted anchor."""
    base = {"status": "unavailable", "version": RETURNED_PARAMETER_OPTIONAL_VERSION, "offset_unit": "utf8_bytes",
            "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None, "records": [], "omitted": None,
            "runtime_execution": "not_established"}
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    evidence = raw_symbol.get("returned_callback_parameter_optional_call_evidence")
    if (not isinstance(evidence, dict) or set(evidence) != set(base) - {"ast_contract_version"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != base["version"] or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or not isinstance(evidence.get("status"), str)
            or evidence["status"] not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in {"unavailable", "not_applicable"} and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "returned_parameter_contract_or_identity_invalid"}
    if evidence["status"] in {"unavailable", "not_applicable"}:
        return {**base, "status": evidence["status"], "source_hash": identity, "omitted": 0}
    anchor = (_normalized_anchor if _normalized_anchor is not None else
              _normalize_returned_local_callbacks(raw_symbol, content, offset_map, context, import_context=import_context))
    if evidence["status"] in {"observed", "incomplete_scan"} and (anchor["status"] != "observed" or anchor["omitted"]):
        return {**base, "reason": "returned_parameter_complete_anchor_unavailable"}
    anchors = {r["spans"]["property"]["start"]: r for r in raw_symbol.get("returned_local_callback_evidence", {}).get("records", [])}
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    seen = set()
    for row in evidence["records"]:
        if not _returned_parameter_optional_record_valid(row, outer, valid_span, source_span_validator=valid_span):
            return {**base, "reason": "returned_parameter_record_or_spans_invalid"}
        if anchors.get(row["spans"]["property"]["start"]) != _returned_parameter_anchor(row):
            return {**base, "reason": "returned_parameter_anchor_mismatch"}
        unique = tuple(row["spans"][role]["start"] for role in ("declaration", "callback_binding_element", "invocation"))
        if unique in seen: return {**base, "reason": "returned_parameter_duplicate"}
        seen.add(unique)
    offsets = [s[k] for r in evidence["records"] for s in r["spans"].values() for k in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "returned_parameter_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for s in row["spans"].values(): s.update(start=offset_map[s["start"]], end=offset_map[s["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}








def _normalize_returned_callback_parameter_context(raw_symbol, content, offset_map=None, context=None, *, import_context=None,
                                                   _normalized_anchor=None):
    """Normalize exact contextual native evidence in the existing single offset batch."""
    base = {"status": "unavailable", "version": RETURNED_PARAMETER_CONTEXT_VERSION, "offset_unit": "utf8_bytes",
        "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None, "records": [], "omitted": None,
        "runtime_execution": "not_established"}
    if context is None: context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    evidence = raw_symbol.get("returned_callback_parameter_context_call_evidence")
    if (not isinstance(evidence, dict) or set(evidence) != set(base) - {"ast_contract_version"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != base["version"] or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or not isinstance(evidence.get("status"), str)
            or evidence["status"] not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in {"unavailable", "not_applicable"} and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "returned_context_contract_or_identity_invalid"}
    if evidence["status"] in {"unavailable", "not_applicable"}:
        return {**base, "status": evidence["status"], "source_hash": identity, "omitted": 0}
    anchor = (_normalized_anchor if _normalized_anchor is not None else
        _normalize_returned_local_callbacks(raw_symbol, content, offset_map, context, import_context=import_context))
    if anchor["status"] != "observed" or anchor["omitted"]:
        return {**base, "reason": "returned_context_complete_anchor_unavailable"}
    anchors = {r["spans"]["property"]["start"]: r for r in raw_symbol.get("returned_local_callback_evidence", {}).get("records", [])}
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    seen = set()
    for row in evidence["records"]:
        if not _returned_parameter_context_record_valid(row, outer, valid_span, source_span_validator=valid_span):
            return {**base, "reason": "returned_context_record_or_spans_invalid"}
        if anchors.get(row["spans"]["property"]["start"]) != _returned_parameter_anchor(row):
            return {**base, "reason": "returned_context_anchor_mismatch"}
        unique = tuple(row["spans"][role]["start"] for role in ("declaration", "callback_binding_element", "invocation"))
        if unique in seen: return {**base, "reason": "returned_context_duplicate"}
        seen.add(unique)
    offsets = [s[k] for r in evidence["records"] for s in r["spans"].values() for k in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets): return {**base, "reason": "returned_context_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for span in row["spans"].values(): span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}




def _normalize_returned_callback_parameter_unbraced(raw_symbol, content, offset_map=None, context=None, *, import_context=None,
                                                    _normalized_anchor=None):
    """Exact independent unbraced evidence; reuse the existing coordinate/anchor batch."""
    base = {"status": "unavailable", "version": RETURNED_PARAMETER_UNBRACED_VERSION, "offset_unit": "utf8_bytes",
            "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None, "records": [], "omitted": None,
            "runtime_execution": "not_established", "coverage": "finite_source_grammar_only"}
    if context is None: context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    evidence = raw_symbol.get("returned_callback_parameter_unbraced_if_call_evidence")
    if (not isinstance(evidence, dict) or set(evidence) != set(base) - {"ast_contract_version"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != base["version"] or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or evidence.get("coverage") != base["coverage"] or not isinstance(evidence.get("status"), str)
            or evidence["status"] not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in {"unavailable", "not_applicable"} and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "returned_unbraced_contract_or_identity_invalid"}
    if evidence["status"] in {"unavailable", "not_applicable"}:
        return {**base, "status": evidence["status"], "source_hash": identity, "omitted": 0}
    anchor = (_normalized_anchor if _normalized_anchor is not None else
              _normalize_returned_local_callbacks(raw_symbol, content, offset_map, context, import_context=import_context))
    if anchor["status"] != "observed" or anchor["omitted"]:
        return {**base, "reason": "returned_unbraced_complete_anchor_unavailable"}
    anchors = {r["spans"]["property"]["start"]: r for r in raw_symbol.get("returned_local_callback_evidence", {}).get("records", [])}
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    seen = set()
    for row in evidence["records"]:
        if not _returned_parameter_unbraced_record_valid(row, outer, valid_span, source_span_validator=valid_span):
            return {**base, "reason": "returned_unbraced_record_or_spans_invalid"}
        if anchors.get(row["spans"]["property"]["start"]) != _returned_parameter_anchor(row):
            return {**base, "reason": "returned_unbraced_anchor_mismatch"}
        unique = tuple(row["spans"][key]["start"] for key in ("declaration", "callback_binding_element", "invocation"))
        if unique in seen: return {**base, "reason": "returned_unbraced_duplicate"}
        seen.add(unique)
    offsets = [s[key] for r in evidence["records"] for s in r["spans"].values() for key in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(o not in offset_map for o in offsets): return {**base, "reason": "returned_unbraced_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for span in row["spans"].values(): span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}


def _normalize_local_arrow_sibling_calls(raw_symbol, content, offset_map=None, context=None):
    """Use the file's shared span conversion; never upgrade source-call syntax."""
    base = {"status": "unavailable", "version": "v1-immediate-const-arrow-sibling-call",
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION,
            "source_hash": None, "records": [], "omitted": None, "runtime_execution": "not_established"}
    evidence = raw_symbol.get("local_arrow_sibling_call_evidence")
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    if (not isinstance(evidence, dict) or set(evidence) != {"status", "version", "offset_unit", "source_hash", "records", "omitted", "runtime_execution"}
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"
            or evidence.get("version") != base["version"] or evidence.get("source_hash") != identity
            or evidence.get("offset_unit") != "utf16_code_units" or evidence.get("runtime_execution") != "not_established"
            or not isinstance(evidence.get("status"), str)
            or evidence.get("status") not in {"observed", "incomplete_scan", "unavailable", "not_applicable"}
            or not isinstance(evidence.get("records"), list) or len(evidence["records"]) > 64
            or type(evidence.get("omitted")) is not int or evidence["omitted"] < 0
            or (evidence["status"] == "observed" and evidence["omitted"] != 0)
            or (evidence["status"] == "incomplete_scan" and evidence["omitted"] == 0)
            or (evidence["status"] in {"unavailable", "not_applicable"} and (evidence["records"] or evidence["omitted"]))):
        return {**base, "reason": "local_sibling_contract_or_identity_invalid"}
    seen = set()
    outer = {**raw_symbol, "end_line": raw_symbol.get("endLine", raw_symbol.get("end_line"))}
    for row in evidence["records"]:
        if not _local_arrow_sibling_record_valid(row, outer, valid_span):
            return {**base, "reason": "local_sibling_record_or_spans_invalid"}
        key = (row["spans"]["call"]["start"], row["spans"]["call"]["end"])
        if key in seen:
            return {**base, "reason": "local_sibling_duplicate"}
        seen.add(key)
    offsets = [span[k] for row in evidence["records"] for span in row["spans"].values() for k in ("start", "end")]
    if offset_map is None: offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "local_sibling_coordinate_normalization_unavailable"}
    records = copy.deepcopy(evidence["records"])
    for row in records:
        for span in row["spans"].values(): span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}




def _normalize_local_arrow_import_calls(raw_symbol, content, offset_map=None, context=None, *, result_use=False):
    """One file-level coordinate pass; lexical owner is not invocation evidence."""
    base = {"status": "unavailable", "version": "v1-immediate-const-arrow-named-import-call",
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION,
            "source_hash": None, "records": [], "omitted": None,
            "runtime_execution": "not_established"}
    if result_use:
        base["version"] = "v1-immediate-async-const-arrow-guarded-result-argument"
    evidence = raw_symbol["import_call_evidence"]["local_arrow_result_use_evidence" if result_use else "local_arrow_import_call_evidence"]
    if (not isinstance(evidence, dict)
            or raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api"):
        return {**base, "reason": "local_call_metadata_invalid"}
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    records, omitted = evidence.get("records"), evidence.get("omitted")
    if (set(evidence) != {"status", "version", "offset_unit", "source_hash", "records", "omitted", "runtime_execution"}
            or not isinstance(evidence.get("status"), str)
            or evidence.get("status") not in {"observed", "incomplete_scan", "not_applicable", "unavailable"}
            or evidence.get("version") != base["version"] or evidence.get("offset_unit") != "utf16_code_units"
            or evidence.get("source_hash") != identity or evidence.get("runtime_execution") != "not_established"
            or not isinstance(records, list) or len(records) > 64 or type(omitted) is not int or omitted < 0
            or (evidence["status"] == "observed" and omitted != 0)
            or (evidence["status"] == "incomplete_scan" and omitted == 0)
            or (evidence["status"] in {"not_applicable", "unavailable"} and (records or omitted))):
        return {**base, "reason": "local_call_contract_or_identity_invalid"}
    if evidence["status"] not in {"observed", "incomplete_scan"}:
        return {**base, "status": evidence["status"], "reason": "local_call_parser_not_observed"}
    outer_start, outer_end = raw_symbol.get("start"), raw_symbol.get("end")
    seen = set()
    for row in records:
        if result_use:
            if not _local_arrow_result_use_record_valid(row, raw_symbol, valid_span):
                return {**base, "reason": "local_result_use_record_or_spans_invalid"}
            key = (row["spans"]["call"]["start"], row["spans"]["call"]["end"])
            if key in seen:
                return {**base, "reason": "local_result_use_duplicate"}
            seen.add(key)
            continue
        if (not isinstance(row, dict) or set(row) != {"source", "localName", "importedName", "kind", "member",
                "optional", "lexical_owner", "lexical_owner_kind", "spans"}
                or any(not isinstance(row[key], str) or not row[key] for key in
                       ("source", "localName", "importedName", "lexical_owner"))
                or row["kind"] != "named" or row["member"] is not None or row["optional"] is not False
                or row["lexical_owner_kind"] != "const_local_arrow"):
            return {**base, "reason": "local_call_record_invalid"}
        spans = row["spans"]
        if (not isinstance(spans, dict) or set(spans) != {"owner", "owner_binding", "body", "call", "callee"}
                or not all(valid_span(value) for value in spans.values())
                or type(outer_start) is not int or type(outer_end) is not int
                or not outer_start <= spans["owner"]["start"] < spans["owner"]["end"] <= outer_end):
            return {**base, "reason": "local_call_spans_invalid"}
        key = (spans["call"]["start"], spans["call"]["end"])
        if (any(not spans[outer]["start"] <= spans[inner]["start"] < spans[inner]["end"] <= spans[outer]["end"]
                for outer, inner in [("owner", "owner_binding"), ("owner", "body"), ("body", "call"), ("call", "callee")])
                or spans["owner_binding"]["end"] > spans["body"]["start"] or key in seen):
            return {**base, "reason": "local_call_relations_invalid"}
        seen.add(key)
    offsets = [span[key] for row in records for span in row["spans"].values() for key in ("start", "end")]
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "local_call_coordinate_normalization_unavailable"}
    normalized = copy.deepcopy(records)
    for row in normalized:
        for span in row["spans"].values():
            span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": normalized, "omitted": omitted}


def _normalize_sink_declarations(raw_symbol, content, offset_map=None, context=None):
    """Transport the companion with the existing invocation-local coordinate batch."""
    base = {"status": "unavailable", "version": SINK_DECLARATION_VERSION,
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION,
            "source_hash": None, "records": [], "omitted": None, "runtime_execution": "not_established"}
    if raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api":
        return {**base, "reason": "sink_declaration_parser_unavailable"}
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    parent = raw_symbol.get("import_call_evidence", {})
    evidence = parent.get("local_arrow_sink_declaration_evidence")
    result = parent.get("local_arrow_result_use_evidence", {})
    if (not isinstance(result, dict) or not isinstance(evidence, dict)
            or result.get("status") != evidence.get("status") or result.get("omitted") != evidence.get("omitted")
            or not sink_declaration_records_valid(evidence, result.get("records"), raw_symbol, valid_span,
                                                  source_hash=identity, offset_unit="utf16_code_units")):
        return {**base, "reason": "sink_declaration_contract_or_alignment_invalid"}
    records = copy.deepcopy(evidence["records"])
    offsets = [span[k] for row in records for span in row["spans"].values() for k in ("start", "end")]
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "sink_declaration_coordinates_unavailable"}
    for row in records:
        for span in row["spans"].values():
            span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity,
            "records": records, "omitted": evidence["omitted"]}


def _normalize_sink_parameter_uses(raw_symbol, content, offset_map=None, context=None):
    """Normalize complete parameter evaluations using the original coordinate batch."""
    base = {"status": "unavailable", "version": SINK_PARAMETER_USE_VERSION,
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION,
            "source_hash": None, "records": [], "omitted": None, "runtime_execution": "not_established"}
    if raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api":
        return {**base, "reason": "sink_parameter_parser_unavailable"}
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    parent = raw_symbol.get("import_call_evidence", {})
    evidence = parent.get("local_arrow_sink_parameter_use_evidence")
    declarations = parent.get("local_arrow_sink_declaration_evidence")
    results = parent.get("local_arrow_result_use_evidence", {})
    if (not isinstance(results, dict)
            or not sink_parameter_use_records_valid(evidence, declarations, results, raw_symbol, valid_span,
                source_hash=identity, offset_unit="utf16_code_units")):
        return {**base, "reason": "sink_parameter_contract_or_alignment_invalid"}
    records = copy.deepcopy(evidence["records"])
    offsets = [span[k] for row in records for span in row["spans"].values() for k in ("start", "end")]
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "sink_parameter_coordinates_unavailable"}
    for row in records:
        for span in row["spans"].values():
            span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}



def _normalize_sink_forward_companion(raw_symbol, content, offset_map, context, *, lane, version, guard, reason):
    """Transport a complete observed-parent outcome set with the shared coordinate map."""
    base = {"status": "unavailable", "version": version,
            "offset_unit": "utf8_bytes", "ast_contract_version": AST_CONTRACT_VERSION,
            "source_hash": None, "records": [], "omitted": None, "runtime_execution": "not_established"}
    if raw_symbol.get("parserKind", raw_symbol.get("parser_kind")) != "typescript_compiler_api":
        return {**base, "reason": reason + "_parser_unavailable"}
    if context is None:
        context = (hashlib.sha256(content.encode("utf-8")).hexdigest(), _native_utf16_span_validator(content))
    identity, valid_span = context
    parent = raw_symbol.get("import_call_evidence", {})
    if not isinstance(parent, dict) or not guard(
            parent.get(lane), parent.get("local_arrow_sink_parameter_use_evidence"),
            parent.get("local_arrow_sink_declaration_evidence"), parent.get("local_arrow_result_use_evidence"),
            raw_symbol, valid_span, source_hash=identity, offset_unit="utf16_code_units"):
        return {**base, "reason": reason + "_contract_or_alignment_invalid"}
    evidence = parent[lane]
    records = copy.deepcopy(evidence["records"])
    offsets = [span[k] for row in records for span in row["spans"].values() for k in ("start", "end")]
    if offset_map is None:
        offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": reason + "_coordinates_unavailable"}
    for row in records:
        for span in row["spans"].values():
            span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": evidence["status"], "source_hash": identity, "records": records, "omitted": evidence["omitted"]}

def _normalize_sink_forward_targets(raw_symbol, content, offset_map=None, context=None):
    return _normalize_sink_forward_companion(raw_symbol, content, offset_map, context,
        lane="local_arrow_sink_forward_target_evidence", version=SINK_FORWARD_TARGET_VERSION,
        guard=sink_forward_target_records_valid, reason="forward_target")


def _normalize_sink_forward_imports(raw_symbol, content, offset_map=None, context=None):
    return _normalize_sink_forward_companion(raw_symbol, content, offset_map, context,
        lane="local_arrow_sink_forward_import_evidence", version=SINK_FORWARD_IMPORT_VERSION,
        guard=sink_forward_import_records_valid, reason="forward_import")


def _response_field_evidence(raw_results, content: str) -> Dict[str, object]:
    """Transport existing field candidates, not new value/schema authority."""
    base = {"status": "unavailable", "scope": "existing_response_field_state_candidates",
            "version": "v1-literal-response-field-state", "offset_unit": "utf8_bytes",
            "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None, "records": [],
            "schema_authority": "not_established", "runtime_proof": "not_performed"}
    meta = next((row for row in raw_results if isinstance(row, dict)
                 and row.get("name") == "__file_meta__"), {}) if isinstance(raw_results, list) else {}
    evidence = meta.get("responseFieldEvidence")
    if meta.get("parserStatus") != "observed":
        return {**base, "reason": "parser_not_observed"}
    if not isinstance(evidence, dict):
        return {**base, "reason": "response_field_metadata_missing"}
    identity = evidence.get("source_hash")
    if (evidence.get("status") != "observed" or evidence.get("version") != base["version"]
            or evidence.get("offset_unit") != "utf16_code_units"
            or not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{64}", identity)
            or source_text_hash(content, identity) != identity):
        return {**base, "reason": "response_field_identity_or_contract_invalid"}
    records = evidence.get("records")
    features = meta.get("features")
    if not isinstance(records, list) or not isinstance(features, list):
        return {**base, "reason": "response_field_records_invalid"}
    if [feature for feature in features if isinstance(feature, str) and feature.startswith("Hash:")] != [f"Hash:{identity}"]:
        return {**base, "reason": "response_field_atlas_hash_conflict"}
    admitted = {feature for feature in features if isinstance(feature, str)
                and feature.startswith("React:ExternalResponseFieldState:")}
    if not records:
        if admitted:
            return {**base, "reason": "response_field_transport_incomplete"}
        return {**base, "status": "observed", "source_hash": identity}
    valid_span = _native_utf16_span_validator(content)
    def contains(outer, inner):
        return outer["start"] <= inner["start"] < inner["end"] <= outer["end"]
    seen = set()
    for row in records:
        if not isinstance(row, dict) or set(row) != {"feature", "field_path", "spans"}:
            return {**base, "reason": "response_field_record_invalid"}
        path, spans = row["field_path"], row["spans"]
        feature = row["feature"]
        if (not isinstance(feature, str) or feature not in features or not isinstance(path, list) or not path
                or any(not isinstance(key, str) for key in path) or not isinstance(spans, dict)
                or set(spans) != {"fetch", "json", "sink", "argument", "json_binding", "setter_binding"}
                or not all(valid_span(span) for span in spans.values())):
            return {**base, "reason": "response_field_span_or_membership_invalid"}
        if (feature != f"React:ExternalResponseFieldState:{spans['sink']['line']}:{spans['json']['line']}"
                or spans["fetch"]["end"] > spans["json"]["start"]
                or spans["json"]["end"] > spans["sink"]["start"]
                or spans["setter_binding"]["end"] > spans["sink"]["start"]
                or not contains(spans["json"], spans["json_binding"])
                or not contains(spans["sink"], spans["argument"])
                or (spans["sink"]["start"], spans["sink"]["end"]) in seen):
            return {**base, "reason": "response_field_relation_invalid"}
        seen.add((spans["sink"]["start"], spans["sink"]["end"]))
    if {row["feature"] for row in records} != admitted:
        return {**base, "reason": "response_field_transport_incomplete"}
    offsets = [span[key] for row in records for span in row["spans"].values() for key in ("start", "end")]
    offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "response_field_coordinate_normalization_unavailable"}
    normalized = copy.deepcopy(records)
    for row in normalized:
        for span in row["spans"].values():
            span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": "observed", "source_hash": identity, "records": normalized}


def _response_json_return_evidence(raw_results, content: str) -> Dict[str, object]:
    """Normalize finite returned-expression syntax; no schema/Promise authority."""
    base = {"status": "unavailable", "scope": "finite_top_level_async_json_return_expression",
            "version": "v1-three-statement-async-json-return", "offset_unit": "utf8_bytes",
            "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None, "records": [],
            "schema_authority": "not_established", "promise_resolution": "not_established",
            "caller_state_binding": "not_established", "runtime_proof": "not_performed"}
    metas = [row for row in raw_results if isinstance(row, dict) and row.get("name") == "__file_meta__"] if isinstance(raw_results, list) else []
    if len(metas) != 1 or metas[0].get("parserStatus") != "observed":
        return {**base, "reason": "parser_not_uniquely_observed"}
    meta, evidence = metas[0], metas[0].get("responseJsonReturnEvidence")
    if not isinstance(evidence, dict):
        return {**base, "reason": "return_metadata_missing"}
    identity = evidence.get("source_hash")
    if (set(evidence) != {"status", "version", "offset_unit", "source_hash", "record_count", "records"}
            or evidence.get("status") != "observed" or evidence.get("version") != base["version"]
            or evidence.get("offset_unit") != "utf16_code_units"
            or not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{64}", identity)
            or source_text_hash(content, identity) != identity):
        return {**base, "reason": "return_identity_or_contract_invalid"}
    records, features = evidence.get("records"), meta.get("features")
    if (not isinstance(records, list) or type(evidence.get("record_count")) is not int
            or evidence["record_count"] != len(records) or not isinstance(features, list)
            or [value for value in features if isinstance(value, str) and value.startswith("Hash:")] != [f"Hash:{identity}"]):
        return {**base, "reason": "return_count_or_atlas_identity_invalid"}
    valid_span, seen = _native_utf16_span_validator(content), set()
    roles = {"callable", "callable_binding", "body", "fetch", "fetch_binding", "json", "json_binding",
             "response_ref", "return_statement", "return_expression", "selected_expression", "json_ref"}
    for row in records:
        if (not isinstance(row, dict) or set(row) != {"callable_name", "callable_kind", "field_path", "return_type_assertion", "spans"}
                or not isinstance(row["callable_name"], str) or not row["callable_name"]
                or row["callable_kind"] not in ("async_function", "const_async_arrow")
                or type(row["return_type_assertion"]) is not bool
                or not isinstance(row["field_path"], list) or any(not isinstance(key, str) for key in row["field_path"])):
            return {**base, "reason": "return_record_invalid"}
        spans = row["spans"]
        expected = roles | ({"type_assertion"} if row["return_type_assertion"] else set())
        if not isinstance(spans, dict) or set(spans) != expected or not all(valid_span(value) for value in spans.values()):
            return {**base, "reason": "return_spans_invalid"}
        containment = [("callable", "callable_binding"), ("callable", "body"), ("body", "fetch"), ("body", "json"),
                       ("body", "return_statement"), ("fetch", "fetch_binding"), ("json", "json_binding"),
                       ("json", "response_ref"), ("return_statement", "return_expression"),
                       ("return_expression", "selected_expression"), ("selected_expression", "json_ref")]
        if row["return_type_assertion"]:
            containment += [("return_expression", "type_assertion"), ("type_assertion", "selected_expression")]
        key = (spans["return_statement"]["start"], spans["return_statement"]["end"])
        if (any(not spans[outer]["start"] <= spans[inner]["start"] < spans[inner]["end"] <= spans[outer]["end"]
                for outer, inner in containment)
                or any(spans[earlier]["end"] > spans[later]["start"] for earlier, later in
                       [("callable_binding", "body"), ("fetch", "json"), ("json", "return_statement")])
                or key in seen):
            return {**base, "reason": "return_relations_invalid"}
        seen.add(key)
    offsets = [span[key] for row in records for span in row["spans"].values() for key in ("start", "end")]
    offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": "return_coordinate_normalization_unavailable"}
    normalized = copy.deepcopy(records)
    for row in normalized:
        for span in row["spans"].values():
            span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": "observed", "source_hash": identity, "records": normalized}


def _client_safeparse_success_evidence(raw_results, content: str, context=None) -> Dict[str, object]:
    """Keep the original state lane grammar separate from the effect lane."""
    return _safeparse_source_evidence(raw_results, content, context, effect=False)


def _effect_safeparse_callback_evidence(raw_results, content: str, context=None) -> Dict[str, object]:
    """Separate optional source lane; no existing advisory/agent admission change."""
    return _safeparse_source_evidence(raw_results, content, context, effect=True)


def _effect_safeparse_merge_evidence(raw_results, content: str, context=None) -> Dict[str, object]:
    return _safeparse_source_evidence(raw_results, content, context, effect=True, merge=True)


def _safeparse_early_return_evidence(raw_results, content: str, context=None) -> Dict[str, object]:
    return _safeparse_source_evidence(raw_results, content, context, effect=False, early=True)


def _factory_return_construction_evidence(raw_results, content: str, context=None) -> Dict[str, object]:
    return _safeparse_source_evidence(raw_results, content, context, effect=False, factory=True)


def _literal_registry_evidence(raw_results, content: str, context=None) -> Dict[str, object]:
    """Normalize the optional source lane through the existing file coordinate batch."""
    base = {"status": "unavailable", "reason": "registry_metadata_unavailable", "records": [], "record_count": 0,
            "ast_contract_version": AST_CONTRACT_VERSION}
    try:
        policy, digest, width = registry_source_policy()
    except (OSError, ValueError):
        return {**base, "reason": "registry_policy_unavailable"}
    base["policy_sha256"] = digest
    metas = [r for r in raw_results if isinstance(r, dict) and r.get("name") == "__file_meta__"] if isinstance(raw_results, list) else []
    if (len(metas) != 1 or metas[0].get("parserStatus") != "observed"
            or metas[0].get("parserKind") != "typescript_compiler_api"
            or type(metas[0].get("parserDiagnosticCount")) is not int or metas[0]["parserDiagnosticCount"] != 0
            or not isinstance(metas[0].get("features"), list)):
        return base
    lane = metas[0].get("literalRegistryEvidence")
    identity = hashlib.sha256(content.encode("utf-8")).hexdigest()
    if [f for f in metas[0].get("features", []) if isinstance(f, str) and f.startswith("Hash:")] != [f"Hash:{identity}"]:
        return {**base, "reason": "registry_parser_source_identity_invalid"}
    valid = context["valid_span"] if context and "valid_span" in context else _native_utf16_span_validator(content)
    problem = registry_lane_problem(lane, valid, identity=identity, policy=policy, policy_hash=digest, name_limit=width)
    if problem:
        return {**base, "reason": problem, "policy_sha256": digest}
    normalized = copy.deepcopy(lane)
    offsets = context.get("offset_map") if context else None
    if offsets is None:
        offsets = _utf16_offsets_to_utf8_byte_offsets(content, [s[k] for s in registry_spans(lane, policy["limits"]) for k in ("start", "end")])
    for span in registry_spans(normalized, policy["limits"]):
        if span["start"] not in offsets or span["end"] not in offsets:
            return {**base, "reason": "registry_coordinates_unavailable", "policy_sha256": digest}
        span.update(start=offsets[span["start"]], end=offsets[span["end"]])
    normalized.update(offset_unit="utf8_bytes", ast_contract_version=AST_CONTRACT_VERSION)
    if len(json.dumps(normalized, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) > policy['limits']['stored_bytes']:
        return {**base, "reason": "registry_normalized_storage_budget_exceeded"}
    return normalized


def _literal_registry_member_evidence(raw_results, content: str, context=None, *, root_evidence=None) -> Dict[str, object]:
    """Optional bounded nested-object facts; never replace the v1 root lane."""
    base = {'status':'unavailable','reason':'registry_member_metadata_unavailable','records':[],'record_count':0,
            'ast_contract_version':AST_CONTRACT_VERSION}
    try:
        policy, digest, width = registry_member_policy()
        root_policy, _, _ = registry_source_policy()
    except (OSError, ValueError):
        return {**base,'reason':'registry_member_policy_unavailable'}
    base['policy_sha256'] = digest
    roots = root_evidence if root_evidence is not None else _literal_registry_evidence(raw_results,content,context)
    if roots.get('status') != 'observed':
        return base
    metas = [r for r in raw_results if isinstance(r,dict) and r.get('name')=='__file_meta__'] if isinstance(raw_results,list) else []
    if (len(metas)!=1 or metas[0].get('parserStatus')!='observed' or metas[0].get('parserKind')!='typescript_compiler_api'
            or type(metas[0].get('parserDiagnosticCount')) is not int or metas[0]['parserDiagnosticCount']!=0
            or not isinstance(metas[0].get('features'),list)
            or [f for f in metas[0]['features'] if isinstance(f,str) and f.startswith('Hash:')]
               != ['Hash:'+hashlib.sha256(content.encode('utf-8')).hexdigest()]):
        return base
    lane = metas[0].get('literalRegistryMemberEvidence')
    native_roots = metas[0].get('literalRegistryEvidence')
    valid = context['valid_span'] if context and 'valid_span' in context else _native_utf16_span_validator(content)
    problem = registry_member_lane_problem(lane,native_roots,valid,identity=hashlib.sha256(content.encode('utf-8')).hexdigest(),
        policy=policy,root_policy=root_policy,policy_hash=digest,name_limit=width)
    if problem:
        return {**base,'reason':problem}
    normalized = copy.deepcopy(lane)
    offsets = context.get('offset_map') if context else None
    if offsets is None:
        offsets = _utf16_offsets_to_utf8_byte_offsets(content,[s[k] for s in registry_member_spans(lane,policy['limits']) for k in ('start','end')])
    for span in registry_member_spans(normalized,policy['limits']):
        if span['start'] not in offsets or span['end'] not in offsets:
            return {**base,'reason':'registry_member_coordinates_unavailable'}
        span.update(start=offsets[span['start']],end=offsets[span['end']])
    normalized.update(offset_unit='utf8_bytes',ast_contract_version=AST_CONTRACT_VERSION)
    if len(json.dumps(normalized,ensure_ascii=False,separators=(',',':')).encode('utf-8')) > policy['limits']['stored_bytes']:
        return {**base,'reason':'registry_member_normalized_storage_budget_exceeded'}
    return normalized


def _factory_argument_const_evidence(raw_results, content: str, context=None) -> Dict[str, object]:
    return _safeparse_source_evidence(raw_results, content, context, effect=False, factory_arguments=True)


def _resolver_factory_evidence(raw_results, content: str, context=None) -> Dict[str, object]:
    return _safeparse_source_evidence(raw_results, content, context, effect=False, resolver=True)


def _safeparse_source_evidence(raw_results, content: str, context, *, effect: bool, merge: bool = False, early: bool = False, factory: bool = False, factory_arguments: bool = False, resolver: bool = False) -> Dict[str, object]:
    """Share exact identity, coverage and one-file coordinate transport, not grammar."""
    version = EFFECT_SAFE_PARSE_VERSION if effect else SAFE_PARSE_SUCCESS_VERSION
    validator = effect_safe_parse_record_valid if effect else safe_parse_success_record_valid
    scope = ("finite_named_react_effect_safeparse_success_data_spread_to_parameter_callback" if effect
        else "finite_same_file_safeparse_success_data_to_react_state")
    if merge:
        version, validator = EFFECT_SAFE_PARSE_MERGE_VERSION, effect_safe_parse_merge_record_valid
        scope = "finite_named_react_effect_safeparse_parameter_then_data_spreads"
    if early:
        version, validator = EARLY_RETURN_VERSION, early_return_record_valid
        scope = "finite_named_import_factory_safeparse_success_binding_negative_return"
    if factory:
        version, validator = FACTORY_RETURN_VERSION, factory_return_record_valid
        scope = "finite_exported_sync_factory_imported_root_return_construction"
    if factory_arguments:
        version, validator = FACTORY_ARGUMENT_VERSION, factory_argument_record_valid
        scope = "finite_factory_call_argument_preceding_const_source_binding"
    if resolver:
        version, validator, scope = RESOLVER_FACTORY_VERSION, resolver_factory_record_valid, RESOLVER_FACTORY_SCOPE
    base = {"status": "unavailable", "reason": "", "version": version,
        "scope": scope, "offset_unit": "utf8_bytes",
        "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None, "records": [], "record_count": 0, "omitted": 0,
        "schema_authority": "not_established", "type_compatibility": "not_established",
        "runtime_proof": "not_performed", "mutation_proposed": False}
    if merge:
        base.update(prior_value_semantics="not_established", merge_result_semantics="not_established")
    if early:
        base.update(factory_semantics="not_established", continuation_safety="not_established")
    if factory or factory_arguments or resolver:
        base.update(factory_semantics="not_established", argument_semantics="not_established")
    def unavailable(reason):
        return {**base, "reason": reason}
    metas = [row for row in raw_results if isinstance(row, dict) and row.get("name") == "__file_meta__"] if isinstance(raw_results, list) else []
    if (len(metas) != 1 or metas[0].get("parserStatus") != "observed"
            or metas[0].get("parserKind") != "typescript_compiler_api" or metas[0].get("parserDiagnosticCount") != 0):
        return unavailable("parser_not_uniquely_observed")
    meta = metas[0]
    lane = meta.get("resolverFactoryEvidence" if resolver else "factoryArgumentConstEvidence" if factory_arguments else "factoryReturnConstructionEvidence" if factory else "safeParseEarlyReturnEvidence" if early else "effectSafeParseMergeEvidence" if merge else "effectSafeParseCallbackEvidence" if effect else "clientSafeParseSuccessEvidence")
    if not isinstance(lane, dict):
        return unavailable("safeparse_metadata_missing")
    identity = context.get("identity") if context else hashlib.sha256(content.encode("utf-8")).hexdigest()
    if (set(lane) != {"status", "reason", "version", "offset_unit", "source_hash", "records", "record_count", "omitted"}
            or lane.get("version") != version or lane.get("offset_unit") != "utf16_code_units"
            or lane.get("source_hash") != identity or not isinstance(meta.get("features"), list)
            or [f for f in meta["features"] if isinstance(f, str) and f.startswith("Hash:")] != [f"Hash:{identity}"]):
        return unavailable("safeparse_identity_or_contract_invalid")
    records, status, omitted = lane["records"], lane["status"], lane["omitted"]
    if (not isinstance(records, list) or len(records) > 64 or type(lane["record_count"]) is not int
            or lane["record_count"] != len(records) or type(omitted) is not int or omitted < 0
            or not isinstance(lane["reason"], str) or not isinstance(status, str)):
        return unavailable("safeparse_records_invalid")
    if status == "unavailable":
        reasons = {"parse_diagnostics", "not_applicable_language", "source_byte_budget_exceeded", "node_budget_exceeded"}
        if factory_arguments: reasons.add("construction_record_budget_exceeded")
        return unavailable(lane["reason"] if lane["reason"] in reasons and not records and not omitted else "safeparse_unavailable_contract_invalid")
    if not ((status == "observed" and omitted == 0 and lane["reason"] == "")
            or (status == "partial" and omitted > 0 and len(records) == 64 and lane["reason"] == "record_budget_exceeded")):
        return unavailable("safeparse_coverage_invalid")
    parents = {}
    if factory_arguments:
        parent = _factory_return_construction_evidence(raw_results, content, context)
        if parent["status"] != "observed": return unavailable("factory_construction_parent_unavailable_or_partial")
        for row in meta["factoryReturnConstructionEvidence"]["records"]:
            key = (row["factory_name"], row["spans"]["factory"]["start"], row["spans"]["factory"]["end"])
            if key in parents: return unavailable("factory_construction_parent_ambiguous")
            parents[key] = row
    if not records:
        return {**base, "status": "observed", "source_hash": identity}
    valid_span = context["valid_span"] if context else _native_utf16_span_validator(content)
    seen = set()
    for row in records:
        if not validator(row, valid_span):
            return unavailable("safeparse_record_or_relations_invalid")
        if factory_arguments:
            parent = parents.get((row["factory_name"], row["spans"]["factory"]["start"], row["spans"]["factory"]["end"]))
            if not parent or not factory_argument_parent_valid(row, parent): return unavailable("factory_argument_parent_mismatch")
        key = tuple(row["spans"]["resolver_call" if resolver else "reference" if factory_arguments else "factory" if factory else "guard" if early else "sink"][part] for part in ("start", "end"))
        if key in seen:
            return unavailable("safeparse_duplicate_guard" if early else "safeparse_duplicate_sink")
        seen.add(key)
    if factory and not factory_parameter_coverage_valid(records):
        return unavailable("factory_parameter_use_coverage_invalid")
    offsets = [span[key] for row in records for span in row["spans"].values() for key in ("start", "end")]
    offset_map = context["offset_map"] if context else _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return unavailable("safeparse_coordinate_normalization_unavailable")
    normalized = copy.deepcopy(records)
    for row in normalized:
        for span in row["spans"].values():
            span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": status, "reason": lane["reason"], "source_hash": identity,
        "records": normalized, "record_count": len(normalized), "omitted": omitted}


def _client_local_parser_result_evidence(raw_results, content: str) -> Dict[str, object]:
    """Carry finite call-result syntax independently of advisory admission."""
    return _client_local_parser_syntax_evidence(raw_results, content, input_sink=False)


def _client_local_parser_input_sink_evidence(raw_results, content: str) -> Dict[str, object]:
    """Selected input syntax is not proof of absent/rejected validation."""
    return _client_local_parser_syntax_evidence(raw_results, content, input_sink=True)


def _client_imported_parser_evidence(raw_results, content: str) -> Dict[str, object]:
    """Named-import call syntax; imported schema behavior stays unknown."""
    return _client_local_parser_syntax_evidence(raw_results, content, input_sink=False, imported=True)


def _client_local_parser_syntax_evidence(raw_results, content: str, *, input_sink: bool, imported: bool = False) -> Dict[str, object]:
    base = {"status": "unavailable",
            "scope": "finite_same_file_parse_call_json_input_to_react_state" if input_sink else "finite_same_file_sync_call_result_to_react_state",
            "version": "v1-const-parse-call-input-to-state" if input_sink else "v1-const-sync-call-result-to-state", "offset_unit": "utf8_bytes",
            "ast_contract_version": AST_CONTRACT_VERSION, "source_hash": None, "records": [],
            "schema_authority": "not_established", "runtime_proof": "not_performed"}
    if input_sink:
        base.update(selected_value_origin="json_input", call_result_use="not_selected_by_this_sink",
                    parser_effect_on_input="not_established")
    if imported:
        base.update(scope="finite_same_file_named_import_parse_json_to_react_state",
                    version="v1-named-import-parse-to-state", parser_effect_on_input="not_established")
    prefix = "imported_parser" if imported else "local_input_sink" if input_sink else "local_result"
    metas = [row for row in raw_results if isinstance(row, dict)
             and row.get("name") == "__file_meta__"] if isinstance(raw_results, list) else []
    if len(metas) != 1 or metas[0].get("parserStatus") != "observed":
        return {**base, "reason": "parser_not_uniquely_observed"}
    meta = metas[0]
    evidence = meta.get("clientImportedParserEvidence" if imported else "clientLocalParserInputSinkEvidence" if input_sink else "clientLocalParserResultEvidence")
    if not isinstance(evidence, dict):
        return {**base, "reason": prefix + "_metadata_missing"}
    identity = evidence.get("source_hash")
    if (set(evidence) != {"status", "version", "offset_unit", "source_hash", "record_count", "records"}
            or evidence.get("status") != "observed" or evidence.get("version") != base["version"]
            or evidence.get("offset_unit") != "utf16_code_units"
            or not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{64}", identity)
            or source_text_hash(content, identity) != identity):
        return {**base, "reason": prefix + "_identity_or_contract_invalid"}
    records, features = evidence.get("records"), meta.get("features")
    if (not isinstance(records, list) or type(evidence.get("record_count")) is not int
            or evidence["record_count"] != len(records) or not isinstance(features, list)):
        return {**base, "reason": prefix + "_records_invalid"}
    if [feature for feature in features if isinstance(feature, str) and feature.startswith("Hash:")] != [f"Hash:{identity}"]:
        return {**base, "reason": prefix + "_atlas_hash_conflict"}
    if not records:
        return {**base, "status": "observed", "source_hash": identity}
    valid_span = _native_utf16_span_validator(content)

    def contains(outer, inner):
        return outer["start"] <= inner["start"] < inner["end"] <= outer["end"]

    selected_ref = "input_ref" if input_sink else "result_ref"
    roles = {"body", "fetch", "fetch_binding", "json", "json_binding", "parser_owner",
             "parser_owner_binding", "parser_owner_ref", "parser_call", "parser_input",
             "result", "result_binding", selected_ref, "state_declaration", "state_import",
             "setter_binding", "setter_ref", "sink", "argument"}
    containment = [("body", role) for role in ("fetch", "json", "result", "sink")]
    containment += [("fetch", "fetch_binding"), ("json", "json_binding"),
                    ("parser_owner", "parser_owner_binding"), ("result", "result_binding"),
                    ("result", "parser_call"), ("parser_call", "parser_owner_ref"),
                    ("parser_call", "parser_input"), ("state_declaration", "setter_binding"),
                    ("sink", "setter_ref"), ("sink", "argument"), ("argument", selected_ref)]
    order = [("fetch", "json"), ("json", "result"), ("result", "sink"),
             ("parser_owner", "parser_call"), ("state_import", "state_declaration"),
             ("setter_binding", "sink")]
    seen = set()
    for row in records:
        row_keys = {"field_path", "spans", "import_binding", "selected_value_origin"} if imported else {"field_path", "spans"}
        if not isinstance(row, dict) or set(row) != row_keys:
            return {**base, "reason": prefix + "_record_invalid"}
        if imported:
            binding = row["import_binding"]
            origin = row["selected_value_origin"]
            if (not isinstance(origin, str) or origin not in {"parser_call_result", "json_input"}
                    or not isinstance(binding, dict)
                    or set(binding) != {"source", "kind", "imported_name", "local_name", "type_only"}
                    or binding["kind"] != "named" or binding["type_only"] is not False
                    or any(not isinstance(binding[key], str) or not binding[key] for key in
                           ("source", "imported_name", "local_name"))):
                return {**base, "reason": prefix + "_binding_invalid"}
            # Each row chooses exactly one value; never collapse input and result.
            prior_ref = selected_ref
            selected_ref = "input_ref" if origin == "json_input" else "result_ref"
            roles = (roles - {prior_ref}) | {selected_ref}
            containment[-1] = ("argument", selected_ref)
        path, spans = row["field_path"], row["spans"]
        if (not isinstance(path, list) or any(not isinstance(key, str) for key in path)
                or not isinstance(spans, dict) or set(spans) != roles
                or not all(valid_span(span) for span in spans.values())):
            return {**base, "reason": prefix + "_spans_invalid"}
        if imported:
            bindings = meta.get("directImportBindings")
            matches = [item for item in bindings if isinstance(item, dict)
                       and item.get("source") == binding["source"]
                       and item.get("localName") == binding["local_name"]
                       and item.get("importedName") == binding["imported_name"]
                       and item.get("kind") == "named" and item.get("typeOnly") is False
                       and item.get("bindingScope") == "file_top_level_import_declaration"
                       and item.get("line") == spans["parser_owner_binding"]["line"]
                       and item.get("endLine") == spans["parser_owner_binding"]["end_line"]] if isinstance(bindings, list) else []
            if len(matches) != 1:
                return {**base, "reason": prefix + "_direct_binding_conflict"}
        key = (spans["sink"]["start"], spans["sink"]["end"])
        if (any(not contains(spans[outer], spans[inner]) for outer, inner in containment)
                or any(spans[earlier]["end"] > spans[later]["start"] for earlier, later in order)
                or key in seen):
            return {**base, "reason": prefix + "_relations_invalid"}
        seen.add(key)
    offsets = [span[key] for row in records for span in row["spans"].values() for key in ("start", "end")]
    offset_map = _utf16_offsets_to_utf8_byte_offsets(content, offsets)
    if any(offset not in offset_map for offset in offsets):
        return {**base, "reason": prefix + "_coordinate_normalization_unavailable"}
    normalized = copy.deepcopy(records)
    for row in normalized:
        for span in row["spans"].values():
            span.update(start=offset_map[span["start"]], end=offset_map[span["end"]])
    return {**base, "status": "observed", "source_hash": identity, "records": normalized}


def _build_project_sequencer_evidence(files: Dict[str, Dict]) -> Dict[str, object]:
    """Aggregate canonical parser coverage independently of fresh/resumed execution."""

    grouped: Dict[str, List[Dict[str, object]]] = {}
    for rel_path in sorted(files):
        file_data = files.get(rel_path)
        if not isinstance(file_data, dict):
            continue
        evidence = file_data.get("parser_evidence")
        if not isinstance(evidence, dict):
            evidence = _file_parser_evidence(
                None,
                str(file_data.get("language") or language_for_extension(Path(rel_path).suffix.lower())),
            )
        strategy = str(evidence.get("strategy") or "unavailable")
        grouped.setdefault(strategy, []).append({"path": rel_path, **evidence})

    details = []
    warnings = []
    for strategy in sorted(grouped):
        rows = grouped[strategy]
        status_counts = {
            status: sum(1 for row in rows if row.get("status") == status)
            for status in ("observed", "degraded", "unavailable")
        }
        non_observed = [row for row in rows if row.get("status") != "observed"]
        if status_counts["unavailable"]:
            claim_status = "unavailable"
        elif status_counts["degraded"]:
            claim_status = "degraded"
        else:
            claim_status = "proven"
        detail = {
            "strategy": strategy,
            "files_requested": len(rows),
            "files_reported_by_adapter": sum(
                1 for row in rows if row.get("reported_by_adapter") is True
            ),
            "files_accounted": len(rows),
            "status_counts": status_counts,
            "claim_status": claim_status,
        }
        if non_observed:
            samples = [
                {
                    "path": row["path"],
                    "status": row.get("status"),
                    "parser_kind": row.get("parser_kind"),
                    "semantic_depth": row.get("semantic_depth"),
                    "parser_diagnostic_count": row.get("parser_diagnostic_count", 0),
                    "error_family": row.get("error_family"),
                    "error_type": row.get("error_type"),
                }
                for row in non_observed[:20]
            ]
            if strategy == "node-ast":
                sample_key = "non_observed_file_samples"
                warning = (
                    "Node AST coverage is not fully observed; inspect status_counts and "
                    "non_observed_file_samples before making scope-wide claims."
                )
            elif strategy == "python-ast":
                sample_key = "degraded_file_samples"
                warning = (
                    "Python AST coverage is incomplete; inspect status_counts and "
                    "degraded_file_samples before making repository-wide structural claims."
                )
            else:
                sample_key = "unavailable_file_samples"
                warning = (
                    f"{strategy} structural coverage is incomplete; inspect status_counts and "
                    "unavailable_file_samples before making scope-wide claims."
                )
            detail[sample_key] = samples
            detail["warning"] = warning
            warnings.append({"strategy": strategy, "warning": warning})
        details.append(detail)

    return {
        "scope": "materialized_project_files",
        "repository_wide_claim": False,
        "claim_boundary": (
            "Coverage is deterministically aggregated from source-bound per-file parser evidence. "
            "Execution worker, chunk and checkpoint-reuse telemetry is not canonical Atlas state."
        ),
        "coverage": {
            "strategy": "+".join(sorted(grouped)) if grouped else "none",
            "details": details,
            "warnings": warnings,
        },
    }


def load_previous_atlas() -> Dict[str, Dict]:
    p = RAW_DIR / "atlas.json"
    data = load_json_file(p, {})
    if isinstance(data, dict):
        return data
    return {}


def compute_file_fingerprint(path: str, size: int) -> str:
    """
    Fast content fingerprint for lift fallback.
    Reads only file edges (first/last chunk) + size marker to avoid full-file hashing.
    """
    if size < 0:
        return ""
    chunk = FINGERPRINT_CHUNK_SIZE
    try:
        with open(path, "rb") as f:
            head = f.read(chunk)
            if size > chunk:
                back_seek = max(0, size - chunk)
                f.seek(back_seek)
                tail = f.read(chunk)
            else:
                tail = b""
        digest = hashlib.sha1(head + b"::" + tail + f"::{size}".encode("utf-8")).hexdigest()
        return digest
    except Exception as exc:
        record_honesty_event(
            component="generate_atlas",
            category="caught_error",
            operation="compute_file_fingerprint",
            subject=str(path),
            reason="fast file fingerprint could not be computed",
            fallback="force_full_file_sequence",
            claim_impact="performance_only",
            exception=exc,
        )
        return ""


def generate_atlas(stale_projects=None, dry_run=False, surgical_files=None, *, atlas_parent_handoff=None, project_observation=None, observation_run_id=""):
    """Generate atlas for ALL resolved projects. Returns (multi_atlas, changed_files, dna_changed_files)"""
    from tools.core.typescript_inspection_evidence import CHANNEL_ENV, begin_diagnostic, collect_diagnostic
    channel = os.environ.get(CHANNEL_ENV) if not dry_run and atlas_parent_handoff is None else None
    if channel:
        request, atlas_parent_handoff = begin_diagnostic(Path(channel), RAW_DIR)
    parent_handoff_token = begin_atlas_parent_handoff(atlas_parent_handoff, raw_dir=RAW_DIR, dry_run=dry_run)
    atlas_start = perf_counter()
    reset_path_resolution_caches()
    if stale_projects is not None:
         logger.info(f"[FAST] [CACHE] Atlas incremental mode: {stale_projects}")
    surgical_files_by_project = {}
    for item in surgical_files or []:
        text = str(item or "").replace("\\", "/").strip()
        if not text:
            continue
        if "::" in text:
            pkey, rel_path = text.split("::", 1)
        else:
            pkey, rel_path = "MAIN", text
        pkey = pkey.strip()
        rel_path = normalize_path(rel_path.strip().lstrip("/"))
        if pkey and rel_path:
            surgical_files_by_project.setdefault(pkey, set()).add(rel_path)
    if surgical_files_by_project:
        logger.info(
            "[FAST] [CACHE] Atlas surgical file scope: %s"
            % {pkey: len(paths) for pkey, paths in surgical_files_by_project.items()}
        )

    # [PHASE 9] Ensure directories exist
    ensure_output_dir()
    ensure_output_dir()

    # [PHASE 9] Architecture constants
    discovery = {}
    projects = resolve_runtime_projects(ROOT)
    ownership_exclusions = configured_project_ownership_exclusions(
        projects, root=ROOT, dynamic_config=DYNAMIC_CONFIG,
    )
    for project_key, relative_paths in surgical_files_by_project.items():
        project_root = projects.get(project_key)
        if project_root is None:
            raise ValueError(
                f"Surgical Atlas scope references unknown project: {project_key}"
            )
        invalid_paths = sorted(
            relative_path
            for relative_path in relative_paths
            if not is_project_owned_path(
                project_root,
                relative_path,
                excluded_roots=ownership_exclusions.get(project_key, []),
            )
        )
        if invalid_paths:
            raise ValueError(
                "Surgical Atlas scope crosses canonical project ownership: "
                f"{project_key}::{', '.join(invalid_paths)}"
            )
    expected_projects = set(projects.keys())
    import tools.core.config as runtime_config

    # One early metadata acquisition. General Atlas keeps optional-plane
    # semantics; callers requiring workspace evidence use this same readiness owner.
    from tools.core.package_contracts import capture_workspace_package_inputs, workspace_metadata_policy, workspace_package_policy, workspace_metadata_summary
    from tools.core.workspace_package_source_contract import fingerprint as workspace_fingerprint
    staging_producer_contract = atlas_staging_producer_contract() if not dry_run else ""
    workspace_operation = {"producer_recipe":workspace_fingerprint(staging_producer_contract),
        "projects":{k:Path(v).resolve().as_posix() for k,v in sorted(projects.items())},
        "surgical":bool(surgical_files_by_project)}
    workspace_inputs = capture_workspace_package_inputs(ROOT,
        base_policy=workspace_package_policy(), metadata_policy=workspace_metadata_policy(input_version="v5-declared-workspace-package-inputs"),
        operation_binding=workspace_operation) if not dry_run else None
    if workspace_inputs is not None:
        logger.info("[WORKSPACE_METADATA] %s", json.dumps(workspace_metadata_summary(workspace_inputs),sort_keys=True))

    bounded_projection_requested = bool(surgical_files_by_project or runtime_config.PROJECT_FILTER)
    if previous_atlas_required_for_generation(
        stale_projects,
        expected_projects,
        bounded_projection=bounded_projection_requested,
    ):
        prev_atlas = load_previous_atlas()
    else:
        prev_atlas = {}
        logger.info(
            "[CACHE] Full runtime project scope is stale; rebuilding without materializing the previous Atlas document."
        )
    previous_atlas_commit = {}
    if surgical_files_by_project:
        previous_atlas_commit = load_atlas_commit(RAW_DIR)
        parent_checks = (
            validate_atlas_commit(prev_atlas, previous_atlas_commit)
            if isinstance(prev_atlas, dict)
            and prev_atlas
            and isinstance(previous_atlas_commit, dict)
            and previous_atlas_commit
            else []
        )
        parent_failures = [
            row.get("name")
            for row in parent_checks
            if isinstance(row, dict) and not row.get("passed")
        ]
        if not parent_checks or parent_failures:
            raise ValueError(
                "Surgical Atlas generation requires a valid committed parent snapshot; "
                f"failures={parent_failures or ['parent_snapshot_unavailable']}"
            )
    if surgical_files_by_project and isinstance(prev_atlas, dict):
        normalized_surgical_files_by_project = {}
        for pkey, paths in surgical_files_by_project.items():
            files = (prev_atlas.get(pkey, {}) or {}).get("files", {})
            normalized_paths = set()
            for rel_path in paths:
                rel_norm = str(rel_path or "").replace("\\", "/").strip("/")
                if isinstance(files, dict) and rel_norm in files:
                    normalized_paths.add(rel_norm)
                    continue
                matched = None
                if isinstance(files, dict):
                    for atlas_rel, file_meta in files.items():
                        if not isinstance(file_meta, dict):
                            continue
                        candidates = {
                            str(file_meta.get("workspace_rel") or "").replace("\\", "/").strip("/"),
                            str(file_meta.get("repo_relative_path") or "").replace("\\", "/").strip("/"),
                            str(file_meta.get("target_ref") or "").split("::", 1)[-1].replace("\\", "/").strip("/"),
                        }
                        if rel_norm in candidates:
                            matched = str(atlas_rel).replace("\\", "/").strip("/")
                            break
                normalized_paths.add(matched or rel_norm)
            normalized_surgical_files_by_project[pkey] = normalized_paths
        surgical_files_by_project = normalized_surgical_files_by_project
    predicted_themes = discovery.get("predicted_themes", [])
    predicted_themes_lower = [(theme, theme.lower()) for theme in predicted_themes]
    test_mappings = discovery.get("test_mappings", {})
    missing_cached_projects = sorted(expected_projects - set(prev_atlas.keys()))
    effective_stale_projects = None if stale_projects is None else sorted(set(stale_projects) | set(missing_cached_projects))

    if (
        surgical_files_by_project
        and isinstance(prev_atlas, dict)
        and cached_atlas_covers_projects(prev_atlas, expected_projects)
    ):
        changed_projects = set(surgical_files_by_project.keys())
        broad_stale_projects = set(stale_projects or [])
        unchanged_broad_stale = sorted((broad_stale_projects - changed_projects) & expected_projects)
        if unchanged_broad_stale:
            logger.warning(
                "[FAST] [WATCHDOG] Surgical Atlas scope will reuse %s unchanged stale projects from cache: %s. "
                "This preserves save-time latency and keeps repo-wide freshness as proof debt.",
                len(unchanged_broad_stale),
                unchanged_broad_stale,
            )
        effective_stale_projects = sorted(changed_projects | set(missing_cached_projects))

    cached_inventory_checked = False
    cached_inventory = None
    enclosing_entry = read_enclosing_package_entry(ROOT, projects["MAIN"]) if "MAIN" in projects else None
    if missing_cached_projects:
        logger.info(f"[CACHE] Atlas cache is partial; missing projects will be rebuilt: {missing_cached_projects}")

    if (
        effective_stale_projects is not None
        and len(effective_stale_projects) == 0
        and cached_atlas_covers_projects(prev_atlas, expected_projects)
    ):
        if "MAIN" in expected_projects:
            cached_inventory = capture_inventory(ROOT, prev_atlas["MAIN"])
            cached_inventory_checked = True
        main = prev_atlas.get("MAIN", {})
        contracts = main.get("public_contracts", {})
        entry_current = bind_enclosing_package_entry(contracts, main.get("files", {}), enclosing_entry) is contracts
        if entry_current and (not cached_inventory_checked or main.get(TEST_IMPORT_KEY) == cached_inventory):
            logger.info("[CACHE] No stale projects detected; lifting atlas directly from cache.")
            return prev_atlas, [], []
        # A sibling test or config may change while every indexed source remains current.
    
    # Global file cache for Tier 2 [pkey, rel_path] -> entry
    file_cache = {}
    for pkey, pdata in prev_atlas.items():
        if "files" in pdata:
            for rel, f_data in pdata["files"].items():
                file_cache[(pkey, rel)] = f_data

    staging_store = None
    staging_run_id = ""
    staged_file_cache = {}
    staged_sequencer_cache = {}
    from tools.core.artifact_store import STORE
    text_read_window = prepare_atlas_text_read(getattr(STORE, "state_payload_part_size_bytes", None))
    if not dry_run:
        if STORE.use_sqlite:
            try:
                staging_store = STORE
                staging_run_id = staging_store.begin_atlas_staging_run(staging_producer_contract)
                staged_file_cache = staging_store.load_atlas_staging_files(
                    staging_producer_contract,
                    stage_kind="atlas_file",
                )
                staged_sequencer_cache = staging_store.load_atlas_staging_files(
                    staging_producer_contract,
                    stage_kind="sequencer_result",
                )
                logger.info(
                    "[ATLAS_STAGING] Resumable generation opened run=%s completed_files=%s sequencer_files=%s",
                    staging_run_id,
                    len(staged_file_cache),
                    len(staged_sequencer_cache),
                )
            except Exception as exc:
                raise AtlasStagingWriteError(
                    "SQLite Atlas staging could not be initialized; refusing a long non-resumable run."
                ) from exc

    def checkpoint_staging_reuse(reused_files: int, stage_label: str) -> None:
        if staging_store is None or not staging_run_id or reused_files <= 0:
            return
        try:
            staging_store.record_atlas_staging_reuse(staging_run_id, reused_files)
        except Exception as exc:
            raise AtlasStagingWriteError(
                f"Atlas staging reuse receipt failed during {stage_label}."
            ) from exc

    import_resolution_cache = {}
    path_exists_cache = {}

    def resolve_import(imp, current_file_dir, project_root):
        key = (imp, current_file_dir, project_root)
        if key not in import_resolution_cache:
            import_resolution_cache[key] = resolve_project_import(
                imp,
                current_file_dir,
                str(ROOT),
                str(project_root),
                alias_map=get_alias_map(current_file_dir, str(project_root)),
            )
        return import_resolution_cache[key]

    def path_exists(path):
        if path not in path_exists_cache:
            path_exists_cache[path] = os.path.exists(path)
        return path_exists_cache[path]

    def staged_source_identity_matches(staged, full_path, current_size):
        """Accept provisional or cached work only for exact full-text identity."""
        if not isinstance(staged, dict) or current_size < 0 or staged.get("size") is None:
            return False
        try:
            size_matches = int(staged.get("size")) == int(current_size)
        except (TypeError, ValueError):
            return False
        if not size_matches:
            return False
        if staged.get("hash"):
            try:
                return _live_atlas_text_hash(full_path, str(staged["hash"])) == staged["hash"]
            except OSError as exc:
                record_honesty_event(
                    component="generate_atlas", category="caught_error",
                    operation="verify_cached_source_identity", subject=str(full_path),
                    reason="Cached source identity could not be read",
                    fallback="full_file_sequence", claim_impact="cached_source_unavailable",
                    exception=exc,
                )
                return False
        return False

    def ensure_structure_path(structure: Dict, rel_path: str):
        parts = [part for part in str(rel_path or "").split("/") if part]
        if not parts:
            return
        node = structure
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node.setdefault(parts[-1], {})

    def prune_structure_path(structure: Dict, rel_path: str) -> bool:
        """Remove one indexed leaf and only the parent nodes made empty by it."""
        parts = [part for part in str(rel_path or "").split("/") if part]
        if not parts or not isinstance(structure, dict):
            return False
        node = structure
        lineage: list[tuple[Dict, str]] = []
        for part in parts[:-1]:
            child = node.get(part)
            if not isinstance(child, dict):
                return False
            lineage.append((node, part))
            node = child
        if parts[-1] not in node:
            return False
        node.pop(parts[-1], None)
        for parent, key in reversed(lineage):
            child = parent.get(key)
            if not isinstance(child, dict) or child:
                break
            parent.pop(key, None)
        return True

    def get_file_type(path, project_root):
        """Dinamik dosya kategorizasyonu: Doktrindeki layer_heuristics'i kullanır."""
        from tools.core.config import DOCTRINE
        rel = os.path.relpath(path, project_root)
        parts = {p.lower() for p in rel.replace("\\", "/").split("/")}
        filename = os.path.basename(path).lower()
        
        heuristics = DOCTRINE.get("layer_heuristics", {})
        
        if filename.endswith(".tsx"):
            for trigger, label in heuristics.get("fsd", []):
                if trigger.lower() in parts:
                    return label.lower().rstrip('s')
            return "component"

        if filename.startswith("use") and filename.endswith((".ts", ".tsx")): return "hook"
        
        hex_rules = heuristics.get("hexagonal", [])
        for trigger, label in hex_rules:
            if trigger.lower() in parts:
                if "domain" in trigger: return "model"
                if "application" in trigger or "service" in trigger: return "service"
                if "infra" in trigger or "adapter" in trigger: return "api"
        
        if "types" in filename or "schema" in filename: return "model"
        if "utils" in filename or "helpers" in filename: return "util"
        return "other"

    def _resolve_ast_batch_strategy(file_count: int, atlas_project_workers: int):
        env_chunk_size = os.getenv("CODEMAPS_AST_CHUNK_SIZE", "").strip()
        env_workers = os.getenv("CODEMAPS_AST_BATCH_WORKERS", "").strip()
        force_legacy = os.getenv("CODEMAPS_AST_LEGACY_PARALLEL", "").strip().lower() in {"1", "true", "yes", "on"}
        allow_unsafe = os.getenv("CODEMAPS_ALLOW_UNSAFE_AST_PARALLEL", "").strip().lower() in {"1", "true", "yes"}
        strategy = ast_batch_strategy(
            file_count,
            atlas_project_workers,
            force_legacy=force_legacy,
            env_chunk_size=int(env_chunk_size) if env_chunk_size.isdigit() and int(env_chunk_size) > 0 else None,
            env_workers=int(env_workers) if env_workers.isdigit() and int(env_workers) > 0 else None,
            allow_unsafe=allow_unsafe,
        )
        if strategy.get("worker_override_clamped"):
            logger.warning(
                "[PROFILE] Requested CODEMAPS_AST_BATCH_WORKERS=%s exceeds safe cap=%s; clamping. "
                "Set CODEMAPS_ALLOW_UNSAFE_AST_PARALLEL=1 to bypass (not recommended).",
                env_workers,
                strategy.get("safe_worker_cap"),
            )
        if strategy.get("session_pool_memory_clamped"):
            logger.info(
                "[PROFILE] Node AST workers reduced to %s by host-memory cap=%s.",
                strategy.get("workers"),
                strategy.get("session_pool_memory_worker_cap"),
            )
        return strategy

    def _sequence_via_node_batch(file_paths: List[str], atlas_project_workers: int = 1, on_chunk=None):
        """Calls the Node.js high-fidelity sequencer in batches to avoid per-file process overhead."""
        import concurrent.futures
        import json
        import base64
        js_engine = CODE_MAPS_DIR / "tools" / "engines" / "ast_sequencer.cjs"
        if not file_paths:
            return {}, {"chunk_size": 0, "workers": 0, "chunk_jobs": 0, "strategy": "none"}
        strategy = _resolve_ast_batch_strategy(len(file_paths), atlas_project_workers)
        strategy["strategy"] = "node-ast"
        chunk_size = strategy["chunk_size"]
        requested_paths = {Path(path).resolve().as_posix() for path in file_paths}
        chunk_jobs = [
            (offset, file_paths[offset:offset + chunk_size])
            for offset in range(0, len(file_paths), chunk_size)
        ]
        max_workers = min(strategy["workers"], len(chunk_jobs))
        session_pool_override = os.getenv("CODEMAPS_AST_SESSION_POOL", "").strip().lower()
        if session_pool_override in {"0", "false", "no", "off"}:
            session_pool_enabled = False
        elif session_pool_override in {"1", "true", "yes", "on"}:
            session_pool_enabled = True
        else:
            session_pool_enabled = bool(strategy.get("session_pool_enabled", False))
        session_pool_enabled = (
            session_pool_enabled
            and len(file_paths) >= int(strategy.get("session_pool_min_files", 48) or 48)
        )
        strategy["session_pool_enabled"] = session_pool_enabled
        strategy["session_pool_override"] = session_pool_override or None
        strategy["chunk_jobs"] = len(chunk_jobs)
        strategy["workers_effective"] = max_workers
        strategy["session_pool_workers"] = max_workers if session_pool_enabled else 0

        worker_queue: queue.Queue[NodeAstWorkerSession] | None = None
        worker_sessions: list[NodeAstWorkerSession] = []
        if session_pool_enabled:
            from tools.core.config import CONFIG_FILE
            doctrine_file = CONFIG_FILE.parent / "architecture_doctrine.json"
            worker_cmd = [
                "node",
                str(js_engine),
                "--worker-jsonl",
                "--max-requests",
                str(int(strategy.get("session_worker_max_requests", 200) or 200)),
                "--max-rss-bytes",
                str(int(strategy.get("session_worker_max_rss_bytes", 805306368) or 805306368)),
            ]
            if doctrine_file.exists():
                worker_cmd.extend(["--doctrine-json", str(doctrine_file)])
            worker_queue = queue.Queue()
            for _ in range(max_workers):
                session = NodeAstWorkerSession(worker_cmd, cwd=CODE_MAPS_DIR, log=logger.info)
                worker_sessions.append(session)
                worker_queue.put(session)

        def normalize_batch_key(path_str: str) -> str:
            return Path(path_str).resolve().as_posix()

        def run_chunk(offset_and_chunk):
            offset, chunk = offset_and_chunk
            key_map = {}
            chunk_metrics = {
                "batch_process_starts": 0 if worker_queue is not None else 1,
                "fallback_process_starts": 0,
                "batch_failures": 0,
                "fallback_chunks": 0,
                "response_identity_failures": 0,
                "worker_restarts": 0,
                "request_replays": 0,
                "subprocess_duration_seconds": 0.0,
                "node_reported_rss_max_bytes": 0,
            }

            def payload_for(fpath):
                abs_path = Path(fpath).resolve()
                payload_path = abs_path.as_posix()
                key_map[payload_path] = payload_path
                return payload_path

            js_engine = CODE_MAPS_DIR / "tools" / "engines" / "ast_sequencer.cjs"
            from tools.core.config import CONFIG_FILE
            DOCTRINE_FILE = CONFIG_FILE.parent / "architecture_doctrine.json"

            cmd = ["node", str(js_engine), "--batch-json"]
            if DOCTRINE_FILE.exists():
                cmd.extend(["--doctrine-json", str(DOCTRINE_FILE)])
            
            for fpath in chunk:
                payload_path = payload_for(fpath)
                b64_path = base64.b64encode(payload_path.encode('utf-8')).decode('utf-8')
                cmd.extend(["--path-entry", b64_path])
            request_id = hashlib.sha256(
                ("\n".join(key_map) + f"\n{offset}").encode("utf-8")
            ).hexdigest()[:24]
            cmd.extend(["--batch-metrics", "--request-id", request_id])
            timeout_seconds = max(30, len(chunk) * 3)
            worker_session = None
            if worker_queue is not None:
                worker_session = worker_queue.get()
                request_started = perf_counter()
                try:
                    worker_stdout, worker_metrics = worker_session.request(
                        request_id=request_id,
                        paths=list(key_map),
                        timeout_seconds=timeout_seconds,
                    )
                    returncode = 0
                    stderr = ""
                    clean_stdout = worker_stdout.strip()
                    chunk_metrics["batch_process_starts"] += int(
                        worker_metrics.get("worker_process_starts", 0) or 0
                    )
                    chunk_metrics["worker_restarts"] += int(
                        worker_metrics.get("worker_restarts", 0) or 0
                    )
                    chunk_metrics["request_replays"] += int(
                        worker_metrics.get("request_replays", 0) or 0
                    )
                except NodeAstWorkerError as exc:
                    returncode = 1
                    stderr = str(exc)
                    clean_stdout = ""
                    chunk_metrics["batch_process_starts"] += int(
                        exc.metrics.get("worker_process_starts", 0) or 0
                    )
                    chunk_metrics["worker_restarts"] += int(
                        exc.metrics.get("worker_restarts", 0) or 0
                    )
                    chunk_metrics["request_replays"] += int(
                        exc.metrics.get("request_replays", 0) or 0
                    )
                finally:
                    duration = perf_counter() - request_started
            else:
                res, duration = run_observed_subprocess(
                    cmd,
                    cwd=CODE_MAPS_DIR,
                    label=f"atlas_node_batch_offset_{offset}",
                    timeout=timeout_seconds,
                    log=logger.info,
                )
                returncode = res.returncode
                stderr = res.stderr or ""
                clean_stdout = res.stdout.strip()
            chunk_metrics["subprocess_duration_seconds"] += float(duration or 0.0)
            raw_results = {}
            if returncode != 0:
                chunk_metrics["batch_failures"] += 1
                logger.debug(
                    "Node batch sequencing failed for chunk starting at %s after %.3fs, falling back to per-file mode: %s",
                    offset,
                    duration,
                    stderr.strip(),
                )
            else:
                if not clean_stdout:
                    clean_stdout = "{}"
                response_results, batch_meta, response_error = _decode_node_batch_response(
                    clean_stdout,
                    request_id=request_id,
                    expected_paths=set(key_map),
                )
                if response_error:
                    if worker_session is not None:
                        worker_session.restart()
                        chunk_metrics["worker_restarts"] += 1
                    chunk_metrics["batch_failures"] += 1
                    chunk_metrics["response_identity_failures"] += 1
                    logger.debug(
                        "Node batch response rejected for chunk starting at %s; "
                        "reason=%s expected request_id=%s files=%s",
                        offset,
                        response_error,
                        request_id,
                        len(chunk),
                    )
                else:
                    raw_results = response_results
                    chunk_metrics["node_reported_rss_max_bytes"] = int(
                        batch_meta.get("rssMaxObservedBytes", 0) or 0
                    )
            if worker_session is not None and worker_queue is not None:
                worker_queue.put(worker_session)
            normalized_results = {}
            for raw_key, value in raw_results.items():
                normalized_results[key_map.get(raw_key, normalize_batch_key(raw_key))] = value
            if normalized_results:
                return normalized_results, chunk_metrics

            # Fallback: recover per-file if batch output was empty/mismatched.
            chunk_metrics["fallback_chunks"] += 1
            for fpath in chunk:
                chunk_metrics["fallback_process_starts"] += 1
                payload_path = payload_for(fpath)
                single_cmd = ["node", str(js_engine)]
                from tools.core.config import CONFIG_FILE
                DOCTRINE_FILE = CONFIG_FILE.parent / "architecture_doctrine.json"
                if DOCTRINE_FILE.exists():
                    single_cmd.extend(["--doctrine-json", str(DOCTRINE_FILE)])
                single_cmd.append(payload_path)
                single, single_duration = run_observed_subprocess(
                    single_cmd,
                    cwd=CODE_MAPS_DIR,
                    label=f"atlas_node_single_{Path(fpath).name}",
                    timeout=timeout_seconds,
                    log=logger.info,
                )
                chunk_metrics["subprocess_duration_seconds"] += float(single_duration or 0.0)
                if single.returncode != 0 or not single.stdout.strip():
                    logger.debug(
                        "Node single-file sequencing skipped %s rc=%s duration_seconds=%.3f",
                        payload_path,
                        single.returncode,
                        single_duration,
                    )
                    continue
                normalized_results[key_map[payload_path]] = json.loads(single.stdout.strip())
            return normalized_results, chunk_metrics

        lifecycle_metrics = {
            "batch_process_starts": 0,
            "fallback_process_starts": 0,
            "batch_failures": 0,
            "fallback_chunks": 0,
            "response_identity_failures": 0,
            "worker_restarts": 0,
            "request_replays": 0,
            "subprocess_duration_seconds": 0.0,
            "node_reported_rss_max_bytes": 0,
            "checkpoint_callbacks": 0,
            "checkpoint_files": 0,
            "checkpoint_seconds": 0.0,
        }

        def accept_chunk(chunk_payload):
            chunk_result, chunk_metrics = chunk_payload
            for metric_name in (
                "batch_process_starts",
                "fallback_process_starts",
                "batch_failures",
                "fallback_chunks",
                "response_identity_failures",
                "worker_restarts",
                "request_replays",
            ):
                lifecycle_metrics[metric_name] += int(chunk_metrics.get(metric_name, 0) or 0)
            lifecycle_metrics["subprocess_duration_seconds"] += float(
                chunk_metrics.get("subprocess_duration_seconds", 0.0) or 0.0
            )
            lifecycle_metrics["node_reported_rss_max_bytes"] = max(
                lifecycle_metrics["node_reported_rss_max_bytes"],
                int(chunk_metrics.get("node_reported_rss_max_bytes", 0) or 0),
            )
            if on_chunk is not None and chunk_result:
                checkpoint_start = perf_counter()
                on_chunk(chunk_result)
                lifecycle_metrics["checkpoint_seconds"] += perf_counter() - checkpoint_start
                lifecycle_metrics["checkpoint_callbacks"] += 1
                lifecycle_metrics["checkpoint_files"] += len(chunk_result)
            return chunk_result

        try:
            if max_workers <= 1:
                results = {}
                for job in chunk_jobs:
                    chunk_result = accept_chunk(run_chunk(job))
                    results.update(chunk_result)
            else:
                results = {}
                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                    for chunk_payload in executor.map(run_chunk, chunk_jobs):
                        chunk_result = accept_chunk(chunk_payload)
                        results.update(chunk_result)
        except AtlasStagingWriteError:
            raise
        except Exception as e:
            logger.debug(f"Node batch sequencing failed: {str(e)}")
            strategy["workers_effective"] = 0
            strategy["error"] = str(e)
            results = {}
        finally:
            for session in worker_sessions:
                session.close()

        normalized_results = {
            normalize_batch_key(path): value
            for path, value in results.items()
            if normalize_batch_key(path) in requested_paths
        }
        status_counts = {"observed": 0, "degraded": 0, "unavailable": 0}
        non_observed = []
        for requested_path in sorted(requested_paths):
            symbols = normalized_results.get(requested_path)
            meta = next(
                (item for item in symbols or [] if isinstance(item, dict) and item.get("name") == "__file_meta__"),
                {},
            )
            status = str(meta.get("parserStatus") or "").strip().lower()
            if status not in status_counts:
                status = "unavailable" if symbols is None else "degraded"
            status_counts[status] += 1
            if status != "observed":
                non_observed.append({
                    "path": requested_path,
                    "status": status,
                    "parser_diagnostic_count": int(meta.get("parserDiagnosticCount", 0) or 0),
                })

        if status_counts["unavailable"]:
            claim_status = "unavailable"
        elif status_counts["degraded"]:
            claim_status = "degraded"
        else:
            claim_status = "proven"
        strategy.update({
            "files_requested": len(requested_paths),
            "files_reported_by_adapter": len(normalized_results),
            "files_accounted": sum(status_counts.values()),
            "status_counts": status_counts,
            "claim_status": claim_status,
            "non_observed_file_samples": non_observed[:20],
            "process_starts": (
                lifecycle_metrics["batch_process_starts"]
                + lifecycle_metrics["fallback_process_starts"]
            ),
            **{
                key: round(value, 6) if isinstance(value, float) else value
                for key, value in lifecycle_metrics.items()
            },
        })
        if non_observed:
            strategy["warning"] = (
                "Node AST coverage is not fully observed; inspect status_counts and "
                "non_observed_file_samples before making scope-wide claims."
            )
        return normalized_results, strategy

    def _sequence_via_python_batch(file_paths: List[str], project_name: str, project_root: str):
        """Sequence Python files and retain observed parser coverage."""
        if not file_paths:
            return {}, {"strategy": "none", "workers": 0}

        import json
        import sys

        results = {}
        requested_paths = {Path(path).resolve().as_posix() for path in file_paths}
        file_evidence = []
        batch_error = None
        try:
            cmd = [sys.executable, str(PYTHON_SEQUENCER), project_name, project_root]
            timeout_seconds = atlas_batch_sequencer_timeout_seconds()
            res, duration = run_observed_subprocess(
                cmd,
                cwd=CODE_MAPS_DIR,
                label=f"atlas_python_batch_{project_name}",
                timeout=timeout_seconds,
                log=logger.info,
            )
            if res.returncode == 0:
                raw = json.loads(res.stdout)
                project_data = raw.get(project_name, {})
                for rel_path, file_data in project_data.get("files", {}).items():
                    abs_path = (Path(project_root) / rel_path).resolve().as_posix()
                    if abs_path not in requested_paths:
                        continue
                    results[abs_path] = list(file_data.get("symbols", []) or []) + [{
                        "name": "__file_meta__",
                        "type": "Meta",
                        "parser_status": file_data.get("status", "unavailable"),
                        "parser_kind": file_data.get("parser_kind", "unavailable"),
                        "semantic_depth": file_data.get("semantic_depth", "unavailable"),
                        "error_family": file_data.get("error_family"),
                        "error_type": file_data.get("error_type"),
                        "features": [],
                    }]
                    file_evidence.append({
                        "path": rel_path,
                        "status": file_data.get("status", "unavailable"),
                        "parser_kind": file_data.get("parser_kind", "unavailable"),
                        "semantic_depth": file_data.get("semantic_depth", "unavailable"),
                        "error_family": file_data.get("error_family"),
                        "error_type": file_data.get("error_type"),
                    })
            else:
                logger.warning("Python batch sequencing failed rc=%s duration_seconds=%.3f: %s", res.returncode, duration, res.stderr)
                batch_error = f"subprocess_exit_{res.returncode}"
        except Exception as exc:
            logger.warning(f"Python batch sequencing error: {exc}")
            batch_error = type(exc).__name__

        reported_paths = {
            (Path(project_root) / item["path"]).resolve().as_posix()
            for item in file_evidence
        }
        adapter_reported_count = len(file_evidence)
        for missing_path in sorted(requested_paths - reported_paths):
            try:
                display_path = Path(missing_path).relative_to(Path(project_root).resolve()).as_posix()
            except ValueError:
                display_path = Path(missing_path).name
            file_evidence.append({
                "path": display_path,
                "status": "unavailable",
                "parser_kind": "unavailable",
                "semantic_depth": "unavailable",
                "error_family": batch_error or "missing_batch_result",
                "error_type": None,
            })

        status_counts = {
            status: sum(1 for item in file_evidence if item["status"] == status)
            for status in ("observed", "degraded", "unavailable")
        }
        degraded = [item for item in file_evidence if item["status"] != "observed"]
        claim_status = "proven" if file_evidence and not degraded else ("degraded" if file_evidence else "unavailable")
        strategy = "python-ast" if claim_status == "proven" else f"python-ast-{claim_status}"
        detail = {
            "strategy": strategy,
            "workers": 1,
            "files_requested": len(requested_paths),
            "files_reported_by_adapter": adapter_reported_count,
            "files_accounted": len(file_evidence),
            "status_counts": status_counts,
            "claim_status": claim_status,
            "degraded_file_samples": degraded[:20],
        }
        if degraded:
            detail["warning"] = (
                "Python AST coverage is incomplete; inspect status_counts and degraded_file_samples "
                "before making repository-wide structural claims."
            )
        return results, detail

    def _sequence_via_structural_batch(
        file_paths: List[str],
        project_name: str,
        project_root: str,
        *,
        sequencer_path: Path,
        strategy_name: str,
        telemetry_label: str,
    ):
        """Run one structural adapter under the shared parser-evidence contract."""
        if not file_paths:
            return {}, {"strategy": "none", "workers": 0}

        import json
        import sys

        results = {}
        requested_paths = {Path(path).resolve().as_posix() for path in file_paths}
        file_evidence = []
        batch_error = None
        try:
            cmd = [sys.executable, str(sequencer_path), project_name, project_root]
            res, duration = run_observed_subprocess(
                cmd,
                cwd=CODE_MAPS_DIR,
                label=f"atlas_{telemetry_label}_batch_{project_name}",
                timeout=atlas_batch_sequencer_timeout_seconds(),
                log=logger.info,
            )
            if res.returncode == 0:
                project_data = json.loads(res.stdout).get(project_name, {})
                for rel_path, file_data in project_data.get("files", {}).items():
                    abs_path = (Path(project_root) / rel_path).resolve().as_posix()
                    if abs_path not in requested_paths:
                        continue
                    results[abs_path] = list(file_data.get("symbols", []) or []) + [{
                        "name": "__file_meta__",
                        "type": "Meta",
                        "parser_status": file_data.get("status", "unavailable"),
                        "parser_kind": file_data.get("parser_kind", "unavailable"),
                        "semantic_depth": file_data.get("semantic_depth", "unavailable"),
                        "error_family": file_data.get("error_family"),
                        "error_type": file_data.get("error_type"),
                        "features": [],
                    }]
                    file_evidence.append({
                        "path": rel_path,
                        "status": file_data.get("status", "unavailable"),
                        "parser_kind": file_data.get("parser_kind", "unavailable"),
                        "semantic_depth": file_data.get("semantic_depth", "unavailable"),
                        "error_family": file_data.get("error_family"),
                        "error_type": file_data.get("error_type"),
                    })
            else:
                batch_error = f"subprocess_exit_{res.returncode}"
                logger.warning(
                    "%s batch sequencing failed rc=%s duration_seconds=%.3f: %s",
                    telemetry_label,
                    res.returncode,
                    duration,
                    res.stderr,
                )
        except Exception as exc:
            batch_error = type(exc).__name__
            logger.warning("%s batch sequencing error: %s", telemetry_label, exc)

        reported_paths = {
            (Path(project_root) / item["path"]).resolve().as_posix()
            for item in file_evidence
        }
        adapter_reported_count = len(file_evidence)
        for missing_path in sorted(requested_paths - reported_paths):
            try:
                display_path = Path(missing_path).relative_to(Path(project_root).resolve()).as_posix()
            except ValueError:
                display_path = Path(missing_path).name
            file_evidence.append({
                "path": display_path,
                "status": "unavailable",
                "parser_kind": "unavailable",
                "semantic_depth": "unavailable",
                "error_family": batch_error or "missing_batch_result",
                "error_type": None,
            })

        status_counts = {
            status: sum(1 for item in file_evidence if item["status"] == status)
            for status in ("observed", "unavailable")
        }
        unavailable = [item for item in file_evidence if item["status"] != "observed"]
        claim_status = "proven" if file_evidence and not unavailable else "unavailable"
        detail = {
            "strategy": strategy_name,
            "workers": 1,
            "files_requested": len(requested_paths),
            "files_reported_by_adapter": adapter_reported_count,
            "files_accounted": len(file_evidence),
            "status_counts": status_counts,
            "claim_status": claim_status,
            "unavailable_file_samples": unavailable[:20],
        }
        if unavailable:
            detail["warning"] = (
                f"{telemetry_label} structural coverage is incomplete; inspect status_counts "
                "and unavailable_file_samples before making scope-wide claims."
            )
        return results, detail

    def _sequence_via_java_batch(file_paths: List[str], project_name: str, project_root: str):
        return _sequence_via_structural_batch(
            file_paths, project_name, project_root,
            sequencer_path=JAVA_SEQUENCER, strategy_name="java-regex", telemetry_label="java",
        )

    def _sequence_via_cs_batch(file_paths: List[str], project_name: str, project_root: str):
        return _sequence_via_structural_batch(
            file_paths, project_name, project_root,
            sequencer_path=CS_SEQUENCER, strategy_name="cs-regex", telemetry_label="csharp",
        )

    def _sequence_via_go_batch(file_paths: List[str], project_name: str, project_root: str):
        return _sequence_via_structural_batch(
            file_paths, project_name, project_root,
            sequencer_path=GO_SEQUENCER, strategy_name="go-regex", telemetry_label="go",
        )


    def _load_file_contents(entries: List[Dict]) -> List[Dict]:
        import concurrent.futures

        def load_entry(entry: Dict):
            return _load_atlas_source_entry(entry, text_read_window=text_read_window)

        if not entries:
            return []

        max_workers = min(16, max(1, (os.cpu_count() or 4) * 2), len(entries))
        if max_workers <= 1:
            return [loaded for loaded in (load_entry(entry) for entry in entries) if loaded]

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            return [loaded for loaded in executor.map(load_entry, entries) if loaded]

    def line_number_at_offset(line_breaks: List[int], offset: int) -> int:
        return bisect_left(line_breaks, max(0, int(offset))) + 1

    def atlas_project_worker_count(job_count: int, total_file_count: int = 0) -> int:
        env_value = os.getenv("CODEMAPS_ATLAS_PROJECT_WORKERS", "").strip()
        if env_value.isdigit():
            parsed = int(env_value)
            if parsed > 0:
                return min(parsed, job_count)
        return resolve_atlas_project_worker_count(job_count, total_files=total_file_count)

    def prune_walk_dirs(root: str, dirs: list[str], excluded_roots: set[Path]) -> None:
        prune_owned_walk_dirs(
            root,
            dirs,
            skipped_names=SKIP_DIRS,
            excluded_roots=excluded_roots,
        )

    def estimate_atlas_job_file_count(jobs) -> int:
        total = 0
        for _, pkey, ppath, surgical_scope in jobs:
            if surgical_scope:
                total += len(surgical_scope)
                continue
            cached_files = (
                (prev_atlas.get(pkey, {}) or {}).get("files", {})
                if isinstance(prev_atlas.get(pkey, {}), dict)
                else {}
            )
            if isinstance(cached_files, dict) and cached_files:
                total += len(cached_files)
                continue
            try:
                excluded_roots = set(ownership_exclusions.get(pkey, []))
                for root, dirs, files in os.walk(str(ppath)):
                    prune_walk_dirs(root, dirs, excluded_roots)
                    total += sum(1 for filename in files if Path(filename).suffix.lower() in AST_FILE_EXTENSIONS)
            except Exception as exc:
                record_honesty_event(
                    component="generate_atlas",
                    category="caught_error",
                    operation="estimate_atlas_job_file_count",
                    subject=str(ppath),
                    reason="Atlas project worker workload estimate failed",
                    fallback="single_project_worker",
                    claim_impact="atlas_parallelism_degraded",
                    exception=exc,
                )
        return total

    def build_project_atlas(index: int, pkey: str, ppath: Path, atlas_workers: int, surgical_rel_paths=None):
        surgical_rel_paths = set(surgical_rel_paths or [])
        surgical_mode = bool(surgical_rel_paths) and pkey in prev_atlas
        if surgical_mode:
            logger.info(f"[ATLAS] Surgically updating atlas for {pkey} ({len(surgical_rel_paths)} files)...")
        else:
            logger.info(f"[ATLAS] Building atlas for {pkey}...")
        project_start = perf_counter()
        project_root = ppath
        excluded_project_roots = set(ownership_exclusions.get(pkey, []))
        
        # Language detection
        if surgical_mode:
            prev_project = prev_atlas.get(pkey, {})
            prev_project_meta = prev_project.get("project", {}) if isinstance(prev_project, dict) else {}
            project_language = prev_project_meta.get("language", "unknown")
            project_framework = prev_project_meta.get("framework", "generic")
            project_contract_version = prev_project_meta.get("ast_contract_version", AST_CONTRACT_VERSION)
        else:
            language_hits = {language: False for language in extension_language_map().values()}
            for root, dirs, files in os.walk(str(project_root)):
                prune_walk_dirs(root, dirs, excluded_project_roots)
                for filename in files:
                    detected_language = language_for_extension(Path(filename).suffix.lower())
                    if detected_language in language_hits:
                        language_hits[detected_language] = True
            detected_languages = [name for name, present in language_hits.items() if present]
            is_polyglot = len(detected_languages) > 1
            project_language = "polyglot:" + ",".join(detected_languages) if is_polyglot else (detected_languages[0] if detected_languages else "unknown")
            project_framework = "React/Next.js/Vite" if language_hits.get("typescript") or language_hits.get("javascript") else "generic"
            project_contract_version = "polyglot-v1" if is_polyglot else (
                f"{project_language}-v1" if project_language in {"python", "java", "csharp", "go"} else AST_CONTRACT_VERSION
            )
        
        if surgical_mode:
            atlas = copy.deepcopy(prev_atlas.get(pkey, {}))
            if not isinstance(atlas, dict):
                atlas = {}
            atlas.setdefault("project", {})
            atlas["project"].update({
                "name": pkey,
                "language": project_language,
                "framework": project_framework,
                "root": str(project_root),
                "ast_contract_version": project_contract_version,
            })
            atlas.setdefault("structure", {})
            atlas.setdefault("files", {})
            atlas.setdefault("dependencies", {})
            atlas.setdefault("symbols", [])
            atlas.setdefault("features", {})
            atlas.setdefault("clusters", {})
            atlas.setdefault("public_contracts", {})
        else:
            atlas = {
                "project": {
                    "name": pkey,
                    "language": project_language,
                    "framework": project_framework,
                    "root": str(project_root),
                    "ast_contract_version": project_contract_version,
                },
                "structure": {},
                "files": {},
                "dependencies": {},
                "symbols": [],
                "features": {},
                "clusters": {},
                "public_contracts": {},
            }

        import_resolution_cache_local = {}
        workspace_source_cache_local = {}
        path_exists_cache_local = {}

        def resolve_import_local(imp, current_file_dir, project_root_str, language="typescript"):
            key = (imp, current_file_dir, project_root_str, language)
            cached = import_resolution_cache_local.get(key)
            if cached is not None:
                return cached
            resolved = resolve_project_import(
                imp,
                current_file_dir,
                str(ROOT),
                project_root_str,
                alias_map=get_alias_map(current_file_dir, project_root_str),
                language=language
            )
            import_resolution_cache_local[key] = resolved
            return resolved

        def path_exists_local(path):
            cached = path_exists_cache_local.get(path)
            if cached is not None:
                return cached
            exists = os.path.exists(path)
            path_exists_cache_local[path] = exists
            return exists

        def parse_import_records_local(content, current_dir, project_root_str, language="typescript", raw_imports=None):
            records = []

            def add_record(source, name="*", kind="module"):
                resolved = resolve_import_local(source, current_dir, project_root_str, language=language)
                records.append({
                    "source": resolved,
                    "raw_source": source,
                    "name": name,
                    "kind": kind,
                })

            if language in {"typescript", "javascript", "vue"}:
                static_named = STATIC_NAMED_IMPORT_RE.findall(content)
                static_namespace = STATIC_NAMESPACE_IMPORT_RE.findall(content)
                reexport_named = REEXPORT_NAMED_RE.findall(content)
                dynamic_member = DYNAMIC_MEMBER_RE.findall(content)

                for names_blob, source in static_named + reexport_named:
                    for raw_name in names_blob.split(","):
                        candidate = raw_name.strip()
                        if not candidate:
                            continue
                        import_kind = "named"
                        if " as " in candidate:
                            imported_name = candidate.split(" as ", 1)[0].strip()
                        else:
                            imported_name = candidate
                        if imported_name.startswith("type "):
                            imported_name = imported_name[5:].strip()
                            import_kind = "type"
                        if imported_name:
                            add_record(source, imported_name, import_kind)

                for alias_name, source in static_namespace:
                    alias = str(alias_name or "").strip()
                    if alias:
                        add_record(source, alias, "namespace")

                for source, _, member_name in dynamic_member:
                    add_record(source, member_name, "dynamic-member")

                for source in _raw_import_sources_not_in_records(raw_imports, records):
                    add_record(source, "*", "module")
            elif language == "go":
                qualified_sources = set()
                for record in extract_go_qualified_imports(content):
                    source = str(record.get("source") or "")
                    name = str(record.get("name") or "")
                    if source and name:
                        add_record(source, name, "qualified-member")
                        qualified_sources.add(source)
                for source in raw_imports or []:
                    if source not in qualified_sources:
                        add_record(source)
            else:
                for source in raw_imports or []:
                    add_record(source)

            deduped = []
            seen = set()
            for record in records:
                key = (record["source"], record.get("raw_source", ""), record["name"], record["kind"])
                if key in seen:
                    continue
                seen.add(key)
                deduped.append(record)
            return deduped

        def merge_import_records(base_records, extra_records):
            merged = []
            seen = set()
            for record in list(base_records or []) + list(extra_records or []):
                if not isinstance(record, dict):
                    continue
                key = (
                    record.get("source", ""),
                    record.get("raw_source", ""),
                    record.get("name", ""),
                    record.get("kind", ""),
                    record.get("scope", ""),
                )
                if key in seen:
                    continue
                seen.add(key)
                merged.append(record)
            return merged

        def python_import_records_from_symbols(ast_symbols, current_dir, project_root_str):
            records = []

            def add_record(raw_source, name="*", kind="module", scope="top_level"):
                source_text = str(raw_source or "").replace(".", "/")
                resolved = resolve_import_local(source_text, current_dir, project_root_str, language="python")
                records.append({
                    "source": resolved,
                    "raw_source": source_text,
                    "name": name,
                    "kind": kind,
                    "scope": scope,
                })

            for sym in ast_symbols or []:
                signature = str(sym.get("semantic_signature") or sym.get("signature") or "")
                if not signature.startswith("import:"):
                    continue
                features = sym.get("features", [])
                if not isinstance(features, list):
                    features = []
                scope = "local" if "import_scope:local" in features else "top_level"
                parts = signature.split(":")
                if len(parts) >= 3:
                    module = parts[1]
                    imported = parts[2]
                    if module and imported:
                        add_record(module, str(imported).strip(), "named", scope)
                elif len(parts) == 2:
                    module = parts[1]
                    if module:
                        add_record(module, "*", "module", scope)

            return merge_import_records([], records)

        pending_entries = []
        pending_ast_files = []
        project_changed_files = []
        project_dna_changed_files = []
        lifted_by_staging = 0
        lifted_sequencer_results = 0
        staging_files_persisted = 0
        staging_files_partitioned = 0
        staging_files_skipped_oversize = 0
        staging_sequencer_results_partitioned = 0
        staging_file_batch = []
        lifted_by_mtime = 0
        lifted_by_fingerprint = 0
        lifted_by_hash = 0
        walk_start = perf_counter()

        resolution_capture = ResolutionInputCapture(project_root, surgical=surgical_mode)
        source_file_canonicality = {}
        if surgical_mode:
            walk_items = []
            for rel_path in sorted(surgical_rel_paths):
                full_path = os.path.join(str(project_root), rel_path.replace("/", os.sep))
                walk_items.append((full_path, os.path.basename(full_path), rel_path))
        else:
            walk_items = []
            for root, dirs, files in os.walk(str(project_root), onerror=resolution_capture.record_walk_error):
                resolution_capture.observe_directory(root, dirs, files)
                dirs.sort()
                prune_walk_dirs(root, dirs, excluded_project_roots)
                for file in sorted(files):
                    full_path = os.path.join(root, file)
                    rel_path = normalize_path(os.path.relpath(full_path, str(project_root)))
                    owned, canonical_file_path = project_owned_path_identity(
                        project_root,
                        rel_path,
                        excluded_roots=excluded_project_roots,
                    )
                    if not owned:
                        continue
                    if (is_analysis_source_file(rel_path)
                            and language_for_extension(Path(file).suffix.lower()) in {"typescript", "javascript"}):
                        source_file_canonicality[rel_path] = canonical_file_path
                    walk_items.append((full_path, file, rel_path))

        atlas["typescript_resolution_inputs"] = resolution_capture.payload
        package_manifest_paths = [Path(full_path) for full_path, file, _ in walk_items if file == "package.json"]
        atlas["typescript_auxiliary_inputs"] = capture_auxiliary_inputs(
            project_root, walk_items, surgical=surgical_mode,
        )
        auxiliary_identity = auxiliary_context_identity(atlas["typescript_auxiliary_inputs"])
        declaration_paths = declaration_input_paths(project_root, atlas["typescript_auxiliary_inputs"])
        declaration_path_set = set(declaration_paths)
        package_contract_changed = any(file == "package.json" for _, file, _ in walk_items)
        if surgical_mode and package_contract_changed:
            package_manifest_paths = []
            for manifest_root, manifest_dirs, manifest_files in os.walk(str(project_root)):
                prune_walk_dirs(manifest_root, manifest_dirs, excluded_project_roots)
                if "package.json" in manifest_files:
                    manifest_path = Path(manifest_root) / "package.json"
                    manifest_rel = normalize_path(os.path.relpath(manifest_path, str(project_root)))
                    if is_project_owned_path(
                        project_root,
                        manifest_rel,
                        excluded_roots=excluded_project_roots,
                    ):
                        package_manifest_paths.append(manifest_path)
        if not surgical_mode or package_contract_changed:
            atlas["public_contracts"] = build_package_public_contracts(
                project_root, package_manifest_paths, auxiliary_inputs=atlas["typescript_auxiliary_inputs"])
        else:
            # A surgical walk has no current project-wide auxiliary authority.
            for package in atlas.get("public_contracts", {}).get("packages", []):
                if isinstance(package, dict):
                    package["type_entry_evidence"] = unavailable_type_entry_evidence(
                        str(package.get("manifest") or ""), "surgical_scope_unavailable")

        declared_artifacts = collect_declared_artifacts(pkey, project_root,
            atlas["typescript_auxiliary_inputs"], atlas["public_contracts"],
            excluded_roots=excluded_project_roots, surgical=surgical_mode,
            max_metadata_bytes=STORE.atlas_staging_file_aggregate_limit_bytes if not dry_run else None)
        if declared_artifacts is None:
            atlas.pop("declared_artifact_observations", None)
        else:
            atlas["declared_artifact_observations"] = declared_artifacts

        source_link_index = build_manifest_source_link_index(
            pkey, atlas["typescript_auxiliary_inputs"], atlas["public_contracts"])
        source_link_file_limit = STORE.atlas_staging_file_aggregate_limit_bytes if not dry_run else None
        if surgical_mode:
            # Unchanged inherited files cannot retain project-wide manifest
            # authority when the current operation only visits surgical paths.
            for inherited_file in atlas.get("files", {}).values():
                inherited_file.pop("manifest_type_entry_links", None)

        for full_path, file, rel_path in walk_items:
                if surgical_mode and not os.path.exists(full_path):
                    if rel_path in atlas.get("files", {}):
                        atlas["files"].pop(rel_path, None)
                        atlas.get("dependencies", {}).pop(rel_path, None)
                        prune_structure_path(atlas.get("structure", {}), rel_path)
                        project_changed_files.append(scoped_change_ref(pkey, rel_path))
                        project_dna_changed_files.append(scoped_change_ref(pkey, rel_path))
                    continue
                if file.endswith(STRUCTURE_FILE_EXTENSIONS):
                    ensure_structure_path(atlas["structure"], rel_path)
                if not is_analysis_source_file(rel_path):
                    continue

                try:
                    f_stat = os.stat(full_path)
                    f_mtime = f_stat.st_mtime
                    f_size = f_stat.st_size
                except OSError as exc:
                    record_honesty_event(
                        component="generate_atlas",
                        category="caught_error",
                        operation="stat_source_file",
                        subject=str(full_path),
                        reason="source file metadata unavailable during Atlas scan",
                        fallback="use_negative_mtime_and_size",
                        claim_impact="atlas_cache_lift_degraded",
                        exception=exc,
                    )
                    f_mtime = -1
                    f_size = -1

                staged = staged_file_cache.get((pkey, rel_path))
                if (staged and file_contract_is_current(staged) and not surgical_mode
                        and auxiliary_identity
                        and staged.get("auxiliary_input_identity") == auxiliary_identity):
                    if staged_source_identity_matches(
                        staged,
                        full_path,
                        f_size,
                    ):
                        lifted_staged = dict(staged)
                        lifted_staged["mtime"] = f_mtime
                        lifted_staged["size"] = f_size
                        if rel_path in source_file_canonicality:
                            lifted_staged["canonical_file_path"] = source_file_canonicality[rel_path]
                        attach_manifest_source_links(lifted_staged, pkey, rel_path, source_link_index, max_file_bytes=source_link_file_limit)
                        atlas["files"][rel_path] = lifted_staged
                        atlas["dependencies"][rel_path] = lifted_staged.get("internal_deps", [])
                        project_changed_files.append(scoped_change_ref(pkey, rel_path))
                        canonical_cached = file_cache.get((pkey, rel_path))
                        previous_dna = canonical_cached.get("dna", "") if canonical_cached else ""
                        if lifted_staged.get("dna", "") != previous_dna:
                            project_dna_changed_files.append(scoped_change_ref(pkey, rel_path))
                        lifted_by_staging += 1
                        continue

                cached = file_cache.get((pkey, rel_path))
                if (cached and file_contract_is_current(cached) and not surgical_mode
                        and auxiliary_identity
                        and cached.get("auxiliary_input_identity") == auxiliary_identity
                        and staged_source_identity_matches(cached, full_path, f_size)):
                    lifted_cached = dict(cached)
                    lifted_cached.update(mtime=f_mtime, size=f_size)
                    if rel_path in source_file_canonicality:
                        lifted_cached["canonical_file_path"] = source_file_canonicality[rel_path]
                    attach_manifest_source_links(lifted_cached, pkey, rel_path, source_link_index, max_file_bytes=source_link_file_limit)
                    atlas["files"][rel_path] = lifted_cached
                    atlas["dependencies"][rel_path] = lifted_cached.get("internal_deps", [])
                    lifted_by_hash += 1
                    continue

                pending_entries.append({
                    "full_path": full_path,
                    "rel_path": rel_path,
                    "project_root": str(project_root),
                    "current_dir": os.path.dirname(full_path),
                    "mtime": f_mtime,
                    "size": f_size,
                })
                pending_ast_files.append(full_path)
        walk_elapsed = perf_counter() - walk_start
        checkpoint_staging_reuse(lifted_by_staging, f"{pkey} completed-file lift")

        content_start = perf_counter()
        pending_entries = _load_file_contents(pending_entries)
        content_elapsed = perf_counter() - content_start

        ast_start = perf_counter()
        pending_entry_by_abs = {
            Path(entry["full_path"]).resolve().as_posix(): entry
            for entry in pending_entries
        }
        node_results_by_file = {}
        for abs_path, entry in pending_entry_by_abs.items():
            staged_result = staged_sequencer_cache.get((pkey, entry["rel_path"]))
            if not isinstance(staged_result, dict):
                continue
            source_matches = staged_source_identity_matches(
                staged_result,
                entry["full_path"],
                entry.get("size", -1),
            )
            staged_symbols = staged_result.get("results")
            if source_matches and isinstance(staged_symbols, list) and _parser_evidence_is_reusable(
                _file_parser_evidence(staged_symbols, language_for_extension(Path(entry["rel_path"]).suffix.lower()))
            ):
                node_results_by_file[abs_path] = staged_symbols
                lifted_sequencer_results += 1
        checkpoint_staging_reuse(
            lifted_sequencer_results,
            f"{pkey} sequencer-result lift",
        )

        def checkpoint_sequencer_results(results_by_path):
            nonlocal staging_sequencer_results_partitioned
            if staging_store is None or not staging_run_id or not results_by_path:
                return
            rows = []
            for abs_path, result in results_by_path.items():
                entry = pending_entry_by_abs.get(Path(abs_path).resolve().as_posix())
                if entry is None or not isinstance(result, list):
                    continue
                rows.append((
                    entry["rel_path"],
                    {
                        "mtime": entry.get("mtime", -1),
                        "size": entry.get("size", -1),
                        "fingerprint": compute_file_fingerprint(entry["full_path"], int(entry.get("size", -1))),
                        "hash": _atlas_text_hash(str(entry.get("content") or "")),
                        "results": result,
                    },
                ))
            batch_size = max(1, int(staging_store.atlas_staging_batch_size))
            try:
                for offset in range(0, len(rows), batch_size):
                    checkpoint_profile = staging_store.save_atlas_staging_batch(
                        staging_run_id,
                        staging_producer_contract,
                        pkey,
                        rows[offset:offset + batch_size],
                        stage_kind="sequencer_result",
                    )
                    partitioned = int(checkpoint_profile.get("partitioned", 0) or 0)
                    staging_sequencer_results_partitioned += partitioned
                    if partitioned:
                        logger.info(
                            "[ATLAS_STAGING] Partitioned %s oversized sequencer checkpoint(s) in %s.",
                            partitioned,
                            pkey,
                        )
                    skipped = int(checkpoint_profile.get("skipped_oversize", 0) or 0)
                    if skipped:
                        logger.warning(
                            "[ATLAS_STAGING] %s sequencer results exceeded the per-file checkpoint bound in %s.",
                            skipped,
                            pkey,
                        )
            except Exception as exc:
                raise AtlasStagingWriteError(
                    f"Atlas sequencer checkpoint failed for project {pkey}."
                ) from exc

        # Polyglot Dispatch: Group pending files by extension
        files_by_ext = {}
        for f in pending_ast_files:
            if Path(f).resolve().as_posix() in node_results_by_file:
                continue
            ext = Path(f).suffix.lower()
            files_by_ext.setdefault(ext, []).append(f)

        strategies = []
        strategy_details = []
        
        # Dispatch to specialized sequencers
        python_files = [
            path
            for extension in extensions_for_language("python")
            for path in files_by_ext.get(extension, [])
        ]
        if python_files:
            res, strat = _sequence_via_python_batch(python_files, pkey, str(project_root))
            node_results_by_file.update(res)
            checkpoint_sequencer_results(res)
            strategies.append(strat["strategy"])
            strategy_details.append(strat)
            
        if ".java" in files_by_ext:
            res, strat = _sequence_via_java_batch(files_by_ext[".java"], pkey, str(project_root))
            node_results_by_file.update(res)
            checkpoint_sequencer_results(res)
            strategies.append(strat["strategy"])
            strategy_details.append(strat)
            
        if ".cs" in files_by_ext:
            res, strat = _sequence_via_cs_batch(files_by_ext[".cs"], pkey, str(project_root))
            node_results_by_file.update(res)
            checkpoint_sequencer_results(res)
            strategies.append(strat["strategy"])
            strategy_details.append(strat)
            
        if ".go" in files_by_ext:
            res, strat = _sequence_via_go_batch(files_by_ext[".go"], pkey, str(project_root))
            node_results_by_file.update(res)
            checkpoint_sequencer_results(res)
            strategies.append(strat["strategy"])
            strategy_details.append(strat)
            
        # Node dispatch follows the same registry that defines active language support.
        js_ts_files = [
            path
            for language in ("typescript", "javascript")
            for extension in extensions_for_language(language)
            for path in files_by_ext.get(extension, [])
        ]
        declaration_results = {}

        if js_ts_files or declaration_paths:
            res, strat = _sequence_via_node_batch(
                js_ts_files + declaration_paths,
                atlas_project_workers=atlas_workers,
                on_chunk=checkpoint_sequencer_results,
            )
            declaration_results = {key: value for key, value in res.items() if key in declaration_path_set}
            node_results_by_file.update({key: value for key, value in res.items() if key not in declaration_path_set})
            strategies.append(strat["strategy"])
            strategy_details.append(strat)

        atlas["declaration_contract_evidence"] = build_declaration_contract_evidence(
            project_root, atlas["typescript_auxiliary_inputs"], declaration_results)
        manifest_links = build_manifest_declaration_links(
            atlas["typescript_auxiliary_inputs"], atlas["public_contracts"], atlas["declaration_contract_evidence"],
            max_plane_bytes=STORE.atlas_staging_file_aggregate_limit_bytes if not dry_run else None)
        if manifest_links is not None:
            atlas["declaration_contract_evidence"]["manifest_type_links"] = manifest_links
            
        ast_strategy = {
            "strategy": "+".join(strategies) if strategies else "none",
            "workers": atlas_workers,
            "details": strategy_details,
            "workers_effective": max(
                [int(detail.get("workers_effective", detail.get("workers", 0)) or 0) for detail in strategy_details if isinstance(detail, dict)]
                or [0]
            ),
            "chunk_size": max(
                [int(detail.get("chunk_size", 0) or 0) for detail in strategy_details if isinstance(detail, dict)]
                or [0]
            ),
            "chunk_jobs": sum(
                int(detail.get("chunk_jobs", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "adaptive_mode": any(
                bool(detail.get("adaptive_mode", False)) for detail in strategy_details if isinstance(detail, dict)
            ),
            "warnings": [
                {"strategy": detail.get("strategy"), "warning": detail.get("warning")}
                for detail in strategy_details
                if isinstance(detail, dict) and detail.get("warning")
            ],
            "process_starts": sum(
                int(detail.get("process_starts", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "batch_process_starts": sum(
                int(detail.get("batch_process_starts", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "fallback_process_starts": sum(
                int(detail.get("fallback_process_starts", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "batch_failures": sum(
                int(detail.get("batch_failures", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "fallback_chunks": sum(
                int(detail.get("fallback_chunks", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "response_identity_failures": sum(
                int(detail.get("response_identity_failures", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "worker_restarts": sum(
                int(detail.get("worker_restarts", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "request_replays": sum(
                int(detail.get("request_replays", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "session_pool_workers": max(
                [int(detail.get("session_pool_workers", 0) or 0) for detail in strategy_details if isinstance(detail, dict)]
                or [0]
            ),
            "node_files_requested": sum(
                int(detail.get("files_requested", 0) or 0)
                for detail in strategy_details
                if isinstance(detail, dict) and detail.get("strategy") == "node-ast"
            ),
            "subprocess_duration_seconds": sum(
                float(detail.get("subprocess_duration_seconds", 0.0) or 0.0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "node_reported_rss_max_bytes": max(
                [int(detail.get("node_reported_rss_max_bytes", 0) or 0) for detail in strategy_details if isinstance(detail, dict)]
                or [0]
            ),
            "checkpoint_callbacks": sum(
                int(detail.get("checkpoint_callbacks", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "checkpoint_files": sum(
                int(detail.get("checkpoint_files", 0) or 0) for detail in strategy_details if isinstance(detail, dict)
            ),
            "checkpoint_seconds": sum(
                float(detail.get("checkpoint_seconds", 0.0) or 0.0) for detail in strategy_details if isinstance(detail, dict)
            ),
        }
        ast_elapsed = perf_counter() - ast_start

        def flush_staging_file_batch():
            nonlocal staging_files_persisted, staging_files_partitioned, staging_files_skipped_oversize
            if staging_store is None or not staging_run_id or not staging_file_batch:
                return
            try:
                result = staging_store.save_atlas_staging_batch(
                    staging_run_id,
                    staging_producer_contract,
                    pkey,
                    list(staging_file_batch),
                    stage_kind="atlas_file",
                )
            except Exception as exc:
                raise AtlasStagingWriteError(
                    f"Completed Atlas file checkpoint failed for project {pkey}."
                ) from exc
            staging_files_persisted += int(result.get("persisted", 0) or 0)
            staging_files_partitioned += int(result.get("partitioned", 0) or 0)
            staging_files_skipped_oversize += int(result.get("skipped_oversize", 0) or 0)
            if int(result.get("partitioned", 0) or 0):
                logger.info(
                    "[ATLAS_STAGING] Partitioned %s oversized completed-file checkpoint(s) in %s.",
                    int(result.get("partitioned", 0) or 0),
                    pkey,
                )
            if int(result.get("skipped_oversize", 0) or 0):
                logger.warning(
                    "[ATLAS_STAGING] %s completed Atlas files exceeded the per-file checkpoint bound in %s.",
                    int(result.get("skipped_oversize", 0) or 0),
                    pkey,
                )
            staging_file_batch.clear()

        project_normalization_profiles = {}
        project_canonical_type_caches = {}
        enrich_start = perf_counter()
        for entry in pending_entries:
            full_path = entry["full_path"]
            rel_path = entry["rel_path"]
            content = entry["content"]
            current_dir = entry["current_dir"]

            scan_content = _strip_comments_for_scan(content)

            # [Polyglot] Detect language context for resolution
            f_ext = Path(full_path).suffix.lower()
            f_lang = language_for_extension(f_ext)
            raw_imports = sorted(set(extract_polyglot_imports(scan_content, f_lang)))
            import_records = parse_import_records_local(
                scan_content,
                current_dir,
                str(project_root),
                language=f_lang,
                raw_imports=raw_imports,
            )
            resolved_imports = sorted(list(set([
                resolve_import_local(imp, current_dir, str(project_root), language=f_lang)
                for imp in raw_imports
                if not imp.startswith(("react", "vue", "lucide", "@tiptap", "@tanstack", "zod", "zustand", "framer-motion", "next"))
            ])))
            internal_deps = sorted(list(set([
                d for d in resolved_imports
                if d.startswith(("src/", "./", "../")) or path_exists_local(os.path.join(str(project_root), d.replace("/", os.sep)))
            ])))

            fixed_deps = []
            for d in internal_deps:
                if d.startswith("."):
                    fixed_deps.append(to_posix_path(os.path.relpath(os.path.normpath(os.path.join(current_dir, d)), str(project_root))))
                else:
                    fixed_deps.append(to_posix_path(d))
            internal_deps = sorted(list(set(fixed_deps)))

            raw_node_results = node_results_by_file.get(Path(full_path).resolve().as_posix(), [])
            direct_import_binding_evidence = {"status": "unavailable", "records": []}
            module_root_import_call_evidence = extract_module_root_import_call_evidence(None)
            render_assertions = next((record["renderAssertionEvidence"] for record in raw_node_results
                                      if isinstance(record, dict) and record.get("name") == "__file_meta__"
                                      and isinstance(record.get("renderAssertionEvidence"), dict)), None)
            ast_symbols = []
            ast_features = []
            line_breaks = [i for i, char in enumerate(content) if char == '\n']
            content_last_offset = max(0, len(content) - 1)
            source_line_count = max(1, count_source_lines(content))
            if raw_node_results and f_lang not in project_normalization_profiles:
                project_normalization_profiles[f_lang] = normalization_profile_for_language(f_lang)
            file_evidence_context = {}
            for sym_entry in _normalize_polyglot_symbols(
                raw_node_results,
                content,
                language=f_lang,
                normalization_profile_context=project_normalization_profiles.get(f_lang),
                canonical_type_cache=project_canonical_type_caches.setdefault(f_lang, {}),
                file_evidence_context=file_evidence_context,
            ):
                parser_line = int(sym_entry.get("line") or 0)
                parser_end_line = int(sym_entry.get("end_line") or 0)
                parser_source_lines = str(sym_entry.get("source_lines") or "").strip()
                if parser_line > 0 and parser_end_line >= parser_line:
                    start_line = min(source_line_count, parser_line)
                    end_line = min(source_line_count, parser_end_line)
                    sym_entry["line"] = start_line
                    sym_entry["end_line"] = max(start_line, end_line)
                    sym_entry["source_lines"] = parser_source_lines or f"L{sym_entry['line']}-L{sym_entry['end_line']}"
                else:
                    start_offset = min(content_last_offset, max(0, int(sym_entry.get("start", 0) or 0)))
                    start_line = min(source_line_count, line_number_at_offset(line_breaks, start_offset))
                    # Parser end offsets usually point just after the node. Convert
                    # the last covered non-whitespace byte to a line so trailing
                    # newlines do not inflate editor spans by one line.
                    raw_end = int(sym_entry.get("end", start_offset) or start_offset)
                    end_offset = min(content_last_offset, max(start_offset, raw_end - 1))
                    while end_offset > start_offset and content[end_offset].isspace():
                        end_offset -= 1
                    end_line = min(source_line_count, line_number_at_offset(line_breaks, end_offset))
                    sym_entry["line"] = start_line
                    sym_entry["end_line"] = max(start_line, end_line)
                    sym_entry["source_lines"] = f"L{sym_entry['line']}-L{sym_entry['end_line']}"
                ast_symbols.append(sym_entry)
                if sym_entry.get('features'):
                    ast_features.extend(sym_entry['features'])
            if f_lang in {"typescript", "javascript"}:
                syntax_imports = extract_typescript_import_evidence(raw_node_results)
                direct_import_binding_evidence = extract_direct_import_binding_evidence(raw_node_results)
                module_root_import_call_evidence = extract_module_root_import_call_evidence(raw_node_results)
                import_records = []
                for record in syntax_imports["records"]:
                    raw_source = record["source"]
                    import_records.append({
                        "source": resolve_import_local(
                            raw_source,
                            current_dir,
                            str(project_root),
                            language=f_lang,
                        ),
                        "raw_source": raw_source,
                        "name": record["name"],
                        "kind": record["kind"],
                        "scope": record["scope"],
                    })
                    # Add only to the final parser-owned import record. Keep
                    # legacy import/dependency fields and graph semantics intact.
                    if record["kind"] == "named" and record["scope"] == "top_level":
                        cache_key = (raw_source, current_dir, f_lang)
                        if cache_key not in workspace_source_cache_local:
                            workspace_source_cache_local[cache_key] = workspace_import_source_candidate(
                                raw_source, current_dir, str(ROOT), pkey, projects, language=f_lang)
                        candidate = workspace_source_cache_local[cache_key]
                        if candidate is not None:
                            import_records[-1]["workspace_source_candidate"] = candidate

                def _resolved_runtime_sources(raw_sources):
                    return sorted(set(
                        resolve_import_local(source, current_dir, str(project_root), language=f_lang)
                        for source in raw_sources
                        if not source.startswith(("react", "vue", "lucide", "@tiptap", "@tanstack", "zod", "zustand", "framer-motion", "next"))
                    ))

                resolved_imports = _resolved_runtime_sources(syntax_imports["eager_sources"])
                lazy_resolved_imports = _resolved_runtime_sources(syntax_imports["lazy_sources"])

                def _internalize_typescript_deps(sources):
                    deps = sorted(set(
                        source
                        for source in sources
                        if source.startswith(("src/", "./", "../"))
                        or path_exists_local(os.path.join(str(project_root), source.replace("/", os.sep)))
                    ))
                    return sorted(set(
                        to_posix_path(os.path.relpath(os.path.normpath(os.path.join(current_dir, source)), str(project_root)))
                        if source.startswith(".") else to_posix_path(source)
                        for source in deps
                    ))

                internal_deps = _internalize_typescript_deps(resolved_imports)
                lazy_internal_deps = _internalize_typescript_deps(lazy_resolved_imports)
            elif f_lang == "python":
                import_records = python_import_records_from_symbols(ast_symbols, current_dir, str(project_root))
                top_level_sources = {
                    str(record.get("source") or "")
                    for record in import_records
                    if record.get("scope", "top_level") == "top_level"
                }
                local_sources = {
                    str(record.get("source") or "")
                    for record in import_records
                    if record.get("scope") == "local"
                }
                resolved_imports = sorted(source for source in top_level_sources if source)
                lazy_resolved_imports = sorted(source for source in local_sources if source)

                def _internalize_python_deps(sources):
                    deps = sorted(list(set([
                        d for d in sources
                        if d.startswith(("src/", "./", "../")) or path_exists_local(os.path.join(str(project_root), d.replace("/", os.sep)))
                    ])))
                    fixed = []
                    for d in deps:
                        if d.startswith("."):
                            fixed.append(to_posix_path(os.path.relpath(os.path.normpath(os.path.join(current_dir, d)), str(project_root))))
                        else:
                            fixed.append(to_posix_path(d))
                    return sorted(list(set(fixed)))

                internal_deps = _internalize_python_deps(resolved_imports)
                lazy_internal_deps = _internalize_python_deps(lazy_resolved_imports)
            else:
                lazy_internal_deps = []
            ast_features = sorted(list(set(ast_features)))
            state_flow = summarize_state_flow_features(ast_features)

            all_exports = _extract_exports_for_language(scan_content, f_lang, ast_symbols)

            # Keep the captured Python stat value, as cache and staging lifts do.
            # Node's millisecond conversion can round the same timestamp
            # differently and must not change canonical Atlas payload identity.
            f_mtime = entry["mtime"]
            f_size = entry.get("size", -1)
            f_hash = ""
            for nr in raw_node_results:
                if nr.get('name') == '__file_meta__':
                    for feat in nr.get('features', []):
                        if feat.startswith('Hash:'):
                            f_hash = feat.split(':', 1)[1]
                    break

            if not f_hash:
                try:
                    f_hash = _atlas_text_hash(content)
                except (TypeError, UnicodeEncodeError) as exc:
                    record_honesty_event(
                        component="generate_atlas",
                        category="caught_error",
                        operation="hash_source_content",
                        subject=str(full_path),
                        reason="source content hash could not be computed",
                        fallback="use_err_hash_marker",
                        claim_impact="atlas_file_identity_degraded",
                        exception=exc,
                    )
                    f_hash = "err"
            f_fingerprint = compute_file_fingerprint(full_path, f_size)

            file_type = get_file_type(full_path, str(project_root))
            try:
                workspace_rel = str(Path(full_path).relative_to(ROOT)).replace("\\", "/")
            except ValueError as exc:
                record_honesty_event(
                    component="generate_atlas",
                    category="caught_error",
                    operation="workspace_relative_path",
                    subject=str(full_path),
                    reason="source file is outside configured workspace root",
                    fallback="os_path_relpath",
                    claim_impact="atlas_workspace_projection_degraded",
                    exception=exc,
                )
                workspace_rel = os.path.relpath(full_path, str(ROOT)).replace("\\", "/")

            test_link = test_mappings.get(workspace_rel)
            workspace_rel_lower = workspace_rel.lower()
            file_themes = [theme for theme, theme_lower in predicted_themes_lower if theme_lower in workspace_rel_lower]
            if not file_themes:
                file_themes = ["Shared Logic"]

            # [Polyglot] Semantic Bridge: Identify potential route calls (candidates)
            api_candidates = []
            if f_lang == "typescript":
                api_candidates = re.findall(r"['\"](/[a-zA-Z0-9_\-/]+)['\"]", content)
                api_candidates = sorted(list(set([c for c in api_candidates if "/" in c])))

            registry_evidence = _literal_registry_evidence(raw_node_results, content, file_evidence_context) if f_lang == 'typescript' else None
            occurrence_evidence = None
            if f_lang in {'typescript', 'javascript'}:
                from tools.core.json_io import load_json_object_strict_cached
                try:
                    occurrence_policy_root = load_json_object_strict_cached(
                        CODE_MAPS_DIR / 'config' / 'agent_surface_contract.json')['audit_import_subject_evidence']
                except (OSError, ValueError, KeyError, TypeError):
                    occurrence_policy_root = {}  # Optional sidecar unavailable, old Atlas records preserved.
                occurrence_evidence = normalize_import_occurrences(raw_node_results, content,
                    root_policy=occurrence_policy_root, atlas_source_hash=f_hash,
                    parser_status=_file_parser_evidence(raw_node_results, f_lang).get('status'))
            f_data = {
                "api_candidates": api_candidates,
                "type": file_type,
                "language": f_lang,
                "project_key": pkey,
                "atlas_rel_path": rel_path,
                "workspace_rel": workspace_rel,
                "repo_relative_path": workspace_rel,
                "target_ref": f"{pkey}::{workspace_rel}",
                "loc": count_source_lines(content),
                "ast_contract_version": AST_CONTRACT_VERSION,
                "exports": all_exports,
                "imports": resolved_imports,
                "import_records": import_records,
                **({'import_occurrence_evidence': occurrence_evidence} if occurrence_evidence is not None else {}),
                "direct_import_binding_evidence": direct_import_binding_evidence,
                **atlas_mutation_feedback(raw_node_results, f_hash),
                "module_root_import_call_evidence": module_root_import_call_evidence,
                **({"render_assertion_evidence": render_assertions} if render_assertions is not None else {}),
                "internal_deps": internal_deps,
                "lazy_internal_deps": lazy_internal_deps,
                "symbols": [s for s in ast_symbols if s['name'] != '__file_meta__'],
                "features": ast_features,
                "state_flow": state_flow,
                "parser_evidence": _file_parser_evidence(raw_node_results, f_lang),
                **({RETURNED_COVERAGE_KEY: normalize_returned_coverage(
                    raw_node_results, content, f_hash, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"callable_index_coverage": _callable_index_coverage(
                    raw_node_results, content, f_hash, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"literal_registry_evidence": registry_evidence,
                    "literal_registry_member_evidence": _literal_registry_member_evidence(raw_node_results, content, file_evidence_context, root_evidence=registry_evidence)}
                   if f_lang == "typescript" else {}),
                **({"wiring_source_observations": normalize_wiring_source_observations(raw_node_results, content)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"structured_output_evidence": _structured_output_evidence(raw_node_results)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"response_field_evidence": _response_field_evidence(raw_node_results, content)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"client_safeparse_success_evidence": _client_safeparse_success_evidence(raw_node_results, content, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"effect_safeparse_callback_evidence": _effect_safeparse_callback_evidence(raw_node_results, content, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"effect_safeparse_merge_evidence": _effect_safeparse_merge_evidence(raw_node_results, content, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"safeparse_early_return_evidence": _safeparse_early_return_evidence(raw_node_results, content, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"factory_return_construction_evidence": _factory_return_construction_evidence(raw_node_results, content, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"factory_argument_const_evidence": _factory_argument_const_evidence(raw_node_results, content, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"resolver_factory_evidence": _resolver_factory_evidence(raw_node_results, content, file_evidence_context)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"client_local_parser_result_evidence": _client_local_parser_result_evidence(raw_node_results, content)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"client_local_parser_input_sink_evidence": _client_local_parser_input_sink_evidence(raw_node_results, content)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"client_imported_parser_evidence": _client_imported_parser_evidence(raw_node_results, content)}
                   if f_lang in {"typescript", "javascript"} else {}),
                **({"response_json_return_evidence": _response_json_return_evidence(raw_node_results, content)}
                   if f_lang in {"typescript", "javascript"} else {}),
                "dna": "".join([s['dna'] or "" for s in ast_symbols if s['name'] != '__file_meta__']),
                "mtime": f_mtime,
                "size": f_size,
                "hash": f_hash,
                "source_text_identity": atlas_text_identity_metadata(entry, f_hash),
                "source_raw_identity": atlas_raw_identity_metadata(entry, f_hash),
                "auxiliary_input_identity": auxiliary_identity,
                "fingerprint": f_fingerprint,
                "test_link": test_link,
                "themes": file_themes
            }

            cached = file_cache.get((pkey, rel_path))
            prev_dna = cached.get("dna", "") if cached else ""
            if f_data["dna"] != prev_dna:
                project_dna_changed_files.append(scoped_change_ref(pkey, rel_path))

            if rel_path in source_file_canonicality:
                f_data["canonical_file_path"] = source_file_canonicality[rel_path]
            attach_manifest_source_links(f_data, pkey, rel_path, source_link_index, max_file_bytes=source_link_file_limit)
            atlas["dependencies"][rel_path] = internal_deps
            atlas["files"][rel_path] = f_data
            project_changed_files.append(scoped_change_ref(pkey, rel_path))
            if staging_store is not None and staging_run_id:
                staging_file_batch.append((rel_path, f_data))
                if len(staging_file_batch) >= max(1, int(staging_store.atlas_staging_batch_size)):
                    flush_staging_file_batch()
        flush_staging_file_batch()
        enrich_elapsed = perf_counter() - enrich_start

        index_start = perf_counter()
        atlas["project"]["sequencer_evidence"] = _build_project_sequencer_evidence(atlas["files"])
        atlas["features"] = {}
        atlas["clusters"] = {}
        atlas["symbols"] = _build_project_symbol_occurrences(atlas["files"])
        # Rebuild from the final file set, including lifted and surgical files.
        # Never carry an old snapshot's importer index into a new Atlas commit.
        importer_index = build_resolved_module_importer_index(atlas["files"])
        if importer_index is None:
            atlas.pop("resolved_module_importer_index", None)
        else:
            atlas["resolved_module_importer_index"] = importer_index
        index_elapsed = perf_counter() - index_start

        cluster_start = perf_counter()
        for rel_path in atlas["files"]:
            parts = rel_path.replace("src/", "").split("/")
            if "features" in parts:
                idx = parts.index("features")
                if len(parts) > idx + 1:
                    feat = parts[idx + 1]
                    if feat not in atlas["features"]:
                        atlas["features"][feat] = {"files": []}
                    atlas["features"][feat]["files"].append(rel_path)

            cluster = parts[0]
            if cluster and not cluster.endswith((".ts", ".tsx")):
                if cluster not in atlas["clusters"]:
                    atlas["clusters"][cluster] = []
                atlas["clusters"][cluster].append(rel_path)
        cluster_elapsed = perf_counter() - cluster_start

        project_elapsed = perf_counter() - project_start
        # [Phase 10] Local Registry for metric/local use
        api_registry_local = {}
        for r_path, f_d in atlas["files"].items():
            for feat in f_d.get("features", []):
                if feat.startswith("route_path:"):
                    api_registry_local[feat.split(":", 1)[1]] = r_path
        
        # Cross-language linking within the same project
        for r_path, f_d in atlas["files"].items():
            for cand in f_d.get("api_candidates", []):
                if cand in api_registry_local:
                    target = api_registry_local[cand]
                    if target != r_path and target not in atlas["dependencies"][r_path]:
                        atlas["dependencies"][r_path].append(target)

        from tools.core.workspace_package_source_contract import source_capture, fingerprint as workspace_fingerprint
        capture = source_capture(
            Path(project_root).as_posix(), source_file_canonicality, atlas["files"],
            resolution_capture.payload, auxiliary_identity,
            workspace_fingerprint(staging_producer_contract) if staging_producer_contract else "",
            surgical=bool(surgical_rel_paths))
        metric = {
            "workspace_source_capture": capture,
            "project": pkey,
            "files": len(atlas["files"]),
            "pending_ast_files": len(pending_ast_files),
            "lifted_by_mtime": lifted_by_mtime,
            "lifted_by_fingerprint": lifted_by_fingerprint,
            "lifted_by_hash": lifted_by_hash,
            "lifted_by_staging": lifted_by_staging,
            "lifted_sequencer_results": lifted_sequencer_results,
            "staging_files_persisted": staging_files_persisted,
            "staging_files_partitioned": staging_files_partitioned,
            "staging_sequencer_results_partitioned": staging_sequencer_results_partitioned,
            "staging_files_skipped_oversize": staging_files_skipped_oversize,
            "walk_s": round(walk_elapsed, 3),
            "content_s": round(content_elapsed, 3),
            "ast_s": round(ast_elapsed, 3),
            "ast_batch_workers": int(ast_strategy.get("workers_effective", ast_strategy.get("workers", 0)) or 0),
            "ast_batch_chunk_size": int(ast_strategy.get("chunk_size", 0) or 0),
            "ast_batch_jobs": int(ast_strategy.get("chunk_jobs", 0) or 0),
            "ast_batch_adaptive": bool(ast_strategy.get("adaptive_mode", False)),
            "ast_strategy": ast_strategy.get("strategy", "none"),
            "ast_process_starts": int(ast_strategy.get("process_starts", 0) or 0),
            "ast_batch_process_starts": int(ast_strategy.get("batch_process_starts", 0) or 0),
            "ast_fallback_process_starts": int(ast_strategy.get("fallback_process_starts", 0) or 0),
            "ast_batch_failures": int(ast_strategy.get("batch_failures", 0) or 0),
            "ast_fallback_chunks": int(ast_strategy.get("fallback_chunks", 0) or 0),
            "ast_response_identity_failures": int(ast_strategy.get("response_identity_failures", 0) or 0),
            "ast_worker_restarts": int(ast_strategy.get("worker_restarts", 0) or 0),
            "ast_request_replays": int(ast_strategy.get("request_replays", 0) or 0),
            "ast_session_pool_workers": int(ast_strategy.get("session_pool_workers", 0) or 0),
            "ast_node_files_requested": int(ast_strategy.get("node_files_requested", 0) or 0),
            "ast_subprocess_s": round(float(ast_strategy.get("subprocess_duration_seconds", 0.0) or 0.0), 3),
            "ast_node_rss_max_bytes": int(ast_strategy.get("node_reported_rss_max_bytes", 0) or 0),
            "ast_checkpoint_callbacks": int(ast_strategy.get("checkpoint_callbacks", 0) or 0),
            "ast_checkpoint_files": int(ast_strategy.get("checkpoint_files", 0) or 0),
            "ast_checkpoint_s": round(float(ast_strategy.get("checkpoint_seconds", 0.0) or 0.0), 3),
            "sequencer_warnings": ast_strategy.get("warnings", []),
            "enrich_s": round(enrich_elapsed, 3),
            "index_s": round(index_elapsed, 3),
            "cluster_s": round(cluster_elapsed, 3),
            "total_s": round(project_elapsed, 3),
        }
        return index, pkey, atlas, project_changed_files, project_dna_changed_files, metric

    # Build atlas per project
    pre_build_seconds = perf_counter() - atlas_start
    build_phase_start = perf_counter()
    multi_atlas = {}
    changed_files = []
    dna_changed_files = []
    project_metrics = []
    build_jobs = []
    project_items = list(projects.items())
    for index, (pkey, ppath) in enumerate(project_items):
        if effective_stale_projects is not None and pkey not in effective_stale_projects and pkey in prev_atlas:
            logger.info(f"[DNA] [LIFT] Atlas for {pkey} lifted from cache.")
            lifted_atlas = prev_atlas[pkey]
            lifted_atlas.setdefault("project", {}).setdefault("sequencer_evidence", {
                "scope": "cache_lift_without_current_parser_execution",
                "repository_wide_claim": False,
                "claim_boundary": (
                    "The project was lifted from a prior Atlas artifact. This run did not execute "
                    "a parser batch, so current-run parser coverage is unavailable."
                ),
                "coverage": {
                    "strategy": "cache-lift",
                    "details": [],
                    "warnings": [{
                        "strategy": "cache-lift",
                        "warning": "Current-run parser coverage was not observed for this lifted project.",
                    }],
                },
            })
            multi_atlas[pkey] = lifted_atlas
            continue
        if effective_stale_projects is not None and pkey not in effective_stale_projects and dry_run:
            logger.info(f"[DNA] [SKIP] Atlas for {pkey} omitted in dry-run because project is not stale.")
            continue
        surgical_scope = None
        if pkey in surgical_files_by_project and pkey in prev_atlas and pkey not in missing_cached_projects:
            surgical_scope = surgical_files_by_project[pkey]
        build_jobs.append((index, pkey, ppath, surgical_scope))

    if build_jobs:
        estimated_file_count = estimate_atlas_job_file_count(build_jobs)
        worker_count = atlas_project_worker_count(len(build_jobs), estimated_file_count)
        logger.info(f"[PROFILE] Atlas project workers: {worker_count}")

        if worker_count <= 1:
            build_results = [
                build_project_atlas(index, pkey, ppath, worker_count, surgical_scope)
                for index, pkey, ppath, surgical_scope in build_jobs
            ]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as executor:
                futures = [
                    executor.submit(build_project_atlas, index, pkey, ppath, worker_count, surgical_scope)
                    for index, pkey, ppath, surgical_scope in build_jobs
                ]
                build_results = [future.result() for future in futures]

        build_results.sort(key=lambda item: item[0])
        for _, pkey, atlas, project_changed, project_dna_changed, metric in build_results:
            multi_atlas[pkey] = atlas
            changed_files.extend(project_changed)
            dna_changed_files.extend(project_dna_changed)
            project_metrics.append(metric)
            logger.info(
                "[PROFILE] Atlas %s | files=%s ast=%s lift_mtime=%s lift_fingerprint=%s lift_hash=%s ast_workers=%s ast_chunk=%s ast_jobs=%s ast_adaptive=%s stage_partitioned=%s stage_seq_partitioned=%s stage_skipped=%s walk=%.2fs content=%.2fs ast_batch=%.2fs enrich=%.2fs index=%.2fs cluster=%.2fs total=%.2fs"
                % (
                    pkey,
                    metric["files"],
                    metric["pending_ast_files"],
                    metric.get("lifted_by_mtime", 0),
                    metric.get("lifted_by_fingerprint", 0),
                    metric.get("lifted_by_hash", 0),
                    metric.get("ast_batch_workers", 0),
                    metric.get("ast_batch_chunk_size", 0),
                    metric.get("ast_batch_jobs", 0),
                    "yes" if metric.get("ast_batch_adaptive", False) else "no",
                    metric.get("staging_files_partitioned", 0),
                    metric.get("staging_sequencer_results_partitioned", 0),
                    metric.get("staging_files_skipped_oversize", 0),
                    metric["walk_s"],
                    metric["content_s"],
                    metric["ast_s"],
                    metric["enrich_s"],
                    metric["index_s"],
                    metric["cluster_s"],
                    metric["total_s"],
                )
            )

    build_phase_seconds = perf_counter() - build_phase_start

    config_roots = {key: Path(path) for key, path in projects.items() if key in multi_atlas}
    if config_roots:
        config_contexts = project_config_owner_contexts(
            ROOT, config_roots,
            capture_id=source_fingerprint({key: multi_atlas[key] for key in config_roots}),
            surgical_projects=surgical_files_by_project,
        )
        for key, context in config_contexts.items():
            multi_atlas[key] = dict(multi_atlas[key])
            selected = context.get("candidate", {}).get("config_workspace_relative_path")
            if selected:
                selected_path = Path(context["workspace_root"]) / selected
                if selected_path.is_relative_to(config_roots[key]):
                    local_name = selected_path.relative_to(config_roots[key]).as_posix()
                    auxiliary = multi_atlas[key].get("typescript_auxiliary_inputs", {}).get("files", {}).get(local_name, {})
                    if (auxiliary.get("status") != "ok"
                            or auxiliary.get("raw_sha256") != context.get("config_input", {}).get("raw_sha256")):
                        context = {"version": "v1", "scope": "candidate_metadata_only",
                                   "status": "unavailable_auxiliary_mismatch"}
            multi_atlas[key]["typescript_config_owner"] = context

    if "MAIN" in multi_atlas and "MAIN" in expected_projects:
        inventory = cached_inventory if cached_inventory_checked else capture_inventory(ROOT, multi_atlas["MAIN"])
        multi_atlas["MAIN"] = dict(multi_atlas["MAIN"])
        store_inventory(multi_atlas["MAIN"], inventory)
        main = multi_atlas["MAIN"]
        main["public_contracts"] = bind_enclosing_package_entry(
            main.get("public_contracts", {}), main["files"], enclosing_entry,
        )

    selected_scope_inputs = None
    if runtime_config.PROJECT_FILTER and not surgical_files_by_project:
        selected_scope_inputs = workspace_selected_scope_inputs(
            ROOT, projects, {m["project"]: m["workspace_source_capture"] for m in project_metrics},
            staging_producer_contract, ownership_exclusions,
            project_observation=project_observation, observation_run_id=observation_run_id)
    finalize_workspace_package_sources(ROOT, multi_atlas, projects,
        bounded=bool(surgical_files_by_project or runtime_config.PROJECT_FILTER),
        scope_inputs=selected_scope_inputs, metadata_inputs=workspace_inputs, operation_binding=workspace_operation,
        max_file_bytes=STORE.atlas_staging_file_aggregate_limit_bytes if not dry_run else None)

    selected_project_keys = sorted(str(project_key) for project_key in multi_atlas)
    bounded_projection = bool(surgical_files_by_project or runtime_config.PROJECT_FILTER)
    preserved_bounded_projects = preserve_unselected_bounded_projects(
        multi_atlas,
        prev_atlas,
        bounded_projection=bounded_projection,
    )
    if bounded_projection:
        logger.info(
            "[FAST] [BOUNDED] Canonical Atlas project disposition selected=%s replaced=%s preserved=%s removed=0 preserved_projects=%s",
            len(projects),
            len(selected_project_keys),
            len(preserved_bounded_projects),
            preserved_bounded_projects,
        )

    # [Phase 11] Global Semantic Bridge (Cross-Project)
    # This is the "Nanometric Bridge" between disparate projects (e.g. Project A Backend -> Project B Frontend)
    bridge_start = perf_counter()
    apply_global_semantic_bridge(
        multi_atlas,
        mutable_project_keys=set(selected_project_keys) if bounded_projection else None,
    )
    bridge_seconds = perf_counter() - bridge_start
    payload_validation_seconds = 0.0
    atlas_persist_seconds = 0.0
    atlas_commit_seconds = 0.0
    workload_profile_seconds = 0.0
    ram_cache_seconds = 0.0
    atlas_persist_profile = {}
    if not dry_run:
        payload_validation_start = perf_counter()
        ensure_valid_payload("atlas", multi_atlas)
        payload_validation_seconds = perf_counter() - payload_validation_start
        output_path = RAW_DIR / 'atlas.json'
        previous_snapshot_scope = DYNAMIC_CONFIG.get("_source_snapshot_projection_scope")
        previous_state_reuse_hint = DYNAMIC_CONFIG.get("_atlas_state_payload_reuse")
        bounded_snapshot_scope = bounded_atlas_snapshot_scope(
            multi_atlas,
            projects,
            surgical_files_by_project,
            project_filter_active=bool(runtime_config.PROJECT_FILTER),
        )
        if bounded_snapshot_scope:
            DYNAMIC_CONFIG["_source_snapshot_projection_scope"] = bounded_snapshot_scope
        else:
            DYNAMIC_CONFIG.pop("_source_snapshot_projection_scope", None)
        atlas_persist_start = perf_counter()
        state_reuse_hint = {}
        if isinstance(prev_atlas, dict) and prev_atlas and prev_atlas == multi_atlas:
            state_reuse_hint = atlas_state_payload_reuse_hint(
                prev_atlas,
                multi_atlas,
                raw_artifact_content_fingerprint(output_path),
            )
        if state_reuse_hint:
            DYNAMIC_CONFIG["_atlas_state_payload_reuse"] = state_reuse_hint
        else:
            DYNAMIC_CONFIG.pop("_atlas_state_payload_reuse", None)
        try:
            try:
                atlas_persist_profile = save_json_atomic(output_path, multi_atlas) or {}
            except Exception as exc:
                if staging_store is not None and staging_run_id:
                    try:
                        staging_store.finish_atlas_staging_run(
                            staging_run_id,
                            staging_producer_contract,
                            status="FAILED",
                            error_type=type(exc).__name__,
                        )
                    except Exception as receipt_exc:
                        logger.error("[ATLAS_STAGING] Failure receipt could not be persisted: %s", receipt_exc)
                raise
        finally:
            if previous_snapshot_scope is None:
                DYNAMIC_CONFIG.pop("_source_snapshot_projection_scope", None)
            else:
                DYNAMIC_CONFIG["_source_snapshot_projection_scope"] = previous_snapshot_scope
            if previous_state_reuse_hint is None:
                DYNAMIC_CONFIG.pop("_atlas_state_payload_reuse", None)
            else:
                DYNAMIC_CONFIG["_atlas_state_payload_reuse"] = previous_state_reuse_hint
        atlas_persist_seconds = perf_counter() - atlas_persist_start
        generation_mode = atlas_generation_mode(effective_stale_projects, projects.keys(), surgical_files)
        atlas_commit_start = perf_counter()
        changed_file_refs = [
            f"{project_key}::{rel_path}"
            for project_key, paths in sorted(surgical_files_by_project.items())
            for rel_path in sorted(paths)
        ]
        deleted_file_refs = [
            f"{project_key}::{rel_path}"
            for project_key, paths in sorted(surgical_files_by_project.items())
            for rel_path in sorted(paths)
            if not (Path(projects[project_key]) / Path(rel_path)).is_file()
        ]
        atlas_commit = build_atlas_commit(
            multi_atlas,
            generation_mode=generation_mode,
            atlas_sha256=str(atlas_persist_profile.get("state_payload_sha256") or ""),
            parent_snapshot_id=str(previous_atlas_commit.get("snapshot_id") or ""),
            changed_files=changed_file_refs,
            deleted_files=deleted_file_refs,
        )
        ensure_valid_payload("atlas_commit", atlas_commit)
        save_json_atomic(RAW_DIR / "atlas_commit.json", atlas_commit)
        atlas_commit_seconds = perf_counter() - atlas_commit_start
        complete_atlas_parent_handoff(atlas_parent_handoff, parent_handoff_token,
            atlas=multi_atlas, atlas_commit=atlas_commit, persist_profile=atlas_persist_profile)
        workload_profile_start = perf_counter()
        workload_profile = build_workload_profile(
            multi_atlas,
            snapshot_id=str(atlas_commit.get("snapshot_id") or ""),
            execution_profile=generation_mode,
        )
        ensure_valid_payload("workload_profile", workload_profile)
        save_json_atomic(RAW_DIR / "workload_profile.json", workload_profile)
        workload_profile_seconds = perf_counter() - workload_profile_start
        if staging_store is not None and staging_run_id:
            staging_store.finish_atlas_staging_run(
                staging_run_id,
                staging_producer_contract,
                status="COMPLETED",
            )
        logger.info(f"[OK] Generated multi-project atlas: {output_path} ({len(multi_atlas)} projects)")
        
        # [Phase 6] RAM Persistence for Genomic Orchestration
        global GLOBAL_ATLAS_CACHE
        ram_cache_start = perf_counter()
        GLOBAL_ATLAS_CACHE.clear()
        GLOBAL_ATLAS_CACHE.update(multi_atlas)
        ram_cache_seconds = perf_counter() - ram_cache_start
    else:
        logger.info(f"[TEST] [DRY-RUN] Atlas data generated but not written to disk.")
    total_elapsed = perf_counter() - atlas_start
    if project_metrics:
        logger.info(
            "[PROFILE] Atlas Node AST lifecycle | process_starts=%s batch_starts=%s fallback_starts=%s "
            "batch_failures=%s fallback_chunks=%s identity_failures=%s worker_restarts=%s "
            "request_replays=%s files_requested=%s "
            "checkpoint_callbacks=%s checkpoint_files=%s subprocess=%.3fs checkpoint=%.3fs node_rss_max_bytes=%s"
            % (
                sum(m.get("ast_process_starts", 0) for m in project_metrics),
                sum(m.get("ast_batch_process_starts", 0) for m in project_metrics),
                sum(m.get("ast_fallback_process_starts", 0) for m in project_metrics),
                sum(m.get("ast_batch_failures", 0) for m in project_metrics),
                sum(m.get("ast_fallback_chunks", 0) for m in project_metrics),
                sum(m.get("ast_response_identity_failures", 0) for m in project_metrics),
                sum(m.get("ast_worker_restarts", 0) for m in project_metrics),
                sum(m.get("ast_request_replays", 0) for m in project_metrics),
                sum(m.get("ast_node_files_requested", 0) for m in project_metrics),
                sum(m.get("ast_checkpoint_callbacks", 0) for m in project_metrics),
                sum(m.get("ast_checkpoint_files", 0) for m in project_metrics),
                sum(m.get("ast_subprocess_s", 0.0) for m in project_metrics),
                sum(m.get("ast_checkpoint_s", 0.0) for m in project_metrics),
                max([m.get("ast_node_rss_max_bytes", 0) for m in project_metrics] or [0]),
            )
        )
        logger.info(
            "[PROFILE] Atlas persistence | mode=%s parts=%s chars=%s bytes=%s stream_chunks=%s serialize=%.3fs encode=%.3fs hash=%.3fs sqlite=%.3fs relational=%.3fs total=%.3fs"
            % (
                str(atlas_persist_profile.get("state_payload_storage_mode") or "not_available"),
                int(atlas_persist_profile.get("state_payload_part_count", 0) or 0),
                int(atlas_persist_profile.get("state_payload_chars", 0) or 0),
                int(atlas_persist_profile.get("state_payload_bytes", 0) or 0),
                int(atlas_persist_profile.get("state_payload_stream_chunks", 0) or 0),
                float(atlas_persist_profile.get("state_payload_serialize_seconds", 0.0) or 0.0),
                float(atlas_persist_profile.get("state_payload_encode_seconds", 0.0) or 0.0),
                float(atlas_persist_profile.get("state_payload_hash_seconds", 0.0) or 0.0),
                float(atlas_persist_profile.get("state_payload_sqlite_seconds", 0.0) or 0.0),
                float(atlas_persist_profile.get("atlas_relational_index_seconds", 0.0) or 0.0),
                float(atlas_persist_profile.get("total_save_raw_seconds", 0.0) or 0.0),
            )
        )
        logger.info(
            "[PROFILE] Atlas materialization | generation=%s canonical_projects=%s canonical_files=%s "
            "relational_mode=%s relational_projects=%s relational_files=%s scoped_projects=%s "
            "scoped_files=%s unselected_projects=%s dependency_sources=%s baseline_status=%s "
            "baseline_reason=%s state_reuse=%s reused_bytes=%s state_write=%.3fs "
            "relational=%.3fs transaction=%.3fs commit=%.3fs"
            % (
                str(atlas_persist_profile.get("atlas_materialization_generation_id") or "not_available"),
                int(atlas_persist_profile.get("atlas_canonical_project_count", 0) or 0),
                int(atlas_persist_profile.get("atlas_canonical_file_count", 0) or 0),
                str(atlas_persist_profile.get("atlas_relational_mode") or "not_available"),
                int(atlas_persist_profile.get("atlas_relational_project_count", 0) or 0),
                int(atlas_persist_profile.get("atlas_relational_file_count", 0) or 0),
                int(atlas_persist_profile.get("atlas_scoped_projects", 0) or 0),
                int(atlas_persist_profile.get("atlas_scoped_files", 0) or 0),
                int(atlas_persist_profile.get("atlas_unselected_canonical_projects", 0) or 0),
                int(atlas_persist_profile.get("atlas_dependency_sources_updated", 0) or 0),
                str(atlas_persist_profile.get("atlas_scoped_baseline_status") or "not_available"),
                str(atlas_persist_profile.get("atlas_scoped_baseline_reason") or "not_available"),
                str(atlas_persist_profile.get("state_payload_reuse_status") or "not_available"),
                int(atlas_persist_profile.get("state_payload_reused_bytes", 0) or 0),
                float(atlas_persist_profile.get("atlas_state_payload_write_seconds", 0.0) or 0.0),
                float(atlas_persist_profile.get("atlas_relational_index_seconds", 0.0) or 0.0),
                float(atlas_persist_profile.get("atlas_primary_transaction_seconds", 0.0) or 0.0),
                float(atlas_persist_profile.get("atlas_transaction_commit_seconds", 0.0) or 0.0),
            )
        )
        logger.info(
            "[PROFILE] Atlas phases | pre_build=%.3fs build=%.3fs bridge=%.3fs validate=%.3fs persist=%.3fs commit=%.3fs workload=%.3fs ram_cache=%.3fs"
            % (
                pre_build_seconds,
                build_phase_seconds,
                bridge_seconds,
                payload_validation_seconds,
                atlas_persist_seconds,
                atlas_commit_seconds,
                workload_profile_seconds,
                ram_cache_seconds,
            )
        )
        logger.info(
            "[PROFILE] Atlas total | projects=%s files=%s total=%.2fs"
            % (
                len(project_metrics),
                sum(m["files"] for m in project_metrics),
                total_elapsed,
            )
        )
    if not dry_run:
        finish_atlas_parent_handoff(atlas_parent_handoff, parent_handoff_token)
        if channel:
            try:
                collect_diagnostic(Path(channel), request, atlas_parent_handoff, projects.get(request["project"]))
            except (OSError, ValueError) as exc:
                logger.warning("Optional TypeScript diagnostic unavailable: %s", type(exc).__name__)
    return multi_atlas, changed_files, dna_changed_files



def workspace_selected_scope_inputs(root, projects, captures, staging_recipe, exclusions, *,
                                    project_observation=None, observation_run_id=""):
    """Use the existing native authority and completed workers, never a new walk."""
    from tools.core.analysis_scope_authority import runtime_scope_authority, topology_projection
    from tools.core.workspace_package_source_contract import fingerprint, relative_path
    import tools.core.config as runtime_config
    try:
        topology = topology_projection(DYNAMIC_CONFIG)
        authority = runtime_scope_authority(dynamic_config=DYNAMIC_CONFIG,
            projects=runtime_config.PROJECT_FILTER, project_observation=project_observation,
            observation_run_id=observation_run_id)
        if (authority.get("evidence_status") != "BOUNDED_PROJECT_SELECTION"
                or authority.get("incomplete_reasons")
                or authority.get("unavailable_requested_projects")
                or not staging_recipe or set(captures) != set(projects)):
            return None
        # Unresolved relationship roles are not ambiguous canonical source roots.
        # Ownership is qualified below and by the closed context, independently.
        selected = {k: Path(p).relative_to(root).as_posix() for k, p in projects.items()}
        if authority.get("effective_runtime_projects") != selected:
            return None
        owners = dict(topology.get("project_candidates") or {})
        if any(not relative_path(p, dot=True) or Path(root, p).resolve() != Path(root, p).absolute()
               for p in owners.values()) or any(owners.get(k) != p for k, p in selected.items()):
            return None
        if topology.get("observation_source") == "external_target_preflight_receipt":
            kind, run_id, identity = ("external_target_preflight_receipt", topology.get("preflight_run_id"),
                                      topology.get("preflight_receipt_sha256"))
        elif authority.get("project_observation_identity") and observation_run_id:
            kind, run_id, identity = ("validated_current_project_observation", observation_run_id,
                                      authority["project_observation_identity"])
        else:
            return None
        return {"projects": owners, "captures": captures, "producer_recipe": fingerprint(staging_recipe),
                "ownership_exclusions": {k: sorted(Path(p).relative_to(root).as_posix()
                                                  for p in exclusions.get(k, [])) for k in selected},
                "authority": {k: authority[k] for k in ("contract", "scope_authority_id", "topology_authority_id")} |
                    {"provenance_kind": kind, "provenance_run_id": run_id, "provenance_identity": identity,
                     "effective_projects": selected}}
    except (ValueError, KeyError, TypeError, OSError):
        return None


def finalize_workspace_package_sources(root, multi_atlas, projects, *, bounded=False, max_file_bytes=None, scope_inputs=None, metadata_inputs=None, operation_binding=None):
    """Enrich only the optional source-candidate plane after worker results settle."""
    from tools.core.package_contracts import build_workspace_package_contexts, workspace_package_policy, workspace_scope_admission_policy, workspace_metadata_policy
    from tools.core.workspace_package_source_contract import (
        CANDIDATE_VERSION, INPUT_VERSION, context_valid, source_scope_descriptor, wire_size)
    policy = workspace_package_policy()
    admission_policy = workspace_scope_admission_policy()
    metadata_policy = workspace_metadata_policy(input_version=metadata_inputs.input_version) if metadata_inputs is not None else workspace_metadata_policy()
    roots = {key: value for key, value in projects.items() if key in multi_atlas}
    contexts = build_workspace_package_contexts(root, roots, multi_atlas, bounded=bounded, scope_inputs=scope_inputs, metadata_inputs=metadata_inputs, operation_binding=operation_binding)
    index = {}
    for key in roots:
        for rel, row in multi_atlas[key].get("files", {}).items():
            if (isinstance(row, dict) and row.get("canonical_file_path") is True
                and row.get("language") in {"typescript", "javascript"}
                and row.get("parser_evidence", {}).get("status") == "observed"):
                index.setdefault(row.get("workspace_rel"), []).append((key, rel, row))
    for key, context in contexts.items():
        project = multi_atlas[key]
        context["metrics"] = dict(context.get("metrics", {}))
        context["metrics"].update(candidate_emitted=0, candidate_uninspected=0, candidate_file_budget_withheld=0)
        remaining = policy["max_candidate_records"] if policy else 0
        valid = context_valid(context, policy, project=key, admission_policy=admission_policy, metadata_policy=metadata_policy)
        if context["status"] == "captured" and not valid:
            context = {"version": INPUT_VERSION, "status": "unavailable",
                       "reason": "workspace_context_budget_exceeded", "metrics": context["metrics"]}
        for row in project.get("files", {}).values():
            if not isinstance(row, dict):
                continue
            added = []
            for record in row.get("import_records", []):
                if not isinstance(record, dict):
                    continue
                old = record.get("workspace_source_candidate")
                if isinstance(old, dict) and old.get("version") == CANDIDATE_VERSION:
                    record.pop("workspace_source_candidate")
                if remaining < 1 and valid and record.get("kind") == "named":
                    context["metrics"]["candidate_uninspected"] += 1
                if (not valid or remaining < 1 or "workspace_source_candidate" in record
                    or row.get("canonical_file_path") is not True
                    or record.get("kind") != "named" or record.get("scope") != "top_level"):
                    continue
                candidate = workspace_import_source_candidate(
                    record.get("raw_source"), str((Path(root) / row["workspace_rel"]).parent),
                    str(root), key, roots, language=row.get("language"),
                    package_context=context, source_index=index, package_policy=policy, admission_policy=admission_policy, metadata_policy=metadata_policy)
                if candidate is not None:
                    record["workspace_source_candidate"] = candidate
                    added.append(record)
                    context["metrics"]["candidate_emitted"] += 1
                    remaining -= 1
            if added and type(max_file_bytes) is int and wire_size(row) > max_file_bytes:
                for record in added:
                    record.pop("workspace_source_candidate")
                context["metrics"]["candidate_emitted"] -= len(added)
                context["metrics"]["candidate_file_budget_withheld"] += len(added)
        if context["status"] == "captured" and not context_valid(context, policy, project=key, admission_policy=admission_policy, metadata_policy=metadata_policy):
            for row in project.get("files", {}).values():
                for record in row.get("import_records", []) if isinstance(row, dict) else ():
                    if record.get("workspace_source_candidate", {}).get("version") == CANDIDATE_VERSION:
                        record.pop("workspace_source_candidate")
            context = {"version": INPUT_VERSION, "status": "unavailable",
                       "reason": "workspace_context_budget_exceeded", "metrics": context["metrics"]}
        project["project"]["workspace_package_sources"] = context
        descriptor = source_scope_descriptor(context)
        if descriptor is not None:
            project["project"]["workspace_package_source_scope"] = descriptor
        else:
            project["project"].pop("workspace_package_source_scope",None)
    from tools.core.workspace_package_source_contract import build_importer_catalogs
    from tools.core.package_contracts import workspace_importer_catalog_policy
    for key, catalogue in build_importer_catalogs(multi_atlas, policy,
            enabled=workspace_importer_catalog_policy() is not None, admission_policy=admission_policy, metadata_policy=metadata_policy).items():
        multi_atlas[key]["project"]["workspace_package_importers"] = catalogue
        context=multi_atlas[key]["project"]["workspace_package_sources"]
        if context.get("version")=="v5-declared-workspace-package-inputs" and context.get("status")=="captured":
            from tools.core.package_contracts import workspace_byte_accounting
            logger.info("[WORKSPACE_METADATA_FINAL] %s",json.dumps(workspace_byte_accounting(
                context,policy,stage="catalogue",catalogue=catalogue),sort_keys=True))


if __name__ == "__main__":
    import sys
    stale_arg = next((arg for arg in sys.argv if arg.startswith("--stale-projects=")), None)
    stale_list = stale_arg.split("=")[1].split(",") if stale_arg else None
    generate_atlas(stale_projects=stale_list)
