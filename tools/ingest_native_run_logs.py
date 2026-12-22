"""Standalone existing-log ingestion; not a target test/build runner."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.core.artifact_registry import artifact_paths
from tools.core.config import save_json_atomic
from tools.core.native_run_log_ingestion import (
    _contract, ingest_native_run_logs, observe_supplied_source_output_correspondence,
    prepare_source_output_correspondence, source_output_consumer_policy,
    source_scope_policy,
)
from tools.core.artifact_validator import validate_against_schema
from tools.core.analysis_snapshot_lineage import load_atlas_commit, receipt_path, write_lineage_receipt
from tools.core.json_io import load_raw_artifact_path


def _positive_scope_limit(value):
    if type(value) is not str or not value.isascii() or not value.isdecimal() or len(value) > 19:
        raise ValueError("native_scope_limit_invalid")
    number = int(value)
    if not 0 < number < 2 ** 63:
        raise ValueError("native_scope_limit_invalid")
    return number


def _correspondence_wire(payload, prepared, policy) -> str:
    """One bounded document from this operation's held receipt; no target IO."""
    if payload["summary"]["status"] != "INGESTED":
        raise ValueError("source_output_native_receipt_rejected")
    claim = {**prepared, "target_root_sha256": payload["identities"]["target_root_sha256"]}
    observation = observe_supplied_source_output_correspondence(
        payload, claim, policy=policy.observer)
    if validate_against_schema(ROOT / policy.observer.schema_path, "correspondence", observation):
        raise ValueError("source_output_observation_schema_refused")
    wire = json.dumps(observation, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
    if len(wire) > policy.character_limit or len(wire.encode("utf-8")) > policy.byte_limit:
        raise ValueError("source_output_wire_over_budget")
    return wire


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hash existing native logs; never execute target code.")
    parser.add_argument("--target-root", type=Path, required=True)
    parser.add_argument("--bundle-root", type=Path, required=True)
    parser.add_argument("--manifest", required=True, help="Relative manifest path inside the log bundle.")
    parser.add_argument("--trust-class")
    parser.add_argument("--diagnostic-format", choices=sorted(_contract()["normalization"]["formats"]),
                        help="Opt-in bounded captured-format observations; absence never means clean diagnostics.")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--format", choices=("summary", "brief", "correspondence"), default="summary",
                        help="Default summary, ESLint brief, or supplied source/output declaration; never execution proof.")
    parser.add_argument("--source-input-index", help="Selected source row for explicit correspondence output.")
    parser.add_argument("--declared-output-path", help="Declared relative output identifier; never opened.")
    parser.add_argument("--declared-output-sha256", help="Declared output digest; output bytes are not observed.")
    parser.add_argument("--atlas-raw-dir", type=Path, help="Opt-in existing Atlas storage root; never refreshes Atlas.")
    parser.add_argument("--atlas-project", help="Exact Atlas project key; source correspondence only, not run proof.")
    parser.add_argument("--source-binding-profile", choices=("repository_project_inputs_v2",))
    parser.add_argument("--atlas-target-dir", type=Path, help="Explicit current external namespace for opt-in v2.")
    for name in ("bytes", "document-bytes", "parts", "total-bytes"):
        parser.add_argument("--maximum-atlas-" + name, help="Required explicit positive v2 Atlas capture budget.")
    args = parser.parse_args(argv)
    scope_context = namespace = None
    scope_limits = (args.maximum_atlas_bytes, args.maximum_atlas_document_bytes,
                    args.maximum_atlas_parts, args.maximum_atlas_total_bytes)
    if args.source_binding_profile is None:
        if args.atlas_target_dir is not None or any(value is not None for value in scope_limits):
            parser.error("Namespace and capture limits require an explicit source binding profile.")
    else:
        if (args.atlas_target_dir is None or args.atlas_raw_dir is None or not args.atlas_project
                or args.atlas_project == '*' or args.output is None or any(value is None for value in scope_limits)):
            parser.error("V2 requires namespace, raw scope, exact project, output and all capture limits.")
        try:
            source_scope_policy(args.source_binding_profile)
            scope_limits = tuple(_positive_scope_limit(value) for value in scope_limits)
        except ValueError:
            parser.error("V2 policy or capture limits refused.")
    declarations = (args.source_input_index, args.declared_output_path, args.declared_output_sha256)
    consumer = prepared = None
    if args.format == "correspondence":
        if any(value is None for value in declarations):
            parser.error("Correspondence requires all three declaration arguments.")
        try:
            consumer = source_output_consumer_policy()
            prepared = prepare_source_output_correspondence(*declarations, policy=consumer.observer)
        except ValueError:
            parser.error("Source/output declaration or consumer policy refused.")
    elif any(value is not None for value in declarations):
        parser.error("Declaration arguments require the correspondence format.")
    if (args.atlas_raw_dir is None) != (args.atlas_project is None):
        parser.error("Atlas storage root and project must be supplied together.")
    if args.atlas_raw_dir is not None and (args.atlas_raw_dir.name != ".raw" or not args.atlas_project):
        parser.error("Atlas storage root must be an existing .raw scope with a nonempty project key.")
    output = args.output or artifact_paths()["native_run_log_receipt"]
    if args.source_binding_profile is not None:
        from tools.core.external_generation_locator import capture_current_external_target_generation
        from tools.core.native_source_scope import prepare_native_source_scope_context
        from tools.core.artifact_registry import artifact_path_for_storage_root
        from tools.core.unmanaged_atomic_io import native_filesystem_path
        namespace = capture_current_external_target_generation(args.atlas_target_dir,
            expected_target_root=args.target_root.resolve(), maximum_document_bytes=scope_limits[1],
            maximum_total_bytes=scope_limits[3])
        if args.atlas_raw_dir.resolve() != namespace.generation / '.raw':
            parser.error("V2 raw scope must match the captured namespace generation.")
        expected_output = artifact_path_for_storage_root(namespace.generation / 'reports', 'native_run_log_receipt')
        lineage_output = receipt_path(args.atlas_raw_dir, 'native_run_log_receipt')
        if output.resolve() != expected_output.resolve() or any(Path(native_filesystem_path(p)).exists()
                for p in (expected_output, lineage_output)):
            parser.error("V2 requires new registered outputs in the captured generation.")
        scope_context = prepare_native_source_scope_context(namespace, args.target_root.resolve())
    if args.atlas_raw_dir is not None:
        raw_root = args.atlas_raw_dir.resolve()
        if output.resolve() == raw_root or raw_root in output.resolve().parents:
            parser.error("Native receipt output must be outside the Atlas storage root.")
    outputs = [output]
    if args.atlas_raw_dir is not None:
        outputs.append(receipt_path(args.atlas_raw_dir, _contract()["artifact_id"]))
    # Never overwrite a supplied log/manifest or any analyzed target input.
    for root in (args.target_root.resolve(), args.bundle_root.resolve()):
        if any(path.resolve() == root or root in path.resolve().parents for path in outputs):
            parser.error("Receipt output must be outside target and input bundle roots.")
    if scope_context is not None:
        from tools.core.native_run_log_ingestion import _load_captured_generation_atlas
        atlas, commit, _ = _load_captured_generation_atlas(namespace.generation, namespace.pointer['sqlite'],
            maximum_atlas_bytes=scope_limits[0], maximum_document_bytes=scope_limits[1],
            maximum_parts=scope_limits[2], remaining_bytes=scope_limits[3]-namespace.total_bytes)
    else:
        atlas = load_raw_artifact_path(args.atlas_raw_dir / "atlas.json", {}) if args.atlas_raw_dir is not None else None
        commit = load_atlas_commit(args.atlas_raw_dir) if args.atlas_raw_dir is not None else None
    payload = ingest_native_run_logs(target_root=args.target_root, bundle_root=args.bundle_root,
                                     manifest_path=args.manifest, trust_class=args.trust_class,
                                     diagnostic_format=args.diagnostic_format, atlas=atlas,
                                     atlas_commit=commit, atlas_project=args.atlas_project,
                                     source_scope_profile=args.source_binding_profile,
                                     native_source_scope_context=scope_context)
    save_json_atomic(output, payload)
    observation_ok = True
    if args.format == "correspondence":
        try:
            wire = _correspondence_wire(payload, prepared, consumer)
        except ValueError:
            print("Source/output correspondence refused; base receipt retained.", file=sys.stderr)
            observation_ok = False
        else:
            print(wire, end="")
    elif args.format == "brief":
        from tools.core.native_eslint_brief import render_eslint_brief
        print(render_eslint_brief(payload), end="")
    else:
        print(json.dumps(payload["summary"], ensure_ascii=False))
    if args.format == "summary" and "diagnostic_observations" in payload:
        observed = payload["diagnostic_observations"]
        print(json.dumps({"diagnostic_status": observed["status"], "coverage": observed["coverage"],
                          "unique_observations": len(observed["items"]),
                          "occurrences": sum(len(row["occurrences"]) for row in observed["items"])}))
        if observed.get("coverage") == "declared_eslint_json_results_only":
            print(json.dumps({"reported_result_files": len(observed["file_results"]),
                "active_diagnostics": sum(row["category"] == "active" for row in observed["items"]),
                "suppressed_diagnostics": sum(row["category"] == "suppressed" for row in observed["items"]),
                "source_locations": observed["source_locations"], "cleanliness": observed["cleanliness"],
                "historical_execution": payload["authority"]["historical_execution"]}))
    lineage_ok = True
    if args.atlas_raw_dir is not None:
        lineage = write_lineage_receipt(artifact_id="native_run_log_receipt",
            producer="tools.ingest_native_run_logs", artifact_payload=payload,
            atlas=atlas if isinstance(atlas, dict) else {}, atlas_commit=commit or {}, raw_dir=args.atlas_raw_dir,
            native_source_scope_context=scope_context)
        lineage_ok = lineage["status"] == "COMPLETE"
        print(json.dumps({"atlas_source_status": payload["atlas_source_correspondence"]["status"],
                          "lineage_status": lineage["status"], "scope": payload["atlas_source_correspondence"]["scope"]}),
              file=sys.stderr if args.format == "correspondence" else sys.stdout)
    return 0 if payload["summary"]["status"] == "INGESTED" and lineage_ok and observation_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
