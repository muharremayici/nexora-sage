"""Read already projected JSX control routes for one grounded inspection target."""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from pathlib import Path

from tools.core.analysis_snapshot_lineage import match_lineage_receipt_digest, payload_sha256, receipt_path
from tools.core.json_io import load_raw_artifact_primary_with_identity
from tools.engines.react_mutation_feedback import local_pending_flow


_ROUTE_OUTPUT_BYTES = 4096


def rendered_control_inspection(raw_dir: Path, project, file, metadata, grounding, *, focused, limit):
    """Return None for unrelated default inspections. All child locations are indexed source."""
    def unavailable(reason):
        return {"status": "unavailable", "reason": reason, "routes": []}

    flow = local_pending_flow(metadata)
    if not isinstance(flow, list):
        return unavailable("invalid_indexed_pending_flow") if focused else None
    sites = [site for site in flow if isinstance(site, dict) and site.get("kind") == "jsx_prop"
             and isinstance(site.get("component_import"), dict)
             and str(site["component_import"].get("spec") or "").startswith(".")]
    if not sites:
        return unavailable("indexed_forwarded_prop_unavailable") if focused else None
    if (grounding.get("source_snapshot_status") != "ok" or grounding.get("drift_check_status") != "match"
            or not all(grounding.get(k) is True for k in ("inside_root", "exists", "indexed"))
            or grounding.get("source_snapshot_hash") != metadata.get("hash")):
        return unavailable("caller_source_binding_unavailable")

    requested = grounding.get("requested_line_range")
    if requested:
        first, last = requested["line_start"], requested["line_end"]
        sites = [site for site in sites if type(site.get("site")) is int and first <= site["site"] <= last]
        if not sites:
            return unavailable("no_forwarded_prop_in_requested_lines") if focused else None

    artifact = "react_ecosystem_analysis"
    try:
        commit = load_raw_artifact_primary_with_identity(raw_dir / "atlas_commit.json")
        if not commit or commit[0].get("state") != "complete" or not commit[0].get("snapshot_id"):
            return unavailable("atlas_snapshot_unavailable")
        snapshot = commit[0]["snapshot_id"]
        receipt_read = load_raw_artifact_primary_with_identity(receipt_path(raw_dir, artifact))
        if not receipt_read:
            return unavailable("missing_lineage_receipt")
        receipt = receipt_read[0]
        stored = load_raw_artifact_primary_with_identity(raw_dir / (artifact + ".json"))
        if not stored:
            return unavailable("stored_react_report_missing")
        report, identity = stored
        digest = identity.removeprefix("sqlite:")
        if digest != receipt.get("artifact_sha256"):
            # Older primary stores can serialize the same JSON in a different order.
            digest = payload_sha256(report)
        binding, _, errors = match_lineage_receipt_digest(receipt, artifact_id=artifact,
            artifact_sha256=digest, expected_snapshot_id=snapshot)
        if binding != "BOUND":
            return unavailable(next(iter(errors), "report_snapshot_unavailable"))
        if receipt.get("atlas_sha256") != commit[0].get("atlas_sha256"):
            return unavailable("atlas_content_hash_mismatch")
        rows = [row for row in report["files"] if row["project"] == project and row["file"] == file]
        if len(rows) != 1 or rows[0].get("pending_state_flow", {}).get("source_hash") != metadata["hash"]:
            return unavailable("exact_report_caller_unavailable")
        routes = rows[0].get("rendered_control_routes")
        if not isinstance(routes, list):
            return unavailable("stored_routes_unavailable")
        def caller_site(route):
            return route["owner"], route["component"], route["prop"], route["caller_line"]

        selected_sites = Counter((s["owner"], s["element"], s["prop"], s["site"]) for s in sites)
        selected = [r for r in routes if caller_site(r) in selected_sites]
        if (Counter(map(caller_site, selected)) != selected_sites
                or any(r["caller_hash"] != metadata["hash"] for r in selected)):
            return unavailable("stored_routes_do_not_match_caller")

        shown = []
        remaining_bytes = _ROUTE_OUTPUT_BYTES
        for route in selected[:limit]:
            item = dict(route)
            if route["status"] == "source_attributes_observed":
                item["target_ref"] = f"{project}::{route['file']}"
                item["sites"] = route["sites"][:limit]
                item["omitted_sites"] = len(route["sites"]) - len(item["sites"])
            size = len(json.dumps(item, ensure_ascii=False).encode("utf-8"))
            if size > remaining_bytes:
                continue
            remaining_bytes -= size
            shown.append(item)
        if not shown:
            return {**unavailable("inspection_output_limit"), "omitted_routes": len(selected)}
        if commit != load_raw_artifact_primary_with_identity(raw_dir / "atlas_commit.json"):
            return unavailable("atlas_snapshot_changed_during_read")
        return {"status": "available",
                "scope": "indexed_jsx_attributes", "snapshot_id": snapshot, "caller_ref": f"{project}::{file}",
                "runtime_behavior": "unverified", "routes": shown, "omitted_routes": len(selected) - len(shown)}
    except (ValueError, TypeError, KeyError, AttributeError, OSError, sqlite3.Error):
        return unavailable("invalid_or_unreadable_stored_evidence")
