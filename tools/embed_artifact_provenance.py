from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
CODE_MAPS_DIR = TOOLS_DIR.parent
if str(CODE_MAPS_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_MAPS_DIR))

from tools.core.config import RAW_DIR, save_json_atomic
from tools.generate_artifact_provenance_index import FULL, _config_hash, _sha256_file
from tools.core.json_io import load_json_file
from tools.core.release_proof_steps import load_release_proof_provenance_embed_targets


def run() -> dict:
    index_path = RAW_DIR / "artifact_provenance_index.json"
    index = load_json_file(index_path, {})
    meta = index.get("meta") if isinstance(index, dict) else None
    summary = index.get("summary") if isinstance(index, dict) else None
    if (not isinstance(meta, dict) or meta.get("kind") != "artifact_provenance_index"
            or meta.get("workspace_root") != str(CODE_MAPS_DIR) or meta.get("scope") != FULL
            or not isinstance(summary, dict) or not isinstance(summary.get("coverage"), dict)
            or summary["coverage"].get("scope") != FULL or summary["coverage"].get("outside_content_scope") != {}
            or not isinstance(index.get("artifacts"), list)
            or summary.get("artifact_count") != len(index["artifacts"])):
        raise ValueError("full_provenance_inventory_required")
    config_hash = meta.get("config_hash")
    if config_hash != _config_hash():
        raise ValueError("stale_provenance_configuration")
    artifact_rows = {row["path"]: row for row in index["artifacts"]}
    if len(artifact_rows) != len(index["artifacts"]):
        raise ValueError("duplicate_provenance_input")
    targets = []
    for path in load_release_proof_provenance_embed_targets():
        row = artifact_rows.get(path.relative_to(CODE_MAPS_DIR).as_posix())
        if row is None and not path.exists():
            continue
        if not row or not path.is_file() or row.get("bytes") != path.stat().st_size or row.get("sha256") != _sha256_file(path):
            raise ValueError("provenance_target_missing_or_changed")
        targets.append(path)
    updated = []
    for path in targets:
        payload = load_json_file(path, {})
        if not isinstance(payload, dict):
            continue
        rel = path.relative_to(CODE_MAPS_DIR).as_posix()
        row = artifact_rows.get(rel, {})
        meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
        meta["provenance"] = {
            "embedded_at": datetime.now(timezone.utc).isoformat(),
            "artifact_provenance_index": "output/.raw/artifact_provenance_index.json",
            "config_hash": config_hash,
            "artifact_sha256_before_embed": row.get("sha256"),
            "artifact_bytes_before_embed": row.get("bytes"),
        }
        payload["meta"] = meta
        save_json_atomic(path, payload)
        updated.append(rel)
    result = {
        "meta": {
            "kind": "embed_artifact_provenance_result",
            "version": "v1",
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
        "summary": {"updated": len(updated)},
        "updated": updated,
    }
    save_json_atomic(RAW_DIR / "artifact_provenance_embed_result.json", result)
    return result


def main() -> int:
    result = run()
    print(json.dumps(result["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
