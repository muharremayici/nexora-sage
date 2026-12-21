"""Physical byte inventory. Authority for logical SQLite payloads stays with their readers."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.core.artifact_registry import artifact_metadata
from tools.core.config import CODE_MAPS_DIR, CONFIG_DIR, RAW_DIR, REPORTS_DIR, SCRIPTS_DIR, save_json_atomic, save_text_atomic
from tools.core.release_proof_steps import load_release_proof_runtime_defaults
from tools.core.unmanaged_atomic_io import native_filesystem_path
from tools.core.workload_profile import load_workload_policy


TRACKED_DIRS = {"raw": RAW_DIR, "reports": REPORTS_DIR, "scripts": SCRIPTS_DIR}
INDEX = "artifact_provenance_index"
SELF_OUTPUT_PATHS = {RAW_DIR / (INDEX + ".json"), REPORTS_DIR / (INDEX + ".md")}
CANDIDATE = "candidate_physical_v1"
FULL = "full_physical_v1"


def _checkpoint(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("artifact_provenance_deadline_exhausted")


def _stamp(info) -> tuple:
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("artifact_provenance_unsupported_file")
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino


def _sha256_file(path: Path, expected=None, deadline=None) -> str:
    native = Path(native_filesystem_path(path))
    before = _stamp(native.lstat())
    if expected is not None and before != expected:
        raise ValueError("artifact_provenance_input_changed")
    digest = hashlib.sha256()
    with native.open("rb") as handle:
        opened = _stamp(os.fstat(handle.fileno()))
        # Windows reports creation and change times differently for a path
        # and a handle. Compare ctime within each view, never across views.
        if opened[:2] != before[:2] or opened[3:] != before[3:]:
            raise ValueError("artifact_provenance_replaced_before_read")
        while True:
            _checkpoint(deadline)
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        if _stamp(os.fstat(handle.fileno())) != opened or _stamp(native.lstat()) != before:
            raise ValueError("artifact_provenance_replaced_during_read")
    return digest.hexdigest()


def _digest(payload) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _policy() -> dict:
    policy = load_workload_policy().get("candidate_provenance")
    fields = {"max_entries", "entries_per_second", "files_per_second", "mib_per_second",
              "base_seconds", "reserve_seconds", "progress_records"}
    if (not isinstance(policy, dict) or set(policy) != fields
            or any(type(v) is not int or v < 1 for v in policy.values())
            or policy["progress_records"] > 32):
        raise ValueError("artifact_provenance_invalid_workload_policy")
    floor = load_release_proof_runtime_defaults()["default_step_timeout_floor_seconds"]
    if type(floor) is not int or floor <= policy["reserve_seconds"]:
        raise ValueError("artifact_provenance_invalid_step_limit")
    return dict(policy, maximum_seconds=floor - policy["reserve_seconds"])


def _classify_report(relative: Path, registered: set[Path]) -> str:
    # Preserve the report surfaces used by freshness, brief and the registry.
    if relative in registered or relative.suffix.lower() in {".md", ".txt"}:
        return "indexed"
    if relative.parts[0] == "candidate-preflights":
        return "indexed"
    if relative.parts[0] == "distribution-test-runs":
        return "test_journals"
    return "unclassified"


def _walk(directory: Path, deadline, counter: list, maximum: int | None):
    stack = [directory]
    while stack:
        base = stack.pop()
        native = Path(native_filesystem_path(base))
        try:
            info = native.lstat()
        except FileNotFoundError:
            if base == directory:
                continue
            raise
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("artifact_provenance_invalid_directory")
        with os.scandir(native) as entries:
            for entry in entries:
                _checkpoint(deadline)
                counter[0] += 1
                if maximum and counter[0] > maximum:
                    raise ValueError("artifact_provenance_entry_budget")
                path = base / entry.name
                if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                    raise ValueError("artifact_provenance_link_refused")
                if entry.is_dir(follow_symlinks=False):
                    stack.append(path)
                else:
                    yield path, entry


def _inventory(candidate: bool, policy: dict, deadline=None):
    rows = {}
    registered = set()
    required = set()
    if candidate:
        for record in artifact_metadata().values():
            path = CODE_MAPS_DIR / record["path"]
            if path.is_relative_to(REPORTS_DIR):
                registered.add(path.relative_to(REPORTS_DIR))
            if record["availability"] == "mandatory":
                required.add(path)
    outside = {}
    counters = [0]
    for family, directory in {**TRACKED_DIRS, "config": CONFIG_DIR}.items():
        for path, entry in _walk(directory, deadline, counters, policy.get("max_entries")):
            if path in SELF_OUTPUT_PATHS or (family == "config" and path.suffix.lower() != ".json"):
                continue
            if candidate and family == "reports" and path not in required:
                category = _classify_report(path.relative_to(directory), registered)
                if category != "indexed":
                    info = entry.stat(follow_symlinks=False)
                    _stamp(info)
                    outside.setdefault(category, []).append((path.relative_to(CODE_MAPS_DIR).as_posix(), info.st_size))
                    continue
            # DirEntry can omit the Windows file id. Use the same handle-independent
            # stat as the byte reader, only for selected paths.
            rows[path] = (family, _stamp(Path(entry.path).lstat()))
    if candidate and not any(k == "config" for k, _ in rows.values()):
        raise ValueError("artifact_provenance_missing_configuration")
    missing = sorted(p.relative_to(CODE_MAPS_DIR).as_posix() for p in required - rows.keys())
    excluded = {}
    for kind, members in outside.items():
        members.sort()
        excluded[kind] = {"files": len(members), "bytes": sum(size for _, size in members),
                          "path_size_sha256": _digest(members), "sample": [p for p, _ in members[:3]]}
    total = sum(stamp[0] for _, stamp in rows.values())
    observation = {"scope": CANDIDATE if candidate else FULL, "entries": counters[0],
                   "files_to_hash": len(rows), "bytes_to_hash": total, "outside_content_scope": excluded,
                   "required_physical_absent": missing, "logical_authority": False}
    if candidate:
        seconds = (policy["base_seconds"] + math.ceil(counters[0] / policy["entries_per_second"])
                   + math.ceil(len(rows) / policy["files_per_second"])
                   + math.ceil(total / (policy["mib_per_second"] * 1024 * 1024)))
        observation.update(estimated_seconds=seconds, maximum_seconds=policy["maximum_seconds"],
                           fits=seconds <= policy["maximum_seconds"])
    return rows, observation


def preparation_observation(root: Path, deadline: float) -> dict:
    if root.resolve() != CODE_MAPS_DIR.resolve():
        raise ValueError("artifact_provenance_foreign_installation")
    _, observation = _inventory(True, _policy(), deadline)
    _checkpoint(deadline)
    return observation


def _config_hash() -> str:
    return _digest([{"path": p.relative_to(CODE_MAPS_DIR).as_posix(), "sha256": _sha256_file(p)}
                    for p in sorted(CONFIG_DIR.rglob("*.json"))])


def build_artifact_provenance_index(*, candidate=False, progress=None) -> dict:
    start = time.monotonic()
    policy = _policy() if candidate else {}
    deadline = start + policy["maximum_seconds"] if candidate else None
    primary = {}
    if candidate:
        from tools.core.json_io import raw_artifact_primary_content_fingerprint

        # A physical shadow cannot replace a managed mandatory record.
        # Complete SQLite reads before taking the filesystem snapshot.
        for record in artifact_metadata().values():
            path = CODE_MAPS_DIR / record["path"]
            if record["availability"] == "mandatory" and path.parent == RAW_DIR:
                if (RAW_DIR / "codemaps.db").exists() or not path.is_file():
                    _checkpoint(deadline)
                    identity = raw_artifact_primary_content_fingerprint(path)
                    if not identity:
                        raise ValueError("artifact_provenance_required_input_missing")
                    primary[record["path"]] = identity
    selected, coverage = _inventory(candidate, policy, deadline)
    if candidate:
        if not coverage["fits"]:
            raise ValueError("artifact_provenance_workload_exceeds_budget")
        deadline = start + coverage["estimated_seconds"]
        if set(coverage["required_physical_absent"]) - primary.keys():
            raise ValueError("artifact_provenance_required_input_missing")
    rows = []
    config = []
    processed = 0
    interval = max(1, math.ceil(len(selected) / policy.get("progress_records", 1)))
    for index, path in enumerate(sorted(selected), 1):
        family, stamp = selected[path]
        rel = path.relative_to(CODE_MAPS_DIR).as_posix()
        digest = _sha256_file(path, stamp, deadline)
        if family == "config":
            config.append({"path": rel, "sha256": digest})
        else:
            rows.append({"family": family, "path": rel, "bytes": stamp[0],
                         "modified_at": datetime.fromtimestamp(stamp[1] / 1e9, timezone.utc).isoformat(),
                         "sha256": digest})
        processed += stamp[0]
        if progress and (index % interval == 0 or index == len(selected)):
            progress({"processed": index, "total": len(selected), "bytes": processed})
    after, final = _inventory(candidate, _policy() if candidate else {}, deadline)
    if selected != after or coverage != final or processed != coverage["bytes_to_hash"]:
        raise ValueError("artifact_provenance_inventory_changed")
    _checkpoint(deadline)
    generated_at = datetime.now(timezone.utc).isoformat()
    by_family: dict[str, dict] = {}
    for row in rows:
        family = row["family"]
        stats = by_family.setdefault(family, {"count": 0, "bytes": 0})
        stats["count"] += 1
        stats["bytes"] += int(row["bytes"])
    return {
        "meta": {
            "kind": "artifact_provenance_index",
            "version": "v2",
            "scope": coverage["scope"],
            "mandatory_primary_identities": primary,
            "generated_at": generated_at,
            "generator": "tools.generate_artifact_provenance_index",
            "workspace_root": str(CODE_MAPS_DIR),
            "config_hash": _digest(config),
        },
        "summary": {
            "artifact_count": len(rows),
            "coverage": coverage,
            "families": by_family,
            "self_excluded_artifacts": sorted(path.relative_to(CODE_MAPS_DIR).as_posix() for path in SELF_OUTPUT_PATHS),
            "self_exclusion_reason": "artifact_provenance_index cannot truthfully hash its own final output without recursive self-reference",
        },
        "artifacts": rows,
    }


def render_report(index: dict) -> str:
    meta = index.get("meta", {})
    summary = index.get("summary", {})
    lines = [
        "# Artifact Provenance Index",
        "",
        f"- scope: `{meta.get('scope')}` (physical inventory only, no logical freshness or release authority)",
        f"- outside content scope (metadata only): `{summary.get('coverage', {}).get('outside_content_scope')}`",
        f"- mandatory paths without physical files: `{summary.get('coverage', {}).get('required_physical_absent')}`",
        f"- generated_at: `{meta.get('generated_at')}`",
        f"- generator: `{meta.get('generator')}`",
        f"- config_hash: `{meta.get('config_hash')}`",
        f"- artifact_count: `{summary.get('artifact_count')}`",
        f"- self_excluded_artifacts: `{summary.get('self_excluded_artifacts')}`",
        f"- self_exclusion_reason: `{summary.get('self_exclusion_reason')}`",
        "",
        "## Families",
        "",
        "| Family | Count | Bytes |",
        "|---|---:|---:|",
    ]
    for family, stats in sorted((summary.get("families") or {}).items()):
        lines.append(f"| `{family}` | {stats.get('count', 0)} | {stats.get('bytes', 0)} |")
    lines.extend(["", "## Largest Artifacts", "", "| Path | Family | Bytes | SHA256 |", "|---|---|---:|---|"])
    artifacts = sorted(index.get("artifacts", []), key=lambda item: int(item.get("bytes", 0)), reverse=True)
    for row in artifacts[:25]:
        lines.append(
            f"| `{row.get('path')}` | `{row.get('family')}` | {row.get('bytes')} | `{str(row.get('sha256'))[:16]}...` |"
        )
    return "\n".join(lines) + "\n"


def run(*, candidate=False, inspect_only=False) -> bool:
    def emit(row):
        print(json.dumps({"artifact_provenance": row}, sort_keys=True), flush=True)

    index = build_artifact_provenance_index(candidate=candidate, progress=emit if candidate else None)
    if inspect_only:
        emit(dict(index["summary"], config_hash=index["meta"]["config_hash"], content_sha256=_digest(index["artifacts"])))
        return True
    save_text_atomic(REPORTS_DIR / "artifact_provenance_index.md", render_report(index))
    save_json_atomic(RAW_DIR / "artifact_provenance_index.json", index)
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--candidate", action="store_true", help="Index the bounded release input scope")
    parser.add_argument("--inspect-only", action="store_true", help="Hash and verify without replacing either index")
    args = parser.parse_args()
    run(candidate=args.candidate, inspect_only=args.inspect_only)


if __name__ == "__main__":
    main()
