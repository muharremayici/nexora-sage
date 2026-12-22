from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
from argparse import Namespace
from pathlib import Path

import pytest

from tools import generate_external_target_index
from tools.core.external_target_generation import (
    begin_external_target_generation,
    close_external_target_generation_without_promotion,
    external_target_generation_history,
    finalize_external_target_generation,
    new_external_target_run_id,
    resolve_external_target_artifact_dir,
    resolve_current_external_target_generation,
)


def _valid_attempt(target: Path, run_id: str, *, audit: str = "{}") -> None:
    run_dir = begin_external_target_generation(target, run_id, target / "repo")
    raw = run_dir / ".raw"
    raw.mkdir(parents=True, exist_ok=True)
    (raw / "external_target_preflight.json").write_text(json.dumps({
        "target": {"root": str((target / "repo").resolve()), "output_dir": str(run_dir.resolve())}
    }), encoding="utf-8")
    (raw / "pipeline_run_receipt.json").write_text(json.dumps({"status": "PASS", "run_id": run_id}), encoding="utf-8")
    (raw / "audit_report.json").write_text(audit, encoding="utf-8")
    with sqlite3.connect(raw / "codemaps.db") as conn:
        conn.execute("CREATE TABLE state_payloads (name TEXT, payload_sha TEXT, payload_bytes INTEGER, storage_mode TEXT, generation_id TEXT, part_count INTEGER, updated_at TEXT)")
        conn.execute("INSERT INTO state_payloads VALUES ('atlas', 'atlas-sha', 42, 'inline_json', NULL, 0, 'now')")


@pytest.mark.parametrize("case", [
    "no_audit", "audit", "missing_audit", "outer_waiver", "missing_admission", "missing_request",
    "carrier_kind", "run", "root", "request", "plan", "policy", "shadow_bytes", "manifest_field",
    "pipeline_fail", "pipeline_run", "atlas", "preflight", "skip_preflight", "nonzero",
    "legacy", "refinalize",
])
def test_external_scope_generation_promotion(tmp_path, case):
    from dataclasses import replace
    from tools.core import external_execution_scope as scope
    from tools.tests.test_external_execution_scope import scope_args, scope_plan
    target = tmp_path / "target"
    _valid_attempt(target, "previous")
    finalize_external_target_generation(target, "previous", exit_code=0)
    before = (target / "current.json").read_bytes()
    run_id = "sage-run-synthetic"
    _valid_attempt(target, run_id)
    raw = target / "generations" / run_id / ".raw"
    audit = case in {"audit", "missing_audit", "outer_waiver"}
    request = scope.build_external_scope_request(run_id=run_id, canonical_root=(target / "repo").resolve(),
                                               args=scope_args(), preflight_required=case != "skip_preflight")
    plan = scope_plan(request, audit=audit)
    payload = {"status": "PASS", "run_id": run_id, "external_generation_scope": {"status": "CONFIRMED", **plan}}
    data = json.dumps(payload).encode()
    (raw / "pipeline_run_receipt.json").write_bytes(data)
    admission = scope.admit_scope_for_promotion(request, payload, payload, hashlib.sha256(data).hexdigest())
    if not audit or case in {"missing_audit", "outer_waiver"}:
        (raw / "audit_report.json").unlink()
    if case in {"preflight", "skip_preflight"}:
        (raw / "external_target_preflight.json").unlink()
    if case == "atlas":
        # Remove the required primary, not an open Windows database file.
        from contextlib import closing
        with closing(sqlite3.connect(raw / "codemaps.db")) as conn:
            conn.execute("DELETE FROM state_payloads WHERE name = 'atlas'")
            conn.commit()
    if case == "missing_admission":
        admission = None
    if case == "missing_request":
        request = None
    if case == "carrier_kind":
        admission = {}
    if case == "run":
        admission = replace(admission, run_id="foreign")
    if case == "root":
        admission = replace(admission, target_sha256="b" * 64)
    if case == "request":
        admission = replace(admission, request_sha256="b" * 64)
    if case in {"plan", "policy"}:
        # Tamper a stable native/shadow plan field; admission must refuse before finalization.
        payload["external_generation_scope"][case + "_sha256"] = "b" * 64
        with pytest.raises(ValueError):
            scope.admit_scope_for_promotion(request, payload, payload, hashlib.sha256(data).hexdigest())
        return
    if case == "shadow_bytes":
        (raw / "pipeline_run_receipt.json").write_bytes(data + b"\n")
    if case == "manifest_field":
        mf = raw.parent / "generation.json"
        m = json.loads(mf.read_bytes());m["external_generation_scope"] = payload["external_generation_scope"]
        mf.write_text(json.dumps(m));admission = None
    if case in {"pipeline_fail", "pipeline_run"}:
        payload["status" if case == "pipeline_fail" else "run_id"] = "FAILED" if case == "pipeline_fail" else "foreign"
        changed = json.dumps(payload).encode();(raw / "pipeline_run_receipt.json").write_bytes(changed)
        admission = replace(admission, shadow_sha256=hashlib.sha256(changed).hexdigest())
    options = dict(execution_scope_request=request, execution_scope_admission=admission, require_audit=False)
    if case == "legacy":
        options = {}
    result = finalize_external_target_generation(target, run_id, exit_code=7 if case == "nonzero" else 0, **options)
    expected = "VALIDATED" if case in {"no_audit", "audit", "skip_preflight", "refinalize"} else "FAILED" if case == "nonzero" else "VALIDATION_FAILED"
    assert result["state"] == expected
    if expected != "VALIDATED":
        assert (target / "current.json").read_bytes() == before
    if case == "refinalize":
        with pytest.raises(ValueError):
            finalize_external_target_generation(target, run_id, exit_code=0, **options)


def test_only_exact_validated_generation_becomes_current(tmp_path: Path) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-good")
    result = finalize_external_target_generation(target, "sage-run-good", exit_code=0)
    pointer = json.loads((target / "current.json").read_text(encoding="utf-8"))
    assert result["state"] == "VALIDATED"
    assert pointer["run_id"] == "sage-run-good"
    assert pointer["sqlite"]["atlas_payload_sha256"] == "atlas-sha"
    current, resolved_pointer, reason = resolve_current_external_target_generation(target)
    assert current == target / "generations" / "sage-run-good"
    assert resolved_pointer == pointer
    assert reason == "validated_current"


@pytest.mark.parametrize("command", ["run", "watch"])
@pytest.mark.parametrize("has_current", [False, True])
def test_preflight_timeout_closes_exact_generation(tmp_path, monkeypatch, capsys, command, has_current):
    import codemaps

    monkeypatch.setattr(codemaps, "CODE_MAPS_DIR", tmp_path)
    target_dir = tmp_path / "output" / "external_targets" / "fixture"
    source = target_dir / "repo"
    source.mkdir(parents=True)
    pointer = target_dir / "current.json"
    previous = None
    if has_current:
        _valid_attempt(target_dir, "sage-run-good")
        finalize_external_target_generation(target_dir, "sage-run-good", exit_code=0)
        previous = pointer.read_bytes()

    monkeypatch.setattr(codemaps, "_target_output_slug", lambda path: "fixture")
    env = {"CODEMAPS_TARGET_ROOT": str(source)}
    monkeypatch.setattr(codemaps, "_target_root_env", lambda args: env)
    calls = []

    def timeout(cmd, env=None):
        calls.append(cmd)
        raise subprocess.TimeoutExpired(cmd, 3)

    monkeypatch.setattr(codemaps, "run_command", timeout)
    args = Namespace(target_root=str(source))
    run = codemaps.cmd_run if command == "run" else codemaps.cmd_watch
    assert run(args) == 124
    assert len(calls) == 1 and calls[0][1] == str(codemaps.EXTERNAL_TARGET_PREFLIGHT)
    run_id = env["CODEMAPS_EXTERNAL_RUN_ID"]
    manifest_path = target_dir / "generations" / run_id / "generation.json"
    manifest = json.loads(manifest_path.read_bytes())
    assert manifest["run_id"] == run_id and manifest["state"] == "FAILED"
    assert manifest["non_promotion_reason"] == "external_target_preflight_timeout"
    assert manifest["exit_code"] == 124 and manifest["finished_at"]
    assert str(manifest_path) in capsys.readouterr().err
    assert (pointer.read_bytes() if pointer.exists() else None) == previous


def test_failed_or_corrupt_attempt_cannot_replace_current(tmp_path: Path) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-good")
    finalize_external_target_generation(target, "sage-run-good", exit_code=0)
    begin_external_target_generation(target, "sage-run-failed", target / "repo")
    failed = finalize_external_target_generation(target, "sage-run-failed", exit_code=7)
    _valid_attempt(target, "sage-run-corrupt", audit="{")
    corrupt = finalize_external_target_generation(target, "sage-run-corrupt", exit_code=0)
    pointer = json.loads((target / "current.json").read_text(encoding="utf-8"))
    assert failed["state"] == "FAILED"
    assert corrupt["state"] == "VALIDATION_FAILED"
    assert pointer["run_id"] == "sage-run-good"


def test_missing_atlas_or_mismatched_receipt_cannot_become_current(tmp_path: Path) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-good")
    finalize_external_target_generation(target, "sage-run-good", exit_code=0)

    _valid_attempt(target, "sage-run-wrong-receipt")
    receipt = target / "generations" / "sage-run-wrong-receipt" / ".raw" / "pipeline_run_receipt.json"
    receipt.write_text(json.dumps({"status": "PASS", "run_id": "another-run"}), encoding="utf-8")
    mismatch = finalize_external_target_generation(target, "sage-run-wrong-receipt", exit_code=0)

    _valid_attempt(target, "sage-run-no-atlas")
    database = target / "generations" / "sage-run-no-atlas" / ".raw" / "codemaps.db"
    with sqlite3.connect(database) as conn:
        conn.execute("DELETE FROM state_payloads WHERE name = 'atlas'")
    missing = finalize_external_target_generation(target, "sage-run-no-atlas", exit_code=0)

    assert mismatch["state"] == "VALIDATION_FAILED"
    assert missing["state"] == "VALIDATION_FAILED"
    assert json.loads((target / "current.json").read_text(encoding="utf-8"))["run_id"] == "sage-run-good"


def test_operator_skipped_preflight_is_explicit_but_other_authority_still_validates(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-skip-preflight")
    preflight = target / "generations" / "sage-run-skip-preflight" / ".raw" / "external_target_preflight.json"
    preflight.unlink()

    result = finalize_external_target_generation(
        target,
        "sage-run-skip-preflight",
        exit_code=0,
        require_preflight=False,
    )
    pointer = json.loads((target / "current.json").read_text(encoding="utf-8"))

    assert result["state"] == "VALIDATED"
    assert result["preflight_status"] == "SKIPPED_BY_OPERATOR"
    assert pointer["preflight_status"] == "SKIPPED_BY_OPERATOR"
    assert {item["path"] for item in result["validated_shadows"]} == {
        ".raw/pipeline_run_receipt.json",
        ".raw/audit_report.json",
    }


def test_pointer_or_validated_manifest_tampering_fails_closed(tmp_path: Path) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-good")
    finalize_external_target_generation(target, "sage-run-good", exit_code=0)

    pointer_path = target / "current.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    pointer["generation_path"] = "generations/another-run"
    pointer_path.write_text(json.dumps(pointer), encoding="utf-8")
    current, _, reason = resolve_current_external_target_generation(target)
    assert current is None
    assert reason == "current_generation_path_mismatch"

    finalize_pointer = pointer
    finalize_pointer["generation_path"] = "generations/sage-run-good"
    pointer_path.write_text(json.dumps(finalize_pointer), encoding="utf-8")
    manifest = target / "generations" / "sage-run-good" / "generation.json"
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["validated_at"] = "tampered"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    current, _, reason = resolve_current_external_target_generation(target)
    assert current is None
    assert reason == "current_generation_manifest_identity_mismatch"


def test_pointer_and_manifest_require_exact_artifact_kinds(tmp_path: Path) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-good")
    finalize_external_target_generation(target, "sage-run-good", exit_code=0)

    pointer_path = target / "current.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    pointer["meta"]["kind"] = "unrelated_pointer"
    pointer_path.write_text(json.dumps(pointer), encoding="utf-8")
    current, _, reason = resolve_current_external_target_generation(target)
    assert current is None
    assert reason == "current_pointer_kind_invalid"

    pointer["meta"]["kind"] = "external_target_current_generation"
    manifest_path = target / "generations" / "sage-run-good" / "generation.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["meta"]["kind"] = "unrelated_generation"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    pointer["generation_manifest_sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    pointer_path.write_text(json.dumps(pointer), encoding="utf-8")
    current, _, reason = resolve_current_external_target_generation(target)
    assert current is None
    assert reason == "current_generation_kind_invalid"


def test_existing_generation_identity_cannot_be_reused(tmp_path: Path) -> None:
    target = tmp_path / "target"
    begin_external_target_generation(target, "sage-run-one", target / "repo")

    with pytest.raises(FileExistsError, match="already exists"):
        begin_external_target_generation(target, "sage-run-one", target / "repo")


def test_generated_run_ids_preserve_entropy_with_a_bounded_path_footprint() -> None:
    first = new_external_target_run_id()
    second = new_external_target_run_id("sage-watch")

    assert first.startswith("sage-run-")
    assert second.startswith("sage-watch-")
    assert first != second
    assert len(first) <= 25
    assert len(second) <= 27
    assert all(char in "0123456789abcdef" for char in first.removeprefix("sage-run-"))


def test_artifact_directory_resolution_preserves_legacy_and_fails_closed_on_invalid_current(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    artifact_dir, reason = resolve_external_target_artifact_dir(target)
    assert artifact_dir == target
    assert reason == "legacy_unversioned"

    _valid_attempt(target, "sage-run-good")
    finalize_external_target_generation(target, "sage-run-good", exit_code=0)
    artifact_dir, reason = resolve_external_target_artifact_dir(target)
    assert artifact_dir == target / "generations" / "sage-run-good"
    assert reason == "validated_current"

    (target / "current.json").write_text("{}", encoding="utf-8")
    artifact_dir, reason = resolve_external_target_artifact_dir(target)
    assert artifact_dir == target / "generations" / ".invalid-current"
    assert reason == "current_pointer_kind_invalid"


def test_non_current_writer_closes_without_replacing_validated_pointer(tmp_path: Path) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-good")
    finalize_external_target_generation(target, "sage-run-good", exit_code=0)
    begin_external_target_generation(target, "sage-watch-one", target / "repo")

    closed = close_external_target_generation_without_promotion(
        target,
        "sage-watch-one",
        exit_code=0,
        reason="watch_is_not_current_eligible",
    )

    assert closed["state"] == "COMPLETED_UNPROMOTED"
    assert json.loads((target / "current.json").read_text(encoding="utf-8"))["run_id"] == "sage-run-good"


def test_external_target_index_does_not_read_legacy_shadows_behind_invalid_current(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    targets = tmp_path / "external_targets"
    target = targets / "sample-target"
    raw = target / ".raw"
    raw.mkdir(parents=True)
    (raw / "external_target_preflight.json").write_text(
        json.dumps({"summary": {"status": "STALE_LEGACY"}}),
        encoding="utf-8",
    )
    (target / "current.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(generate_external_target_index, "EXTERNAL_TARGETS_DIR", targets)

    payload = generate_external_target_index.build_index()

    row = payload["targets"][0]
    assert row["current_status"] == "UNVALIDATED_OR_LEGACY"
    assert row["current_reason"] == "current_pointer_kind_invalid"
    assert row["artifact_resolution"] == "current_pointer_kind_invalid"
    assert row["summary"]["preflight"] == {}
    assert payload["summary"]["with_preflight"] == 0


def test_generation_history_separates_attempt_completed_validated_and_current_roles(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-good")
    finalize_external_target_generation(target, "sage-run-good", exit_code=0)
    begin_external_target_generation(target, "sage-run-failed", target / "repo")
    finalize_external_target_generation(target, "sage-run-failed", exit_code=5)
    begin_external_target_generation(target, "sage-watch-done", target / "repo")
    close_external_target_generation_without_promotion(
        target,
        "sage-watch-done",
        exit_code=0,
        reason="watch_not_current_eligible",
    )
    begin_external_target_generation(target, "sage-run-active", target / "repo")

    payload = external_target_generation_history(
        target,
        max_manifest_scan=20,
        max_history_entries=20,
    )

    assert payload["roles"] == {
        "latest_attempt": "sage-run-active",
        "latest_completed": "sage-watch-done",
        "latest_validated": "sage-run-good",
        "validated_current": "sage-run-good",
    }
    by_id = {row["run_id"]: row for row in payload["history"]}
    assert by_id["sage-run-active"]["roles"] == ["latest_attempt"]
    assert "latest_completed" in by_id["sage-watch-done"]["roles"]
    assert set(by_id["sage-run-good"]["roles"]) == {
        "latest_validated",
        "validated_current",
    }
    assert payload["role_completeness"] == "COMPLETE"


def test_generation_history_bounds_scan_and_exposes_invalid_manifest_evidence(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    for index in range(7):
        begin_external_target_generation(
            target,
            f"sage-run-{index}",
            target / "repo",
        )
    corrupt = target / "generations" / "sage-run-6" / "generation.json"
    corrupt.write_text("{", encoding="utf-8")

    payload = external_target_generation_history(
        target,
        max_manifest_scan=5,
        max_history_entries=4,
    )

    assert payload["total_generation_dirs"] == 7
    assert payload["scanned_generation_dirs"] == 5
    assert payload["omitted_from_scan"] == 2
    assert payload["omitted_from_history"] == 1
    assert payload["invalid_manifests"] == 1
    assert payload["role_completeness"] == "BOUNDED_SCAN"
    assert any(row.get("manifest_error") == "JSONDecodeError" for row in payload["history"])


def test_generation_history_keeps_current_inside_manifest_scan_budget(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    _valid_attempt(target, "sage-run-current")
    finalize_external_target_generation(target, "sage-run-current", exit_code=0)
    for index in range(7):
        begin_external_target_generation(
            target,
            f"sage-run-newer-{index}",
            target / "repo",
        )

    payload = external_target_generation_history(
        target,
        max_manifest_scan=5,
        max_history_entries=5,
    )

    assert payload["scanned_generation_dirs"] == 5
    assert payload["omitted_from_scan"] == 3
    assert payload["roles"]["validated_current"] == "sage-run-current"
    assert any(
        row["run_id"] == "sage-run-current"
        and "validated_current" in row["roles"]
        for row in payload["history"]
    )


def test_recorded_diagnostic_cross_process_inspection(tmp_path):
    """The reader starts without producer objects, the SDK or the original source file."""
    import subprocess
    import sys
    from tools.tests.test_external_target_preflight_cli import _build_current_atlas_generation
    from tools.core.artifact_store import get_adaptive_timeout
    from tools.core.typescript_inspection_evidence import (
        FIELD, begin_diagnostic, collect_diagnostic, completed_diagnostic, request_diagnostic,
    )

    key = "src/App.tsx"
    text = '// fixture\r\n"\U0001f600"; const wrong: number = "x";\r\n'
    channel = tmp_path / "private"
    channel.mkdir()
    outputs = tmp_path / "output" / "external_targets"

    def start(generation, target):
        request_diagnostic(channel, generation, target, "WEB::" + key)
        request, writer = begin_diagnostic(channel, generation / ".raw")
        def finish():
            root = target / "packages" / "web"
            (root / "src").mkdir()
            (root / key).write_bytes(text.encode("utf-8"))
            (root / "tsconfig.json").write_text(json.dumps({
                "files": [key], "compilerOptions": {"noLib": True, "types": []}}), encoding="utf-8")
            collect_diagnostic(channel, request, writer, root)
            result = completed_diagnostic(channel, request)
            assert result is not None
            # The parent retains its own channel key. Structurally valid modified coordinates must fail.
            response_file = channel / "result.json"
            envelope = json.loads(response_file.read_bytes())
            envelope["receipt"]["location"]["column_utf16"] += 1
            response_file.write_text(json.dumps(envelope), encoding="utf-8")
            assert completed_diagnostic(channel, request) is None
            from tools.core.typescript_inspection_evidence import diagnostic_for_promotion
            assert diagnostic_for_promotion(envelope["receipt"], request["run"], request["active_sha256"]) is None
            assert diagnostic_for_promotion(result, "foreign-generation", request["active_sha256"]) is None
            assert completed_diagnostic(channel, {**request, "run": "previous-generation"}) is None
            return result
        return {("WEB", key): writer}, finish

    target, _, namespace, generation = _build_current_atlas_generation(
        tmp_path, app_text=text, outputs=outputs, diagnostic=start)
    # A later working tree edit must not move the recorded coordinate.
    (target / "packages" / "web" / key).write_text("export {};\n", encoding="utf-8")
    reader = """
import json, sys
from pathlib import Path
from tools.mcp import server
from tools.core.typescript_inspection_evidence import FIELD
server.BASE_DIR = Path(sys.argv[1])
target = sys.argv[2]
def query(key, fmt='json'):
    return server.inspect_file(key, format=fmt, target_root=target, evidence_focus='typescript_diagnostic')
def no_compiler(*a, **kw):
    raise AssertionError('inspection invoked the compiler')
from tools.engines import react_frontier_intelligence
react_frontier_intelligence._run_ts_collector = no_compiler
if sys.argv[3] == "normal":
    for fmt in ("brief", "json"):
        value = server.inspect_file('WEB::src/App.tsx', format=fmt, target_root=target)
        if fmt == "json":
            assert json.loads(value)[FIELD]["code"] == "TS2322"
        else:
            assert "Recorded TypeScript diagnostic TS2322" in value, value[-1800:]
print(json.dumps([json.loads(query('WEB::src/App.tsx')), query('WEB::src/App.tsx', 'brief'),
                  json.loads(query('ADMIN::src/App.tsx')), json.loads(query('src/App.tsx'))]))
"""
    def inspect(mode="focus"):
        res = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", reader, str(tmp_path), str(target), mode],
                             capture_output=True, timeout=get_adaptive_timeout(120))
        assert res.returncode == 0, res.stderr.decode("utf-8", "replace")[-2400:]
        return json.loads(res.stdout.decode("utf-8").splitlines()[-1])
    details, brief, foreign, ambiguous = inspect("normal")
    observation = details[FIELD]
    assert details["edit_authority"] == "not_granted"
    assert (observation["code"], observation["line"], observation["column_utf16"], observation["start_utf16"]) == (
        "TS2322", 2, 13, 24)
    assert observation["scope"] == "recorded_analysis_text"
    assert "TS2322" in brief and "line 2, column 13" in brief and "analysis snapshot" in brief
    assert foreign[FIELD] == {"status": "UNAVAILABLE", "reason": "diagnostic_selection_mismatch"}
    assert ambiguous[FIELD]["reason"] == "exact_project_file_required"
    manifest_file = generation / "generation.json"
    manifest = json.loads(manifest_file.read_bytes())
    historical = manifest[FIELD]
    historical["location"]["column_utf16"] += 1
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
    assert inspect()[0][FIELD] == {"status": "UNAVAILABLE", "reason": "validated_external_generation_required"}
    # Same selection and text in a new promoted generation. An extra pointer field is not a producer record.
    _build_current_atlas_generation(tmp_path, run_id="sage-run-next", app_text=text, outputs=outputs)
    pointer_file = namespace / "current.json"
    pointer = json.loads(pointer_file.read_bytes())
    pointer[FIELD] = historical
    pointer_file.write_text(json.dumps(pointer), encoding="utf-8")
    assert inspect()[0][FIELD] == {"status": "UNAVAILABLE", "reason": "generation_diagnostic_not_recorded"}


def test_generation_locator_compatibility_exports():
    from tools.core import external_generation_locator as locator, external_target_generation as generations
    for name in ("RUN_ID_RE", "external_target_output_slug", "_run_dir",
                 "_strict_json", "resolve_current_external_target_generation"):
        assert getattr(generations, name) is getattr(locator, name)
