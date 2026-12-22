import json
import subprocess
import hashlib
import sqlite3
import os
import asyncio
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
import pytest

from tools.mcp import server
from tools.core import patch_input as acquisition


@pytest.fixture
def byte_patch(tmp_path):
    root = tmp_path / "çalışma e\u0301 😀"
    (root / "src").mkdir(parents=True)
    relative = "src/öğe.ts"
    original = b"export const value = 1;\n"
    (root / relative).write_bytes(original)
    raw_dir = tmp_path / "selected_primary"
    raw_dir.mkdir()
    digest = hashlib.md5(original).hexdigest()
    with sqlite3.connect(raw_dir / "codemaps.db") as conn:
        conn.execute("CREATE TABLE files(file_id INTEGER, project_key TEXT, rel_path TEXT, hash TEXT)")
        conn.execute("CREATE TABLE source_snapshots(file_id INTEGER, project_key TEXT, rel_path TEXT, content TEXT, content_hash TEXT, status TEXT)")
        conn.execute("INSERT INTO files VALUES(1, 'MAIN', ?, ?)", (relative, digest))
        conn.execute("INSERT INTO source_snapshots VALUES(1, 'MAIN', ?, ?, ?, 'ok')", (relative, original.decode(), digest))
    payload = (f"--- a/{relative}\n+++ b/{relative}\n@@ -1 +1 @@\n-export const value = 1;\n+export const value = 2;\n").encode()
    (root / "change.diff").write_bytes(payload)
    envelope = {"version": 1, "mode": "workspace_file", "path": "change.diff", "byte_count": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(), "source_sha256": hashlib.sha256(original).hexdigest(), "analysis_snapshot_id": "snapshot-file-v1"}
    target = {"target_file": relative, "target_ref": f"MAIN::{relative}", "resolved_node": f"MAIN::{relative}",
              "inside_root": True, "exists": True, "indexed": True, "source_snapshot_status": "ok",
              "source_snapshot_hash": digest, "drift_check_status": "match"}
    return root, raw_dir, envelope, target, original


def _prepare(case, *, envelope=None, inline=""):
    root, raw_dir, default, target, _ = case
    return acquisition.prepare_patch_input(default if envelope is None else envelope, inline, root=root,
                                           raw_dir=raw_dir, target=target, snapshot_id="snapshot-file-v1")


def _payload(case, raw):
    root, _, envelope, _, _ = case
    (root / "change.diff").write_bytes(raw)
    envelope.update(byte_count=len(raw), sha256=hashlib.sha256(raw).hexdigest())


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
@pytest.mark.parametrize("final_newline", [True, False])
def test_byte_patch_large_unicode_exact_receipt(byte_patch, newline, final_newline):
    relative = byte_patch[3]["target_file"]
    old = "export const value = 1;"
    value = "İstanbul e\u0301 é 😀 " * 3500
    raw = (f"--- a/{relative}\n+++ b/{relative}\n@@ -1 +1 @@\n-{old}\n+//{value}\n").encode().replace(b"\n", newline)
    if not final_newline:
        raw = raw[:-len(newline)]
    assert len(raw) > 32768 and len(raw.decode()) > 32767
    _payload(byte_patch, raw)
    result = _prepare(byte_patch)
    assert result.text.encode() == raw
    assert result.receipt["sha256"] == hashlib.sha256(raw).hexdigest()
    assert result.receipt["byte_count"] == len(raw)
    assert result.receipt["newlines"]["final_lf"] is final_newline
    assert result.source_snapshot_hash == byte_patch[3]["source_snapshot_hash"]
    assert result.source_sha256 != result.source_snapshot_hash
    acquisition.check_patch_input_continuity(result, root=byte_patch[0], raw_dir=byte_patch[1], snapshot_id=result.analysis_snapshot_id)
    assert (byte_patch[0] / relative).read_bytes() == byte_patch[4]


@pytest.mark.parametrize("key,value", [("version", True), ("version", 2), ("mode", "url"), ("byte_count", True), ("byte_count", 0), ("byte_count", -1), ("byte_count", 1.5), ("byte_count", 2000001), ("sha256", "a" * 63), ("sha256", "A" * 64), ("source_sha256", None), ("analysis_snapshot_id", ""), ("analysis_snapshot_id", "x" * 257), ("extra", "ignored?")])
def test_byte_patch_envelope_refusals(byte_patch, key, value):
    envelope = {**byte_patch[2], key: value}
    with pytest.raises(acquisition.PatchInputError):
        _prepare(byte_patch, envelope=envelope)


@pytest.mark.parametrize("value", [[], "file", {}, None])
def test_byte_patch_wrong_envelope_type_or_missing_fields(byte_patch, value):
    with pytest.raises(acquisition.PatchInputError):
        acquisition.prepare_patch_input(value, "", root=byte_patch[0], raw_dir=byte_patch[1], target=byte_patch[3], snapshot_id=byte_patch[2]["analysis_snapshot_id"])


@pytest.mark.parametrize("inline", ["nonempty", " ", None, 0])
def test_byte_patch_refuses_ambiguous_inline_mode(byte_patch, inline):
    with pytest.raises(acquisition.PatchInputError):
        _prepare(byte_patch, inline=inline)


@pytest.mark.parametrize("path", ["../change.diff", "/change.diff", "C:change.diff", "C:/change.diff", "\\\\host\\share", "a\\b", "file:stream", "a/../change.diff", "./change.diff", "change.diff.", "change.diff ", "CON", "NUL.txt", "?", "a\x00b", "bad\ud800", "a//b", ""])
def test_byte_patch_path_refusals(byte_patch, path):
    with pytest.raises(acquisition.PatchInputError):
        _prepare(byte_patch, envelope={**byte_patch[2], "path": path})


@pytest.mark.parametrize("bad", [b"\xff", b"\xef\xbb\xbfhello", b"a\x00b", b"\xff\xfea\x00"])
def test_byte_patch_encoding_refuses_without_echo(byte_patch, bad):
    _payload(byte_patch, bad)
    with pytest.raises(acquisition.PatchInputError) as exc:
        _prepare(byte_patch)
    assert "hello" not in str(exc.value) and "\\xff" not in str(exc.value)


def test_byte_patch_tampered_count_hash_and_missing_file(byte_patch):
    for changes in ({"sha256": "0" * 64}, {"byte_count": 1}, {"path": "missing.diff"}, {"path": "src"}):
        with pytest.raises(acquisition.PatchInputError):
            _prepare(byte_patch, envelope={**byte_patch[2], **changes})


@pytest.mark.parametrize("change", ["source", "snapshot", "sqlite", "foreign_project", "unindexed", "outside", "source_hash", "invalid_source_utf8", "oversize"])
def test_byte_patch_source_binding_refusals(byte_patch, change):
    root, raw_dir, envelope, target, _ = byte_patch
    if change == "source":
        (root / target["target_file"]).write_bytes(b"changed")
    elif change == "invalid_source_utf8":
        raw = b"\xffsecret"
        (root / target["target_file"]).write_bytes(raw)
        envelope["source_sha256"] = hashlib.sha256(raw).hexdigest()
    elif change == "oversize":
        (root / target["target_file"]).write_bytes(b"x" * 2000001)
    elif change == "snapshot":
        envelope["analysis_snapshot_id"] = "foreign"
    elif change == "sqlite":
        with sqlite3.connect(raw_dir / "codemaps.db") as conn:
            conn.execute("DELETE FROM source_snapshots")
    elif change == "foreign_project":
        target["resolved_node"] = "OTHER::" + target["target_file"]
    elif change == "unindexed":
        target["indexed"] = False
    elif change == "outside":
        target["inside_root"] = False
    elif change == "source_hash":
        envelope["source_sha256"] = "0" * 64
    with pytest.raises(acquisition.PatchInputError) as exc:
        _prepare(byte_patch)
    assert exc.value.stage == "source_binding"
    assert exc.value.receipt["sha256"] == envelope["sha256"]


@pytest.mark.parametrize("form", ["second", "rename", "binary", "headerless", "replacement", "other", "mode", "quoted", "header_only"])
def test_byte_patch_rejects_unsupported_scope(byte_patch, form):
    raw = (byte_patch[0] / "change.diff").read_bytes()
    if form == "second": raw += raw
    elif form == "rename": raw = b"rename from old\nrename to new\n" + raw
    elif form == "binary": raw = b"GIT binary patch\n" + raw
    elif form == "headerless": raw = b"@@ -1 +1 @@\n-old\n+new\n"
    elif form == "replacement": raw = b"export const value = 2;\n"
    elif form == "other": raw = raw.replace("öğe".encode(), b"other")
    elif form == "mode": raw = b"old mode 100644\nnew mode 100755\n" + raw
    elif form == "quoted": raw = raw.replace(b"--- a/", b'--- "a/')
    elif form == "header_only": raw = raw.split(b"@@")[0]
    _payload(byte_patch, raw)
    with pytest.raises(acquisition.PatchInputError, match="unsupported_diff_scope"):
        _prepare(byte_patch)


@pytest.mark.parametrize("kind", ["source", "snapshot", "sqlite"])
def test_byte_patch_final_continuity_refuses(byte_patch, kind):
    prepared = _prepare(byte_patch)
    if kind == "source":
        (byte_patch[0] / prepared.target_file).write_bytes(b"changed")
    if kind == "sqlite":
        with sqlite3.connect(byte_patch[1] / "codemaps.db") as conn:
            conn.execute("UPDATE source_snapshots SET content='changed'")
    with pytest.raises(acquisition.PatchInputError) as exc:
        acquisition.check_patch_input_continuity(prepared, root=byte_patch[0], raw_dir=byte_patch[1], snapshot_id="other" if kind == "snapshot" else prepared.analysis_snapshot_id)
    assert exc.value.stage == "source_continuity"


def _mcp_fixture(case, *, oracle_status="PASS", governance=None):
    stack = ExitStack()
    root, raw_dir, envelope, target, _ = case
    stack.enter_context(patch.object(server, "ANALYZED_REPOSITORY_ROOT", root))
    stack.enter_context(patch.object(server, "_raw_dir_for_target", return_value=raw_dir))
    stack.enter_context(patch.object(server, "_target_path_status", return_value=target))
    stack.enter_context(patch.object(server, "_analysis_snapshot_id", return_value=envelope["analysis_snapshot_id"]))
    stack.enter_context(patch.object(server, "_audit_violation_work_items_from_sqlite", return_value=([], 0, True)))
    stack.enter_context(patch.object(server, "resolve_execution_identity", return_value={"system_scope": "target_repository", "subject_root": str(root)}))
    stack.enter_context(patch.object(server, "_record_mcp_call_result", side_effect=lambda _name, _started, result, **kw: result))
    stack.enter_context(patch("tools.core.seal_impact_guard.mutating_agent_surface_block", return_value={"blocked": False}))
    engine = stack.enter_context(patch("tools.engines.mcp_governance_engine.validate_proposed_patch", return_value=governance or {"status": "PASS", "violations": []}))
    oracle = stack.enter_context(patch.object(server, "_check_exact_patch_applicability", return_value={"status": oracle_status, "mutation_performed": False}))
    return stack, engine, oracle


@pytest.mark.parametrize("oracle_status", ["PASS", "FAIL", "UNKNOWN"])
def test_byte_patch_mcp_preserves_exact_payload_and_no_apply_authority(byte_patch, oracle_status):
    stack, engine, oracle = _mcp_fixture(byte_patch, oracle_status=oracle_status)
    with stack:
        result = json.loads(server.validate_patch(byte_patch[3]["target_ref"], "", format="json", patch_input=byte_patch[2]))
    engine.assert_called_once_with(byte_patch[3]["target_file"], (byte_patch[0] / "change.diff").read_bytes().decode(), workspace_root=byte_patch[0], _existing_source=byte_patch[4].decode())
    assert oracle.call_args.args[0].encode() == (byte_patch[0] / "change.diff").read_bytes()
    assert result["patch_input_receipt"]["source_binding"] == "CURRENT_AT_RETURN_CHECK"
    assert result["patch_applicability"]["status"] == oracle_status
    assert result["safe_to_apply"] is False
    assert result["target_native_policy_validation"]["status"] == "NOT_RUN"
    assert result["status"] != "PASS"


def test_byte_patch_mcp_refusal_does_not_run_validation_or_echo_payload(byte_patch):
    stack, engine, oracle = _mcp_fixture(byte_patch)
    envelope = {**byte_patch[2], "sha256": "0" * 64}
    with stack:
        result = json.loads(server.validate_patch(byte_patch[3]["target_file"], "", format="json", patch_input=envelope))
        brief = server.validate_patch(byte_patch[3]["target_file"], "", patch_input=envelope)
    engine.assert_not_called()
    oracle.assert_not_called()
    assert result["governance_status"] == result["patch_applicability"]["status"] == "NOT_RUN"
    assert "repair_patch_input_before_validation" in brief
    assert "export const" not in json.dumps(result)


def test_byte_patch_mcp_continuity_failure_retains_executed_governance(byte_patch):
    stack, engine, _ = _mcp_fixture(byte_patch)
    def evaluated(*args, **kwargs):
        (byte_patch[0] / byte_patch[3]["target_file"]).write_bytes(b"changed during governance")
        return {"status": "PASS", "violations": []}
    engine.side_effect = evaluated
    with stack:
        result = json.loads(server.validate_patch(byte_patch[3]["target_file"], "", format="json", patch_input=byte_patch[2]))
    assert result["status"] == "INVALID_CONTEXT"
    assert result["governance_status"] == "PASS"
    assert result["patch_input_receipt"]["source_binding"] == "REFUSED_AT_RETURN"
    assert result["safe_to_apply"] is False


def test_byte_patch_real_git_oracle_is_non_mutating(byte_patch):
    prepared = _prepare(byte_patch)
    result = server._check_exact_patch_applicability(prepared.text, byte_patch[0])
    assert result["status"] == "PASS", result
    assert result["mutation_performed"] is False
    assert (byte_patch[0] / prepared.target_file).read_bytes() == byte_patch[4]


def test_byte_patch_mcp_schema_accepts_optional_envelope():
    tools = asyncio.run(server.mcp.list_tools())
    tool = next(t for t in tools if t.name == "validate_patch")
    assert "patch_input" in tool.inputSchema["properties"]
    assert "patch_input" not in tool.inputSchema.get("required", [])
    assert "patch_content" in tool.inputSchema["required"]


@pytest.mark.parametrize("fault", [None, "mtime", "ctime", "inode", "size"])
def test_byte_patch_handle_stability_keeps_same_api_ctime_checks(byte_patch, fault):
    from types import SimpleNamespace
    original = os.fstat
    count = 0
    def observed(fd):
        nonlocal count
        actual = original(fd)
        fields = {name: getattr(actual, name, 0) for name in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink", "st_mode", "st_file_attributes")}
        # A consistent handle-only ctime offset is not a file mutation.
        fields["st_ctime_ns"] += 100
        count += 1
        if count == 2 and fault:
            fields[{"mtime": "st_mtime_ns", "ctime": "st_ctime_ns", "inode": "st_ino", "size": "st_size"}[fault]] += 1
        return SimpleNamespace(**fields)
    with patch.object(acquisition.os, "fstat", side_effect=observed):
        if fault:
            with pytest.raises(acquisition.PatchInputError, match="unstable"):
                _prepare(byte_patch)
        else:
            assert _prepare(byte_patch).receipt["status"] == "RECEIVED"


def test_byte_patch_refuses_hardlinked_payload(byte_patch):
    os.link(byte_patch[0] / "change.diff", byte_patch[0] / "second.diff")
    with pytest.raises(acquisition.PatchInputError, match="not_regular_unlinked"):
        _prepare(byte_patch)


def test_byte_patch_refuses_observed_link_before_read(byte_patch):
    with patch.object(acquisition, "classify_target_path", return_value={"contained": True, "link_path": True}):
        with pytest.raises(acquisition.PatchInputError, match="path_refused"):
            _prepare(byte_patch)


def test_byte_patch_budget_is_policy_owned_and_checked_before_read(byte_patch):
    policy = {**acquisition.patch_input_policy(), "maximum_patch_bytes": 8}
    with patch.object(acquisition, "patch_input_policy", return_value=policy):
        with pytest.raises(acquisition.PatchInputError, match="invalid_byte_count"):
            _prepare(byte_patch)
        with pytest.raises(acquisition.PatchInputError, match="over_budget"):
            _prepare(byte_patch, envelope={**byte_patch[2], "byte_count": 8})


def test_byte_patch_actual_tool_manager_validates_new_optional_input(byte_patch):
    stack, engine, _ = _mcp_fixture(byte_patch)
    with stack:
        result = asyncio.run(server.mcp._tool_manager.call_tool("validate_patch", {
            "target_file": byte_patch[3]["target_file"], "patch_content": "", "format": "json", "patch_input": byte_patch[2],
        }))
    assert engine.call_count == 1
    assert json.loads(result)["patch_input_receipt"]["status"] == "RECEIVED"


@pytest.mark.parametrize("guard", ["seal", "lease", "governance"])
def test_byte_patch_cannot_bypass_existing_authority_or_governance(byte_patch, guard):
    stack, _, _ = _mcp_fixture(byte_patch, governance={"status": "FAIL", "violations": [{"rule": "existing_governance"}]} if guard == "governance" else None)
    if guard == "seal":
        stack.enter_context(patch("tools.core.seal_impact_guard.mutating_agent_surface_block", return_value={"blocked": True, "message": "Retained human seal"}))
    if guard == "lease":
        stack.enter_context(patch("tools.core.target_write_lease.inspect_target_write_lease", return_value={"lease": {}}))
    with stack:
        result = json.loads(server.validate_patch(byte_patch[3]["target_file"], "", format="json", actor_id="foreign" if guard == "lease" else "", patch_input=byte_patch[2]))
    assert result["safe_to_apply"] is False
    assert result["governance_status"] == "FAIL"
    assert result["patch_input_receipt"]["status"] == "RECEIVED"


def test_byte_patch_engine_uses_captured_source_instead_of_live_reopen(byte_patch):
    from tools.engines.mcp_governance_engine import validate_proposed_patch
    root, _, _, target, original = byte_patch
    (root / target["target_file"]).write_bytes(b"changed after capture")
    result = validate_proposed_patch(target["target_file"], original.decode(), workspace_root=root, _existing_source=original.decode())
    assert result["status"] == "NO_OP"
    # This unit proves input selection only; MCP continuity must reject the drift.
    with pytest.raises(ValueError, match="Invalid internal captured source"):
        validate_proposed_patch(target["target_file"], original.decode(), workspace_root=root, _existing_source=1)


def test_byte_patch_powershell_binary_metadata_matches_python(byte_patch):
    import base64
    import shutil
    shell = shutil.which("powershell.exe") or shutil.which("pwsh")
    if shell is None:
        pytest.skip("PowerShell is not installed; no cross-client proof claimed")
    path = str(byte_patch[0] / "change.diff").replace("'", "''")
    script = "$b=[IO.File]::ReadAllBytes('" + path + "'); $s=[Security.Cryptography.SHA256]::Create(); @{byte_count=$b.Length; sha256=([BitConverter]::ToString($s.ComputeHash($b))).Replace('-','').ToLowerInvariant()} | ConvertTo-Json -Compress"
    # EncodedCommand carries only this small control script, never patch text.
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode(script.encode("utf-16-le")).decode("ascii")], capture_output=True, timeout=30)
    assert result.returncode == 0
    metadata = json.loads(result.stdout.decode("utf-8-sig"))
    assert metadata == {k: byte_patch[2][k] for k in ("byte_count", "sha256")}


@pytest.mark.parametrize("key,value", [("version", 2), ("version", True), ("mode", "remote"), ("encoding", "utf-16"), ("digest", "md5"), ("maximum_patch_bytes", 0), ("maximum_source_bytes", 1.5)])
def test_byte_patch_unknown_policy_fails_closed(key, value):
    policy = {**acquisition.patch_input_policy(), key: value}
    with patch.object(acquisition, "load_json_object_strict_cached", return_value={"patch_input": policy}):
        with pytest.raises(acquisition.PatchInputError, match="policy_unavailable"):
            acquisition.patch_input_policy()


def test_byte_patch_guidance_limits_match_central_owner():
    from tools.core.config import CODE_MAPS_DIR
    policy = acquisition.patch_input_policy()
    guide = (CODE_MAPS_DIR / "SKILL.md").read_text(encoding="utf-8")
    assert f"{policy['maximum_patch_bytes']:,} bytes each for patch and source" in guide
    assert policy["maximum_source_bytes"] == policy["maximum_patch_bytes"]
    assert "patch_input" in guide and "safe_to_apply" in guide


def test_byte_patch_real_governance_and_git_in_bounded_mcp_fixture(byte_patch):
    from tools.engines import mcp_governance_engine as engine_module
    real_engine = engine_module.validate_proposed_patch
    real_oracle = server._check_exact_patch_applicability
    stack, _, _ = _mcp_fixture(byte_patch)
    stack.enter_context(patch.object(engine_module, "validate_proposed_patch", wraps=real_engine))
    stack.enter_context(patch.object(engine_module, "RAW_DIR", byte_patch[0] / "engine_temporary"))
    stack.enter_context(patch.object(server, "_check_exact_patch_applicability", wraps=real_oracle))
    with stack:
        result = json.loads(server.validate_patch(byte_patch[3]["target_file"], "", format="json", patch_input=byte_patch[2]))
    assert result["governance_status"] == result["patch_applicability"]["status"] == "PASS", result
    assert result["patch_input_receipt"]["sha256"] == byte_patch[2]["sha256"]
    assert result["status"] == "INCOMPLETE_EVIDENCE" and result["safe_to_apply"] is False
    assert (byte_patch[0] / byte_patch[3]["target_file"]).read_bytes() == byte_patch[4]


def test_patch_applicability_timeout_remains_unknown_and_does_not_prescribe_payload_repair(tmp_path: Path) -> None:
    timed_out = subprocess.CompletedProcess(
        ["git", "apply", "--check"],
        returncode=124,
        stdout="",
        stderr="Timed out after 30.0s",
    )
    with patch.object(server, "run_observed_subprocess", return_value=(timed_out, 30.0)):
        applicability = server._check_exact_patch_applicability(
            "@@ -1,1 +1,1 @@\n-old\n+new\n",
            tmp_path,
        )

    assert applicability["status"] == "UNKNOWN"
    assert applicability["timed_out"] is True
    assert applicability["reason"] == "patch_applicability_oracle_timeout"

    brief = server._render_patch_validation_brief(
        {
            "status": "PASS",
            "violations": [],
            "target_exists": True,
            "target_indexed": True,
            "target_file": "src/example.ts",
            "target_ref": "MAIN::src/example.ts",
            "patch_applicability": applicability,
            "target_native_policy_validation": {"status": "NOT_RUN"},
        },
        "src/example.ts",
    )

    assert 'next_action: "retry_bounded_applicability_or_request_review"' in brief
    assert 'status: "INCOMPLETE_EVIDENCE"' in brief
    assert "repair_exact_patch_payload_before_apply" not in brief
    assert "incomplete evidence" in brief.lower()
    assert "safe_to_apply: false" in brief


def test_patch_validation_never_exposes_overall_pass_when_applicability_is_unknown(tmp_path: Path) -> None:
    with (
        patch.object(
            server,
            "_target_path_status",
            return_value={
                "target_ref": "MAIN::src/example.ts",
                "target_file": "src/example.ts",
                "exists": True,
                "indexed": True,
                "inside_root": True,
            },
        ),
        patch.object(server, "_analysis_snapshot_id", return_value="snapshot-20"),
        patch.object(server, "_operator_privileged_projection_allowed", return_value=False),
        patch.object(
            server,
            "resolve_execution_identity",
            return_value={"system_scope": "target_repository", "subject_root": str(tmp_path)},
        ),
        patch(
            "tools.engines.mcp_governance_engine.validate_proposed_patch",
            return_value={
                "status": "PASS",
                "safe_to_apply": True,
                "violations": [],
                "existing_violation_count": 0,
                "resolved_violation_count": 0,
            },
        ),
        patch(
            "tools.core.seal_impact_guard.mutating_agent_surface_block",
            return_value={"blocked": False},
        ),
        patch.object(
            server,
            "_check_exact_patch_applicability",
            return_value={
                "status": "UNKNOWN",
                "oracle": "git_apply_check",
                "returncode": 124,
                "timed_out": True,
                "mutation_performed": False,
                "reason": "patch_applicability_oracle_timeout",
            },
        ),
    ):
        payload = server.validate_patch(
            "src/example.ts",
            "@@ -1,1 +1,1 @@\n-old\n+new",
            format="json",
        )

    parsed = json.loads(payload)
    assert parsed["status"] == "INCOMPLETE_EVIDENCE"
    assert parsed["overall_status"] == "INCOMPLETE_EVIDENCE"
    assert parsed["governance_status"] == "PASS"
    assert parsed["governance_validation_passed"] is True
    assert parsed["safe_to_apply"] is False
    assert parsed["application_readiness"] == "INCOMPLETE_APPLICABILITY_EVIDENCE"



def _architecture_brief_payload(status="ATLAS_SNAPSHOT_UNAVAILABLE", enabled=False):
    return {
        "status": "PASS", "governance_status": "PASS",
        "governance_validation_passed": True, "safe_to_apply": False,
        "analysis_root": "synthetic-root", "target_project": "MAIN",
        "target_file": "src/example.ts", "target_ref": "MAIN::src/example.ts",
        "target_exists": True, "target_indexed": True, "violations": [],
        "patch_applicability": {"status": "PASS", "mutation_performed": False},
        "target_native_policy_validation": {"status": "NOT_RUN"},
        "architecture_policy_application": {
            "effective_policy_status": status,
            "architecture_sensitive_rules_enabled": enabled,
        },
    }


def _architecture_brief(payload):
    return server._render_patch_validation_brief(payload, "src/example.ts")


def test_architecture_brief_exposes_missing_atlas_reason_and_disabled_policy():
    text = _architecture_brief(_architecture_brief_payload())
    assert 'effective_policy_status: "ATLAS_SNAPSHOT_UNAVAILABLE"' in text
    assert "architecture_sensitive_rules_enabled: false" in text
    assert 'status: "INCOMPLETE_EVIDENCE"' in text
    assert "safe_to_apply: false" in text


def test_architecture_brief_active_is_availability_not_full_execution():
    text = _architecture_brief(_architecture_brief_payload("ACTIVE", True))
    assert 'effective_policy_status: "ACTIVE"' in text
    assert "architecture_sensitive_rules_enabled: true" in text
    assert 'status: "NOT_RUN"' in text and "safe_to_apply: false" in text
    assert "evaluated_rule_count" not in text and "all_rules_passed" not in text


def test_architecture_brief_preserves_stale_snapshot_reason():
    text = _architecture_brief(_architecture_brief_payload("STALE_SNAPSHOT", False))
    assert 'effective_policy_status: "STALE_SNAPSHOT"' in text
    assert "ATLAS_SNAPSHOT_UNAVAILABLE" not in text


def test_architecture_brief_preserves_other_unavailable_reasons():
    for reason in ("UNAVAILABLE", "PROJECT_UNAVAILABLE"):
        text = _architecture_brief(_architecture_brief_payload(reason, False))
        assert f'effective_policy_status: "{reason}"' in text
        assert "architecture_sensitive_rules_enabled: false" in text


def test_architecture_brief_missing_metadata_is_unknown_not_disabled():
    payload = _architecture_brief_payload()
    payload.pop("architecture_policy_application")
    text = _architecture_brief(payload)
    assert 'effective_policy_status: "not_available"' in text
    assert 'architecture_sensitive_rules_enabled: "not_available"' in text


def test_architecture_brief_nonobject_metadata_is_unavailable():
    for value in (None, [], "ACTIVE", True):
        payload = _architecture_brief_payload()
        payload["architecture_policy_application"] = value
        text = _architecture_brief(payload)
        assert 'effective_policy_status: "not_available"' in text
        assert 'architecture_sensitive_rules_enabled: "not_available"' in text


def test_architecture_brief_bad_status_never_synthesizes_canonical_reason():
    for status in (None, "", "  ", False, {"status": "ACTIVE"}):
        text = _architecture_brief(_architecture_brief_payload(status, False))
        assert 'effective_policy_status: "not_available"' in text
        assert "ATLAS_SNAPSHOT_UNAVAILABLE" not in text


def test_architecture_brief_nonboolean_flag_never_uses_truthiness():
    for enabled in (None, "false", 0, 1, [], {}):
        text = _architecture_brief(_architecture_brief_payload("ACTIVE", enabled))
        assert 'architecture_sensitive_rules_enabled: "not_available"' in text
        assert "architecture_sensitive_rules_enabled: true" not in text


def test_architecture_brief_keeps_subset_native_and_apply_authority_separate():
    text = _architecture_brief(_architecture_brief_payload("ACTIVE", True))
    assert 'governance_status: "PASS"' in text
    assert "governance_validation_passed: true" in text
    assert 'status: "INCOMPLETE_EVIDENCE"' in text
    assert 'status: "NOT_RUN"' in text
    assert "safe_to_apply: false" in text


def test_architecture_brief_active_policy_cannot_soften_governance_failure():
    payload = _architecture_brief_payload("ACTIVE", True)
    payload.update(status="FAIL", governance_status="FAIL", governance_validation_passed=False,
                   violations=[{"rule": "synthetic_rule", "detail": "retained failure"}])
    text = _architecture_brief(payload)
    assert 'status: "FAIL"' in text and 'governance_status: "FAIL"' in text
    assert "safe_to_apply: false" in text and "retained failure" in text


def test_architecture_brief_budget_withholds_whole_optional_block():
    text = _architecture_brief(_architecture_brief_payload("PRIVATE_STATUS" * 10000, False))
    assert 'architecture_policy_application: "omitted_context_budget; request format=machine"' in text
    assert "effective_policy_status:" not in text
    assert "architecture_sensitive_rules_enabled:" not in text
    assert "PRIVATE_STATUS" not in text
    assert "safe_to_apply: false" in text
    assert server.context_budget_profile(
        text, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"
    oversized = _architecture_brief_payload()
    oversized["target_file"] = "legacy-name" * 10000
    legacy = _architecture_brief(oversized)
    assert "safe_to_apply: false" in legacy
    assert 'status: "over_budget"' in legacy
    assert "architecture_policy_application:" not in legacy


def test_architecture_brief_legacy_payload_keeps_guidance_without_invented_counts():
    payload = _architecture_brief_payload()
    payload.pop("architecture_policy_application")
    text = _architecture_brief(payload)
    assert 'next_action: "run_target_native_policy_and_validation_oracles_before_apply"' in text
    assert "Do not infer apply authority from governance PASS" in text
    assert "evaluated_rule_count" not in text and "omitted_rule_count" not in text


def test_architecture_brief_does_not_change_machine_metadata(byte_patch):
    import copy
    metadata = {
        "authority": "effective_architecture_policy_v1", "project": "MAIN",
        "effective_policy_status": "ATLAS_SNAPSHOT_UNAVAILABLE",
        "architecture_sensitive_rules_enabled": False,
        "expected_snapshot_id": None, "observed_snapshot_id": "older-snapshot",
    }
    governance = {"status": "PASS", "violations": [], "architecture_policy_application": metadata}
    stack, _, _ = _mcp_fixture(byte_patch, governance=governance)
    with stack:
        payload = json.loads(server.validate_patch(
            byte_patch[3]["target_ref"], "", format="machine", patch_input=byte_patch[2]))
    assert payload["architecture_policy_application"] == metadata
    before = copy.deepcopy(payload)
    text = server._render_patch_validation_brief(payload, byte_patch[3]["target_file"])
    assert 'effective_policy_status: "ATLAS_SNAPSHOT_UNAVAILABLE"' in text
    assert payload == before
    assert payload["safe_to_apply"] is False
    assert payload["target_native_policy_validation"]["status"] == "NOT_RUN"


def test_architecture_brief_consumes_held_metadata_without_io(monkeypatch):
    import builtins
    import copy
    from tools.core import architecture_blueprints
    payload = _architecture_brief_payload()
    before = copy.deepcopy(payload)
    action = server._patch_validation_next_action_contract(
        "run_target_native_policy_and_validation_oracles_before_apply")
    monkeypatch.setattr(server, "_patch_validation_next_action_contract", lambda _action: action)
    def forbidden(*args, **kwargs):
        raise AssertionError("Optional metadata display crossed an IO/producer boundary")
    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(architecture_blueprints, "load_effective_architecture_policy_context", forbidden)
    text = _architecture_brief(payload)
    assert 'effective_policy_status: "ATLAS_SNAPSHOT_UNAVAILABLE"' in text
    assert payload == before



def _parser_brief_payload():
    payload = _architecture_brief_payload()
    payload["parser_observation_scope"] = {
        "version": "v1-held-governance-parser-observations",
        "identity_binding": "same_invocation_returned_metadata_only",
        "proposed": {"status": "reported", "reported_parser_status": "observed",
                     "reported_parser_kind": "typescript_compiler_api",
                     "reported_semantic_depth": "ast_normalized",
                     "reported_diagnostic_count": 0, "returned_symbol_records": 0},
        "existing": {"status": "unknown", "reported_parser_status": None,
                     "reported_parser_kind": None, "reported_semantic_depth": None,
                     "reported_diagnostic_count": None, "returned_symbol_records": 0},
        "complete_input_coverage": False, "complete_rule_coverage": False,
        "native_enforcement_verified": False,
    }
    return payload


def _brief_parser_lane(text, name):
    return json.loads(next(line.split(": ", 1)[1] for line in text.splitlines()
                           if line.startswith("  " + name + ": ")))


def test_parser_brief_observed_empty_differs_from_unknown_empty():
    payload = _parser_brief_payload()
    text = _architecture_brief(payload)
    for name in ("proposed", "existing"):
        assert _brief_parser_lane(text, name) == payload["parser_observation_scope"][name]
    assert _brief_parser_lane(text, "proposed")["status"] == "reported"
    assert _brief_parser_lane(text, "existing")["status"] == "unknown"
    assert "not complete rule coverage or apply authority" in text


def test_parser_brief_keeps_degraded_unavailable_labels():
    for status, depth in (("degraded", "partial_ast"), ("unavailable", "unavailable")):
        payload = _parser_brief_payload()
        payload["parser_observation_scope"]["proposed"].update(
            reported_parser_status=status, reported_semantic_depth=depth,
            reported_diagnostic_count=3)
        text = _architecture_brief(payload)
        assert _brief_parser_lane(text, "proposed") == payload["parser_observation_scope"]["proposed"]
        assert 'status: "INCOMPLETE_EVIDENCE"' in text and "safe_to_apply: false" in text


def test_parser_brief_missing_or_nonobject_scope_is_unavailable():
    for value in (None, [], "observed", True, {}):
        payload = _parser_brief_payload()
        payload["parser_observation_scope"] = value
        assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)
    payload.pop("parser_observation_scope")
    assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)


def test_parser_brief_rejects_other_version_or_binding():
    for key in ("version", "identity_binding"):
        for value in (None, "other", 0):
            payload = _parser_brief_payload()
            payload["parser_observation_scope"][key] = value
            text = _architecture_brief(payload)
            assert 'parser_observation_scope: "not_available;' in text
            assert "  proposed: " not in text and "  existing: " not in text


def test_parser_brief_unknown_counts_keep_null_zero_and_positive():
    for count in (None, 0, 7):
        payload = _parser_brief_payload()
        payload["parser_observation_scope"]["existing"]["returned_symbol_records"] = count
        lane = _brief_parser_lane(_architecture_brief(payload), "existing")
        assert lane["returned_symbol_records"] == count and type(lane["returned_symbol_records"]) is type(count)
        assert lane["status"] == "unknown" and lane["reported_diagnostic_count"] is None
        assert lane["reported_parser_status"] is None


def test_parser_brief_malformed_lane_never_leaves_half_bundle():
    for name in ("proposed", "existing"):
        for key in _parser_brief_payload()["parser_observation_scope"][name]:
            payload = _parser_brief_payload()
            payload["parser_observation_scope"][name].pop(key)
            text = _architecture_brief(payload)
            assert 'parser_observation_scope: "not_available;' in text
            assert "  proposed: " not in text and "  existing: " not in text
        for malformed in (None, [], {"status": "unknown"}):
            payload = _parser_brief_payload()
            payload["parser_observation_scope"][name] = malformed
            assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)
    payload = _parser_brief_payload()
    payload["parser_observation_scope"]["existing"]["reported_parser_status"] = "observed"
    assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)


def test_parser_brief_rejects_invalid_counts_and_reported_scalars():
    for key in ("reported_diagnostic_count", "returned_symbol_records"):
        for value in (True, False, -1, 0.5, "0", None):
            payload = _parser_brief_payload()
            payload["parser_observation_scope"]["proposed"][key] = value
            assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)
    for key in ("reported_parser_status", "reported_parser_kind", "reported_semantic_depth", "status"):
        for value in ("", " ", None, 0, {}):
            payload = _parser_brief_payload()
            payload["parser_observation_scope"]["proposed"][key] = value
            assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)
    for value in (True, -1, 0.5, "0"):
        payload = _parser_brief_payload()
        payload["parser_observation_scope"]["existing"]["returned_symbol_records"] = value
        assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)


def test_parser_brief_does_not_traverse_unselected_payload():
    class Unselected:
        def __str__(self):
            raise AssertionError("Unselected source/symbol payload was traversed")
    payload = _parser_brief_payload()
    scope = payload["parser_observation_scope"]
    scope["unselected_source"] = Unselected()
    scope["proposed"]["symbols"] = Unselected()
    text = _architecture_brief(payload)
    assert _brief_parser_lane(text, "proposed")["status"] == "reported"
    assert "unselected_source" not in text and "symbols" not in text


def test_parser_brief_requires_actual_false_proof_flags():
    for key in ("complete_input_coverage", "complete_rule_coverage", "native_enforcement_verified"):
        for value in (True, None, 0, "false"):
            payload = _parser_brief_payload()
            payload["parser_observation_scope"][key] = value
            assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)
        payload = _parser_brief_payload()
        payload["parser_observation_scope"].pop(key)
        assert 'parser_observation_scope: "not_available;' in _architecture_brief(payload)


def test_parser_brief_cannot_upgrade_governance_native_or_apply():
    for status in ("PASS", "FAIL"):
        for valid in (True, False):
            payload = _parser_brief_payload()
            payload.update(status=status, governance_status=status, governance_validation_passed=status == "PASS")
            if not valid:
                payload["parser_observation_scope"] = None
            text = _architecture_brief(payload)
            expected = "INCOMPLETE_EVIDENCE" if status == "PASS" else "FAIL"
            assert 'status: "' + expected + '"' in text
            assert 'governance_status: "' + status + '"' in text
            assert 'status: "NOT_RUN"' in text and "safe_to_apply: false" in text


def test_parser_brief_budget_retains_architecture_and_whole_lane_notice():
    payload = _parser_brief_payload()
    payload["parser_observation_scope"]["proposed"]["reported_parser_status"] = "PRIVATE_STATUS" * 10000
    text = _architecture_brief(payload)
    assert 'effective_policy_status: "ATLAS_SNAPSHOT_UNAVAILABLE"' in text
    assert 'parser_observation_scope: "omitted_context_budget;' in text
    assert "select format=machine on original request; no automatic repeat" in text
    assert "  proposed: " not in text and "  existing: " not in text
    assert "PRIVATE_STATUS" not in text and "safe_to_apply: false" in text
    assert server.context_budget_profile(text, budget_tokens=server.DEFAULT_AGENT_PACKET_BUDGET_TOKENS)["status"] == "pass"


def test_parser_brief_oversized_legacy_preserves_safety_and_warning():
    payload = _parser_brief_payload()
    payload["target_file"] = "legacy-name" * 10000
    text = _architecture_brief(payload)
    assert "safe_to_apply: false" in text and 'status: "NOT_RUN"' in text
    assert 'status: "over_budget"' in text
    assert "parser_observation_scope:" not in text and "architecture_policy_application:" not in text


def test_parser_brief_is_held_metadata_only_and_does_not_mutate(monkeypatch):
    import builtins
    import copy
    from tools.core import architecture_blueprints
    from tools.engines import mcp_governance_engine as engine
    payload = _parser_brief_payload()
    before = copy.deepcopy(payload)
    action = server._patch_validation_next_action_contract(
        "run_target_native_policy_and_validation_oracles_before_apply")
    monkeypatch.setattr(server, "_patch_validation_next_action_contract", lambda _action: action)
    def forbidden(*args, **kwargs):
        raise AssertionError("Held parser display invoked IO or an evidence producer")
    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(architecture_blueprints, "load_effective_architecture_policy_context", forbidden)
    monkeypatch.setattr(engine, "_parser_observation", forbidden)
    monkeypatch.setattr(engine, "validate_proposed_patch", forbidden)
    monkeypatch.setattr(engine, "run_ast_sequencer", forbidden)
    assert _brief_parser_lane(_architecture_brief(payload), "proposed")["status"] == "reported"
    assert payload == before


def test_parser_brief_machine_path_preserves_original_scope(byte_patch):
    import copy
    scope = _parser_brief_payload()["parser_observation_scope"]
    governance = {"status": "PASS", "violations": [], "parser_observation_scope": scope}
    stack, engine, oracle = _mcp_fixture(byte_patch, governance=governance)
    with stack:
        payload = json.loads(server.validate_patch(
            byte_patch[3]["target_ref"], "", format="machine", patch_input=byte_patch[2]))
        before = copy.deepcopy(payload)
        text = server._render_patch_validation_brief(payload, byte_patch[3]["target_file"])
    assert payload == before and payload["parser_observation_scope"] == scope
    assert _brief_parser_lane(text, "proposed") == scope["proposed"]
    assert _brief_parser_lane(text, "existing") == scope["existing"]
    assert engine.call_count == 1 and oracle.call_count == 1
    assert payload["safe_to_apply"] is False
