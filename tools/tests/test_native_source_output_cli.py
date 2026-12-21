"""Synthetic native CLI admission, retention, output and authority boundaries."""
import copy
from dataclasses import replace
import json
import subprocess
from types import SimpleNamespace

import pytest

from tools import ingest_native_run_logs as cli
from tools.core import native_run_log_ingestion as owner
from tools.core.config import save_json_atomic
from tools.tests.test_native_run_log_ingestion import _fixture, _native_atlas
from tools.tests.test_native_source_output_correspondence import assert_boundary


@pytest.fixture
def case(tmp_path, monkeypatch):
    target, bundle, manifest = _fixture(tmp_path)
    (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    output = tmp_path / "receipt.json"
    payloads, reads = [], []
    original_ingest, original_read = cli.ingest_native_run_logs, owner._read
    def ingest(**kwargs):
        payload = original_ingest(**kwargs)
        payloads.append(payload)
        return payload
    def read(path, *args):
        reads.append(path)
        return original_read(path, *args)
    def forbidden(*args, **kwargs):
        raise AssertionError("Native log ingestion must not execute a target")
    monkeypatch.setattr(cli, "ingest_native_run_logs", ingest)
    monkeypatch.setattr(owner, "_read", read)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    return SimpleNamespace(
        target=target, bundle=bundle, manifest=manifest, output=output,
        payloads=payloads, reads=reads,
        args=["--target-root", str(target), "--bundle-root", str(bundle),
              "--manifest", "manifest.json", "--output", str(output)])


def arguments(case, index="0", path="dist/output.js", digest="d" * 64):
    return case.args + ["--format", "correspondence", "--source-input-index", index,
                        "--declared-output-path", path, "--declared-output-sha256", digest]


def emitted(case, capsys, args=None):
    assert cli.main(arguments(case) if args is None else args) == 0
    captured = capsys.readouterr()
    value = json.loads(captured.out)
    assert captured.out.count("\n") == 1
    assert_boundary(value)
    assert json.loads(case.output.read_text(encoding="utf-8")) == case.payloads[-1]
    return value, captured


def early_refusal(case, capsys, args, secret=None):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err
    if secret:
        assert secret not in captured.err
    assert case.payloads == [] and case.reads == []
    assert not case.output.exists()


def test_match_uses_same_held_receipt_and_never_opens_output(case, monkeypatch, capsys):
    original = cli.observe_supplied_source_output_correspondence
    observed = []
    def observe(payload, claim, **kwargs):
        assert payload is case.payloads[0]
        observed.append(claim)
        return original(payload, claim, **kwargs)
    monkeypatch.setattr(cli, "observe_supplied_source_output_correspondence", observe)
    value, _ = emitted(case, capsys)
    assert len(case.payloads) == len(observed) == 1
    assert observed[0]["target_root_sha256"] == value["target_root_sha256"]
    assert case.reads.count(case.target / "源.ts") == 1
    assert case.reads.count(case.bundle / "out.log") == 1
    assert case.reads.count(case.bundle / "err.log") == 1
    assert all(path.name != "output.js" for path in case.reads)
    assert not (case.target / "dist" / "output.js").exists()


def test_mismatching_source_remains_mismatched(case, capsys):
    (case.target / "源.ts").write_bytes(b"changed")
    value, _ = emitted(case, capsys)
    assert value["source"]["status"] == "MISMATCH"
    assert value["source"]["current_sha256"] != value["source"]["declared_sha256"]


def test_unavailable_source_stays_null(case, capsys):
    (case.target / "源.ts").unlink()
    value, _ = emitted(case, capsys)
    assert value["source"]["status"] == "UNAVAILABLE"
    assert value["source"]["current_sha256"] is None


def test_unicode_identifiers_are_one_document_not_origin(case, capsys):
    value, text = emitted(case, capsys, arguments(case, path="出力/結果.js"))
    assert value["source"]["path"] == "源.ts"
    assert value["output"]["path"] == "出力/結果.js"
    assert "出力" in text.out


def test_missing_index_refuses_before_io(case, capsys):
    args = arguments(case)
    i = args.index("--source-input-index")
    early_refusal(case, capsys, args[:i] + args[i+2:])


def test_missing_output_path_refuses_before_io(case, capsys):
    args = arguments(case)
    i = args.index("--declared-output-path")
    early_refusal(case, capsys, args[:i] + args[i+2:])


def test_missing_output_digest_refuses_before_io(case, capsys):
    args = arguments(case)
    early_refusal(case, capsys, args[:-2])


def test_summary_refuses_declaration_flags(case, capsys):
    args = arguments(case)
    args[args.index("correspondence")] = "summary"
    early_refusal(case, capsys, args)


def test_brief_refuses_declaration_flags(case, capsys):
    args = arguments(case)
    args[args.index("correspondence")] = "brief"
    early_refusal(case, capsys, args)


def test_noninteger_index_refuses_without_echo(case, capsys):
    early_refusal(case, capsys, arguments(case, index="PRIVATE_INDEX"), "PRIVATE_INDEX")


def test_negative_index_refuses_before_io(case, capsys):
    early_refusal(case, capsys, arguments(case, index="-1"))


def test_large_index_refuses_before_decimal_conversion(case, capsys):
    early_refusal(case, capsys, arguments(case, index="9" * 10000))


def test_parent_output_path_refuses_without_echo(case, capsys):
    early_refusal(case, capsys, arguments(case, path="../PRIVATE_OUTPUT"), "PRIVATE_OUTPUT")


def test_absolute_output_path_refuses_before_io(case, capsys):
    early_refusal(case, capsys, arguments(case, path="C:/PRIVATE_OUTPUT"), "PRIVATE_OUTPUT")


def test_ads_output_path_refuses_before_io(case, capsys):
    early_refusal(case, capsys, arguments(case, path="out/PRIVATE_OUTPUT:stream"), "PRIVATE_OUTPUT")


def test_control_output_path_refuses_before_io(case, capsys):
    early_refusal(case, capsys, arguments(case, path="out/PRIVATE_OUTPUT\n"), "PRIVATE_OUTPUT")


def test_bad_digest_refuses_without_echo(case, capsys):
    early_refusal(case, capsys, arguments(case, digest="PRIVATE_DIGEST"), "PRIVATE_DIGEST")


def test_absent_selected_row_retains_ingested_receipt(case, capsys):
    assert cli.main(arguments(case, index="1")) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "base receipt retained" in captured.err
    assert case.payloads[0]["summary"]["status"] == "INGESTED"
    assert json.loads(case.output.read_text(encoding="utf-8")) == case.payloads[0]


def test_rejected_native_receipt_is_not_a_declaration(case, capsys):
    case.manifest["stdout"]["sha256"] = "0" * 64
    (case.bundle / "manifest.json").write_text(json.dumps(case.manifest), encoding="utf-8")
    assert cli.main(arguments(case)) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "retained" in captured.err
    assert case.payloads[0]["summary"]["status"] == "REJECTED"
    assert json.loads(case.output.read_text(encoding="utf-8")) == case.payloads[0]


def test_schema_refusal_withholds_promoted_observation(case, monkeypatch, capsys):
    original = cli.observe_supplied_source_output_correspondence
    def observe(*args, **kwargs):
        value = original(*args, **kwargs)
        value["origin_proven"] = True
        return value
    monkeypatch.setattr(cli, "observe_supplied_source_output_correspondence", observe)
    assert cli.main(arguments(case)) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "retained" in captured.err
    assert json.loads(case.output.read_text(encoding="utf-8")) == case.payloads[0]


def test_whole_character_wire_includes_newline(case, monkeypatch, capsys):
    _, captured = emitted(case, capsys)
    policy = owner.source_output_consumer_policy()
    prepared = owner.prepare_source_output_correspondence("0", "dist/output.js", "d" * 64,
                                                         policy=policy.observer)
    exact = replace(policy, character_limit=len(captured.out))
    assert cli._correspondence_wire(case.payloads[0], prepared, exact) == captured.out
    monkeypatch.setattr(cli, "source_output_consumer_policy",
                        lambda: replace(exact, character_limit=exact.character_limit - 1))
    assert cli.main(arguments(case)) == 1
    refused = capsys.readouterr()
    assert refused.out == "" and "retained" in refused.err
    assert json.loads(case.output.read_text(encoding="utf-8")) == case.payloads[-1]


def test_whole_utf8_wire_budget_refuses_without_truncation(case, monkeypatch, capsys):
    _, captured = emitted(case, capsys, arguments(case, path="出力/結果.js"))
    policy = owner.source_output_consumer_policy()
    encoded_length = len(captured.out.encode("utf-8"))
    assert encoded_length > len(captured.out)
    monkeypatch.setattr(cli, "source_output_consumer_policy",
                        lambda: replace(policy, byte_limit=encoded_length - 1))
    assert cli.main(arguments(case, path="出力/結果.js")) == 1
    refused = capsys.readouterr()
    assert refused.out == "" and "retained" in refused.err


def atlas_arguments(case, broken=False):
    raw = case.target.parent / ".raw"
    raw.mkdir()
    atlas, commit = _native_atlas(case.target, case.manifest)
    if broken:
        commit["snapshot_id"] = "0" * 64
    save_json_atomic(raw / "atlas.json", atlas)
    save_json_atomic(raw / "atlas_commit.json", commit)
    return arguments(case) + ["--atlas-raw-dir", str(raw), "--atlas-project", "MAIN"]


def test_requested_lineage_status_does_not_add_stdout_document(case, capsys):
    value, captured = emitted(case, capsys, atlas_arguments(case))
    assert '"lineage_status": "COMPLETE"' in captured.err
    assert "lineage_status" not in captured.out
    assert value["origin_proven"] is False


def test_failed_lineage_cannot_be_overridden_by_valid_declaration(case, capsys):
    assert cli.main(atlas_arguments(case, broken=True)) == 1
    captured = capsys.readouterr()
    assert_boundary(json.loads(captured.out))
    status = json.loads(captured.err)
    assert status["lineage_status"] != "COMPLETE"
    assert status["scope"] == "analysis_time_declared_source_text_only"


def test_invalid_consumer_policy_refuses_only_new_mode_before_io(case, monkeypatch, capsys):
    damaged = copy.deepcopy(owner._contract())
    damaged["source_output_correspondence_consumer"]["scope"] = "trusted_production"
    monkeypatch.setattr(owner, "_contract", lambda: damaged)
    early_refusal(case, capsys, arguments(case))


def test_unexpected_ingestor_exception_is_not_masked(case, monkeypatch, capsys):
    def broken(**kwargs):
        raise RuntimeError("root ingestion failure")
    monkeypatch.setattr(cli, "ingest_native_run_logs", broken)
    with pytest.raises(RuntimeError, match="root ingestion failure"):
        cli.main(arguments(case))
    captured = capsys.readouterr()
    assert "correspondence refused" not in captured.err
    assert not case.output.exists()


def test_diagnostic_summary_does_not_append_second_document(case, capsys):
    # Captured diagnostic normalization is separate from the correspondence view.
    value, _ = emitted(case, capsys, arguments(case) + [
        "--diagnostic-format", "eslint_9_39_1_json_v1"])
    assert "diagnostic_status" not in value
    assert "diagnostic_observations" in case.payloads[0]


def test_old_modes_ignore_invalid_optional_consumer_policy(case, monkeypatch, capsys):
    damaged = copy.deepcopy(owner._contract())
    damaged["source_output_correspondence_consumer"] = None
    monkeypatch.setattr(owner, "_contract", lambda: damaged)
    def forbidden():
        raise AssertionError("Old mode acquired opt-in consumer policy")
    monkeypatch.setattr(cli, "source_output_consumer_policy", forbidden)
    assert cli.main(case.args) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "INGESTED"
    assert cli.main(case.args + ["--format", "brief"]) == 0
    assert "ESLint brief unavailable:" in capsys.readouterr().out
