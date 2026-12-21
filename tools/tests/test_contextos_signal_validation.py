from __future__ import annotations

import json

from tools import validate_contextos_signals as validator


def _partial_empty_signal_payload() -> dict:
    evidence = {
        name: {
            "status": "available",
            "source": "sqlite_state_payloads",
            "shape_status": "valid",
            "payload_bytes": 1,
            "updated_at": "2026-08-25T00:00:00+00:00",
        }
        for name in ("circular_deps", "blast_radius", "audit_report")
    }
    evidence["change_scope"] = {
        "status": "unavailable",
        "source": "git_changed_file_probes",
        "shape_status": "not_evaluated",
        "payload_bytes": 0,
        "updated_at": "2026-08-25T00:00:00+00:00",
    }
    return {
        "meta": {
            "kind": "contexts_active_signals",
            "version": "v1",
            "generator": "tools.engines.quant_engine",
            "source_mode": "git_fallback",
            "input_evidence_status": "PARTIAL",
            "current_change_scope": "unknown",
            "current_turn_claim": "not_established",
            "signal_origin": "git_changed_file_probes",
        },
        "summary": {
            "candidate_files": 0,
            "accepted_files": 0,
            "rejected_files": {
                "non_file": 0,
                "unsupported_kind": 0,
                "managed_projection": 0,
                "duplicate": 0,
            },
            "source_files": 0,
            "config_files": 0,
            "input_evidence_status": "PARTIAL",
            "unavailable_inputs": ["change_scope"],
            "deferred_inputs": [],
        },
        "input_evidence": evidence,
        "changed_files_count": 0,
        "active_signals": [],
    }


def test_partial_empty_projection_passes_without_prose_coupling(tmp_path, monkeypatch) -> None:
    raw_dir = tmp_path / "raw"
    reports_dir = tmp_path / "reports"
    raw_dir.mkdir()
    reports_dir.mkdir()
    signals_path = raw_dir / "signals.json"
    signals_path.write_text(json.dumps(_partial_empty_signal_payload()), encoding="utf-8")

    monkeypatch.setattr(validator, "RAW_DIR", raw_dir)
    monkeypatch.setattr(validator, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(validator, "SIGNALS_PATH", signals_path)

    result = validator.run_validation()

    assert result["summary"]["failed_checks"] == 0
    assert next(c for c in result["checks"] if c["name"] == "git_change_scope_contract_coherent")["passed"]
    boundary = next(
        check
        for check in result["checks"]
        if check["name"] == "agent_projection_preserves_current_change_scope_boundary"
    )
    assert boundary["passed"] is True
    markdown = validator.render_active_signals(
        _partial_empty_signal_payload(),
        output_format="markdown",
        include_bodies=False,
        max_files=8,
        max_chars_per_file=0,
        scope="summary",
        resolve_absolute_path=lambda rel_path, project_key: tmp_path / rel_path,
    )
    assert "current-turn scope is unknown" in markdown


def test_scope_projection_comparison_rejects_structured_mismatch() -> None:
    assert validator._projection_preserves_scope_boundary(
        {"current_change_scope": "unknown", "current_turn_claim": "not_established"},
        current_change_scope="unknown",
        current_turn_claim="not_established",
    )
    assert not validator._projection_preserves_scope_boundary(
        {"current_change_scope": "bounded", "current_turn_claim": "supported"},
        current_change_scope="unknown",
        current_turn_claim="not_established",
    )

# Authored observers below create no real Git child. Only the two final native
# fixture cases use Git, with their starts reported to the outer bounded runner.
import pytest
from copy import deepcopy
from types import SimpleNamespace
from pathlib import Path
from tools.core import changed_file_scope as git_scope
from tools.engines import quant_engine as quant
from tools.core.contextos_mcp import render_active_signals
from tools.core.artifact_validator import validate_payload


def _authored_scope(tmp_path, monkeypatch, *, contained=False, texts=None, root_case=None):
    vcs = tmp_path / "repo"
    vcs.mkdir(exist_ok=True)
    subject = vcs / "slice" if contained else vcs
    subject.mkdir(exist_ok=True)
    (subject / "file.ts").write_text("export const value = 1", encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir(exist_ok=True)
    selected = subject if root_case != "missing" else tmp_path / "missing"
    monkeypatch.setattr(git_scope, "ROOT", selected)
    monkeypatch.setattr(git_scope, "quant_git_status_timeout_seconds", lambda: 5)
    prefix = "slice/" if contained else ""
    payloads = [str(vcs) + "\n", prefix + "file.ts\0", "", ""]
    if texts is not None:
        payloads[1:] = texts
    if root_case == "empty": payloads[0] = ""
    if root_case == "relative": payloads[0] = "relative\n"
    if root_case == "multiline": payloads[0] += "second\n"
    if root_case == "disjoint": payloads[0] = str(other) + "\n"
    calls = []
    def observe(argv, **kwargs):
        index = len(calls)
        calls.append((argv, kwargs))
        if root_case == "exception": raise OSError("observer unavailable")
        if root_case == "changed" and index == 1: monkeypatch.setattr(git_scope, "ROOT", other)
        failed = (root_case == "root_failure" and index == 0 or root_case == "path_failure" and index == 1)
        return SimpleNamespace(returncode=128 if failed else 0,
            stdout="" if failed else payloads[index], stderr="unsafe repository" if failed else ""), (15 if root_case == "budget" else .001)
    monkeypatch.setattr(git_scope, "run_observed_subprocess", observe)
    return git_scope.capture_git_change_scope(), subject, vcs, calls


@pytest.mark.parametrize("case", ["same","contained","root_failure","path_failure","empty","relative",
    "multiline","disjoint","missing","budget","exception","changed"])
def test_git_subject_capture_root_and_failure_prefix(tmp_path, monkeypatch, case):
    observation, subject, vcs, calls = _authored_scope(tmp_path, monkeypatch,
        contained=case == "contained", root_case=case)
    evidence = observation.evidence()
    assert len(evidence["probes"]) == 4
    if case in {"same","contained"}:
        assert observation.files == ("file.ts",)
        assert observation.resolve("file.ts", subject) == (subject / "file.ts").resolve()
        assert evidence["status"] == "available"
        assert not git_scope.git_scope_errors(evidence)
        assert evidence["git_scope"]["relation"] == ("contained_subject" if case == "contained" else "same_worktree_root")
        assert len(calls) == 4
        assert all(call[1]["timeout"] == 5 for call in calls)
        assert all(call[0][-2:] == ["--", "slice" if case == "contained" else "."] for call in calls[1:])
    else:
        assert observation.files == ()
        assert evidence["status"] == "unavailable"
        assert evidence["git_scope"]["reported_path_count"] == 0
        assert evidence["git_scope"]["reason"]
        assert observation.resolve("file.ts", subject) is None
        assert any(p["status"] == "not_run_after_failure" for p in evidence["probes"])
        if case in {"root_failure","path_failure"}:
            assert evidence["probes"][0 if case == "root_failure" else 1]["stderr"] == "unsafe repository"
        if case == "budget": assert len(calls) == 1


@pytest.mark.parametrize("case", ["plain","space","quote","arrow","unicode","deleted","duplicate","truncated",
    "absolute","parent","empty_field","unknown_status","newline","lossy","backslash","escape_symlink"])
def test_git_subject_path_protocol_and_confinement(tmp_path, monkeypatch, case):
    values = {"plain":"file.ts","space":"space name.ts","quote":"'quoted'.ts","arrow":"a -> b.ts",
              "unicode":"ğ.ts","deleted":"gone.ts","duplicate":"file.ts"}
    path = values.get(case, "file.ts")
    text = path + "\0"
    if case == "duplicate": text *= 2
    if case == "truncated": text = "file.ts"
    if case == "absolute": text = "/outside.ts\0"
    if case == "parent": text = "../outside.ts\0"
    if case == "empty_field": text = "file.ts\0\0"
    if case == "newline": text = "line\nname.ts\0"
    if case == "lossy": text = "bad\ufffd.ts\0"
    if case == "backslash": text = "sub\\file.ts\0"
    if case == "escape_symlink":
        real = git_scope.is_target_path_contained
        monkeypatch.setattr(git_scope, "is_target_path_contained",
            lambda root,candidate: False if Path(candidate).name == "file.ts" else real(root,candidate))
    texts = [text,"",""] if case != "unknown_status" else ["","","R  file.ts\0"]
    observation, subject, _, _ = _authored_scope(tmp_path, monkeypatch, texts=texts)
    if case in values:
        assert git_scope._git_path_fields(text,False)==[path] * (2 if case=="duplicate" else 1)
        if case in {"arrow","quote"} and observation.evidence()["status"]=="unavailable":
            assert observation.files == ()
            return
        assert observation.files == (path,)
        assert observation.evidence()["git_scope"]["reported_path_count"] == 1
        if case == "deleted":
            monkeypatch.setattr(quant, "ROOT", subject)
            rows, rejected = quant._filter_signal_files(list(observation.files), git_observation=observation)
            assert not rows and rejected["non_file"] == 1
    else:
        assert observation.files == ()
        assert observation.evidence()["status"] == "unavailable"


def _quant_with_capture(monkeypatch, subject, observation, *, mode="git", watch=()):
    monkeypatch.setattr(quant, "ROOT", subject)
    monkeypatch.setattr(quant, "_signal_kind", lambda path:"source")
    inputs = {k: {"status":"available","source":"sqlite_state_payloads","shape_status":"valid",
        "payload_bytes":1,"updated_at":"now"} for k in ["circular_deps","blast_radius","audit_report"]}
    monkeypatch.setattr(quant, "_quant_input_evidence", lambda values:("PASS",[],inputs))
    payloads = {"circular_deps.json":{"nodes":{},"edges":[],"cycles":[]},
                "blast_radius.json":{"blast_radius":[]},"audit_report.json":{"violations":[]}}
    monkeypatch.setattr(quant, "load_json_file", lambda path,default:payloads.get(Path(path).name,default))
    monkeypatch.setattr(quant, "get_changed_files_from_watchdog", lambda:(list(watch),
        git_scope.change_scope_evidence("available" if watch else "unavailable","watchdog_session.json",list(watch))))
    def capture():
        if mode == "watchdog": raise AssertionError("watchdog route must not call Git")
        return observation
    monkeypatch.setattr(quant, "capture_git_change_scope", capture)
    monkeypatch.setattr(quant, "resolve_atlas_data", lambda atlas:({"MAIN":{"files":{}}},"authored"))
    monkeypatch.setattr(quant, "write_current_atlas_lineage", lambda *args,**kwargs:None)
    saved = []
    monkeypatch.setattr(quant, "save_json_atomic", lambda path,value:saved.append(value) if Path(path).name=="signals.json" else None)
    assert quant.run_quant_engine(focus_source=mode)
    assert len(saved) == 1
    return saved[0]


@pytest.mark.parametrize("case", ["native","wire_dict","wrong_root","forged_origin","no_fallback","empty",
    "merged","merged_outside","watchdog","direct"])
def test_git_subject_native_origin_and_consumer_lanes(tmp_path, monkeypatch, case):
    observation, subject, _, _ = _authored_scope(tmp_path, monkeypatch,
        texts=["","",""] if case == "empty" else None)
    monkeypatch.setattr(quant, "ROOT", subject)
    monkeypatch.setattr(quant, "_signal_kind", lambda path:"source")
    if case in {"native","wire_dict","wrong_root","forged_origin","no_fallback"}:
        selected = observation
        if case == "wire_dict": selected = observation.evidence()
        if case == "wrong_root": monkeypatch.setattr(quant,"ROOT",tmp_path/"another")
        if case == "forged_origin":
            selected = git_scope.GitChangeScopeObservation(observation.files, observation._subject,
                observation._resolved, observation.evidence(), object())
        if case == "no_fallback":
            (subject/"file.ts").unlink()
            analyzer=tmp_path/"analyzer";analyzer.mkdir();(analyzer/"file.ts").write_text("other",encoding="utf-8")
            monkeypatch.setattr(quant,"CODE_MAPS_DIR",analyzer)
            monkeypatch.setattr(quant,"MAIN_PROJECT_ROOT",analyzer)
        rows,rejected = quant._filter_signal_files(list(observation.files),git_observation=selected)
        assert bool(rows) == (case == "native")
        if case != "native": assert rejected["non_file"] == 1
    elif case == "direct":
        data=_partial_empty_signal_payload()
        data["meta"].update(version="v2",source_mode="direct_pipeline_scope",current_change_scope="bounded",current_turn_claim="supported")
        data["input_evidence"]["change_scope"]=git_scope.change_scope_evidence("available","direct_pipeline_scope",[])
        assert not validate_payload("signals",data)
        assert not git_scope.signals_git_scope_errors(data)
    else:
        (subject/"watch.ts").write_text("watch",encoding="utf-8")
        watch = ["watch.ts"] if case in {"merged","watchdog"} else []
        if case == "merged_outside":
            outside=tmp_path/"outside.ts";outside.write_text("outside",encoding="utf-8");watch=[str(outside)]
        data=_quant_with_capture(monkeypatch,subject,observation,
            mode="watchdog" if case=="watchdog" else "merged" if case.startswith("merged") else "git",watch=watch)
        if case == "empty":
            assert not data["active_signals"] and (subject/"file.ts").is_file()
            assert data["meta"]["current_change_scope"]=="unknown"
            assert data["input_evidence"]["change_scope"]["git_scope"]["reported_path_count"]==0
        elif case == "merged_outside":
            assert data["meta"]["input_evidence_status"]=="PARTIAL"
            assert all(row["relative_path"]!="outside.ts" for row in data["active_signals"])
        else:
            assert data["meta"]["version"]=="v2"
            assert len(data["active_signals"])==(2 if case=="merged" else 1)
            assert data["meta"]["current_turn_claim"]=="not_established"


def _fresh_scope_signal(observation, *, nonempty=False):
    data=_partial_empty_signal_payload()
    evidence=observation.evidence()
    data["meta"].update(version="v2",source_mode="git_only",
        input_evidence_status="PASS" if evidence["status"]=="available" else "PARTIAL")
    data["input_evidence"]["change_scope"]=evidence
    data["summary"].update(input_evidence_status=data["meta"]["input_evidence_status"],
        unavailable_inputs=[] if evidence["status"]=="available" else ["change_scope"])
    if nonempty:
        data["active_signals"]=[{"node_key":"MAIN::file.ts","relative_path":"file.ts","target_ref":"MAIN::file.ts",
            "signal_kind":"source","impact_score":0,"impact_score_status":"available",
            "direct_dependents_count":0,"transitive_dependents_count":0,"direct_dependents_omitted":0,
            "transitive_dependents_omitted":0,"signal_actionability":{"priority":"review"},
            "active_violations_omitted":0,"circular_cycles_omitted":0,"circular_cycles_status":"available",
            "risk_claim_boundary":"not runtime proof"}]
        data["changed_files_count"]=1
        data["summary"].update(candidate_files=1,accepted_files=1,source_files=1)
    return data


@pytest.mark.parametrize("case", ["legacy_zero_json","legacy_zero_markdown","v2_fail_zero_json","v2_fail_zero_markdown",
    "v2_ok_zero_json","v2_ok_zero_markdown","v2_ok_nonzero_json","v2_ok_nonzero_markdown",
    "missing_descriptor","bad_relation","bad_count","incomplete_probe","v2_fail_nonzero_json","v2_fail_nonzero_markdown"])
def test_git_subject_schema_legacy_and_projection(tmp_path, monkeypatch, case):
    observation,_,_,_=_authored_scope(tmp_path,monkeypatch,root_case="root_failure" if "fail" in case else None)
    data=_partial_empty_signal_payload() if case.startswith("legacy") else _fresh_scope_signal(observation,nonempty="nonzero" in case)
    if "fail_nonzero" in case:
        git_evidence=data["input_evidence"]["change_scope"]
        data["meta"]["source_mode"]="watchdog_git_merged"
        data["input_evidence"]["change_scope"]=git_scope.change_scope_evidence(
            "unavailable","watchdog_and_git_changed_file_evidence",["file.ts"],
            git=git_evidence,watchdog=git_scope.change_scope_evidence("available","watchdog_session.json",["file.ts"]))
    if case=="missing_descriptor":data["input_evidence"]["change_scope"].pop("git_scope")
    if case=="bad_relation":data["input_evidence"]["change_scope"]["git_scope"]["relation"]="contained_subject"
    if case=="bad_count":data["input_evidence"]["change_scope"]["git_scope"]["reported_path_count"]=-1
    if case=="incomplete_probe":data["input_evidence"]["change_scope"]["probes"][-1]["status"]="not_run_after_failure"
    invalid=case in {"missing_descriptor","bad_relation","bad_count","incomplete_probe"}
    if invalid:
        assert git_scope.signals_git_scope_errors(data)
        assert validate_payload("signals",data) or case in {"bad_relation","incomplete_probe"}
    else:
        assert not validate_payload("signals",data)
        assert not git_scope.signals_git_scope_errors(data)
    fmt="markdown" if case.endswith("markdown") else "json"
    wire=render_active_signals(data,output_format=fmt,resolve_absolute_path=lambda p,k:tmp_path/p)
    if fmt=="json":
        result=json.loads(wire);summary=result["change_scope"]
        if invalid:assert summary["binding_status"]=="unavailable"
        elif case.startswith("legacy"):assert summary["binding_status"]=="legacy_unbound"
        else:assert summary["binding_status"]==("unavailable" if "fail" in case else "complete_observation")
        assert result["current_turn_claim"]=="not_established"
    else:
        assert "change_scope:" in wire and "coverage" in wire if not case.startswith("legacy") else "legacy_unbound" in wire
    assert "unsafe repository" not in wire
    from tools.core.agent_packet_budget import context_budget_profile
    assert context_budget_profile(wire,budget_tokens=6000)["status"]=="pass"


@pytest.mark.parametrize("contained",[False,True],ids=["root","subtree"])
def test_git_subject_owned_native_fixture(tmp_path,monkeypatch,capsys,contained):
    from tools.core.subprocess_telemetry import run_observed_subprocess
    repo=tmp_path/"repo [literal]";repo.mkdir()
    subject=repo/"slice [literal]" if contained else repo;subject.mkdir(exist_ok=True)
    hooks=tmp_path/"empty-hooks";hooks.mkdir()
    (repo/".gitignore").write_text("ignored.ts\n",encoding="utf-8")
    (repo/"other.ts").write_text("other",encoding="utf-8")
    (subject/"visible ğ.ts").write_text("visible",encoding="utf-8")
    (subject/"ignored.ts").write_text("ignored",encoding="utf-8")
    starts=[]
    def invoke(argv,**kwargs):
        starts.append(1)
        assert len(starts)<=8
        return run_observed_subprocess(argv,**kwargs)
    try:
        for index,argv in enumerate([
            ["git","init","-q"],
            ["git","config","--local","core.fsmonitor","false"],
            ["git","config","--local","core.hooksPath",str(hooks)]]):
            result,_=invoke(argv,cwd=repo,label="owned_git_scope_fixture_setup",timeout=30)
            assert result.returncode==0,result.stderr
        monkeypatch.setattr(git_scope,"ROOT",subject)
        monkeypatch.setattr(git_scope,"run_observed_subprocess",invoke)
        observation=git_scope.capture_git_change_scope()
        expected={"visible ğ.ts"} if contained else {"visible ğ.ts","other.ts",".gitignore"}
        assert set(observation.files)==expected,observation.evidence()
        assert not git_scope.git_scope_errors(observation.evidence())
        assert observation.evidence()["git_scope"]["relation"]==("contained_subject" if contained else "same_worktree_root")
        assert "ignored.ts" not in observation.files
        assert len(starts)==7
        assert observation.resolve("visible ğ.ts",subject)==(subject/"visible ğ.ts").resolve()
    finally:
        with capsys.disabled():
            print("SAGE_SYNTHETIC_GIT_STARTS="+str(len(starts)),flush=True)
