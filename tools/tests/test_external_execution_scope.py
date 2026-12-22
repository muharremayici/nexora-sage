import copy
import json
from types import SimpleNamespace

import pytest

from tools.core import external_execution_scope as scope
from tools.core import pipeline_registry as registry


def scope_args(**kw):
    return SimpleNamespace(**{"step": "Atlas", "projects": "MAIN", "from_step": None, "profile": None,
                              "scope": None, "full": False, "force": False, "refresh": False,
                              "ai_context": False, "skip_audit": False, "list_steps": False, **kw})


def scope_request(root="synthetic-root", **kw):
    return scope.build_external_scope_request(run_id="sage-run-synthetic", canonical_root=root,
                                             args=scope_args(**kw))


def scope_catalog():
    return [{"name": "Atlas", "depends_on": []},
            {"name": "Audit", "depends_on": ["Atlas"]}]


def scope_plan(request=None, audit=False):
    return registry.external_explicit_scope_plan(scope_catalog(), "Audit" if audit else "Atlas",
        request or scope_request(), registry.load_pipeline_execution_policy(), system_scope="SAGE_ON_REPOSITORY")


@pytest.mark.parametrize("case", [
    "valid", "order", "run", "root", "projects", "step", "profile", "force", "refresh",
    "preflight", "audit", "missing", "version", "unknown", "nonprimitive", "digest",
    "oversize", "duplicate", "from_step", "list_steps",
])
def test_external_scope_request_contract(case):
    request = scope_request()
    if case == "valid":
        assert scope.decode_request(json.dumps(request)) == request
    elif case == "order":
        assert scope.scope_digest(dict(reversed(list(request.items())))) == scope.scope_digest(request)
    elif case in {"projects", "step", "profile", "force", "refresh", "audit"}:
        key = "skip_audit" if case == "audit" else case
        value = True if key in {"force", "refresh", "skip_audit"} else "different"
        assert scope.scope_digest(scope_request(**{key: value})) != scope.scope_digest(request)
    elif case in {"run", "root", "preflight"}:
        args = dict(run_id=request["run_id"], canonical_root="synthetic-root", args=scope_args(), preflight_required=True)
        args[{"run": "run_id", "root": "canonical_root", "preflight": "preflight_required"}[case]] = False if case == "preflight" else "other"
        assert scope.scope_digest(scope.build_external_scope_request(**args)) != scope.scope_digest(request)
    elif case in {"nonprimitive", "from_step", "list_steps"}:
        kw = {"step": []} if case == "nonprimitive" else {case: "Atlas" if case == "from_step" else True}
        with pytest.raises(ValueError):
            scope_request(**kw)
    else:
        if case == "missing":
            request.pop("run_id")
        elif case == "version":
            request["version"] = "unknown"
        elif case == "unknown":
            request["unknown"] = False
        elif case == "digest":
            request["target_sha256"] = "no-digest"
        raw = json.dumps(request)
        if case == "oversize":
            raw = " " * 4097
        if case == "duplicate":
            raw = raw[:-1] + ', "run_id": "sage-run-synthetic"}'
        with pytest.raises(ValueError):
            scope.decode_request(raw)


@pytest.mark.parametrize("case", [
    "atlas", "other", "audit", "transitive", "writer", "exact", "partial", "unknown",
    "ambiguous", "unavailable", "missing", "cycle", "duplicate", "slug", "empty",
    "ownership", "legacy", "scope_dependency", "callable", "edge",
])
def test_external_scope_canonical_plan(case, monkeypatch):
    from tools.orchestrators.orchestrator import resolve_requested_step
    cat = scope_catalog()
    policy = registry.load_pipeline_execution_policy()
    target = "Atlas"
    if case in {"exact", "partial", "unknown", "ambiguous", "unavailable"}:
        query = {"exact": "aTLAs", "partial": "atla", "unknown": "missing", "ambiguous": "a", "unavailable": "Audit"}[case]
        if case == "unavailable":
            cat = cat[:1]
        if case in {"unknown", "ambiguous", "unavailable"}:
            with pytest.raises(ValueError):
                resolve_requested_step(cat, query)
            return
        assert resolve_requested_step(cat, query) == "Atlas"
    elif case == "legacy":
        assert registry.dependency_closure_for_step([{"name": "A", "depends_on": ["missing"]}], "A") == ["A"]
        return
    elif case in {"other", "writer"}:
        monkeypatch.setitem(registry.ARTIFACT_OWNERSHIP, "Synthetic", {"writes": ["audit_report"] if case == "writer" else ["synthetic"], "reads": []})
        cat.append({"name": "Synthetic", "depends_on": []})
        target = "Synthetic"
    elif case in {"audit", "transitive", "scope_dependency"}:
        target = "Audit"
        if case == "transitive":
            monkeypatch.setitem(registry.ARTIFACT_OWNERSHIP, "Synthetic", {"writes": [], "reads": []})
            cat.append({"name": "Synthetic", "depends_on": ["Audit"]})
            target = "Synthetic"
        if case == "scope_dependency":
            cat[1]["depends_on"] = ["Atlas"]
    elif case == "missing":
        cat[0]["depends_on"] = ["Missing"]
    elif case == "cycle":
        cat[0]["depends_on"] = ["Audit"]
    elif case == "duplicate":
        cat.append(copy.deepcopy(cat[0]))
    elif case == "slug":
        cat.append({"name": "ATLAS", "depends_on": []})
    elif case == "empty":
        cat.append({"name": "", "depends_on": []})
    elif case == "ownership":
        monkeypatch.delitem(registry.ARTIFACT_OWNERSHIP, "Atlas")
    if case in {"missing", "cycle", "duplicate", "slug", "empty", "ownership"}:
        with pytest.raises(ValueError):
            registry.external_explicit_scope_plan(cat, target, scope_request(), policy, system_scope="SAGE_ON_REPOSITORY")
        return
    plan = registry.external_explicit_scope_plan(cat, target, scope_request(), policy, system_scope="SAGE_ON_REPOSITORY")
    assert plan["audit_required"] is (case in {"audit", "transitive", "writer", "scope_dependency"})
    assert scope.validate_plan(plan) == plan
    if case in {"callable", "edge"}:
        cat[0]["func"] = lambda: None
        again = registry.external_explicit_scope_plan(cat, target, scope_request(), policy, system_scope="SAGE_ON_REPOSITORY")
        assert again == plan
        if case == "edge":
            cat[0]["depends_on"] = ["Audit"]
            cat[1]["depends_on"] = []
            assert registry.external_explicit_scope_plan(cat, target, scope_request(), policy, system_scope="SAGE_ON_REPOSITORY") != plan


@pytest.mark.parametrize("field", [
    None, "version", "request_env", "maximum_request_bytes", "route", "audit_artifact",
    "scope_owner", "receipt_owner", "finalizer_owner", "missing_plan",
    "legacy_default_require_audit", "trace_stages", "publication_authority", "trace",
])
def test_external_scope_static_contract(field):
    policy = registry.load_pipeline_execution_policy()
    from tools.core.config import CONFIG_DIR
    from tools.core.json_io import load_json_object_strict
    trace = load_json_object_strict(CONFIG_DIR / "governance_trace_contract.json")
    policy, trace = copy.deepcopy(policy), copy.deepcopy(trace)
    if field == "trace":
        trace["event"]["detail_allowed_keys"]["pipeline_invocation"].append("external_scope_raw_source")
    elif field:
        policy["external_explicit_scope"][field] = "invalid"
    assert bool(registry.external_scope_contract_errors(policy, trace)) is (field is not None)
