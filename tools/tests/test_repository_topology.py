from __future__ import annotations

import json
import subprocess
import sys
from copy import deepcopy

import pytest

from tools.core.language_registry import load_language_registry
from tools.core.repository_root import resolve_main_project_root
from tools.core.repository_topology import (
    canonical_main_ownership_is_complete,
    scope_authority_id,
    attach_declared_exclusions_to_nearest_owner,
    configured_project_ownership_exclusions,
    classify_project_system_kind,
    is_project_owned_path,
    project_ownership_exclusions,
    prune_owned_walk_dirs,
    resolve_repository_topology,
)


@pytest.mark.parametrize("workspace,extra,expected", [
    ([], [], "src"), (["packages/*"], [], "."),
    ({"packages": ["packages/*"]}, [], "."),
    ({"packages": []}, [], "src"),
    ([], ["turbo.json"], "."), ([], ["nx.json"], "."), ([], ["lerna.json"], "."),
    ([], ["packages"], "src"),
])
def test_shared_main_root_uses_declared_static_facts(tmp_path, workspace, extra, expected):
    (tmp_path / "src").mkdir()
    (tmp_path / "package.json").write_text(json.dumps({"workspaces": workspace}))
    for path in extra:
        if path.endswith(".json"):
            (tmp_path / path).write_text("{}")
        else:
            (tmp_path / path).mkdir()
    result = resolve_main_project_root(tmp_path, load_language_registry())
    assert result["status"] == "resolved"
    assert result["project_relative_path"] == expected
    assert result["source_orientation_hint"] == "src"
    assert result == resolve_main_project_root(tmp_path, load_language_registry())


@pytest.mark.parametrize("workspaces", [None, False, "packages/*", [1], {"packages": "packages/*"}])
def test_main_root_invalid_declarations_stay_unknown(tmp_path, workspaces):
    (tmp_path / "package.json").write_text(json.dumps({"workspaces": workspaces}))
    result = resolve_main_project_root(tmp_path, load_language_registry())
    assert result["status"] == "unresolved"
    assert result["project_relative_path"] is None


@pytest.mark.parametrize("mutation", ["missing", "version", "group", "markers", "unsafe_path"])
def test_main_root_invalid_policy_does_not_invent_local_defaults(tmp_path, mutation):
    registry = deepcopy(load_language_registry())
    policy = registry["repository_main_root_policy"]
    if mutation == "missing":
        registry.pop("repository_main_root_policy")
    elif mutation == "version":
        policy["contract"] = "future"
    elif mutation == "group":
        policy["router_config_marker_group"] = {}
    elif mutation == "markers":
        registry["config_file_markers"] = []
    else:
        policy["source_directories"] = ["../outside"]
    result = resolve_main_project_root(tmp_path, registry)
    assert result["status"] == "unresolved"
    assert result["resolution_basis"] == "main_root_policy_unavailable"


def test_main_root_distinguishes_src_file_and_missing_repo(tmp_path):
    (tmp_path / "src").write_text("not a directory")
    registry = load_language_registry()
    assert resolve_main_project_root(tmp_path, registry)["project_relative_path"] == "."
    assert resolve_main_project_root(tmp_path / "missing", registry)["status"] == "invalid"
    (tmp_path / "package.json").write_text("invalid JSON")
    assert resolve_main_project_root(tmp_path, registry)["status"] == "unresolved"


def test_main_root_policy_change_is_bound_without_breaking_legacy_identity(tmp_path):
    registry = deepcopy(load_language_registry())
    first = resolve_main_project_root(tmp_path, registry)
    registry["repository_main_root_policy"]["source_directories"].append("source")
    second = resolve_main_project_root(tmp_path, registry)
    assert first["project_relative_path"] == second["project_relative_path"] == "."
    topology = {"selected_projects": {"MAIN": "."}, "main_root_decision": first}
    assert scope_authority_id(topology, None) != scope_authority_id({**topology, "main_root_decision": second}, None)


@pytest.mark.parametrize("damage", [None, "legacy", "identity", "exclusions", "foreign_path", "malformed"])
def test_canonical_main_retention_requires_complete_current_ownership(tmp_path, damage):
    (tmp_path / "src").mkdir()
    child = tmp_path / "packages" / "child"
    child.mkdir(parents=True)
    (child / "package.json").write_text("{}")
    topology = resolve_repository_topology(tmp_path, main_project_path=".", requested_mode="single_project",
        config_or_manifest_predicate=lambda name: name == "package.json")
    projects = {"MAIN": "."}
    assert topology["excluded_projects"]
    assert canonical_main_ownership_is_complete(tmp_path, projects, topology)
    if damage == "legacy":
        topology.pop("ontology_contract")
    elif damage == "identity":
        topology["topology_authority_id"] = "stale"
    elif damage == "exclusions":
        topology["project_ownership_exclusions"] = {"MAIN": []}
    elif damage == "foreign_path":
        projects["FOREIGN"] = "not-selected"
    elif damage == "malformed":
        topology["selected_projects"] = []
    assert canonical_main_ownership_is_complete(tmp_path, projects, topology) is (damage is None)

def _system_kind_policy() -> dict:
    return {
        "contract": "technical_system_kind_static_inventory_v1",
        "allowed_kinds": [
            "application", "library", "service", "tool", "configuration",
            "documentation", "asset_bundle", "unknown",
        ],
        "confidence_precedence": ["high", "medium", "low"],
        "kind_precedence": [
            "documentation", "configuration", "asset_bundle", "tool",
            "service", "application", "library",
        ],
        "same_confidence_conflict_policy": "unknown",
        "manifest_dependency_sections": ["dependencies", "devDependencies"],
        "documentation_extensions": [".md", ".mdx"],
        "configuration_extensions": [".json", ".yaml", ".yml"],
        "asset_extensions": [".png", ".svg"],
        "documentation_dependency_markers": ["mintlify"],
        "documentation_script_tokens": ["mintlify"],
        "application_dependency_markers": ["next"],
        "service_dependency_markers": ["fastify"],
        "application_dependency_sections": ["dependencies", "devDependencies"],
        "service_dependency_sections": ["dependencies", "optionalDependencies"],
        "application_script_names": ["dev", "start"],
        "tool_manifest_fields": ["bin"],
        "library_manifest_fields": ["exports", "main", "types"],
        "dominance_threshold": 0.6,
        "minimum_dominant_file_count": 1,
    }


def _kind_inventory(**overrides) -> dict:
    payload = {
        "file_count": 2,
        "inventory_truncated": False,
        "analysis_source_file_count": 0,
        "analysis_config_file_count": 0,
        "extension_counts": {".json": 2},
        "manifest_files": {"javascript_node": ["package.json"]},
    }
    payload.update(overrides)
    return payload


def test_static_system_kind_classifier_preserves_distinct_non_program_projects():
    policy = _system_kind_policy()
    configuration = classify_project_system_kind(
        _kind_inventory(extension_counts={".json": 1, ".yml": 1}, file_count=2),
        {"name": "config-package"},
        policy,
    )
    documentation = classify_project_system_kind(
        _kind_inventory(extension_counts={".mdx": 8, ".json": 1}, file_count=9),
        {"scripts": {"dev": "npx mintlify dev"}},
        policy,
    )
    assets = classify_project_system_kind(
        _kind_inventory(extension_counts={".svg": 4}, file_count=4, manifest_files={}),
        {},
        policy,
    )

    assert configuration["kind"] == "configuration"
    assert documentation["kind"] == "documentation"
    assert assets["kind"] == "asset_bundle"


def test_static_system_kind_classifier_uses_manifest_identity_and_fails_closed():
    policy = _system_kind_policy()
    source = _kind_inventory(
        file_count=4,
        analysis_source_file_count=3,
        extension_counts={".ts": 3, ".json": 1},
    )

    assert classify_project_system_kind(source, {"bin": {"cli": "dist/cli.js"}}, policy)["kind"] == "tool"
    assert classify_project_system_kind(
        source,
        {"dependencies": {"fastify": "1"}},
        policy,
    )["kind"] == "service"
    assert classify_project_system_kind(
        source,
        {"dependencies": {"next": "1"}, "scripts": {"dev": "next dev"}},
        policy,
    )["kind"] == "application"
    assert classify_project_system_kind(
        source,
        {
            "dependencies": {"next": "1"},
            "devDependencies": {"fastify": "1"},
            "scripts": {"dev": "next dev"},
        },
        policy,
    )["kind"] == "application"
    assert classify_project_system_kind(source, {"exports": {".": "./src/index.ts"}}, policy)["kind"] == "library"
    assert classify_project_system_kind(source, {}, policy)["kind"] == "unknown"
    assert classify_project_system_kind(
        {**source, "inventory_truncated": True},
        {"bin": "cli.js"},
        policy,
    )["authority"] == "inventory_truncated"


def test_static_system_kind_classifier_uses_policy_order_and_refuses_equal_confidence_conflicts():
    policy = _system_kind_policy()
    source = _kind_inventory(
        file_count=4,
        analysis_source_file_count=3,
        extension_counts={".ts": 3, ".json": 1},
    )

    application_with_exports = classify_project_system_kind(
        source,
        {
            "dependencies": {"next": "1"},
            "scripts": {"dev": "next dev"},
            "exports": {".": "./src/index.ts"},
        },
        policy,
    )
    assert application_with_exports["kind"] == "application"
    assert application_with_exports["candidate_kinds"] == ["application", "library"]

    ambiguous = classify_project_system_kind(
        source,
        {
            "dependencies": {"next": "1", "fastify": "1"},
            "scripts": {"start": "node server.js"},
        },
        policy,
    )
    assert ambiguous == {
        "kind": "unknown",
        "authority": "ambiguous_static_system_kind_evidence",
        "confidence": "none",
        "evidence": [
            "service_framework_dependency",
            "application_framework_and_runtime_script",
        ],
        "candidate_kinds": ["service", "application"],
    }

    incomplete_policy = {**policy, "kind_precedence": ["application"]}
    assert classify_project_system_kind(source, {}, incomplete_policy)["authority"] == (
        "system_kind_policy_unavailable"
    )


def test_scope_identity_preserves_frozen_canonical_hashes():
    from tools.core.analysis_scope_authority import scope_authority_id as consumer_id
    from tools.core.repository_topology import scope_authority_id

    topology = {"ontology_contract": "fixture", "selected_projects": {"MAIN": "src", "WEB": "web"}}
    expected = {
        None: "sha256:cef557277b831458b01694f0a3f95fba15204ce90bef5e9f96c52cd4a938a0a5",
        "main": "sha256:59fa57fc1476d7b18e58913459a330541b70b3360640c5d8c1b253d22b4ba255",
        "missing": "sha256:b6d6f4f7c8684ffbf6e387cd2b3204de46d5f50612cb2c5d66f15debc6f97275",
    }
    assert consumer_id is scope_authority_id
    for selection, identity in expected.items():
        assert scope_authority_id(topology, selection) == identity
    assert scope_authority_id(topology, "MAIN, main") == expected["main"]
    changed = {**topology, "selected_projects": {"MAIN": "other", "WEB": "web"}}
    assert scope_authority_id(changed, "MAIN") != expected["main"]


def test_topology_import_does_not_initialize_storage_or_config():
    result = subprocess.run(
        [
            sys.executable, "-B", "-c",
            "import sys; import tools.core.repository_topology; "
            "assert not set(sys.modules) & "
            "{'tools.core.config', 'tools.core.json_io', 'tools.core.artifact_store', "
            "'tools.core.analysis_scope_authority'}",
        ],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr


def _role_markers() -> dict:
    return {
        "host_aliases": ["MAIN"],
        "variant_containers": ["variations"],
        "companion_containers": ["packages"],
        "variant_leaf_tokens": ["legacy"],
        "companion_path_tokens": [],
    }


def _is_manifest(name: str) -> bool:
    return name in {"package.json", "pyproject.toml"}


def test_repository_source_does_not_change_canonical_topology(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "packages" / "ui").mkdir(parents=True)
    (tmp_path / "Variations" / "Legacy").mkdir(parents=True)
    (tmp_path / "package.json").write_text(
        json.dumps({"workspaces": ["packages/*"]}),
        encoding="utf-8",
    )
    (tmp_path / "Variations" / "Legacy" / "package.json").write_text(
        "{}",
        encoding="utf-8",
    )

    first = resolve_repository_topology(
        tmp_path,
        main_project_path=".",
        structural_markers={"src", "app"},
        role_markers=_role_markers(),
        config_or_manifest_predicate=_is_manifest,
    )
    second = resolve_repository_topology(
        tmp_path,
        main_project_path=".",
        structural_markers={"src", "app"},
        role_markers=_role_markers(),
        config_or_manifest_predicate=_is_manifest,
    )

    assert first == second
    assert first["discovered_topology"] == "multi_project"
    assert first["selected_projects"] == {
        "MAIN": ".",
        "UI": "packages/ui",
        "LEGACY": "Variations/Legacy",
    }
    assert first["selected_project_roles"] == {
        "MAIN": "host",
        "UI": "companion",
        "LEGACY": "variant",
    }
    assert first["project_candidate_role_authority"]["UI"] == {
        "relationship_role": "companion",
        "authority": "declared_workspace_edge_plus_policy_relation_container",
        "confidence": "medium",
        "relationship_resolved": False,
    }
    assert first["project_candidate_role_authority"]["LEGACY"] == {
        "relationship_role": "variant",
        "authority": "policy_inferred_relation_container",
        "confidence": "medium",
        "relationship_resolved": False,
    }
    assert first["selection_mode"] == "evidence_backed_auto"
    assert first["topology_authority_id"].startswith("sha256:")
    assert len(first["topology_authority_id"]) == len("sha256:") + 64


def test_single_projection_does_not_relabel_discovered_topology(tmp_path):
    (tmp_path / "packages" / "api").mkdir(parents=True)
    (tmp_path / "package.json").write_text(
        json.dumps({"workspaces": ["packages/*"]}),
        encoding="utf-8",
    )

    topology = resolve_repository_topology(
        tmp_path,
        requested_mode="single_project",
        role_markers=_role_markers(),
    )

    assert topology["discovered_topology"] == "multi_project"
    assert topology["analysis_projection"] == "single_project"
    assert topology["selected_projects"] == {"MAIN": "."}
    assert topology["excluded_projects"] == {"API": "packages/api"}
    assert topology["project_ownership_exclusions"] == {
        "MAIN": ["packages/api"],
    }
    assert topology["topology_authority_id"].startswith("sha256:")


def test_project_ownership_excludes_nested_selected_roots_from_parent(tmp_path):
    root = tmp_path.resolve()
    projects = {
        "MAIN": root,
        "WEB": root / "packages" / "web",
        "API": root / "packages" / "api",
        "EXTERNAL": tmp_path.parent / "external",
    }

    exclusions = project_ownership_exclusions(projects)

    assert exclusions["MAIN"] == [
        (root / "packages" / "api").resolve(),
        (root / "packages" / "web").resolve(),
    ]
    assert exclusions["WEB"] == []
    assert exclusions["API"] == []
    assert exclusions["EXTERNAL"] == []


def test_walk_pruning_preserves_container_and_excludes_nested_project(tmp_path):
    packages = tmp_path / "packages"
    web = packages / "web"
    api = packages / "api"
    web.mkdir(parents=True)
    api.mkdir()
    directories = ["web", "api", "node_modules"]

    prune_owned_walk_dirs(
        packages,
        directories,
        skipped_names={"node_modules"},
        excluded_roots={web},
    )

    assert directories == ["api"]


def test_surgical_path_must_remain_inside_its_discovered_project_owner(tmp_path):
    root = tmp_path.resolve()
    child = root / "packages" / "web"
    child.mkdir(parents=True)

    assert is_project_owned_path(
        root,
        "src/app.ts",
        excluded_roots={child},
    )
    assert not is_project_owned_path(
        root,
        "packages/web/App.tsx",
        excluded_roots={child},
    )
    assert not is_project_owned_path(
        root,
        "../outside.py",
        excluded_roots={child},
    )


def test_project_name_does_not_create_an_implicit_exclusion(tmp_path):
    project = tmp_path / "Embedded SAGE Client"
    project.mkdir()
    (project / "package.json").write_text("{}", encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["project_candidates"] == {
        "MAIN": ".",
        "EMBEDDED_SAGE_CLIENT": "Embedded SAGE Client",
    }
    assert topology["selected_projects"] == {
        "MAIN": ".",
        "EMBEDDED_SAGE_CLIENT": "Embedded SAGE Client",
    }
    assert topology["excluded_projects"] == {}
    assert topology["project_candidate_role_authority"]["EMBEDDED_SAGE_CLIENT"] == {
        "relationship_role": "unresolved",
        "authority": "relationship_unresolved_analysis_coverage_selected",
        "confidence": "low",
        "relationship_resolved": False,
    }
    assert topology["project_candidate_system_kinds"]["EMBEDDED_SAGE_CLIENT"] == {
        "kind": "unknown",
        "authority": "unresolved_without_evidence_bearing_system_kind_classifier",
    }
    assert topology["project_ownership_exclusions"] == {
        "MAIN": ["Embedded SAGE Client"],
        "EMBEDDED_SAGE_CLIENT": [],
    }
    assert topology["coverage_only_projects"] == {
        "EMBEDDED_SAGE_CLIENT": "Embedded SAGE Client",
    }
    assert topology["comparative_analysis_enabled"] is False


def test_explicit_multi_project_projection_selects_all_visible_candidates(tmp_path):
    project = tmp_path / "Embedded Tool"
    project.mkdir()
    (project / "package.json").write_text("{}", encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        requested_mode="multi_project",
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["selected_projects"] == {
        "MAIN": ".",
        "EMBEDDED_TOOL": "Embedded Tool",
    }
    assert topology["selection_mode"] == "all_candidates_explicit"
    assert topology["selected_project_roles"]["EMBEDDED_TOOL"] == "unresolved"


def test_strong_structure_proves_candidate_not_companion_relationship(tmp_path):
    project = tmp_path / "Independent Product"
    (project / "src").mkdir(parents=True)
    (project / "app").mkdir()

    topology = resolve_repository_topology(
        tmp_path,
        structural_markers={"src", "app"},
    )

    assert topology["project_candidates"] == {
        "MAIN": ".",
        "INDEPENDENT_PRODUCT": "Independent Product",
    }
    assert topology["selected_projects"] == {
        "MAIN": ".",
        "INDEPENDENT_PRODUCT": "Independent Product",
    }
    evidence = topology["project_candidate_selection_evidence"]["INDEPENDENT_PRODUCT"]
    assert evidence["candidate_boundary_strength"] == "strong_structural"
    assert evidence["automatic_selection_eligible"] is True
    assert evidence["selection_reasons"] == ["strong_independent_structure"]
    assert topology["project_ownership_exclusions"] == {
        "MAIN": ["Independent Product"],
        "INDEPENDENT_PRODUCT": [],
    }


def test_manifest_owned_source_structure_is_not_a_nested_project_boundary(tmp_path):
    source_root = tmp_path / "src"
    for name in ("app", "components", "pages"):
        (source_root / name).mkdir(parents=True)
    (source_root / "app" / "page.tsx").write_text(
        "export default function Page() { return null }\n",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        structural_markers={"src", "app", "components", "pages"},
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["discovered_topology"] == "single_project"
    assert topology["project_candidates"] == {"MAIN": "."}
    assert topology["selected_projects"] == {"MAIN": "."}
    assert topology["project_ownership_exclusions"] == {"MAIN": []}


def test_manifest_ownership_flows_through_unmarked_containers(tmp_path):
    nested_tests = tmp_path / "tests" / "unit_tests"
    (nested_tests / "extensions").mkdir(parents=True)
    (nested_tests / "utils").mkdir()
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        structural_markers={"extensions", "utils"},
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["project_candidates"] == {"MAIN": "."}
    assert topology["selected_projects"] == {"MAIN": "."}
    assert topology["project_ownership_exclusions"] == {"MAIN": []}


def test_manifest_inside_source_structure_preserves_real_nested_boundary(tmp_path):
    source_root = tmp_path / "src"
    (source_root / "app").mkdir(parents=True)
    (source_root / "components").mkdir()
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (source_root / "package.json").write_text("{}", encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        structural_markers={"src", "app", "components"},
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["project_candidates"] == {"MAIN": ".", "SRC": "src"}
    assert topology["selected_projects"] == {"MAIN": ".", "SRC": "src"}
    assert topology["excluded_projects"] == {}
    assert topology["project_ownership_exclusions"] == {"MAIN": ["src"], "SRC": []}


def test_polyglot_candidates_without_root_workspace_are_selected_for_coverage(tmp_path):
    backend = tmp_path / "superset"
    frontend = tmp_path / "superset-frontend"
    (backend / "src").mkdir(parents=True)
    (backend / "tests").mkdir()
    frontend.mkdir()
    (tmp_path / "pyproject.toml").write_text("[project]\nname='host'\n", encoding="utf-8")
    (frontend / "package.json").write_text('{"name":"frontend"}', encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        structural_markers={"src", "tests"},
        role_markers=_role_markers(),
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["selected_projects"] == {
        "MAIN": ".",
        "SUPERSET_FRONTEND": "superset-frontend",
    }
    assert topology["selected_project_roles"] == {
        "MAIN": "host",
        "SUPERSET_FRONTEND": "unresolved",
    }
    assert topology["excluded_projects"] == {}
    assert topology["coverage_only_projects"] == {
        "SUPERSET_FRONTEND": "superset-frontend",
    }
    assert topology["relationship_operation_projects"] == {"MAIN": "."}
    assert topology["comparative_analysis_enabled"] is False


def test_mattermost_style_polyglot_projects_are_covered_without_companion_claim(tmp_path):
    (tmp_path / "server").mkdir()
    (tmp_path / "webapp").mkdir()
    (tmp_path / "e2e-tests" / "playwright").mkdir(parents=True)
    (tmp_path / "server" / "pyproject.toml").write_text("[project]\nname='server'\n", encoding="utf-8")
    (tmp_path / "webapp" / "package.json").write_text('{"name":"webapp"}', encoding="utf-8")
    (tmp_path / "e2e-tests" / "playwright" / "package.json").write_text(
        '{"name":"playwright"}',
        encoding="utf-8",
    )

    topology = resolve_repository_topology(
        tmp_path,
        role_markers=_role_markers(),
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["selected_projects"] == {
        "MAIN": ".",
        "SERVER": "server",
        "WEBAPP": "webapp",
        "PLAYWRIGHT": "e2e-tests/playwright",
    }
    assert topology["coverage_only_projects"] == {
        "SERVER": "server",
        "WEBAPP": "webapp",
        "PLAYWRIGHT": "e2e-tests/playwright",
    }
    assert topology["relationship_operation_projects"] == {"MAIN": "."}


def test_sentry_style_manifest_owner_keeps_source_package_in_main(tmp_path):
    source_package = tmp_path / "src" / "sentry"
    (source_package / "components").mkdir(parents=True)
    (source_package / "services").mkdir()
    api_docs = tmp_path / "api-docs"
    api_docs.mkdir()
    (tmp_path / "pyproject.toml").write_text("[project]\nname='sentry-host'\n", encoding="utf-8")
    (api_docs / "package.json").write_text('{"name":"api-docs"}', encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        structural_markers={"components", "services"},
        role_markers=_role_markers(),
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["selected_projects"] == {
        "MAIN": ".",
        "API_DOCS": "api-docs",
    }
    assert "src/sentry" not in topology["project_candidates"].values()
    assert topology["project_ownership_exclusions"] == {
        "MAIN": ["api-docs"],
        "API_DOCS": [],
    }


def test_explicit_managed_projection_predicate_excludes_candidate(tmp_path):
    project = tmp_path / "projection"
    project.mkdir()
    (project / "package.json").write_text("{}", encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        excluded_path_predicate=lambda path: path.name == "projection",
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["project_candidates"] == {"MAIN": "."}


def test_explicit_excluded_root_is_bound_to_nearest_project_owner(tmp_path):
    embedded_sage = tmp_path / "SAGE"
    embedded_sage.mkdir()
    (embedded_sage / "sage.py").write_text("print('tool')\n", encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        excluded_paths=[embedded_sage],
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["project_candidates"] == {"MAIN": "."}
    assert topology["project_ownership_exclusions"] == {"MAIN": ["SAGE"]}

    root_directories = ["src", "SAGE"]
    prune_owned_walk_dirs(
        tmp_path,
        root_directories,
        skipped_names=set(),
        excluded_roots={
            tmp_path / path
            for path in topology["project_ownership_exclusions"]["MAIN"]
        },
    )
    assert root_directories == ["src"]


def test_declared_exclusion_uses_nearest_selected_owner_and_preserves_self_target(tmp_path):
    package = tmp_path / "packages" / "web"
    embedded_tool = package / "SAGE"
    embedded_tool.mkdir(parents=True)
    projects = {"MAIN": tmp_path, "WEB": package}
    base = project_ownership_exclusions(projects)

    merged = attach_declared_exclusions_to_nearest_owner(
        projects,
        base,
        [embedded_tool, package],
    )

    assert merged["MAIN"] == [package.resolve()]
    assert merged["WEB"] == [embedded_tool.resolve()]


def test_resolved_topology_preserves_generator_exclusions_for_downstream_ownership(tmp_path):
    embedded_tool = tmp_path / "SAGE"
    embedded_tool.mkdir()
    (embedded_tool / "sage.py").write_text("print('tool')\n", encoding="utf-8")

    topology = resolve_repository_topology(
        tmp_path,
        excluded_paths=(path for path in [embedded_tool]),
        config_or_manifest_predicate=_is_manifest,
    )

    assert topology["project_candidates"] == {"MAIN": "."}
    assert topology["project_ownership_exclusions"] == {"MAIN": ["SAGE"]}


@pytest.mark.parametrize("topology_key", ["_repository_topology", "_target_root_override"])
@pytest.mark.parametrize("owner_key", ["MAIN", "RENAMED"])
def test_configured_ownership_rebinds_declared_boundaries_after_root_or_key_remap(
    tmp_path, topology_key, owner_key,
):
    web = tmp_path / "apps" / "web"
    embedded = web / "embedded"
    selected_child = web / "selected"
    sibling = tmp_path / "apps" / "other"
    projects = {owner_key: web, "CHILD": selected_child, "OTHER": sibling}
    config = {topology_key: {"project_ownership_exclusions": {
        "MAIN": ["apps/web", "apps/other"],
        # The removed discovery key still owns a real excluded child boundary.
        "WEB": ["apps/web/embedded", "apps/web/selected", "../outside"],
        "CHILD": [],
    }}}
    original = json.loads(json.dumps(config))

    exclusions = configured_project_ownership_exclusions(projects, root=tmp_path, dynamic_config=config)

    assert exclusions[owner_key] == [embedded.resolve(), selected_child.resolve()]
    assert exclusions["CHILD"] == []
    assert exclusions["OTHER"] == []
    assert is_project_owned_path(web, "src/app.ts", excluded_roots=exclusions[owner_key])
    assert not is_project_owned_path(web, "embedded/code.ts", excluded_roots=exclusions[owner_key])
    assert not is_project_owned_path(web, "selected/code.ts", excluded_roots=exclusions[owner_key])
    assert config == original  # Discovery evidence is not rewritten as runtime truth.


def test_configured_ownership_does_not_erase_current_nested_roots_or_mix_target_modes(tmp_path):
    child = tmp_path / "child"
    projects = {"MAIN": tmp_path, "CHILD": child}
    config = {
        "_target_root_override": {"project_ownership_exclusions": {"MAIN": []}},
        "_repository_topology": {"project_ownership_exclusions": {"MAIN": ["local-only"]}},
    }
    assert configured_project_ownership_exclusions(projects, root=tmp_path, dynamic_config=config) == {
        "MAIN": [child.resolve()], "CHILD": [],
    }

 
import pytest


@pytest.mark.parametrize("case", ["array", "object", "negative", "recursive", "traversal",
                                  "empty", "member_missing", "member_limit", "pnpm"])
def test_workspace_package_roster_is_finite_and_declared(tmp_path, case):
    from tools.core.repository_root import capture_workspace_package_roster
    from tools.core.package_contracts import workspace_package_policy
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "packages/lib").mkdir(parents=True)
    pattern = {"negative": "!packages/*", "recursive": "packages/**",
               "traversal": "../outside"}.get(case, "packages/*")
    value = {"packages": [pattern]} if case == "object" else [pattern]
    if case == "empty": value = []
    if case == "member_missing": value = ["missing"]
    if case == "member_limit": (root / "packages/other").mkdir()
    if case == "pnpm": (root / "pnpm-workspace.yaml").write_text("packages: []")
    policy = dict(workspace_package_policy())
    if case == "member_limit": policy["max_members"] = 1
    def read(path):
        return {"payload": {"workspaces": value} if path.parent == root else {"name": "@unit/lib"}}
    if case not in {"array", "object"}:
        with pytest.raises(ValueError):
            capture_workspace_package_roster(root, read_manifest=read, policy=policy)
        return
    _, patterns, members, visited = capture_workspace_package_roster(root, read_manifest=read, policy=policy)
    assert patterns == ["packages/*"] and list(members) == ["packages/lib"] and visited == 1


@pytest.mark.parametrize("case", [
 "normal","object","container","overlap","reverse_order","multi_container",
 "literal_missing","orphan","empty_descendants","bad_json","permission","unrelated_missing",
 "vanished","outside","duplicate_names","member_limit","pattern_limit","reference_limit",
 "pnpm","negative","recursive","traversal","unknown_declaration","empty_declaration",
 "bad_name","manifest_budget","dangling_manifest","literal_overlap_missing"])
def test_workspace_metadata_roster_v3(tmp_path,monkeypatch,case):
    from pathlib import Path
    import json,errno
    from tools.core import package_contracts as pc,repository_root as rr
    root=tmp_path/"repo";root.mkdir()
    def put(rel,payload):
        p=root/rel;p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(json.dumps(payload),encoding="utf8")
    patterns=["packages/*","packages/group/*"]
    put("packages/group/child/package.json",{"name":"@unit/child"})
    if case in {"normal","object","overlap"}:
        put("packages/group/package.json",{"name":"@unit/group"})
    if case=="overlap":patterns+=["packages/group"]
    if case=="reverse_order":patterns.reverse()
    if case=="multi_container":
        (root/"packages/group/child/package.json").unlink()
        put("packages/group/child/deep/package.json",{"name":"@unit/deep"})
        patterns+=["packages/group/child/*"]
    if case=="literal_missing":patterns=["packages/group","packages/group/*"]
    if case=="literal_overlap_missing":patterns+=["packages/group"]
    if case=="orphan":patterns=["packages/*"]
    if case=="empty_descendants":
        (root/"packages/group/child/package.json").unlink();(root/"packages/group/child").rmdir()
    if case=="bad_json":(root/"packages/group/child/package.json").write_text("{")
    if case=="duplicate_names":put("packages/other/package.json",{"name":"@unit/child"})
    if case=="bad_name":put("packages/group/child/package.json",{"name":False})
    if case=="pnpm":(root/"pnpm-workspace.yaml").write_text("packages: []")
    if case=="negative":patterns=["!packages/*"]
    if case=="recursive":patterns=["packages/**"]
    if case=="traversal":patterns=["../outside"]
    if case=="empty_declaration":patterns=[]
    workspaces={"packages":patterns} if case=="object" else patterns
    if case=="unknown_declaration":workspaces={"packages":patterns,"extra":True}
    put("package.json",{"name":"repo","workspaces":workspaces})
    policy=dict(pc.workspace_package_policy())
    if case=="member_limit":policy["max_members"]=1
    if case=="pattern_limit":policy["max_workspace_patterns"]=1
    if case=="reference_limit":policy["max_reference_bytes"]=8
    if case=="manifest_budget":policy["max_manifest_bytes"]=4
    if case=="outside":monkeypatch.setattr(rr,"_is_target_path_contained",lambda *a,**k:False)
    if case in {"permission","unrelated_missing","vanished","dangling_manifest"}:
        original=Path.open
        expected=root/"packages/group/package.json"
        def opened(path,*args,**kwargs):
            if str(path).removeprefix("\\\\?\\") == str(expected):
                if case=="permission":raise PermissionError(errno.EACCES,"denied",str(expected))
                if case=="unrelated_missing":raise FileNotFoundError(errno.ENOENT,"missing",str(root/"other"))
                if case=="vanished":
                    monkeypatch.setattr(Path,"is_dir",lambda self:False if self==expected.parent else True)
                if case=="dangling_manifest":
                    original_lstat=Path.lstat
                    monkeypatch.setattr(Path,"lstat",lambda self:object() if self==expected else original_lstat(self))
            return original(path,*args,**kwargs)
        monkeypatch.setattr(Path,"open",opened)
    packet=pc.capture_workspace_package_inputs(root,base_policy=policy,
        metadata_policy=pc.workspace_metadata_policy(),operation_binding={"producer_recipe":"a"*64})
    positive=case in {"normal","object","container","overlap","reverse_order","multi_container"}
    assert (packet.status=="READY_METADATA_ONLY")==positive,(case,packet.reason)
    if positive:
        held=json.loads(packet.payload_json)
        assert len({r["manifest"]["path"] for r in held["packages"]})==len(held["packages"])
        assert len(held["container_probes"])==({"multi_container":2,"container":1,"reverse_order":1}.get(case,0))
        assert not any(r["root"]=="packages/group" for r in held["packages"]) if held["container_probes"] else True
