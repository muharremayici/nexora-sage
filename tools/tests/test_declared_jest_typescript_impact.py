"""A package-level Jest import can witness an implementation file through one barrel."""
import hashlib
import json

import pytest

from tools.core.declared_test_imports import KEY, capture_inventory, import_observations


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf8")


@pytest.fixture
def target(tmp_path):
    config = {"rootDir": ".", "preset": "ts-jest/presets/default-esm", "testRegex": "test.(js|ts|tsx)$",
              "extensionsToTreatAsEsm": [".ts", ".tsx"], "modulePathIgnorePatterns": ["dist"],
              "transform": {r"^.+\.(t|j)sx?$": ["ts-jest", {"useESM": True}]},
              "moduleNameMapper": {"^@demo/store$": "<rootDir>/src/index.ts",
                                   "^@demo/store/(.*)$": "<rootDir>/src/$1.ts"}}
    write_json(tmp_path / "package.json", {"jest": config})
    write_json(tmp_path / "tsconfig.json", {"compilerOptions": {"baseUrl": ".", "moduleResolution": "node",
               "paths": {"@demo/store": ["./src/index.ts"], "@demo/store/*": ["./src/*.ts"]}},
               "include": ["src/**/*", "tests/**/*"], "exclude": ["node_modules", "dist"]})
    (tmp_path / "tests").mkdir()
    (tmp_path / "src").mkdir()
    files = {}
    for filename, text in {"index.ts": "export * from './other'\nexport * from './binding'\n",
                           "binding.ts": "export type Store = number\nexport const build = () => 1\n",
                           "other.ts": "export const other = 0\n"}.items():
        path = tmp_path / "src" / filename
        path.write_text(text, encoding="utf8")
        files[filename] = {"workspace_rel": "src/" + filename, "hash": hashlib.sha256(path.read_bytes()).hexdigest()}
    test = tmp_path / "tests" / "contract.test.tsx"
    test.write_text("// witness\nimport {build as make, type Store} from '@demo/store'\n", encoding="utf8")
    for filename in ("type.test.tsx", "dist.test.tsx", "unused.test.tsx.bak"):
        (test.parent / filename).write_text(
            "import type {Store} from '@demo/store'\nimport {type Store as S} from '@demo/store'\n"
            if filename.startswith("type") else test.read_text(encoding="utf8"), encoding="utf8")
    return tmp_path, {"project": {"root": str(tmp_path / "src")}, "files": files}


def capture(target):
    root, project = target
    project[KEY] = capture_inventory(root, project)
    return project[KEY]


def query(target):
    root, project = target
    return import_observations(project, "binding.ts", live_root=root)


def test_declared_alias_follows_only_named_value_across_witnessed_star(target):
    inventory = capture(target)
    assert inventory["profile"] == "jest_tsconfig_paths" and inventory["test_files"] == 2
    assert set(inventory["declarations"]) == {"package.json", "tsconfig.json"}
    assert [row["names"] for row in inventory["imports"]] == [["build"]]
    route, = inventory["reexports"]["routes"]
    assert set(route["witnesses"]) == {"src/index.ts", "src/other.ts", "src/binding.ts"}
    assert route["extensionless"] == ["src/binding.ts", "src/other.ts"]
    observed, summary = query(target)
    assert set(observed) == {"tests/contract.test.tsx"} and summary["reexports"] == "captured"
    point, = observed["tests/contract.test.tsx"]
    assert point["line"] == 2 and point["via_reexport"]["name"] == "build"
    assert point["via_reexport"]["export_line"] == point["via_reexport"]["declaration_line"] == 2


def test_unmodeled_filename_matching_literal_jest_regex_is_explicit(target):
    root, _ = target
    (root / "tests/scenario-testXtsx").touch()
    assert capture(target)["reason"] == "unsupported_jest_filename"


def test_direct_subpath_keeps_its_own_import_identity(target):
    root, project = target
    (root / "tests/direct.test.ts").write_text("import {build} from '@demo/store/binding'", encoding="utf8")
    capture(target)
    points, _ = import_observations(project, "binding.ts", live_root=root)
    direct, = points["tests/direct.test.ts"]
    assert direct["module"] == "@demo/store/binding" and "via_reexport" not in direct


def test_type_import_and_first_bound_use_are_separate_from_value_candidates(target):
    root, project = target
    test = root / "tests/type.test.tsx"
    test.write_text("import {type Store as Bound} from '@demo/store'\n"
                    "function shadow<Bound>(arg: Bound) { return arg }\n"
                    "const text = 'Bound'\n"
                    "type Instance = Bound\n"
                    "type Other = Bound\n", encoding="utf8")
    inventory = capture(target)
    values, coverage = import_observations(project, "binding.ts", live_root=root, type_symbol="Store")
    assert set(values) == {"tests/contract.test.tsx"}
    assert [r["name"] for r in inventory["type_reexports"]["routes"]] == ["Store"]
    record, = coverage["type_references"]["records"]
    assert (record["local"], record["import_line"], record["use_line"]) == ("Bound", 1, 4)
    assert record["via_reexport"]["declaration_line"] == 1
    assert query(target)[1]["type_references"]["records"] == [record]
    assert not import_observations(project, "binding.ts", live_root=root, type_symbol="Bound")[1]["type_references"]["records"]


@pytest.mark.parametrize("body", ["type Sole<Store> = Store", "const label = 'Store'", "// Store",
                                  "const value = Store", "type Query = typeof Store"])
def test_only_a_bound_type_reference_can_witness_a_use(target, body):
    root, _ = target
    (root / "tests/type.test.tsx").write_text("import type {Store} from '@demo/store'\n" + body)
    capture(target)
    assert not query(target)[1]["type_references"]["records"]


def test_unindexed_type_subpath_marks_only_the_type_observation_partial(target):
    root, _ = target
    (root / "tests/type.test.tsx").write_text("import type {T} from '@demo/store/missing'\ntype Example = T")
    capture(target)
    values, coverage = query(target)
    assert set(values) == {"tests/contract.test.tsx"}
    assert coverage["reexports"] == "captured"
    assert coverage["type_references"]["status"] == "partial"


def test_type_and_value_routes_recheck_each_extensionless_branch_once(target, monkeypatch):
    from tools.core import declared_test_imports

    root, project = target
    (root / "tests/type.test.tsx").write_text("import type {Store} from '@demo/store'\ntype Instance = Store")
    capture(target)
    calls = []
    resolve = declared_test_imports._existing_leaf_candidates

    def count_leaf(directory, leaf):
        calls.append(leaf)
        return resolve(directory, leaf)

    monkeypatch.setattr(declared_test_imports, "_existing_leaf_candidates", count_leaf)
    values, coverage = query(target)
    evidence = coverage["type_references"]
    assert evidence["target_sha256"] == project["files"]["binding.ts"]["hash"]
    assert evidence["records"] and values
    assert sorted(calls) == ["src/binding.ts", "src/other.ts"]


@pytest.mark.parametrize("change", ["conflict", "sibling", "suite_drift", "leaf_drift", "old_snapshot", "invalid_symbol"])
def test_type_witness_respects_ambiguity_drift_and_snapshot_boundaries(target, change):
    root, project = target
    test = root / "tests/type.test.tsx"
    test.write_text("import type {Store} from '@demo/store'\ntype Example = Store")
    other = root / "src/other.ts"
    if change == "conflict":
        other.write_text("export interface Store { key: number }")
        project["files"]["other.ts"]["hash"] = hashlib.sha256(other.read_bytes()).hexdigest()
    inventory = capture(target)
    if change == "sibling":
        (root / "src/other.js").touch()
    elif change == "suite_drift":
        test.write_text("export {}")
    elif change == "leaf_drift":
        other.write_text("export interface Store { name: string }")
    elif change == "old_snapshot":
        del inventory["type_reexports"]
        del inventory["type_uses"]
    symbol = "Store[]" if change == "invalid_symbol" else "Store"
    values, coverage = import_observations(project, "binding.ts", live_root=root, type_symbol=symbol)
    assert "tests/type.test.tsx" not in values
    assert coverage["type_references"]["records"] == []
    if change in ("sibling", "suite_drift", "leaf_drift"):
        assert coverage["type_references"]["status"] == "partial_stale"
    elif change == "old_snapshot":
        assert coverage["type_references"]["status"] == "unavailable"
    elif change == "invalid_symbol":
        assert coverage["type_references"]["status"] == "invalid_type_symbol"


@pytest.mark.parametrize("change", ["mapping", "custom_selector", "project_reference", "test_excluded"])
def test_conflicting_declarations_are_unavailable(target, change):
    root, _ = target
    path = root / ("package.json" if change in ("mapping", "custom_selector") else "tsconfig.json")
    doc = json.loads(path.read_text(encoding="utf8"))
    if change == "mapping":
        doc["jest"]["moduleNameMapper"]["^@demo/store$"] = "<rootDir>/src/other.ts"
    elif change == "custom_selector":
        doc["jest"]["testMatch"] = ["**/*.spec.ts"]
    elif change == "project_reference":
        doc["references"] = [{"path": "other"}]
    else:
        doc["exclude"].append("tests")
    write_json(path, doc)
    assert capture(target)["status"] == "unavailable"
    assert not query(target)[0]


@pytest.mark.parametrize("change", ["sibling", "directory", "declaration", "second_export", "type_only"])
def test_uncertain_star_resolution_at_capture(target, change):
    root, project = target
    if change == "directory":
        (root / "src/other").mkdir()
    elif change in ("sibling", "declaration"):
        (root / ("src/other.js" if change == "sibling" else "src/other.d.ts")).touch()
    else:
        leaf = "other.ts" if change == "second_export" else "binding.ts"
        file = root / "src" / leaf
        file.write_text("export const build = 2" if change == "second_export" else "export type build = number")
        project["files"][leaf]["hash"] = hashlib.sha256(file.read_bytes()).hexdigest()
    assert capture(target)["status"] == "captured"
    assert not query(target)[0]


@pytest.mark.parametrize("path", ["src/other.js", "src/other.ts", "tests/tsconfig.json", "src/jsconfig.json",
                                  "package.json", "tsconfig.json", "tests/contract.test.tsx", "src/index.ts"])
def test_live_query_rechecks_positive_and_negative_witnesses(target, path):
    root, _ = target
    capture(target)
    (root / path).write_text("{}", encoding="utf8")
    observed, summary = query(target)
    assert not observed
    assert summary["status"] in ("unavailable", "partial_stale") or summary["reexports"] == "partial_stale"
