"""Static sibling-test imports are snapshot evidence, never an executed test."""
import hashlib
import json

import pytest

from tools.core.declared_test_imports import KEY, capture_inventory, store_inventory
from tools.engines.test_impact_matcher import find_impacted_tests


@pytest.fixture
def repo(tmp_path):
    src = tmp_path / "src"
    tests = tmp_path / "tests"
    src.mkdir()
    tests.mkdir()
    source = src / "vanilla.ts"
    source.write_text("export const createStore = () => 1\n", encoding="utf8")
    (tmp_path / "vitest.config.mts").write_text(
        "import { defineConfig } from 'vitest/config';\n"
        "export default defineConfig({test:{dir:'tests'}})\n", encoding="utf8")
    (tmp_path / "tsconfig.json").write_text(json.dumps({
        "include": ["src/**/*", "tests/**/*"],
        "compilerOptions": {"paths": {"example/*": ["./src/*.ts"]}},
    }), encoding="utf8")
    (tests / "store.test.tsx").write_text(
        "// import { fake } from 'example/vanilla'\n"
        "import {createStore as make} from 'example/vanilla'\n"
        "import {createStore} from 'example/vanilla'\n", encoding="utf8")
    (tests / "unrelated.test.ts").write_text(
        "import type {A} from 'example/vanilla'; import {type B} from 'example/vanilla';\n"
        "import {createStore} from 'different/vanilla'; const s=\"import {Z} from 'example/vanilla'\";\n"
        "void import('example/vanilla');\n", encoding="utf8")
    project = {"project": {"root": str(src)}, "files": {"vanilla.ts": {
        "workspace_rel": "src/vanilla.ts", "hash": hashlib.sha256(source.read_bytes()).hexdigest()}}}
    return tmp_path, project


def capture(repo):
    root, project = repo
    store_inventory(project, capture_inventory(root, project))
    return project[KEY]


@pytest.fixture
def jest_repo(tmp_path):
    src = tmp_path / "src"
    tests = tmp_path / "test"
    src.mkdir()
    tests.mkdir()
    (tmp_path / "package.json").write_text(json.dumps({
        "jest": {"roots": ["<rootDir>/test"], "testRegex": r"-test\.js", "setupFiles": ["./test/setup.js"]}}))
    files = {}
    for name in ("Widget.js", "other.js"):
        file = src / name
        file.write_text("export default 1\nexport const val = 2\n")
        files[name] = {"workspace_rel": "src/" + name, "hash": hashlib.sha256(file.read_bytes()).hexdigest()}
    (tests / "first-test.js").write_text("import Widget,\n { val as value } from '../src/Widget';\n")
    (tests / "second-test.js").write_text("import { val } from '../src/Widget.js';\n")
    (tests / "unrelated-test.js").write_text(
        "import * as all from '../src/Widget'; import '../src/Widget'; void import('../src/Widget');\n"
        "import external from 'src/Widget'; import missing from '../../src/Widget';\n")
    (tests / "setup.js").write_text("import Widget from '../src/Widget';\n")
    return tmp_path, {"project": {"root": str(src)}, "files": files}


def jest_impact(repo, file="Widget.js"):
    return find_impacted_tests("MAIN::src/" + file, atlas={"MAIN": repo[1]}, circular_deps={}, live_root=repo[0])


def _widget_excerpts(repo, *, live=True):
    root, project = repo
    excerpts = {}
    result = find_impacted_tests("MAIN::src/Widget.js", atlas={"MAIN": project}, circular_deps={},
                                 live_root=root if live else None, import_excerpts=excerpts)
    return result, excerpts


_SETUP_REQUIRE = """let Subject;
describe('outer', () => {
  describe('nested', () => {
    beforeEach(function () {
      Subject = require('../src/Widget');
    });
    it('reads the slot', () => { expect(Subject).toBeDefined(); });
  });
});
"""


def test_jest_setup_require_retains_identity_alongside_esm(jest_repo):
    from tools.core.artifact_validator import validate_payload

    root, project = jest_repo
    suite = root / "test/hook-test.js"
    suite.write_bytes(("\ufeff" + _SETUP_REQUIRE.replace("\n", "\r\n")).encode())
    record = capture(jest_repo)
    row, = [r for r in record["imports"] if r["test"] == "test/hook-test.js"]
    result, excerpts = _widget_excerpts(jest_repo)
    grouped = {r["file"]: r for r in result["impacted_tests"]}
    assert set(grouped) == {"test/hook-test.js", "test/first-test.js", "test/second-test.js"}
    candidate = grouped["test/hook-test.js"]
    loc, = candidate["declared_import_locations"]
    assert loc["import_form"] == row["import_form"] == "jest_before_each_require"
    assert loc["line"] == 5 and loc["column"] == _SETUP_REQUIRE.splitlines()[4].index("'") + 1
    assert loc["source_sha256"] == project["files"]["Widget.js"]["hash"]
    assert loc["test_sha256"] == hashlib.sha256(suite.read_bytes()).hexdigest()
    assert excerpts["src/Widget.js", row["test"]] == (loc, _SETUP_REQUIRE.splitlines()[4])
    assert candidate["candidate_evidence"]["changed_behavior"] == "not_established"
    assert candidate["candidate_evidence"]["test_execution"] == "not_run_by_sage"
    assert "import_form" not in grouped["test/first-test.js"]["declared_import_locations"][0]
    assert not validate_payload("test_impact_report", result)


def test_jest_top_level_hook_can_write_a_file_binding(jest_repo):
    root, _ = jest_repo
    (root / "test/hook-test.js").write_text("let Item;\nbeforeEach(() => { Item = require('../src/Widget.js'); });")
    assert any(r["test"] == "test/hook-test.js" for r in capture(jest_repo)["imports"])


@pytest.mark.parametrize("bad_setup", [
    "const require = loader;\n" + _SETUP_REQUIRE,
    _SETUP_REQUIRE.replace("Subject = require", "const {require} = other; Subject = require"),
    "const beforeEach = custom;\n" + _SETUP_REQUIRE,
    "const describe = custom;\n" + _SETUP_REQUIRE,
    _SETUP_REQUIRE.replace("Subject = require", "let Subject; Subject = require"),
    _SETUP_REQUIRE.replace("let Subject;", ""),
    _SETUP_REQUIRE.replace("let Subject;", "const Subject = old;"),
    _SETUP_REQUIRE.replace("let Subject;", "let Subject; Subject = other;"),
    _SETUP_REQUIRE.replace("'../src/Widget'", "prefix + name"),
    _SETUP_REQUIRE.replace("Subject = require", "if (enabled) Subject = require"),
    _SETUP_REQUIRE.replace("beforeEach(function", "afterEach(function"),
    _SETUP_REQUIRE.replace("describe('outer'", "describe(dynamicTitle"),
    _SETUP_REQUIRE.replace("Subject = require", "const hook = () => { Subject = require").replace("Widget');", "Widget'); };"),
])
def test_jest_setup_require_refuses_unsupported_binding_or_call(jest_repo, bad_setup):
    root, _ = jest_repo
    (root / "test/hook-test.js").write_text(bad_setup)
    capture(jest_repo)
    assert {r["file"] for r in jest_impact(jest_repo)["impacted_tests"]} == {"test/first-test.js", "test/second-test.js"}


@pytest.mark.parametrize("change", ["suite", "production", "competing_extension"])
def test_jest_setup_require_refuses_changed_or_ambiguous_inputs(jest_repo, change):
    root, _ = jest_repo
    suite = root / "test/hook-test.js"
    suite.write_text(_SETUP_REQUIRE)
    capture(jest_repo)
    if change == "suite":
        suite.write_text(_SETUP_REQUIRE.replace("Widget", "other"))
    elif change == "production":
        (root / "src/Widget.js").write_text("export default 42;")
    else:
        (root / "src/Widget.jsx").write_text("export default 24;")
    result, excerpts = _widget_excerpts(jest_repo)
    assert "test/hook-test.js" not in [r["file"] for r in result["impacted_tests"]]
    assert ("src/Widget.js", "test/hook-test.js") not in excerpts


def _jest_assertion_lookup(repo, suite="test/first-test.js", title="", live=True):
    root, project = repo
    result = find_impacted_tests("MAIN::src/Widget.js", atlas={"MAIN": project}, circular_deps={},
                                 live_root=root if live else None, jest_suite=suite, jest_case_title=title)
    return result["declared_test_import_coverage"]["jest_assertions"]


@pytest.mark.parametrize("matcher", ["toBeNull", "not.toBeNull"])
def test_jest_expectation_uses_full_case_path_and_single_verified_read(jest_repo, monkeypatch, matcher):
    from collections import Counter
    from tools.core import declared_test_imports as imports

    root, _ = jest_repo
    suite = root / "test/first-test.js"
    source = """import Widget from '../src/Widget';
describe('outer', () => {
  describe('a', () => {
    it('same', () => {
      const helper = () => { expect(noise).toBe(true); };
      render(<Widget onEnter={() => { expect(node.textContent).toEqual('ready'); }} />);
    });
  });
  describe('b', () => {
    test('same', () => { expect(node.current).MATCHER(); });
    test('other', () => { expect(other).toEqual(42); });
    it('same', () => { cleanup(); });
  });
  describe.each(cases)('dynamic', () => { it('same', () => { expect(noise).toBe(1); }); });
});
"""
    suite.write_bytes(("\ufeff" + source.replace("MATCHER", matcher).replace("\n", "\r\n")).encode())
    capture(jest_repo)
    reads = Counter()
    original = imports._verified_bytes
    def count(root, path, expected, **kwargs):
        reads[path] += 1
        return original(root, path, expected, **kwargs)
    monkeypatch.setattr(imports, "_verified_bytes", count)
    evidence = _jest_assertion_lookup(jest_repo, title="same")
    assert reads["test/first-test.js"] == 1
    assert evidence["test_sha256"] == hashlib.sha256(suite.read_bytes()).hexdigest()
    assert evidence["records"] == [
        {"case_path": ["outer", "a", "same"], "case_line": 4, "assertion_line": 6,
         "code": "expect(node.textContent).toEqual('ready')"},
        {"case_path": ["outer", "b", "same"], "case_line": 10, "assertion_line": 10,
         "code": f"expect(node.current).{matcher}()"},
    ]
    assert evidence["omitted"] == 0
    assert evidence["case_lookup"] == {
        "title": "same", "status": "found", "omitted": 0,
        "matches": [
            {"case_path": ["outer", "a", "same"], "case_line": 4, "supported_expectations": 1},
            {"case_path": ["outer", "b", "same"], "case_line": 10, "supported_expectations": 1},
            {"case_path": ["outer", "b", "same"], "case_line": 12, "supported_expectations": 0},
        ],
    }
    assert evidence["execution"] == "not_run_by_sage" and evidence["changed_behavior"] == "not_established"


@pytest.mark.parametrize("change", ["stale_suite", "stale_source", "changed_config", "no_relation",
                                    "offline", "invalid_path", "wrong_import_line", "disclosure_refused"])
def test_unverified_suite_cannot_reach_jest_assertion_parser(jest_repo, monkeypatch, change):
    from tools.core import declared_test_imports as imports

    root, _ = jest_repo
    inventory = capture(jest_repo)
    suite = "test/first-test.js"
    if change == "stale_suite":
        (root / suite).write_text("import Widget from '../src/Widget'; // new bytes")
    elif change == "stale_source":
        (root / "src/Widget.js").write_text("export default 42;")
    elif change == "changed_config":
        (root / "package.json").write_text("{}")
    elif change == "no_relation":
        suite = "test/unrelated-test.js"
    elif change == "invalid_path":
        suite = "../test/first-test.js"
    elif change == "wrong_import_line":
        next(row for row in inventory["imports"] if row["test"] == suite)["line"] = 1
    elif change == "disclosure_refused":
        def refuse(*args):
            raise imports.PatchInputError("patch_input_not_regular_unlinked_file")
        monkeypatch.setattr(imports, "_read_confined", refuse)
    monkeypatch.setattr(imports, "_inspect_suite_assertions", lambda *args, **kwargs: pytest.fail("unverified input"))
    evidence = _jest_assertion_lookup(jest_repo, suite, title="absent", live=change != "offline")
    assert evidence["records"] == [] and "test_sha256" not in evidence
    assert "case_lookup" not in evidence


def test_jest_lookup_is_optional_and_bounds_observations(jest_repo, monkeypatch):
    from tools.core import declared_test_imports as imports

    root, _ = jest_repo
    suite = root / "test/first-test.js"
    suite.write_text("import Widget from '../src/Widget';\n" +
                     "\n".join(f"it('case {i}', () => {{ expect(value).toEqual({i}); }});" for i in range(16)))
    capture(jest_repo)
    with monkeypatch.context() as ctx:
        ctx.setattr(imports, "_inspect_suite_assertions", lambda *args, **kwargs: pytest.fail("unexpected parser"))
        assert "jest_assertions" not in _widget_excerpts(jest_repo)[0]["declared_test_import_coverage"]
    evidence = _jest_assertion_lookup(jest_repo)
    assert len(evidence["records"]) == 12 and evidence["omitted"] == 4
    assert "case_lookup" not in evidence
    absent = _jest_assertion_lookup(jest_repo, title="absent")
    assert absent["reason"] == "no_supported_matching_expectation"
    assert absent["case_lookup"] == {"title": "absent", "status": "not_found_in_supported_syntax",
                                     "matches": [], "omitted": 0}
    suite.write_text("import Widget from '../src/Widget';\nconst expect = local;\nit('x', () => {expect(y).toBe(2)});")
    capture(jest_repo)
    shadow = _jest_assertion_lookup(jest_repo, title="x")
    assert shadow["reason"] == "local_jest_name_binding" and "case_lookup" not in shadow


@pytest.mark.parametrize(("declaration", "reason"), [
    ("it('cleanup', () => {", "unparseable_suite"),
    ("it.each(rows)('cleanup', () => {});", "no_supported_matching_expectation"),
])
def test_jest_title_lookup_bounds_negative_evidence(declaration, reason):
    from tools.core.declared_test_imports import _inspect_suite_assertions

    evidence = _inspect_suite_assertions(declaration.encode(), "cleanup", runner="jest", suite="suite.jsx")
    assert evidence["reason"] == reason
    if reason == "unparseable_suite":
        assert "case_lookup" not in evidence
    else:
        assert evidence["case_lookup"] == {"title": "cleanup", "status": "not_found_in_supported_syntax",
                                          "matches": [], "omitted": 0}


def test_jest_case_declaration_survives_zero_supported_assertions(jest_repo):
    root, _ = jest_repo
    suite = root / "test/first-test.js"
    suite.write_text("import Widget from '../src/Widget';\n"
                     "describe('group', () => {\n  it('cleanup', () => {\n"
                     "    expect(x)?.not.toBe(1); expect(x).not?.toBe(1); expect(x).not.toBe?.(1);\n"
                     "    expect(x)['not'].toBe(1); expect(x).not.not.toBe(1); expect(x).resolves.not.toBe(1);\n"
                     "    waitFor(() => { expect(node).toBeNull(); });\n  });\n});")
    capture(jest_repo)
    evidence = _jest_assertion_lookup(jest_repo, title="cleanup")
    assert evidence["reason"] == "no_supported_matching_expectation" and evidence["records"] == []
    assert evidence["test_sha256"] == hashlib.sha256(suite.read_bytes()).hexdigest()
    assert evidence["case_lookup"] == {
        "status": "found", "title": "cleanup", "omitted": 0,
        "matches": [{"case_path": ["group", "cleanup"], "case_line": 3, "supported_expectations": 0}],
    }
    assert evidence["changed_behavior"] == "not_established" and evidence["execution"] == "not_run_by_sage"


def test_focused_jest_case_and_assertion_budgets_are_independent(jest_repo, monkeypatch):
    from tools.mcp import server

    root, _ = jest_repo
    lines = ["import Widget from '../src/Widget';", "it('same', () => {"]
    lines.extend("  expect(node).toBeNull();" for _ in range(14))
    lines.append("});")
    lines.extend("it('same', () => {});" for _ in range(10))
    (root / "test/first-test.js").write_text("\n".join(lines))
    capture(jest_repo)
    evidence = _jest_assertion_lookup(jest_repo, title="same")
    matches = evidence["case_lookup"]["matches"]
    assert len(matches) == 8 and evidence["case_lookup"]["omitted"] == 3
    assert [m["supported_expectations"] for m in matches] == [14] + [0] * 7
    assert len(evidence["records"]) == 12 and evidence["omitted"] == 2
    def budget(body, **kwargs):
        sample = json.loads(body.split("retained records): ", 1)[1])
        fits = len(sample["records"]) <= 1 and len(sample["case_lookup"]["matches"]) <= 1
        return {"status": "pass" if fits else "over"}
    monkeypatch.setattr(server, "context_budget_profile", budget)
    brief = json.loads(server._fit_suite_assertions("", evidence, "Jest").split("retained records): ", 1)[1])
    assert brief["case_lookup"]["matches"] == matches[:1] and brief["case_lookup"]["omitted"] == 10
    assert brief["records"] == evidence["records"][:1] and brief["omitted"] == 13
    assert len(matches) == 8 and len(evidence["records"]) == 12


def test_jest_assertion_contract_refuses_unbound_or_promoted_observations():
    from tools.core.artifact_validator import validate_payload

    observation = {"scope": "suite_source_only", "syntax": "literal cases", "execution": "not_run_by_sage",
                   "changed_behavior": "not_established", "reason": "literal_case_expectations",
                   "suite": "test/example-test.js", "test_sha256": "a" * 64, "omitted": 0,
                   "records": [{"case_path": ["case"], "case_line": 2, "assertion_line": 3, "code": "expect(x).toBe(1)"}]}
    def errors(evidence):
        return validate_payload("test_impact_report", {"target": "MAIN::src/Widget.js", "impacted_tests": [],
                                "declared_test_import_coverage": {"jest_assertions": evidence}})
    assert not errors(observation)
    assert errors({k: v for k, v in observation.items() if k != "test_sha256"})
    assert errors({**observation, "execution": "passed"})
    assert errors({**observation, "reason": "parser_unavailable"})
    assert errors({**observation, "records": observation["records"] * 13})
    assert errors({**observation, "records": [{**observation["records"][0], "case_path": []}]})
    no_expect = {**observation, "reason": "no_supported_matching_expectation", "records": []}
    match = {"case_path": ["case"], "case_line": 2, "supported_expectations": 0}
    found = {"status": "found", "title": "case", "matches": [match], "omitted": 0}
    absent = {**found, "status": "not_found_in_supported_syntax", "matches": []}
    assert not errors({**no_expect, "case_lookup": found}) and not errors({**no_expect, "case_lookup": absent})
    assert errors({**no_expect, "case_lookup": {**found, "matches": []}})
    assert errors({**no_expect, "case_lookup": {**absent, "matches": [match]}})
    assert errors({**no_expect, "case_lookup": {**found, "matches": [{**match, "supported_expectations": 1}]}})
    assert errors({**no_expect, "case_lookup": found, "reason": "parser_unavailable"})
    assert errors({**observation, "case_lookup": absent})
    assert errors({**{k: v for k, v in no_expect.items() if k != "test_sha256"}, "case_lookup": absent})


def _vitest_observation(repo, title="", suite="tests/store.test.tsx", **kwargs):
    root, project = repo
    target = find_impacted_tests("MAIN::src/vanilla.ts", atlas={"MAIN": project}, circular_deps={},
                                 live_root=kwargs.pop("live_root", root),
                                 vitest_suite=suite, vitest_case_title=title, **kwargs)
    return target["declared_test_import_coverage"]["vitest_assertions"]


@pytest.mark.parametrize("matcher", ["toBe", "not.toBe"])
def test_vitest_index_to_focused_assertions_uses_same_verified_buffer(repo, monkeypatch, matcher):
    from collections import Counter
    from tools.core import declared_test_imports as imports
    from tools.core.artifact_validator import validate_payload

    root, _ = repo
    suite = root / "tests/store.test.tsx"
    source = """import { it, expect, describe } from 'vitest';
import { createStore } from 'example/vanilla';
describe('selector', () => {
  it('reuses identity', () => {
    const value: { id: number } = createStore();
    expect(value).toBe(previous);
  });
  it('renders a change', () => {
    expect(count).MATCHER(2);
    render(<span>{count}</span>);
  });
});"""
    suite.write_bytes(("\ufeff" + source.replace("MATCHER", matcher).replace("\n", "\r\n")).encode())
    capture(repo)
    reads = Counter()
    original = imports._verified_bytes
    def count_reads(root, path, expected, **kwargs):
        reads[path] += 1
        return original(root, path, expected, **kwargs)
    monkeypatch.setattr(imports, "_verified_bytes", count_reads)
    index = _vitest_observation(repo)
    matches = index["case_index"]["matches"]
    assert [(row["case_path"], row["case_line"], row["supported_expectations"]) for row in matches] == [
        (["selector", "reuses identity"], 4, 1), (["selector", "renders a change"], 8, 1)]
    assert index["records"] == [] and reads["tests/store.test.tsx"] == 1
    focused = _vitest_observation(repo, matches[1]["case_path"][-1], import_excerpts={})
    assert reads["tests/store.test.tsx"] == 2
    assert focused["test_sha256"] == index["test_sha256"] == hashlib.sha256(suite.read_bytes()).hexdigest()
    assert focused["case_lookup"]["matches"] == [matches[1]]
    assert focused["records"] == [{"case_path": ["selector", "renders a change"], "case_line": 8,
                                  "assertion_line": 9, "code": f"expect(count).{matcher}(2)"}]
    assert focused["execution"] == "not_run_by_sage" and focused["changed_behavior"] == "not_established"
    def errors(evidence):
        return validate_payload("test_impact_report", {"target": "vanilla.ts", "impacted_tests": [],
                                "declared_test_import_coverage": {"vitest_assertions": evidence}})
    assert not errors(index) and not errors(focused)
    assert errors({k: v for k, v in index.items() if k != "test_sha256"})
    assert errors({**index, "reason": "unsupported_vitest_binding"})
    assert errors({**focused, "execution": "passed"})


@pytest.mark.parametrize("failure", ["stale_suite", "stale_source", "changed_config", "ambiguous_config",
                                    "disclosure_refused", "unrelated", "wrong_line", "offline", "mixed_request",
                                    "indexed_suite"])
def test_vitest_refuses_unverified_assertion_input(repo, monkeypatch, failure):
    from tools.core import declared_test_imports as imports

    root, project = repo
    inventory = capture(repo)
    suite = "tests/store.test.tsx"
    kwargs = {}
    if failure == "stale_suite":
        (root / suite).write_text("// replaced")
    elif failure == "stale_source":
        (root / "src/vanilla.ts").write_text("export const createStore = () => 2")
    elif failure == "changed_config":
        (root / "tsconfig.json").write_text("{}")
    elif failure == "ambiguous_config":
        (root / "vitest.config.ts").write_text("export default {}")
    elif failure == "disclosure_refused":
        def deny(*args):
            raise imports.PatchInputError("patch_input_not_regular_unlinked_file")
        monkeypatch.setattr(imports, "_read_confined", deny)
    elif failure == "unrelated":
        suite = "tests/unrelated.test.ts"
    elif failure == "wrong_line":
        for row in inventory["imports"]:
            row["line"] = 1
    elif failure == "offline":
        kwargs["live_root"] = None
    elif failure == "mixed_request":
        kwargs["jest_suite"] = suite
    elif failure == "indexed_suite":
        project["files"]["store.test.tsx"] = {"workspace_rel": suite}
    monkeypatch.setattr(imports, "_inspect_suite_assertions",
                        lambda *args, **kwargs: pytest.fail("unverified source reached parser"))
    result = _vitest_observation(repo, "missing title", suite, **kwargs)
    assert result["records"] == [] and "case_lookup" not in result and "test_sha256" not in result


@pytest.mark.parametrize("binding", [
    "", "import type { it, expect } from 'vitest';", "import { it, expect } from 'another-runner';",
    "import { it, check as expect } from 'vitest';",
    "import { it, expect } from 'vitest'; function helper(expect) {}",
])
def test_vitest_requires_explicit_unshadowed_value_imports(binding):
    from tools.core.declared_test_imports import _inspect_suite_assertions

    source = binding + "\nit('case', () => { expect(count).toBe(2) });"
    result = _inspect_suite_assertions(source.encode(), "case", runner="vitest", suite="suite.test.ts")
    assert result["reason"] == "unsupported_vitest_binding" and not result["records"]
    assert "case_lookup" not in result and "case_index" not in result


def test_vitest_index_limits_and_unsupported_syntax():
    from tools.core.declared_test_imports import _inspect_suite_assertions

    source = "import { test, expect } from 'vitest';\n" + "\n".join(
        f"test('case {n}', () => {{}});" for n in range(10))
    source += "\ntest.each(rows)('dynamic', () => { expect(x).toBe(1); });"
    def inspect(title):
        return _inspect_suite_assertions(source.encode(), title, runner="vitest", suite="suite.spec.ts")
    index = inspect("")["case_index"]
    assert len(index["matches"]) == 8 and index["omitted"] == 2
    assert inspect("dynamic")["case_lookup"]["status"] == "not_found_in_supported_syntax"
    last = inspect("case 9")
    assert last["case_lookup"]["matches"][0]["supported_expectations"] == 0
    assert last["case_lookup"]["status"] == "found" and last["records"] == []


def test_vitest_only_direct_import_allows_case_source(barrel):
    root, project = barrel
    for name in ["barrel.test.ts", "both.test.ts"]:
        with (root / "tests" / name).open("a", encoding="utf8") as stream:
            stream.write("\nimport { it, expect } from 'vitest';\nit('example', () => {expect(x).toBe(2)});\n")
    capture(barrel)
    indirect = _vitest_observation(barrel, "example", "tests/barrel.test.ts")
    assert indirect["reason"] == "no_verified_declared_vitest_suite" and "case_lookup" not in indirect
    direct = _vitest_observation(barrel, "example", "tests/both.test.ts")
    assert direct["records"][0]["code"] == "expect(x).toBe(2)"
    legacy = find_impacted_tests("MAIN::src/vanilla.ts", atlas={"MAIN": project}, circular_deps={}, live_root=root,
                                 jest_suite="tests/both.test.ts")["declared_test_import_coverage"]
    assert legacy["jest_assertions"]["reason"] == "no_verified_declared_jest_suite"
    assert "vitest_assertions" not in legacy


def test_off_atlas_excerpt_uses_one_verified_read_and_native_snippet_budget(jest_repo, monkeypatch):
    from collections import Counter
    from tools.core import declared_test_imports as imports
    from tools.mcp import server

    root, project = jest_repo
    suite = root / "test/first-test.js"
    # The parser's columns count UTF-16 units and its decoded source omits the BOM.
    line = "/* 😀 */ import value from '../src/Widget';"
    suite.write_bytes(("\ufeff// private neighbour\r\n" + line + "\r\n// other neighbour\r\n").encode())
    capture(jest_repo)
    counts = Counter()
    original = imports._verified_bytes
    def counted(root, path, digest, **options):
        counts[path] += 1
        return original(root, path, digest, **options)
    monkeypatch.setattr(imports, "_verified_bytes", counted)
    result, excerpts = _widget_excerpts(jest_repo)
    assert counts["test/first-test.js"] == counts["test/second-test.js"] == 1
    result["impacted_tests"][1]["source_snippets"] = [{"code": "borrowed text"}]
    monkeypatch.setattr(server, "_atlas", lambda **kwargs: {"MAIN": project})
    monkeypatch.setattr(server, "_source_snapshot_content_for_ref",
                        lambda *args: pytest.fail("An off-Atlas suite has no indexed snapshot"))
    rendered = server._attach_test_source_snippets(root, result, import_excerpts=excerpts, max_tests_with_snippets=1)
    first, second = rendered["impacted_tests"]
    snippet, = first["source_snippets"]
    assert first["file"] == "test/first-test.js"
    assert snippet["code"] == f"2: {line}" and snippet["matched_line"] == 2
    assert snippet["test_sha256"] == hashlib.sha256(suite.read_bytes()).hexdigest()
    assert first["mock_declaration_evidence"]["status"] == "unknown"
    assert "atlas_node" not in first and second["source_snippets"] == []
    assert rendered["test_source_snippets_attached"] == 1
    brief = server._render_test_impact_brief(rendered)
    assert f"2: {line}" in brief and "private neighbour" not in brief


@pytest.mark.parametrize("change", ["suite_changed", "suite_removed", "manifest_changed", "ambiguous_source",
                                    "wrong_line", "wrong_column", "overlong", "offline"])
def test_off_atlas_excerpt_refuses_unverified_text(jest_repo, change):
    root, _ = jest_repo
    suite = root / "test/first-test.js"
    if change == "overlong":
        suite.write_text(" " * 400 + "import Widget from '../src/Widget';\n")
    inventory = capture(jest_repo)
    if change == "suite_changed":
        suite.write_text("import Widget from '../src/Widget'; // changed\n")
    elif change == "suite_removed":
        suite.unlink()
    elif change == "manifest_changed":
        (root / "package.json").write_text("{}")
    elif change == "ambiguous_source":
        (root / "src/Widget.jsx").write_text("export default 0")
    elif change in ("wrong_line", "wrong_column"):
        point = next(row for row in inventory["imports"] if row["test"] == "test/first-test.js")
        point[change.removeprefix("wrong_")] = 1
    result, excerpts = _widget_excerpts(jest_repo, live=change != "offline")
    assert ("src/Widget.js", "test/first-test.js") not in excerpts
    if change in ("suite_changed", "suite_removed", "ambiguous_source"):
        assert result["declared_test_import_coverage"]["status"] == "partial_stale"
    elif change in ("wrong_line", "wrong_column", "overlong", "offline"):
        assert any(row["file"] == "test/first-test.js" for row in result["impacted_tests"])


def test_excerpt_disclosure_refusal_preserves_static_edge(jest_repo, monkeypatch):
    from tools.core import declared_test_imports as imports
    capture(jest_repo)
    def refuse(*args):
        raise imports.PatchInputError("patch_input_not_regular_unlinked_file")
    monkeypatch.setattr(imports, "_read_confined", refuse)
    result, excerpts = _widget_excerpts(jest_repo)
    assert excerpts == {}
    assert {row["file"] for row in result["impacted_tests"]} == {"test/first-test.js", "test/second-test.js"}


@pytest.mark.parametrize("changed", ["line", "test_sha256", "project"])
def test_off_atlas_excerpt_is_bound_to_candidate_and_position(jest_repo, monkeypatch, changed):
    from tools.mcp import server
    root, project = jest_repo
    capture(jest_repo)
    result, excerpts = _widget_excerpts(jest_repo)
    row = result["impacted_tests"][0]
    if changed == "project":
        row["project"] = "OTHER"
    else:
        row["declared_import_locations"][0][changed] = 99 if changed == "line" else "f" * 64
    monkeypatch.setattr(server, "_atlas", lambda **kwargs: {"MAIN": project})
    actual = server._attach_test_source_snippets(root, result, import_excerpts=excerpts)
    assert actual["impacted_tests"][0]["source_snippets"] == []
    assert actual["impacted_tests"][1]["source_snippet_status"] == "included"


def test_package_jest_default_and_named_imports_have_static_witnesses(jest_repo):
    record = capture(jest_repo)
    assert record["status"] == "captured" and record["test_files"] == 3
    assert set(record["declarations"]) == {"package.json"}
    result = jest_impact(jest_repo)
    observed = {row["repo_relative_path"]: row for row in result["impacted_tests"]}
    assert set(observed) == {"test/first-test.js", "test/second-test.js"}
    for name, line in (("first", 2), ("second", 1)):
        row = observed["test/" + name + "-test.js"]
        loc, = row["declared_import_locations"]
        assert loc["line"] == line and loc["column"] > 1
        assert row["candidate_evidence"]["test_execution"] == "not_run_by_sage"
    assert not jest_impact(jest_repo, "other.js")["impacted_tests"]


@pytest.mark.parametrize("sibling", ["Widget.jsx", "Widget.ts", "Widget"])
def test_package_jest_ambiguous_unindexed_sibling(jest_repo, sibling):
    capture(jest_repo)
    path = jest_repo[0] / "src" / sibling
    if sibling == "Widget":
        path.mkdir()
    else:
        path.write_text("export default 0\n")
    for recapture in (False, True):
        if recapture:
            capture(jest_repo)
        rows = jest_impact(jest_repo)["impacted_tests"]
        assert [row["repo_relative_path"] for row in rows] == ["test/second-test.js"]


@pytest.mark.parametrize("change,remaining", [("package.json", 0), ("src/Widget.js", 0),
                                            ("test/first-test.js", 1), ("jest.config.js", 0)])
def test_package_jest_live_drift(jest_repo, change, remaining):
    capture(jest_repo)
    (jest_repo[0] / change).write_text("{}\n")
    result = jest_impact(jest_repo)
    assert len(result["impacted_tests"]) == remaining
    assert result["declared_test_import_coverage"]["status"] in {"partial_stale", "unavailable"}


@pytest.mark.parametrize("config", [{"testRegex": ".*"}, {"roots": ["<rootDir>/../test"]},
                                    {"moduleNameMapper": {}}, {"projects": ["<rootDir>"]}])
def test_package_jest_unknown_scope_or_resolution(jest_repo, config):
    path = jest_repo[0] / "package.json"
    data = json.loads(path.read_text())
    data["jest"].update(config)
    path.write_text(json.dumps(data))
    assert capture(jest_repo)["status"] == "unavailable"
    assert not jest_impact(jest_repo)["impacted_tests"]


@pytest.mark.parametrize("invalid", ['{"jest":{},"jest":{}}', "[" * 2048 + "]" * 2048],
                         ids=["duplicate_key", "deep_nesting"])
def test_package_jest_unreadable_declaration_is_bounded(jest_repo, invalid):
    (jest_repo[0] / "package.json").write_text(invalid)
    assert capture(jest_repo)["status"] == "unavailable"
    assert not jest_impact(jest_repo)["impacted_tests"]


def impact(repo):
    root, project = repo
    return find_impacted_tests("MAIN::src/vanilla.ts", atlas={"MAIN": project}, circular_deps={}, live_root=root)


def test_direct_value_imports_are_located_and_deduplicated(repo):
    record = capture(repo)
    assert record["status"] == "captured" and record["test_files"] == 2
    result = impact(repo)
    row, = result["impacted_tests"]
    assert row["repo_relative_path"] == "tests/store.test.tsx"
    assert [loc["line"] for loc in row["declared_import_locations"]] == [2, 3]
    assert row["candidate_evidence"]["relation"] == "direct_import"
    assert row["candidate_evidence"]["test_execution"] == "not_run_by_sage"
    assert "atlas_node" not in row
    assert set(repo[1]["files"]) == {"vanilla.ts"}


@pytest.mark.parametrize("drift", ["tests/store.test.tsx", "src/vanilla.ts", "vitest.config.mts", "tsconfig.json"])
def test_changed_or_deleted_inputs_suppress_links(repo, drift):
    capture(repo)
    (repo[0] / drift).unlink()
    result = impact(repo)
    assert not result["impacted_tests"]
    assert result["declared_test_import_coverage"]["status"] in {"partial_stale", "unavailable"}


@pytest.mark.parametrize("targets", [["./src/*.ts", "./other/*.ts"], ["../src/*.ts"]])
def test_ambiguous_and_escaping_aliases_are_unresolved(repo, targets):
    config = repo[0] / "tsconfig.json"
    data = json.loads(config.read_text(encoding="utf8"))
    data["compilerOptions"]["paths"]["example/*"] = targets
    config.write_text(json.dumps(data), encoding="utf8")
    capture(repo)
    result = impact(repo)
    assert not result["impacted_tests"]
    assert result["declared_test_import_coverage"]["status"] == "partial_unresolved"


@pytest.mark.parametrize("kind", ["second_config", "nested_config", "budget", "unsafe_root", "dynamic_dir"])
def test_incomplete_inventory_is_not_published_as_empty_success(repo, kind):
    root, _ = repo
    config = root / "vitest.config.mts"
    if kind == "second_config":
        (root / "vitest.config.ts").write_bytes(config.read_bytes())
    elif kind == "nested_config":
        (root / "tests/tsconfig.json").write_text("{}", encoding="utf8")
    elif kind == "budget":
        (root / "tests/long.test.ts").write_bytes(b" " * (512 * 1024 + 1))
    else:
        config.write_text(config.read_text(encoding="utf8").replace(
            "'tests'", "'../other'" if kind == "unsafe_root" else "process.env.TEST_DIR"), encoding="utf8")
    assert capture(repo)["status"] == "unavailable"
    assert not impact(repo)["impacted_tests"]


def test_tsconfig_excluding_test_root_is_not_used_for_alias_evidence(repo):
    config = repo[0] / "tsconfig.json"
    data = json.loads(config.read_text(encoding="utf8"))
    data["exclude"] = ["tests"]
    config.write_text(json.dumps(data), encoding="utf8")
    assert capture(repo)["reason"] == "unsupported_exclusion_scope"
    assert not impact(repo)["impacted_tests"]


def test_old_snapshot_preserves_naming_candidates_and_marks_supplement_unknown(repo):
    repo[1]["files"]["vanilla.test.ts"] = {"workspace_rel": "src/vanilla.test.ts"}
    result = impact(repo)
    assert result["declared_test_import_coverage"]["reason"] == "no_supported_inventory"
    assert [row["file"] for row in result["impacted_tests"]] == ["vanilla.test.ts"]


@pytest.fixture
def barrel(repo):
    root, project = repo
    for file, content in {
        "index.ts": "export * from './vanilla.ts'\nexport * from './other.ts'\n",
        "other.ts": "export const other = 1\n",
    }.items():
        p = root / "src" / file
        p.write_text(content, encoding="utf8")
        project["files"][file] = {"workspace_rel": "src/" + file, "hash": hashlib.sha256(p.read_bytes()).hexdigest()}
    for name, statement in {
        "barrel": "import { createStore as make } from 'example/index'",
        "sibling": "import { other as createStore } from 'example/index'",
        "typeonly": "import type { createStore } from 'example/index'",
        "both": "import {createStore} from 'example/vanilla';\nimport {createStore as make} from 'example/index'",
    }.items():
        (root / "tests" / (name + ".test.ts")).write_text(statement, encoding="utf8")
    return repo


def change_indexed(repo, file, content):
    path = repo[0] / "src" / file
    path.write_text(content, encoding="utf8")
    repo[1]["files"][file]["hash"] = hashlib.sha256(path.read_bytes()).hexdigest()


def test_star_route_matches_exported_name_and_preserves_stronger_direct_link(barrel):
    inventory = capture(barrel)
    route = next(r for r in inventory["reexports"]["routes"] if r["name"] == "createStore")
    assert set(route["witnesses"]) == {"src/index.ts", "src/vanilla.ts", "src/other.ts"}
    rows = {r["file"]: r for r in impact(barrel)["impacted_tests"]}
    assert set(rows) == {"tests/store.test.tsx", "tests/barrel.test.ts", "tests/both.test.ts"}
    row = rows["tests/barrel.test.ts"]
    assert row["candidate_evidence"]["relation"] == "transitive_dependency" and "atlas_node" not in row
    point, = row["declared_import_locations"]
    link = point["via_reexport"]
    assert (point["line"], link["export_line"], link["declaration_line"]) == (1, 1, 1)
    assert (link["entry"], link["source"], link["name"]) == ("src/index.ts", "src/vanilla.ts", "createStore")
    both = rows["tests/both.test.ts"]
    assert both["static_relation"] == "direct_import" and len(both["declared_import_locations"]) == 2


def test_named_export_alias_takes_precedence_over_unrelated_stars(barrel):
    change_indexed(barrel, "index.ts", "export {createStore as build} from './vanilla.ts'\nexport * from './other.ts'\n")
    change_indexed(barrel, "other.ts", "export const build = 2\n")
    (barrel[0] / "tests/barrel.test.ts").write_text("import { build as run } from 'example/index'", encoding="utf8")
    capture(barrel)
    row = next(r for r in impact(barrel)["impacted_tests"] if r["file"] == "tests/barrel.test.ts")
    link = row["declared_import_locations"][0]["via_reexport"]
    assert (link["name"], link["source_name"]) == ("build", "createStore")


@pytest.mark.parametrize("file,body", [
    ("other.ts", "export const createStore = 2"),
    ("other.ts", "export * from './unindexed.ts'"),
    ("index.ts", "export * from './vanilla.ts'; export * from 'external'"),
    ("index.ts", "export type {createStore} from './vanilla.ts'"),
    ("index.ts", "export const createStore = 2; export * from './vanilla.ts'"),
    ("index.ts", "export * from './missing/../vanilla.ts'"),
    ("vanilla.ts", "export declare const createStore: number"),
])
def test_uncertain_or_shadowed_export_has_no_implementation_link(barrel, file, body):
    change_indexed(barrel, file, body)
    capture(barrel)
    rows = {r["file"]: r for r in impact(barrel)["impacted_tests"]}
    assert "tests/barrel.test.ts" not in rows
    assert rows["tests/store.test.tsx"]["static_relation"] == "direct_import"


@pytest.mark.parametrize("file", ["index.ts", "other.ts", "vanilla.ts"])
def test_live_change_to_any_witness_invalidates_route(barrel, file):
    capture(barrel)
    (barrel[0] / "src" / file).write_text("export const createStore = 2\n", encoding="utf8")
    result = impact(barrel)
    assert all(row["file"] != "tests/barrel.test.ts" for row in result["impacted_tests"])
    assert (result["declared_test_import_coverage"].get("reexports") == "partial_stale"
            or result["declared_test_import_coverage"]["status"] == "unavailable")


def test_old_direct_only_inventory_keeps_direct_results(barrel):
    record = capture(barrel)
    record.pop("reexports")
    for row in record["imports"]:
        row.pop("names", None)
    result = impact(barrel)
    assert result["declared_test_import_coverage"]["reexports"] == "unavailable"
    assert {r["file"] for r in result["impacted_tests"]} == {"tests/both.test.ts", "tests/store.test.tsx"}


def test_invalid_optional_route_keeps_only_direct_evidence(barrel):
    record = capture(barrel)
    routes = record["reexports"]["routes"]
    routes.append(dict(routes[0]))
    result = impact(barrel)
    assert result["declared_test_import_coverage"]["reexports"] == "invalid_inventory"
    assert {r["file"] for r in result["impacted_tests"]} == {"tests/both.test.ts", "tests/store.test.tsx"}


@pytest.fixture
def root_project(barrel):
    root, project = barrel
    project["project"]["root"] = str(root)
    project["files"] = {meta["workspace_rel"]: meta for meta in project["files"].values()}
    return root, project


def test_repository_root_main_resolves_reexport_and_rechecks_witnesses(root_project):
    root, _ = root_project
    capture(root_project)
    result = impact(root_project)
    rows = {row["file"]: row for row in result["impacted_tests"]}
    assert set(rows) == {"tests/store.test.tsx", "tests/barrel.test.ts", "tests/both.test.ts"}
    point, = rows["tests/barrel.test.ts"]["declared_import_locations"]
    assert (point["line"], point["via_reexport"]["entry"], point["via_reexport"]["source"]) == (
        1, "src/index.ts", "src/vanilla.ts")
    assert rows["tests/both.test.ts"]["static_relation"] == "direct_import"
    (root / "src/index.ts").write_text("export {}\n", encoding="utf8")
    changed = impact(root_project)
    assert changed["declared_test_import_coverage"]["reexports"] == "partial_stale"
    assert {row["file"] for row in changed["impacted_tests"]} == {"tests/store.test.tsx", "tests/both.test.ts"}


def test_repository_root_main_keeps_declared_test_tree_out_of_source_targets(root_project):
    root, project = root_project
    path = "tests/helper.ts"
    (root / path).write_text("export const createStore = 1\n", encoding="utf8")
    project["files"][path] = {"workspace_rel": path, "hash": hashlib.sha256((root / path).read_bytes()).hexdigest()}
    cfg = root / "tsconfig.json"
    data = json.loads(cfg.read_text(encoding="utf8"))
    data["compilerOptions"]["paths"]["test-helper"] = ["./" + path]
    cfg.write_text(json.dumps(data), encoding="utf8")
    (root / "tests/barrel.test.ts").write_text("import { createStore } from 'test-helper'", encoding="utf8")
    record = capture(root_project)
    assert record["status"] == "captured" and record["unresolved_imports"] == 1
    assert all(row["source"] != path for row in record["imports"])


def test_brief_distinguishes_missing_inventory_from_a_captured_empty_result(root_project):
    from tools.mcp import server

    root, project = root_project
    for test_file in (root / "tests").iterdir():
        test_file.write_text("export {}\n", encoding="utf8")
    capture(root_project)
    complete = impact(root_project)
    assert complete["impacted_tests"] == []
    brief = server._render_test_impact_brief(complete)
    assert 'declared_test_import_coverage: {"status": "captured"' in brief
    assert "impacted_test_count: 0" in brief
    project.pop(KEY)
    missing = impact(root_project)
    assert missing["impacted_tests"] == []
    expected = 'declared_test_import_coverage: {"status": "unavailable", "reason": "no_supported_inventory"}'
    assert expected in server._render_test_impact_brief(missing)
    oversized = server._render_test_impact_brief({**missing, "analysis_root": "long-path/" * 4096})
    assert 'status: "context_budget_exceeded"' in oversized and expected in oversized


def test_root_project_rejects_conflicting_test_configs(root_project):
    root, _ = root_project
    (root / "vitest.config.ts").write_bytes((root / "vitest.config.mts").read_bytes())
    assert capture(root_project)["reason"] == "ambiguous_test_config"
    result = impact(root_project)
    assert result["impacted_tests"] == []
    assert result["declared_test_import_coverage"]["status"] == "unavailable"


def test_nested_project_rejects_a_test_root_overlapping_its_source_root(repo):
    root, _ = repo
    config = root / "vitest.config.mts"
    config.write_text(config.read_text(encoding="utf8").replace("dir:'tests'", "dir:'src'"), encoding="utf8")
    assert capture(repo)["reason"] == "overlapping_project"


@pytest.fixture(scope="session", autouse=True)
def _observe_synthetic_node_children():
    """Optional operator resource accounting, separate from assertions/admission."""
    import os
    import subprocess
    from pathlib import Path
    from tools.core.unmanaged_atomic_io import native_filesystem_path
    output = os.environ.get("SAGE_TEST_NODE_COUNTER_PATH")
    if not output:
        yield
        return
    path = Path(output).resolve()
    root = Path(__file__).resolve().parents[2] / "output/reports"
    if not path.is_relative_to(root.resolve()) or path.exists():
        raise ValueError("invalid_test_node_counter_path")
    counter = {"Node_children": 0}
    def save():
        Path(native_filesystem_path(path)).write_text(json.dumps(counter))
    save()
    original = subprocess.Popen
    def observe(command, *args, **kwargs):
        process = original(command, *args, **kwargs)
        if isinstance(command, (list, tuple)) and command and Path(str(command[0])).stem.lower() == "node":
            counter["Node_children"] += 1
            save()
        return process
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(subprocess, "Popen", observe)
        yield
    save()


@pytest.fixture(params=["jest", "vitest"])
def case_query_repo(request):
    bundle = request.getfixturevalue("jest_repo" if request.param == "jest" else "repo")
    root, project = bundle
    runner = request.param
    suite = "test/first-test.js" if runner == "jest" else "tests/store.test.tsx"
    prefix = ("import Widget from '../src/Widget';\n" if runner == "jest" else
              "import {expect, it, describe} from 'vitest';\nimport {createStore} from 'example/vanilla';\n")
    body = """describe('group', () => {
it('keeps Identity', () => { expect(1).not.toBe(2) });
it('changes identity', () => { expect(1).toBe(1) });
it('empty identity', () => { const value = 1 });
it('unrelated', () => { expect(1).toBe(1) });
});\n"""
    (root / suite).write_text(prefix + body, encoding="utf-8")
    capture(bundle)
    return root, project, runner, suite


def _case_query_result(bundle, query, **extra):
    from tools.core.declared_test_imports import import_observations
    root, project, runner, suite = bundle
    field = "jest_suite" if runner == "jest" else "vitest_suite"
    return import_observations(project, "Widget.js" if runner == "jest" else "vanilla.ts",
        live_root=root, import_excerpts={}, case_query=query, **{field: suite}, **extra)[1][runner + "_assertions"]


@pytest.mark.parametrize("query,expected_matches,expected_records", [(" IDENTITY ", 3, 2), (".*", 0, 0), ("empty identity", 1, 0)])
def test_case_query_literal_selection_is_typed_bounded_and_source_only(case_query_repo, query, expected_matches, expected_records):
    from tools.core.artifact_validator import ensure_against_schema
    from pathlib import Path
    result = _case_query_result(case_query_repo, query)
    lookup = result["case_lookup"]
    assert lookup["selector_kind"] == "literal_title_substring_v1"
    assert lookup["query"] == query.strip(" ") and "title" not in lookup
    assert len(lookup["matches"]) == expected_matches and len(result["records"]) == expected_records
    assert lookup["status"] == ("found" if expected_matches else "not_found_in_supported_syntax")
    assert result["execution"] == "not_run_by_sage"
    if expected_records: assert result["records"][0]["code"] == "expect(1).not.toBe(2)"
    runner = case_query_repo[2]
    ensure_against_schema(Path(__file__).resolve().parents[2] / "config/schemas/test_impact_report.schema.json",
                          "case-query", {"target": "MAIN::fixture", "impacted_tests": [],
                                         "declared_test_import_coverage": {runner + "_assertions": result}})


def test_case_query_uses_one_verified_buffer_and_one_assertion_child(case_query_repo, monkeypatch):
    from tools.core import declared_test_imports as owner
    root, _, _, suite = case_query_repo
    reads = []; parses = []
    read = owner._verified_bytes; parse = owner._inspect_suite_assertions
    def observe_read(root, path, *args, **kwargs):
        reads.append(path); return read(root, path, *args, **kwargs)
    def observe_parse(data, *args, **kwargs):
        parses.append((data, kwargs)); return parse(data, *args, **kwargs)
    monkeypatch.setattr(owner, "_verified_bytes", observe_read)
    monkeypatch.setattr(owner, "_inspect_suite_assertions", observe_parse)
    result = _case_query_result(case_query_repo, "identity")
    assert reads.count(suite) == len(parses) == 1
    assert parses[0][0] == (root / suite).read_bytes()
    assert result["test_sha256"] == hashlib.sha256(parses[0][0]).hexdigest()


@pytest.mark.parametrize("bad,extra", [
    (None, {}), (False, {}), (1, {}), (" ", {}), ("x"*121, {}), ("x\n", {}),
    ("x\t", {}), ("x\u202e", {}), ("x\ud800", {}), ("x", {"jest_case_title": "title"}),
    ("x", {"vitest_case_title": "title"}), ("x", {"vitest_suite": "tests/other.ts"}),
    ("x", {"jest_suite": ""}), ("x", {"jest_suite": "../outside.js"}),
])
def test_case_query_invalid_request_refuses_before_source_or_child(bad, extra, monkeypatch):
    from tools.core import declared_test_imports as owner
    monkeypatch.setattr(owner, "_verified_bytes", lambda *a, **k: pytest.fail("Invalid selector read source"))
    monkeypatch.setattr(owner, "_inspect_suite_assertions", lambda *a, **k: pytest.fail("Invalid selector started parser"))
    args = {"jest_suite": "test/unit.js", **extra}
    with pytest.raises(ValueError, match="invalid_case_query"):
        owner.import_observations({}, "x", case_query=bad, **args)


@pytest.mark.parametrize("damage", ["missing", "extra", "mode", "limit", "boolean"])
def test_case_query_optional_policy_refuses_only_requested_mode(monkeypatch, damage):
    import copy
    from tools.core import test_impact_profiles as policy
    from tools.core.declared_test_imports import prepare_case_query
    data = copy.deepcopy(policy.load_test_impact_profiles())
    row = data["evidence_policy"]["case_query_policy"]
    if damage == "missing": data["evidence_policy"].pop("case_query_policy")
    elif damage == "extra": row["runtime"] = True
    elif damage == "mode": row["matching"] = "regex"
    elif damage == "limit": row["maximum_query_codepoints"] = 121
    else: row["version"] = True
    monkeypatch.setattr(policy, "load_test_impact_profiles", lambda: data)
    assert prepare_case_query("") is None
    with pytest.raises(ValueError, match="case_query_policy_unavailable"):
        prepare_case_query("x", jest_suite="test/unit.js")


def test_case_query_stale_suite_cannot_reach_assertion_parser(case_query_repo, monkeypatch):
    from tools.core import declared_test_imports as owner
    root, _, _, suite = case_query_repo
    (root / suite).write_text("changed source", encoding="utf-8")
    monkeypatch.setattr(owner, "_inspect_suite_assertions", lambda *a, **k: pytest.fail("Stale suite started parser"))
    result = _case_query_result(case_query_repo, "identity")
    assert result["records"] == [] and result["reason"].startswith("no_verified_declared_")


def test_case_query_api_is_optional_and_invalid_request_precedes_target_read(monkeypatch):
    import ast
    from tools.mcp import server
    from tools import validate_mcp_agent_surface as validator
    from pathlib import Path
    tree = ast.parse((Path(__file__).resolve().parents[2] / "tools/mcp/server.py").read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "get_test_impact")
    assert validator._test_impact_signature_is_compatible(fn.args)
    parameter = next(n for n in fn.args.kwonlyargs if n.arg == "case_query")
    assert parameter.annotation.id == "str"
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda *a: pytest.fail("Invalid request resolved target"))
    result = json.loads(server.get_test_impact("APP::src/unit.ts", case_query="x"))
    assert result["status"] == "invalid_request" and result["reason"] == "invalid_case_query"


def test_case_query_brief_preserves_selector_and_assertion(case_query_repo):
    from tools.mcp import server
    from tools.core.agent_packet_budget import context_budget_profile
    result = _case_query_result(case_query_repo, "identity")
    payload = {"target": "MAIN::fixture", "impacted_tests": [],
               "declared_test_import_coverage": {"status": "captured", case_query_repo[2] + "_assertions": result}}
    brief = server._render_test_impact_brief(payload)
    assert "literal_title_substring_v1" in brief and "keeps Identity" in brief
    assert "expect(1).not.toBe(2)" in brief
    assert context_budget_profile(brief, budget_tokens=3000)["status"] == "pass"


@pytest.mark.parametrize("format", ["json", "brief"])
def test_case_query_public_mcp_threads_selector_to_real_matcher(case_query_repo, monkeypatch, format):
    from tools.mcp import server
    root, project, runner, suite = case_query_repo
    target = "Widget.js" if runner == "jest" else "vanilla.ts"
    seen = []
    def extract(raw_dir, target_file, **kwargs):
        seen.append(kwargs["case_query"])
        result = find_impacted_tests("MAIN::src/" + target, atlas={"MAIN": project}, circular_deps={},
            live_root=root, **{runner + "_suite": suite}, case_query=kwargs["case_query"])
        result["analysis_root"] = str(root)
        result["target_file"] = "src/" + target
        return result
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda value: root)
    monkeypatch.setattr(server, "_test_impact_from_raw", extract)
    # Source acquisition and same-buffer disclosure are proven by the real core controls.
    monkeypatch.setattr(server, "_attach_test_source_snippets", lambda raw, result, **kwargs: result)
    text = server.get_test_impact("MAIN::src/" + target, target_root=str(root), format=format,
                                 **{runner + "_suite": suite}, case_query="identity")
    assert seen == ["identity"]
    assert "literal_title_substring_v1" in text and "keeps Identity" in text
    assert "expect(1).not.toBe(2)" in text


def test_case_query_invalid_engine_request_precedes_atlas_load(monkeypatch):
    from tools.engines import test_impact_matcher as owner
    monkeypatch.setattr(owner, "load_atlas_data", lambda: pytest.fail("Invalid selector loaded Atlas"))
    with pytest.raises(ValueError, match="invalid_case_query"):
        owner.find_impacted_tests("MAIN::file.ts", case_query="x")


def test_case_query_caps_cases_and_assertions_independently(case_query_repo):
    root, project, runner, suite = case_query_repo
    prefix = ("import Widget from '../src/Widget';\n" if runner == "jest" else
              "import {it, expect} from 'vitest';\nimport {createStore} from 'example/vanilla';\n")
    (root / suite).write_text(prefix + "\n".join(
        "it('identity %d', () => { expect(1).toBe(1); expect(2).not.toBe(1) });" % i for i in range(15)), encoding="utf-8")
    capture((root, project))
    result = _case_query_result(case_query_repo, "identity")
    assert len(result["case_lookup"]["matches"]) == 8 and result["case_lookup"]["omitted"] == 7
    assert len(result["records"]) == 12 and result["omitted"] == 18


def test_case_query_schema_rejects_mixed_or_promoted_selectors(case_query_repo):
    import copy
    from tools.core.artifact_validator import validate_payload
    result = _case_query_result(case_query_repo, "identity")
    runner = case_query_repo[2]
    def errors(row):
        return validate_payload("test_impact_report", {"target": "MAIN::fixture", "impacted_tests": [],
            "declared_test_import_coverage": {runner + "_assertions": row}})
    assert not errors(result)
    for damage in ["hybrid", "missing_kind", "unknown_kind", "long_query", "runtime"]:
        row = copy.deepcopy(result)
        if damage == "hybrid": row["case_lookup"]["title"] = "identity"
        elif damage == "missing_kind": row["case_lookup"].pop("selector_kind")
        elif damage == "unknown_kind": row["case_lookup"]["selector_kind"] = "semantic"
        elif damage == "long_query": row["case_lookup"]["query"] = "x" * 121
        else: row["execution"] = "passed"
        assert errors(row), damage


@pytest.mark.parametrize("damage", ["empty", "limit", "exact_conflict"])
def test_case_query_child_refuses_invalid_descriptor(damage):
    from tools.core.declared_test_imports import _inspect_suite_assertions
    query = {"selector_kind": "literal_title_substring_v1", "query": "x", "maximum_query_codepoints": 120}
    if damage == "empty": query = {}
    elif damage == "limit": query["maximum_query_codepoints"] = 121
    result = _inspect_suite_assertions(b"it('x', () => {expect(1).toBe(1)})",
        "x" if damage == "exact_conflict" else "", runner="jest", suite="test/unit.js", case_query=query)
    assert result == {"reason": "invalid_case_query", "records": [], "omitted": 0}


@pytest.mark.parametrize("query,valid", [
    ("x" * 120, True), ("\U0001f600" * 120, True), (" " + "x" * 119 + " ", False),
    ("\u00a0", True), ("x\u2028", False), ("x\u2066", False),
])
def test_case_query_scalar_boundary_and_explicit_ascii_trim(query, valid):
    from tools.core.declared_test_imports import prepare_case_query
    if valid:
        result = prepare_case_query(query, jest_suite="test/unit.js")
        assert result["query"] == query
    else:
        with pytest.raises(ValueError, match="invalid_case_query"):
            prepare_case_query(query, jest_suite="test/unit.js")


@pytest.mark.parametrize("failure", ["decode", "json", "timeout", "os"])
def test_case_query_expected_parser_failure_stays_unavailable(failure, monkeypatch):
    from types import SimpleNamespace
    from tools.core import declared_test_imports as owner

    query = owner.prepare_case_query("identity", jest_suite="test/unit.js")
    calls = []
    monkeypatch.setattr(owner.shutil, "which", lambda name: "node-fixture")
    monkeypatch.setattr(owner.subprocess, "Popen", lambda *a, **k: pytest.fail("Simulated failure started a child"))
    def fail_or_return(command, **kwargs):
        calls.append((command, kwargs))
        if failure == "timeout":
            raise owner.subprocess.TimeoutExpired(command, timeout=10)
        if failure == "os":
            raise OSError("synthetic process failure")
        return SimpleNamespace(stdout="{")
    monkeypatch.setattr(owner.subprocess, "run", fail_or_return)
    data = b"\xff" if failure == "decode" else b"it('identity', () => {expect(1).toBe(1)})"
    result = owner._inspect_suite_assertions(data, "", runner="jest", suite="test/unit.js", case_query=query)
    assert result == {"reason": "parser_unavailable", "records": [], "omitted": 0}
    assert len(calls) == (0 if failure == "decode" else 1)
    if calls:
        request = json.loads(calls[0][1]["input"])
        assert request["case_query"] == query and request["text"] == data.decode("utf-8")
        assert calls[0][1]["timeout"] == 10 and calls[0][1]["check"] is True
