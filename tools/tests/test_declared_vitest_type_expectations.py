import hashlib

import pytest

from tools.core.artifact_validator import validate_payload
from tools.core.declared_test_imports import _inspect_suite_assertions
from tools.tests.test_declared_test_imports import _vitest_observation, capture, repo


def test_verified_type_expectations_preserve_case_locations_and_proof_boundary(repo):
    root, _ = repo
    suite = root / "tests/store.test.tsx"
    body = '''import { it, expect, expectTypeOf } from 'vitest'
import { createStore } from 'example/vanilla'
it('types', () => {
  const store = register(x => ({
    use: () => update(state => {
      expectTypeOf<
        Parameters<typeof state.set>[0]
      >().not.toMatchTypeOf<{ extra: number }>()
      expect(state).toBeDefined()
    }),
  }))
  expectTypeOf(store.getState()).toEqualTypeOf<{ extra: number }>()
  expect(store).toBeDefined()
})
'''
    suite.write_bytes(body.replace("\n", "\r\n").encode())
    capture(repo)
    index = _vitest_observation(repo)
    evidence = _vitest_observation(repo, "types")
    expected_case = {"case_path": ["types"], "case_line": 3, "supported_expectations": 3}
    assert index["case_index"]["matches"] == evidence["case_lookup"]["matches"] == [expected_case]
    assert index["records"] == []
    assert evidence["test_sha256"] == hashlib.sha256(suite.read_bytes()).hexdigest()
    negated, positive, ordinary = evidence["records"]
    assert negated["assertion_line"] == 6
    assert negated["type_expectation"] == {"matcher": "toMatchTypeOf", "negated": True,
                                           "end_line": 8, "location": "inline_callback"}
    assert "\n" in negated["code"] and "\r" not in negated["code"]
    assert positive["assertion_line"] == 12
    assert positive["type_expectation"] == {"matcher": "toEqualTypeOf", "negated": False,
                                            "end_line": 12, "location": "case_body"}
    assert ordinary["assertion_line"] == 13 and "type_expectation" not in ordinary
    assert evidence["execution"] == "not_run_by_sage" and evidence["changed_behavior"] == "not_established"
    payload = {"target": "vanilla.ts", "impacted_tests": [],
               "declared_test_import_coverage": {"vitest_assertions": evidence}}
    assert not validate_payload("test_impact_report", payload)
    payload["declared_test_import_coverage"] = {"jest_assertions": evidence}
    assert validate_payload("test_impact_report", payload)
    suite.write_text(body + "// edited", encoding="utf8")
    assert _vitest_observation(repo, "types")["records"] == []


@pytest.mark.parametrize(("binding", "statement"), [
    ("", "expectTypeOf<T>().toMatchTypeOf<T>()"),
    ("import { expectTypeOf } from 'another-library'", "expectTypeOf<T>().toMatchTypeOf<T>()"),
    ("import type { expectTypeOf } from 'vitest'", "expectTypeOf<T>().toMatchTypeOf<T>()"),
    ("import { expectTypeOf as helper } from 'vitest'", "helper<T>().toMatchTypeOf<T>()"),
    ("import { expectTypeOf } from 'vitest'",
     "const expectTypeOf = custom; expectTypeOf<T>().toMatchTypeOf<T>()"),
    ("import { expectTypeOf } from 'vitest'", "expectTypeOf<T>()?.toMatchTypeOf<T>()"),
    ("import { expectTypeOf } from 'vitest'", "expectTypeOf<T>().toBeAny()"),
    ("import { expectTypeOf } from 'vitest'", "expectTypeOf<T>().toEqualTypeOf(value)"),
    ("import { expectTypeOf } from 'vitest'", "const helper = () => { expectTypeOf<T>().toMatchTypeOf<T>() }"),
    ("import { expectTypeOf } from 'vitest'", "it('inner', () => { expectTypeOf<T>().toMatchTypeOf<T>() })"),
])
def test_unsupported_type_expectations_leave_ordinary_evidence_available(binding, statement):
    text = f'''import {{ it, expect }} from 'vitest'
{binding}
it('types', () => {{
  {statement}
  expect(value).toBeDefined()
}})
'''
    result = _inspect_suite_assertions(text.encode(), "types", runner="vitest", suite="types.test.ts")
    assert result["case_lookup"]["matches"][0]["supported_expectations"] == 1
    assert [r["code"] for r in result["records"]] == ["expect(value).toBeDefined()"]


def test_type_only_suite_counts_supported_observations_and_omissions():
    snippets = ["expectTypeOf<T>().toMatchTypeOf<U>()" for _ in range(14)]
    snippets.append("expectTypeOf<T>().toMatchTypeOf<" + "X" * 241 + ">()")
    text = "import { it, expectTypeOf } from 'vitest'\nit('types', () => {\n" + "\n".join(snippets) + "\n})"
    result = _inspect_suite_assertions(text.encode(), "types", runner="vitest", suite="types.test.ts")
    assert result["case_lookup"]["matches"][0]["supported_expectations"] == 14
    assert len(result["records"]) == 12 and result["omitted"] == 2
