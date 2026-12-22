"""Source-bound React case observations through the normal Atlas/SQLite/MCP path."""
import json
from copy import deepcopy

import pytest

from tools.core import artifact_store, config
from tools.core.artifact_store import ArtifactStore
from tools.core.artifact_validator import validate_payload
from tools.core.test_impact_profiles import target_render_assertions
from tools.engines import generate_atlas as generator
from tools.mcp import server


SOURCE = """import {it as check, expect} from 'vitest';
import {render as mount, screen, fireEvent} from '@testing-library/react';
import Form from './Form';
import Other from './Other';
check('renders', () => {
    mount(<Form/>);
});
check('saves', async () => {
    mount(<Form/>);
    fireEvent.click(screen.getByRole('button', {name: 'Save'}));
    expect(await screen.findByText('Saved')).toBeVisible();
});
check('different component', async () => {
    mount(<Other/>);
    fireEvent.click(screen.getByRole('button', {name: 'Delete'}));
    expect(await screen.findByText('Removed')).toBeVisible();
});
check('unrelated assertion', () => {
    mount(<Form/>);
    expect(42).toBe(42);
});
check('comment', () => {
    // mount(<Form/>);
    expect(screen.getByText('Saved')).toBeVisible();
});
check('shadowed import', () => {
    mount(<Form/>);
    const screen = {};
    expect(screen.getByText('Saved')).toBeVisible();
});
check.skip('skipped', () => { mount(<Form/>); });
"""


@pytest.fixture(scope="module")
def indexed(tmp_path_factory):
    root = tmp_path_factory.mktemp("react-form")
    raw = tmp_path_factory.mktemp("react-output") / ".raw"
    raw.mkdir()
    (root / "package.json").write_text('{"name":"fixture","type":"module"}', encoding="utf8")
    (root / "Form.test.tsx").write_bytes(SOURCE.encode())
    for name in ("Form", "Other"):
        (root / (name + ".tsx")).write_text(
            f"export default function {name}() {{ return <form/>; }}", encoding="utf8")
    store = ArtifactStore(raw_dir=raw)
    store.use_sqlite = True
    store._ensure_schema()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(generator, "ROOT", root)
        mp.setattr(generator, "RAW_DIR", raw)
        mp.setattr(generator, "resolve_runtime_projects", lambda *a, **kw: {"MAIN": root})
        mp.setattr(generator, "configured_project_ownership_exclusions", lambda *a, **kw: {"MAIN": []})
        mp.setattr(generator, "load_previous_atlas", lambda: {})
        mp.setattr(generator, "ensure_output_dir", lambda: None)
        mp.setattr(generator, "save_json_atomic", lambda path, data, **kw: store.save_raw(path.stem, data, **kw))
        mp.setattr(generator, "DYNAMIC_CONFIG", {"use_sqlite": True})
        mp.setattr(artifact_store, "DYNAMIC_CONFIG", {"project_path_hints": {"MAIN": str(root)}})
        mp.setattr(artifact_store, "STORE", store)
        mp.setattr(config, "PROJECT_FILTER", [])
        atlas, _, _ = generator.generate_atlas(stale_projects=["MAIN"])
    return root, raw, atlas


def test_public_form_cases_keep_render_and_visible_result_distinct(indexed, monkeypatch):
    root, raw, atlas = indexed
    monkeypatch.setattr(server, "_raw_dir_for_target", lambda _: raw)
    args = {"target_file": "MAIN::Form.tsx", "target_root": str(root)}
    payload = json.loads(server.get_test_impact(**args, format="machine"))
    row = next(row for row in payload["impacted_tests"] if row["file"] == "Form.test.tsx")
    view = row["render_assertion_evidence"]
    assert view["execution"] == "unknown"
    assert view["source_hash"] == atlas["MAIN"]["files"]["Form.test.tsx"]["hash"]
    assert [case["observation"] for case in view["cases"]] == [
        "target_render_observed", "visible_result_assertion_after_click",
        "target_render_observed", "target_render_observed"]
    assert view["cases"][1] == {"observation": "visible_result_assertion_after_click", "case_line": 8,
                                "render_line": 9, "click_line": 10, "assertion_line": 11,
                                "button": "Save", "expected_text": "Saved"}
    assert row["candidate_evidence"]["changed_behavior"] == "not_established"
    assert validate_payload("test_impact_report", payload) == []
    brief = server.get_test_impact(**args, format="brief")
    assert '"cases_with_visible_result_assertion": 1' in brief and '"execution": "unknown"' in brief
    row["render_assertion_evidence"]["execution"] = "passed"
    assert validate_payload("test_impact_report", payload)


@pytest.mark.parametrize("damage", ["old_index", "changed_snapshot", "ambiguous_target", "missing_identity"])
def test_unbound_observations_stay_unknown(indexed, damage):
    _, _, atlas = indexed
    file = deepcopy(atlas["MAIN"]["files"]["Form.test.tsx"])
    digest, target = file["hash"], "Form.tsx"
    if damage == "old_index":
        del file["render_assertion_evidence"]
        assert not generator.file_contract_is_current(file)
    elif damage == "changed_snapshot":
        digest = "0" * 64
    elif damage == "ambiguous_target":
        file["import_records"].append({"kind": "default", "raw_source": "./Form", "source": "other/Form.tsx"})
    else:
        target = ""
    result = target_render_assertions(file, verified_source_hash=digest, target_module_path=target)
    assert (result["status"], result["execution"], result["cases"]) == ("unknown", "unknown", [])


def test_candidate_budget_clears_borrowed_observations(indexed):
    _, raw, _ = indexed
    old = {"status": "observed", "execution": "passed", "cases": [{"expected_text": "Old"}]}
    payload = {"target_project": "MAIN", "target_file": "Form.tsx",
               "impacted_tests": [{"project": "MAIN", "file": "Form.test.tsx", "render_assertion_evidence": old}]}
    result = server._attach_test_source_snippets(raw, payload, max_tests_with_snippets=0)
    view = result["impacted_tests"][0]["render_assertion_evidence"]
    assert view == {"status": "unknown", "reason": "context_budget_omitted", "execution": "unknown", "cases": []}
    assert old["execution"] == "passed"
