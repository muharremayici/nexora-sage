"""Generic single-file import admission and legacy/current consumer boundaries."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]


def parse_source(tmp_path, text, suffix=".ts"):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    source = tmp_path / ("admission" + suffix)
    source.write_bytes(text.encode("utf-8"))
    process = subprocess.run(
        [node, str(ROOT / "tools/engines/ast_sequencer.cjs"), str(source)],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert process.returncode == 0, process.stderr
    return json.loads(process.stdout)


def named(rows, name):
    return next(row for row in rows if row.get("name") == name)


def test_duplicate_imports_do_not_produce_bound_calls(tmp_path):
    text = ("import { first as invoke } from './adapter';\n"
            "import { second as invoke } from './adapter';\n"
            "export function run() { invoke(); }\n")
    evidence = named(parse_source(tmp_path, text), "run")["import_call_evidence"]
    assert evidence["status"] == "observed"
    assert evidence["calls"] == [], "Ambiguous imports must not inherit the last Map entry"


CASES = {
    "Named": ("import { value as namedCall } from './named';", "", "namedCall();", 1, 0, 0),
    "Default": ("import defaultCall from './default';", "", "defaultCall();", 1, 0, 0),
    "Namespace": ("import * as nsCall from './ns';", "", "nsCall.run();", 1, 0, 0),
    "Optional": ("import { value as optionalCall } from './optional';", "", "optionalCall?.();", 1, 0, 0),
    "StaticMember": ("import * as staticCall from './static';", "", "staticCall['run']();", 1, 0, 0),
    "TypeClause": ("import type { value as typeCall } from './type';", "", "typeCall();", 0, 0, 0),
    "TypeSpecifier": ("import { type value as specCall } from './type';", "", "specCall();", 0, 0, 0),
    "Shadow": ("import { value as shadowCall } from './shadow';", "shadowCall", "shadowCall();", 0, 0, 0),
    "DuplicateSame": ("import { value as sameCall } from './same'; import { value as sameCall } from './same';", "", "sameCall();", 0, 0, 0),
    "DuplicateKind": ("import mixedCall from './mixed'; import { value as mixedCall } from './mixed';", "", "mixedCall();", 0, 0, 0),
    "DuplicateNamespace": ("import * as dupNS from './same'; import * as dupNS from './same';", "", "dupNS.run();", 0, 0, 0),
    "Property": ("import { bus as propertyBus } from './bus';", "", "propertyBus.events.emit('ready');", 0, 0, 1),
    "PropertyDuplicate": ("import { bus as dupBus } from './bus'; import { bus as dupBus } from './bus';", "", "dupBus.events.emit('ready');", 0, 0, 0),
    "NestedEvent": ("import { bus as nestedBus } from './bus';", "", "const later=()=>{ nestedBus.emit('ready'); };", 1, 0, 0),
    "LocalArrow": ("import { value as arrowCall } from './arrow';", "", "const later=()=>{ arrowCall(); };", 0, 1, 0),
    "LocalArrowDuplicate": ("import { value as dupArrow } from './arrow'; import { other as dupArrow } from './arrow';", "", "const later=()=>{ dupArrow(); };", 0, 0, 0),
}


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    from tools.engines.generate_atlas import _normalize_polyglot_symbols, AST_CONTRACT_VERSION, _callable_index_coverage
    from tools.core.polyglot_imports import (
        extract_direct_import_binding_evidence, extract_module_root_import_call_evidence)
    text = "// π🚀 source only\n"
    for label, (imports, parameters, body, *_counts) in CASES.items():
        text += imports + "\n" + f"export function Case{label}({parameters}) {{ {body} }}\n"
    text += ("import * as RootCall from './root'; RootCall.init();\n"
             "import * as RootDup from './dup'; import * as RootDup from './dup'; RootDup.init();\n"
             "import { read as readSource } from './reader'; import { write as writeTarget } from './writer';\n"
             "function Companion() { function accept(v) { return writeTarget(v); }"
             "const invoke=async()=>{const result=await readSource(); if(result.ready){accept(result.ready);}}; }\n"
             "class Worker { run() { namedCall(); } }\n"
             "const object = { run() { namedCall(); } };\n"
             "throw new Error('Authored source is never executed');\n")
    raw = parse_source(tmp_path_factory.mktemp("import-admission"), text)
    from tools.core.returned_callable_source_contract import normalize_returned_coverage
    info = {
        "hash": hashlib.sha256(text.encode()).hexdigest(), "size": len(text.encode()),
        "language": "typescript", "loc": len(text.splitlines()), "ast_contract_version": AST_CONTRACT_VERSION,
        "parser_evidence": {"reported_by_adapter": True, "status": "observed", "parser_kind": "typescript_compiler_api"},
        "project_key": "MAIN", "atlas_rel_path": "admission.ts", "workspace_rel": "admission.ts",
        "repo_relative_path": "admission.ts", "target_ref": "MAIN::admission.ts",
        "symbols": _normalize_polyglot_symbols(raw, text, "typescript"),
        "direct_import_binding_evidence": extract_direct_import_binding_evidence(raw),
        "module_root_import_call_evidence": extract_module_root_import_call_evidence(raw),
        "callable_index_coverage": _callable_index_coverage(raw, text, hashlib.sha256(text.encode()).hexdigest()),
        "returned_callable_coverage": normalize_returned_coverage(raw, text, hashlib.sha256(text.encode()).hexdigest()),
    }
    return text, raw, info


@pytest.mark.parametrize("label", list(CASES))
def test_native_import_forms_share_admission(native, label):
    from tools.core.polyglot_imports import import_binding_admission_current
    evidence = named(native[1], "Case" + label)["import_call_evidence"]
    general, local, properties = CASES[label][3:]
    assert import_binding_admission_current(evidence)
    assert len(evidence["calls"]) == general
    assert len(evidence["local_arrow_import_call_evidence"]["records"]) == local
    assert len(evidence.get("property_event_evidence", {}).get("calls", [])) == properties
    if "Duplicate" in label:
        assert "ambiguous_import_binding" in evidence["limitations"]
    for row in evidence["calls"]:
        assert row["source"] and row["importedName"]
    assert evidence["runtime_execution"] == "not_established"


def test_module_root_and_independent_companions_are_retained(native):
    from tools.core.polyglot_imports import import_binding_admission_current
    root = native[2]["module_root_import_call_evidence"]
    assert [(row["localName"], row["member"]) for row in root["calls"]] == [("RootCall", "init")]
    assert "ambiguous_import_binding" in root["limitations"]
    companion = named(native[2]["symbols"], "Companion")
    assert companion["local_arrow_sink_parameter_use_evidence"]["records"][0]["status"] == "observed"
    assert companion["local_arrow_sink_forward_import_evidence"]["records"][0]["status"] == "observed"
    assert import_binding_admission_current(companion["import_call_evidence"])


@pytest.mark.parametrize("damage", ["root_missing", "root_wrong", "function_missing", "class_missing", "object_missing", "property_missing"])
def test_cache_refuses_legacy_carriers_only_when_relevant(native, damage, tmp_path):
    from tools.engines.generate_atlas import file_contract_is_current
    info = deepcopy(native[2])
    assert file_contract_is_current(info)
    if damage.startswith("root"):
        lane = info["module_root_import_call_evidence"]
    elif damage == "function_missing":
        lane = named(info["symbols"], "CaseNamed")["import_call_evidence"]
    elif damage == "class_missing":
        lane = named(info["symbols"], "Worker")["member_details"][0]["import_call_evidence"]
    elif damage == "property_missing":
        lane = named(info["symbols"], "CaseProperty")["import_call_evidence"]["property_event_evidence"]
    else:
        from tools.engines.generate_atlas import _normalize_polyglot_symbols, _callable_index_coverage
        from tools.core.polyglot_imports import extract_module_root_import_call_evidence
        text = "import { run } from './object'; export const object = { run() { run(); } };"
        raw = parse_source(tmp_path, text)
        from tools.core.returned_callable_source_contract import normalize_returned_coverage
        info.update(hash=hashlib.sha256(text.encode()).hexdigest(), size=len(text.encode()),
                    loc=1, symbols=_normalize_polyglot_symbols(raw, text, "typescript"),
                    module_root_import_call_evidence=extract_module_root_import_call_evidence(raw),
                    callable_index_coverage=_callable_index_coverage(raw, text, hashlib.sha256(text.encode()).hexdigest()),
                    returned_callable_coverage=normalize_returned_coverage(raw, text, hashlib.sha256(text.encode()).hexdigest()))
        assert file_contract_is_current(info)
        lane = named(info["symbols"], "object")["initializer_member_evidence"]["members"][0]["import_call_evidence"]
    if damage == "root_wrong":
        lane["binding_admission_version"] = "future"
    else:
        lane.pop("binding_admission_version")
    assert not file_contract_is_current(info)
    assert info["ast_contract_version"] == native[2]["ast_contract_version"]


@pytest.mark.parametrize("revision", [None, "", True, 1, "future", "v1-unique-top-level-import-declaration"])
def test_currentness_is_explicit_not_a_source_hash(revision):
    from tools.core.polyglot_imports import import_binding_admission_current, IMPORT_BINDING_ADMISSION_VERSION
    assert import_binding_admission_current({"binding_admission_version": revision}) is (revision == IMPORT_BINDING_ADMISSION_VERSION)


@pytest.mark.parametrize("legacy", [False, True])
def test_focused_calls_do_not_requalify_legacy(native, legacy):
    from tools.core.state_flow import _focus_import_calls
    row = deepcopy(named(native[2]["symbols"], "CaseNamed"))
    if legacy:
        row["import_call_evidence"].pop("binding_admission_version")
    view = _focus_import_calls(row, row, 10, 100)
    assert view["runtime_execution"] == "not_established"
    if legacy:
        assert view["status"] == "unavailable" and not view["items"]
        assert view["reason"] == "legacy_import_binding_admission"
    else:
        assert view["status"] == "observed" and len(view["items"]) == 1


@pytest.mark.parametrize("legacy", [False, True])
def test_hook_and_mutation_consumers_require_current_admission(native, legacy):
    from tools.engines.state_flow_scanner import _bound_hook_import_calls
    from tools.engines.react_mutation_feedback import observed_hook_mutations
    text = native[0]
    row = deepcopy(named(native[2]["symbols"], "CaseNamed"))
    row.update(name="useExample", canonical_symbol_type="hook")
    row["import_call_evidence"]["calls"][0].update(source="@tanstack/react-query", importedName="useMutation")
    info = {"symbols": [row], "parser_evidence": {"status": "observed"}, "hash": hashlib.sha256(text.encode()).hexdigest()}
    if legacy:
        row["import_call_evidence"].pop("binding_admission_version")
    assert bool(_bound_hook_import_calls(info)) is not legacy
    assert bool(observed_hook_mutations(info, text)) is not legacy


@pytest.mark.parametrize("legacy", [False, True])
def test_search_legacy_materialized_rows_are_preserved_but_unqualified(native, tmp_path, legacy):
    from tools.core.artifact_store import ArtifactStore
    from tools.core.polyglot_imports import QUALIFIED_IMPORT_CALLS_CURRENT
    from tools.mcp import server
    store = ArtifactStore(tmp_path)
    store.db_manager.initialize_schema()
    store._save_atlas_to_sqlite({"MAIN": {"root_path": ".", "files": {"admission.ts": deepcopy(native[2])}}})
    with store.db_manager.get_connection() as conn:
        old_rows = conn.execute("SELECT COUNT(*) FROM symbol_search_qualified_import_calls").fetchone()[0]
        assert old_rows
        if legacy:
            conn.execute("UPDATE files SET qualified_import_call_search_status='recorded_qualified_calls'")
        else:
            assert conn.execute("SELECT qualified_import_call_search_status FROM files").fetchone()[0] == QUALIFIED_IMPORT_CALLS_CURRENT
    rows, coverage = server._find_qualified_import_call_search_matches("RootCall.init", "MAIN", tmp_path)
    assert bool(rows) is not legacy
    assert coverage["unprojected_files"] == int(legacy)
    with store.db_manager.get_connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM symbol_search_qualified_import_calls").fetchone()[0] == old_rows


def test_new_header_schema_preserves_legacy_as_legacy(native):
    import jsonschema
    from tools.core.polyglot_imports import import_binding_admission_current
    root = json.loads((ROOT / "config/schemas/atlas.schema.json").read_text(encoding="utf-8"))
    schema = {"$ref": "#/$defs/import_call_evidence", "$defs": root["$defs"]}
    evidence = deepcopy(named(native[2]["symbols"], "CaseNamed")["import_call_evidence"])
    jsonschema.validate(evidence, schema)
    evidence.pop("binding_admission_version")
    jsonschema.validate(evidence, schema)
    assert not import_binding_admission_current(evidence)
    evidence["binding_admission_version"] = "invented"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(evidence, schema)



@pytest.mark.parametrize("legacy", [None, "parent", "property"])
def test_property_event_view_keeps_legacy_unknown(native, legacy):
    from tools.core.state_flow import _focus_imported_property_event_calls
    row = deepcopy(named(native[2]["symbols"], "CaseProperty"))
    lane = row["import_call_evidence"]
    if legacy == "parent":
        lane.pop("binding_admission_version")
    elif legacy == "property":
        lane["property_event_evidence"].pop("binding_admission_version")
    target = {"atlas_ref": "MAIN::bus.ts", "source_hash": "b" * 64}
    selected = {"type": "Variable", "exported": True, "export_kind": "named", "name": "bus"}
    record = {"symbols": [row], "workspace_rel": "admission.ts", "hash": native[2]["hash"],
              "features": ["ParserEvidence:ImportedPropertyEventCallsV1"],
              "import_records": [{"source": "bus.ts", "raw_source": "./bus",
                                  "kind": "named", "scope": "top_level", "name": "bus"}]}
    view = _focus_imported_property_event_calls(
        [("admission.ts", record)], {"bus.ts": [target]}, selected, target, "MAIN", 10, 100)
    assert view["runtime_owner_binding"] == "not_established"
    if legacy:
        assert view["status"] == "incomplete_scan" and not view["items"]
        assert view["reason"] == "legacy_property_event_coverage_unavailable"
    else:
        assert view["status"] == "observed" and len(view["items"]) == 1


@pytest.fixture(scope="module")
def legacy_empty_native(tmp_path_factory):
    from tools.tests.workspace_source_fixtures import currentness_file_fixture
    text = "import type { value as typeCall } from './type'; export function CaseTypeClause() { typeCall(); }\n"
    raw = parse_source(tmp_path_factory.mktemp("legacy-empty"), text)
    return currentness_file_fixture(text, raw, relative_path="admission.ts")


def test_empty_legacy_file_can_reuse_without_becoming_current(legacy_empty_native):
    from tools.engines.generate_atlas import file_contract_is_current
    from tools.core.polyglot_imports import import_binding_admission_current
    from tools.core.state_flow import _focus_import_calls
    from tools.core.source_import_call_contract import KEY, ARGUMENT_KEY
    info = deepcopy(legacy_empty_native)
    row = named(info["symbols"], "CaseTypeClause")
    for lane in [info["module_root_import_call_evidence"], row["import_call_evidence"]]:
        lane.pop("binding_admission_version")
        lane["calls"] = []
    row.pop(KEY)
    row.pop(ARGUMENT_KEY)
    assert file_contract_is_current(info)
    assert not import_binding_admission_current(row["import_call_evidence"])
    assert _focus_import_calls(row, row, 10, 100)["status"] == "unavailable"


def test_legacy_parent_cannot_keep_current_argument_companion(legacy_empty_native):
    from tools.engines.generate_atlas import file_contract_is_current
    info = deepcopy(legacy_empty_native)
    row = named(info["symbols"], "CaseTypeClause")
    row["import_call_evidence"].pop("binding_admission_version")
    assert not file_contract_is_current(info)


def test_javascript_duplicate_binding_is_also_refused(tmp_path):
    text = "import {a as call} from './a'; import {b as call} from './a'; export function use(){call();}"
    lane = named(parse_source(tmp_path, text, ".js"), "use")["import_call_evidence"]
    assert lane["calls"] == [] and "ambiguous_import_binding" in lane["limitations"]


def test_parse_diagnostics_do_not_acquire_positive_bindings(tmp_path):
    raw = parse_source(tmp_path, "import { run } from './a'; export function broken( {")
    assert named(raw, "__file_meta__")["parserStatus"] != "observed"
    for row in raw:
        if isinstance(row.get("import_call_evidence"), dict):
            assert row["import_call_evidence"]["calls"] == []



def test_nested_import_cannot_borrow_top_level_binding(tmp_path):
    text = ("import { first as invoke } from './adapter'; "
            "export function run() { import { second as invoke } from './adapter'; invoke(); }")
    lane = named(parse_source(tmp_path, text), "run")["import_call_evidence"]
    assert lane["calls"] == []
    assert lane["status"] in {"observed", "unavailable"}



@pytest.mark.parametrize("legacy", [False, True])
def test_local_arrow_positive_legacy_requires_refresh(native, legacy):
    from tools.core.state_flow import _focus_local_arrow_import_calls
    from tools.engines.generate_atlas import file_contract_is_current
    info = deepcopy(native[2])
    row = named(info["symbols"], "CaseLocalArrow")
    if legacy:
        row["import_call_evidence"].pop("binding_admission_version")
    view = _focus_local_arrow_import_calls(info, row, 10, 100)
    assert bool(view["items"]) is not legacy
    if legacy:
        assert view["reason"] == "legacy_import_binding_admission"
        assert not file_contract_is_current(info)
    else:
        assert view["status"] == "observed" and file_contract_is_current(info)
