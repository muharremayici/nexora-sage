"""Checks for the source-bound public entry question in MCP impact reviews."""
import hashlib
import json

import pytest

from tools.core import public_entry_review as review


@pytest.fixture
def library(tmp_path, monkeypatch):
    folder = tmp_path / "ui"
    folder.mkdir()
    records = {}
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps({"main": "./ui/index.js"}), encoding="utf-8")

    def indexed(filename, text, symbols, imports=()):
        data = text.encode("utf-8")
        (folder / filename).write_bytes(data)
        records[filename] = {
            "project_key": "MAIN", "atlas_rel_path": filename, "workspace_rel": "ui/" + filename,
            "canonical_file_path": True, "hash": hashlib.sha256(data).hexdigest(),
            "ast_contract_version": review.AST_CONTRACT_VERSION,
            "parser_evidence": {"status": "observed", "parser_kind": "typescript_compiler_api",
                                "parser_diagnostic_count": 0},
            "symbols": symbols, "import_records": list(imports),
        }

    for name in ("Dialog", "Button", "Menu"):
        kind = "named" if name == "Dialog" else "default"
        prefix = "export " if kind == "named" else "export default "
        indexed(name + ".js", f"import React from 'react';\n{prefix}class {name} extends React.Component {{}}\n",
                [{"name": name, "canonical_symbol_type": "class", "extends": ["React.Component"],
                  "line": 2, "dependency_imports": [{"source": "react", "localName": "React", "kind": "default"}],
                  "exported": True, "export_kind": kind}])

    def barrel(names=("Button", "Menu"), extra=""):
        rows = [f"export {{ default as {n} }} from './{n}';" for n in names]
        indexed("index.js", "\n".join([*rows, extra]),
                [{"type": "ReExportedSymbol", "name": n, "line": i} for i, n in enumerate(names, 1)],
                [{"kind": "reexport", "source": n + ".js", "raw_source": "./" + n} for n in names])

    barrel()
    monkeypatch.setattr(review, "load_atlas_file_metadata", lambda _, project, rel: records.get(rel))
    digest = records["Dialog.js"]["hash"]
    impact = {"status": "ok", "path_projection_status": "resolved", "target_project": "MAIN",
              "direct_dependents_count": 0, "target_file": "ui/Dialog.js", "analysis_root": str(tmp_path),
              "target_path_status": {"resolved_node": "MAIN::Dialog.js", "target_abs": str(folder / "Dialog.js"),
                                     "source_snapshot_status": "ok", "drift_check_status": "match",
                                     "exists": True, "indexed": True, "inside_root": True,
                                     "live_file_hash": digest, "source_snapshot_hash": digest}}
    return tmp_path, records, impact, barrel


def test_literal_package_entry_is_a_question_with_two_source_witnesses(library):
    root, records, impact, _ = library
    result = review.public_entry_review(root, impact)
    assert result["entry"] == "ui/index.js"
    assert result["entry_sha256"] == records["index.js"]["hash"]
    assert [(p["name"], p["entry_line"]) for p in result["sibling_exports"]] == [("Button", 1), ("Menu", 2)]
    assert result["intent"] == "unknown" and result["mutation_proposed"] is False
    assert impact["direct_dependents_count"] == 0


@pytest.mark.parametrize("case", [
    "one_peer", "unresolved_peer", "non_react_peer", "named_only_peer", "internal_context",
    "already_exposed", "another_alias", "star_export", "extra_statement", "existing_consumer",
    "stale_candidate", "stale_entry", "stale_peer", "older_index", "incomplete_parser",
    "nested_package", "conditional_exports", "ambiguous_manifest", "unverified_mapping",
])
def test_ambiguous_or_unrelated_evidence_adds_no_advisory(library, case):
    root, records, impact, barrel = library
    if case == "one_peer":
        barrel(("Menu",))
    elif case == "unresolved_peer":
        records["index.js"]["import_records"].pop()
    elif case == "non_react_peer":
        records["Menu.js"]["symbols"][0]["dependency_imports"] = []
    elif case == "named_only_peer":
        records["Menu.js"]["symbols"][0]["export_kind"] = "named"
    elif case == "internal_context":
        records["Dialog.js"]["symbols"][0]["canonical_symbol_type"] = "metadata"
    elif case == "already_exposed":
        barrel(("Button", "Dialog", "Menu"))
    elif case == "another_alias":
        barrel(extra="export { Dialog as Popup } from './Dialog';")
    elif case == "star_export":
        barrel(extra="export * from './Dialog';")
    elif case == "extra_statement":
        barrel(extra="module.exports = additionalExports;")
    elif case == "existing_consumer":
        impact["direct_dependents_count"] = 1
    elif case == "stale_candidate":
        impact["target_path_status"]["drift_check_status"] = "mismatch"
    elif case in ("stale_entry", "stale_peer"):
        filename = "index.js" if case == "stale_entry" else "Menu.js"
        (root / "ui" / filename).write_text("// changed\n", encoding="utf-8")
    elif case == "older_index":
        records["index.js"].pop("ast_contract_version")
    elif case == "incomplete_parser":
        records["Dialog.js"]["parser_evidence"]["parser_diagnostic_count"] = 1
    elif case == "nested_package":
        (root / "ui" / "package.json").write_text("{}", encoding="utf-8")
    elif case == "conditional_exports":
        (root / "package.json").write_text('{"main":"ui/index.js","exports":"./other.js"}', encoding="utf-8")
    elif case == "ambiguous_manifest":
        (root / "package.json").write_text('{"main":"ui/index.js","main":"ui/index.js"}', encoding="utf-8")
    else:
        (root / "package.json").write_text('{"main":"dist/index.js"}', encoding="utf-8")
    assert review.public_entry_review(root, impact) is None


def test_only_referenced_literal_build_output_maps_to_the_barrel():
    package = {"main": "lib/cjs/index.js", "module": "lib/esm/index.js", "scripts": {
        "build": "npm run build:cjs && npm run build:esm", "build:cjs": "babel ui --out-dir lib/cjs",
        "build:esm": "cross-env BABEL_ENV=esm babel ui --out-dir lib/esm"}}
    assert review._declared_entry(package, "ui/index.js")["module"]["build_script"] == "build:esm"
    package["scripts"]["build"] = "npm run build:cjs"
    assert review._declared_entry(package, "ui/index.js") is None
    package["scripts"].update({"build": "npm run build:cjs && npm run build:esm && npm run build:other",
                               "build:other": "babel internal --out-dir lib/esm"})
    assert review._declared_entry(package, "ui/index.js") is None
