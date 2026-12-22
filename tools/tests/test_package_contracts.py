from __future__ import annotations
from tools.tests.workspace_source_fixtures import _workspace_package_test_context

import json
import hashlib
from copy import deepcopy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

from tools.core.agent_command_contracts import target_package_script_command
from tools.core.package_contracts import build_package_public_contracts
from tools.core.package_contracts import _existing_source_entry_patterns
from tools.core import package_contracts
from tools.core.atlas_typescript_inputs import capture_auxiliary_inputs, auxiliary_input_policy
from tools.engines.dead_code_detector import DeadCodeDetector


class PackageContractAtlasTests(unittest.TestCase):
    def test_dead_code_cache_tracks_effective_entry_patterns(self):
        detector = DeadCodeDetector()
        def signature(patterns, manifest_hash):
            return detector._project_atlas_signature({
                "files": {"a.ts": {}, "b.ts": {}},
                "public_contracts": {"entry_patterns": patterns, "enclosing_package_entry": {
                    "manifest_sha256": manifest_hash}},
            })
        assert signature(["a.ts"], "first") != signature(["b.ts"], "second")
        assert signature(["a.ts"], "first") != signature([], "removed")
        assert signature(["a.ts", "b.ts", "a.ts"], "first") == signature(["b.ts", "a.ts"], "reformatted")

    def test_enclosing_export_binds_only_the_indexed_literal_to_manifest_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "src"
            project.mkdir()
            (project / "entry.ts").touch()
            manifest = b'\xef\xbb\xbf{"private":true,"exports":{".":"./src/entry.ts"}}\r\n'
            (root / "package.json").write_bytes(manifest)
            entry = package_contracts.read_enclosing_package_entry(root, project)
            assert entry == {"workspace_manifest": "package.json",
                             "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                             "exports_target": "./src/entry.ts", "project_file": "entry.ts"}
            contracts = {"entry_patterns": ["local.js"], "packages": []}
            assert package_contracts.bind_enclosing_package_entry(contracts, {"sibling.ts": {}}, entry) is contracts
            bound = package_contracts.bind_enclosing_package_entry(contracts, {"entry.ts": {}}, entry)
            assert bound["entry_patterns"] == ["entry.ts", "local.js"]
            assert package_contracts.bind_enclosing_package_entry(bound, {"entry.ts": {}}, entry) is bound
            assert package_contracts.bind_enclosing_package_entry(bound, {}, entry) == contracts
            assert package_contracts.bind_enclosing_package_entry(bound, {"entry.ts": {}}, None) == contracts
            bound["packages"] = [{"entry_patterns": ["entry.ts"]}]
            assert package_contracts.bind_enclosing_package_entry(bound, {}, None)["entry_patterns"] == ["entry.ts", "local.js"]

    def test_enclosing_export_refuses_ambiguous_or_unowned_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "src"
            project.mkdir()
            (project / "entry.ts").touch()
            (project / "entry.d.ts").touch()
            manifest = root / "package.json"
            literal = "./src/entry.ts"
            for value in ({"import": literal}, [literal], {"./api": literal}, "./src/*.ts",
                          "./src/../src/entry.ts", "./src/entry.d.ts", "./src/missing.ts",
                          "./lib/entry.ts", "src/entry.ts", "./src//entry.ts", "./src/./entry.ts"):
                with self.subTest(value=value):
                    manifest.write_text(json.dumps({"exports": value}), encoding="utf-8")
                    assert package_contracts.read_enclosing_package_entry(root, project) is None
            for invalid in (b'{', b'{"exports":null,"exports":"./src/entry.ts"}'):
                manifest.write_bytes(invalid)
                assert package_contracts.read_enclosing_package_entry(root, project) is None
            manifest.write_text(json.dumps({"exports": literal}), encoding="utf-8")
            assert package_contracts.read_enclosing_package_entry(project, project) is None
            (project / "package.json").touch()
            assert package_contracts.read_enclosing_package_entry(root, project) is None

    def test_enclosing_export_refuses_nearer_package_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "src"
            nested = project / "lib"
            nested.mkdir(parents=True)
            target = nested / "entry.js"
            target.touch()
            (root / "package.json").write_text('{"exports":"./src/lib/entry.js"}', encoding="utf-8")
            assert package_contracts.read_enclosing_package_entry(root, project)["project_file"] == "lib/entry.js"
            (nested / "package.json").touch()
            assert package_contracts.read_enclosing_package_entry(root, project) is None

    def test_enclosing_export_refuses_linked_entry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "src"
            project.mkdir()
            other = root / "other.js"
            other.touch()
            try:
                (project / "entry.js").symlink_to(other)
            except OSError as exc:
                self.skipTest(f"Symlink unavailable: {exc}")
            (root / "package.json").write_text('{"exports":"./src/entry.js"}', encoding="utf-8")
            assert package_contracts.read_enclosing_package_entry(root, project) is None

    def _bound_contracts(self, root, payload):
        manifest = root / "package.json"
        manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        auxiliary = capture_auxiliary_inputs(root, [(str(manifest), manifest.name, manifest.name)])
        return build_package_public_contracts(root, [manifest], auxiliary_inputs=auxiliary), auxiliary

    def test_target_package_commands_preserve_declared_package_manager(self):
        self.assertEqual(
            target_package_script_command({"packageManager": "pnpm@10.26.0"}, ".", "test"),
            'pnpm --dir "." run test',
        )
        self.assertEqual(
            target_package_script_command({"packageManager": "yarn@4.0.0"}, "packages/ui", "lint"),
            'yarn --cwd "packages/ui" run lint',
        )
        self.assertEqual(
            target_package_script_command({}, ".", "build"),
            'npm --prefix "." run build',
        )

    def test_package_entrypoints_are_normalized_for_atlas_storage(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            package_dir = root / "packages" / "ui"
            package_dir.mkdir(parents=True)
            manifest = package_dir / "package.json"
            manifest.write_text(
                json.dumps(
                    {
                        "name": "@example/ui",
                        "exports": {".": "./src/index.ts", "./theme": "./src/theme.ts"},
                        "typesVersions": {"*": {"theme": ["src/theme-augmentation.d.ts"]}},
                        "sideEffects": ["src/register.ts"],
                    }
                ),
                encoding="utf-8",
            )

            contracts = build_package_public_contracts(root, [manifest])

            self.assertEqual(contracts["source"], "package_manifests")
            self.assertEqual(contracts["packages"][0]["manifest"], "packages/ui/package.json")
            self.assertIn("packages/ui/src/index.ts", contracts["entry_patterns"])
            self.assertIn("packages/ui/src/theme-augmentation.d.ts", contracts["entry_patterns"])
            self.assertIn("packages/ui/src/register.ts", contracts["entry_patterns"])

    def test_dead_code_consumes_atlas_contract_without_filesystem_scan(self):
        detector = DeadCodeDetector()
        project_data = {
            "public_contracts": {
                "source": "package_manifests",
                "entry_patterns": ["src/index.ts"],
                "packages": [{"manifest": "package.json"}],
            }
        }

        self.assertTrue(detector._is_package_public_export_surface("MISSING_PROJECT", "src/index.ts", project_data))
        self.assertEqual(detector._package_scan_stats["MISSING_PROJECT"]["source"], "atlas_public_contracts")


    def test_wildcard_source_projection_requires_matching_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "src" / "icons").mkdir(parents=True)
            # A directory with a source suffix is not a source file.
            (root / "src" / "icons" / "directory.ts").mkdir()
            exports = {"./icons/*": "./dist/icons/*.js", "./missing/*": "./dist/missing/*.js"}
            self.assertEqual(_existing_source_entry_patterns(root, "packages/ui", exports), set())

            (root / "src" / "icons" / "check.tsx").write_text("export const check = true;", encoding="utf-8")
            self.assertEqual(_existing_source_entry_patterns(root, "packages/ui", exports),
                             {"packages/ui/src/icons/*.*"})
            (root / "icons").mkdir()
            (root / "icons" / "check.js").write_text("export const check = true;", encoding="utf-8")
            self.assertEqual(_existing_source_entry_patterns(root, "packages/ui", exports),
                             {"packages/ui/src/icons/*.*", "packages/ui/icons/*.*"})

    def test_missing_wildcard_source_does_not_remove_declared_package_contract(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            manifest = root / "package.json"
            manifest.write_text(json.dumps({"exports": {"./missing/*": {
                "types": "./types/*.d.mts", "default": "./dist/*.mjs"}},
                "typesVersions": {"*": {"missing/*": ["types/*.d.cts"]}}}), encoding="utf-8")
            contracts = build_package_public_contracts(root, [manifest])
            self.assertEqual(contracts["packages"][0]["source_entry_patterns"], [])
            self.assertEqual(contracts["entry_patterns"],
                             ["dist/*.mjs", "types/*.d.cts", "types/*.d.mts"])

    def test_wildcard_source_projection_preserves_filesystem_failure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(Path, "glob", side_effect=OSError("fixture enumeration failed")):
                with self.assertRaisesRegex(OSError, "fixture enumeration failed"):
                    _existing_source_entry_patterns(Path(temp_dir), "", {"./icons/*": "./dist/*.js"})


    def test_type_entry_provenance_preserves_paths_conditions_and_order(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            payload = {"name": "@example/ui", "types": " ./src/index.ts ", "typings": "./legacy.d.ts",
                "exports": {".": {"import": {"types": "./types/import.d.mts", "default": "./dist/index.mjs"},
                                   "types@>=5.2": "./types/new.d.ts"},
                            "./feature": {"require": {"types": ["./a.d.cts", "./b.d.cts"]}},
                            "./plain": "./opaque.d.ts"},
                "typesVersions": {">=5.0": {"feature/*": ["./v5/*.d.ts", "./fallback/*.d.ts"]}}}
            contracts, auxiliary = self._bound_contracts(root, payload)
            evidence = contracts["packages"][0]["type_entry_evidence"]
            self.assertEqual(evidence["status"], "observed")
            self.assertEqual(evidence["source_hash"], auxiliary["files"]["package.json"]["raw_sha256"])
            self.assertEqual(evidence["shown_count"], 8)
            self.assertEqual(evidence["omitted_count"], 0)
            rows = evidence["records"]
            self.assertEqual(rows[0]["target_literal"], " ./src/index.ts ")
            self.assertEqual(rows[2]["field_path"], ["exports", ".", "import", "types"])
            self.assertEqual(rows[2]["sibling_order"], [3, 0, 0, 0])
            self.assertEqual(rows[2]["condition_path"], ["import", "types"])
            self.assertEqual(rows[3]["condition_path"], ["types@>=5.2"])
            self.assertEqual(rows[4]["field_path"], ["exports", "./feature", "require", "types", 0])
            self.assertEqual(rows[4]["subpath"], "./feature")
            self.assertEqual(rows[-1]["field_path"], ["typesVersions", ">=5.0", "feature/*", 1])
            self.assertEqual(rows[-1]["version_selector"], ">=5.0")
            self.assertTrue(all(row["resolution_status"] == "not_evaluated" for row in rows))
            self.assertEqual(evidence["runtime_execution"], "not_established")
            self.assertIn("opaque.d.ts", contracts["entry_patterns"])
            self.assertNotIn("./opaque.d.ts", [row["target_literal"] for row in rows])
            # The old protection view is identical, even without new binding authority.
            legacy = build_package_public_contracts(root, [root / "package.json"])
            self.assertEqual(legacy["entry_patterns"], contracts["entry_patterns"])
            self.assertEqual(legacy["packages"][0]["type_entry_evidence"]["status"], "unavailable")

    def test_type_entry_provenance_rejects_unbound_or_foreign_input(self):
        cases = ["missing", "foreign_root", "wrong_scope", "surgical", "noncanonical", "bad_size", "stale", "missing_hash"]
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            for case in cases:
                with self.subTest(case=case):
                    _, auxiliary = self._bound_contracts(root, {"types": "./api.d.ts"})
                    if case == "missing":
                        auxiliary["files"].clear()
                    elif case == "foreign_root":
                        auxiliary["project_root"] = root.parent.as_posix()
                    elif case == "wrong_scope":
                        auxiliary["scope"] = "entire_repository"
                    elif case == "surgical":
                        auxiliary["status"] = "unavailable_surgical_scan"
                    elif case == "noncanonical":
                        auxiliary["files"]["package.json"]["canonical_file_path"] = False
                    elif case == "bad_size":
                        auxiliary["files"]["package.json"]["size_bytes"] += 1
                    elif case == "stale":
                        (root / "package.json").write_text('{"types": "./new.d.ts"}', encoding="utf-8")
                    elif case == "missing_hash":
                        auxiliary["files"]["package.json"].pop("raw_sha256")
                    view = build_package_public_contracts(root, [root / "package.json"], auxiliary_inputs=auxiliary)["packages"][0]["type_entry_evidence"]
                    self.assertEqual(view["status"], "unavailable")
                    self.assertEqual(view["records"], [])
                    self.assertIsNone(view["source_hash"])

    def test_type_entry_provenance_partial_inventory_can_supply_positive_manifest(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            _, auxiliary = self._bound_contracts(root, {"types": "./api.d.ts"})
            auxiliary.update(status="partial", omitted_files=1)
            view = build_package_public_contracts(root, [root / "package.json"], auxiliary_inputs=auxiliary)["packages"][0]["type_entry_evidence"]
            self.assertEqual(view["status"], "observed")
            self.assertEqual(view["records"][0]["target_literal"], "./api.d.ts")

    def test_type_entry_provenance_preserves_exact_newline_bytes_and_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            manifest = root / "package.json"
            for data, status in [(b'{\r\n"types":"./api.d.ts"\r\n}', "observed"),
                                 (b'{"types":"./a.d.ts","types":"./b.d.ts"}', "unavailable")]:
                with self.subTest(status=status):
                    manifest.write_bytes(data)
                    auxiliary = capture_auxiliary_inputs(root, [(str(manifest), manifest.name, manifest.name)])
                    contracts = build_package_public_contracts(root, [manifest], auxiliary_inputs=auxiliary)
                    view = contracts["packages"][0]["type_entry_evidence"]
                    self.assertEqual(view["status"], status)
                    if status == "observed":
                        self.assertEqual(view["source_hash"], hashlib.sha256(data).hexdigest())
                    else:
                        self.assertEqual(view["reasons"], ["duplicate_manifest_keys"])
                        self.assertIn("b.d.ts", contracts["entry_patterns"])

    def test_type_entry_provenance_budgets_and_nonliteral_omissions_are_explicit(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            _, auxiliary = self._bound_contracts(root, {"typesVersions": {"*": {"*": ["a", "b", "c"]}}})
            for key, value in [("max_records", 1), ("max_nodes", 1), ("max_depth", 1)]:
                with self.subTest(key=key):
                    policy = deepcopy(auxiliary_input_policy())
                    policy["package_type_entry_evidence"][key] = value
                    with patch.object(package_contracts, "auxiliary_input_policy", return_value=policy):
                        view = build_package_public_contracts(root, [root / "package.json"], auxiliary_inputs=auxiliary)["packages"][0]["type_entry_evidence"]
                    self.assertEqual(view["status"], "partial")
                    self.assertIsNone(view["omitted_count"])
                    self.assertTrue(view["reasons"])
            contracts, _ = self._bound_contracts(root, {"types": None})
            view = contracts["packages"][0]["type_entry_evidence"]
            self.assertEqual(view["status"], "partial")
            self.assertEqual(view["reasons"], ["nonliteral_type_value"])

    def test_type_entry_provenance_policy_is_strict_and_identity_changes(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            contracts, auxiliary = self._bound_contracts(root, {"types": "./api.d.ts"})
            first = contracts["packages"][0]["type_entry_evidence"]
            policy = deepcopy(auxiliary_input_policy())
            policy["package_type_entry_evidence"]["max_nodes"] += 1
            with patch.object(package_contracts, "auxiliary_input_policy", return_value=policy):
                second = build_package_public_contracts(root, [root / "package.json"], auxiliary_inputs=auxiliary)["packages"][0]["type_entry_evidence"]
            self.assertNotEqual(first["policy_sha256"], second["policy_sha256"])
            policy["package_type_entry_evidence"]["max_nodes"] = True
            with patch.object(package_contracts, "auxiliary_input_policy", return_value=policy):
                with self.assertRaisesRegex(ValueError, "budget"):
                    build_package_public_contracts(root, [root / "package.json"], auxiliary_inputs=auxiliary)


    def test_type_entry_provenance_changes_snapshot_not_implementation_counts(self):
        from tools.core.atlas_integrity import build_atlas_commit

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            first, _ = self._bound_contracts(root, {"types": "./first.ts"})
            second, _ = self._bound_contracts(root, {"types": "./second.ts"})
            def commit(contracts):
                return build_atlas_commit({"MAIN": {"project": {"root": str(root)},
                    "files": {}, "public_contracts": contracts}})
            before, after = commit(first), commit(second)
            self.assertNotEqual(before["snapshot_id"], after["snapshot_id"])
            self.assertEqual(before["counts"], after["counts"])
            self.assertEqual(before["counts"]["files"], 0)

    def test_utf8_bom_keeps_literal_contract_and_exact_raw_identity(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            package = root / "packages" / "ui"
            (package / "src").mkdir(parents=True)
            (package / "src" / "index.ts").write_text("export const value = 1;", encoding="utf-8")
            manifest = package / "package.json"
            text = json.dumps({"name": "@fixture/Ö", "types": "./types/Ö.d.ts", "typings": "./src/index.ts",
                "exports": {".": {"import": {"types": "./types/import.d.mts", "default": "./dist/index.mjs"}},
                            "./feature": {"types@>=5.2": "./new.d.cts"}},
                "typesVersions": {">=5": {"*": ["./v5/*.d.ts"]}}, "sideEffects": ["./src/register.ts"]},
                ensure_ascii=False, indent=2).replace("\n", "\r\n").encode("utf-8")
            observed = []
            for prefix in (b"", b"\xef\xbb\xbf"):
                data = prefix + text
                manifest.write_bytes(data)
                auxiliary = capture_auxiliary_inputs(root, [(str(manifest), manifest.name, "packages/ui/package.json")])
                contracts = build_package_public_contracts(root, [manifest], auxiliary_inputs=auxiliary)
                view = contracts["packages"][0]["type_entry_evidence"]
                self.assertEqual(view["status"], "observed")
                self.assertEqual(view["source_hash"], hashlib.sha256(data).hexdigest())
                self.assertEqual(view["source_hash"], auxiliary["files"]["packages/ui/package.json"]["raw_sha256"])
                self.assertEqual(manifest.read_bytes(), data)
                self.assertEqual(view["runtime_execution"], "not_established")
                self.assertTrue(all(row["resolution_status"] == "not_evaluated" for row in view["records"]))
                legacy = build_package_public_contracts(root, [manifest])
                self.assertEqual(legacy["entry_patterns"], contracts["entry_patterns"])
                self.assertEqual(legacy["packages"][0]["type_entry_evidence"]["status"], "unavailable")
                detector = DeadCodeDetector()
                self.assertTrue(detector._is_package_public_export_surface("MISSING_PROJECT", "packages/ui/src/index.ts",
                    {"public_contracts": contracts}))
                observed.append(deepcopy(contracts))
            first = observed[0]["packages"][0]["type_entry_evidence"]
            second = observed[1]["packages"][0]["type_entry_evidence"]
            self.assertNotEqual(first["source_hash"], second["source_hash"])
            self.assertEqual(second["source_hash"], hashlib.sha256(b"\xef\xbb\xbf" + text).hexdigest())
            second["source_hash"] = first["source_hash"]
            self.assertEqual(observed[0], observed[1])  # Conditions/order/patterns and source projection unchanged.

    def test_bom_changes_raw_identity_even_with_identical_json_value(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            manifest = root / "package.json"
            data = b'{"types":"./index.d.ts"}'
            manifest.write_bytes(data)
            capture = capture_auxiliary_inputs(root, [(str(manifest), manifest.name, manifest.name)])
            manifest.write_bytes(b"\xef\xbb\xbf" + data)
            stale = build_package_public_contracts(root, [manifest], auxiliary_inputs=capture)["packages"][0]["type_entry_evidence"]
            self.assertEqual(stale["status"], "unavailable")
            self.assertEqual(stale["reasons"], ["manifest_input_unavailable"])
            # Equal length cannot bypass the raw-byte digest check either.
            capture["files"]["package.json"]["size_bytes"] += 3
            stale = build_package_public_contracts(root, [manifest], auxiliary_inputs=capture)["packages"][0]["type_entry_evidence"]
            self.assertEqual(stale["reasons"], ["manifest_input_mismatch"])
            self.assertIsNone(stale["source_hash"])

    def test_bom_does_not_hide_duplicate_keys_or_remove_in_string_feff(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            manifest = root / "package.json"
            for body in ('{"types":"./a.d.ts","types":"./b.d.ts"}',
                         '{"exports":{".":{"types":"./a.d.ts","types":"./b.d.ts"}}}'):
                manifest.write_bytes(b"\xef\xbb\xbf" + body.encode("utf-8"))
                capture = capture_auxiliary_inputs(root, [(str(manifest), manifest.name, manifest.name)])
                view = build_package_public_contracts(root, [manifest], auxiliary_inputs=capture)["packages"][0]["type_entry_evidence"]
                self.assertEqual(view["reasons"], ["duplicate_manifest_keys"])
                self.assertEqual(view["records"], [])
            data = b"\xef\xbb\xbf" + '{"types":"./api\ufeff.d.ts"}'.encode("utf-8")
            manifest.write_bytes(data)
            capture = capture_auxiliary_inputs(root, [(str(manifest), manifest.name, manifest.name)])
            view = build_package_public_contracts(root, [manifest], auxiliary_inputs=capture)["packages"][0]["type_entry_evidence"]
            self.assertEqual(view["records"][0]["target_literal"], "./api\ufeff.d.ts")
            self.assertEqual(view["source_hash"], hashlib.sha256(data).hexdigest())

    def test_bom_admission_does_not_repair_malformed_or_other_encodings(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            manifest = root / "package.json"
            body = b'{"types":"./api.d.ts"}'
            for data in (b"\xef\xbb\xbf" * 2 + body, b" \xef\xbb\xbf" + body, b"\xef\xbb\xbf",
                         b"\xef\xbb\xbf" + body + b"garbage", b"\xef\xbb\xbf{\xff}",
                         body.decode().encode("utf-16"), body.decode().encode("utf-32"), b"\xef\xbb\xbf[]"):
                with self.subTest(data=data):
                    manifest.write_bytes(data)
                    self.assertEqual(build_package_public_contracts(root, [manifest])["packages"], [])


@pytest.mark.parametrize("suffix", [".mts", ".cts"])
@pytest.mark.parametrize("key,stem,pattern", [(".", "src/index", "src/index.*"),
    ("./feature", "src/feature", "src/feature.*"), ("./icons/*", "src/icons/check", "src/icons/*.*")])
def test_module_export_key_projection_requires_ordinary_physical_file(tmp_path, suffix, key, stem, pattern):
    exports = {key: "./dist/missing.js"}
    assert _existing_source_entry_patterns(tmp_path, "packages/Ö-ui", exports) == set()
    source = tmp_path / (stem + suffix)
    source.parent.mkdir(parents=True, exist_ok=True)
    source.mkdir()  # A same-suffix directory must not serve as evidence.
    assert _existing_source_entry_patterns(tmp_path, "packages/Ö-ui", exports) == set()
    source.rmdir()
    source.write_text("export const value = 1;", encoding="utf-8")
    assert _existing_source_entry_patterns(tmp_path, "packages/Ö-ui", exports) == {"packages/Ö-ui/"+pattern}


@pytest.mark.parametrize("field", ["main", "module", "browser", "bin"])
@pytest.mark.parametrize("entry,source", [("./dist/index.mjs", "src/index.mts"),
    ("./lib/prod/index.cjs", "src/index.cts"), ("./build/types/index.d.mts", "src/index.mts"),
    ("./dist/index.d.cts", "src/index.cts"), ("./src/index.mts", "src/index.mts"),
    ("./src/index.cts", "src/index.cts")])
def test_module_entry_value_projects_only_to_existing_source(tmp_path, field, entry, source):
    payload = {field: {"command": entry} if field in {"bin", "browser"} else entry}
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    assert build_package_public_contracts(tmp_path, [manifest])["packages"][0]["source_entry_patterns"] == []
    target = tmp_path / source
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("export const value = 1;", encoding="utf-8")
    contracts = build_package_public_contracts(tmp_path, [manifest])
    assert contracts["packages"][0]["source_entry_patterns"] == [source]
    assert entry[2:] in contracts["entry_patterns"]  # Do not replace declared artifact paths.
    assert contracts["packages"][0]["type_entry_evidence"]["status"] == "unavailable"


@pytest.mark.parametrize("suffix", [".d.ts", ".d.mts", ".d.cts"])
def test_declaration_only_wildcard_does_not_invent_source_projection(tmp_path, suffix):
    (tmp_path / "src").mkdir()
    (tmp_path / ("src/api"+suffix)).write_text("export interface Api {}", encoding="utf-8")
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps({"exports": {"./*": "./dist/*"+suffix}}), encoding="utf-8")
    contracts = build_package_public_contracts(tmp_path, [manifest])
    assert contracts["packages"][0]["source_entry_patterns"] == []
    assert contracts["entry_patterns"] == ["dist/*"+suffix]


def test_projection_uses_registry_and_preserves_bootstrap_fallback(tmp_path):
    from tools.core import language_registry
    source = tmp_path / "src/index.fixture"
    source.parent.mkdir()
    source.write_text("export const value = 1;", encoding="utf-8")
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"languages": {"typescript": {"extensions": [".fixture"]},
        "javascript": {"extensions": []}}, "non_source_compound_suffixes": [".d.fixture"]}), encoding="utf-8")
    with patch.object(language_registry, "REGISTRY_FILE", registry):
        assert _existing_source_entry_patterns(tmp_path, "", {".": "./dist/index.js"}) == {"src/index.*"}
        assert package_contracts._existing_compiled_entry_source_patterns(tmp_path, "", {"main": "./dist/index.fixture"}) == {"src/index.fixture"}
    source.unlink()
    (tmp_path / "src/index.cts").write_text("export const value = 1;", encoding="utf-8")
    with patch.object(language_registry, "REGISTRY_FILE", tmp_path / "missing-registry.json"):
        assert _existing_source_entry_patterns(tmp_path, "", {".": "./dist/index.cjs"}) == {"src/index.*"}


def test_module_candidates_preserve_ambiguity_and_non_script_boundary(tmp_path):
    for suffix in (".mts", ".cts", ".py", ".pyi", ".java", ".go", ".cs"):
        path = tmp_path / ("src/index"+suffix)
        path.parent.mkdir(exist_ok=True)
        path.write_text("fixture", encoding="utf-8")
    candidates = package_contracts._existing_compiled_entry_source_patterns(tmp_path, "", {"main": "./dist/index.mjs"})
    assert candidates == {"src/index.mts", "src/index.cts"}  # All physical candidates, not native winner selection.
    for suffix in (".py", ".java", ".go", ".cs"):
        path = tmp_path / ("src/legacy"+suffix)
        path.write_text("fixture", encoding="utf-8")
        assert _existing_source_entry_patterns(tmp_path, "", {"./legacy": "./dist/legacy.js"}) == {"src/legacy.*"}
        path.unlink()
    assert _existing_source_entry_patterns(tmp_path, "", {"./legacy": "./dist/legacy.js"}) == set()


def test_projection_registry_implementation_changes_both_producer_fingerprints(monkeypatch):
    from tools.core import atlas_integrity
    from tools.engines import generate_atlas as generator
    before = (generator.atlas_staging_producer_contract(), atlas_integrity.generator_fingerprint())
    original = Path.read_bytes
    def changed(path):
        content = original(path)
        return content + b"\n# fixture registry dependency" if path.name == "language_registry.py" else content
    monkeypatch.setattr(Path, "read_bytes", changed)
    after = (generator.atlas_staging_producer_contract(), atlas_integrity.generator_fingerprint())
    assert all(a != b for a,b in zip(before, after))


if __name__ == "__main__":
    unittest.main()

 
import pytest




@pytest.mark.parametrize("case", ["none", "bounded", "duplicate_key", "nonfinite", "name_type",
                                  "oversize", "auxiliary_mismatch", "policy_missing"])
def test_workspace_package_capture_is_raw_bound_and_optional(tmp_path, monkeypatch, case):
    from tools.core import package_contracts
    from tools.core.workspace_package_source_contract import context_valid, fingerprint
    root, projects, atlas, initial = _workspace_package_test_context(tmp_path)
    policy = package_contracts.workspace_package_policy()
    manifest = root / "packages/lib/package.json"
    if case == "duplicate_key": manifest.write_text('{"name":"@unit/lib","name":"@unit/other"}')
    if case == "nonfinite": manifest.write_text('{"name":"@unit/lib","ignored":NaN}')
    if case == "name_type": manifest.write_text('{"name":false}')
    if case == "oversize":
        policy = {**policy, "max_manifest_bytes": 4}
        monkeypatch.setattr(package_contracts, "workspace_package_policy", lambda: policy)
    if case == "auxiliary_mismatch":
        atlas["LIB"]["typescript_auxiliary_inputs"]["files"]["package.json"] = {
            "status":"ok", "raw_sha256":"0"*64}
    if case == "policy_missing": monkeypatch.setattr(package_contracts, "workspace_package_policy", lambda: None)
    contexts = package_contracts.build_workspace_package_contexts(root, projects, atlas, bounded=case=="bounded")
    if case != "none":
        assert all(v["status"] == "unavailable" for v in contexts.values())
        return
    context = contexts["APP"]
    assert context_valid(context, policy, project="APP")
    assert context["input_identity"] == initial["APP"]["input_identity"]
    assert context["metrics"]["manifest_reads"] == 3
    assert context["metrics"]["manifest_bytes"] == sum((root / p).stat().st_size for p in [
        "package.json", "apps/app/package.json", "packages/lib/package.json"])
    assert "workspace:*" in json.dumps(context) and "scripts" not in json.dumps(context)
    manifest.write_text(json.dumps({"name":"@unit/renamed"}))
    changed = package_contracts.build_workspace_package_contexts(root, projects, atlas)["APP"]
    assert changed["input_identity"] != context["input_identity"]
    assert context["policy_sha256"] == fingerprint(policy)

 
@pytest.mark.parametrize("exports", [
    "https://SYNTHETIC_SECRET_MARKER.invalid/module.js",
    "../SYNTHETIC_SECRET_MARKER",
    "/SYNTHETIC_SECRET_MARKER/file.js",
    {"./factory":"./SYNTHETIC_SECRET_MARKER/*"},
    {"./factory":{"browser":"./SYNTHETIC_SECRET_MARKER.ts"}}])
def test_workspace_package_export_projection_does_not_retain_unsupported_targets(tmp_path,exports):
    _,_,_,contexts=_workspace_package_test_context(tmp_path,exports_marker=exports)
    record=next(r for r in contexts["APP"]["packages"] if r["root"]=="packages/lib")
    assert record["export_mode"]=="unsupported" and record["exports"]=={}
    assert "SYNTHETIC_SECRET_MARKER" not in json.dumps(contexts)


@pytest.mark.parametrize("bounded", [False, True])
def test_workspace_legacy_admission_policy_does_not_promote_partial(tmp_path,monkeypatch,bounded):
    from tools.core import package_contracts
    root,projects,atlas,old=_workspace_package_test_context(tmp_path)
    monkeypatch.setattr(package_contracts,"workspace_scope_admission_policy",lambda:None)
    current=package_contracts.build_workspace_package_contexts(root,projects,atlas,bounded=bounded)
    assert all(v["status"]==("unavailable" if bounded else "captured") for v in current.values())
    if not bounded:assert current==old


@pytest.mark.parametrize("case",[
 "none","supported_star","supported_caret","supported_tilde","duplicate_supported","supported_conflict",
 "supported_unsupported","unsupported","different_unsupported","boolean","null","object_value",
 "array_value","dev_only","peer_ignored","section_list","section_null","empty_key","long_key",
 "many_unsupported","positive_overflow","raw_change","count_declared","count_positive",
 "count_unsupported","count_conflict","extra_projection","unsupported_in_positive"])
def test_workspace_metadata_intent_v3(tmp_path,case):
    from tools.core.workspace_package_source_contract import (
        project_dependency_intents,dependency_projection_valid,wire_size)
    from tools.core import package_contracts as pc
    policy=pc.workspace_package_policy()
    payload={"dependencies":{"@u/lib":"workspace:*"}}
    if case=="none":payload={}
    if case=="supported_caret":payload["dependencies"]["@u/lib"]="workspace:^"
    if case=="supported_tilde":payload["dependencies"]["@u/lib"]="workspace:~"
    if case=="duplicate_supported":payload["devDependencies"]={"@u/lib":"workspace:*"}
    if case=="supported_conflict":payload["devDependencies"]={"@u/lib":"workspace:~"}
    if case=="supported_unsupported":payload["devDependencies"]={"@u/lib":"*"}
    if case=="unsupported":payload["dependencies"]["@u/lib"]="*"
    if case=="different_unsupported":payload={"dependencies":{"lib":"1"},"devDependencies":{"lib":"2"}}
    for key,value in (("boolean",False),("null",None),("object_value",{}),("array_value",[])):
        if case==key:payload["dependencies"]["@u/lib"]=value
    if case=="dev_only":payload={"devDependencies":{"@u/lib":"workspace:*"}}
    if case=="peer_ignored":payload={"peerDependencies":{"@u/lib":"workspace:*"}}
    if case=="section_list":payload={"dependencies":[]}
    if case=="section_null":payload={"dependencies":None}
    if case=="empty_key":payload={"dependencies":{"":"workspace:*"}}
    if case=="long_key":payload={"dependencies":{"x"*513:"workspace:*"}}
    if case in {"many_unsupported","positive_overflow"}:
        payload={"dependencies":{f"dependency_{i:04d}":("*" if case=="many_unsupported" else "workspace:*") for i in range(250)}}
    if case in {"section_list","section_null","empty_key","long_key"}:
        with pytest.raises(ValueError):project_dependency_intents(payload,policy)
        return
    deps,projection=project_dependency_intents(payload,policy)
    record={"dependencies":deps,"dependency_projection":projection}
    assert dependency_projection_valid(record,policy)
    if case.startswith("count_"):projection[case.removeprefix("count_")+"_count" if case!="count_declared" else "declared_key_count"]+=1
    if case=="extra_projection":projection["extra"]=True
    if case=="unsupported_in_positive":deps["@u/lib"]="unsupported"
    if case.startswith("count_") or case in {"extra_projection","unsupported_in_positive"}:
        assert not dependency_projection_valid(record,policy);return
    if case in {"supported_conflict","supported_unsupported"}:assert not deps and projection["conflict_count"]==1
    if case in {"unsupported","different_unsupported","boolean","null","object_value","array_value"}:
        assert not deps and projection["unsupported_count"]==1
    if case in {"none","peer_ignored"}:assert projection["declared_key_count"]==0
    if case in {"many_unsupported","positive_overflow","raw_change"}:
        root=tmp_path/"root";root.mkdir();(root/"packages/lib").mkdir(parents=True)
        (root/"package.json").write_text(json.dumps({"name":"repo","workspaces":["packages/*"]}))
        manifest=root/"packages/lib/package.json";payload["name"]="@unit/lib"
        manifest.write_text(json.dumps(payload))
        def capture():return pc.capture_workspace_package_inputs(root,base_policy=policy,
            metadata_policy=pc.workspace_metadata_policy(),operation_binding={"producer_recipe":"a"*64})
        first=capture()
        if case=="positive_overflow":
            assert first.status=="UNAVAILABLE" and first.reason=="workspace_package_record_budget_exceeded";return
        assert first.status=="READY_METADATA_ONLY",first.reason
        row=json.loads(first.payload_json)["packages"][1]
        assert wire_size(row)<=policy["max_record_bytes"]
        if case=="many_unsupported":assert row["dependency_projection"]["unsupported_count"]==250 and not row["dependencies"]
        if case=="raw_change":
            payload["description"]="dropped content";manifest.write_text(json.dumps(payload))
            second=capture()
            assert json.loads(first.payload_json)["packages"][1]["manifest"]!=json.loads(second.payload_json)["packages"][1]["manifest"]


@pytest.mark.parametrize("case",[
 "literal","decode","record_budget","packet_budget","visited","reads","bytes","member",
 "long_reference","unknown_counter","primary_reason","summary","extra","bad_version",
 "bad_stage","bad_reason","bool_count","negative_count","counter_status","bad_index",
 "bad_digest","bad_budget","oversized_fact","enumeration_status"])
def test_workspace_first_failure_v4(tmp_path,case):
    from tools.core import package_contracts as pc
    from tools.core.workspace_package_source_contract import (
        failure_observation,failure_observation_valid,wire_size)
    mode="bad_json" if case=="decode" else "literal_missing"
    root,policy=_membership_test_packet(tmp_path,mode)
    if case in {"record_budget","packet_budget"}:
        mode="record_budget";(root/"packages/notes/package.json").write_text(json.dumps({"name":"notes"}))
        if case=="packet_budget":
            policy={**policy,"max_catalog_metadata_bytes":700}
        else:
            body=json.loads((root/"package.json").read_text())
            body["exports"]={f"./entry{i}":f"./src/entry{i}.ts" for i in range(300)}
            (root/"package.json").write_text(json.dumps(body))
    packet=pc.capture_workspace_package_inputs(root,base_policy=policy,
        metadata_policy=pc.workspace_metadata_policy(input_version="v4-declared-workspace-package-inputs"),
        operation_binding={"producer_recipe":"a"*64})
    assert packet.status=="UNAVAILABLE",(case,packet.status)
    fact=json.loads(packet.failure_json)
    if case=="record_budget":
        assert fact["stage"]=="record_projection" and fact["budget_observation"]["observed"]>policy["max_record_bytes"];return
    if case=="packet_budget":
        assert fact["stage"]=="packet_budget";return
    assert failure_observation_valid(fact,policy),fact
    if case=="literal":assert fact["failed_root"]=="packages/notes"
    if case=="decode":assert fact["stage"]=="manifest_decode"
    if case=="visited":assert fact["counters"]["visited_entries"]>0
    if case=="reads":assert fact["counters"]["manifest_open_attempts"]>0
    if case=="bytes":assert fact["counters"]["delivered_manifest_bytes"]>0
    if case=="member":assert fact["expected_manifest"]=="packages/notes/package.json"
    if case=="long_reference":
        fact=failure_observation("workspace_refused","manifest_read",root="x"*513,policy=policy)
        assert fact["failed_root"] is None and fact["omitted_reference_digests"]["failed_root"]
    if case=="unknown_counter":
        fact=failure_observation("workspace_refused","admission",counters={"visited_entries":None},policy=policy)
        assert fact["counters"]["visited_entries"] is None and fact["counter_availability"]["visited_entries"]=="unknown"
    if case=="primary_reason":assert fact["reason"]==packet.reason
    if case=="summary":
        summary=pc.workspace_metadata_summary(packet)
        assert summary["first_failure"]==fact and summary["reason"]==packet.reason
        assert "payload_json" not in summary
    mutations={
     "extra":lambda:fact.update(extra=True),
     "bad_version":lambda:fact.update(version="future"),
     "bad_stage":lambda:fact.update(stage="runtime"),
     "bad_reason":lambda:fact.update(reason="untrusted body"),
     "bool_count":lambda:fact["counters"].update(visited_entries=False),
     "negative_count":lambda:fact["counters"].update(visited_entries=-1),
     "counter_status":lambda:fact["counter_availability"].update(visited_entries="unknown"),
     "bad_index":lambda:fact.update(pattern_indices=[64]),
     "bad_digest":lambda:fact.update(declaration_identity="bad"),
     "bad_budget":lambda:fact.update(budget_observation={"observed":True}),
     "oversized_fact":lambda:fact["counters"].update({str(i):i for i in range(1000)}),
     "enumeration_status":lambda:fact.update(enumeration_complete=1)}
    if case in mutations:
        mutations[case]();assert not failure_observation_valid(fact,policy);return
    assert failure_observation_valid(fact,policy) and wire_size(fact)<=policy["max_record_bytes"]


def _membership_test_packet(tmp_path,case="nonpackage"):
    from pathlib import Path
    import json
    from tools.core import package_contracts as pc
    root=tmp_path/"membership";root.mkdir()
    def put(rel,payload):
        p=root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(payload),encoding="utf8")
    patterns=["packages/*","packages/group/*"]
    put("packages/group/child/package.json",{"name":"@unit/child"})
    (root/"packages/notes").mkdir()
    if case in {"member","array_object","overlap_member"}:
        put("packages/group/package.json",{"name":"@unit/group"})
    if case=="overlap_member":patterns+=["packages/group"]
    if case=="nested":
        (root/"packages/group/child/package.json").unlink()
        put("packages/group/child/deep/package.json",{"name":"@unit/deep"})
        patterns+=["packages/group/child/*"]
    if case=="all_nonpackages":
        (root/"packages/group/child/package.json").unlink();patterns=["packages/*"]
    if case in {"literal_missing","literal_first","literal_last"}:
        patterns=(["packages/notes"]+patterns) if case=="literal_first" else (patterns+["packages/notes"])
    if case=="bad_json":(root/"packages/group/child/package.json").write_text("{")
    if case=="duplicate_names":put("packages/other/package.json",{"name":"@unit/child"})
    if case=="missing_base":patterns=["missing/*"]
    if case=="empty_base":(root/"empty").mkdir();patterns=["empty/*"]
    if case=="negative":patterns=["!packages/*"]
    if case=="recursive":patterns=["packages/**"]
    if case=="traversal":patterns=["../outside"]
    if case=="pnpm":(root/"pnpm-workspace.yaml").write_text("packages: []")
    value={"packages":patterns} if case=="array_object" else patterns
    put("package.json",{"name":"workspace","workspaces":value})
    policy=dict(pc.workspace_package_policy())
    if case=="member_budget":policy["max_members"]=1
    if case=="ref_budget":policy["max_reference_bytes"]=8
    if case=="manifest_budget":policy["max_manifest_bytes"]=4
    return root,policy


@pytest.mark.parametrize("case",[
 "member","array_object","nonpackage","container","nested","all_nonpackages","overlap_member",
 "literal_missing","literal_first","literal_last","unrelated_missing","permission","bad_json",
 "duplicate_names","missing_base","empty_base","negative","recursive","traversal","pnpm",
 "member_budget","ref_budget","path_alias","manifest_budget"])
def test_workspace_membership_v4(tmp_path,monkeypatch,case):
    from pathlib import Path
    import json,errno
    from tools.core import package_contracts as pc,repository_root as rr
    root,policy=_membership_test_packet(tmp_path,case)
    if case=="path_alias":monkeypatch.setattr(rr,"_is_target_path_contained",lambda *a,**k:False)
    if case in {"permission","unrelated_missing"}:
        old=Path.open
        def opened(path,*args,**kwargs):
            if str(path).removeprefix("\\\\?\\")==str(root/"packages/notes/package.json"):
                if case=="permission":raise PermissionError(errno.EACCES,"untrusted body must not leak",str(path))
                raise FileNotFoundError(errno.ENOENT,"unrelated",str(root/"other"))
            return old(path,*args,**kwargs)
        monkeypatch.setattr(Path,"open",opened)
    packet=pc.capture_workspace_package_inputs(root,base_policy=policy,
        metadata_policy=pc.workspace_metadata_policy(input_version="v4-declared-workspace-package-inputs"),
        operation_binding={"producer_recipe":"a"*64})
    positive=case in {"member","array_object","nonpackage","container","nested","all_nonpackages","overlap_member"}
    assert (packet.status=="READY_METADATA_ONLY")==positive,(case,packet.reason,packet.failure_json)
    if positive:
        held=json.loads(packet.payload_json);probes=held["directory_observations"]
        assert any(p["root"]=="packages/notes" and p["disposition"]=="non_package_at_observed_root" for p in probes)
        assert not any(r["root"]=="packages/notes" for r in held["packages"])
        if case=="all_nonpackages":assert len(held["packages"])==1
        if case=="container":assert any(p["disposition"]=="declared_container" for p in probes)
    else:
        fact=json.loads(packet.failure_json)
        assert fact["reason"]==packet.reason and fact["stage"]
        assert "untrusted body" not in packet.failure_json
        assert json.loads(packet.payload_json)=={}


@pytest.mark.parametrize("case",[
 "root_and_sorted_members","one_acquisition","manifest_hash_and_size","positive_intents","unsupported_count",
 "conflict_count","declared_count_derived","duplicate_names","exact_empty_exports","unsupported_exports",
 "record_exact_cap","record_over_cap","virtual_record_cap","derived_reference_cap","manifest_cap",
 "aggregate_manifest_cap","member_plus_absent_cap","duplicate_json_failure","literal_overlap_missing","refused_payload_empty"])
def test_workspace_shared_packet_v5(tmp_path,monkeypatch,case):
    from pathlib import Path
    import json,hashlib
    from tools.core import package_contracts as pc
    from tools.core.workspace_package_source_contract import virtual_record_size,wire_size
    root,policy=_membership_test_packet(tmp_path,"literal_missing" if case=="literal_overlap_missing" else "container")
    member=root/"packages/group/child/package.json"
    payload=json.loads(member.read_text())
    payload.update(dependencies={"@unit/x":"workspace:*","ordinary":"1.0","conflict":"workspace:*"},
                   devDependencies={"conflict":"workspace:^"})
    if case=="duplicate_names":payload["name"]="workspace"
    if case=="exact_empty_exports":payload["exports"]={}
    if case=="unsupported_exports":payload["exports"]={"./*":"./src/*.ts"}
    member.write_text(json.dumps(payload))
    if case=="duplicate_json_failure":member.write_text('{"name":"x","name":"y"}')
    limits={"record_over_cap":("max_record_bytes",1),"virtual_record_cap":("max_record_bytes",240),
        "derived_reference_cap":("max_reference_bytes",16),"manifest_cap":("max_manifest_bytes",1),
        "aggregate_manifest_cap":("max_captured_manifest_bytes",1),"member_plus_absent_cap":("max_members",1),
        "refused_payload_empty":("max_catalog_metadata_bytes",1)}
    if case in limits:
        key,value=limits[case];policy={**policy,key:value}
    packet=pc.capture_workspace_package_inputs(root,base_policy=policy,
        metadata_policy=pc.workspace_metadata_policy(input_version="v5-declared-workspace-package-inputs"),
        operation_binding={"producer_recipe":"a"*64})
    negative=set(limits)|{"duplicate_names","duplicate_json_failure","literal_overlap_missing"}
    assert (packet.status=="UNAVAILABLE")== (case in negative),(case,pc.workspace_metadata_summary(packet))
    if case in negative:
        assert json.loads(packet.payload_json)=={} and json.loads(packet.failure_json)["reason"]==packet.reason
        return
    held=json.loads(packet.payload_json);rows=held["packages"];row=next(r for r in rows if r["root"]=="packages/group/child")
    if case=="one_acquisition":
        monkeypatch.setattr(pc,"_capture_workspace_data",lambda *a,**k:pytest.fail("Unexpected reacquisition"))
        assert pc.workspace_metadata_summary(packet)["byte_accounting"]["known_floor"]==wire_size(held)
        context=pc.build_workspace_package_contexts(root,{"ROOT":root},{"ROOT":{}},metadata_inputs=packet,operation_binding={"producer_recipe":"a"*64})
        assert context["ROOT"]["status"]=="captured",context
    elif case=="manifest_hash_and_size":
        data=member.read_bytes();assert (row["manifest_sha256"],row["manifest_bytes"])==(hashlib.sha256(data).hexdigest(),len(data))
    elif case=="root_and_sorted_members":assert [r["root"] for r in rows]==[".",*sorted(r["root"] for r in rows if r["root"]!=".")]
    elif case=="positive_intents":assert row["dependencies"]=={"@unit/x":"workspace:*"}
    elif case=="unsupported_count":assert row["unsupported_intents"]==1
    elif case=="conflict_count":assert row["conflicting_intents"]==1
    elif case=="declared_count_derived":assert len(row["dependencies"])+row["unsupported_intents"]+row["conflicting_intents"]==3
    elif case=="exact_empty_exports":assert row["export_mode"]=="exact" and row["exports"]=={}
    elif case=="unsupported_exports":assert row["export_mode"]=="unsupported" and row["exports"]=={}
    elif case=="record_exact_cap":
        exact=max(virtual_record_size(r) for r in rows)
        bounded=pc.capture_workspace_package_inputs(root,base_policy={**policy,"max_record_bytes":exact},
            metadata_policy=pc.workspace_metadata_policy(input_version=packet.input_version),operation_binding={"producer_recipe":"a"*64})
        import os
        from tools.core.config import save_json_atomic
        evidence=os.environ.get("SAGE_SCOPE_ADMISSION_EVIDENCE")
        if evidence:save_json_atomic(Path(evidence),{"case":"record_exact_cap","record_limit":exact,"result":pc.workspace_metadata_summary(bounded)})
        assert bounded.status=="READY_METADATA_ONLY",bounded.reason


@pytest.mark.parametrize("case",range(18))
def test_workspace_shared_owner_single_pass(tmp_path,case):
    from tools.core.workspace_package_source_contract import package_at,SHARED_INPUT_VERSION,MEMBERSHIP_INPUT_VERSION
    paths=[("entry.ts","."),("app/entry.ts","app"),("app/pkg/nested/a.ts","app/pkg/nested"),
           ("app/docs/a.ts",None),("app/pkg/notes/a.ts",None),("app/container/child/a.ts","app/container/child"),
           ("application/a.ts","."),("app","app"),("app/container/a.ts",None)]
    path,expected=paths[case//2];shared=case%2==0;reads=[0]
    class Row(dict):
        def __getitem__(self,key):
            if key=="root":reads[0]+=1
            return super().__getitem__(key)
    roots=[".","app","app/pkg","app/pkg/nested","app/container/child"]
    absent=["app/docs","app/pkg/notes","app/container"]
    rows=[Row(root=root) for root in roots]
    context={"version":SHARED_INPUT_VERSION if shared else MEMBERSHIP_INPUT_VERSION,"packages":rows,
        "metadata_projection":{"absent_roots":absent} if shared else {"directory_observations":[{"root":r} for r in absent]}}
    result=package_at(context,path);observed=reads[0]
    assert (result["root"] if result is not None else None)==expected
    if shared:assert observed<=len(rows)+1,(path,observed)


@pytest.mark.parametrize("aliases",["held_empty","held_block","native_default"])
def test_query_candidate_uses_explicit_alias_observation(tmp_path,monkeypatch,aliases):
    from tools.tests.workspace_source_fixtures import _query_source_fixture
    from tools.core import package_contracts as pc, path_engine
    atlas,ctx,guard,focus,meta=_query_source_fixture(tmp_path)
    root=ctx["root"];target=atlas["LIB"]["files"]["factory.ts"]
    block=[{"scope_root":"apps/app","path_aliases":{"@unit/*":["anything/*"]}}]
    monkeypatch.setitem(path_engine.ENVIRONMENT,"scoped_path_aliases",block)
    kwargs={} if aliases=="native_default" else {"scoped_alias_maps":[] if aliases=="held_empty" else block}
    result=path_engine.workspace_import_source_candidate("@unit/lib/factory",str(Path(root)/"apps/app/z"),root,
        "APP",{k:str(Path(root)/v) for k,v in ctx["projects"].items()},package_context=ctx,
        source_index={target["workspace_rel"]:[("LIB","factory.ts",target)]},
        package_policy=pc.workspace_package_policy(),admission_policy=pc.workspace_scope_admission_policy(),
        metadata_policy=meta,**kwargs)
    assert (result is not None)==(aliases=="held_empty")

@pytest.mark.parametrize("caller",["APP::file.ts","APP::../file.ts","APP::/file.ts","APP::a\\b.ts","APP::a.ts::bad","::a.ts"])
def test_query_caller_reference_is_exact(caller):
    from tools.core.workspace_package_source_contract import exact_source_caller
    from tools.core.package_contracts import workspace_package_policy
    assert (exact_source_caller(caller,workspace_package_policy()) is not None)==(caller=="APP::file.ts")


def test_workspace_policy_facades_share_owner():
    from tools.core import analysis_snapshot_policy as shared
    from tools.core import config, package_contracts, atlas_typescript_inputs
    from tools.core import analysis_snapshot_lineage
    assert package_contracts.workspace_package_policy() is shared.workspace_package_policy()
    assert config.workspace_query_source_policy() is shared.workspace_query_source_policy()
    assert atlas_typescript_inputs.POLICY_PATH == shared.CONTRACT_PATH
    assert analysis_snapshot_lineage.CONTRACT_PATH == shared.CONTRACT_PATH
