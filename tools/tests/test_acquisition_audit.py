import tempfile
import unittest
import json
from pathlib import Path

import pytest

from tools.core.acquisition_audit import acquisitions_from_source, repeated_acquisitions
from tools.validate_repeated_acquisition_projection import _classify_candidates


def _capture_methods():
    root = Path(__file__).resolve().parents[2]
    policy = json.loads((root / "config/engine_data_access_policy.json").read_text(encoding="utf-8"))
    return policy["validation_contract"]["repeated_acquisition_audit"]["acquisition_methods"]


@pytest.mark.parametrize("call", ["capture_unmanaged_json_text", "json_io.capture_unmanaged_json_text"])
def test_capture_operation_is_recognized_from_central_catalog(call):
    source = f"def inspect(path):\n first = {call}(path)\n second = {call}(path)\n"
    items = acquisitions_from_source(source, file="tools/fixture.py", methods=set(_capture_methods()))
    assert len(items) == 2 and items[0].key == items[1].key
    assert items[0].method == "capture_unmanaged_json_text" and items[0].source_expression == "path"


def test_capture_operation_keeps_independent_function_boundaries():
    source = "def before(path):\n return capture_unmanaged_json_text(path)\ndef after(path):\n return capture_unmanaged_json_text(path)\n"
    items = acquisitions_from_source(source, file="tools/fixture.py", methods=set(_capture_methods()))
    assert len(items) == 2 and items[0].key != items[1].key


def test_capture_operation_is_included_in_existing_repeated_scan(tmp_path):
    folder = tmp_path / "tools"; folder.mkdir()
    (folder / "fixture.py").write_text("def inspect(path):\n first = capture_unmanaged_json_text(path)\n second = capture_unmanaged_json_text(path)\n", encoding="utf-8")
    candidates, errors = repeated_acquisitions(tmp_path, scan_roots=["tools"], exclude_path_prefixes=[], methods=set(_capture_methods()), minimum_occurrences=2)
    assert not errors and len(candidates) == 1
    assert candidates[0]["method"] == "capture_unmanaged_json_text" and candidates[0]["occurrences"] == 2


def test_capture_operation_registration_has_no_independent_read_waiver():
    methods = _capture_methods()
    assert methods.count("capture_unmanaged_json_text") == 1
    root = Path(__file__).resolve().parents[2]
    policy = json.loads((root / "config/engine_data_access_policy.json").read_text(encoding="utf-8"))
    declarations = policy["validation_contract"]["repeated_acquisition_audit"]["declared_independent_reads"]
    assert all("capture_unmanaged_json_text" not in key for key in declarations)


class AcquisitionAuditTests(unittest.TestCase):
    def test_groups_same_source_inside_same_function(self):
        source = """
def inspect(path):
    first = path.read_text(encoding='utf-8')
    second = path.read_text(encoding='utf-8')
    return first, second
"""
        items = acquisitions_from_source(source, file="tools/example.py", methods={"read_text"})

        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].key, items[1].key)

    def test_separates_enclosing_function_freshness_boundaries(self):
        source = """
def before(path):
    return path.read_text()

def after(path):
    return path.read_text()
"""
        items = acquisitions_from_source(source, file="tools/example.py", methods={"read_text"})

        self.assertNotEqual(items[0].key, items[1].key)

    def test_separates_same_method_name_in_different_classes(self):
        source = """
class Before:
    def load(self, path):
        return path.read_text()

class After:
    def load(self, path):
        return path.read_text()
"""
        items = acquisitions_from_source(source, file="tools/example.py", methods={"read_text"})

        self.assertEqual(items[0].function, "Before.load")
        self.assertEqual(items[1].function, "After.load")
        self.assertNotEqual(items[0].key, items[1].key)

    def test_repository_scan_excludes_test_roots(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source_dir = root / "tools"
            tests_dir = source_dir / "tests"
            tests_dir.mkdir(parents=True)
            (source_dir / "real.py").write_text("def f(p):\n p.read_text(); p.read_text()\n", encoding="utf-8")
            (tests_dir / "fixture.py").write_text("def f(p):\n p.read_text(); p.read_text()\n", encoding="utf-8")

            candidates, errors = repeated_acquisitions(
                root,
                scan_roots=["tools"],
                exclude_path_prefixes=["tools/tests"],
                methods={"read_text"},
                minimum_occurrences=2,
            )

        self.assertFalse(errors)
        self.assertEqual([item["file"] for item in candidates], ["tools/real.py"])

    def test_stale_independent_read_declaration_is_visible(self):
        candidates = [{"key": "live", "classification": ""}]

        classified, unused = _classify_candidates(
            candidates,
            {"live": {"reason": "freshness boundary"}, "stale": {"reason": "old code"}},
        )

        self.assertEqual(classified[0]["classification"], "declared_independent")
        self.assertEqual(unused, ["stale"])


if __name__ == "__main__":
    unittest.main()
