"""Native anonymous-default regression; unsupported identity stays unsupported."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from tools.core.source_import_call_contract import KEY, direct_named_import_call_current
from tools.engines.generate_atlas import _normalize_polyglot_symbols, _response_json_return_evidence

ROOT = Path(__file__).resolve().parents[2]
EXTENSIONS = ("ts", "tsx", "js", "jsx")
BODY = "const response = await fetch('/item'); const raw = await response.json(); return raw.item;"
FORMS = {
    "anonymous_sync": "export default function() { return 1; }",
    "anonymous_async": "export default async function() { BODY }",
    "anonymous_generator": "export default function*() { yield 1; }",
    "named_default": "export default async function load() { BODY }",
    "named_export": "export async function load() { BODY }",
    "const_arrow": "export const load = async () => { BODY };",
    "mixed": "export default async function() { BODY }\r\nexport async function load() { BODY }",
}


@pytest.fixture(scope="module")
def native_batch(tmp_path_factory):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is unavailable")
    directory = tmp_path_factory.mktemp("anonymous-default")
    paths, sources = [], {}
    for extension in EXTENSIONS:
        for form, syntax in FORMS.items():
            source = ("\ufeff// π🚀 same captured bytes\r\nimport { save } from './writer';\r\n"
                      "export function Stable(value) { save(value); }\r\n"
                      + syntax.replace("BODY", BODY) + "\r\n"
                      "throw new Error('Authored source must never execute');\r\n")
            path = directory / (form + "." + extension)
            path.write_bytes(source.encode("utf-8"))
            paths.append(str(path));sources[(extension, form)] = (str(path), source)
    run = subprocess.run([node, str(ROOT / "tools/engines/ast_sequencer.cjs"),
                          "--batch-json", "--batch-metrics", *paths],
                         cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=90)
    assert run.returncode == 0, run.stderr
    envelope = json.loads(run.stdout)
    assert envelope["batchMeta"]["filesRequested"] == len(paths)
    assert envelope["batchMeta"]["filesReported"] == len(paths)
    assert set(envelope["results"]) == set(paths)
    return sources, envelope["results"]


@pytest.mark.parametrize("extension", EXTENSIONS)
@pytest.mark.parametrize("form", FORMS)
def test_anonymous_default_keeps_parser_and_named_return_contract(native_batch, extension, form):
    sources, results = native_batch
    path, source = sources[(extension, form)]
    raw = results[path]
    meta = next(row for row in raw if row.get("name") == "__file_meta__")
    assert meta["parserStatus"] == "observed"
    native = meta["responseJsonReturnEvidence"]
    expected = extension in {"ts", "tsx"} and form in {"named_default", "named_export", "const_arrow", "mixed"}
    assert native["record_count"] == int(expected)
    assert len(native["records"]) == int(expected)
    assert [row["callable_name"] for row in native["records"]] == (["load"] if expected else [])
    evidence = _response_json_return_evidence(raw, source)
    if extension in {"ts", "tsx"}:
        assert evidence["status"] == "observed"
    else:
        # Keep the existing unavailable JavaScript qualification distinct from
        # parser success and the independently admitted import-call companion.
        assert evidence["status"] == "unavailable" and evidence["reason"]
    assert len(evidence["records"]) == int(expected)
    assert evidence["schema_authority"] == evidence["promise_resolution"] == "not_established"
    assert evidence["runtime_proof"] == "not_performed"
    source_hash = hashlib.sha256(source.encode()).hexdigest()
    if extension in {"ts", "tsx"}:
        assert evidence["source_hash"] == source_hash
    if expected:
        row = evidence["records"][0]
        assert row["field_path"] == ["item"]
        assert row["callable_kind"] == ("const_async_arrow" if form == "const_arrow" else "async_function")
        span = row["spans"]["callable_binding"]
        assert source.encode()[span["start"]:span["end"]] == b"load"
    # The formerly aborting file still carries independent, exact import syntax.
    normalized = _normalize_polyglot_symbols(raw, source,
        "typescript" if extension in {"ts", "tsx"} else "javascript")
    stable = next(row for row in normalized if row["name"] == "Stable")
    assert direct_named_import_call_current(stable[KEY], stable["import_call_evidence"], stable,
        source_hash=source_hash, file_size=len(source.encode()), line_count=source.count("\n")+1)
    assert len(stable[KEY]["records"]) == 1
    assert stable[KEY]["records"][0]["binding"]["importedName"] == "save"
