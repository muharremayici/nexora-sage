"""Snapshot-local Test Impact evidence for a declared test directory."""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
from pathlib import Path
from tools.core.json_syntax import loads_json_strict
from tools.core.patch_input import PatchInputError, _read_confined

KEY = "declared_test_imports"
CONFIGS = tuple(f"vitest.config.{ext}" for ext in ("ts", "mts", "cts", "js", "mjs", "cjs"))
_HELPER = Path(__file__).with_suffix(".cjs")
_HASH = re.compile(r"[0-9a-f]{64}")
_JEST_CONFIGS = tuple("jest.config." + ext for ext in ("js", "jsx", "ts", "mts", "cts", "mjs", "cjs", "json"))
_JEST_EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".json", ".node")
_TS_LEAF_SUFFIXES = ("", *_JEST_EXTENSIONS, ".d.ts", ".d.mts", ".d.cts")
_JEST_TS_PROFILE = "jest_tsconfig_paths"


def _json_declaration(path):
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError("linked or non-file declaration")
    with path.open("rb") as stream:
        data = stream.read(512 * 1024 + 1)
    if len(data) > 512 * 1024:
        raise ValueError("declaration budget")
    declaration = loads_json_strict(data.decode("utf-8-sig"))
    if not isinstance(declaration, dict):
        raise ValueError("expected declaration object")
    return declaration, hashlib.sha256(data).hexdigest()


def _package_jest(root):
    path = root / "package.json"
    if not os.path.lexists(path):
        return None
    package, digest = _json_declaration(path)
    if "jest" not in package:
        return None
    request = {"jest": package["jest"], "package_sha256": digest}
    if isinstance(package["jest"], dict) and package["jest"].get("preset") == "ts-jest/presets/default-esm":
        config, sha256 = _json_declaration(root / "tsconfig.json")
        request.update(compiler={"config": config, "sha256": sha256}, resolution_suffixes=_TS_LEAF_SUFFIXES)
    return request


def _jest_candidates(test, module):
    if not _safe(test) or not isinstance(module, str) or len(module) > 1024:
        return ()
    match = re.fullmatch(r"(?:\./|(?:\.\./)+)(.+)", module)
    if not match or not _safe(match[1]):
        return ()
    stem = posixpath.normpath(posixpath.join(posixpath.dirname(test), module))
    if not _safe(stem):
        return ()
    ext = posixpath.splitext(stem)[1]
    if ext:
        return (stem,) if ext in (".js", ".jsx") else ()
    return (stem, *(stem + suffix for suffix in _JEST_EXTENSIONS))


def _jest_source(root, candidates):
    """A competing file, directory or link makes an extensionless witness ambiguous."""
    try:
        found = [name for name in candidates if os.path.lexists(root / name)]
        if len(found) == 1 and found[0].endswith((".js", ".jsx")):
            path = root / found[0]
            if path.resolve(strict=True) == path and path.is_file():
                return found[0]
    except (OSError, ValueError, RuntimeError):
        pass
    return None


def capture_inventory(root: Path, project: dict) -> dict | None:
    """Read literal runner declarations and resolve imports only to indexed source."""
    try:
        root = root.resolve(strict=True)
        configs = [name for name in CONFIGS if (root / name).exists()]
        package = None
        if not configs:
            package = _package_jest(root)
            if package is None:
                return None
            if any(os.path.lexists(root / name) for name in _JEST_CONFIGS):
                return {"version": 1, "runner": "jest", "status": "unavailable", "reason": "ambiguous_test_config"}
            configs = ["package.json"]
        project_root = Path(project["project"]["root"]).resolve(strict=True)
        relative = project_root.relative_to(root).as_posix()
        prefix = "" if relative == "." else relative + "/"
        if len(configs) != 1:
            return {"version": 1, "status": "unavailable", "reason": "ambiguous_test_config"}
        hashes = {}
        for key, meta in project["files"].items():
            if not isinstance(meta, dict):
                continue
            source = meta.get("workspace_rel")
            digest = meta.get("hash")
            if source == f"{prefix}{key}" and isinstance(digest, str) and _HASH.fullmatch(digest):
                hashes[source] = digest
        if len(hashes) > 32768:
            return {"version": 1, "status": "unavailable", "reason": "source_budget"}
        request = {"root": str(root), "config": configs[0], "project": relative, "sources": hashes}
        if package is not None:
            request.update(package)
        node = shutil.which("node")
        if not node:
            return {"version": 1, "status": "unavailable", "reason": "parser_unavailable"}
        proc = subprocess.run([node, str(_HELPER)], input=json.dumps(request), encoding="utf-8",
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=True)
        result = json.loads(proc.stdout)
        if package is not None:
            result["runner"] = "jest"
        if package is not None and result.get("status") == "captured" and result.get("profile") != _JEST_TS_PROFILE:
            accepted = []
            resolved = {}
            for row in result["imports"]:
                candidates = _jest_candidates(row["test"], row["module"])
                if candidates not in resolved:
                    resolved[candidates] = _jest_source(root, candidates)
                source = resolved[candidates]
                if source not in hashes or source.startswith(result["test_root"] + "/"):
                    result["unresolved_imports"] += 1
                    continue
                row["source"] = source
                accepted.append(row)
            result["imports"] = accepted
        for row in result.get("imports", []):
            row["source_sha256"] = hashes[row["source"]]
        return result
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        return {"version": 1, "status": "unavailable", "reason": "capture_unavailable"}


def store_inventory(project: dict, inventory: dict | None) -> None:
    if inventory is None:
        project.pop(KEY, None)
    else:
        project[KEY] = inventory


def _safe(value):
    return isinstance(value, str) and len(value) <= 1024 and all(
        re.fullmatch(r"[\w@.-]+", part, re.ASCII) and part not in (".", "..") for part in value.split("/")
    )



def prepare_case_query(case_query="", *, jest_suite="", jest_case_title="", vitest_suite="", vitest_case_title=""):
    """One pre-acquisition request check, reusing this owner's confined suite token."""
    if type(case_query) is not str:
        raise ValueError("invalid_case_query")
    if not case_query:
        return None
    if (any(type(v) is not str for v in (jest_suite, jest_case_title, vitest_suite, vitest_case_title))
            or bool(jest_suite) == bool(vitest_suite) or jest_case_title or vitest_case_title
            or not _safe(jest_suite or vitest_suite)):
        raise ValueError("invalid_case_query")
    from tools.core.test_impact_profiles import case_query_policy
    import unicodedata
    policy = case_query_policy()
    normalized = case_query.strip(" ")
    if (len(case_query) > policy["maximum_query_codepoints"] or not normalized
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in case_query)):
        raise ValueError("invalid_case_query")
    return {"selector_kind": policy["selector_kind"], "query": normalized,
            "maximum_query_codepoints": policy["maximum_query_codepoints"]}


def _verified_bytes(root, relative, expected, *, for_excerpt=False):
    if not _safe(relative) or not isinstance(expected, str) or not _HASH.fullmatch(expected):
        return None
    if for_excerpt:
        data = _read_confined(root, relative, 512 * 1024)
    else:
        try:
            path = root / relative
            if path.resolve(strict=True) != path or not path.is_file():
                return None
            with path.open("rb") as stream:
                data = stream.read(512 * 1024 + 1)
        except (ValueError, OSError, RuntimeError):
            return None
    if len(data) <= 512 * 1024 and hashlib.sha256(data).hexdigest() == expected:
        return data
    return None


def _selected_import_lines(data, numbers):
    try:
        # The AST owner decodes UTF-8 without the BOM and uses ECMAScript line terminators.
        lines = re.split(r"\r\n|[\r\n\u2028\u2029]", data.decode("utf-8-sig"))
    except UnicodeDecodeError:
        return {}
    return {n: lines[n - 1] for n in numbers if 1 <= n <= len(lines) and len(lines[n - 1]) <= 320}


def _literal_at_column(text, point):
    # TypeScript reports UTF-16 columns even when a leading character uses two code units.
    if not text or not text.expandtabs().isprintable() or point["column"] > 2 * len(text):
        return False
    offset = 2 * (point["column"] - 1)
    encoded = text.encode("utf-16-le")
    return any(encoded.startswith((quote + point["module"] + quote).encode("utf-16-le"), offset)
               for quote in ("'", '"'))


def _symbol(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z_$][\w$]{0,127}", value, re.ASCII) is not None


def _routes_to_target(inventory, files, source, target_rel, verify, live_root, checked_leaves, *, evidence_key="reexports"):
    """Index proven names, including the identities of all competing star branches."""
    evidence = inventory.get(evidence_key)
    if not isinstance(evidence, dict) or evidence.get("status") not in ("partial", "captured"):
        return {}, "unavailable"
    routes = evidence.get("routes")
    if not isinstance(routes, list) or len(routes) > 512:
        return {}, "invalid_inventory"
    if source != target_rel and not source.endswith("/" + target_rel):
        return {}, "invalid_inventory"
    prefix = source[:-len(target_rel)]

    def unique_leaf(path):
        if path not in checked_leaves:
            checked_leaves[path] = _existing_leaf_candidates(live_root, path) == [path]
        return checked_leaves[path]

    def matches_witness(path, expected):
        if not path.startswith(prefix):
            return False
        meta = files.get(path[len(prefix):])
        return (isinstance(meta, dict) and meta.get("workspace_rel") == path
                and meta.get("hash") == expected and verify(path, expected))

    result = {}
    status = evidence["status"]
    seen = set()
    for route in routes:
        if not isinstance(route, dict):
            return {}, "invalid_inventory"
        entry, name = route.get("entry"), route.get("name")
        if not _safe(entry) or not _symbol(name) or (entry, name) in seen:
            return {}, "invalid_inventory"
        seen.add((entry, name))
        if route.get("source") != source:
            continue
        witnesses = route.get("witnesses")
        if (entry == source or not _symbol(route.get("source_name")) or not isinstance(witnesses, dict)
                or not 2 <= len(witnesses) <= 16 or entry not in witnesses or source not in witnesses
                or any(type(route.get(k)) is not int or route[k] < 1 for k in ("export_line", "declaration_line"))
                or not all(_safe(p) and isinstance(h, str) and _HASH.fullmatch(h) for p, h in witnesses.items())):
            return {}, "invalid_inventory"
        if not all(matches_witness(p, h) for p, h in witnesses.items()):
            status = "partial_stale"
            continue
        if inventory.get("profile") == _JEST_TS_PROFILE:
            leaves = route.get("extensionless")
            if (not isinstance(leaves, list) or len(leaves) > 15
                    or not all(isinstance(p, str) and p != entry and p in witnesses
                               and p.endswith((".ts", ".tsx")) for p in leaves)):
                return {}, "invalid_inventory"
            if live_root is not None and not all(unique_leaf(p) for p in leaves):
                status = "partial_stale"
                continue
        result[entry, name] = {k: route[k] for k in
                              ("entry", "name", "source", "source_name", "export_line", "declaration_line")}
        result[entry, name]["entry_sha256"] = witnesses[entry]
    return result, status


def _existing_leaf_candidates(root, leaf):
    stem = posixpath.splitext(leaf)[0]
    found = []
    for suffix in _TS_LEAF_SUFFIXES:
        candidate = stem + suffix
        try:
            (root / candidate).lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return []
        found.append(candidate)
    return found


def _type_references(inventory, routes, status, verify, type_symbol):
    """Type positions have a separate result set and do not participate in value ranking."""
    result = {"status": status, "scope": "explicit_type_import_first_bound_reference_one_reexport",
              "execution": "not_run_by_sage", "records": [], "omitted": 0}
    if type_symbol:
        if not _symbol(type_symbol):
            return {**result, "status": "invalid_type_symbol"}
        result["type_symbol"] = type_symbol
    rows = inventory.get("type_uses")
    if status == "unavailable" or status == "invalid_inventory":
        return result
    if not isinstance(rows, list) or len(rows) > 512:
        return {**result, "status": "invalid_inventory"}
    for row in rows:
        if (not isinstance(row, dict) or not all(_symbol(row.get(k)) for k in ("name", "local"))
                or not all(_safe(row.get(k)) for k in ("source", "test", "module"))
                or not row["test"].startswith(inventory["test_root"] + "/")
                or not all(isinstance(row.get(k), str) and _HASH.fullmatch(row[k]) for k in ("test_sha256", "source_sha256"))
                or not all(type(row.get(k)) is int and row[k] >= 1 for k in ("import_line", "use_line"))):
            return {**result, "status": "invalid_inventory", "records": [], "omitted": 0}
        route = routes.get((row["source"], row["name"]))
        if not route or (type_symbol and type_symbol != route["source_name"]):
            continue
        if row["source_sha256"] != route["entry_sha256"] or not verify(row["test"], row["test_sha256"]):
            result["status"] = "partial_stale"
            continue
        if len(result["records"]) == 64:
            result["omitted"] += 1
            continue
        record = {key: row[key] for key in ("test", "test_sha256", "module", "local", "import_line", "use_line")}
        result["records"].append({**record, "via_reexport": route})
    return result


def _inspect_suite_assertions(data, title, *, runner, suite, case_query=None):
    """Use only the bytes already admitted for excerpt disclosure."""
    node = shutil.which("node")
    if node:
        try:
            request = {"text": data.decode("utf-8-sig"), "title": title, "runner": runner, "suite": suite}
            if case_query is not None:
                request["case_query"] = case_query
            result = subprocess.run([node, str(_HELPER.with_name("declared_jest_assertions.cjs"))],
                                    input=json.dumps(request), encoding="utf-8", stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=10, check=True)
            return json.loads(result.stdout)
        except (UnicodeError, ValueError, OSError, subprocess.SubprocessError):
            pass
    return {"reason": "parser_unavailable", "records": [], "omitted": 0}


def import_observations(project, target_rel, *, live_root=None, import_excerpts=None, jest_suite="", jest_case_title="",
                        vitest_suite="", vitest_case_title="", type_symbol="", case_query=""):
    """Read captured edges only. A live query verifies matching inputs without a directory walk."""
    query = prepare_case_query(case_query, jest_suite=jest_suite, jest_case_title=jest_case_title,
                               vitest_suite=vitest_suite, vitest_case_title=vitest_case_title)
    inventory = project.get(KEY) if isinstance(project, dict) else None
    summary = {"status": "unavailable", "scope": "captured_named_value_imports_in_declared_test_root"}
    if type_symbol:
        summary["type_references"] = {"status": "unavailable" if _symbol(type_symbol) else "invalid_type_symbol",
                                      "records": [], "omitted": 0, "execution": "not_run_by_sage"}
    wants_vitest = bool(vitest_suite or vitest_case_title)
    wants_jest = bool(jest_suite or jest_case_title)
    requested_runner = "vitest" if wants_vitest else "jest"
    suite, title = (vitest_suite, vitest_case_title) if wants_vitest else (jest_suite, jest_case_title)
    lookup_key = requested_runner + "_assertions"
    if wants_vitest or wants_jest:
        syntax = ("literal describe/it/test names with inline block callbacks; single-line expect(value).matcher(...) "
                  "or expect(value).not.matcher(...) in the case body or an inline JSX callback")
        if wants_vitest:
            syntax = ("named value imports from vitest; " + syntax
                      + "; TypeScript expectTypeOf<T>() or expectTypeOf(value), optionally .not, with"
                      " toMatchTypeOf<U>() or toEqualTypeOf<U>() in the case body or a supported inline callback")
        summary[lookup_key] = {"scope": "suite_source_only", "execution": "not_run_by_sage",
                               "syntax": syntax,
                               "changed_behavior": "not_established", "records": [], "omitted": 0,
                               "reason": f"no_verified_declared_{requested_runner}_suite"}
        if (wants_vitest and wants_jest) or not _safe(suite) or len(title) > 120 or (title and not title.isprintable()):
            summary[lookup_key]["reason"] = "invalid_suite_or_title"
            suite = ""
    if not isinstance(inventory, dict) or inventory.get("version") != 1:
        return {}, {**summary, "reason": "no_supported_inventory"}
    runner = inventory.get("runner", "vitest")
    if runner != requested_runner:
        suite = ""
    jest = runner == "jest"
    profile = inventory.get("profile")
    if "profile" in inventory and (not jest or profile != _JEST_TS_PROFILE):
        return {}, {**summary, "reason": "invalid_inventory"}
    relative_jest = jest and not profile
    if profile:
        summary["scope"] = "captured_named_value_imports_in_tsconfig_test_subset_of_jest_root"
    elif jest:
        summary["scope"] = "captured_relative_value_imports_in_declared_jest_root"
    if inventory.get("status") != "captured":
        return {}, {**summary, "reason": inventory.get("reason", "incomplete_capture")}
    declarations = inventory.get("declarations")
    keys = set(declarations) if isinstance(declarations, dict) else set()
    declared = keys == {"package.json"} if jest else (
        runner == "vitest" and len(keys) == 2 and "tsconfig.json" in keys and bool(keys.intersection(CONFIGS)))
    if profile:
        declared = keys == {"package.json", "tsconfig.json"}
    test_root = inventory.get("test_root")
    rows = inventory.get("imports")
    if (not _safe(test_root) or not isinstance(rows, list) or len(rows) > 512
            or not declared
            or not all(isinstance(h, str) and _HASH.fullmatch(h) for h in declarations.values())):
        return {}, {**summary, "reason": "invalid_inventory"}
    files = project.get("files")
    target = files.get(target_rel) if isinstance(files, dict) else None
    if not isinstance(target, dict):
        return {}, {**summary, "reason": "target_unindexed"}
    source = target.get("workspace_rel")
    digest = target.get("hash")
    if not _safe(source) or not isinstance(digest, str) or not _HASH.fullmatch(digest):
        return {}, {**summary, "reason": "target_unindexed"}
    verified = {}
    live_root = Path(live_root).resolve() if live_root is not None else None
    requested_lines = {}
    selected_lines = {}
    selected_suite = None
    checked_dirs = {}
    if suite and wants_vitest and live_root is not None:
        if any(os.path.lexists(live_root / key) for key in CONFIGS if key not in declarations):
            suite = ""
    if live_root is not None and (import_excerpts is not None or suite):
        for row in rows:
            if isinstance(row, dict) and _safe(row.get("test")) and type(row.get("line")) is int:
                if import_excerpts is not None or row["test"] == suite:
                    requested_lines.setdefault(row["test"], set()).add(row["line"])
        for key, meta in files.items():
            requested_lines.pop(key, None)
            if isinstance(meta, dict) and isinstance(meta.get("workspace_rel"), str):
                requested_lines.pop(meta["workspace_rel"], None)

    def verify(path, expected):
        nonlocal selected_suite
        if live_root is None:
            return True
        identity = (path, expected)
        if identity not in verified:
            if profile:
                for parent in Path(path).parents:
                    if parent == Path("."):
                        break
                    if parent not in checked_dirs:
                        checked_dirs[parent] = any(os.path.lexists(live_root / parent / config)
                                                   for config in ("tsconfig.json", "jsconfig.json"))
                    if checked_dirs[parent]:
                        verified[identity] = False
                        return False
            for_excerpt = path in requested_lines
            try:
                data = _verified_bytes(live_root, path, expected, for_excerpt=for_excerpt)
            except PatchInputError:
                # Text disclosure has a stricter file boundary than static edge verification.
                for_excerpt = False
                data = _verified_bytes(live_root, path, expected)
            verified[identity] = data is not None
            if data is not None and for_excerpt:
                selected_lines[identity] = _selected_import_lines(data, requested_lines[path])
                if path == suite:
                    selected_suite = (expected, data)
        return verified[identity]

    if live_root is not None:
        if profile and os.path.lexists(live_root / "jsconfig.json"):
            return {}, {**summary, "reason": "inputs_changed_or_missing"}
        if jest and any(os.path.lexists(live_root / name) for name in (*_JEST_CONFIGS, *CONFIGS)):
            return {}, {**summary, "reason": "inputs_changed_or_missing"}
        if not all(verify(p, h) for p, h in declarations.items()) or not verify(source, digest):
            return {}, {**summary, "reason": "inputs_changed_or_missing"}
    checked_leaves = {}
    routes, route_status = ({}, "not_applicable") if relative_jest else _routes_to_target(
        inventory, files, source, target_rel, verify, live_root, checked_leaves)
    if profile and ("type_reexports" in inventory or type_symbol):
        type_routes, type_status = _routes_to_target(inventory, files, source, target_rel, verify,
                                                     live_root, checked_leaves, evidence_key="type_reexports")
        summary["type_references"] = _type_references(inventory, type_routes, type_status, verify, type_symbol)
        summary["type_references"]["target_sha256"] = digest
    observed = {}
    stale = False
    for row in rows:
        if not isinstance(row, dict):
            return {}, {**summary, "reason": "invalid_inventory"}
        entry = row.get("source")
        names = row.get("names")
        if profile and not (isinstance(names, list) and 1 <= len(names) <= 64 and all(_symbol(n) for n in names)):
            return {}, {**summary, "reason": "invalid_inventory"}
        matched = []
        if entry != source:
            if relative_jest:
                continue
            if not (_safe(entry) and isinstance(names, list) and len(names) <= 64 and all(_symbol(n) for n in names)):
                continue
            matched = [routes[entry, name] for name in dict.fromkeys(names) if (entry, name) in routes]
            if not matched:
                continue
        test = row.get("test")
        test_hash = row.get("test_sha256")
        module = row.get("module")
        candidates = _jest_candidates(test, module) if relative_jest else ()
        valid_module = (source in candidates and source.endswith((".js", ".jsx"))
                        and not source.startswith(test_root + "/")) if relative_jest else _safe(module)
        if (not _safe(test) or not test.startswith(test_root + "/") or not valid_module
                or (entry == source and row.get("source_sha256") != digest)
                or not isinstance(test_hash, str) or not _HASH.fullmatch(test_hash)
                or any(type(row.get(k)) is not int or row[k] < 1 for k in ("line", "column"))):
            return {}, {**summary, "reason": "invalid_inventory"}
        if not verify(test, test_hash) or (relative_jest and live_root is not None and _jest_source(live_root, candidates) != source):
            stale = True
            continue
        point = {key: row[key] for key in ("module", "line", "column", "test_sha256")}
        if "import_form" in row:
            if not relative_jest or row["import_form"] != "jest_before_each_require":
                return {}, {**summary, "reason": "invalid_inventory"}
            point["import_form"] = row["import_form"]
        point["source_sha256"] = digest
        if entry == source:
            observed.setdefault(test, []).append(point)
        else:
            for route in matched:
                if route["entry_sha256"] == row.get("source_sha256"):
                    observed.setdefault(test, []).append({**point, "via_reexport": route})
                else:
                    route_status = "invalid_inventory"
    status = "partial_unresolved" if inventory.get("unresolved_imports") else "captured"
    # Publish only an accepted edge, after inventory validation. Source text never enters the Atlas.
    if import_excerpts is not None or selected_suite is not None:
        for test, points in observed.items():
            excerpt_pending = import_excerpts is not None
            for point in points:
                text = selected_lines.get((test, point["test_sha256"]), {}).get(point["line"])
                if _literal_at_column(text, point):
                    if excerpt_pending:
                        import_excerpts[source, test] = (point.copy(), text)
                        excerpt_pending = False
                    if test == suite and selected_suite is not None and selected_suite[0] == point["test_sha256"]:
                        if "via_reexport" in point:
                            continue
                        summary[lookup_key].update(
                            suite=test, test_sha256=selected_suite[0],
                            **_inspect_suite_assertions(selected_suite[1], title, runner=runner, suite=test,
                                                       **({"case_query": query} if query is not None else {})))
                    break
    return observed, {**summary, "status": "partial_stale" if stale else status, "reexports": route_status,
                      "unresolved_imports": inventory.get("unresolved_imports", 0),
                      "test_root": test_root, "declarations": declarations, "live_inputs_checked": live_root is not None}


def captured_test_source_index(project, suites, *, native_roles=False, metadata_limit=262144):
    """One bounded, pure index of recorded test byte identities; never test execution."""
    inventory = project.get(KEY) if isinstance(project, dict) else None
    result = {suite: {"reason": "captured_inventory_unavailable"} for suite in suites}
    if (not isinstance(inventory, dict) or inventory.get("version") != 1
            or inventory.get("status") != "captured" or inventory.get("runner", "vitest") not in ("jest", "vitest")
            or not _safe(inventory.get("test_root"))):
        return result
    rows = inventory.get("imports")
    if not isinstance(rows, list) or len(rows) > 512:
        return result
    if native_roles:
        runner, profile = inventory.get("runner", "vitest"), inventory.get("profile")
        declarations = inventory.get("declarations")
        keys = set(declarations) if isinstance(declarations, dict) else set()
        valid = (keys == {"package.json", "tsconfig.json"} if profile == _JEST_TS_PROFILE else
                 keys == {"package.json"} if runner == "jest" else
                 len(keys) == 2 and "tsconfig.json" in keys and bool(keys.intersection(CONFIGS)))
        if (not valid or (profile is not None and (runner != "jest" or profile != _JEST_TS_PROFILE))
                or not all(isinstance(h, str) and _HASH.fullmatch(h) for h in declarations.values())):
            return {suite: {"reason": "invalid_test_inventory"} for suite in suites}
    selected = {suite: [] for suite in suites}
    charge = 0
    for row in rows:
        if not isinstance(row, dict) or type(row.get("test")) is not str or row["test"] not in selected:
            continue
        suite = row["test"]
        if native_roles:
            source, digest = row.get("source"), row.get("source_sha256")
            if not _safe(source) or not isinstance(digest, str) or not _HASH.fullmatch(digest):
                return {name: {"reason": "invalid_test_inventory"} for name in suites}
            charge += len(suite.encode("utf-8")) + len(source.encode("utf-8")) + 128
            if charge > metadata_limit:
                return {name: {"reason": "test_identity_budget"} for name in suites}
        selected[suite].append(row)
    for suite, chosen in selected.items():
        if not _safe(suite) or not suite.startswith(inventory["test_root"] + "/"):
            continue
        if not chosen:
            result[suite] = {"reason": "suite_not_captured"}
            continue
        hashes = {row.get("test_sha256") for row in chosen if isinstance(row.get("test_sha256"), str)}
        if (len(hashes) != 1 or len(chosen) != sum(isinstance(row.get("test_sha256"), str) for row in chosen)
                or not _HASH.fullmatch(next(iter(hashes)))):
            result[suite] = {"reason": "captured_hash_ambiguous"}
            continue
        value = {"reason": "captured_test_identity", "test_sha256": next(iter(hashes))}
        if native_roles:
            value["witnesses"] = tuple((row["source"], row["source_sha256"]) for row in chosen)
            value["declarations"] = dict(inventory["declarations"])
            value["runner"] = inventory.get("runner", "vitest")
            value["profile"] = inventory.get("profile")
            value["test_root"] = inventory["test_root"]
        result[suite] = value
    return result


def compiler_test_source_observation(project, data, suite, max_rows):
    """Compare captured inventory to recorded compiler text, without filesystem access."""
    result = {"version": "v1-declared-test-compiler-source", "status": "unavailable",
              "reason": "captured_inventory_unavailable",
              "freshness": "captured_snapshot_and_recorded_invocation"}
    if not _safe(suite) or type(max_rows) is not int or max_rows < 1:
        return {**result, "reason": "invalid_selector"}
    result["suite"] = suite
    inventory = project.get(KEY) if isinstance(project, dict) else None
    identity = captured_test_source_index(project, [suite])[suite]
    if "test_sha256" not in identity:
        return {**result, "reason": identity["reason"]}
    rows = inventory["imports"]
    selected = [row for row in rows if isinstance(row, dict) and row.get("test") == suite]
    if not selected:
        return {**result, "reason": "suite_not_captured"}
    digest = identity["test_sha256"]
    result["test_sha256"] = digest
    metadata = project.get("project")
    root = metadata.get("root") if isinstance(metadata, dict) else None
    context = data.get("semantic_context") if isinstance(data, dict) else None
    manifest = data.get("checked_source_manifest") if isinstance(data, dict) else None
    if (not isinstance(data, dict) or not isinstance(root, str) or not Path(root).is_absolute() or ".." in Path(root).parts
            or data.get("status") != "OK" or data.get("mode") != "semantic"
            or not isinstance(context, dict) or not isinstance(manifest, dict)
            or not isinstance(data.get("project_root"), str) or not Path(data["project_root"]).is_absolute()
            or ".." in Path(data["project_root"]).parts
            or not isinstance(context.get("project_root"), str)
            or Path(context["project_root"]) != Path(data["project_root"])
            or manifest.get("version") != "v1" or manifest.get("hash_basis") != "sha256_utf8_source_text"
            or manifest.get("scope") != "semantic_context_not_snapshot_bound"):
        return {**result, "reason": "compiler_context_unavailable"}
    compiler_root = Path(data["project_root"])
    indexed = project.get("files")
    if not isinstance(indexed, dict) or len(indexed) > 32768:
        return {**result, "reason": "compiler_context_unavailable"}
    for row in selected:
        source = row.get("source")
        source_hash = row.get("source_sha256")
        if not _safe(source) or not isinstance(source_hash, str) or not _HASH.fullmatch(source_hash):
            return {**result, "reason": "compiler_context_unavailable"}
        matches = [key for key, meta in indexed.items()
                   if isinstance(meta, dict) and meta.get("workspace_rel") == source
                   and meta.get("hash") == source_hash]
        if (len(matches) != 1 or not _safe(matches[0])
                or Path(root) / matches[0] != compiler_root / source):
            return {**result, "reason": "compiler_context_unavailable"}
    files, observations = manifest.get("files"), context.get("observations")
    if (not isinstance(files, list) or not isinstance(observations, list)
            or len(files) > max_rows or len(observations) > max_rows):
        return {**result, "reason": "compiler_records_unavailable"}
    matches = [row for row in files if isinstance(row, dict) and row.get("file") == suite]
    if len(matches) != 1:
        return {**result, "reason": "source_manifest_missing_or_ambiguous"}
    observed = matches[0].get("sha256")
    if not isinstance(observed, str) or not _HASH.fullmatch(observed):
        return {**result, "reason": "source_manifest_hash_unavailable"}
    result["source_file_sha256"] = observed
    target = compiler_root / suite
    reads = [row for row in observations if isinstance(row, dict) and row.get("stage") == "compiler"
             and row.get("operation") == "readFile" and isinstance(row.get("path"), str)
             and Path(row["path"]) == target]
    if not reads or any(row.get("allowed") is not True or row.get("input_scope") != "workspace"
                        or row.get("access_status") != "present" or not isinstance(row.get("value"), dict)
                        or row["value"].get("text_sha256") != observed for row in reads):
        return {**result, "reason": "compiler_read_missing_or_inconsistent"}
    result["compiler_read_sha256"] = observed
    if digest != observed:
        return {**result, "reason": "recorded_text_differs"}
    return {**result, "status": "matching_recorded_text", "reason": "captured_and_compiler_text_match"}
