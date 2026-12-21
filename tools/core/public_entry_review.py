"""Source-backed review of a missing direct package export for a React class."""
import hashlib
from pathlib import Path, PurePosixPath
import re
import sqlite3

from tools.core.atlas_io import load_atlas_file_metadata
from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION
from tools.core.json_syntax import loads_json_strict
from tools.core.patch_input import _read_confined

# Limit the optional lookup to one small barrel and at most four peer reads.
MAX_SOURCE_BYTES = 64 * 1024
MAX_ENTRY_LINES = 32
MAX_PEER_PROBES = 4
IDENT = r"[A-Za-z_$][A-Za-z_$0-9]*"
REEXPORT = re.compile(
    rf"""export\s*\{{\s*default\s+as\s+({IDENT})\s*\}}\s*from\s*(['"])\./({IDENT})(?:\.js)?\2\s*;?"""
)


def _declared_entry(manifest, entry):
    """Join literal main/module to the source barrel, directly or via a declared Babel build."""
    if not isinstance(manifest, dict) or any(k in manifest for k in ("exports", "browser")):
        return None
    scripts = manifest.get("scripts", {})
    if not isinstance(scripts, dict):
        return None
    build = scripts.get("build", "")
    if not isinstance(build, str):
        return None
    source_dir = PurePosixPath(entry).parent.as_posix()
    steps = [s.strip() for s in build.split("&&")]
    invoked = {"build": build}
    for step in steps:
        match = re.fullmatch(r"(?:yarn(?: run)?|npm run|pnpm(?: run)?) (build:[\w-]+)", step)
        if match and isinstance(scripts.get(match[1]), str):
            invoked[match[1]] = scripts[match[1]]
    evidence = {}
    for key in ("main", "module"):
        if key not in manifest:
            continue
        value = manifest[key]
        if not isinstance(value, str):
            return None
        literal = value.removeprefix("./")
        if literal == entry:
            evidence[key] = {"target": value}
            continue
        if not re.fullmatch(r"(?:[\w-]+/){1,3}index\.js", literal):
            return None
        output_dir = re.escape(str(PurePosixPath(literal).parent))
        command = rf"(?:cross-env BABEL_ENV=[\w-]+ )?babel ([\w./-]+) --out-dir {output_dir}"
        matches = [(name, match[1]) for name, script in invoked.items()
                   if (match := re.fullmatch(command, script))]
        if len(matches) != 1 or matches[0][1] != source_dir:
            return None
        evidence[key] = {"target": value, "build_script": matches[0][0]}
    return evidence or None


def _react_class(info, name, *, default_required):
    symbols = info.get("symbols")
    if not isinstance(symbols, list):
        return None
    classes = [s for s in symbols if isinstance(s, dict) and s.get("name") == name
               and s.get("canonical_symbol_type") == "class"
               and type(s.get("line")) is int and s["line"] > 0
               and s.get("extends") in (["React.Component"], ["React.PureComponent"])
               and isinstance(s.get("dependency_imports"), list)
               and any(b.get("source") == "react" and b.get("localName") == "React"
                       and b.get("kind") in ("default", "namespace")
                       for b in s.get("dependency_imports", []) if isinstance(b, dict))]
    if len(classes) != 1:
        return None
    cls = classes[0]
    allowed_kinds = {"default"} if default_required else {"default", "named"}
    if cls.get("exported") is True and cls.get("export_kind") in allowed_kinds:
        return cls.get("line")
    if any(s.get("type") == "DefaultExport" and s.get("export_kind") == "default"
           and s.get("signature") in (f"export default {name}", f"export default {name};")
           for s in symbols if isinstance(s, dict)):
        return cls.get("line")
    return None


def _barrel_exports(content, info):
    """Require a whole literal barrel. Stars, aliases or extra statements leave visibility open."""
    lines = content.decode("utf-8-sig").splitlines()
    if len(lines) > MAX_ENTRY_LINES:
        return None
    exports = {}
    for line, text in enumerate(lines, 1):
        if not text.strip():
            continue
        match = REEXPORT.fullmatch(text.strip())
        if not match or match[1] != match[3] or match[1] in exports:
            return None
        exports[match[1]] = line
    if not isinstance(info.get("symbols"), list) or not isinstance(info.get("import_records"), list):
        return None
    recorded = {(s["name"], s["line"]) for s in info["symbols"]
                if isinstance(s, dict) and s.get("type") == "ReExportedSymbol"
                and isinstance(s.get("name"), str) and type(s.get("line")) is int}
    return exports if recorded == set(exports.items()) else None


def public_entry_review(raw_dir, impact):
    """Return an optional question. A missing or ambiguous witness adds no graph edge."""
    status = impact.get("target_path_status") or {}
    path = impact.get("target_file") or ""
    if (impact.get("status") != "ok" or impact.get("direct_dependents_count") != 0
            or impact.get("path_projection_status") != "resolved"
            or status.get("source_snapshot_status") != "ok" or status.get("drift_check_status") != "match"
            or not all(status.get(k) is True for k in ("inside_root", "exists", "indexed"))
            or not re.fullmatch(r"(?:[\w-]+/)?[A-Z][A-Za-z0-9_$]*\.js", path)):
        return None
    source = PurePosixPath(path)
    project, sep, atlas_rel = (status.get("resolved_node") or "").partition("::")
    if not sep or project != impact.get("target_project") or atlas_rel not in (path, source.name):
        return None
    root = Path(impact.get("analysis_root") or "")
    if not root.is_absolute() or Path(status.get("target_abs") or "") != root / path:
        return None

    def metadata(relative, repo_path):
        info = load_atlas_file_metadata(raw_dir, project, relative)
        if not isinstance(info, dict):
            return None
        parser = info.get("parser_evidence") or {}
        if (isinstance(parser, dict) and info.get("ast_contract_version") == AST_CONTRACT_VERSION
                and info.get("project_key") == project and info.get("atlas_rel_path") == relative
                and info.get("workspace_rel") == repo_path and info.get("canonical_file_path") is True
                and parser.get("status") == "observed" and parser.get("parser_kind") == "typescript_compiler_api"
                and parser.get("parser_diagnostic_count") == 0):
            return info
        return None

    def read_indexed(relative):
        sibling = source.with_name(relative).as_posix()
        info = metadata(PurePosixPath(atlas_rel).with_name(relative).as_posix(), sibling)
        if not info:
            return None, None
        data = _read_confined(root, sibling, MAX_SOURCE_BYTES)
        if hashlib.sha256(data).hexdigest() != info.get("hash"):
            return None, None
        return info, data

    try:
        # A nested manifest (including a link) changes the package boundary.
        if source.parent.parts:
            try:
                (root / source.parent / "package.json").lstat()
            except FileNotFoundError:
                pass
            else:
                return None
        entry = source.with_name("index.js").as_posix()
        raw_manifest = _read_confined(root, "package.json", MAX_SOURCE_BYTES)
        fields = _declared_entry(loads_json_strict(raw_manifest.decode("utf-8-sig")), entry)
        if not fields:
            return None
        candidate = metadata(atlas_rel, path)
        if not candidate or not candidate.get("hash") or candidate["hash"] != status.get("live_file_hash") or (
                candidate["hash"] != status.get("source_snapshot_hash")):
            return None
        component_line = _react_class(candidate, source.stem, default_required=False)
        if not component_line:
            return None
        barrel, content = read_indexed("index.js")
        exports = _barrel_exports(content, barrel) if barrel else None
        if not exports or source.stem in exports:
            return None
        peers = []
        candidates = [name for name in exports if name[0].isupper()]
        for name in candidates[:MAX_PEER_PROBES]:
            filename = name + ".js"
            rel = PurePosixPath(atlas_rel).with_name(filename).as_posix()
            if not any(r.get("source") == rel and r.get("kind") == "reexport"
                       and r.get("raw_source") in ("./" + name, "./" + filename)
                       for r in barrel.get("import_records", []) if isinstance(r, dict)):
                continue
            peer, _ = read_indexed(filename)
            cls_line = _react_class(peer, name, default_required=True) if peer else None
            if cls_line:
                peers.append({"name": name, "entry_line": exports[name], "class_line": cls_line,
                              "file": source.with_name(filename).as_posix(), "sha256": peer["hash"]})
            if len(peers) == 2:
                break
        if len(peers) < 2:
            return None
        return {"status": "review_candidate", "question": f"Should {source.stem} be exposed through {entry}?",
                "component": path, "component_line": component_line, "component_sha256": candidate["hash"],
                "entry": entry, "entry_sha256": barrel["hash"], "sibling_exports": peers,
                "manifest": "package.json", "manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
                "declared_entries": fields, "intent": "unknown", "mutation_proposed": False}
    except (ValueError, OSError, RuntimeError, RecursionError, sqlite3.Error):
        return None
