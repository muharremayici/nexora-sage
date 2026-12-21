"""Optional offline evidence joining Atlas controller bindings to a selected npm ESM entry."""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import zlib
from pathlib import Path, PurePosixPath

from tools.core.json_syntax import loads_json_strict

MIB = 1024 * 1024
SCOPE = "selected_archive_module_field"


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _bounded(stream, limit):
    data = stream.read(limit + 1)
    _require(len(data) <= limit, "input_size_limit")
    return data


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _object(raw):
    value = loads_json_strict(raw.decode("utf-8-sig"))
    _require(isinstance(value, dict), "invalid_json_object")
    return value


def _archive(path, integrity):
    with Path(path).open("rb") as stream:
        raw = _bounded(stream, 16 * MIB)
    actual = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
    _require(integrity == actual, "archive_integrity_mismatch")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        unpacked = _bounded(stream, 64 * MIB)
    members = {}
    with tarfile.open(fileobj=io.BytesIO(unpacked), mode="r:") as tar:
        for index, member in enumerate(tar):
            _require(index < 12000, "archive_member_limit")
            if member.isdir():
                continue
            prefix, sep, key = member.name.partition("/")
            _require(prefix == "package" and sep and key and not any(x in ("", ".", "..") for x in key.split("/"))
                     and not re.search(r"[\\:\x00]", key), "invalid_archive_path")
            _require(member.isfile() and not member.sparse and key not in members, "non_regular_or_duplicate_member")
            members[key] = member
        _require("package.json" in members, "missing_package_manifest")
        def read(name, limit):
            _require(members[name].size <= limit, "archive_member_size_limit")
            with tar.extractfile(members[name]) as stream:
                return _bounded(stream, limit)
        manifest = _object(read("package.json", MIB))
        entry = manifest.get("module")
        _require(isinstance(entry, str) and "exports" not in manifest, "unsupported_package_entry")
        entry = entry.removeprefix("./")
        _require(entry in members and entry.endswith(".js"), "missing_module_entry")
        directory = PurePosixPath(entry).parent
        files = {}
        source = {}
        for key in members:
            if PurePosixPath(key).is_relative_to(directory) and key.endswith((".js", ".js.map")):
                contents = read(key, 2 * MIB)
                if key.endswith(".map"):
                    _object(contents)
                files[key] = contents.decode("utf-8")
            elif key.endswith((".tsx", ".ts")) and not key.endswith(".d.ts"):
                source[key] = members[key]
        # Keep the original bytes for just the indexed controllers, using tar offsets.
        spans = {key: (m.offset_data, m.size) for key, m in source.items()}
    return manifest, entry, _sha(raw), files, spans, unpacked


def _indexed_manifest(project):
    captured = project.get("typescript_auxiliary_inputs", {}).get("files", {}).get("package.json", {})
    _require(captured.get("status") == "ok" and captured.get("canonical_file_path") is True, "unbound_project_manifest")
    path = Path(project["project"]["root"]) / "package.json"
    _require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file(), "unbound_project_manifest")
    with path.open("rb") as stream:
        data = _bounded(stream, MIB)
    digest = _sha(data)
    _require(digest == captured.get("raw_sha256"), "stale_project_manifest")
    return _object(data), digest


def _candidates(rows, provider, package, atlas):
    controllers = {}
    for row in rows:
        if row["project"] != provider:
            continue
        for hook in row.get("mutation_feedback", []):
            for binding in hook.get("controller_bindings", []):
                file = binding["file"]
                digest = atlas[provider]["files"].get(file, {}).get("hash")
                witnesses = binding["witnesses"]
                if (digest and witnesses and witnesses[-1]["file"] == file and
                        all(w.get("source_hash") == atlas[provider]["files"].get(w["file"], {}).get("hash")
                            and w.get("source_hash") for w in witnesses)):
                    controllers.setdefault(binding["controller"], []).append((file, digest, row["file"], hook["line"], witnesses))
    manifests = {}
    candidates = []
    for row in rows:
        project = row["project"]
        flow = row.get("pending_state_flow", {})
        if project == provider or not flow.get("source_hash") or flow["source_hash"] != atlas[project]["files"].get(row["file"], {}).get("hash"):
            continue
        for site in flow.get("records", []):
            if site["kind"] != "jsx_prop" or site["spec"] != package or site["imported"] not in controllers:
                continue
            if project not in manifests:
                try:
                    manifests[project] = _indexed_manifest(atlas[project])
                except (OSError, ValueError):
                    manifests[project] = {}, None
            manifest, manifest_sha = manifests[project]
            constraints = [manifest[key][package] for key in ("dependencies", "peerDependencies", "optionalDependencies")
                           if isinstance(manifest.get(key), dict) and package in manifest[key]]
            for file, digest, hook_file, hook_line, witnesses in controllers[site["imported"]]:
                _require(len(candidates) < 64, "package_candidate_limit")
                observation = {"project": project, "file": row["file"], "source_hash": flow["source_hash"],
                               "consumer_manifest_sha256": manifest_sha, "site": site, "controller_file": file,
                               "controller_hash": digest, "mutation_file": hook_file, "mutation_line": hook_line,
                               "mutation_witnesses": witnesses}
                routes = [i for i, route in enumerate(row.get("rendered_control_routes", []))
                          if route["status"] == "source_attributes_observed" and route["caller_hash"] == flow["source_hash"]
                          and route["caller_line"] == site["site"]
                          and (route["owner"], route["component"], route["prop"]) ==
                          (site.get("owner"), site["element"], site["prop"])]
                if len(routes) == 1:
                    observation["rendered_control_route_index"] = routes[0]
                routes = [i for i, route in enumerate(row.get("rendered_control_routes", []))
                          if route["status"] == "source_attributes_observed" and route["caller_line"] == site["site"]
                          and (route["owner"], route["component"], route["prop"]) ==
                          (site.get("owner"), site["element"], site["prop"])]
                if len(routes) == 1:
                    observation["rendered_control_route_index"] = routes[0]
                request = {"name": site["imported"], "file": file, "ranges": constraints}
                candidates.append((request, observation))
    return candidates


def observe_package_entry(archive, integrity, atlas, rows):
    """Read and parse a selected archive without installing or executing its code."""
    evidence = {"scope": SCOPE, "status": "unverified", "observations": []}
    try:
        manifest, entry, digest, files, spans, unpacked = _archive(archive, integrity)
        name, version = manifest.get("name"), manifest.get("version")
        _require(isinstance(name, str) and name and isinstance(version, str) and
                 re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version), "unsupported_package_identity")
        providers = [key for key, value in atlas.items() for item in value.get("public_contracts", {}).get("packages", [])
                     if item.get("package_root") == "" and item.get("name") == name]
        _require(len(providers) == 1, "missing_or_ambiguous_indexed_package")
        provider = providers[0]
        declared, manifest_sha = _indexed_manifest(atlas[provider])
        _require(all(declared.get(key) == manifest.get(key) for key in ("name", "version", "module"))
                 and "exports" not in declared, "different_indexed_package_entry")
        evidence.update(package=name, version=version, entry=entry, archive_sha256=digest, integrity=integrity,
                        provider=provider, provider_manifest_sha256=manifest_sha)
        candidates = _candidates(rows, provider, name, atlas)
        _require(candidates, "no_matching_indexed_sites")
        sources = {}
        for request, obs in candidates:
            for witness in obs["mutation_witnesses"]:
                file = witness["file"]
                if file not in sources and file in spans:
                    offset, size = spans[file]
                    _require(size <= 2 * MIB, "controller_source_limit")
                    data = unpacked[offset:offset + size]
                    if _sha(data) == witness["source_hash"]:
                        sources[file] = data.decode("utf-8")
            request["witnesses"] = [w["file"] for w in obs["mutation_witnesses"]]
        payload = {"entry": entry, "version": version, "files": files, "sources": sources,
                   "requests": [req for req, _ in candidates]}
        node = shutil.which("node")
        _require(node, "missing_node_parser")
        env = {k: v for k, v in os.environ.items() if k.upper() not in ("NODE_OPTIONS", "NODE_PATH")}
        helper = Path(__file__).resolve().with_suffix(".cjs")
        result = subprocess.run([node, str(helper)], input=json.dumps(payload).encode(), cwd=helper.parent,
                                env=env, capture_output=True, timeout=30, check=True)
        matches = json.loads(result.stdout)
        _require(isinstance(matches, list) and len(matches) == len(candidates), "invalid_parser_response")
        for (_, obs), match in zip(candidates, matches):
            if match["status"] != "verified":
                obs.pop("rendered_control_route_index", None)
            evidence["observations"].append(dict(obs, **match))
        evidence["status"] = "observed" if any(m["status"] == "verified" for m in matches) else "unverified"
    except (ValueError, OSError, EOFError, tarfile.TarError, zlib.error, subprocess.SubprocessError, RecursionError) as error:
        evidence["reason"] = str(error) if isinstance(error, ValueError) else type(error).__name__
    return evidence
