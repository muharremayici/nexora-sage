"""Canonical per-file admissions composed by the existing six-family owner.

Only a successful native journal plus a complete, stable input observation can
seed reuse. Diagnostic invocations never enter this namespace. Unknown native
or external inputs remain fresh; an old global source hash is never substituted
for a missing input record.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
import sys
import uuid

from tools.core import distribution_test_readset as readset
from tools.core import distribution_test_unit_reuse as io

from tools.core.distribution_unit_input_identity import (
    CANONICAL_FILE_POLICY_SCHEMA as POLICY_SCHEMA,
    validate_canonical_file_policy as policy, validate_native_contract,
)
SCHEMA = "nexora_sage_canonical_file_admission_v2"
AUTHORITY = "test_evidence_only_no_release_or_publication_authority"
CACHE = "output/.operational/distribution_units/canonical_files"
ENGINE_PATHS = ("tools/core/distribution_test_file_reuse.py", "tools/core/distribution_test_readset.py",
                "tools/core/distribution_test_family_units.py", "tools/core/distribution_test_execution.py",
                "tools/run_distribution_tests.py", "tools/core/release_test_runtime_inputs.py",
                "tools/core/runtime_input_read_lease.py", "tools/core/installation_dependency_layout.py",
                "tools/core/distribution_test_family_evidence.py", "tools/core/windows_process_arguments.py",
                "tools/core/distribution_unit_input_identity.py")


def runtime_roots():
    import site
    values = [str(Path(sys.base_prefix).resolve()), str(Path(sys.prefix).resolve()),
              *site.getsitepackages()]
    return sorted(set(values))


def native_contract(root):
    contract = _read(Path(root) / "config/release_validation_dependency_contract.json")
    return validate_native_contract(contract.get("canonical_family_native_fixture_inputs"))


def owned_programs(root, contract, test, dependencies):
    """Use only the captured local TypeScript installation with no shadow resolution."""
    from tools.core.release_test_runtime_inputs import digest as runtime_digest
    candidates = {p: spec for p, spec in contract.get("owned_source_programs", {}).items()
                  if test in spec["consumers"]}
    if not candidates:
        return []
    image = dependencies.get("installed", {})
    installed = Path(root).resolve() / "tools/engines/node_modules"
    if image.get("root_sha256") != runtime_digest(str(installed)):
        return []
    manifest = {row["path"]: row["sha256"] for row in image.get("files", [])}
    if any(p.casefold() in {"typescript", "typescript.js", "typescript.json", "typescript.node"} for p in manifest):
        return []
    return sorted(p for p, spec in candidates.items()
                  if all(manifest.get(rel) == pin for rel, pin in spec["typescript"].items()))


def launch_settings(root, output, temporary, test, runtime_image):
    import shutil
    from tools.core.release_test_runtime_inputs import digest as runtime_digest
    declared=_read(Path(root)/"config/release_validation_dependency_contract.json")
    runtime_policy=declared["family_runtime_input_capture"]
    if runtime_digest(runtime_policy)!=runtime_image["policy_sha256"]:
        raise ValueError("canonical_pytest_runtime_policy_changed")
    executables = {}
    for name in ("node", "git"):
        resolved = Path(shutil.which(name) or "").resolve(strict=True)
        installation = resolved.parents[1] if name == "git" and resolved.parent.name in {"cmd", "bin"} else resolved.parent
        part = runtime_image["components"][name + "_toolchain"]
        row = next((v for v in part["installation"]["files"] if v["path"] == part["executable"]), None)
        if runtime_digest(str(installation)) != part["installation"]["root_sha256"] or row is None:
            raise ValueError("canonical_native_executable_not_in_current_image")
        executables[name] = {"path": os.path.normcase(str(resolved)), "sha256": row["sha256"]}
    contract = validate_native_contract(declared.get("canonical_family_native_fixture_inputs"))
    dependencies = runtime_image["components"]["node_toolchain"].get("project_dependencies", {})
    return {"root": str(Path(root).resolve()), "output": str(output), "temporary": str(temporary),
            "test_path": str(Path(root) / test), "runtime_roots": runtime_roots(),
            "approved_pytest_no_pyc_rewrite":runtime_policy["approved_pytest_no_pyc_rewrite"],
            "approved_pytest_collectors": runtime_policy.get("approved_pytest_collectors", []),
            "owned_programs": owned_programs(root, contract, test, dependencies),
            "native_contract": {**contract, "executables": executables}}


def _execution_key(contract):
    from tools.core.release_family_input_sets import canonical_execution_inputs
    return io._digest(canonical_execution_inputs(contract))


def _launch_profile(root):
    # Keep only inputs to the existing execution-contract validator, once per
    # closed family. The original journal still binds the entire raw contract.
    payload = _read(Path(root) / "config/distribution_test_profiles.json")
    return {"classification": payload["classification"], "test_execution": payload["test_execution"]}


def _verify_launch_profile(profile, startup):
    from tools.core.distribution_test_execution import execution_contract
    if (not isinstance(profile, dict) or set(profile) != {"classification", "test_execution"}
            or not isinstance(profile["classification"], dict)
            or not isinstance(profile["classification"].get("overrides"), dict)
            or not isinstance(profile["test_execution"], dict)
            or _execution_key(profile["test_execution"]) != startup.get("execution_contract_sha256")):
        raise ValueError("canonical_file_launch_inputs_changed")
    execution_contract(profile)


def startup_identity(root, payload, current_runtime_image, pytest_options=None):
    """Use the freshly acquired byte image, not installed version labels."""
    from tools.core.release_test_runtime_inputs import validate_image
    validate_image(current_runtime_image)
    return {"schema": SCHEMA, "pytest_options":{"verbose":False} if pytest_options is None else pytest_options, "root_sha256": io._digest(str(Path(root).resolve())),
            "runtime_input_image_sha256": current_runtime_image["image_sha256"],
            "stdin_protocol":"closed_null_stream_v1",
            "execution_contract_sha256": _execution_key(payload["test_execution"]),
            "engines": {p: hashlib.sha256(io._io(Path(root) / p).read_bytes()).hexdigest() for p in ENGINE_PATHS}}


def _validate_calls(root, calls, test, content):
    if not calls:
        return
    contract = native_contract(root)
    verified = {}
    for call in calls:
        if not isinstance(call, dict) or not isinstance(call.get("program"), str):
            raise ValueError("canonical_file_native_observation_invalid")
        program = call["program"]
        fields = {"kind", "program", "contract_sha256"}
        kind = call.get("kind")
        if kind == "reviewed_node_owned_source":
            fields.add("fixtures_sha256")
            if not isinstance(call.get("fixtures_sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", call["fixtures_sha256"]):
                raise ValueError("canonical_file_native_observation_invalid")
        elif kind != "reviewed_node_fixture":
            raise ValueError("canonical_file_native_observation_invalid")
        if (kind, program) not in verified:
            if kind == "reviewed_node_owned_source":
                binding = readset.node_binding(contract, program, test, content)
            else:
                if (program not in contract["programs"]
                        or readset.file_fact(Path(root) / program).get("sha256") != contract["programs"][program]):
                    raise ValueError("canonical_file_native_contract_changed")
                binding = readset.legacy_node_binding(contract)
            verified[kind, program] = binding
        if set(call) != fields or call["contract_sha256"] != verified[kind, program]:
            raise ValueError("canonical_file_native_contract_changed")


def _regular_identity(value):
    return (isinstance(value, dict) and set(value) == {"kind", "device", "inode"}
            and value["kind"] == "file" and type(value["device"]) is int and value["device"] >= 0
            and type(value["inode"]) is int and value["inode"] > 0)


def validate_readset(root, value, test=None):
    if (not isinstance(value, dict) or (set(value) - {"issues", "launch_context_sha256"}) != {"schema", "status", "inputs", "reasons", "native_calls", "publication_authority"}
            or value["schema"] != readset.SCHEMA or value["status"] != "COMPLETE" or value["reasons"] != []
            or value["publication_authority"] is not False or not isinstance(value["inputs"], list)
            or not 1 <= len(value["inputs"]) <= readset.MAX_INPUTS):
        raise ValueError("canonical_file_readset_incomplete")
    if not isinstance(value["native_calls"], list) or len(value["native_calls"]) > 8192:
        raise ValueError("canonical_file_native_observation_invalid")
    content = {}
    selected_identity = None
    peers = []
    tokens = set()
    resolved_root = Path(root).resolve()
    resolved_runtime_roots = [Path(p).resolve() for p in runtime_roots()]
    for row in value["inputs"]:
        if not isinstance(row, dict) or set(row) != {"location", "kind", "fact"}:
            raise ValueError("canonical_file_input_invalid")
        location, kind = row["location"], row["kind"]
        if not isinstance(location, str) or kind not in {"content", "stat", "directory", "type", "identity", "rewrite_presence", "pytest_peer"}:
            raise ValueError("canonical_file_input_invalid")
        if location.startswith("project:"):
            relative = location[8:]
            from tools.core.release_family_input_sets import relative_input_path
            if not relative_input_path(relative) and not (relative == "." and kind in {"stat", "directory", "type", "identity", "rewrite_presence"}):
                raise ValueError("canonical_file_project_input_invalid")
            path = Path(root) / relative
            if not path.resolve().is_relative_to(resolved_root):
                raise ValueError("canonical_file_input_escape")
        elif location.startswith("runtime:"):
            path = Path(location[8:])
            if not path.is_absolute() or not any(path.resolve().is_relative_to(p) for p in resolved_runtime_roots):
                raise ValueError("canonical_file_runtime_input_escape")
        elif location.startswith("external:") and kind in {"stat", "type", "identity", "rewrite_presence"}:
            path = Path(location[9:])
            if not path.is_absolute():
                raise ValueError("canonical_file_external_absence_invalid")
        else:
            raise ValueError("canonical_file_input_invalid")
        token = (location, kind)
        if token in tokens:
            raise ValueError("canonical_file_input_duplicate")
        tokens.add(token)
        if kind == "pytest_peer":
            prior = row["fact"]
            if (not location.startswith("project:") or not readset.collection_peer(test, location[8:])
                    or not isinstance(prior, dict) or set(prior) != {"selected", "identity"}
                    or prior["selected"] != test or not _regular_identity(prior["identity"])):
                raise ValueError("canonical_file_peer_invalid")
            peers.append((location, prior["identity"], readset.identity_fact(io._io(path))))
            continue
        fact = {"content": readset.file_fact, "stat": readset.path_fact, "directory": readset.directory_fact, "type": readset.type_fact, "identity": readset.identity_fact, "rewrite_presence": readset.rewrite_presence_fact}[kind](io._io(path))
        if fact != row["fact"]:
            label=location if location.startswith("project:") else "input_sha256:"+io._digest(location)
            raise ValueError("canonical_file_input_changed:"+label)
        if kind == "content" and location.startswith("project:"):
            content[location[8:]] = fact.get("sha256")
        if kind == "identity" and test and location == "project:" + test:
            selected_identity = fact
    # Collection observes the same-file predicate. Both raw identities must
    # still be stable during execution. Only a distinct sibling may change
    # between runs, and no independent stat, content or identity is waived.
    if peers and (not content.get(test) or not _regular_identity(selected_identity)):
        raise ValueError("canonical_file_peer_unbound")
    for location, before, current in peers:
        if not _regular_identity(current) or (before == selected_identity) != (current == selected_identity):
            raise ValueError("canonical_file_input_changed:" + location)
    _validate_calls(root, value["native_calls"], test, content)
    return True


def _read(path):
    return io._entry(path, maximum_bytes=32 * 1024 * 1024)[0]


def validate_observation_origin(root, observation, diagnostics, pytest_options=None):
    if (not isinstance(observation, dict) or not isinstance(diagnostics, dict)
            or re.fullmatch(r"[0-9a-f]{64}", str(observation.get("launch_context_sha256"))) is None
            or observation["launch_context_sha256"] != diagnostics.get("context_sha256")):
        raise ValueError("canonical_file_observation_launch_mismatch")
    journal = io._owned(Path(root), Path(diagnostics["path"]))
    if _read(journal.parent / "input_readset.json") != observation:
        raise ValueError("canonical_file_observation_producer_changed")
    header = json.loads(io._io(journal).read_text(encoding="utf-8").splitlines()[0])
    if not re.fullmatch(r"[0-9a-f]{64}", str(header["context"].get("input_capture_sha256"))):
        raise ValueError("canonical_file_observation_launch_missing")
    settings=_read(journal.parent/"input_capture.json")
    effective={k:v for k,v in settings.items() if k not in {"output","launch_context_sha256"}}
    from tools.core.distribution_test_execution import digest as launch_digest
    if (launch_digest(effective)!=header["context"]["input_capture_sha256"]
            or settings.get("pytest_options")!=({"verbose":False} if pytest_options is None else pytest_options)
            or Path(settings.get("root","")).resolve()!=Path(root).resolve()
            or settings.get("launch_context_sha256")!=observation["launch_context_sha256"]):
        raise ValueError("canonical_file_observation_startup_options_mismatch")
    return True


def _directory(root, family, test):
    return Path(root) / CACHE / family / hashlib.sha256(test.encode()).hexdigest()


def _check_entry(root, directory, entry, startup, test, *, runtime_validation=None):
    if (not isinstance(entry, dict) or set(entry) != {"schema", "authority", "test_path", "startup", "readset", "origin", "origin_sha256", "passed_cases", "closeout"}
            or entry["schema"] != SCHEMA or entry["authority"] != AUTHORITY or entry["test_path"] != test
            or entry["startup"] != startup or type(entry["passed_cases"]) is not int or entry["passed_cases"] < 1):
        raise ValueError("canonical_file_cache_context_invalid")
    import re
    if re.fullmatch(r"[0-9a-f]{32}", str(entry["origin"])) is None:
        raise ValueError("canonical_file_origin_reference_invalid")
    origin = directory / "attempts" / (entry["origin"] + ".json")
    content = io._io(origin).read_bytes()
    previous = json.loads(content, object_pairs_hook=io._unique)
    if (not isinstance(previous,dict) or hashlib.sha256(content).hexdigest() != entry["origin_sha256"] or previous.get("execution_status") != "EXECUTED"
            or previous.get("status") != "PASS" or previous.get("cache_eligible") is not True
            or previous.get("test_path") != test or previous.get("readset") != entry["readset"]
            or previous.get("startup") != startup or previous.get("passed_cases") != entry["passed_cases"]):
        raise ValueError("canonical_file_origin_invalid")
    if previous.get("publication_authority") is not False or previous.get("family") != directory.parent.name:
        raise ValueError("canonical_file_origin_authority_invalid")
    # The origin and the live profile must independently match the same
    # canonical startup. Do not compare a historical journal to today's selectors.
    _verify_launch_profile(_launch_profile(root), startup)
    closed = _validate_closeout(root, entry["closeout"], previous["parent"], startup,
                                runtime_validation=runtime_validation)
    from tools.core.distribution_test_family_evidence import _remaining_evidence
    counts = _remaining_evidence(root, closed["launch_profile"],
                                previous["parent"], [test], {"status": "EXECUTED", "returncode": 0,
                                                            "diagnostics": previous["diagnostics"]})
    if counts.get("call:passed", 0) != entry["passed_cases"] or any(v for k, v in counts.items() if not k.endswith(":passed")):
        raise ValueError("canonical_file_origin_journal_not_clean")
    validate_observation_origin(root, entry["readset"], previous["diagnostics"], startup.get("pytest_options"))
    validate_readset(root, entry["readset"], test)
    return previous


def file_startup(root, test, startup):
    # Positive source bytes and exact import candidates (including absences)
    # are acquired in the fresh child. A partial static graph is never promoted
    # to a complete runtime read set or used as a global source key.
    from tools.core.release_family_input_sets import relative_input_path
    if not relative_input_path(test) or re.fullmatch(r"tools/tests/test_[a-z0-9_]+\.py",test) is None:
        raise ValueError("canonical_file_test_path_invalid")
    states = {}
    for parent in (Path(test).parent, *Path(test).parent.parents):
        relative = (parent / "conftest.py").as_posix()
        states[relative] = readset.file_fact(Path(root) / relative)
    return {**startup, "selected_test_sha256": hashlib.sha256(io._io(Path(root) / test).read_bytes()).hexdigest(),
            "conftest_inputs": states,
            "additional_startup_requires_fresh": any(v.get("kind") != "absent" for v in states.values())}


def run_file(root, *, payload, family, test, parent, startup, execute, journal_validator):
    if (parent.get("profile") != "canonical_all" or parent.get("family") != family
            or parent.get("identity", {}).get("runtime_input_image_sha256") != startup.get("runtime_input_image_sha256")):
        raise ValueError("canonical_file_requires_current_family_runtime")
    startup = file_startup(root, test, startup)
    directory = _directory(root, family, test)
    current = {"schema": SCHEMA, "authority": AUTHORITY, "invocation": uuid.uuid4().hex,
               "parent_sha256": io._digest(parent), "parent": parent, "family": family, "test_path": test, "startup": startup,
               "status": "FAIL", "execution_status": "NOT_STARTED", "cache_eligible": False,
               "publication_authority": False}
    pointers=[]
    for index_path in (directory/"index.json",directory/"configurations"/(io._digest(startup)+".json")):
        try:
            if io._io(index_path).is_file():
                value=_read(index_path)
                candidates=value if isinstance(value,list) else [value]
                if len(candidates)>32:
                    raise ValueError("canonical_file_configuration_index_limit")
                for pointer in candidates:
                    if pointer not in pointers:pointers.append(pointer)
        except (OSError,ValueError,TypeError) as exc:
            current["reuse_refusal"]=type(exc).__name__
    if startup["additional_startup_requires_fresh"]:
        pointers=[]
    for pointer in pointers[:33]:
        try:
            if (not isinstance(pointer,dict) or set(pointer)!={"entry","sha256"}
                    or re.fullmatch(r"[0-9a-f]{64}",str(pointer["entry"])) is None):
                raise ValueError("canonical_file_index_invalid")
            entry_path=directory/"entries"/(pointer["entry"]+".json")
            entry=_read(entry_path)
            if hashlib.sha256(io._io(entry_path).read_bytes()).hexdigest()!=pointer["sha256"]:
                raise ValueError("canonical_file_index_changed")
            _check_entry(root,directory,entry,startup,test)
            current.update(status="PASS",execution_status="REUSED",cache_eligible=True,
                origin=entry["origin"],origin_sha256=entry["origin_sha256"],passed_cases=entry["passed_cases"],
                readset=entry["readset"],closeout=entry["closeout"])
            if "reuse_refusal" in current:
                current["previous_candidate_refusal"]=current.pop("reuse_refusal")
            break
        except (OSError,ValueError,TypeError,KeyError) as exc:
            current["reuse_refusal"]=str(exc)[:240] if isinstance(exc,ValueError) else type(exc).__name__
    if current["execution_status"] != "REUSED":
        try:
            code, diagnostics = execute([test], io._digest(parent), observe_inputs=True)
        except BaseException as exc:
            current.update(execution_status="EXECUTION_UNVERIFIED", error_type=type(exc).__name__)
            io._publish(Path(root), directory / "attempts" / (current["invocation"] + ".json"), current)
            raise
        current.update(execution_status="EXECUTED", returncode=code, diagnostics=diagnostics)
        if code == 0:
            try:
                counts = journal_validator(root, payload, parent, [test], {"status": "EXECUTED", "returncode": 0, "diagnostics": diagnostics})
            except BaseException as exc:
                current.update(execution_status="EXECUTION_UNVERIFIED",error_type=type(exc).__name__)
                io._publish(Path(root),directory/"attempts"/(current["invocation"]+".json"),current)
                raise
            current.update(status="PASS", passed_cases=counts.get("call:passed", 0),
                           skipped_phase_reports=sum(v for k,v in counts.items() if k.endswith(":skipped")))
            observed = diagnostics.get("input_readset")
            try:
                validate_observation_origin(root, observed, diagnostics, startup.get("pytest_options"))
                validate_readset(root, observed, test)
                if startup["additional_startup_requires_fresh"]:
                    raise ValueError("unreviewed_conftest_requires_fresh_execution")
                if current["passed_cases"] < 1 or any(v for k, v in counts.items() if not k.endswith(":passed")):
                    raise ValueError("canonical_file_nonpassing_phase")
                current.update(readset=observed, cache_eligible=True)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                reasons=(observed or {}).get("reasons") or [str(exc)[:240] if isinstance(exc,ValueError) else type(exc).__name__]
                current.update(cache_eligible=False, fresh_reason=reasons)
    attempt = directory / "attempts" / (current["invocation"] + ".json")
    io._publish(Path(root), attempt, current)
    return {"test_path": test, "attempt": attempt.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(io._io(attempt).read_bytes()).hexdigest()}, current


def admission(root, payload, family, ref, parent, startup, journal_validator, *, runtime_validation=None):
    if (not isinstance(ref,dict) or set(ref)!={"test_path","attempt","sha256"}
            or not isinstance(ref["attempt"],str) or not isinstance(ref["test_path"],str)
            or re.fullmatch(r"[0-9a-f]{64}",str(ref["sha256"])) is None):
        raise ValueError("canonical_file_reference_invalid")
    startup = file_startup(root, ref["test_path"], startup)
    directory = _directory(root, family, ref["test_path"])
    path = io._owned(Path(root), Path(root) / ref["attempt"])
    content = io._io(path).read_bytes()
    value = json.loads(content, object_pairs_hook=io._unique)
    if not isinstance(value,dict) or not isinstance(value.get("invocation"),str):
        raise ValueError("canonical_file_current_admission_invalid")
    if (hashlib.sha256(content).hexdigest() != ref["sha256"] or path != directory / "attempts" / (value["invocation"] + ".json")
            or re.fullmatch(r"[0-9a-f]{32}", str(value.get("invocation"))) is None
            or value.get("schema") != SCHEMA or value.get("authority") != AUTHORITY or value.get("status") != "PASS"
            or value.get("test_path") != ref["test_path"] or value.get("startup") != startup
            or value.get("parent_sha256") != io._digest(parent) or value.get("publication_authority") is not False
            or type(value.get("passed_cases")) is not int or value["passed_cases"]<0
            or type(value.get("cache_eligible")) is not bool):
        raise ValueError("canonical_file_current_admission_invalid")
    status = value["execution_status"]
    if status == "REUSED":
        # Validate the immutable referenced origin; a later cache update must not
        # change this already issued admission's meaning.
        entry = {"schema": SCHEMA, "authority": AUTHORITY, "test_path": value["test_path"], "startup": startup,
                 "readset": value["readset"], "origin": value["origin"], "origin_sha256": value["origin_sha256"],
                 "passed_cases": value["passed_cases"], "closeout": value["closeout"]}
        _check_entry(root, directory, entry, startup, value["test_path"],
                     runtime_validation=runtime_validation)
    elif status == "EXECUTED":
        counts = journal_validator(root, payload, parent, [value["test_path"]],
                                   {"status": "EXECUTED", "returncode": value["returncode"], "diagnostics": value["diagnostics"]})
        if counts.get("call:passed", 0) != value["passed_cases"]:
            raise ValueError("canonical_file_case_counts_changed")
        if value["cache_eligible"]:
            validate_observation_origin(root, value["readset"], value["diagnostics"], startup.get("pytest_options"))
            validate_readset(root, value["readset"], value["test_path"])
    else:
        raise ValueError("canonical_file_execution_status_invalid")
    return {"test_path": value["test_path"], "execution_status": status,
            "fresh_cases": value["passed_cases"] if status == "EXECUTED" else 0,
            "reused_cases": value["passed_cases"] if status == "REUSED" else 0,
            "cache_eligible": value["cache_eligible"],
            "skipped_phase_reports":value.get("skipped_phase_reports",0)}


def _validate_closeout(root, ref, parent, startup, *, runtime_validation=None):
    import re
    if (not isinstance(ref, dict) or set(ref) != {"path", "sha256"} or
            re.fullmatch(r"[0-9a-f]{64}", str(ref["sha256"])) is None):
        raise ValueError("canonical_file_closeout_reference_invalid")
    path = io._owned(Path(root), Path(root) / ref["path"])
    value, digest = io._entry(path, maximum_bytes=32 * 1024 * 1024)
    if (path.parent != Path(root) / CACHE / "closeouts" or path.name != io._digest(parent) + ".json"
            or digest != ref["sha256"] or not isinstance(value, dict)
            or set(value) != {"schema", "parent", "source_end", "runtime_inputs", "launch_profile", "publication_authority"}
            or value["schema"] != "nexora_sage_canonical_file_input_closeout_v2"
            or value["parent"] != parent or value["source_end"] != parent["identity"]["source"]
            or value["publication_authority"] is not False):
        raise ValueError("canonical_file_closeout_invalid")
    _verify_launch_profile(value["launch_profile"], startup)
    from tools.core.distribution_test_family_evidence import _runtime_binding
    _runtime_binding(Path(root), value["runtime_inputs"], parent["identity"], None,
                     validation=runtime_validation, startup_image_sha256=startup["runtime_input_image_sha256"])
    return value


def close_family_inputs(root, parent, runtime_inputs, source_end, refs, startup):
    """Retain individually passed controls even when a sibling assertion fails."""
    root = Path(root)
    closeout = {"schema": "nexora_sage_canonical_file_input_closeout_v2", "parent": parent,
                "launch_profile": _launch_profile(root),
                "source_end": source_end, "runtime_inputs": runtime_inputs, "publication_authority": False}
    path = root / CACHE / "closeouts" / (io._digest(parent) + ".json")
    raw_sha = io._publish(root, path, closeout)
    reference = {"path": path.relative_to(root).as_posix(), "sha256": raw_sha}
    _validate_closeout(root, reference, parent, startup)
    for ref in refs:
        attempt = _read(root / ref["attempt"])
        if attempt.get("status") != "PASS" or attempt.get("execution_status") != "EXECUTED" or not attempt.get("cache_eligible"):
            continue
        if attempt["parent"] != parent or attempt["startup"] != file_startup(root, attempt["test_path"], startup):
            raise ValueError("canonical_file_closeout_attempt_foreign")
        entry = {"schema": SCHEMA, "authority": AUTHORITY, "test_path": attempt["test_path"], "startup": attempt["startup"],
                 "readset": attempt["readset"], "origin": attempt["invocation"], "origin_sha256": ref["sha256"],
                 "passed_cases": attempt["passed_cases"], "closeout": reference}
        directory = _directory(root, attempt["family"], attempt["test_path"])
        key = io._digest(entry)
        target = directory / "entries" / (key + ".json")
        if not io._io(target).exists():
            io._publish(root, target, entry)
        _check_entry(root, directory, entry, attempt["startup"], attempt["test_path"])
        from tools.core.unmanaged_atomic_io import save_unmanaged_json_atomic
        pointer={"entry":key,"sha256":hashlib.sha256(io._io(target).read_bytes()).hexdigest()}
        save_unmanaged_json_atomic(directory/"index.json",pointer)
        configuration_path=directory/"configurations"/(io._digest(attempt["startup"])+".json")
        try:
            previous=_read(configuration_path)
            if not isinstance(previous,list) or len(previous)>32:previous=[]
        except (OSError,ValueError,TypeError):previous=[]
        save_unmanaged_json_atomic(configuration_path,[pointer,*[v for v in previous if v!=pointer]][:32])
    return reference
