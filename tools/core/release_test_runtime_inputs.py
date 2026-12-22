"""Byte-bound runtime inputs shared by canonical test-family admissions.

Runtime identity is not a family result or an authority decision. Capture and
recheck happen in the current invocation. Source/data scopes and immutable native
test-result origins remain obligations of the existing family composition owner.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from tools.core.unmanaged_atomic_io import native_filesystem_path
from tools.core.runtime_input_read_lease import (
    RuntimeInputReadLease, capture_file_fact as _file, _io, _regular, _facts, _same_opened_file,
)

SCHEMA = "nexora_sage_test_runtime_input_image_v1"
AUTHORITY = "runtime_input_identity_only_no_test_or_release_authority"
PROTOCOL = "cpython_site_pytest_private_empty_pyc_prefix_v1"
OPERATIONAL_KEYS = frozenset({"SAGE_DISTRIBUTION_TEST_CONTEXT", "SAGE_DISTRIBUTION_TEST_JOURNAL"})


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":")).encode("utf-8")).hexdigest()












def capture_tree(root, limits, *, ignore_python_bytecode=False, lease=None):
    """Finite complete membership; no glob truncation or reparse traversal."""
    root = Path(root).resolve(strict=True)
    rows, directories, seen, pending, entries, total = [], [], set(), [root], 0, 0
    while pending:
        directory = pending.pop()
        info = _io(directory).lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("runtime_input_directory_not_regular")
        with os.scandir(native_filesystem_path(directory)) as iterator:
            children = list(iterator)
        entries += len(children)
        if entries > limits["maximum_entries"]:
            raise ValueError("runtime_input_entry_budget")
        for child in sorted(children, key=lambda e: e.name):
            path = directory / child.name
            child_info = child.stat(follow_symlinks=False)
            if getattr(child_info, "st_file_attributes", 0) & 0x400 or stat.S_ISLNK(child_info.st_mode):
                raise ValueError("runtime_input_link_or_reparse")
            if ignore_python_bytecode and (child.name == "__pycache__" or child.name.endswith((".pyc", ".pyo"))):
                # The launcher must use a new empty prefix before interpreter
                # startup, plus -B. Without that protocol this exclusion is invalid.
                continue
            relative = path.relative_to(root).as_posix()
            folded = relative.casefold()
            if folded in seen:
                raise ValueError("runtime_input_ambiguous_path")
            seen.add(folded)
            if stat.S_ISDIR(child_info.st_mode):
                directories.append(relative)
                pending.append(path)
            elif _regular(child_info):
                fact = (_file(path, limits["maximum_file_bytes"]) if lease is None else
                        lease.file_fact(path, limits["maximum_file_bytes"]))
                total += fact["bytes"]
                rows.append({"path": relative, **fact})
                if len(rows) > limits["maximum_files"] or total > limits["maximum_total_bytes"]:
                    raise ValueError("runtime_input_image_budget")
            else:
                raise ValueError("runtime_input_unknown_file_kind")
    return {"root_sha256": digest(str(root)), "files": sorted(rows, key=lambda r: r["path"]),
            "directories": sorted(directories), "file_count": len(rows), "total_bytes": total}


def validate_policy(value):
    required = {"schema", "protocol", "authority", "roles", "limits", "approved_pth_imports", "environment_protocol", "environment_overrides",
                "approved_pytest_plugins", "startup_source_modules", "approved_pytest_no_pyc_rewrite"}
    if (not isinstance(value, dict) or (set(value) - {"approved_pytest_collectors"}) != required
            or value["schema"] != "nexora_sage_test_runtime_input_policy_v1"
            or value["protocol"] != PROTOCOL or value["authority"] != AUTHORITY
            or value["environment_protocol"] != "isolated_python_subprocess_env_utf8_v1"
            or value["roles"] != ["python_runtime", "installed_python", "node_toolchain", "git_toolchain", "startup", "current_environment"]):
        raise ValueError("test_runtime_input_policy_invalid")
    overrides = value["environment_overrides"]
    if (not isinstance(overrides, dict) or set(overrides) != {"PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE", "GIT_CONFIG_NOSYSTEM",
                                                             "GIT_CONFIG_GLOBAL", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG"}
            or any(overrides[k] != "1" for k in ("PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE", "GIT_CONFIG_NOSYSTEM"))
            or any(overrides[k] != "null_device" for k in ("GIT_CONFIG_GLOBAL", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG"))):
        raise ValueError("test_runtime_input_environment_invalid")
    plugins = value["approved_pytest_plugins"]
    if (not isinstance(plugins, list) or len(plugins) > 64 or len(set(plugins)) != len(plugins)
            or any(not isinstance(p, str) or not p or ":" in p for p in plugins)):
        raise ValueError("test_runtime_input_plugins_invalid")
    for key in ("approved_pytest_no_pyc_rewrite", "approved_pytest_collectors"):
        reviews = value.get(key, [])
        if (not isinstance(reviews, list) or len(reviews) > 8
                or any(not _sha(v) for v in reviews) or len(set(reviews)) != len(reviews)):
            raise ValueError("test_runtime_input_pytest_metadata_review_invalid")
    sources = value["startup_source_modules"]
    if not isinstance(sources, dict) or not 1 <= len(sources) <= 64:
        raise ValueError("test_runtime_input_startup_sources_invalid")
    from tools.core.release_family_input_sets import relative_input_path
    for path, sha in sources.items():
        if (not relative_input_path(path) or not path.endswith(".py") or not _sha(sha)
                or not all(part.isidentifier() for part in path[:-3].split("/"))):
            raise ValueError("test_runtime_input_startup_sources_invalid")
    bounds = {"maximum_files": 65536, "maximum_entries": 131072,
              "maximum_file_bytes": 512 * 1024 * 1024, "maximum_total_bytes": 2 * 1024 * 1024 * 1024}
    if (not isinstance(value["limits"], dict) or set(value["limits"]) != set(bounds)
            or any(type(value["limits"][k]) is not int or not 1 <= value["limits"][k] <= v for k, v in bounds.items())):
        raise ValueError("test_runtime_input_limits_invalid")
    reviews = value["approved_pth_imports"]
    if not isinstance(reviews, list):
        raise ValueError("test_runtime_input_startup_reviews_invalid")
    for row in reviews:
        if (not isinstance(row, dict) or set(row) != {"path", "sha256", "module_paths"}
                or not isinstance(row["path"], str) or Path(row["path"]).name != row["path"]
                or not isinstance(row["sha256"], str) or len(row["sha256"]) != 64
                or any(c not in "0123456789abcdef" for c in row["sha256"])
                or not isinstance(row["module_paths"], dict) or not row["module_paths"]):
            raise ValueError("test_runtime_input_startup_review_invalid")
        from tools.core.release_family_input_sets import relative_input_path
        for path, sha in row["module_paths"].items():
            relative_input_path(path)
            if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
                raise ValueError("test_runtime_input_startup_review_invalid")
    return value


def _startup_source_fact(root, relative, remaining):
    """Use the runtime byte reader only for exact, unaliased project files."""
    path = root
    for part in relative.split("/"):
        path = path / part
        info = _io(path).lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("runtime_startup_source_alias")
    if (not _regular(info) or info.st_nlink != 1
            or str(path.resolve(strict=True)) != str(path)):
        raise ValueError("runtime_startup_source_alias")
    return _file(path, remaining)


def startup_source_errors(root, policy):
    """Check all declared modules before launching any family. No imports or reuse authority."""
    validate_policy(policy)
    root = Path(root).resolve(strict=True)
    limits = policy["limits"]
    remaining = limits["maximum_total_bytes"]
    errors, names = [], set()
    for relative, expected in sorted(policy["startup_source_modules"].items()):
        folded = relative.casefold()
        if folded in names:
            errors.append("runtime_startup_source_alias:" + relative)
            continue
        names.add(folded)
        try:
            fact = _startup_source_fact(root, relative, min(remaining, limits["maximum_file_bytes"]))
        except OSError:
            errors.append("runtime_startup_source_unavailable:" + relative)
        except ValueError as exc:
            reason = "alias" if exc.args == ("runtime_startup_source_alias",) else "invalid"
            errors.append("runtime_startup_source_" + reason + ":" + relative)
        else:
            remaining -= fact["bytes"]
            if fact["sha256"] != expected:
                errors.append("runtime_startup_source_changed:" + relative)
    return errors


def canonical_environment(root, inherited=None, *, overrides=None):
    # Reuse the shipped sanitizer, including its exact safe.directory forwarding.
    # Ephemeral harness credentials must not become semantic test dependencies.
    from tools.core.python_runtime_env import isolated_python_subprocess_env
    result = isolated_python_subprocess_env(os.environ if inherited is None else inherited,
                                           code_maps_dir=Path(root), vendor_paths=[])
    result.update(PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")
    if overrides is not None:
        result.update({k: os.devnull if v == "null_device" else v for k, v in overrides.items()})
    return result


def _python_installation(limits, lease=None):
    # The existing unit owner remains the stdlib/DLL/interpreter byte authority.
    from tools.core.distribution_test_unit_pilot import _runtime_identity
    import site
    roots = [Path(p).resolve() for p in site.getsitepackages() if Path(p).name == "site-packages"]
    if not roots:
        raise ValueError("pytest_site_packages_missing")
    # User-site and arbitrary path injections must be explicit, not silently
    # treated as the installed environment captured below.
    if site.ENABLE_USER_SITE:
        raise ValueError("pytest_user_site_not_closed")
    images = [capture_tree(p, limits, lease=lease) for p in sorted(set(roots))]
    for distribution in importlib.metadata.distributions():
        entries = distribution.files
        if not entries:
            raise ValueError("installed_wheel_inventory_missing")
        for entry in entries:
            relative = str(entry).replace("\\", "/")
            path = Path(distribution.locate_file(entry)).resolve(strict=True)
            if not path.is_relative_to(Path(sys.prefix).resolve()):
                raise ValueError("installed_wheel_input_outside_python_prefix")
            # Missing RECORD entries must refuse, even if an actual-tree scan
            # would silently omit them. CLI scripts are captured separately.
            if not _regular(_io(path).lstat()):
                raise ValueError("installed_wheel_input_not_regular")
    scripts = Path(sys.prefix) / ("Scripts" if os.name == "nt" else "bin")
    script_image = capture_tree(scripts, limits, lease=lease) if scripts.is_dir() else None
    venv = Path(sys.prefix) / "pyvenv.cfg"
    reader = _file if lease is None else lease.file_fact
    return {"runtime_sha256": _runtime_identity(input_digest=(None if lease is None else lease.file_digest)), "site_packages": images,
            "scripts": script_image, "venv_configuration": reader(venv, limits["maximum_file_bytes"]) if venv.is_file() else None}, roots


def _startup(policy, roots, installed):
    reviews = {row["path"]: row for row in policy["approved_pth_imports"]}
    result = []
    for root, image in zip(sorted(set(roots)), installed["site_packages"]):
        facts = {row["path"]: row for row in image["files"]}
        for path in sorted(_io(root).glob("*.pth")):
            content = path.read_bytes()
            lines = content.decode("utf-8-sig").splitlines()
            sha = hashlib.sha256(content).hexdigest()
            executable = any(s.startswith(("import ", "import\t")) for s in lines)
            if executable:
                review = reviews.get(path.name)
                if review is None or review["sha256"] != sha or any(
                        facts.get(p, {}).get("sha256") != expected for p, expected in review["module_paths"].items()):
                    raise ValueError("pytest_executable_pth_requires_current_review")
            for line in lines:
                if not line.strip() or line.startswith("#") or line.startswith(("import ", "import\t")):
                    continue
                resolved = (root / line).resolve()
                if not resolved.is_relative_to(root):
                    raise ValueError("pytest_pth_path_outside_installed_image")
            result.append({"root_sha256": digest(str(root)), "path": path.name, "sha256": sha, "executable_reviewed": executable})
    # A sitecustomize module may execute before pytest. Require its actual origin
    # to be part of the installed byte image; an arbitrary project/custom origin
    # requires a separate declared source closure and cannot pass this protocol.
    for name in ("sitecustomize", "usercustomize"):
        module = sys.modules.get(name)
        if module is not None:
            raise ValueError("pytest_custom_startup_requires_separate_review")
    plugins = sorted([p.name, p.value, p.dist.metadata["Name"]] for p in importlib.metadata.entry_points(group="pytest11"))
    if any(row[1].split(":", 1)[0] not in policy["approved_pytest_plugins"] for row in plugins):
        raise ValueError("pytest_plugin_requires_current_input_review")
    return {"pth": result,
            "pytest11": plugins,
            "sys_path_sha256": digest(sys.path), "protocol": PROTOCOL}


def _project_node_dependencies(root, limits, lease=None):
    from tools.core.installation_dependency_layout import node_dependency_layout
    from tools.core.json_io import load_json_object_strict
    from tools.core.release_family_input_sets import relative_input_path
    path = root / "config/installation_preflight_contract.json"
    reader = _file if lease is None else lease.file_fact
    reader(path, limits["maximum_file_bytes"])
    contract = load_json_object_strict(path)["node"]
    for key in ("package_manifest", "bundled_typescript_marker"):
        relative_input_path(contract[key])
    layout = node_dependency_layout(contract, root=root)
    if not layout["marker"].is_relative_to(layout["installed_directory"]):
        raise ValueError("node_dependency_layout_outside_installed_image")
    selected = {k: contract[k] for k in ("package_manifest", "bundled_typescript_marker")}
    return {"selection_sha256": digest(selected),
            "manifests": [{"path": layout[k].relative_to(root).as_posix(), **reader(layout[k], limits["maximum_file_bytes"])}
                          for k in ("manifest", "lockfile", "marker")],
            "installed": capture_tree(layout["installed_directory"], limits, lease=lease)}


def _toolchain(name, limits, lease=None, *, source_root=None):
    executable = shutil.which(name)
    if not executable:
        raise ValueError("native_toolchain_not_resolved:" + name)
    path = Path(executable).resolve(strict=True)
    root = path.parents[1] if name == "git" and path.parent.name in {"cmd", "bin"} else path.parent
    # The resolved executable must belong to this bounded installation. Refuse a
    # shim at a drive/home root rather than scanning an unbounded host directory.
    if root == Path(root.anchor) or root.parent == root or root in {Path.home(), Path(sys.prefix).parent}:
        raise ValueError("native_toolchain_root_not_bounded")
    image = capture_tree(root, limits, lease=lease)
    relative = path.relative_to(root).as_posix()
    if relative not in {row["path"] for row in image["files"]}:
        raise ValueError("native_toolchain_executable_not_captured")
    value = {"executable": relative, "installation": image}
    if name == "node" and source_root is not None:
        value["project_dependencies"] = _project_node_dependencies(source_root, limits, lease)
    return value


def _configuration_inputs(limits, lease=None, *, environment=None):
    # User/global native configuration is an input independently of tool bytes.
    environment = os.environ if environment is None else environment
    home = Path.home()
    git_disabled = environment.get("GIT_CONFIG_GLOBAL") == os.devnull
    npm_disabled = environment.get("NPM_CONFIG_USERCONFIG") == os.devnull and environment.get("NPM_CONFIG_GLOBALCONFIG") == os.devnull
    paths = set()
    if not git_disabled:
        paths.update({home / ".gitconfig", home / ".config/git/config"})
    if not npm_disabled:
        paths.add(home / ".npmrc")
        if environment.get("APPDATA"):
            paths.add(Path(environment["APPDATA"]) / "npm/etc/npmrc")
    if environment.get("XDG_CONFIG_HOME") and not git_disabled:
        paths.add(Path(environment["XDG_CONFIG_HOME"]) / "git/config")
    for name in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG"):
        if environment.get(name) and environment[name] != os.devnull:
            paths.add(Path(environment[name]))
    program_data = environment.get("PROGRAMDATA") or os.environ.get("PROGRAMDATA")
    if program_data and environment.get("GIT_CONFIG_NOSYSTEM") != "1":
        paths.add(Path(program_data) / "Git/config")
    rows, visited = [], set()
    pending = sorted(paths)
    executable = shutil.which("git")
    if not executable:
        raise ValueError("native_configuration_git_not_resolved")
    while pending:
        path = pending.pop()
        path = path.resolve()
        if path in visited:
            continue
        visited.add(path)
        if len(visited) > 128:
            raise ValueError("native_configuration_include_budget")
        try:
            fact = (_file(path, limits["maximum_file_bytes"]) if lease is None else
                    lease.file_fact(path, limits["maximum_file_bytes"]))
        except FileNotFoundError:
            fact = {"absent": True}
        rows.append({"path_sha256": digest(str(path.resolve())), **fact})
        if fact.get("absent") or path.name.lower() == ".npmrc" or "npm" in path.name.lower():
            continue
        # Ask Git to parse its own syntax. Capture conditional includes too;
        # target/worktree-dependent activation cannot hide a possible input.
        result = subprocess.run([executable, "config", "--no-includes", "--file", str(path), "--null", "--name-only",
                                 "--get-regexp", r"^(include|includeIf\..*)\.path$"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False, env=dict(environment))
        if result.returncode not in (0, 1) or len(result.stdout) > 1024 * 1024:
            raise ValueError("native_configuration_include_discovery_failed")
        keys = set(result.stdout.decode("utf-8").rstrip("\0").split("\0")) - {""}
        for key in sorted(keys):
            included = subprocess.run([executable, "config", "--no-includes", "--file", str(path), "--path", "--null", "--get-all", key],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False, env=dict(environment))
            if included.returncode != 0 or len(included.stdout) > 1024 * 1024:
                raise ValueError("native_configuration_include_path_failed")
            for name in included.stdout.decode("utf-8").rstrip("\0").split("\0"):
                if not name or "\0" in name:
                    raise ValueError("native_configuration_include_path_invalid")
                target = Path(name)
                pending.append(target if target.is_absolute() else path.parent / target)
        if (_file(path, limits["maximum_file_bytes"]) if lease is None else lease.file_fact(path, limits["maximum_file_bytes"])) != fact:
            raise ValueError("native_configuration_changed_during_discovery")
    return sorted(rows, key=lambda row: row["path_sha256"])


def observe_interpreter_startup(root, *, environment=None):
    """One actual no-test startup, with the same empty-pyc-prefix protocol."""
    program = """
import hashlib,json,os,sys
import pytest
from pathlib import Path
from types import ModuleType
from _pytest.config import _prepareconfig
config=_prepareconfig(['--rootdir',os.getcwd(),'-p','no:cacheprovider','-p','tools.core.distribution_test_execution'])
def encode(value):
    if value is None or type(value) in (str,int,float,bool):return value
    if isinstance(value,os.PathLike):return {'path':os.fspath(value)}
    if isinstance(value,(list,tuple)):return [encode(v) for v in value]
    if isinstance(value,dict):return {k:encode(v) for k,v in value.items()}
    raise TypeError('unsupported pytest ini value')
ini={k:encode(config.getini(k)) for k in sorted(config._parser._inidict)}
ini_sha=hashlib.sha256(json.dumps(ini,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
config_path_sha=hashlib.sha256(str(config.inipath.resolve()).encode()).hexdigest() if config.inipath else None
plugins=[]
for name,plugin in config.pluginmanager.list_name_plugin():
    if plugin is not None:
        module=vars(plugin).get('__name__') if isinstance(plugin,ModuleType) else type(plugin).__module__
        plugins.append([module,type(plugin).__qualname__])
rows=[]
for name,module in sorted(sys.modules.items()):
    path=getattr(module,'__file__',None)
    if not isinstance(path,str) or not os.path.isfile(path):
        continue
    path=os.path.abspath(path)
    native=path
    if os.name=='nt' and not path.startswith('\\\\\\\\?\\\\'):
        native=('\\\\\\\\?\\\\UNC\\\\'+path[2:]) if path.startswith('\\\\\\\\') else ('\\\\\\\\?\\\\'+path)
    with open(native,'rb') as stream:
        sha=hashlib.file_digest(stream,'sha256').hexdigest()
    rows.append({'module':name,'path':path,'sha256':sha})
print(json.dumps({'paths':[os.path.abspath(p or os.getcwd()) for p in sys.path],
    'prefix':sys.prefix,'base_prefix':sys.base_prefix,'no_user_site':sys.flags.no_user_site,
    'isolated':sys.flags.isolated,'site_imported':'site' in sys.modules,
    'custom':{k:getattr(sys.modules[k],'__file__',None) for k in ('sitecustomize','usercustomize') if k in sys.modules},
    'modules':rows,'ini_sha256':ini_sha,'config_path_sha256':config_path_sha,'registered_plugin_types':sorted(plugins)},sort_keys=True))
config._ensure_unconfigure()
"""
    with tempfile.TemporaryDirectory(prefix="sage-runtime-startup-") as temporary:
        prefix = Path(temporary) / "empty-pyc"
        if prefix.exists():
            raise ValueError("runtime_startup_pyc_prefix_not_fresh")
        result = subprocess.run([sys.executable, "-B", "-X", "pycache_prefix=" + str(prefix), "-c", program],
                                cwd=root, env=dict(os.environ if environment is None else environment), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
        if result.returncode != 0 or len(result.stdout) > 262144 or result.stderr:
            raise ValueError("runtime_startup_probe_failed")
        value = json.loads(result.stdout)
        if not isinstance(value, dict) or set(value) != {"paths", "prefix", "base_prefix", "no_user_site", "isolated", "site_imported", "custom", "modules", "ini_sha256", "config_path_sha256", "registered_plugin_types"}:
            raise ValueError("runtime_startup_probe_invalid")
        if prefix.exists():
            raise ValueError("runtime_startup_unexpected_bytecode_write")
        return value


def _capture_error_code(exc):
    # Arbitrary exception text can expose command arguments or local paths.
    if isinstance(exc, subprocess.TimeoutExpired):
        return "runtime_capture_timeout"
    if isinstance(exc, OSError):
        return "runtime_input_os_error"
    known = {
        "runtime_startup_source_changed", "runtime_startup_source_unavailable",
        "runtime_startup_source_invalid", "runtime_startup_source_alias",
        "pytest_startup_module_outside_runtime_image", "pytest_startup_module_unreviewed",
        "pytest_startup_module_changed", "pytest_registered_plugin_not_reviewed",
        "pytest_executable_pth_requires_current_review", "pytest_pth_path_outside_installed_image",
        "pytest_plugin_requires_current_input_review", "pytest_custom_startup_requires_separate_review",
        "runtime_startup_pyc_prefix_not_fresh", "runtime_startup_probe_failed",
        "runtime_startup_probe_invalid", "runtime_startup_unexpected_bytecode_write",
        "pytest_site_packages_missing", "pytest_user_site_not_closed",
        "installed_wheel_inventory_missing", "installed_wheel_input_outside_python_prefix",
        "installed_wheel_input_not_regular", "runtime_input_image_budget",
        "native_toolchain_not_resolved:node", "native_toolchain_not_resolved:git",
        "native_toolchain_root_not_bounded", "native_toolchain_executable_not_captured",
        "node_dependency_layout_outside_installed_image", "native_configuration_git_not_resolved",
        "native_configuration_include_budget", "native_configuration_include_discovery_failed",
        "native_configuration_include_path_failed", "native_configuration_include_path_invalid",
        "native_configuration_changed_during_discovery",
    }
    value = exc.args[0] if type(exc) is ValueError and exc.args else None
    return value if type(value) is str and value in known else "runtime_capture_invalid"


def capture(policy, *, root=None, progress=None, lease=None):
    policy = validate_policy(policy)
    root = Path.cwd() if root is None else Path(root)
    environment = canonical_environment(root, overrides=policy["environment_overrides"])
    result = {"schema": SCHEMA, "authority": AUTHORITY, "status": "INCOMPLETE", "protocol": PROTOCOL,
              "policy_sha256": digest(policy), "components": {}, "errors": [], "publication_authority": False}
    phase = "startup_sources"
    try:
        issues = startup_source_errors(root, policy)
        if issues:
            raise ValueError(issues[0].partition(":")[0])
        phase = "python_runtime"
        if progress: progress(phase)
        installed, roots = _python_installation(policy["limits"], lease)
        result["components"]["python_runtime"] = installed["runtime_sha256"]
        result["components"]["installed_python"] = installed
        phase = "startup"
        if progress: progress(phase)
        result["components"]["startup"] = _startup(policy, roots, installed)
        result["components"]["startup"]["actual_interpreter"] = observe_interpreter_startup(root, environment=environment)
        actual = result["components"]["startup"]["actual_interpreter"]
        result["components"]["startup"]["sys_path_sha256"] = digest(actual["paths"])
        if actual["custom"]:
            raise ValueError("pytest_custom_startup_requires_separate_review")
        base = Path(sys.base_prefix).resolve()
        for module in actual["modules"]:
            path = Path(module["path"]).resolve()
            if not (path.is_relative_to(base) or any(path.is_relative_to(p) for p in roots)):
                if not path.is_relative_to(root.resolve()):
                    raise ValueError("pytest_startup_module_outside_runtime_image")
                expected = policy["startup_source_modules"].get(path.relative_to(root.resolve()).as_posix())
                if expected is None:
                    raise ValueError("pytest_startup_module_unreviewed")
                if expected != module["sha256"]:
                    raise ValueError("pytest_startup_module_changed")
        for module, kind in actual["registered_plugin_types"]:
            if not (module.startswith("_pytest.") or module in {"pytest", "tools.core.distribution_test_execution"}
                    or module in policy["approved_pytest_plugins"]):
                raise ValueError("pytest_registered_plugin_not_reviewed")
        for name in ("node", "git"):
            phase = name + "_toolchain"
            if progress: progress(phase)
            result["components"][name + "_toolchain"] = _toolchain(name, policy["limits"], lease, source_root=root)
        phase = "current_environment"
        result["components"]["current_environment"] = {"sha256": digest({k: v for k, v in environment.items() if k not in OPERATIONAL_KEYS}),
                                                       "native_configuration": _configuration_inputs(policy["limits"], lease, environment=environment)}
        result["status"] = "COMPLETE"
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as exc:
        code = _capture_error_code(exc)
        numbers = {key: getattr(exc, key, None) for key in ("errno", "winerror")}
        result["errors"].append({"phase": phase, "code": code,
                                 **{k: v if type(v) is int else None for k, v in numbers.items()}})
    result["image_sha256"] = digest({k: v for k, v in result.items() if k != "image_sha256"})
    return result


def compare(before, after):
    try:
        validate_image(before)
        validate_image(after)
    except (ValueError, KeyError, TypeError):
        return {"status": "INCOMPLETE", "changed_roles": [], "may_reuse": False}
    changed = sorted(k for k in set(before["components"]) | set(after["components"])
                     if digest(before["components"].get(k)) != digest(after["components"].get(k)))
    same = not changed and before["policy_sha256"] == after["policy_sha256"] and before["protocol"] == after["protocol"]
    return {"status": "MATCH" if same else "CHANGED", "changed_roles": changed, "may_reuse": same}


def _sha(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _validate_tree(value):
    if (not isinstance(value, dict) or set(value) != {"root_sha256", "files", "directories", "file_count", "total_bytes"}
            or not _sha(value["root_sha256"]) or not isinstance(value["files"], list)
            or type(value["file_count"]) is not int or value["file_count"] != len(value["files"])
            or not 1 <= value["file_count"] <= 65536 or type(value["total_bytes"]) is not int
            or not 0 <= value["total_bytes"] <= 2 * 1024 * 1024 * 1024):
        raise ValueError("runtime_image_tree_invalid")
    from tools.core.release_family_input_sets import relative_input_path
    seen = set()
    if not isinstance(value["directories"], list) or len(value["directories"]) > 131072:
        raise ValueError("runtime_image_directory_membership_invalid")
    for path in value["directories"]:
        relative_input_path(path)
        if path.casefold() in seen:
            raise ValueError("runtime_image_directory_duplicate")
        seen.add(path.casefold())
    for row in value["files"]:
        if (not isinstance(row, dict) or set(row) != {"path", "sha256", "bytes", "mode", "read_only"}
                or not _sha(row["sha256"]) or type(row["bytes"]) is not int or not 0 <= row["bytes"] <= 512 * 1024 * 1024
                or type(row["mode"]) is not int or not 0 <= row["mode"] <= 4095 or type(row["read_only"]) is not bool):
            raise ValueError("runtime_image_file_invalid")
        relative_input_path(row["path"])
        folded = row["path"].casefold()
        if folded in seen:
            raise ValueError("runtime_image_file_duplicate")
        seen.add(folded)
    if sum(row["bytes"] for row in value["files"]) != value["total_bytes"]:
        raise ValueError("runtime_image_byte_count_invalid")


def _validate_fact(value):
    if (not isinstance(value, dict) or set(value) != {"sha256", "bytes", "mode", "read_only"}
            or not _sha(value["sha256"]) or type(value["bytes"]) is not int or not 0 <= value["bytes"] <= 512 * 1024 * 1024
            or type(value["mode"]) is not int or not 0 <= value["mode"] <= 4095 or type(value["read_only"]) is not bool):
        raise ValueError("runtime_image_fact_invalid")


def validate_image(value):
    fields = {"schema", "authority", "status", "protocol", "policy_sha256", "components", "errors", "publication_authority", "image_sha256"}
    roles = {"python_runtime", "installed_python", "node_toolchain", "git_toolchain", "startup", "current_environment"}
    if (not isinstance(value, dict) or set(value) != fields or value["schema"] != SCHEMA
            or value["authority"] != AUTHORITY or value["status"] != "COMPLETE" or value["protocol"] != PROTOCOL
            or not _sha(value["policy_sha256"]) or value["errors"] != [] or value["publication_authority"] is not False
            or not isinstance(value["components"], dict) or set(value["components"]) != roles
            or value["image_sha256"] != digest({k: v for k, v in value.items() if k != "image_sha256"})):
        raise ValueError("runtime_image_incomplete_or_invalid")
    c = value["components"]
    installed = c["installed_python"]
    if (not _sha(c["python_runtime"]) or not isinstance(installed, dict)
            or set(installed) != {"runtime_sha256", "site_packages", "scripts", "venv_configuration"}
            or installed["runtime_sha256"] != c["python_runtime"]
            or not isinstance(installed["site_packages"], list) or not installed["site_packages"]):
        raise ValueError("runtime_image_python_invalid")
    for tree in installed["site_packages"]:
        _validate_tree(tree)
    if len({t["root_sha256"] for t in installed["site_packages"]}) != len(installed["site_packages"]):
        raise ValueError("runtime_image_site_root_duplicate")
    if installed["scripts"] is not None:
        _validate_tree(installed["scripts"])
    if installed["venv_configuration"] is not None:
        _validate_fact(installed["venv_configuration"])
    for role in ("node_toolchain", "git_toolchain"):
        part = c[role]
        if not isinstance(part, dict) or set(part) != ({"executable", "installation", "project_dependencies"} if role == "node_toolchain" else {"executable", "installation"}):
            raise ValueError("runtime_image_native_invalid")
        _validate_tree(part["installation"])
        if part["executable"] not in {row["path"] for row in part["installation"]["files"]}:
            raise ValueError("runtime_image_native_executable_missing")
        if role == "node_toolchain":
            deps = part["project_dependencies"]
            if (not isinstance(deps, dict) or set(deps) != {"selection_sha256", "manifests", "installed"}
                    or not _sha(deps["selection_sha256"]) or not isinstance(deps["manifests"], list)
                    or len(deps["manifests"]) != 3):
                raise ValueError("runtime_image_project_dependencies_invalid")
            _validate_tree(deps["installed"])
            from tools.core.release_family_input_sets import relative_input_path
            for row in deps["manifests"]:
                relative_input_path(row["path"])
                _validate_fact({k: v for k, v in row.items() if k != "path"})
    startup = c["startup"]
    if (not isinstance(startup, dict) or set(startup) != {"pth", "pytest11", "sys_path_sha256", "protocol", "actual_interpreter"}
            or not _sha(startup["sys_path_sha256"]) or startup["protocol"] != PROTOCOL
            or not isinstance(startup["pth"], list) or not isinstance(startup["pytest11"], list)
            or not isinstance(startup["actual_interpreter"], dict) or startup["actual_interpreter"].get("custom") != {}):
        raise ValueError("runtime_image_startup_invalid")
    actual = startup["actual_interpreter"]
    if (set(actual) != {"paths", "prefix", "base_prefix", "no_user_site", "isolated", "site_imported", "custom", "modules", "ini_sha256", "config_path_sha256", "registered_plugin_types"}
            or not isinstance(actual["paths"], list) or not actual["paths"]
            or any(not isinstance(p, str) or not p or not Path(p).is_absolute() for p in actual["paths"])
            or not all(isinstance(actual[k], str) and Path(actual[k]).is_absolute() for k in ("prefix", "base_prefix"))
            or type(actual["no_user_site"]) is not int or actual["no_user_site"] != 1
            or type(actual["isolated"]) is not int or actual["isolated"] != 0
            or actual["site_imported"] is not True or not isinstance(actual["modules"], list) or not actual["modules"]):
        raise ValueError("runtime_image_actual_startup_invalid")
    if startup["sys_path_sha256"] != digest(actual["paths"]):
        raise ValueError("runtime_image_effective_search_paths_mismatch")
    if (not _sha(actual["ini_sha256"]) or (actual["config_path_sha256"] is not None and not _sha(actual["config_path_sha256"]))
            or not isinstance(actual["registered_plugin_types"], list)
            or any(not isinstance(r, list) or len(r) != 2 or any(not isinstance(p, str) or not p for p in r) for r in actual["registered_plugin_types"])):
        raise ValueError("runtime_image_pytest_configuration_invalid")
    for row in actual["modules"]:
        if (not isinstance(row, dict) or set(row) != {"module", "path", "sha256"}
                or not isinstance(row["module"], str) or not row["module"] or not isinstance(row["path"], str)
                or not Path(row["path"]).is_absolute() or not _sha(row["sha256"])):
            raise ValueError("runtime_image_loaded_module_invalid")
    site_facts = {tree["root_sha256"]: {row["path"]: row for row in tree["files"]} for tree in installed["site_packages"]}
    for row in startup["pth"]:
        if (not isinstance(row, dict) or set(row) != {"root_sha256", "path", "sha256", "executable_reviewed"}
                or row["root_sha256"] not in site_facts or not isinstance(row["path"], str)
                or site_facts[row["root_sha256"]].get(row["path"], {}).get("sha256") != row["sha256"]
                or type(row["executable_reviewed"]) is not bool):
            raise ValueError("runtime_image_pth_binding_invalid")
    for row in startup["pytest11"]:
        if not isinstance(row, (list, tuple)) or len(row) != 3 or any(not isinstance(p, str) or not p for p in row):
            raise ValueError("runtime_image_plugin_binding_invalid")
    environment = c["current_environment"]
    if (not isinstance(environment, dict) or set(environment) != {"sha256", "native_configuration"}
            or not _sha(environment["sha256"]) or not isinstance(environment["native_configuration"], list)):
        raise ValueError("runtime_image_environment_invalid")
    seen = set()
    for row in environment["native_configuration"]:
        if not isinstance(row, dict) or not _sha(row.get("path_sha256")) or row["path_sha256"] in seen:
            raise ValueError("runtime_image_configuration_binding_invalid")
        seen.add(row["path_sha256"])
        if set(row) == {"path_sha256", "absent"}:
            if row["absent"] is not True:
                raise ValueError("runtime_image_configuration_binding_invalid")
        else:
            _validate_fact({k: v for k, v in row.items() if k != "path_sha256"})
    return value


class SharedFamilyRuntimeInputs:
    """One current capture with mandatory read ownership, never a cached PASS."""

    def __init__(self, root, policy, *, progress=None):
        self.root = Path(root).resolve()
        self.policy = validate_policy(policy)
        self.progress = progress
        self.lease = RuntimeInputReadLease()
        self.before = None
        self.closed = False

    def __enter__(self):
        self.lease.__enter__()
        try:
            self.before = capture(self.policy, root=self.root, progress=self.progress, lease=self.lease)
            if self.before["status"] == "INCOMPLETE" and self.before["errors"]:
                first = self.before["errors"][0]
                raise ValueError("runtime_image_incomplete_or_invalid", first["phase"], first["code"])
            validate_image(self.before)
            return self
        except BaseException:
            self.closed = True
            self.lease.close()
            raise

    def recheck(self):
        if self.closed or self.before is None:
            raise ValueError("family_runtime_inputs_outside_owned_invocation")
        self.lease._check()
        after = capture(self.policy, root=self.root, progress=self.progress, lease=self.lease)
        result = compare(self.before, after)
        return {"before": self.before, "after": after, "comparison": result,
                "payload_sharing": {"byte_reads": self.lease.byte_reads,
                                    "held_file_observations": self.lease.shared_file_observations,
                                    "authority": "input_payload_sharing_only_no_test_skip"}}

    def __exit__(self, *args):
        self.closed = True
        self.lease.close()
