"""Fail-closed Python input observation for the canonical pytest launcher.

This is an observation protocol, not a sandbox or authority source. Only pinned, reviewed Node fixture programs can close native reads.
Git execution always remains fresh. Other children, external mutable inputs and unsupported OS operations require fresh
execution. They never become reusable merely because assertions passed.
"""
from __future__ import annotations

import hashlib
import re
import json
import os
from pathlib import Path
from types import ModuleType
import runpy
import shutil
import threading
import importlib.machinery
import functools
import stat
import sys

SCHEMA = "nexora_sage_pytest_readset_v6"
ENV = "SAGE_DISTRIBUTION_READSET"
MAX_INPUTS = 8192
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
_STAT = os.stat
_LSTAT = os.lstat
_LISTDIR = os.listdir
_SCANDIR = os.scandir
_OPEN = open
_OS_OPEN = os.open
_FSTAT = os.fstat
_OS_PIPE = os.pipe


def native(path):
    value = os.path.abspath(os.fsdecode(path))
    if os.name == "nt" and not value.startswith("\\\\?\\"):
        return "\\\\?\\UNC\\" + value[2:] if value.startswith("\\\\") else "\\\\?\\" + value
    return value


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def file_fact(path):
    # Reuse the same path/handle/path stability and reparse rules as installed
    # runtime acquisition. This owner adds only the absent-input interpretation.
    from tools.core.runtime_input_read_lease import capture_file_fact
    try:
        fact=capture_file_fact(path,MAX_FILE_BYTES)
    except (FileNotFoundError,NotADirectoryError):
        return {"kind":"absent"}
    return {"bytes":fact["bytes"],"sha256":fact["sha256"]}


def _input_metadata(path):
    try:
        info = _LSTAT(native(path))
    except (FileNotFoundError, NotADirectoryError):
        return None
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("linked_input")
    return info


def _metadata_kind(info):
    return ("absent" if info is None else "file" if stat.S_ISREG(info.st_mode)
            else "directory" if stat.S_ISDIR(info.st_mode) else "other")


def path_fact(path):
    info = _input_metadata(path)
    if info is None:
        return {"kind":"absent"}
    fields = {}
    for name in dir(info):
        if name.startswith("st_"):
            value = getattr(info,name)
            if value is not None and type(value) not in {int,float,bool}:
                raise ValueError("unsupported_stat_field")
            fields[name] = value
    return {"kind":_metadata_kind(info),"fields":fields}


def type_fact(path):
    return {"kind":_metadata_kind(_input_metadata(path))}


def identity_fact(path):
    info = _input_metadata(path)
    if info is None:
        return {"kind":"absent"}
    return {"kind":_metadata_kind(info),"device":info.st_dev,"inode":info.st_ino}


def collection_peer(test, peer):
    """Only direct sibling test modules can be the unselected operand."""
    return (test != peer and all(isinstance(s, str) and re.fullmatch(
        r"tools/tests/test_[a-z0-9_]+[.]py", s) for s in (test, peer)))


def _collector(observer, approved):
    # Hash the reviewed call site and comparator together. An unknown SDK
    # retains the original strict identity reads, including in other plugins.
    main = sys.modules.get("_pytest.main")
    paths = sys.modules.get("_pytest.pathlib")
    if sys.platform != "win32" or not approved or main is None or paths is None:
        return None
    try:
        collect, compare = main.Session.collect, paths.samefile_nofollow
        if (collect.__globals__ is not vars(main) or compare.__globals__ is not vars(paths)
                or main.samefile_nofollow is not compare):
            return None
        sources = {}
        for label, fn, module in (("main", collect, main), ("pathlib", compare, paths)):
            source = fn.__code__.co_filename
            if source != module.__file__ or not observer.location(source)[1].startswith("runtime:"):
                return None
            sources[label] = file_fact(source)["sha256"]
        if digest(sources) in approved:
            return collect.__code__, vars(main), compare.__code__, vars(paths)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        return None
    return None


def rewrite_presence_fact(path):
    # With the reviewed caller's write=False branch, the returned stat object
    # is unused; source bytes are acquired separately at read_bytes().
    return type_fact(path)


def _exact_return_expression(function, expression):
    """Only direct, inspectable return contracts may project SDK metadata."""
    import ast
    import inspect
    import textwrap
    try:
        if inspect.unwrap(function) is not function:
            return False
        definition=ast.parse(textwrap.dedent(inspect.getsource(function))).body[0]
        if (not isinstance(definition,ast.FunctionDef) or definition.decorator_list
                or len(definition.args.args)!=2 or definition.args.defaults
                or definition.args.posonlyargs or definition.args.kwonlyargs
                or definition.args.vararg or definition.args.kwarg):
            return False
        body=list(definition.body)
        if body and isinstance(body[0],ast.Expr) and isinstance(body[0].value,ast.Constant) and isinstance(body[0].value.value,str):
            body=body[1:]
        names=[argument.arg for argument in definition.args.args]
        expected=ast.parse(expression.format(*names),mode="eval").body
        return (len(body)==1 and isinstance(body[0],ast.Return)
                and ast.dump(body[0].value)==ast.dump(expected))
    except (OSError,ValueError,TypeError,SyntaxError,AttributeError):
        return False


def directory_fact(path):
    # Scandir exposes both names and types. Bind both; linked members require
    # their own closure rather than being silently treated as derived data.
    try:
        with _SCANDIR(native(path)) as entries:
            rows=[]
            for entry in entries:
                info=entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) or getattr(info,"st_file_attributes",0)&0x400:
                    raise ValueError("linked_directory_member_requires_fresh_execution")
                rows.append({"name":os.fsdecode(entry.name),"kind":_metadata_kind(info)})
            return sorted(rows,key=lambda row:row["name"])
    except (FileNotFoundError, NotADirectoryError):
        return {"kind": "absent"}


def node_binding(contract, program, test, content):
    """Same projection at Popen and replay. Only the selected consumer participates."""
    spec = contract.get("owned_source_programs", {}).get(program)
    if spec is None or test not in spec["consumers"]:
        raise ValueError("unreviewed_owned_source_consumer_requires_fresh_execution")
    consumer = spec["consumers"][test]
    required = {**spec["modules"], test: consumer["sha256"]}
    if (any(content.get(p) != pin for p, pin in required.items())
            or any(not content.get(p) for p in spec["inputs"])):
        raise ValueError("owned_source_input_closure_changed")
    selected = {**spec, "consumers": {test: consumer}}
    return digest({"schema": contract["schema"], "program": program, "profile": selected})


def legacy_node_binding(contract):
    return digest({k: contract[k] for k in ("schema", "programs", "inputs")})


class Observation:
    def __init__(self, root, output, temporary, runtime_roots, native_contract=None, launch_context_sha256=None, approved_pytest_no_pyc_rewrite=None):
        self.root = os.path.normcase(os.path.abspath(root))
        self.output = os.path.abspath(output)
        self.operational = os.path.normcase(os.path.dirname(self.output))
        self.temporary = os.path.normcase(os.path.abspath(temporary))
        self.runtime_roots = [os.path.normcase(os.path.abspath(p)) for p in runtime_roots]
        self.native_contract = native_contract or {}
        self.launch_context_sha256 = launch_context_sha256
        self.approved_pytest_no_pyc_rewrite = approved_pytest_no_pyc_rewrite or []
        self.owned = {self.temporary, self.operational}
        self.native_calls = []
        self.test = None
        self.owned_programs = ()
        self.generated_sources = set()
        self.issues = []
        self.profile_active = False
        self.descriptors = {}
        self.pipe_descriptors = {}
        from tools.core.windows_process_arguments import command_line_parser
        self.argv_parser = command_line_parser()
        self.import_search_directories = set()
        self.inputs = {}
        self.reasons = set()
        self.busy = False
        self.busy_thread = None
        self.finished = False
        self.total_bytes = 0

    @staticmethod
    def under(path, root):
        try:
            return os.path.commonpath([path, root]) == root
        except ValueError:
            return False

    def location(self, value):
        if isinstance(value, int):
            raise ValueError("unresolved_file_descriptor")
        path = os.path.normcase(os.path.abspath(os.fsdecode(value)))
        if path.startswith("\\\\?\\unc\\"):
            path = "\\\\" + path[8:]
        elif path.startswith("\\\\?\\"):
            path = path[4:]
        if path == os.path.normcase(os.path.abspath(os.devnull)):
            return path, None
        if any(self.under(path, p) for p in self.owned):
            return path, None
        if any(self.under(path, root) for root in self.runtime_roots):
            return path, "runtime:" + path
        if self.under(path, self.root):
            relative = os.path.relpath(path, self.root).replace("\\", "/")
            return path, "project:" + relative
        return path, "external:" + path

    def observe(self, value, kind, *, writing=False):
        if self.reasons:
            return  # Reuse is already refused; assertions and native operations continue.
        if self.busy or self.finished:
            if self.busy and self.busy_thread not in (None, threading.get_ident()):
                self.reasons.add("concurrent_input_observation_requires_fresh_execution")
            return
        self.busy = True
        self.busy_thread = threading.get_ident()
        try:
            path, key = self.location(value)
            if key is None:
                return
            relative = key[8:] if key.startswith("project:") else ""
            if relative.startswith(("output/", ".git/", ".tmp/")) and not (
                    not writing and (kind in {"type", "identity", "rewrite_presence"} or
                    (kind == "stat" and path_fact(path).get("kind") == "directory"))):
                raise ValueError("mutable_project_output")
            if key.startswith("external:") and kind not in {"stat", "type", "identity", "rewrite_presence"}:
                raise ValueError("unbound_external_input_requires_fresh_execution")
            if writing:
                raise ValueError("write_outside_owned_temporary")
            token = kind + ":" + key
            if token not in self.inputs:
                if len(self.inputs) >= MAX_INPUTS:
                    raise ValueError("input_count_budget")
                fact = self.read_fact(path, kind)
                self.total_bytes += fact.get("bytes", 0) if isinstance(fact, dict) else 0
                if self.total_bytes > MAX_TOTAL_BYTES:
                    raise ValueError("input_total_budget")
                self.inputs[token] = {"location": key, "kind": kind, "fact": fact}
        except (OSError, ValueError, TypeError) as exc:
            code = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            self.reasons.add(code)
            if len(self.issues) < 32:
                label = locals().get("key")
                if label is None:
                    label = "path_sha256:" + digest(str(value))
                elif label.startswith("external:"):
                    label = "external_sha256:" + digest(label)
                self.issues.append({"code": code, "location": label, "kind": kind, "writing": writing})
        finally:
            self.busy = False

    def audit(self, event, args):
        # Observation faults refuse reuse; they never replace the operation's
        # own exception, return code, stdio or mutation semantics.
        try:
            self._audit(event, args)
        except Exception as exc:
            self.reasons.add("observation_fault_requires_fresh_execution:" + type(exc).__name__)

    def _audit(self, event, args):
        if self.reasons:
            return  # Reuse is already refused; assertions and native operations continue.
        if self.busy or self.finished:
            if self.busy and self.busy_thread not in (None, threading.get_ident()):
                self.reasons.add("concurrent_input_observation_requires_fresh_execution")
            return
        if event in {"tempfile.mkdtemp", "tempfile.mkstemp"}:
            self.owned.add(os.path.normcase(os.path.abspath(os.fsdecode(args[0]))))
        elif event == "import":
            name, filename = args[:2]
            if isinstance(filename, str):
                self.observe(filename, "content")
        elif event == "open":
            value, mode, flags = args
            if (self.owned_programs and not isinstance(value, int) and isinstance(flags, int)
                    and flags & os.O_CREAT and flags & (os.O_TRUNC | os.O_EXCL)):
                source = os.path.normcase(os.path.abspath(os.fsdecode(value)))
                if self.under(source, self.temporary) and source.endswith((".ts", ".tsx", ".js", ".jsx")):
                    if len(self.generated_sources) >= MAX_INPUTS:
                        self.reasons.add("generated_source_count_budget")
                    else:
                        self.generated_sources.add(source)
            if isinstance(value, int):
                if value in {0, 1, 2}:
                    return
                try:
                    current = _FSTAT(value)
                    if ((self.descriptors.get(value) == (current.st_dev, current.st_ino) and stat.S_ISREG(current.st_mode))
                            or (self.pipe_descriptors.get(value) == (current.st_dev, current.st_ino) and stat.S_ISFIFO(current.st_mode))):
                        return  # The path was observed at its actual os.open call.
                except OSError:
                    pass
            writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or (
                isinstance(flags, int) and bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC)))
            self.observe(value, "content", writing=writing)
        elif event in {"os.listdir", "os.scandir"}:
            value = args[0] if args[0] is not None else os.getcwd()
            if isinstance(value, (str, bytes, os.PathLike)) and os.path.normcase(os.path.abspath(os.fsdecode(value))) in self.import_search_directories:
                return  # FileFinder's listing is projected to exact resolution candidates below.
            self.observe(value, "directory")
        elif event == "subprocess.Popen":
            self.native(args)
        elif event.startswith("ctypes.") or event in {"os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty", "socket.connect", "socket.getaddrinfo"}:
            self.reasons.add("external_operation_requires_fresh_execution:" + event)
            if event == "ctypes.dlsym" and len(self.issues) < 32:
                # Attribute the first refusal without dereferencing any foreign
                # object or disclosing symbol names, library or caller paths.
                frame = sys._getframe(1)
                for _ in range(24):
                    if frame is None:
                        break
                    filename = frame.f_code.co_filename
                    if os.path.isabs(filename):
                        _, key = self.location(filename)
                        if key and key.startswith("project:") and key != "project:tools/core/distribution_test_readset.py":
                            self.issues.append({"kind": event, "caller_sha256": digest(key), "line": frame.f_lineno})
                            break
                    frame = frame.f_back
        elif event.startswith(("winreg.", "os.getxattr", "os.listxattr")) or event in {
                "os.utime", "os.chmod", "os.chown", "os.truncate", "os.ftruncate",
                "os.setxattr", "os.removexattr",
                "os.exec", "os.kill", "os.killpg", "resource.setrlimit"}:
            self.reasons.add("current_os_state_requires_fresh_execution:" + event)
        elif event == "sys.setprofile" and self.profile_active:
            self.reasons.add("runtime_profile_changed_requires_fresh_execution")
        elif event == "os.chdir":
            path, key = self.location(args[0])
            if key is None:
                return
            if path == self.root:
                # The canonical executor already starts in this exact root;
                # restoring it consumes its identity, not its timestamps.
                self.observe(path,"identity")
            else:
                self.reasons.add("foreign_working_directory_requires_fresh_execution")
        elif event == "sqlite3.connect":
            value = args[0]
            if str(value) != ":memory:" and not any(self.under(os.path.normcase(os.path.abspath(os.fsdecode(value))), p) for p in self.owned):
                self.reasons.add("current_sqlite_state_requires_fresh_execution")
        elif event == "os.symlink":
            source,destination=args[:2]
            self.busy,self.busy_thread=True,threading.get_ident()
            try:
                destination=os.path.normcase(os.path.abspath(os.fsdecode(destination)))
                parent=os.path.normcase(os.path.realpath(os.path.dirname(destination)))
                destination=os.path.join(parent,os.path.basename(destination))
                source=os.fsdecode(source)
                target=os.path.normcase(os.path.realpath(source if os.path.isabs(source) else os.path.join(parent,source)))
                owned=[os.path.normcase(os.path.realpath(value)) for value in self.owned]
                closed=any(self.under(destination,value) for value in owned) and any(self.under(target,value) for value in owned)
            finally:
                self.busy=False
            if not closed:
                self.reasons.add("symbolic_fixture_inputs_require_fresh_execution")
        elif event in {"os.rename", "os.remove", "os.rmdir", "os.mkdir", "os.link"}:
            for value in args[:2] if event in {"os.rename", "os.link", "os.symlink"} else args[:1]:
                # mkdir(exist_ok=True) against an existing directory is an
                # infrastructure presence input, not a live artefact read.
                noop = event == "os.mkdir" and path_fact(value).get("kind") == "directory"
                self.observe(value, "type" if noop else "stat", writing=not noop)

    def import_candidates(self, name, paths):
        if self.reasons:
            return  # Reuse is already refused; assertions and native operations continue.
        if self.busy or self.finished or not isinstance(name, str) or not name:
            return
        tail = name.rpartition(".")[2]
        for base in paths:
            if not isinstance(base, str):
                self.reasons.add("unknown_import_search_path")
                continue
            base = os.path.abspath(base or os.getcwd())
            for suffix in importlib.machinery.all_suffixes():
                self.observe(os.path.join(base, tail + suffix), "type")
                self.observe(os.path.join(base, tail, "__init__" + suffix), "type")


    def _owned_source_call(self, relative, argv, base, environment, path):
        spec = self.native_contract["owned_source_programs"][relative]
        consumer = spec["consumers"].get(self.test)
        if not consumer:
            raise ValueError("unreviewed_owned_source_consumer_requires_fresh_execution")
        if (relative not in self.owned_programs or base != self.root or environment is not None
                or os.path.normcase(os.fsdecode(argv[0])) != path
                or os.path.normcase(os.fsdecode(argv[1])) != os.path.normcase(os.path.join(self.root, relative))):
            raise ValueError("unbound_owned_source_launch")
        pair = consumer["mode"] == "pair_metrics_results_only"
        if pair and tuple(argv[2:4]) != ("--batch-json", "--batch-metrics"):
            raise ValueError("unreviewed_owned_source_arguments")
        sources = argv[4:] if pair else argv[2:]
        if len(sources) != (2 if pair else 1):
            raise ValueError("unreviewed_owned_source_arguments")
        self.busy, self.busy_thread = True, threading.get_ident()
        try:
            # Only freshly written, regular fixture files. Never read a caller's
            # arbitrary external path or follow a reparse point to gather evidence.
            fixtures = {}
            for value in sources:
                source = os.path.normcase(os.fsdecode(value))
                if (source not in self.generated_sources or source in fixtures or source.endswith(".d.ts")
                        or not self.under(source, self.temporary) or self.under(source, self.operational)
                        or ":" in os.path.splitdrive(source)[1]
                        or os.path.normcase(os.path.realpath(source, strict=True)) != source):
                    raise ValueError("unbound_owned_source_fixture")
                info = _input_metadata(source)
                if info is None or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("unbound_owned_source_fixture")
                fact = file_fact(source)
                if not fact.get("sha256"):
                    raise ValueError("unbound_owned_source_fixture")
                self.total_bytes += fact["bytes"]
                if self.total_bytes > MAX_TOTAL_BYTES:
                    raise ValueError("input_total_budget")
                fixtures[source] = (os.path.relpath(source, self.temporary), fact["sha256"])
        finally:
            self.busy = False
        content = {}
        for rel in (*spec["modules"], *spec["inputs"], self.test):
            self.observe(os.path.join(self.root, rel), "content")
            if self.reasons:
                return
            content[rel] = self.inputs["content:project:" + rel]["fact"].get("sha256")
        self.native_calls.append({"kind": "reviewed_node_owned_source", "program": relative,
                                  "contract_sha256": node_binding(self.native_contract, relative, self.test, content),
                                  "fixtures_sha256": digest(list(fixtures.values()))})

    def native(self, args):
        if self.reasons:
            return  # Reuse is already refused; assertions and native operations continue.
        # Observe the actual Popen audit boundary. Never rewrite argv, env, I/O,
        # compiler ownership, timeouts or the child process being tested.
        try:
            executable, argv, cwd, environment = args
            if isinstance(argv,str) and self.argv_parser is not None:
                self.busy,self.busy_thread = True,threading.get_ident()
                try:
                    argv=self.argv_parser(argv)
                finally:
                    self.busy=False
            if not isinstance(argv, (list, tuple)) or not argv:
                raise ValueError("native_shell_requires_fresh_execution")
            base = os.path.abspath(cwd or os.getcwd())
            path = shutil.which(os.fsdecode(executable or argv[0]), path=(environment or os.environ).get("PATH"))
            path = os.path.normcase(os.path.abspath(path or os.fsdecode(executable or argv[0])))
            name = Path(path).name.lower()
            tool = "node" if name in {"node", "node.exe"} else "git" if name in {"git", "git.exe"} else None
            expected_executable = self.native_contract.get("executables", {}).get(tool)
            if expected_executable is None or path != expected_executable["path"]:
                raise ValueError("native_executable_outside_current_image")
            if name in {"node", "node.exe"}:
                effective=environment or os.environ
                if effective.get("NODE_OPTIONS") or effective.get("NODE_PATH"):
                    raise ValueError("unbound_node_preload_or_search_path_requires_fresh_execution")
                normalized_base=os.path.normcase(base)
                if normalized_base!=self.root and not any(self.under(normalized_base,p) for p in self.owned):
                    raise ValueError("foreign_native_working_directory_requires_fresh_execution")
                if len(argv) < 2 or str(argv[1]).startswith("-"):
                    raise ValueError("inline_or_flagged_node_requires_fresh_execution")
                program = os.path.normcase(os.path.abspath(os.path.join(base, os.fsdecode(argv[1]))))
                if not self.under(program, self.root):
                    raise ValueError("undeclared_native_program_requires_fresh_execution")
                relative = os.path.relpath(program, self.root).replace("\\", "/")
                if relative in self.native_contract.get("owned_source_programs", {}):
                    self._owned_source_call(relative, argv, normalized_base, environment, path)
                    return
                expected = self.native_contract.get("programs", {}).get(relative)
                _, program_key = self.location(program)
                if program_key is None:
                    # An owned derived program still has to match its review pin.
                    self.busy, self.busy_thread = True, threading.get_ident()
                    try:
                        program_fact = file_fact(program)
                    finally:
                        self.busy = False
                else:
                    self.observe(program,"content")
                    if self.reasons:
                        return
                    program_fact = self.inputs["content:"+program_key]["fact"]
                if expected is None or program_fact.get("sha256") != expected:
                    raise ValueError("unreviewed_native_program_requires_fresh_execution")
                # Review pins the complete first-party program/data superset.
                # Actual supplied fixture values are derived from the observed
                # Python test inputs; installed Node/TypeScript bytes are bound
                # independently by the current runtime image.
                for directory in sorted({os.path.dirname(os.path.join(self.root,rel)) for rel in self.native_contract["inputs"]}):
                    self.observe(directory,"directory")
                for rel in self.native_contract["inputs"]:
                    self.observe(os.path.join(self.root, rel), "content")
                self.native_calls.append({"kind": "reviewed_node_fixture", "program": relative,
                                          "contract_sha256": legacy_node_binding(self.native_contract)})
            elif name in {"git", "git.exe"}:
                # A derived repository may still load includes, filters, hooks
                # or alternate objects outside it. Binary equality alone never
                # closes those inputs or current applicability/restore health.
                raise ValueError("git_native_inputs_require_fresh_execution")
            else:
                raise ValueError("unbound_native_child_requires_fresh_execution")
        except (OSError, ValueError, TypeError, KeyError) as exc:
            self.reasons.add(str(exc) if isinstance(exc, ValueError) else type(exc).__name__)


    def read_fact(self, path, kind):
        if kind == "pytest_peer":
            return {"selected": self.test, "identity": identity_fact(path)}
        return {"content": file_fact, "stat": path_fact, "directory": directory_fact, "type": type_fact,
                "identity": identity_fact, "rewrite_presence": rewrite_presence_fact}[kind](path)

    def finish(self):
        self.busy = True
        self.busy_thread = threading.get_ident()
        try:
            for row in (() if self.reasons else self.inputs.values()):
                location = row["location"]
                path = (os.path.join(self.root, location[8:]) if location.startswith("project:") else
                        location[9:] if location.startswith("external:") else location[8:])
                try:
                    if self.read_fact(path, row["kind"]) != row["fact"]:
                        self.reasons.add("input_changed_during_execution")
                        label = row["location"] if not row["location"].startswith("external:") else "external_sha256:"+digest(row["location"])
                        if len(self.issues)<32:
                            self.issues.append({"code":"input_changed_during_execution","location":label,"kind":row["kind"],"writing":False})
                        break
                except (OSError, ValueError, TypeError):
                    self.reasons.add("input_unavailable_after_execution")
            payload = {"schema": SCHEMA, "launch_context_sha256": self.launch_context_sha256, "status": "COMPLETE" if not self.reasons else "FRESH_REQUIRED",
                       "inputs": sorted(self.inputs.values(), key=lambda row: (row["location"], row["kind"])),
                       "reasons": sorted(self.reasons), "native_calls": self.native_calls, "issues": self.issues,
                       "publication_authority": False}
            with _OPEN(native(self.output), "x", encoding="utf-8") as stream:
                json.dump(payload, stream, sort_keys=True, separators=(",", ":"))
        except (OSError, ValueError, TypeError):
            # Missing/partial observations cannot admit reuse in the parent.
            pass
        finally:
            self.finished = True


def install(settings):
    """Attach after effective pytest startup, before test collection."""
    observer = Observation(settings["root"], settings["output"], settings["temporary"],
                           settings["runtime_roots"], settings.get("native_contract"), settings.get("launch_context_sha256"),
                           settings.get("approved_pytest_no_pyc_rewrite"))
    observer.observe(settings["test_path"], "content")
    observer.test = os.path.relpath(settings["test_path"], settings["root"]).replace("\\", "/")
    observer.owned_programs = settings.get("owned_programs", ())
    # Project helpers may already be imported by pytest/plugin bootstrap.
    # Their code bytes remain inputs even when the import finder sees no new
    # import during collection. Bypass lazy-module attribute hooks.
    for module in tuple(sys.modules.values()):
        if not isinstance(module, ModuleType):
            continue
        path = ModuleType.__getattribute__(module, "__dict__").get("__file__")
        if isinstance(path, str):
            _, key = observer.location(path)
            if key is not None and key.startswith("project:"):
                observer.observe(path, "content")
    collector = _collector(observer, settings.get("approved_pytest_collectors"))
    sys.addaudithook(observer.audit)

    # Exact standard-library callers consume only the resulting file type.
    # Direct stat()/lstat() callers retain the complete metadata fact.
    type_queries = {getattr(fn, "__code__", None) for fn in (
        Path.exists, Path.is_file, Path.is_dir, os.path.exists, os.path.lexists,
        os.path.isfile, os.path.isdir)}
    type_queries.discard(None)
    path_stat_code = Path.stat.__code__
    path_lstat_code = Path.lstat.__code__
    type_query_depth = 0
    identity_queries = set()
    samestat = os.path.samestat
    samestat_code = getattr(samestat, "__code__", None)
    try:
        from _pytest.pathlib import samefile_nofollow
        if (_exact_return_expression(samestat, "({0}.st_ino == {1}.st_ino and {0}.st_dev == {1}.st_dev)")
                and _exact_return_expression(samefile_nofollow, "os.path.samestat({0}.lstat(), {1}.lstat())")
                and samefile_nofollow.__globals__.get("os") is os):
            identity_queries.add(samefile_nofollow.__code__)
    except (ImportError,AttributeError):
        pass
    def lstat_query_kind(caller, path):
        if caller.f_code is path_lstat_code:
            caller = caller.f_back
        if (caller is not None and caller.f_code in identity_queries
                and caller.f_globals.get("os") is os
                and os.path.samestat is samestat
                and getattr(samestat,"__code__",None) is samestat_code):
            # The second operand remains a strict identity input. Capture the
            # first separately so a direct read of the same peer still wins.
            parent = caller.f_back
            if (collector and parent is not None and parent.f_code is collector[0]
                    and parent.f_globals is collector[1] and caller.f_code is collector[2]
                    and caller.f_globals is collector[3] and type(path) is type(Path())
                    and caller.f_locals.get("p1") is path):
                selected = caller.f_locals.get("p2")
                if type(selected) is type(path) and observer.location(selected)[1] == "project:" + observer.test:
                    key = observer.location(path)[1]
                    if key and key.startswith("project:") and collection_peer(observer.test, key[8:]):
                        return "pytest_peer"
            return "identity"
        return "stat"
    # This reviewed SDK adapter only applies when the rewrite result's stat
    # object cannot reach a pyc writer. Unknown SDK bytes retain full metadata.
    rewrite_reader = rewrite_caller = rewrite_globals = rewrite_asserts = ast_parse = None
    module = sys.modules.get("_pytest.assertion.rewrite")
    if module is not None and observer.approved_pytest_no_pyc_rewrite:
        function=getattr(module,"_rewrite_test",None)
        caller=getattr(getattr(module,"AssertionRewritingHook",None),"exec_module",None)
        function_path=getattr(getattr(function,"__code__",None),"co_filename",None)
        try:
            if (function_path and observer.location(function_path)[1].startswith("runtime:")
                    and function.__globals__ is module.__dict__
                    and caller.__globals__ is module.__dict__
                    and caller.__code__.co_filename==function_path):
                observer.busy,observer.busy_thread=True,threading.get_ident()
                try: approved=file_fact(function_path)["sha256"] in observer.approved_pytest_no_pyc_rewrite
                finally:observer.busy=False
                if approved:
                    rewrite_reader,rewrite_caller=function.__code__,caller.__code__
                    rewrite_globals=module.__dict__
                    rewrite_asserts=module.rewrite_asserts
                    ast_parse=module.ast.parse
        except (OSError,ValueError,TypeError,AttributeError,KeyError):
            pass
    def stat_query_kind(caller):
        if caller.f_code is path_stat_code:
            caller = caller.f_back
        if caller is not None and caller.f_code in type_queries:
            return "type"
        parent=caller.f_back if caller is not None else None
        if (rewrite_reader is not None and caller is not None and caller.f_code is rewrite_reader
                and parent is not None and parent.f_code is rewrite_caller
                and caller.f_globals is rewrite_globals and parent.f_globals is rewrite_globals
                and parent.f_locals.get("write") is False
                and rewrite_globals.get("rewrite_asserts") is rewrite_asserts
                and getattr(rewrite_globals.get("ast"),"parse",None) is ast_parse):
            return "rewrite_presence"
        return "stat"

    def observed_stat(path, *args, **kwargs):
        if kwargs.get("dir_fd") is not None:
            observer.reasons.add("relative_descriptor_stat_requires_fresh_execution")
        else:
            observer.observe(path, stat_query_kind(sys._getframe(1)))
        return _STAT(path, *args, **kwargs)

    def observed_lstat(path, *args, **kwargs):
        if kwargs.get("dir_fd") is not None:
            observer.reasons.add("relative_descriptor_stat_requires_fresh_execution")
        else:
            observer.observe(path, lstat_query_kind(sys._getframe(1), path))
        return _LSTAT(path, *args, **kwargs)

    def observed_open(path, flags, *args, **kwargs):
        if kwargs.get("dir_fd") is not None:
            observer.reasons.add("relative_descriptor_open_requires_fresh_execution")
        fd = _OS_OPEN(path, flags, *args, **kwargs)
        try:
            info = _FSTAT(fd)
            if stat.S_ISREG(info.st_mode):
                observer.descriptors[fd] = (info.st_dev, info.st_ino)
        except OSError:
            observer.reasons.add("descriptor_observation_requires_fresh_execution")
        return fd

    def observed_pipe():
        descriptors = _OS_PIPE()
        for fd in descriptors:
            try:
                info = _FSTAT(fd)
                if stat.S_ISFIFO(info.st_mode):
                    observer.pipe_descriptors[fd] = (info.st_dev, info.st_ino)
            except OSError:
                observer.reasons.add("pipe_observation_requires_fresh_execution")
        return descriptors

    os.pipe = observed_pipe
    msvcrt_module = None
    original_handle_open = observed_handle_open = None
    if os.name == "nt":
        import msvcrt as msvcrt_module
        original_handle_open = msvcrt_module.open_osfhandle
        def observed_handle_open(handle, flags):
            fd = original_handle_open(handle, flags)
            try:
                info = _FSTAT(fd)
                if stat.S_ISFIFO(info.st_mode):
                    observer.pipe_descriptors[fd] = (info.st_dev, info.st_ino)
            except OSError:
                observer.reasons.add("pipe_observation_requires_fresh_execution")
            return fd
        msvcrt_module.open_osfhandle = observed_handle_open
    os.open = observed_open
    finder = importlib.machinery.PathFinder
    original_finder = finder.find_spec

    def observed_find_spec(cls, fullname, path=None, target=None):
        paths = list(sys.path if path is None else path)
        previous_directories = observer.import_search_directories
        observer.import_search_directories = previous_directories | {os.path.normcase(os.path.abspath(p or os.getcwd()))
            for p in paths if isinstance(p, str)}
        try:
            spec = original_finder(fullname, path, target)
        finally:
            observer.import_search_directories = previous_directories
        loader = getattr(spec, "loader", None)
        if loader is not None and type(loader).__module__ not in {"_frozen_importlib_external", "zipimport"}:
            observer.reasons.add("custom_import_loader_requires_fresh_execution")
        origin = getattr(spec, "origin", None)
        if isinstance(origin, str) and origin not in {"built-in", "frozen"}:
            normalized = os.path.normcase(os.path.abspath(origin))
            for index, base in enumerate(paths):
                if isinstance(base, str) and observer.under(normalized, os.path.normcase(os.path.abspath(base or os.getcwd()))):
                    paths = paths[:index + 1]
                    break
        observer.import_candidates(fullname, paths)
        return spec

    finder.find_spec = classmethod(observed_find_spec)
    os.stat, os.lstat = observed_stat, observed_lstat
    type_wrappers = []
    def wrap_type_query(owner, name):
        original = getattr(owner, name)
        @functools.wraps(original)
        def query(*args, **kwargs):
            nonlocal type_query_depth
            value = args[0] if args else kwargs.get("self" if owner is Path else "path")
            observer.observe(value, "type")
            type_query_depth += 1
            try:
                return original(*args, **kwargs)
            finally:
                type_query_depth -= 1
        setattr(owner, name, query)
        type_wrappers.append((owner, name, original, query))
    for name in ("exists", "is_file", "is_dir"):
        wrap_type_query(Path, name)
    for name in ("exists", "lexists", "isfile", "isdir"):
        wrap_type_query(os.path, name)
    import subprocess
    thread_type=threading.Thread
    thread_start_code=thread_type.start.__code__
    thread_run_code=thread_type.run.__code__
    reader_function=getattr(subprocess.Popen,"_readerthread",None)
    def derived_transport_thread(frame):
        candidate=frame.f_locals.get("self")
        target=getattr(candidate,"_target",None)
        run=getattr(candidate,"run",None)
        return (frame.f_code is thread_start_code and type(candidate) is thread_type
                and getattr(target,"__func__",None) is reader_function and reader_function is not None
                and getattr(getattr(run,"__func__",None),"__code__",None) is thread_run_code)
    original_profile = sys.getprofile()
    source_prefix = os.path.normcase(os.path.abspath(settings["root"])) + os.sep
    def profile(frame,event,argument):
        if observer.busy:
            return
        if observer.reasons:
            observer.profile_active=False
            sys.setprofile(original_profile)
            return
        if event=="call":
            if (frame.f_globals.get("__name__") in {"random","uuid","secrets"}
                    and frame.f_code.co_name in {"sample","choice","choices","shuffle","randrange","randint","random","uniform","gauss","uuid4","token_bytes","token_hex","token_urlsafe"}):
                caller=frame.f_back
                if caller is not None and os.path.normcase(os.path.abspath(caller.f_code.co_filename)).startswith(source_prefix):
                    observer.reasons.add("volatile_current_runtime_requires_fresh_execution")
                    observer.profile_active=False
                    sys.setprofile(original_profile)
            return
        if event != "c_call":
            return
        name = getattr(argument,"__name__","")
        entry=getattr(argument,"__self__",None)
        if name in {"stat","inode"} and isinstance(entry,os.DirEntry):
            try:_,key=observer.location(entry.path)
            except (OSError,ValueError,TypeError):key="unknown"
            if key is not None:
                observer.reasons.add("unbound_directory_entry_metadata_requires_fresh_execution")
                observer.profile_active=False
                sys.setprofile(original_profile)
                return
        native_module = str(getattr(argument,"__module__","") or "")
        if native_module.startswith(("win32", "pywintypes", "pythoncom", "psutil._psutil")):
            observer.reasons.add("current_native_os_state_requires_fresh_execution")
            observer.profile_active=False
            sys.setprofile(original_profile)
            return
        volatile = name in {"time","time_ns","monotonic","monotonic_ns","perf_counter","perf_counter_ns","now","today","_getdiskusage","statvfs","random","getrandbits","urandom","process_time","process_time_ns","thread_time","thread_time_ns","cpu_count","getloadavg","getpid","getppid","getlogin","get_terminal_size","isatty"}
        thread = name in {"start_new_thread","start_joinable_thread"}
        if thread and derived_transport_thread(frame):
            return  # Standard Popen pipe readers carry only the observed child transport.
        path_predicate = name in {"_path_exists", "_path_lexists", "_path_isdir", "_path_isfile"}
        if not volatile and not thread and not path_predicate:
            return
        caller = os.path.normcase(os.path.abspath(frame.f_code.co_filename))
        if path_predicate and caller.startswith(source_prefix):
            observed_call = any(frame.f_code is query.__code__ and frame.f_locals.get("original") is argument
                                for _,_,_,query in type_wrappers)
            if not observed_call:
                observer.reasons.add("unobserved_native_path_predicate_requires_fresh_execution")
        if (volatile and caller.startswith(source_prefix)) or thread:
            observer.reasons.add("volatile_current_runtime_requires_fresh_execution")
            if len(observer.issues)<32:
                observer.issues.append({"code":"volatile_current_runtime_requires_fresh_execution",
                    "location":frame.f_globals.get("__name__","unknown"),"kind":"runtime:"+name,"writing":False})
            observer.profile_active=False
            sys.setprofile(original_profile)
    if original_profile is None:
        sys.setprofile(profile)
        observer.profile_active=True
    else:
        observer.reasons.add("existing_runtime_profile_requires_fresh_execution")
    original_finish = observer.finish

    def finish():
        if observer.profile_active and sys.getprofile() is not profile:
            observer.reasons.add("runtime_profile_integrity_lost")
        observer.profile_active=False
        if sys.getprofile() is profile:
            sys.setprofile(original_profile)
        if os.stat is not observed_stat or os.lstat is not observed_lstat or os.open is not observed_open or os.pipe is not observed_pipe:
            observer.reasons.add("input_observer_integrity_lost")
        if getattr(finder.find_spec, "__func__", None) is not observed_find_spec:
            observer.reasons.add("import_observer_integrity_lost")
        finder.find_spec = original_finder
        for owner, name, original, query in reversed(type_wrappers):
            if getattr(owner, name) is not query:
                observer.reasons.add("type_query_observer_integrity_lost")
            setattr(owner, name, original)
        if msvcrt_module is not None:
            if msvcrt_module.open_osfhandle is not observed_handle_open:
                observer.reasons.add("pipe_observer_integrity_lost")
            msvcrt_module.open_osfhandle = original_handle_open
        os.stat, os.lstat, os.open, os.pipe = _STAT, _LSTAT, _OS_OPEN, _OS_PIPE
        original_finish()

    observer.finish = finish
    return observer
