from datetime import datetime, timezone
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
import os
import time
from typing import Any

from tools.core.artifact_freshness_contract import artifact_state_meta
from tools.core.config import RAW_DIR, ROOT
from tools.core.json_io import load_json_file
from tools.core.logger import logger
from tools.core.operational_limits import quant_git_status_timeout_seconds
from tools.core.path_identity import strip_current_directory_prefix
from tools.core.subprocess_telemetry import run_observed_subprocess
from tools.core.target_repository_trust import is_target_path_contained


def _repo_relative(path_str: str) -> str:
    value = str(path_str or "").strip().replace("\\", "/")
    if " -> " in value:
        value = value.split(" -> ", 1)[1]
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return strip_current_directory_prefix(value)


def change_scope_evidence(status: str, source: str, files: list[str], **details: Any) -> dict[str, Any]:
    return {
        "status": status,
        "source": source,
        "shape_status": "valid" if status == "available" else "not_evaluated",
        "payload_bytes": sum(len(path.encode("utf-8")) for path in files),
        "updated_at": datetime.now(timezone.utc).isoformat(),
        **details,
    }


_GIT_SCOPE_ORIGIN = object()
_GIT_SCOPE_CONTRACT = "git_change_scope_subject_v1"
_GIT_PATH_PROBES = (
    ("unstaged", "quant_git_diff_unstaged", ("diff", "--name-only", "-z", "--no-renames")),
    ("cached", "quant_git_diff_cached", ("diff", "--cached", "--name-only", "-z", "--no-renames")),
    ("status", "quant_git_status_porcelain", ("status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames")),
)


class _GitScopeUnavailable(ValueError):
    """Owned protocol refusal, separate from unrelated observer exceptions."""


@dataclass(frozen=True)
class GitChangeScopeObservation:
    files: tuple[str, ...]
    _subject: Path | None
    _resolved: tuple[tuple[str, Path], ...]
    _evidence: dict[str, Any] = field(repr=False)
    _origin: object = field(repr=False)

    def evidence(self) -> dict[str, Any]:
        return deepcopy(self._evidence)

    def resolve(self, path: str, expected_root: Path) -> Path | None:
        """Only this capture can supply a strict file; serialized flags cannot."""
        if (self._origin is not _GIT_SCOPE_ORIGIN or self._subject is None
                or self._evidence["status"] != "available" or path not in self.files):
            return None
        try:
            if Path(expected_root).resolve() != self._subject:
                return None
            previous = next(value for key, value in self._resolved if key == path)
            candidate = self._subject.joinpath(*PurePosixPath(path).parts)
            if not is_target_path_contained(self._subject, candidate):
                return None
            return candidate.resolve() if candidate.resolve() == previous else None
        except (OSError, RuntimeError, StopIteration, ValueError):
            return None


def _git_path_fields(text: str, status: bool) -> list[str]:
    if not text:
        return []
    if not text.endswith("\0"):
        raise _GitScopeUnavailable("invalid_path_output")
    paths = text[:-1].split("\0")
    result = []
    for token in paths:
        if status:
            if (len(token) < 4 or token[2] != " " or token[:2] == "  "
                    or any(c not in " MADTU?" for c in token[:2])
                    or ("?" in token[:2] and token[:2] != "??")):
                raise _GitScopeUnavailable("invalid_status_output")
            token = token[3:]
        if (not token or any(c in token for c in ("\r", "\n", "\ufffd", "\\"))
                or PurePosixPath(token).is_absolute() or PureWindowsPath(token).drive
                or any(part in {"", ".", ".."} for part in token.split("/"))):
            raise _GitScopeUnavailable("invalid_path_output")
        if os.name == "nt" and any(part.endswith((" ", ".")) for part in token.split("/")):
            raise _GitScopeUnavailable("unsupported_path_spelling")
        result.append(token)
    return result


def capture_git_change_scope() -> GitChangeScopeObservation:
    """Observe Git-visible paths within one subject; never infer a source delta."""
    started = time.monotonic()
    timeout = float(quant_git_status_timeout_seconds())
    allowance = len(_GIT_PATH_PROBES) * timeout
    spent = 0.0
    subject = vcs = None
    relation = "unavailable"
    prefix = None
    changed: dict[str, Path] = {}
    names = ("root", *(row[0] for row in _GIT_PATH_PROBES))
    probes = [{"name": name, "status": "not_run_after_failure",
               "returncode": None, "stderr": ""} for name in names]

    def finish(reason=None):
        available = reason is None
        files = tuple(sorted(changed)) if available else ()
        descriptor = {
            "contract": _GIT_SCOPE_CONTRACT, "subject_root": str(subject or Path(ROOT).absolute()),
            "vcs_root": str(vcs) if vcs is not None else None,
            "path_style": "windows" if os.name == "nt" else "posix",
            "relation": relation, "subject_relative_prefix": prefix,
            "path_base": "subject_root" if available else "unavailable",
            "coverage_domain": "git_reported_subject_paths",
            "coverage_status": "complete_observation" if available else "unavailable",
            "reported_path_count": len(files), "reason": reason,
            "consistency": "multi_probe_observation_not_atomic_snapshot",
        }
        evidence = change_scope_evidence("available" if available else "unavailable",
            "git_changed_file_probes", list(files), probes=deepcopy(probes), git_scope=descriptor,
            **({"reason": reason, "partial_path_count": len(changed)} if reason else {}))
        return GitChangeScopeObservation(files, subject, tuple(changed.items()),
                                         evidence, _GIT_SCOPE_ORIGIN)

    def probe(index, argv, cwd, label):
        nonlocal spent
        remaining = allowance - max(spent, time.monotonic() - started)
        # Reserve the unchanged per-probe allowance; the shared observer has
        # a minimum timeout, so never launch a fractional leftover slice.
        if remaining < timeout:
            raise _GitScopeUnavailable("git_scope_budget_exhausted")
        try:
            result, seconds = run_observed_subprocess(argv, cwd=cwd, label=label,
                timeout=timeout, heartbeat_seconds=5, log=logger.info)
        except Exception as exc:
            probes[index].update(status="observer_error", stderr=f"{type(exc).__name__}:{exc}")
            raise
        spent += max(0.0, seconds)
        probes[index].update(status="observed", returncode=result.returncode, stderr=result.stderr)
        if result.returncode != 0:
            raise _GitScopeUnavailable("git_root_probe_failed" if index == 0 else "git_path_probe_failed")
        return result.stdout

    try:
        subject = Path(ROOT).resolve()
        if not subject.is_dir():
            return finish("invalid_subject_root")
        root_text = probe(0, ["git", "rev-parse", "--show-toplevel"], subject, "quant_git_worktree_root")
        root_text = root_text[:-1] if root_text.endswith("\n") else root_text
        if (not root_text or any(c in root_text for c in ("\r", "\n", "\0", "\ufffd"))
                or not Path(root_text).is_absolute()):
            return finish("invalid_root_output")
        vcs = Path(root_text).resolve()
        if not vcs.is_dir() or not is_target_path_contained(vcs, subject):
            return finish("scope_root_mismatch")
        relation = "same_worktree_root" if subject == vcs else "contained_subject"
        prefix = subject.relative_to(vcs).as_posix() or "."
        for index, (name, label, command) in enumerate(_GIT_PATH_PROBES, 1):
            argv = ["git", "--literal-pathspecs", "-C", str(vcs), *command, "--", prefix]
            text = probe(index, argv, vcs, label)
            for raw in _git_path_fields(text, name == "status"):
                candidate = vcs.joinpath(*PurePosixPath(raw).parts)
                if not is_target_path_contained(subject, candidate):
                    return finish("path_outside_subject")
                # Keep the selected logical spelling; resolving is a separate native binding.
                relative = candidate.relative_to(subject).as_posix()
                changed[relative] = candidate.resolve()
            if Path(ROOT).resolve() != subject or Path(root_text).resolve() != vcs:
                return finish("scope_changed_during_observation")
        return finish()
    except _GitScopeUnavailable as exc:
        return finish(str(exc))
    except (OSError, RuntimeError, ValueError):
        return finish("git_probe_exception")
    except Exception as exc:
        logger.warning("Git scope observer unavailable: %s", exc)
        return finish("git_probe_exception")


def get_git_changed_files() -> tuple[list[str], dict[str, Any]]:
    """Compatibility facade over the same single native capture."""
    observation = capture_git_change_scope()
    return list(observation.files), observation.evidence()


def git_evidence_row(row: Any) -> dict[str, Any] | None:
    if not isinstance(row, dict):
        return None
    if row.get("source") == "git_changed_file_probes":
        return row
    nested = row.get("git")
    return nested if isinstance(nested, dict) and nested.get("source") == "git_changed_file_probes" else None


def git_scope_errors(row: Any) -> list[str]:
    """Pure structural/coherence checks, never filesystem/Git qualification."""
    evidence = git_evidence_row(row)
    if evidence is None:
        return ["git_evidence_missing"]
    scope = evidence.get("git_scope")
    if not isinstance(scope, dict) or scope.get("contract") != _GIT_SCOPE_CONTRACT:
        return ["git_scope_contract_missing"]
    errors = []
    probes = evidence.get("probes")
    if (not isinstance(probes, list) or not all(isinstance(p, dict) for p in probes)
            or [p.get("name") for p in probes] != ["root", *(r[0] for r in _GIT_PATH_PROBES)]):
        return ["git_probe_shape"]
    pending = False
    for probe in probes:
        state, code = probe.get("status"), probe.get("returncode")
        if state == "not_run_after_failure":
            pending = True
            if code is not None:
                errors.append("git_unexecuted_probe")
        elif pending or state not in {"observed", "observer_error"}:
            errors.append("git_probe_prefix")
        elif (state == "observed" and type(code) is not int
              or state == "observer_error" and code is not None):
            errors.append("git_probe_result")
    available = evidence.get("status") == "available"
    if available and evidence.get("reason"):
        errors.append("git_availability")
    if evidence.get("status") not in {"available", "unavailable"}:
        errors.append("git_status")
    if (scope.get("coverage_domain") != "git_reported_subject_paths"
            or scope.get("consistency") != "multi_probe_observation_not_atomic_snapshot"):
        errors.append("git_scope_claim_domain")
    if available:
        try:
            cls = {"windows": PureWindowsPath, "posix": PurePosixPath}[scope["path_style"]]
            subject, vcs = cls(scope["subject_root"]), cls(scope["vcs_root"])
            expected = subject.relative_to(vcs).as_posix() or "."
            if (not subject.is_absolute() or not vcs.is_absolute()
                    or expected != scope["subject_relative_prefix"]
                    or scope["relation"] != ("same_worktree_root" if subject == vcs else "contained_subject")):
                errors.append("git_root_relation")
        except (KeyError, TypeError, ValueError):
            errors.append("git_root_relation")
        if (scope.get("coverage_status") != "complete_observation"
                or scope.get("path_base") != "subject_root" or scope.get("reason") is not None):
            errors.append("git_availability")
        probes = evidence.get("probes", [])
        if (not isinstance(probes, list) or not all(isinstance(p, dict) for p in probes)
                or [p.get("name") for p in probes]
                != ["root", *(r[0] for r in _GIT_PATH_PROBES)]
                or any(p.get("status") != "observed" or p.get("returncode") != 0 for p in probes)):
            errors.append("git_incomplete_probes")
    elif (scope.get("coverage_status") != "unavailable" or scope.get("path_base") != "unavailable"
          or scope.get("reported_path_count") != 0 or not scope.get("reason")):
        errors.append("git_unavailable_scope")
    count = scope.get("reported_path_count")
    if type(count) is not int or count < 0:
        errors.append("git_path_count")
    return errors


def signals_git_scope_errors(data: dict[str, Any]) -> list[str]:
    meta = data.get("meta") if isinstance(data, dict) else None
    if not isinstance(meta, dict) or meta.get("version") != "v2":
        return []
    mode = meta.get("source_mode")
    if mode not in {"git_only", "git_fallback", "watchdog_git_merged"}:
        return []
    inputs = data.get("input_evidence")
    row = inputs.get("change_scope") if isinstance(inputs, dict) else None
    errors = git_scope_errors(row)
    if mode == "watchdog_git_merged" and isinstance(row, dict) and row.get("status") == "available":
        if (not isinstance(row.get("watchdog"), dict) or row["watchdog"].get("status") != "available"
                or not isinstance(row.get("git"), dict) or row["git"].get("status") != "available"
                or row.get("watchdog_subject_status") == "unavailable"):
            errors.append("git_merged_scope_partial")
    return errors


def get_changed_files_from_watchdog() -> tuple[list[str], dict[str, Any]]:
    """Return the latest watchdog scope with explicit availability evidence."""
    watchdog_path = RAW_DIR / "watchdog_session.json"
    artifact_meta = artifact_state_meta(RAW_DIR, "watchdog_session")
    if not artifact_meta.get("exists"):
        return [], change_scope_evidence(
            "unavailable",
            "watchdog_session.json",
            [],
            reason="watchdog_session_missing",
            truth_source=artifact_meta.get("source"),
        )
    try:
        data = load_json_file(watchdog_path, {})
        files = data.get("changed_files", [])
        if not isinstance(files, list):
            raise ValueError("watchdog changed_files must be a list")
        normalized = [_repo_relative(path) for path in files]
        return normalized, change_scope_evidence(
            "available",
            "watchdog_session.json",
            normalized,
            updated_at=artifact_meta.get("updated_at")
            or datetime.fromtimestamp(float(artifact_meta.get("mtime") or 0.0), timezone.utc).isoformat(),
            truth_source=artifact_meta.get("source"),
        )
    except Exception as exc:
        logger.warning("Failed to load watchdog_session.json: %s", exc)
        return [], change_scope_evidence(
            "unavailable",
            "watchdog_session.json",
            [],
            reason="watchdog_session_invalid",
            error=str(exc),
        )
