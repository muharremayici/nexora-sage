"""Early stderr timing for the standalone preflight, before config or its logger can load."""

from contextvars import ContextVar
import sys
import time

# Scoped to importing config for the standalone producer, independently of timing.
standalone_config_import = ContextVar("standalone_preflight_config_import", default=False)

_started_at: float | None = None


def begin() -> None:
    global _started_at
    _started_at = time.perf_counter()
    phase("preflight_imports")


def phase(name: str) -> None:
    if _started_at is not None:
        elapsed = time.perf_counter() - _started_at
        print(f"[PREFLIGHT_STARTUP] phase={name} elapsed_seconds={elapsed:.6f}", file=sys.stderr, flush=True)


def finish() -> None:
    global _started_at
    phase("engine_ready")
    _started_at = None
