"""Completed diagnostic receipt value; no Frontier, storage or runtime context import."""
from dataclasses import dataclass
from tools.core.json_syntax import loads_json_strict

@dataclass(frozen=True)
class _CompletedDiagnostic:
    wire: bytes

def diagnostic_for_promotion(completed, run_id, active_digest):
    if type(completed) is not _CompletedDiagnostic:
        return None
    observation = loads_json_strict(completed.wire.decode("ascii"))
    if observation["run"] == run_id and observation["active_sha256"] == active_digest:
        return observation
    return None
