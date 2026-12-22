"""Private retained-call membership shared by source-only reverse adapters."""
from typing import NamedTuple


class ReverseCallOrigin(NamedTuple):
    parent: dict
    record: dict
    symbol: dict
    symbol_index: int
    call_index: int
    call: dict


class WorkspaceImportOrigin(NamedTuple):
    """Private paired-project carrier; never reconstructed from wire labels."""
    origin: ReverseCallOrigin
    caller_project: str
    target_project: str
    caller_files: dict
    paired_frames: tuple


class WorkspaceSourcePair(NamedTuple):
    """Query-private admission from the native paired-context owner."""
    frames: tuple
    caller_project: str
    target_project: str
    caller_files: dict
    caller_basis: dict
    selected_basis: dict
    caller_target: dict
    current: object


def retained_parent_indices(rows):
    result = {}
    for index, row in enumerate(rows):
        result.setdefault(id(row), []).append(index)
    return result


def retained_call_origin_current(origin, rows, indices, files, project, *, carrier_key):
    """Object membership and typed ordinals only; lane semantics stay in adapters."""
    if not isinstance(origin, ReverseCallOrigin):
        return False
    positions = indices.get(id(origin.parent), [])
    parent, record, symbol = origin.parent, origin.record, origin.symbol
    if (len(positions) != 1 or rows[positions[0]] is not parent
            or not isinstance(parent, dict) or not isinstance(record, dict) or not isinstance(symbol, dict)
            or type(origin.symbol_index) is not int or type(origin.call_index) is not int
            or not isinstance(record.get("symbols"), list) or not 0 <= origin.symbol_index < len(record["symbols"])
            or record["symbols"][origin.symbol_index] is not symbol):
        return False
    calls = symbol.get(carrier_key)
    call_rows = calls.get("calls") if isinstance(calls, dict) else None
    target = parent.get("caller")
    ref = target.get("atlas_ref") if isinstance(target, dict) else None
    prefix, sep, rel = ref.partition("::") if isinstance(ref, str) else ("", "", "")
    return (sep == "::" and prefix == project and files.get(rel) is record
            and isinstance(call_rows, list) and 0 <= origin.call_index < len(call_rows)
            and call_rows[origin.call_index] is origin.call and isinstance(origin.call, dict)
            and parent.get("status") == "target_candidate"
            and parent.get("runtime_execution") == "not_established"
            and isinstance(symbol.get("name"), str) and bool(symbol["name"])
            and parent.get("caller_symbol") == symbol["name"]
            and type(parent.get("call_line")) is int and type(parent.get("call_end_line")) is int
            and parent["call_line"] == origin.call.get("line")
            and parent["call_end_line"] == origin.call.get("end_line"))


class ParameterUseNavigationFrame(NamedTuple):
    """Query-private composer membership; never reconstructed from wire data."""
    focus: dict
    query: dict
    primary: dict
    root_basis: dict
    root_span: dict
    paths: tuple
    parents: dict
    current: object
    guard_cost: int


class OutgoingCallNavigationAdmission(NamedTuple):
    """Original MCP query and native primary qualifier, not a wire assertion."""
    focus: dict
    query: dict
    primary: dict
    qualify: object


class OutgoingCallNavigationFrame(NamedTuple):
    """Late held membership for the finite existing local-arrow call family."""
    focus: dict
    query: dict
    primary: dict
    root_basis: dict
    root_span: dict
    parent: dict
    records: tuple
    current: object
    guard_cost: int
