"""Bounded baseline metadata checks for the private, fixed-route read owner."""

from contextlib import closing
from dataclasses import dataclass
import re
import sqlite3

from tools.core.json_io import _primary_snapshot_digest, load_json_object_strict


class BaselineReadRefusal(ValueError):
    """Carries a fixed stage code safe for the observer's metadata result."""


@dataclass(frozen=True)
class BaselineExpectation:
    preimage: dict
    body: dict
    columns: dict
    validator: object
    metadata_limit: int


def capture_expectation(schema_path, expected, current_entries_sha256):
    from jsonschema import Draft202012Validator
    from referencing import Registry

    schema = load_json_object_strict(schema_path, bypass_proxy=True)
    defs = schema["$defs"]
    contract = defs["contract"]["const"]
    if (contract["state"] != "specified_not_installed" or contract["runtime_admission"] is not False
            or (contract["database_schema"], contract["table_name"]) != ("main", "hitl_approval_ledger_baseline")):
        raise ValueError("baseline_contract_unavailable")
    columns = {}
    for name, field in defs["baseline_record"]["properties"].items():
        if not re.fullmatch("[a-z][a-z0-9_]*", name):
            raise ValueError("baseline_contract_column")
        if "$ref" in field:
            prefix = "#/$defs/"
            if not field["$ref"].startswith(prefix):
                raise ValueError("baseline_contract_reference")
            field = defs[field["$ref"][len(prefix):]]
        if field.get("type") == "integer":
            columns[name] = None
        elif "maxLength" in field:
            columns[name] = field["maxLength"]
        elif "const" in field:
            columns[name] = len(field["const"].encode("ascii"))
        else:
            columns[name] = max(len(value.encode("ascii")) for value in field["enum"])

    keys = defs["preimage"]["required"]
    if type(expected) is not dict or len(expected) != len(keys) or any(type(k) is not str for k in expected):
        raise ValueError("baseline_expected_shape")
    owned = expected.copy()
    if set(owned) != set(keys):
        raise ValueError("baseline_expected_shape")
    for name, value in owned.items():
        limit = columns[name]
        if ((limit is None and type(value) is not int)
                or (limit is not None and (type(value) is not str or len(value) > limit or not value.isascii()))):
            raise ValueError("baseline_expected_scalar")
    registry = Registry()
    if not Draft202012Validator({**schema, "$ref": contract["preimage_definition"]}, registry=registry).is_valid(owned):
        raise ValueError("baseline_expected_shape")
    body = {"full_payload_sha256": owned["full_payload_sha256"],
            "canonical_entries_sha256": _primary_snapshot_digest(current_entries_sha256)}
    return BaselineExpectation(owned, body, columns, Draft202012Validator(schema, registry=registry),
                               contract["metadata_copy_charge_ceiling"])


def _ordinary_table(connection, name, columns=()):
    # Only fixed identifiers from this module enter the PRAGMA.
    with closing(connection.execute(f"PRAGMA main.table_list('{name}')")) as cur:
        if not cur.description:
            raise BaselineReadRefusal("BASELINE_LAYOUT_UNAVAILABLE")
        row = cur.fetchone()
    if row is None:
        missing = {"hitl_approval_ledger_baseline": "HEADER_TABLE_MISSING",
                   "state_payloads": "BODY_TABLE_MISSING", "state_payload_parts": "PARTS_TABLE_MISSING"}
        raise BaselineReadRefusal(missing[name])
    if tuple(row[:3]) != ("main", name, "table"):
        raise BaselineReadRefusal("BASELINE_LAYOUT_UNSUPPORTED")
    # Generated/hidden data is outside the reviewed ordinary scalar layout.
    invalid = "hidden != 0"
    if columns:
        if row[3] != len(columns):
            raise BaselineReadRefusal("BASELINE_LAYOUT_UNSUPPORTED")
        invalid += " OR name COLLATE BINARY NOT IN (" + ", ".join("?" for _ in columns) + ")"
    query = "SELECT 1 FROM main.pragma_table_xinfo(?, 'main') WHERE " + invalid + " LIMIT 1"
    with closing(connection.execute(query, (name, *columns))) as cur:
        if cur.fetchone():
            raise BaselineReadRefusal("BASELINE_LAYOUT_UNSUPPORTED")


def matching_header(connection, wanted):
    if type(connection) is not sqlite3.Connection or not connection.in_transaction:
        raise BaselineReadRefusal("BASELINE_CONNECTION_INVALID")
    if connection.row_factory not in (None, sqlite3.Row) or connection.text_factory is not str:
        raise BaselineReadRefusal("BASELINE_CONNECTION_INVALID")
    with closing(connection.execute(
            "SELECT 1 FROM main.sqlite_schema WHERE name = 'pragma_table_xinfo' COLLATE NOCASE LIMIT 1")) as cur:
        if cur.fetchone():
            raise BaselineReadRefusal("BASELINE_LAYOUT_UNSUPPORTED")
    header = "hitl_approval_ledger_baseline"
    _ordinary_table(connection, header, wanted.columns)
    _ordinary_table(connection, "state_payloads")
    try:
        _ordinary_table(connection, "state_payload_parts")
    except BaselineReadRefusal:
        # Inline primaries need no parts table. Only this exceptional layout needs a mode lookup.
        with closing(connection.execute(
                "SELECT 1 FROM main.state_payloads WHERE name=? AND storage_mode='partitioned_json_v1' LIMIT 1",
                (wanted.preimage["artifact_id"],))) as cur:
            if cur.fetchone():
                raise

    projection, params = [], []
    for name, limit in wanted.columns.items():
        column = f"[{name}]"
        if limit is None:
            projection.append(f"CASE WHEN typeof({column})='integer' THEN {column} END")
        else:
            projection.append(f"CASE WHEN typeof({column})='text' AND length(CAST({column} AS BLOB)) <= ? "
                              f"THEN CAST({column} AS BLOB) END")
            params.append(limit)
    query = ("SELECT " + ", ".join(projection) + " FROM main.hitl_approval_ledger_baseline "
             "WHERE artifact_id COLLATE BINARY = ? LIMIT 2")
    with closing(connection.execute(query, (*params, wanted.preimage["artifact_id"]))) as cur:
        rows = cur.fetchmany(2)
    if not rows:
        raise BaselineReadRefusal("HEADER_ROW_MISSING")
    if len(rows) != 1:
        raise BaselineReadRefusal("HEADER_ROW_AMBIGUOUS")
    record, size = {}, 0
    for (name, limit), value in zip(wanted.columns.items(), rows[0], strict=True):
        if limit is None and type(value) is int:
            record[name] = value
            size += 8
        elif limit is not None and type(value) is bytes and value.isascii():
            record[name] = value.decode("ascii")
            size += len(value)
        else:
            raise BaselineReadRefusal("HEADER_SCALAR_REFUSED")
    if size > wanted.metadata_limit or not wanted.validator.is_valid(record):
        raise BaselineReadRefusal("HEADER_SCALAR_REFUSED")
    if any(record[name] != value for name, value in wanted.preimage.items()):
        raise BaselineReadRefusal("HEADER_PREIMAGE_MISMATCH")
    if record["revision"] == 0 and (
            record["baseline_full_payload_sha256"] != wanted.body["full_payload_sha256"]
            or record["baseline_entries_sha256"] != wanted.body["canonical_entries_sha256"]):
        raise BaselineReadRefusal("BASELINE_ORIGIN_MISMATCH")
    return record["revision"]


def read_held_primary(connection, expected, baseline):
    """Read on the owner's transaction. Its caller decides when results can escape."""
    from tools.core.json_io import PrimarySnapshotRefusal, read_comparison_primary_snapshot_from_connection

    if baseline is None:
        with closing(connection.execute(
                "SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='state_payloads' LIMIT 1")) as cur:
            if cur.fetchone() is None:
                return "SCHEMA_UNAVAILABLE", None, None
    else:
        try:
            revision = matching_header(connection, baseline)
        except BaselineReadRefusal as error:
            return error.args[0], None, None
        except sqlite3.Error as error:
            return "HEADER_QUERY_UNAVAILABLE", None, type(error).__name__
    try:
        observed = read_comparison_primary_snapshot_from_connection(connection, expected)
    except PrimarySnapshotRefusal as error:
        state = "PRIMARY_ABSENT" if error.args == ("primary_snapshot_missing",) else "CONTENT_REFUSED"
        return state, None, None
    except ValueError:
        return "CONTENT_REFUSED", None, None
    except sqlite3.Error as error:
        return "PRIMARY_QUERY_UNAVAILABLE", None, type(error).__name__
    del observed["entries_projection"]
    if baseline is None:
        return "PREIMAGE_OBSERVED_UNBOUND", observed, None
    if (observed["full_payload_identity"] != "sqlite:" + expected["full_payload_sha256"]
            or observed["canonical_entries_sha256"] != expected["canonical_entries_sha256"]):
        return "BODY_IDENTITY_MISMATCH", None, None
    observed["declared_revision"] = revision
    return "BASELINE_BODY_OBSERVED_UNBOUND", observed, None
