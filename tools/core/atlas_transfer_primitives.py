"""Atlas transfer primitives; policy is supplied by its existing admission owner."""
from __future__ import annotations
import hashlib
import io
import json
import re
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

def payload_sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()

def _q(name):
    return '"' + name.replace('"', '""') + '"'

def read_small_state(store, name, conn=None):
    """No schema creation, initialization, fallback or JSON shadow read."""
    if conn is None:
        with store.db_manager.get_read_only_connection() as source:
            return read_small_state(store, name, source)
    row = conn.execute("SELECT * FROM state_payloads WHERE name=?", (name,)).fetchone()
    if row is None:
        return None
    if row["storage_mode"] != "inline_json" or int(row["payload_bytes"]) > store.state_payload_inline_limit_bytes:
        raise ValueError("atlas_carry_metadata_storage_unsupported")
    data = row["payload"].encode("utf8")
    if len(data) != row["payload_bytes"] or hashlib.sha256(data).hexdigest() != row["payload_sha"]:
        raise ValueError("atlas_carry_metadata_integrity")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("atlas_carry_metadata_type")
    return value

def _table_shape(conn, table):
    cols = list(conn.execute("PRAGMA table_info(" + _q(table) + ")"))
    if not cols:
        raise ValueError("atlas_carry_table_missing")
    names = [r["name"] for r in cols]
    order = [r["name"] for r in sorted(cols, key=lambda x: x["pk"]) if r["pk"]] or names
    return names, order, [tuple(r) for r in cols]

def _rows(conn, table):
    names, order, _ = _table_shape(conn, table)
    return conn.execute("SELECT * FROM " + _q(table) + " ORDER BY " + ",".join(_q(x) for x in order))

def _manifest(store, conn, p):
    states = {}
    for name in p["state_names"][:2]:
        row = conn.execute("SELECT * FROM state_payloads WHERE name=?", (name,)).fetchone()
        if row is None:
            raise ValueError("atlas_carry_state_missing")
        if row["storage_mode"] == "inline_json" and len(row["payload"].encode("utf8")) > store.state_payload_inline_limit_bytes:
            raise ValueError("atlas_carry_inline_budget")
        if row["storage_mode"] == "partitioned_json_v1":
            largest = conn.execute("SELECT MAX(payload_bytes) FROM state_payload_parts WHERE name=? AND generation_id=?",
                                   (name, row["generation_id"])).fetchone()[0]
            if largest is None or largest > store.state_payload_part_size_bytes:
                raise ValueError("atlas_carry_part_budget")
        digest, size = hashlib.sha256(), 0
        with store._state_payload_stream(conn, row) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk); size += len(chunk)
        if digest.hexdigest() != row["payload_sha"] or size != row["payload_bytes"]:
            raise ValueError("atlas_carry_payload_integrity")
        states[name] = {k: row[k] for k in ("payload_sha", "payload_bytes", "storage_mode", "generation_id", "part_count", "source_mtime")}
    tables = {}
    for table in p["tables"]:
        _, _, shape = _table_shape(conn, table)
        digest, count = hashlib.sha256(), 0
        cursor = _rows(conn, table)
        try:
            for row in cursor:
                digest.update(json.dumps(tuple(row), ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf8"))
                digest.update(b"\n"); count += 1
        finally:
            cursor.close()
        if list(conn.execute("PRAGMA foreign_key_check(" + _q(table) + ")")):
            raise ValueError("atlas_carry_foreign_keys")
        tables[table] = {"schema": shape, "rows": count, "sha256": digest.hexdigest()}
    if tables["files"]["rows"] != tables["source_snapshots"]["rows"]:
        raise ValueError("atlas_carry_snapshot_roster")
    if conn.execute("SELECT 1 FROM source_snapshots WHERE status <> 'ok' LIMIT 1").fetchone():
        raise ValueError("atlas_carry_snapshot_unavailable")
    projects = sorted(r[0] for r in conn.execute("SELECT project_key FROM projects"))
    return {"version": p["version"], "states": states, "tables": tables, "projects": projects}

@contextmanager
def verified_atlas_group(store, p):
    with store.db_manager.get_read_only_connection() as conn:
        conn.execute("BEGIN")
        view = _manifest(store, conn, p)
        yield conn, view

def atlas_group_manifest(store, p):
    with verified_atlas_group(store, p) as (_, view):
        return view

def import_atlas_group(destination, source, p, *, expected_manifest, expected_cache_sha, binding, recheck):
    """One source snapshot and one destination transaction; no live source reads."""
    if destination.db_manager.db_path.resolve() == source.db_manager.db_path.resolve():
        raise ValueError("atlas_carry_same_store")
    # The native transaction helper joins ambient owners; this operation must
    # own its commit/rollback, including an ambient owner with no SQL yet.
    if destination.db_manager.has_ambient_connection():
        raise ValueError("atlas_carry_destination_ambient_transaction")
    with verified_atlas_group(source, p) as (src, view):
        if payload_sha256(view) != expected_manifest:
            raise ValueError("atlas_carry_group_changed")
        cache = read_small_state(source, ".pipeline_cache", src)
        if cache is None or payload_sha256(cache) != expected_cache_sha:
            raise ValueError("atlas_carry_cache_changed")
        destination._ensure_schema()
        with destination.db_manager.transaction() as dst:
            if dst.in_transaction:
                raise ValueError("atlas_carry_destination_ambient_transaction")
            dst.execute("BEGIN IMMEDIATE")
            if any(dst.execute("SELECT 1 FROM " + _q(t) + " LIMIT 1").fetchone() for t in p["tables"]):
                raise ValueError("atlas_carry_destination_not_empty")
            if any(dst.execute("SELECT 1 FROM state_payloads WHERE name=?", (name,)).fetchone() for name in p["state_names"]):
                raise ValueError("atlas_carry_destination_state_exists")
            for table in p["tables"]:
                names, _, shape = _table_shape(dst, table)
                if shape != view["tables"][table]["schema"]:
                    raise ValueError("atlas_carry_schema_mismatch")
                query = "INSERT INTO " + _q(table) + " (" + ",".join(_q(c) for c in names) + ") VALUES (" + ",".join("?" for _ in names) + ")"
                cursor = _rows(src, table)
                try:
                    while True:
                        rows = cursor.fetchmany(128)
                        if not rows: break
                        dst.executemany(query, [tuple(r) for r in rows])
                finally:
                    cursor.close()
            for name in p["state_names"][:2]:
                row = src.execute("SELECT * FROM state_payloads WHERE name=?", (name,)).fetchone()
                names = row.keys()
                dst.execute("INSERT INTO state_payloads (" + ",".join(_q(c) for c in names) + ") VALUES (" + ",".join("?" for _ in names) + ")", tuple(row))
                if row["storage_mode"] == "partitioned_json_v1":
                    cursor = src.execute("SELECT * FROM state_payload_parts WHERE name=? AND generation_id=? ORDER BY part_index", (name, row["generation_id"]))
                    try:
                        for part in cursor:
                            dst.execute("INSERT INTO state_payload_parts (" + ",".join(_q(c) for c in part.keys()) + ") VALUES (" + ",".join("?" for _ in part) + ")", tuple(part))
                    finally: cursor.close()
            if payload_sha256(_manifest(destination, dst, p)) != expected_manifest:
                raise ValueError("atlas_carry_destination_integrity")
            if not recheck():
                raise ValueError("atlas_carry_context_changed")
            cache["carry_forward"] = {**binding, "status": "TRANSFERRED", "materialized_at": datetime.now(timezone.utc).isoformat(),
                                     "source_cache_sha256": expected_cache_sha, "group_manifest_sha256": expected_manifest}
            raw = json.dumps(cache, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf8")
            if len(raw) > destination.state_payload_inline_limit_bytes:
                raise ValueError("atlas_carry_cache_budget")
            source_cache_row = src.execute("SELECT source_mtime FROM state_payloads WHERE name='.pipeline_cache'").fetchone()
            destination._write_prepared_state_payload_on_connection(dst, ".pipeline_cache", io.BytesIO(raw),
                storage_mode="inline_json", generation_id="", payload_sha=hashlib.sha256(raw).hexdigest(),
                serialized_bytes_count=len(raw), part_size=destination.state_payload_part_size_bytes,
                source_mtime=source_cache_row["source_mtime"])
        return {"status": "TRANSFERRED", "projects": view["projects"], "files": view["tables"]["files"]["rows"],
                "reused_bytes": view["states"]["atlas"]["payload_bytes"]}
