"""Project source navigation onto existing UNKNOWN rows from the same Atlas project."""
from collections import Counter, defaultdict

from tools.core.atlas_ast_contract import AST_CONTRACT_VERSION, loc_measurement_record_valid


def _observed_script(meta):
    parser = meta.get("parser_evidence") or {}
    return (meta.get("language") in ("javascript", "typescript")
            and isinstance(parser, dict) and parser.get("reported_by_adapter") is True
            and parser.get("status") == "observed" and parser.get("parser_diagnostic_count") == 0
            and parser.get("parser_kind") == "typescript_compiler_api"
            and meta.get("ast_contract_version") == AST_CONTRACT_VERSION)


def _declarations(meta):
    by_name = defaultdict(list)
    for symbol in meta.get("symbols") or []:
        if isinstance(symbol, dict) and isinstance(symbol.get("name"), str):
            by_name[symbol["name"]].append(symbol)
    result = {}
    for name, matches in by_name.items():
        if len(matches) != 1 or matches[0].get("exported") is not True:
            continue
        symbol = matches[0]
        record = symbol.get("loc_measurement_evidence")
        if (loc_measurement_record_valid(record, symbol, offset_unit="utf8_bytes")
                and record["source_hash"] == meta.get("hash")):
            span = record["spans"]["declaration"]
            result[name] = {"line": span["line"], "end_line": span["end_line"],
                            "source_sha256": record["source_hash"]}
    return result


def project_unresolved_export_reviews(rows, files):
    """Use retained static named imports; never change reachability or the cached rows."""
    targets = {row["file"] for row in rows if row.get("status") == "UNKNOWN"
               and row.get("mutation_proposed") is False and row.get("language") in ("javascript", "typescript")
               and isinstance(files.get(row.get("file")), dict)}
    if not targets:
        return rows
    declarations = {path: _declarations(files[path]) if _observed_script(files[path]) else {} for path in targets}
    counts = defaultdict(Counter)
    examples = defaultdict(list)
    first_match = {}
    scanned = 0
    for importer, meta in sorted(files.items()):
        if not isinstance(meta, dict) or not _observed_script(meta) or not isinstance(meta.get("import_records"), list):
            continue
        scanned += 1
        dependencies = {path for path in meta.get("internal_deps") or [] if isinstance(path, str)}
        if not targets.intersection(dependencies):
            continue
        resolved = defaultdict(set)
        for record in meta["import_records"]:
            if not isinstance(record, dict) or record.get("kind") != "named" or record.get("scope") != "top_level":
                continue
            target, name = record.get("source"), record.get("name")
            if (isinstance(target, str)
                    and isinstance(name, str) and name and isinstance(record.get("raw_source"), str)
                    and record["raw_source"].startswith(("./", "../"))):
                resolved[record["raw_source"], name].add(target)
        pairs = {(path, name) for (_, name), paths in resolved.items() if len(paths) == 1
                 for path in paths if path in targets and path in dependencies}
        for target, name in sorted(pairs):
            counts[target][name] += 1
            pair = (importer, name)
            first_match.setdefault((target, name), pair)
            if len(examples[target]) < 3:
                examples[target].append(pair)

    totals = {path: sum(counts[path].values()) for path in targets}
    projected = []
    for row in rows:
        path, name = row["file"], row["symbol"]
        if path not in targets or row.get("status") != "UNKNOWN" or row.get("mutation_proposed") is not False:
            projected.append(row)
            continue
        sample = examples[path][:]
        match = first_match.get((path, name))
        if match and match not in sample:
            sample[-1:] = [match]
        context = {
            "declaration": declarations[path].get(name),
            "observed_import_scope": "indexed_project_relative_top_level_named_imports",
            "indexed_files_with_import_records": scanned,
            "matching_importer_count": counts[path][name],
            "file_import_pair_count": totals[path],
            "examples": [{"file": caller, "imported_name": imported,
                          "relation": "same_export_name" if imported == name else "other_name_in_same_file"}
                         for caller, imported in sample],
            "omitted_import_pairs": totals[path] - len(sample),
        }
        projected.append({**row, "review_context": context})
    return projected
