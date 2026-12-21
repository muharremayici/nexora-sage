// Follow static ESM re-exports inside the supplied archive. Never load its modules.
"use strict";
const ts = require("typescript");
const path = require("node:path").posix;
const { createHash } = require("node:crypto");

function check(condition, reason) {
    if (!condition) throw new Error(reason);
}

function names(binding) {
    return ts.isIdentifier(binding) ? [binding.text] :
        (binding.elements || []).flatMap(el => el.name ? names(el.name) : []);
}

function parse(file, text, kind) {
    const ast = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    check(!ast.parseDiagnostics.length, "invalid_module_syntax");
    return ast;
}

function indexModule(ast) {
    const explicit = new Map(), imports = new Map(), declarations = new Map(), stars = [];
    function add(map, name, value) {
        map.set(name, map.has(name) ? { unsupported: true } : value);
    }
    for (const s of ast.statements) {
        const spec = s.moduleSpecifier?.text;
        if (ts.isImportDeclaration(s)) {
            const clause = s.importClause;
            if (clause?.name) add(imports, clause.name.text, { spec, name: "default", node: s });
            const bindings = clause?.namedBindings;
            for (const e of bindings?.elements || [])
                add(imports, e.name.text, { spec, name: (e.propertyName || e.name).text, node: e });
        } else if (ts.isExportDeclaration(s)) {
            if (!s.exportClause) stars.push({ spec, node: s });
            else if (ts.isNamedExports(s.exportClause)) {
                for (const e of s.exportClause.elements)
                    add(explicit, e.name.text, { spec, name: (e.propertyName || e.name).text, node: e });
            } else add(explicit, s.exportClause.name.text, { unsupported: true });
        } else if (ts.isExportAssignment(s)) {
            const id = s.expression;
            add(explicit, "default", ts.isIdentifier(id) && !s.isExportEquals ?
                { name: id.text, node: id, anchor: true } : { unsupported: true });
        } else {
            const exported = s.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword);
            const isDefault = s.modifiers?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword);
            const bindings = ts.isVariableStatement(s) ? s.declarationList.declarations.map(d => d.name) :
                s.name ? [s.name] : [];
            for (const binding of bindings) for (const name of names(binding)) {
                add(declarations, name, { node: binding });
                if (exported) add(explicit, isDefault ? "default" : name, { unsupported: true });
            }
        }
    }
    return { ast, explicit, imports, declarations, stars };
}

function analyze(input) {
    const { files, sources, entry, version } = input;
    const modules = new Map();
    const has = key => Object.hasOwn(files, key);
    function moduleAt(file) {
        if (!modules.has(file)) {
            check(has(file), "missing_module");
            modules.set(file, indexModule(parse(file, files[file], ts.ScriptKind.JS)));
        }
        return modules.get(file);
    }
    function relative(file, spec) {
        check(typeof spec === "string" && /^\.{1,2}\//.test(spec) && !/[\\:#?%]/.test(spec), "nonlocal_reexport");
        const stem = path.join(path.dirname(file), spec);
        check(!stem.startsWith("../"), "outside_package");
        const index = path.join(stem, "index.js");
        const candidates = spec.endsWith("/") ? [index] :
            stem.endsWith(".js") ? [stem] : [stem, stem + ".js", index];
        const present = candidates.filter(has);
        check(present.length === 1 && present[0].endsWith(".js"), "missing_or_ambiguous_module: " + stem);
        return present[0];
    }
    function resolve(file, name, visiting, budget) {
        const key = JSON.stringify([file, name]);
        if (visiting.has(key)) return null;
        check(++budget.visits <= 6000 && visiting.size < 100, "export_graph_limit");
        const seen = new Set(visiting).add(key);
        const m = moduleAt(file);
        const line = node => m.ast.getLineAndCharacterOfPosition(node.getStart(m.ast)).line + 1;
        function through(ref) {
            const next = resolve(relative(file, ref.spec), ref.name, seen, budget);
            if (!next) return null;
            return { ...next, route: [{ file, line: line(ref.node) }, ...next.route] };
        }
        const ref = m.explicit.get(name);
        if (ref) {
            check(!ref.unsupported, "unsupported_export_form");
            if (ref.spec !== undefined) {
                const target = through(ref);
                check(target, "unresolved_explicit_export");
                return target;
            }
            if (m.imports.has(ref.name)) {
                const imp = m.imports.get(ref.name);
                check(!imp.unsupported, "ambiguous_import");
                const target = through(imp);
                check(target, "unresolved_import");
                return { ...target, route: [{ file, line: line(ref.node) }, ...target.route] };
            }
            check(ref.anchor && m.declarations.has(ref.name) && !m.declarations.get(ref.name).unsupported,
                "unsupported_local_export");
            const coord = m.ast.getLineAndCharacterOfPosition(ref.node.getStart(m.ast));
            return { file, name: ref.name, coord, route: [{ file, line: coord.line + 1 }] };
        }
        if (name === "default") return null;
        let found = null;
        for (const star of m.stars) {
            const target = through({ ...star, name });
            if (!target) continue;
            check(!found || (found.file === target.file && found.name === target.name), "ambiguous_star_export");
            found ??= target;
        }
        return found;
    }
    function mapped(target, request) {
        check(target.name === request.name, "different_controller");
        const url = files[target.file].trimEnd().split(/\r?\n/).pop()?.match(/^\/\/# sourceMappingURL=([\w.-]+\.map)$/);
        check(url, "missing_local_source_map");
        const mapFile = path.join(path.dirname(target.file), url[1]);
        check(has(mapFile), "missing_local_source_map");
        const sm = JSON.parse(files[mapFile]);
        check(sm.version === 3 && sm.file === path.basename(target.file) && !sm.sourceRoot &&
            sm.sources?.length === 1 && typeof sm.sources[0] === "string" &&
            !/[\\:%?#]/.test(sm.sources[0]) && !path.isAbsolute(sm.sources[0]) &&
            path.join(path.dirname(mapFile), sm.sources[0]) === request.file, "different_mapped_source");
        check(Object.hasOwn(sources, request.file), "indexed_source_hash_mismatch");
        const source = sources[request.file];
        check(sm.sourcesContent == null || (sm.sourcesContent.length === 1 && sm.sourcesContent[0] === source),
            "different_map_content");
        const ast = parse(request.file, source, request.file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
        const original = indexModule(ast);
        const ref = original.explicit.get("default");
        check(ref?.anchor && ref.name === request.name && original.declarations.has(ref.name) &&
            !original.declarations.get(ref.name).unsupported && !original.imports.has(ref.name), "different_source_export");
        const coord = ast.getLineAndCharacterOfPosition(ref.node.getStart(ast));
        const decoder = ts.decodeMappings(sm.mappings);
        let anchors = 0;
        for (const row of decoder) {
            if (row.generatedLine === target.coord.line && row.generatedCharacter === target.coord.character) {
                check(row.sourceIndex === 0 && row.sourceLine === coord.line && row.sourceCharacter === coord.character,
                    "different_map_anchor");
                anchors++;
            }
        }
        check(!decoder.error && anchors === 1, "missing_or_invalid_map_anchor");
        return { route: target.route, map: mapFile, map_sha256: createHash("sha256").update(files[mapFile]).digest("hex"),
            source_export_line: coord.line + 1 };
    }
    return input.requests.map(request => {
        try {
            check(request.witnesses.every(file => Object.hasOwn(sources, file)), "indexed_source_hash_mismatch");
            check(request.ranges.length > 0 && request.ranges.every(text => typeof text === "string" &&
                text.trim() && ts.VersionRange.tryParse(text)?.test(version)), "missing_or_incompatible_dependency");
            const target = resolve(entry, request.name, new Set(), { visits: 0 });
            check(target, "export_not_found");
            return { status: "verified", ...mapped(target, request) };
        } catch (error) {
            return { status: "unverified", reason: error.message };
        }
    });
}

const input = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(analyze(input)));
