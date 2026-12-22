// One local ESM re-export hop. Keep negative star-branch evidence as well as the winning declaration.
'use strict'
const path = require('node:path').posix

function exportFacts(ts, file, name, typeOnly) {
  const locals = [], named = [], stars = []
  let blocked = false
  for (const node of file.statements) {
    if (ts.isExportDeclaration(node)) {
      const spec = node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier) ? node.moduleSpecifier.text : null
      if (!node.exportClause) {
        if (typeOnly || !node.isTypeOnly) stars.push({ node, spec, original: name })
      } else if (ts.isNamedExports(node.exportClause)) {
        for (const e of node.exportClause.elements) {
          if (e.name.text !== name) continue
          if (!spec || (!typeOnly && (node.isTypeOnly || e.isTypeOnly))) blocked = true
          else named.push({ node: e, spec, original: (e.propertyName || e.name).text })
        }
      } else if (node.exportClause.name.text === name) blocked = true
      continue
    }
    if (ts.isExportAssignment(node)) {
      if (node.isExportEquals) blocked = true
      continue
    }
    const modifiers = node.modifiers || []
    if (!modifiers.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
        || modifiers.some(m => m.kind === ts.SyntaxKind.DefaultKeyword)) continue
    const ambient = modifiers.some(m => m.kind === ts.SyntaxKind.DeclareKeyword)
    if (ts.isVariableStatement(node)) {
      for (const d of node.declarationList.declarations) {
        if (!ts.isIdentifier(d.name)) blocked = true
        else if (d.name.text === name) {
          if (typeOnly || ambient || !d.initializer) blocked = true
          else locals.push(d.name)
        }
      }
    } else if (node.name?.text === name) {
      if (typeOnly) {
        if (ts.isTypeAliasDeclaration(node) || ts.isInterfaceDeclaration(node)) locals.push(node.name)
        else blocked = true
      }
      else if (!ambient && (ts.isClassDeclaration(node) || (ts.isFunctionDeclaration(node) && node.body))) locals.push(node.name)
      else if (!ts.isFunctionDeclaration(node) || ambient) blocked = true
    }
  }
  return { locals, named, stars, blocked }
}

function captureReexports(ts, rows, sources, read, resolveLeaf, modules = new Map(), typeOnly = false) {
  const requests = new Map(), routes = []
  let incomplete = false
  for (const row of rows) {
    if (!requests.has(row.source)) requests.set(row.source, new Set())
    const names = requests.get(row.source)
    if (typeOnly) names.add(row.name)
    else if (row.names) for (const name of row.names) names.add(name)
    else incomplete = true
  }
  function load(relative) {
    if (modules.has(relative)) return modules.get(relative)
    let file = null
    if (modules.size < 64 && Object.hasOwn(sources, relative) && /\.(?:ts|tsx|mts)$/.test(relative)
        && !/\.d\.(?:ts|mts)$/.test(relative)) {
      try {
        const data = read(relative)
        if (data.sha256 === sources[relative]) {
          const ast = ts.createSourceFile(relative, data.text, ts.ScriptTarget.Latest, true)
          if (!ast.parseDiagnostics.length && ts.isExternalModule(ast)) file = ast
        }
      } catch { /* Optional route unavailable; direct test imports survive. */ }
    }
    modules.set(relative, file)
    return file
  }
  function location(file, node) {
    return file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1
  }
  let examined = 0
  for (const [entry, names] of requests) {
    const barrel = load(entry)
    if (!barrel) { incomplete = true; continue }
    if (!barrel.statements.some(node => ts.isExportDeclaration(node) && node.moduleSpecifier)) continue
    for (const name of names) {
      if (++examined > 512) return { status: 'partial', routes }
      if (name === 'default') continue
      const facts = exportFacts(ts, barrel, name, typeOnly)
      if (facts.blocked) { incomplete = true; continue }
      if (facts.locals.length) continue
      const edges = facts.named.length ? facts.named : facts.stars
      if (facts.named.length > 1 || edges.length > 15) { incomplete = true; continue }
      const witnesses = { [entry]: sources[entry] }
      const extensionless = new Set()
      const matches = []
      let unknown = false
      for (const edge of edges) {
        if (!edge.spec || !/^(?:\.\/|(?:\.\.\/)+)(?:[\w@-][\w@.-]*\/)*[\w@-][\w@.-]*$/.test(edge.spec) || edge.original === 'default') { unknown = true; break }
        const requested = path.join(path.dirname(entry), edge.spec)
        const source = resolveLeaf ? resolveLeaf(requested) : requested
        const leaf = !source || source === entry ? null : load(source)
        if (!leaf) { unknown = true; break }
        witnesses[source] = sources[source]
        if (source !== requested) extensionless.add(source)
        const binding = exportFacts(ts, leaf, edge.original, typeOnly)
        if (binding.blocked || binding.named.length || binding.locals.length > 1
            || (!binding.locals.length && binding.stars.length)) { unknown = true; break }
        if (binding.locals.length === 1) {
          matches.push({ entry, name, source, source_name: edge.original,
            export_line: location(barrel, edge.node), declaration_line: location(leaf, binding.locals[0]) })
        }
      }
      if (!unknown && matches.length === 1) {
        const route = { ...matches[0], witnesses }
        if (resolveLeaf) route.extensionless = [...extensionless].sort()
        routes.push(route)
      }
      else if (edges.length) incomplete = true
    }
  }
  return { status: incomplete ? 'partial' : 'captured', routes }
}
module.exports = { captureReexports }
