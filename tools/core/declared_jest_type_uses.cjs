// Match explicit named type imports to the first unqualified type reference in this suite.
'use strict'

function boundTypeUses(ts, ast, resolveEntry) {
  const bindings = []
  for (const statement of ast.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue
    const clause = statement.importClause
    if (!clause?.namedBindings || !ts.isNamedImports(clause.namedBindings)) continue
    const elements = clause.namedBindings.elements.filter(e => clause.isTypeOnly || e.isTypeOnly)
    if (!elements.length) continue
    const module = statement.moduleSpecifier.text
    const source = resolveEntry(module)
    if (!source) continue
    for (const element of elements) bindings.push({ module, source, element })
  }
  if (!bindings.length) return []
  // Bind this same parsed file in memory. Module resolution, standard libraries and
  // target plugins are unnecessary for distinguishing a local import alias from shadowing.
  const host = {
    getSourceFile: name => name === ast.fileName ? ast : undefined,
    getDefaultLibFileName: () => '', getCurrentDirectory: () => '',
    getCanonicalFileName: name => name, useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n', fileExists: name => name === ast.fileName,
    readFile: () => undefined, writeFile: () => {},
  }
  const options = { noLib: true, noResolve: true, types: [], noEmit: true, jsx: ts.JsxEmit.Preserve }
  const checker = ts.createProgram([ast.fileName], options, host).getTypeChecker()
  const imports = new Map()
  for (const binding of bindings) {
    const symbol = checker.getSymbolAtLocation(binding.element.name)
    if (symbol?.declarations?.length === 1 && symbol.declarations[0] === binding.element)
      imports.set(symbol, binding)
  }
  const line = node => ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1
  const uses = []
  function visit(node) {
    if (!imports.size) return
    if (ts.isTypeReferenceNode(node) && ts.isIdentifier(node.typeName)) {
      const symbol = checker.getSymbolAtLocation(node.typeName)
      const binding = imports.get(symbol)
      if (binding) {
        const { element, module, source } = binding
        uses.push({ name: (element.propertyName || element.name).text, local: element.name.text,
          module, source, import_line: line(element.name), use_line: line(node.typeName) })
        imports.delete(symbol)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(ast)
  return uses
}
module.exports = { boundTypeUses }
