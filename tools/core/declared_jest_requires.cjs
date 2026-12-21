'use strict'

// Only a literal module assigned directly by a Jest setup hook to a suite's
// uninitialised let slot. No module evaluation, inferred aliases or call graph.
function beforeEachRequires(ts, ast) {
  const candidates = []
  function inspectSuite(block, ancestors) {
    for (const statement of block.statements) {
      if (!ts.isExpressionStatement(statement) || !ts.isCallExpression(statement.expression)) continue
      const call = statement.expression
      if (call.questionDotToken || !ts.isIdentifier(call.expression)) continue
      const name = call.expression.text
      const callback = call.arguments[call.arguments.length - 1]
      if (!callback || !(ts.isArrowFunction(callback) || ts.isFunctionExpression(callback)) ||
          callback.parameters.length || !ts.isBlock(callback.body)) continue
      if (name === 'describe' && call.arguments.length === 2 && ts.isStringLiteral(call.arguments[0])) {
        inspectSuite(callback.body, [...ancestors, callback.body])
      }
      if (name !== 'beforeEach' || call.arguments.length !== 1) continue
      for (const stmt of callback.body.statements) {
        if (!ts.isExpressionStatement(stmt) || !ts.isBinaryExpression(stmt.expression)) continue
        const { left, operatorToken, right } = stmt.expression
        if (operatorToken.kind !== ts.SyntaxKind.EqualsToken || !ts.isIdentifier(left) ||
            !ts.isCallExpression(right) || right.questionDotToken || !ts.isIdentifier(right.expression) ||
            right.expression.text !== 'require' || right.arguments.length !== 1) continue
        const specifier = right.arguments[0]
        if (ts.isStringLiteral(specifier) && /^\.\.?\//.test(specifier.text)) {
          candidates.push({ binding: left.text, specifier, ancestors })
        }
      }
    }
  }
  inspectSuite(ast, [ast])
  if (!candidates.length) return []

  // Use the AST already captured for imports. Conservatively decline a name with
  // competing declarations/writes anywhere in this file, even in sibling scopes.
  const names = new Set(['beforeEach', 'describe', 'require', ...candidates.map(item => item.binding)])
  const declarations = new Map()
  const writes = new Map()
  function visit(node) {
    if (node.name && ts.isIdentifier(node.name) && names.has(node.name.text) &&
        (ts.isVariableDeclaration(node) || ts.isBindingElement(node) || ts.isParameter(node) ||
         ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isClassLike(node) ||
         ts.isImportClause(node) || ts.isImportSpecifier(node) || ts.isNamespaceImport(node))) {
      const name = node.name.text
      declarations.set(name, declarations.has(name) ? null : node)
    }
    if (ts.isIdentifier(node) && names.has(node.text) && ts.isAssignmentTarget(node)) {
      writes.set(node.text, (writes.get(node.text) || 0) + 1)
    }
    ts.forEachChild(node, visit)
  }
  visit(ast)
  if (['beforeEach', 'describe', 'require'].some(name => declarations.has(name) || writes.has(name))) return []

  return candidates.filter(({ binding, ancestors }) => {
    const decl = declarations.get(binding)
    if (!decl || !ts.isVariableDeclaration(decl) || decl.initializer || writes.get(binding) !== 1) return false
    const list = decl.parent
    return ts.isVariableDeclarationList(list) && (list.flags & ts.NodeFlags.Let) !== 0 &&
      ts.isVariableStatement(list.parent) && ancestors.includes(list.parent.parent)
  }).map(item => item.specifier)
}

module.exports = { beforeEachRequires }
