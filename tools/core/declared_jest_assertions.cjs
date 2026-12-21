// Parse the single verified buffer supplied by Test Impact. Never load the test.
'use strict'
const fs = require('node:fs')
const ts = require('../engines/node_modules/typescript')

const { text, title, runner, suite, case_query: query } = JSON.parse(fs.readFileSync(0, 'utf8'))
const titleLimit = 120
const hasQuery = query !== undefined
if (hasQuery && (!query || typeof query !== 'object' || Array.isArray(query) ||
    Object.keys(query).sort().join(',') !== 'maximum_query_codepoints,query,selector_kind' ||
    query.selector_kind !== 'literal_title_substring_v1' ||
    query.maximum_query_codepoints !== titleLimit || typeof query.query !== 'string' ||
    !query.query || [...query.query].length > query.maximum_query_codepoints ||
    query.query !== query.query.replace(/^ +| +$/g, '') ||
    /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(query.query) ||
    title || typeof suite !== 'string' || !suite ||
    !['jest', 'vitest'].includes(runner))) {
  process.stdout.write(JSON.stringify({ reason: 'invalid_case_query', records: [], omitted: 0 }))
  process.exit(0)
}
const selectedTitle = label => title ? title === label : hasQuery
  ? label.toLowerCase().includes(query.query.toLowerCase()) : true
const vitest = runner === 'vitest'
const ast = ts.createSourceFile(vitest ? suite : 'suite.jsx', text, ts.ScriptTarget.Latest, true)
const names = new Set(['describe', 'it', 'test', 'expect'])
const imported = new Set()
const shadowed = new Set()
const typeExpect = 'expectTypeOf'
const typeMatchers = new Set(['toMatchTypeOf', 'toEqualTypeOf'])
const runnerCallbacks = new Set([...names, typeExpect, 'suite', 'bench', 'beforeEach', 'beforeAll', 'afterEach', 'afterAll'])
const printable = value => !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)
const line = node => ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1
const records = []
const matchingCases = []
let caseCount = 0
let expectationCount = 0

// For Vitest, admit only unaliased value imports of the APIs we actually use.
function vitestImport(node) {
  if (!ts.isImportSpecifier(node) || node.propertyName || node.isTypeOnly) return false
  const clause = node.parent.parent
  return !clause.isTypeOnly && clause.parent.parent === ast && clause.parent.moduleSpecifier.text === 'vitest'
}

function collectBindings(node) {
  const name = node.name && ts.isIdentifier(node.name) ? node.name.text : undefined
  if (vitest && vitestImport(node)) {
    if (name === typeExpect && imported.has(name)) shadowed.add(name)
    imported.add(name)
  } else if ((names.has(name) || (vitest && name === typeExpect)) &&
      (ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node) ||
       ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isClassLike(node) ||
       ts.isImportClause(node) || ts.isImportSpecifier(node) || ts.isNamespaceImport(node) ||
       ts.isModuleDeclaration(node) || ts.isEnumDeclaration(node) || ts.isImportEqualsDeclaration(node))) {
    shadowed.add(name)
  }
  ts.forEachChild(node, collectBindings)
}

function observe(statement, path, caseLine, placement) {
  const matcher = statement.expression
  if (!ts.isCallExpression(matcher) || matcher.questionDotToken ||
      !ts.isPropertyAccessExpression(matcher.expression) || matcher.expression.questionDotToken) return
  let expectCall = matcher.expression.expression
  let negated = false
  if (ts.isPropertyAccessExpression(expectCall) && !expectCall.questionDotToken &&
      ts.isIdentifier(expectCall.name) && expectCall.name.text === 'not') {
    expectCall = expectCall.expression
    negated = true
  }
  if (!ts.isCallExpression(expectCall) || expectCall.questionDotToken ||
      !ts.isIdentifier(expectCall.expression)) return
  const name = expectCall.expression.text
  let typeExpectation
  let code = matcher.getText(ast)
  if (name === typeExpect) {
    const method = matcher.expression.name.text
    if (!hasTypeExpectation || !typeMatchers.has(method) || matcher.arguments.length !== 0 ||
        matcher.typeArguments?.length !== 1 ||
        expectCall.arguments.length + (expectCall.typeArguments?.length ?? 0) !== 1) return
    code = code.replace(/\r\n?/g, '\n')
    typeExpectation = { matcher: method, negated,
      end_line: ast.getLineAndCharacterOfPosition(matcher.getEnd() - 1).line + 1,
      location: placement === 'case_body' ? placement : 'inline_callback' }
  } else if (name !== 'expect' || (vitest && !imported.has(name)) || expectCall.arguments.length !== 1 ||
             placement === 'inline_callback') return
  if (code.length > 240 || !printable(typeExpectation ? code.replace(/\n/g, '') : code)) return
  expectationCount++
  if ((!vitest || title || hasQuery) && records.length < 12) {
    const record = { case_path: path, case_line: caseLine, assertion_line: line(matcher), code }
    if (typeExpectation) record.type_expectation = typeExpectation
    records.push(record)
  }
}

function isInlineTypeCallback(node, placement) {
  if (!(ts.isArrowFunction(node) || (ts.isFunctionExpression(node) && !node.name))) return false
  const parent = node.parent
  if (ts.isCallExpression(parent) && !parent.questionDotToken && ts.isIdentifier(parent.expression) &&
      !runnerCallbacks.has(parent.expression.text) && parent.arguments.includes(node)) return true
  // An inline callback can return an object whose properties include another callback.
  if (placement !== 'inline_callback' || !ts.isPropertyAssignment(parent) || parent.initializer !== node) return false
  let result = parent.parent
  if (!ts.isObjectLiteralExpression(result)) return false
  while (ts.isParenthesizedExpression(result.parent)) result = result.parent
  return ts.isReturnStatement(result.parent) || (ts.isArrowFunction(result.parent) && result.parent.body === result)
}

function inspectCase(node, path, caseLine, placement = 'case_body') {
  if (ts.isFunctionLike(node)) {
    if (ts.isJsxExpression(node.parent) && ts.isJsxAttribute(node.parent.parent)) {
      if (placement === 'case_body') placement = 'inline_jsx_callback'
    } else if (hasTypeExpectation && isInlineTypeCallback(node, placement)) {
      placement = 'inline_callback'
    } else return
  }
  if (ts.isClassLike(node)) return
  if (ts.isExpressionStatement(node)) observe(node, path, caseLine, placement)
  ts.forEachChild(node, child => inspectCase(child, path, caseLine, placement))
}

function inspectBlock(statements, ancestors) {
  for (const stmt of statements) {
    if (!ts.isExpressionStatement(stmt) || !ts.isCallExpression(stmt.expression)) continue
    const call = stmt.expression
    if (!ts.isIdentifier(call.expression) || call.questionDotToken || call.arguments.length !== 2) continue
    const name = call.expression.text
    if (!['describe', 'it', 'test'].includes(name) || (vitest && !imported.has(name))) continue
    const [label, callback] = call.arguments
    if (!ts.isStringLiteral(label) || !label.text || label.text.length > titleLimit || !printable(label.text) ||
        !(ts.isArrowFunction(callback) || ts.isFunctionExpression(callback)) || !ts.isBlock(callback.body)) continue
    const path = [...ancestors, label.text]
    if (path.length > 8) continue
    if (name === 'describe') inspectBlock(callback.body.statements, path)
    else if (selectedTitle(label.text)) {
      const caseLine = line(call)
      const before = expectationCount
      inspectCase(callback.body, path, caseLine)
      if (title || hasQuery || vitest) {
        caseCount++
        if (matchingCases.length < 8) matchingCases.push({
          case_path: path, case_line: caseLine, supported_expectations: expectationCount - before,
        })
      }
    }
  }
}

let reason
let caseLookup
let caseIndex
if (!ast.parseDiagnostics.length) collectBindings(ast)
const hasTypeExpectation = vitest && /\.tsx?$/i.test(suite) && imported.has(typeExpect) && !shadowed.has(typeExpect)
if (ast.parseDiagnostics.length) reason = 'unparseable_suite'
else if ([...names].some(name => shadowed.has(name))) reason = vitest ? 'unsupported_vitest_binding' : 'local_jest_name_binding'
else if (vitest && ((!imported.has('expect') && !hasTypeExpectation) || !(imported.has('it') || imported.has('test')))) {
  reason = 'unsupported_vitest_binding'
}
else {
  inspectBlock(ast.statements, [])
  reason = expectationCount ? 'literal_case_expectations' : 'no_supported_matching_expectation'
  if (title || hasQuery) caseLookup = {
    ...(hasQuery ? { selector_kind: query.selector_kind, query: query.query } : { title }), status: caseCount ? 'found' : 'not_found_in_supported_syntax',
    matches: matchingCases, omitted: caseCount - matchingCases.length,
  }
  else if (vitest) {
    reason = 'literal_case_index'
    caseIndex = { matches: matchingCases, omitted: caseCount - matchingCases.length }
  }
}
process.stdout.write(JSON.stringify({ reason, records, omitted: caseIndex ? 0 : expectationCount - records.length,
  case_lookup: caseLookup, case_index: caseIndex }))
