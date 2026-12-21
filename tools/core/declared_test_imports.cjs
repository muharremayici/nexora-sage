// Capture bounded source evidence. No module from the analyzed repository is loaded.
'use strict'
const fs = require('node:fs')
const path = require('node:path')
const { createHash } = require('node:crypto')
const { captureReexports } = require('./declared_test_reexports.cjs')
const { beforeEachRequires } = require('./declared_jest_requires.cjs')
const { boundTypeUses } = require('./declared_jest_type_uses.cjs')
const { jestTypescriptProfile, hasNestedConfig } = require('./declared_jest_typescript_profile.cjs')
const ts = require('../engines/node_modules/typescript')
const input = JSON.parse(fs.readFileSync(0, 'utf8'))
const root = fs.realpathSync(input.root)
const version = 1
const deny = reason => { throw new Error(reason) }
const safe = value => typeof value === 'string' && /^(?:[\w@.-]+\/)*[\w@.-]+$/.test(value)
  && !value.split('/').some(part => part === '.' || part === '..')
const hash = data => createHash('sha256').update(data).digest('hex')
let bytes = 0

function disk(relative) {
  if (!safe(relative)) deny('unsafe_path')
  const absolute = path.join(root, relative)
  if (path.relative(root, fs.realpathSync(absolute)) !== path.normalize(relative)) deny('linked_path')
  return absolute
}
function read(relative) {
  const absolute = disk(relative)
  const stat = fs.statSync(absolute)
  if (!stat.isFile() || stat.size > 512 * 1024) deny('file_budget')
  // Bounded read even if the file grows after stat.
  const fd = fs.openSync(absolute, 'r')
  const buffer = Buffer.alloc(stat.size + 1)
  let n = 0
  try {
    while (n < buffer.length) {
      const count = fs.readSync(fd, buffer, n, buffer.length - n, null)
      if (!count) break
      n += count
    }
  } finally { fs.closeSync(fd) }
  bytes += n
  if (n !== stat.size || bytes > 4 * 1024 * 1024) deny('byte_budget_or_changed_input')
  const data = buffer.subarray(0, n)
  return { text: new TextDecoder('utf-8', { fatal: true }).decode(data), sha256: hash(data) }
}
function property(object, key) {
  if (!ts.isObjectLiteralExpression(object)) deny('dynamic_vitest_config')
  if (object.properties.some(p => ts.isSpreadAssignment(p) || (p.name && ts.isComputedPropertyName(p.name)))) deny('dynamic_vitest_config')
  const matches = object.properties.filter(p => p.name && p.name.text === key)
  if (matches.length !== 1 || !ts.isPropertyAssignment(matches[0])) deny('ambiguous_vitest_config')
  return matches[0].initializer
}
function declaredDir(file, text) {
  const ast = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
  const defaults = ast.statements.filter(s => ts.isExportAssignment(s) && !s.isExportEquals)
  if (ast.parseDiagnostics.length || defaults.length !== 1) deny('unsupported_vitest_config')
  const call = defaults[0].expression
  const imports = ast.statements.filter(s => ts.isImportDeclaration(s) && s.moduleSpecifier.text === 'vitest/config')
  if (!ts.isCallExpression(call) || !ts.isIdentifier(call.expression) || call.arguments.length !== 1
      || !imports.some(s => !s.importClause?.isTypeOnly && s.importClause?.namedBindings?.elements?.some(
        e => !e.isTypeOnly && (e.propertyName || e.name).text === 'defineConfig' && e.name.text === call.expression.text))) deny('unsupported_vitest_config')
  const options = call.arguments[0]
  const test = property(options, 'test')
  const dir = property(test, 'dir')
  if ([options, test].some(o => o.properties.some(p => ['root', 'projects', 'workspace'].includes(p.name?.text)))) deny('unsupported_vitest_scope')
  if (!ts.isStringLiteral(dir)) deny('dynamic_test_root')
  const relative = dir.text.replace(/^\.\//, '')
  if (!safe(relative)) deny('unsafe_test_root')
  return relative
}
function aliasTarget(spec, paths) {
  const matches = []
  for (const [pattern, targets] of Object.entries(paths)) {
    const parts = pattern.split('*')
    const exact = parts.length === 1 && spec === pattern
    const wildcard = parts.length === 2 && spec.length > parts[0].length + parts[1].length
      && spec.startsWith(parts[0]) && spec.endsWith(parts[1])
    if (!exact && !wildcard) continue
    if (!Array.isArray(targets) || targets.length !== 1 || typeof targets[0] !== 'string') return null
    const middle = wildcard ? spec.slice(parts[0].length, spec.length - parts[1].length) : ''
    const target = targets[0]
    if (target.split('*').length !== parts.length || (wildcard && !safe(middle))) return null
    const relative = target.replace('*', () => middle).replace(/^\.\//, '')
    if (!safe(relative)) return null
    matches.push(relative)
  }
  if (!matches.length) return undefined
  return matches.length === 1 ? matches[0] : null
}
function vitestProfile() {
  const vitest = read(input.config)
  const testRoot = declaredDir(input.config, vitest.text)
  const compiler = read('tsconfig.json')
  const parsed = ts.parseConfigFileTextToJson('tsconfig.json', compiler.text)
  const config = parsed.config
  const opts = config?.compilerOptions
  if (parsed.error || !opts?.paths || Array.isArray(opts.paths) || typeof opts.paths !== 'object'
      || config.extends || config.references || ![undefined, '.', './'].includes(opts.baseUrl)
      || !Array.isArray(config.include) || !config.include.includes(testRoot + '/**/*')) deny('unsupported_alias_config')
  // Only disjoint, literal excludes are understood by this bounded collector.
  // A pattern affecting the tests needs the full project resolver.
  const excludes = config.exclude ?? []
  if (!Array.isArray(excludes) || excludes.some(item => {
    if (typeof item !== 'string') return true
    const dir = item.replace(/^\.\//, '').replace(/\/$/, '')
    return !safe(dir) || dir === testRoot || dir.startsWith(testRoot + '/') || testRoot.startsWith(dir + '/')
  })) deny('unsupported_exclusion_scope')
  return { testRoot, paths: opts.paths, declarations: { [input.config]: vitest.sha256, 'tsconfig.json': compiler.sha256 } }
}
function jestProfile() {
  const config = input.jest
  if (config?.preset === 'ts-jest/presets/default-esm')
    return jestTypescriptProfile(config, input.compiler, input.package_sha256, safe, deny)
  const allowed = ['roots', 'testRegex', 'setupFiles', 'setupFilesAfterEnv']
  if (!config || typeof config !== 'object' || Array.isArray(config) || Object.keys(config).some(k => !allowed.includes(k))
      || !['-test\\.js', '-test\\.js$'].includes(config.testRegex)) deny('unsupported_jest_config')
  if (!Array.isArray(config.roots) || config.roots.length !== 1 || typeof config.roots[0] !== 'string'
      || !config.roots[0].startsWith('<rootDir>/')) deny('unsupported_jest_root')
  const testRoot = config.roots[0].slice('<rootDir>/'.length)
  if (!safe(testRoot) || testRoot.split('/').includes('node_modules')) deny('unsafe_test_root')
  return { testRoot, declarations: { 'package.json': input.package_sha256 } }
}
function capture() {
  const jest = input.config === 'package.json'
  const { testRoot, paths, declarations, profile, matches, ignored } = jest ? jestProfile() : vitestProfile()
  const relativeJest = jest && !profile
  const existing = new Map()
  function exists(file) {
    if (!safe(file)) deny('unsafe_path')
    if (!existing.has(file))
      existing.set(file, !!fs.lstatSync(path.join(root, file), { throwIfNoEntry: false }))
    return existing.get(file)
  }
  function visible(file) {
    return safe(file) && !ignored(path.join(root, file)) && !hasNestedConfig(file, exists)
  }
  function resolveLeaf(file) {
    if (!safe(file)) return null
    if (path.posix.extname(file)) return visible(file) ? file : null
    const found = input.resolution_suffixes.map(suffix => file + suffix).filter(exists)
    return found.length === 1 && /\.tsx?$/.test(found[0]) && visible(found[0]) ? found[0] : null
  }
  if (profile && exists('jsconfig.json')) deny('ambiguous_alias_config')
  if (input.project !== '.' && (testRoot === input.project || testRoot.startsWith(input.project + '/')
      || input.project.startsWith(testRoot + '/'))) deny('overlapping_project')
  // In root-level MAIN the test tree can itself be indexed. Its files are test
  // witnesses, not production module targets for this supplemental inventory.
  const sources = Object.fromEntries(Object.entries(input.sources).filter(([file]) => !file.startsWith(testRoot + '/')))
  const rows = []
  const typeUses = []
  let partialTypes = false
  function typeEntry(spec) {
    if (!safe(spec)) return null
    const source = aliasTarget(spec, paths)
    if (source === undefined) return null
    if (typeof source === 'string' && Object.hasOwn(sources, source) && visible(source)) return source
    partialTypes = true
    return null
  }
  let entries = 0, files = 0, unresolved = 0
  function walk(dir) {
    const handle = fs.opendirSync(disk(dir))
    try {
      for (let ent; (ent = handle.readSync());) {
        if (++entries > 512) deny('entry_budget')
        const relative = dir + '/' + ent.name
        if (ent.isSymbolicLink()) deny('linked_path')
        if (!relativeJest && /^(tsconfig|jsconfig)\.json$/i.test(ent.name)) deny('nested_alias_scope')
        if (jest && ent.name === 'node_modules') continue
        if (profile && ignored(path.join(root, relative))) continue
        if (ent.isDirectory()) { walk(relative); continue }
        if (!ent.isFile()) continue
        if (profile) {
          if (!matches(relative)) continue
        } else if (jest) {
          if (!ent.name.endsWith('-test.js')) {
            if (input.jest.testRegex === '-test\\.js' && relative.includes('-test.js')) deny('unsupported_jest_filename')
            continue
          }
        } else if (!/\.(?:test|spec)\.[cm]?[jt]sx?$/.test(ent.name)) continue
        if (++files > 128) deny('test_budget')
        const data = read(relative)
        const ast = ts.createSourceFile(relative, data.text, ts.ScriptTarget.Latest, true)
        if (ast.parseDiagnostics.length) deny('unparseable_test')
        if (profile && /\.tsx?$/.test(relative) && typeUses.length < 512) {
          let uses = []
          try { uses = boundTypeUses(ts, ast, typeEntry) }
          catch { partialTypes = true } // A suite-local binding failure leaves the value inventory usable.
          for (const use of uses) {
            if (typeUses.length >= 512) { partialTypes = true; break }
            if (![use.name,use.local].every(n => /^[A-Za-z_$][\w$]{0,127}$/.test(n))) { partialTypes = true; continue }
            typeUses.push({ ...use, test: relative, test_sha256: data.sha256, source_sha256: sources[use.source] })
          }
        } else if (profile && typeUses.length >= 512) partialTypes = true
        function appendImport(specifier, fields) {
          if (rows.length >= 512) deny('import_budget')
          const pos = ast.getLineAndCharacterOfPosition(specifier.getStart(ast))
          rows.push({ test: relative, test_sha256: data.sha256, module: specifier.text,
            line: pos.line + 1, column: pos.character + 1, ...fields })
        }
        for (const statement of ast.statements) {
          if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue
          const clause = statement.importClause
          if (!clause || clause.isTypeOnly) continue
          const named = clause.namedBindings && ts.isNamedImports(clause.namedBindings)
            ? clause.namedBindings.elements.filter(e => !e.isTypeOnly) : []
          if (!named.length && !(relativeJest && clause.name)) continue
          const spec = statement.moduleSpecifier.text
          let source
          if (relativeJest) {
            if (!spec.startsWith('./') && !spec.startsWith('../')) continue
          } else {
            if (!safe(spec)) continue
            source = aliasTarget(spec, paths)
            if (source === undefined) continue
            if (typeof source !== 'string' || !Object.hasOwn(sources, source)) { unresolved++; continue }
            if (profile && !visible(source)) { unresolved++; continue }
            disk(source)
          }
          const names = named.map(e => (e.propertyName || e.name).text)
          const row = { source }
          if (!relativeJest && names.length <= 64 && names.every(n => /^[a-zA-Z_$][\w$]{0,127}$/.test(n))) row.names = [...new Set(names)]
          if (profile && !row.names) { unresolved++; continue }
          appendImport(statement.moduleSpecifier, row)
        }
        if (relativeJest) {
          for (const specifier of beforeEachRequires(ts, ast)) {
            appendImport(specifier, { import_form: 'jest_before_each_require' })
          }
        }
      }
    } finally { handle.closeSync() }
  }
  // A nearer tsconfig between the declared root and repository root shadows the mapping.
  for (let parent = path.posix.dirname(testRoot); parent !== '.'; parent = path.posix.dirname(parent))
    if (!jest && fs.existsSync(path.join(disk(parent), 'tsconfig.json'))) deny('nested_alias_scope')
  walk(testRoot)
  rows.sort((a,b) => (a.test < b.test ? -1 : a.test > b.test ? 1 : a.line-b.line || a.column-b.column))
  const inventory = { version, status: 'captured', test_root: testRoot, test_files: files, unresolved_imports: unresolved,
    declarations, imports: rows }
  if (profile) inventory.profile = profile
  if (!relativeJest) {
    const modules = new Map()
    inventory.reexports = captureReexports(ts, rows, sources, read, profile ? resolveLeaf : undefined, modules)
    if (profile) {
      typeUses.sort((a,b) => a.test < b.test ? -1 : a.test > b.test ? 1 : a.import_line-b.import_line || a.use_line-b.use_line)
      inventory.type_uses = typeUses
      inventory.type_reexports = captureReexports(ts, typeUses, sources, read, resolveLeaf, modules, true)
      if (partialTypes) inventory.type_reexports.status = 'partial'
    }
  }
  return inventory
}
try { process.stdout.write(JSON.stringify(capture())) }
catch (err) {
  const reason = /^[a-z_]+$/.test(err.message) ? err.message : 'unreadable_input'
  process.stdout.write(JSON.stringify({ version, status: 'unavailable', reason }))
}
