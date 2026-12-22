// Interpret a finite, declarative source profile without loading Jest or its presets.
'use strict'
const path = require('node:path').posix

function jestTypescriptProfile(config, compiler, packageHash, safe, deny) {
  const allowed = new Set(['rootDir', 'testRegex', 'preset', 'transform', 'testEnvironment',
    'moduleNameMapper', 'extensionsToTreatAsEsm', 'modulePathIgnorePatterns',
    'coverageDirectory', 'collectCoverage', 'coverageReporters', 'collectCoverageFrom'])
  const transform = config.transform
  const rule = transform?.['^.+\\.(t|j)sx?$']
  if (Object.keys(config).some(k => !allowed.has(k)) || config.rootDir !== '.'
      || config.testRegex !== 'test.(js|ts|tsx)$' || config.preset !== 'ts-jest/presets/default-esm'
      || ![undefined, 'jsdom', 'node'].includes(config.testEnvironment)
      || !Array.isArray(rule) || rule.length !== 2 || rule[0] !== 'ts-jest'
      || rule[1]?.useESM !== true || Object.keys(rule[1]).length !== 1 || Object.keys(transform).length !== 1
      || JSON.stringify(config.extensionsToTreatAsEsm) !== '[".ts",".tsx"]') deny('unsupported_jest_ts_config')
  const ignores = config.modulePathIgnorePatterns ?? []
  if (!Array.isArray(ignores) || ignores.some(x => typeof x !== 'string' || !/^[\w-]+$/.test(x))) deny('unsupported_jest_ignore')

  const cfg = compiler?.config
  const opts = cfg?.compilerOptions
  const allowedOptions = ['baseUrl','paths','moduleResolution','module','target','jsx','strict',
    'esModuleInterop','noUncheckedIndexedAccess','exactOptionalPropertyTypes']
  if (!opts || !['.', './'].includes(opts.baseUrl) || opts.moduleResolution !== 'node'
      || Object.keys(opts).some(k => !allowedOptions.includes(k))
      || Object.keys(cfg).some(k => !['compilerOptions','include','exclude'].includes(k))
      || !Array.isArray(cfg.include) || !cfg.include.every(x => typeof x === 'string' && /^[\w-]+\/\*\*\/\*$/.test(x)))
    deny('unsupported_alias_config')
  const roots = cfg.include.map(x => x.split('/')[0])
  const testRoots = roots.filter(x => x === 'tests' || x === 'test')
  if (testRoots.length !== 1) deny('unsupported_jest_root')
  const excludes = cfg.exclude ?? []
  if (!Array.isArray(excludes) || excludes.some(x => typeof x !== 'string' || !/^[\w-]+$/.test(x) || roots.includes(x)))
    deny('unsupported_exclusion_scope')
  const paths = opts.paths
  const mapper = config.moduleNameMapper
  if (!paths || !mapper || Array.isArray(paths) || Array.isArray(mapper)
      || typeof paths !== 'object' || typeof mapper !== 'object') deny('unsupported_alias_config')
  const keys = Object.keys(paths)
  const exact = keys.filter(k => /^(?:@[\w-]+\/)?[\w-]+$/.test(k))
  if (exact.length !== 1 || keys.some(k => k !== exact[0] && k !== exact[0] + '/*')
      || keys.length !== Object.keys(mapper).length) deny('ambiguous_alias_config')
  for (const key of keys) {
    const targets = paths[key]
    const star = key.endsWith('/*')
    if (!Array.isArray(targets) || targets.length !== 1 || typeof targets[0] !== 'string') deny('unsupported_alias_config')
    const relative = targets[0].replace(/^\.\//, '')
    if (!safe(relative.replace('*', 'leaf')) || relative.split('*').length !== (star ? 2 : 1)
        || !/\.tsx?$/.test(relative) || !roots.includes(relative.split('/')[0])
        || relative.startsWith(testRoots[0] + '/')) deny('unsupported_alias_target')
    const pattern = '^' + exact[0] + (star ? '/(.*)$' : '$')
    if (mapper[pattern] !== '<rootDir>/' + relative.replace('*', () => '$1')) deny('alias_mapping_disagrees')
  }
  return { testRoot: testRoots[0], paths, profile: 'jest_tsconfig_paths',
    matches(relative) {
      if (!/test.(js|ts|tsx)$/.test(relative)) return false
      // The declared dot is a wildcard. Never silently narrow it to an escaped dot.
      if (!/\.(?:tsx?|js)$/.test(relative)) deny('unsupported_jest_filename')
      return true
    },
    ignored: absolute => ignores.some(literal => absolute.includes(literal)),
    declarations: { 'package.json': packageHash, 'tsconfig.json': compiler.sha256 } }
}

function hasNestedConfig(file, exists) {
  for (let dir = path.dirname(file); dir !== '.'; dir = path.dirname(dir))
    if (exists(dir + '/tsconfig.json') || exists(dir + '/jsconfig.json')) return true
  return false
}
module.exports = { jestTypescriptProfile, hasNestedConfig }
