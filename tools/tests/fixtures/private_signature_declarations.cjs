'use strict'
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const {createRequire} = require('node:module')
const root = path.resolve(__dirname, '../../..')
const tsPath = require.resolve('typescript', {paths:[path.join(root,'tools/engines')]})
const sha = value => crypto.createHash('sha256').update(value).digest('hex')
const compilerSource = sha(fs.readFileSync(tsPath))
const ts = require(tsPath)
const {createExperiment, hashObject} = require('../../core/ts_input_image_experiment.cjs')
const mode = process.argv[2]
const variant = process.argv[3] || 'normal'
const prefix = '/__sage_ts_image__/project/'
const settings = JSON.parse(fs.readFileSync(path.join(root,'config/analysis_snapshot_lineage_contract.json'),'utf8')).artifacts.ts_diagnostics
const policy = settings.private_input_image_experiment
const navigationPolicy = settings.private_signature_declarations
const sources = {
    'types.ts': 'export interface Store {\n setState(value: {count: number}): void;\n setState(value: {count: number}, replace: boolean): void;\n getState(): {count: number};\n}\nexport declare const store: Store;\n',
    'test.ts': '\ufeff// 🧪 declaration lookup\r\nimport {store} from "./types";\r\nstore.getState();\r\ntype Argument = Parameters<typeof store.setState>[0];\r\n',
}
if (variant === 'any') sources['types.ts'] = 'export declare const store: any;\n'
if (variant === 'union') sources['types.ts'] = 'export declare const store: {getState(): number; setState(x:number):void} | {getState(): string; setState(x:string):void};\n'
const entries = Object.entries(sources).map(([file,text])=>({path:prefix+file,role:'source',raw:Buffer.from(text)}))
if (mode === 'capture') {
    const originalRead=fs.readFileSync, originalStat=fs.statSync, originalWrite=process.stdout.write
    let output=''
    fs.readFileSync=function(file, encoding) {
        const held=entries.find(row=>row.path===String(file))
        return held ? encoding==='utf8'?held.raw.toString('utf8'):Buffer.from(held.raw) : originalRead.apply(this,arguments)
    }
    fs.statSync=function(file) {
        const held=entries.find(row=>row.path===String(file))
        return held ? {mtimeMs:0,size:held.raw.length,isFile:()=>true} : originalStat.apply(this,arguments)
    }
    process.stdout.write=chunk=>{output+=String(chunk);return true}
    const parser=path.join(root,'tools/engines/ast_sequencer.cjs')
    process.argv=[process.execPath,parser,'--batch-json',...entries.map(row=>row.path)]
    try { createRequire(parser)(parser) }
    finally {fs.readFileSync=originalRead;fs.statSync=originalStat;process.stdout.write=originalWrite}
    process.stdout.write(JSON.stringify({sources,raw:JSON.parse(output),compiler_version:ts.version,
        compiler_source_sha256:compilerSource,policy_sha256:hashObject(policy)}))
} else {
    const binding=JSON.parse(fs.readFileSync(0,'utf8'))
    const config={files:Object.keys(sources),compilerOptions:policy.compiler_options}
    if (mode==='diagnostic') {
        config.files.push('invalid.d.ts')
        entries.push({path:prefix+'invalid.d.ts',role:'auxiliary',raw:Buffer.from('declare const invalid: number = "text";')})
    }
    entries.push({path:prefix+'tsconfig.json',role:'auxiliary',raw:Buffer.from(JSON.stringify(config))})
    let libraryBytes=0
    const libRoot=path.dirname(tsPath)
    const names=fs.readdirSync(libRoot).filter(name=>/^lib[^/]*\.d\.ts$/.test(name)).sort()
    if (names.length>policy.limits.compiler_files) throw Error('fixture_library_count')
    for (const name of names) {
        const fd=fs.openSync(path.join(libRoot,name),'r')
        let data
        try {
            const size=fs.fstatSync(fd).size
            if(size>policy.limits.compiler_file_bytes || size+libraryBytes>policy.limits.compiler_bytes)
                throw Error('fixture_library_budget')
            const bytes=Buffer.alloc(size+1)
            let count=0
            while(count<bytes.length) {
                const n=fs.readSync(fd,bytes,count,bytes.length-count,null)
                if(!n) break
                count+=n
            }
            if(count!==size) throw Error('fixture_library_changed')
            data=bytes.subarray(0,count)
        } finally { fs.closeSync(fd) }
        libraryBytes+=data.length
        entries.push({path:'/__sage_ts_image__/compiler/'+name,role:'compiler',raw:data})
    }
    let programs=0,fallbacks=0,instance
    const restored=[]
    function poison(object,key) {
        const old=object[key]
        object[key]=()=>{fallbacks++;throw Error('unexpected_fixture_filesystem')}
        restored.push(()=>{object[key]=old})
    }
    const api=new Proxy(ts,{get(target,key) {
        if(key!=='createProgram') return Reflect.get(target,key)
        return options=>{
            programs++
            const program=ts.createProgram(options)
            if(mode!=='no_declaration') return program
            const checker=program.getTypeChecker()
            const filtered=new Proxy(checker,{get(obj,field) {
                if(field==='getSignaturesOfType') return (...args)=>obj.getSignaturesOfType(...args)
                    .map(signature=>({...signature,getDeclaration:()=>undefined}))
                return Reflect.get(obj,field)
            }})
            return new Proxy(program,{get(obj,field) {
                return field==='getTypeChecker'?()=>filtered:Reflect.get(obj,field)
            }})
        }
    }})
    const hostText=sources['test.ts'].replace(/^\ufeff/,'')
    const ast=ts.createSourceFile(prefix+'test.ts',hostText,ts.ScriptTarget.Latest,true)
    const queries=[]
    function find(node) {
        const property=ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text==='store'
        const qualified=ts.isQualifiedName(node) && ts.isIdentifier(node.left) && node.left.text==='store'
        if(property||qualified) queries.push({file:'test.ts',source_sha256:sha(Buffer.from(sources['test.ts'])),
            host_sha256:sha(hostText),start_utf16:node.getStart(ast),end_utf16:node.getEnd(),
            member:property?node.name.text:node.right.text,form:property?'expression_property_access':'qualified_type_query'})
        ts.forEachChild(node,find)
    }
    find(ast)
    if(mode==='one_slot') navigationPolicy.max_declarations=1
    if(mode==='policy_enabled') navigationPolicy.production_enabled=true
    let request={policy_sha256:hashObject(navigationPolicy),queries}
    if(mode==='wrong_policy') request.policy_sha256='f'.repeat(64)
    if(mode==='query_changed') request.queries[0].source_sha256='f'.repeat(64)
    if(mode==='wrong_host') request.queries[0].host_sha256='f'.repeat(64)
    if(mode==='bad_span') request.queries[0].start_utf16++
    if(mode==='wrong_member') request.queries[0].member='other'
    if(mode==='wrong_form') request.queries[0].form='qualified_type_query'
    if(mode==='duplicate') request.queries.push({...request.queries[0]})
    if(mode==='escape') request.queries[0].file='../outside.ts'
    if(mode==='fractional') request.queries[0].start_utf16=1.5
    if(mode==='too_many') request.queries=Array.from({length:9},(_,i)=>({...request.queries[0],start_utf16:i,end_utf16:i+1}))
    if(mode==='source_changed') entries[0].raw=Buffer.from('export const changed = 1;')
    if(mode==='missing_source') entries.shift()
    const expected={...binding}
    if(mode==='wrong_binding') expected.atlas_snapshot_id='f'.repeat(64)
    let result
    try {
        if(binding.compiler_source_sha256!==compilerSource) throw Error('fixture_compiler_changed')
        instance=createExperiment(api,{entries,namespace_complete:mode!=='partial_namespace'},binding,policy,
            null,null,mode==='plain'||mode==='no_policy'?null:navigationPolicy)
        if(mode==='mutated_buffers') entries.filter(e=>e.role==='source').forEach(e=>e.raw.fill(0))
        if(mode==='disposed') instance.dispose()
        for(const key of ['readFileSync','statSync','readdirSync','existsSync','realpathSync','openSync']) poison(fs,key)
        for(const key of ['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath']) poison(ts.sys,key)
        result=instance.replay(expected,mode==='plain'?undefined:request)
    } catch(error) {
        result={status:'REFUSED',code:error.code||'unexpected',unexpected:error.code?null:error.message}
    } finally {
        restored.reverse().forEach(restore=>restore())
        instance?.dispose()
    }
    result.fixture_programs=programs
    result.fixture_fallbacks=fallbacks
    process.stdout.write(JSON.stringify(result))
}
