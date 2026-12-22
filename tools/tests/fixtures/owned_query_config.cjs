'use strict';
// Private fixture transport only. The image owner receives held buffers, never paths to live sources.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'../../..'),prefix='/__sage_ts_image__/project/';
const tsPath=require.resolve('typescript',{paths:[path.join(root,'tools/engines')]});
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
const compilerSource=sha(fs.readFileSync(tsPath)),ts=require(tsPath);
const {createExperiment,admitTypingPackages,hashObject}=require('../../core/ts_input_image_experiment.cjs');
const settings=JSON.parse(fs.readFileSync(path.join(root,'config/analysis_snapshot_lineage_contract.json'),'utf8')).artifacts.ts_diagnostics;
const copy=value=>JSON.parse(JSON.stringify(value)),input=JSON.parse(fs.readFileSync(0,'utf8'));
const mode=process.argv[2]||'positive',policy=copy(settings.private_query_config_image);
const binding=copy(input.binding),context=copy(input.context);
const packagePolicy=copy(input.package_policy),wire=copy(input.packages);
policy.package_policy_sha256=hashObject(packagePolicy);
let config=Buffer.from(input.config_base64,'base64');
function configChange(change){
    const parsed=ts.parseConfigFileTextToJson('tsconfig.json',config.toString('utf8'));
    if(parsed.error)throw Error('fixture_config_syntax');
    change(parsed.config);config=Buffer.from(JSON.stringify(parsed.config));
}
if(mode==='duplicate_config')config=Buffer.from(config.toString('utf8').replace('{','{"compilerOptions":{},'));
if(mode==='unsafe_key')config=Buffer.from(config.toString('utf8').replace('{','{"__proto__":{},'));
if(mode==='unsafe_escaped_key')config=Buffer.from(config.toString('utf8').replace('{','{"\\u005f_proto__":{},'));
if(mode==='syntax')config=Buffer.from('{');
if(mode==='extra_config')configChange(value=>{value.extends='./unowned.json';});
if(mode==='options_changed')configChange(value=>{value.compilerOptions.strict=false;});
if(mode==='declaration_changed')configChange(value=>{value.include=['elsewhere/**/*'];});
if(mode==='escaping_alias'||mode==='absolute_alias'){
    policy.compiler_options.paths.zustand=[mode==='escaping_alias'?'./src/../../escape.ts':'C:/outside.ts'];
}
if(mode==='unsafe_alias_key')policy.compiler_options.paths['../bad']=['./src/index.ts'];
if(mode==='missing_alias_target'){
    policy.compiler_options.paths.zustand=['./unowned/index.ts'];
    configChange(value=>{value.compilerOptions.paths=copy(policy.compiler_options.paths);});
}
if(mode==='emit_policy')policy.compiler_options.noEmit=false;
if(mode==='promoted')policy.production_enabled=true;
if(mode==='missing_root')context.source_roots=['tests/missing.ts'];
if(mode==='escape_root')context.source_roots=['../outside.ts'];
if(mode==='duplicate_root')context.source_roots.push(context.source_roots[0]);
if(mode==='root_role')context.source_roots=['src/types.d.ts'];
if(mode==='ambient_missing')context.ambient_roots=[];
if(mode==='augmentation_missing')context.source_roots=['src/alternate.ts'];
if(mode==='extra_root')context.source_roots.push('src/alternate.ts');
if(mode==='context_extra')context.unowned=true;
context.config_ref={raw_sha256:sha(config),host_sha256:sha(config.toString('utf8').replace(/^\ufeff/,'')),bytes:config.length};
if(mode==='wrong_config_hash')context.config_ref.raw_sha256='f'.repeat(64);
binding.query_context_sha256=hashObject(context);
if(mode==='context_changed')context.source_roots=['src/alternate.ts'];
if(mode==='tampered_config')config=Buffer.concat([config,Buffer.from(' ')]);
const entries=input.files.map(row=>({path:prefix+row.path,role:row.role,raw:Buffer.from(row.utf8Base64,'base64')}));
entries.push({path:prefix+'tsconfig.json',role:'auxiliary',raw:config});
if(mode==='config_missing')entries.splice(entries.findIndex(row=>row.path===prefix+'tsconfig.json'),1);
if(mode==='wrong_source')binding.source_sha256[prefix+input.context.source_roots[0]]='f'.repeat(64);
let chosen=policy;
if(mode==='old_profile'){
    chosen=copy(settings.private_declaration_input_image);chosen.package_policy_sha256=hashObject(packagePolicy);
    delete binding.query_context_sha256;
}
binding.policy_sha256=hashObject(chosen);
let instance,result,programs=0,fallbacks=0;
const restores=[];
function poison(object,key){
    const old=object[key];object[key]=()=>{fallbacks++;throw Error('unexpected_fixture_filesystem');};
    restores.push(()=>{object[key]=old;});
}
try{
    if(binding.compiler_version!==ts.version||binding.compiler_source_sha256!==compilerSource)throw Error('fixture_compiler_changed');
    const admitted=admitTypingPackages(wire,packagePolicy);
    const packageEntries=admitted.entries.map(({path,role,raw})=>({path,role,raw}));
    const names=fs.readdirSync(path.dirname(tsPath)).filter(name=>/^lib[^/]*\.d\.ts$/.test(name)).sort();
    if(names.length>chosen.limits.compiler_files)throw Error('fixture_library_count');
    let total=0;
    for(const name of names){
        const fd=fs.openSync(path.join(path.dirname(tsPath),name),'r');let raw;
        try{
            const size=fs.fstatSync(fd).size;
            if(size>chosen.limits.compiler_file_bytes||size+total>chosen.limits.compiler_bytes)throw Error('fixture_library_budget');
            raw=Buffer.alloc(size+1);let count=0;
            while(count<raw.length){const n=fs.readSync(fd,raw,count,raw.length-count,null);if(!n)break;count+=n;}
            if(count!==size)throw Error('fixture_library_changed');raw=raw.subarray(0,count);total+=count;
        }finally{fs.closeSync(fd);}
        entries.push({path:'/__sage_ts_image__/compiler/'+name,role:'compiler',raw});
    }
    const api=new Proxy(ts,{get(object,key){
        if(key!=='createProgram')return Reflect.get(object,key);
        return options=>{
            programs++;const program=ts.createProgram(options);
            if(!['foreign_resolution','changed_options'].includes(mode))return program;
            return new Proxy(program,{get(value,field){
                if(field==='getResolvedModuleFromModuleSpecifier'&&mode==='foreign_resolution')
                    return ()=>({resolvedModule:{resolvedFileName:'/outside.ts'}});
                if(field==='getCompilerOptions'&&mode==='changed_options')
                    return ()=>({...value.getCompilerOptions(),noEmit:false});
                return Reflect.get(value,field);
            }});
        };
    }});
    for(const key of ['readFileSync','statSync','readdirSync','existsSync','realpathSync','openSync'])poison(fs,key);
    for(const key of ['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath'])poison(ts.sys,key);
    const inputs={entries:[...entries,...packageEntries],namespace_complete:mode!=='partial_namespace'};
    if(mode!=='old_profile'&&mode!=='no_context')inputs.query_context=context;
    instance=createExperiment(api,inputs,binding,chosen,null,admitted,
        mode==='signature'?settings.private_signature_declarations:null);
    if(mode==='mutated_buffers'){
        for(const row of entries)row.raw.fill(0);
        for(const row of admitted.entries)row.raw.fill(0);
        context.source_roots=[];policy.compiler_options.noEmit=false;
    }
    if(mode==='disposed')instance.dispose();
    const expected=copy(binding);
    if(mode==='wrong_expected')expected.atlas_snapshot_id='f'.repeat(64);
    result=instance.replay(expected);
}catch(error){
    result={status:'REFUSED',code:error.code||'unexpected',unexpected:error.code?null:error.message};
}finally{
    restores.reverse().forEach(restore=>restore());instance?.dispose();
}
result.fixture_programs=programs;result.fixture_fallbacks=fallbacks;
process.stdout.write(JSON.stringify(result));
