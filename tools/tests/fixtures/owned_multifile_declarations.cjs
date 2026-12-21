'use strict';
// Authored synthetic transport; no target package/body execution.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'../../..'),prefix='/__sage_ts_image__/project/';
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
const copy=value=>JSON.parse(JSON.stringify(value)),input=JSON.parse(fs.readFileSync(0,'utf8'));
const mode=process.argv[2]||'positive';
const owner=require('../../core/ts_input_image_experiment.cjs');
const {createExperiment,admitTypingPackages,admitSuppliedTypingPackages,hashObject}=owner;
const {admitProbeInput,createProbeIndex}=require('../../core/owned_virtual_query_probes.cjs');
const bytes=x=>Buffer.byteLength(JSON.stringify(x),'utf8');
const refuse=code=>{throw new owner.ImageRefusal(code);};
if(mode==='virtual_metadata_matrix'){
    let io=0;const restore=[];
    for(const key of ['readFileSync','openSync','existsSync','statSync','readdirSync','realpathSync']){
        const old=fs[key];fs[key]=()=>{io++;throw Error('metadata_io_forbidden');};restore.push(()=>{fs[key]=old;});
    }
    const results=[];
    try{for(const row of input.cases){
        try{const held=admitProbeInput(row.request,row.scope,{refuse,hashObject,bytes,
            checkBudget:()=>{if(row.expired)refuse('capture_timeout');}});
            results.push({id:row.id,status:'METADATA_BOUND_NOT_IMAGE',binding_sha256:held.binding_sha256});
        }catch(error){results.push({id:row.id,status:'REFUSED',code:error.code||'unexpected'});}
    }}finally{restore.reverse().forEach(fn=>fn());}
    process.stdout.write(JSON.stringify({status:'METADATA_MATRIX_NOT_PROGRAM',results,io,programs:0,
        compiler_loaded:Object.keys(require.cache).some(p=>p.replaceAll('\\','/').includes('/node_modules/typescript/'))}));
}else{
const tsPath=require.resolve('typescript',{paths:[path.join(root,'tools/engines')]});
const compilerSource=sha(fs.readFileSync(tsPath)),ts=require(tsPath);
const settings=JSON.parse(fs.readFileSync(path.join(root,'config/analysis_snapshot_lineage_contract.json'),'utf8')).artifacts.ts_diagnostics;
const suppliedMode=mode==='package_reference'||mode.startsWith('virtual_');
const policy=copy(suppliedMode?input.image_policy:settings.private_multifile_query_image);
if(mode==='virtual_index_controls'){
    const held=admitProbeInput(input.addon,input.probe_scope,{refuse,hashObject,bytes,checkBudget:()=>{}});
    const results=[];let io=0,parses=0;const restore=[];
    function poison(object,key){const old=object[key];object[key]=()=>{io++;throw Error('index_io_forbidden');};restore.push(()=>{object[key]=old;});}
    for(const key of ['readFileSync','openSync','existsSync','statSync','readdirSync','realpathSync'])poison(fs,key);
    for(const key of ['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath'])poison(ts.sys,key);
    try{for(const id of input.controls){
        let checks=0,charged=0,expired=null,collision=false,index,result;
        const source=ts.createSourceFile(prefix+'node_modules/sample-main/unit.d.ts',
            id==='invalid_syntax'?"import '":id==='not_imports'?"// import 'node:fs';\nexport type Text='node:fs';":
            "import 'node:fs'; export {};",ts.ScriptTarget.Latest,true);parses++;
        const record={path:source.fileName,raw_sha256:sha(source.text),host_sha256:sha(source.text)};
        if(id==='source_changed')record.host_sha256='0'.repeat(64);
        index=createProbeIndex(ts,held,{project:prefix.slice(0,-1),refuse,digest:sha,hashObject,
            checkBudget:()=>{checks++;if(expired)refuse(expired);},
            charge:value=>{if(id==='metadata_exhausted')refuse('host_observation_budget');charged+=bytes(value);},
            hasOwnedPath:()=>collision});
        try{
            index.register(source,record,id==='ordinary_source'?null:{kind:'declaration'});
            if(id==='duplicate')index.register(source,record,{kind:'declaration'});
            if(id==='expired')expired='replay_timeout';
            if(id==='rss')expired='rss_observation_budget';
            if(id==='disposed')index.dispose();
            if(id==='collision')collision=true;
            const accepted=index.classify('fileExists',prefix+'node:fs.ts');
            result={id,status:'INDEX_CONTROL_NOT_PROGRAM',accepted,observation:index.snapshot(),checks,charged};
        }catch(error){
            expired=null;let snapshot=null;try{snapshot=index.snapshot();}catch{}
            result={id,status:'REFUSED',code:error.code||'unexpected',observation:snapshot,checks,charged};
        }finally{index.dispose();}
        results.push(result);
    }}finally{restore.reverse().forEach(fn=>fn());}
    process.stdout.write(JSON.stringify({status:'INDEX_MATRIX_NOT_PROGRAM',results,io,programs:0,sourcefile_parses:parses}));
}else{
const packagePolicy=copy(input.package_policy),wire=copy(input.packages),binding=copy(input.binding),context=copy(input.context);
let project=Buffer.from(input.project_manifest_base64,'base64');
function change(packageName,member,raw){
    const row=wire.files.find(row=>row.package===packageName&&row.path===member);
    Object.assign(row,{bytes:raw.length,raw_sha256:sha(raw),host_text_sha256:sha(raw.toString('utf8').replace(/^\ufeff/,'')),utf8Base64:raw.toString('base64')});
}
function add(member,raw){
    wire.files.push({package:'sample-main',path:member,kind:'regular',bytes:raw.length,
        raw_sha256:sha(raw),host_text_sha256:sha(raw),role:'declaration',executable_mode_bits:false,
        virtual_path:prefix+'node_modules/sample-main/'+member,utf8Base64:raw.toString('base64')});
}
if(mode==='types_alias'){
    wire.pins={'sample-main':'1.0.0','@types/sample-value':'1.0.0'};packagePolicy.pins=copy(wire.pins);
    for(const row of wire.files)if(row.package==='sample-value'){
        row.package='@types/sample-value';row.virtual_path=prefix+'node_modules/'+row.package+'/'+row.path;
        if(row.path==='package.json')change('@types/sample-value','package.json',Buffer.from(
            '{"name":"@types/sample-value","version":"1.0.0","types":"./index.d.ts"}'));
    }
    packagePolicy.required_program_paths=packagePolicy.required_program_paths.map(value=>value.replace('node_modules/sample-value/','node_modules/@types/sample-value/'));
    for(const row of packagePolicy.required_resolutions)row.target=row.target.replace('node_modules/sample-value/','node_modules/@types/sample-value/');
}
if(mode==='escape')wire.files[0].path='../outside.d.ts';
if(mode==='duplicate')wire.files.push(copy(wire.files[0]));
if(mode==='case_collision'){
    const row=copy(wire.files.find(row=>row.path==='index.d.ts'));row.path='INDEX.d.ts';
    row.virtual_path=prefix+'node_modules/'+row.package+'/'+row.path;wire.files.push(row);
}
if(mode==='unsupported_suffix')add('unsupported.d.mts',Buffer.from('export {};'));
if(mode==='manifest_duplicate'||mode==='manifest_unsafe'||mode==='manifest_identity'){
    const raw=mode==='manifest_duplicate'?'{"name":"sample-main","name":"sample-main","version":"1.0.0"}':
        mode==='manifest_unsafe'?'{"name":"sample-main","version":"1.0.0","__proto__":{}}':
        '{"name":"different","version":"1.0.0"}';
    change('sample-main','package.json',Buffer.from(raw));
}
if(mode==='wrong_entry'){
    const row=wire.files.find(row=>row.package==='sample-main'&&row.path==='package.json');
    const manifest=JSON.parse(Buffer.from(row.utf8Base64,'base64').toString());
    manifest.exports['.'].import.types='./require.d.cts';change('sample-main','package.json',Buffer.from(JSON.stringify(manifest)));
}
if(mode==='required_unread')packagePolicy.required_program_paths.push('node_modules/sample-main/unused.d.ts');
if(mode==='wrong_mode')packagePolicy.required_resolutions[0].mode='require';
if(mode==='import_equals'){
    change('sample-main','value.d.ts',Buffer.from("import Value = require('sample-value'); export declare function make(value:Value.Value):number;"));
    packagePolicy.required_resolutions[2].mode='require';
}
if(mode==='import_type')change('sample-main','value.d.ts',Buffer.from("export declare function make(value:import('sample-value').Value):number;"));
if(mode==='package_reference'){
    if(!/^(node:(fs|stream|worker_threads)|unprepared-core)$/.test(input.reference))throw Error('fixture_reference_refused');
}
if(mode==='missing_required_member')wire.files=wire.files.filter(row=>!row.path.endsWith('globals.d.cts'));
if(mode==='missing_augmentation_base')change('sample-main','globals.d.cts',Buffer.from(
    "import 'unowned-base'; declare module 'unowned-base' {interface Added {x:number}} export {}; declare global {interface OwnedFlag {ready:true}}"));
if(mode==='aux_count')for(let index=0;index<55;index++)add('spill-'+index+'.d.ts',Buffer.from('export {};'));
if(mode==='aux_bytes')add('large.d.ts',Buffer.from('//'+ 'a'.repeat(policy.limits.auxiliary_file_bytes)));
if(mode==='aggregate_bytes')for(let index=0;index<3;index++)add('chunk-'+index+'.d.ts',Buffer.from('//'+ 'a'.repeat(700000)));
packagePolicy.max_files=wire.files.length;
packagePolicy.max_bytes=wire.files.reduce((sum,row)=>sum+row.bytes,0);
packagePolicy.max_file_bytes=Math.max(...wire.files.map(row=>row.bytes));
packagePolicy.inventory_sha256=hashObject({pins:wire.pins,inventory:wire.files.map(({utf8Base64,...row})=>row)});
if(mode==='changed_bytes')wire.files[0].utf8Base64=Buffer.from('changed').toString('base64').padEnd(wire.files[0].utf8Base64.length,'A');
if(mode==='invalid_utf8'){
    const row=wire.files[0];Object.assign(row,{bytes:1,raw_sha256:sha(Buffer.from([255])),utf8Base64:'/w=='});
}
if(mode==='project_unsafe'){
    project=Buffer.from('{"name":"owned-query","__proto__":{}}');
    context.project_manifest_ref={raw_sha256:sha(project),host_sha256:sha(project),bytes:project.length};
}
if(mode==='project_drift')project=Buffer.concat([project,Buffer.from(' ')]);
if(mode==='context_version')context.version='v1-private-query-root-context';
if(mode==='promoted')policy.production_enabled=true;
policy.package_policy_sha256=hashObject(packagePolicy);
binding.query_context_sha256=hashObject(context);binding.policy_sha256=hashObject(policy);
const entries=input.files.map(row=>({path:prefix+row.path,role:row.role,raw:Buffer.from(row.utf8Base64,'base64')}));
if(mode==='entry_escape')entries[0].path='../outside.ts';
if(mode==='reference_gap'){
    const row=entries.find(row=>row.path===prefix+'src/types.d.ts');
    row.raw=Buffer.concat([Buffer.from('/// <reference lib="esnext" />\n'),row.raw]);
}
entries.push({path:prefix+'tsconfig.json',role:'auxiliary',raw:Buffer.from(input.config_base64,'base64')});
if(mode!=='no_project')entries.push({path:prefix+'package.json',role:'auxiliary',raw:project});
let instance,result,programs=0,fallbacks=0,extraResolutions=0,diagnosticCalls=0,probes=0,lastQuery=null,activeProbe=input.probe,sourcefileCalls=0,programSourcefiles=0,preProgramCalls=0,programParseCalls=0,programCompleted=false;
let programParsePaths={};
const sourcefilePaths=new Map();
const restores=[];
function poison(object,key){
    const old=object[key];object[key]=()=>{fallbacks++;throw Error('unexpected_fixture_filesystem');};
    restores.push(()=>{object[key]=old;});
}
function observedError(error){
    return error.code==='fixture_probe_complete'?{status:'PRIVATE_HOST_PROBE_NOT_PROGRAM',
        value:error.probeValue,value_type:error.probeValueType}:
        {status:'REFUSED',code:error.code||'unexpected',unexpected:error.code?null:error.message,
         ...(error.query_path_observation?{query_path_observation:error.query_path_observation,
             fixture_observation_frozen:Object.isFrozen(error.query_path_observation)
                &&Object.getOwnPropertyDescriptor(error,'query_path_observation').writable===false}: {})};
}
try{
    if(binding.compiler_version!==ts.version||binding.compiler_source_sha256!==compilerSource)throw Error('fixture_compiler_changed');
    if(suppliedMode)binding.supplied_admission_sha256=hashObject(input.expected);
    let admitted=suppliedMode
        ?admitSuppliedTypingPackages(wire,packagePolicy,policy,context,input.schemas,input.expected)
        :admitTypingPackages(wire,packagePolicy);
    if(input.clone_admission)admitted={...admitted};
    const packageEntries=admitted.entries.map(({path,role,raw})=>({path,role,raw}));
    const names=fs.readdirSync(path.dirname(tsPath)).filter(name=>/^lib[^/]*\.d\.ts$/.test(name)).sort();
    let total=0;
    if(names.length>policy.limits.compiler_files)throw Error('fixture_library_count');
    for(const name of names){
        const fd=fs.openSync(path.join(path.dirname(tsPath),name),'r');let raw;
        try{
            const size=fs.fstatSync(fd).size;
            if(size>policy.limits.compiler_file_bytes||size+total>policy.limits.compiler_bytes)throw Error('fixture_library_budget');
            raw=Buffer.alloc(size+1);let count=0;
            while(count<raw.length){const n=fs.readSync(fd,raw,count,raw.length-count,null);if(!n)break;count+=n;}
            if(count!==size)throw Error('fixture_library_changed');raw=raw.subarray(0,count);total+=count;
        }finally{fs.closeSync(fd);}
        entries.push({path:'/__sage_ts_image__/compiler/'+name,role:'compiler',raw});
    }
    const api=new Proxy(ts,{get(object,key){
        if(key==='resolveModuleName')return ()=>{extraResolutions++;throw Error('unexpected_second_resolution');};
        if(key==='createSourceFile')return (...args)=>{
            sourcefileCalls++;const key=sha(args[0]);sourcefilePaths.set(key,(sourcefilePaths.get(key)||0)+1);
            return ts.createSourceFile(...args);
        };
        if(key==='getPreEmitDiagnostics')return program=>{diagnosticCalls++;return ts.getPreEmitDiagnostics(program);};
        if(key!=='createProgram')return Reflect.get(object,key);
        return options=>{
            if(mode==='path_probe'||mode==='path_matrix'||mode==='virtual_matrix'){
                for(const path of activeProbe.seed||[])options.host.getSourceFile(prefix+path,ts.ScriptTarget.Latest);
                probes++;
                if(!['fileExists','readFile','directoryExists','getDirectories','realpath'].includes(activeProbe.operation))
                    throw Error('fixture_operation_refused');
                const value=options.host[activeProbe.operation](activeProbe.candidate);
                throw Object.assign(Error('fixture_probe_complete'),{code:'fixture_probe_complete',
                    probeValue:value===undefined?null:value,probeValueType:typeof value});
            }
            for(const operation of ['fileExists','readFile','directoryExists','getDirectories','realpath']){
                const delegate=options.host[operation];
                options.host[operation]=candidate=>{
                    lastQuery={operation,candidate_sha256:typeof candidate==='string'?sha(candidate):null,
                        has_requested_reference:typeof candidate==='string'&&typeof input.reference==='string'
                            &&candidate.includes(input.reference)};
                    return delegate(candidate);
                };
            }
            preProgramCalls=sourcefileCalls;const beforePaths=new Map(sourcefilePaths);
            programs++;let program;
            try{program=ts.createProgram(options);programCompleted=true;}
            finally{
                programParseCalls=sourcefileCalls-preProgramCalls;
                programParsePaths=Object.fromEntries([...sourcefilePaths].map(([key,count])=>
                    [key,count-(beforePaths.get(key)||0)]).filter(([,count])=>count>0));
            }
            programSourcefiles=program.getSourceFiles().length;
            if(!['foreign_resolution','source_text_changed'].includes(mode))return program;
            return new Proxy(program,{get(value,field){
                if(field==='getResolvedModuleFromModuleSpecifier'&&mode==='foreign_resolution')
                    return ()=>({resolvedModule:{resolvedFileName:'/outside.ts'}});
                if(field==='getSourceFiles'&&mode==='source_text_changed')return ()=>value.getSourceFiles().map(file=>
                    file.fileName===prefix+'tests/query.ts'?{...file,text:file.text+' '}:file);
                return Reflect.get(value,field);
            }});
        };
    }});
    for(const key of ['readFileSync','statSync','readdirSync','existsSync','realpathSync','openSync'])poison(fs,key);
    for(const key of ['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath'])poison(ts.sys,key);
    instance=createExperiment(api,{entries:[...entries,...packageEntries],namespace_complete:true,query_context:context},
        binding,policy,input.compiler_metadata?{}:null,admitted,(mode==='signature'||input.navigation)?settings.private_signature_declarations:null,
        input.addon===undefined?null:input.addon);
    if(mode==='mutated_buffers'){
        for(const row of entries)row.raw.fill(0);for(const row of admitted.entries)row.raw.fill(0);
        context.source_roots=[];packagePolicy.pins={};policy.compiler_options.noEmit=false;
    }
    if(mode==='virtual_mutated'){
        input.addon.policy.scheme='file';input.addon.expected.addon_policy_sha256='0'.repeat(64);
    }
    if(mode==='virtual_disposed')instance.dispose();
    if(mode==='virtual_wrong_replay')binding.query_probe_binding_sha256='0'.repeat(64);
    if(mode==='path_matrix'||mode==='virtual_matrix'){
        const cases=[];
        for(const probe of input.probes){
            activeProbe=probe;
            try{instance.replay(copy(binding));throw Error('fixture_probe_returned_program');}
            catch(error){cases.push({id:probe.id,...observedError(error)});}
        }
        result={status:'PRIVATE_HOST_MATRIX_NOT_PROGRAM',cases};
    }else result=instance.replay(copy(binding));
}catch(error){result=observedError(error);}
finally{restores.reverse().forEach(restore=>restore());instance?.dispose();}
Object.assign(result,{fixture_programs:programs,fixture_fallbacks:fallbacks,fixture_extra_resolutions:extraResolutions,
    fixture_diagnostic_calls:diagnosticCalls,fixture_probes:probes,fixture_last_query:lastQuery,
    fixture_image_summary:instance?.summary||null,fixture_metadata_budget:policy.limits.metadata_bytes,
    fixture_sourcefile_calls:sourcefileCalls,fixture_sourcefile_paths:Object.fromEntries(sourcefilePaths),
    fixture_program_sourcefiles:programSourcefiles,fixture_program_completed:programCompleted,
    fixture_pre_program_parse_calls:programs?preProgramCalls:sourcefileCalls,
    fixture_program_parse_calls:programParseCalls,fixture_program_parse_paths:programParsePaths,
    fixture_post_program_parse_calls:sourcefileCalls-preProgramCalls-programParseCalls});
process.stdout.write(JSON.stringify(result));

}
}
