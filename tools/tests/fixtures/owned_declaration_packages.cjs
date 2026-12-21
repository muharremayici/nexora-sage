'use strict';
// Maintainer fixture only. All source/package buffers arrive in one private request.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'../../..'),prefix='/__sage_ts_image__/project/';
const tsPath=require.resolve('typescript',{paths:[path.join(root,'tools/engines')]});
const compilerSource=crypto.createHash('sha256').update(fs.readFileSync(tsPath)).digest('hex');
const ts=require(tsPath),{createExperiment,admitTypingPackages,hashObject}=require('../../core/ts_input_image_experiment.cjs');
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
const copy=value=>JSON.parse(JSON.stringify(value));
const input=JSON.parse(fs.readFileSync(0,'utf8')),mode=process.argv[2]||'positive';
const settings=JSON.parse(fs.readFileSync(path.join(root,'config/analysis_snapshot_lineage_contract.json'),'utf8')).artifacts.ts_diagnostics;
const policy=copy(input.package_policy),imagePolicy=copy(settings.private_declaration_input_image);
const wire=copy(input.wire),binding=copy(input.binding);
function replaceMember(name,text){
    const row=wire.files.find(row=>row.path===name),raw=Buffer.from(text);
    Object.assign(row,{bytes:raw.length,raw_sha256:sha(raw),host_text_sha256:sha(text.replace(/^\ufeff/,'')),utf8Base64:raw.toString('base64')});
}
function changeManifest(change){
    const row=wire.files.find(row=>row.path==='package.json');
    const value=JSON.parse(Buffer.from(row.utf8Base64,'base64').toString('utf8'));
    change(value);replaceMember('package.json',JSON.stringify(value));
}
if(mode==='wrong_version')changeManifest(value=>{value.version='9.9.9';});
if(mode==='wrong_name')changeManifest(value=>{value.name='other-package';});
if(mode==='wrong_types')changeManifest(value=>{value.types='../outside.d.ts';});
if(mode==='conflicting_types')changeManifest(value=>{value.typings='./other.d.ts';});
if(mode==='export_types')changeManifest(value=>{value.exports={'.':{types:'./other.d.ts'}};});
if(mode==='duplicate_json'){
    const row=wire.files.find(row=>row.path==='package.json');
    replaceMember('package.json',Buffer.from(row.utf8Base64,'base64').toString('utf8').replace('{','{"name":"duplicate",'));
}
if(mode==='dependency')replaceMember('dist/index.d.ts','import type { X } from "unowned"; export type Draft<T> = X & T;');
if(mode==='path_escape'){
    const row=wire.files[0];row.path='../escape.d.ts';row.virtual_path=prefix+'node_modules/'+row.package+'/'+row.path;
}
if(mode==='unsafe_pin'){
    const name=Object.keys(policy.pins)[0],version=policy.pins[name];
    policy.pins=wire.pins={'../escape':version};
}
if(mode==='range_pin'){
    const name=Object.keys(policy.pins)[0];policy.pins[name]=wire.pins[name]='^1.0.0';
}
if(mode==='case_collision'){
    const row=copy(wire.files[0]);row.path=row.path.toUpperCase();
    row.virtual_path=prefix+'node_modules/'+row.package+'/'+row.path;wire.files.push(row);
}
if(mode==='required_path')policy.required_program_paths=['node_modules/unowned/index.d.ts'];
policy.max_files=wire.files.length;policy.max_bytes=wire.files.reduce((n,row)=>n+row.bytes,0);
policy.max_file_bytes=Math.max(...wire.files.map(row=>row.bytes));
policy.inventory_sha256=hashObject({pins:wire.pins,inventory:wire.files.map(({utf8Base64,...row})=>row)});
if(mode==='wrong_inventory')policy.inventory_sha256='f'.repeat(64);
if(mode==='tampered_content')wire.files[0].utf8Base64=Buffer.alloc(wire.files[0].bytes).toString('base64');
imagePolicy.package_policy_sha256=hashObject(policy);
if(mode==='wrong_context')imagePolicy.package_policy_sha256='f'.repeat(64);
if(mode==='promoted')imagePolicy.production_enabled=true;
const chosen=mode==='plain'?copy(settings.private_input_image_experiment):imagePolicy;
binding.policy_sha256=hashObject(chosen);
let source=Buffer.from(input.source_base64,'base64');
if(mode==='unused_package')source=Buffer.from('export const noPackage = 1;');
const entries=[{path:prefix+'entry.ts',role:'source',raw:source},
    {path:prefix+'tsconfig.json',role:'auxiliary',raw:Buffer.from(JSON.stringify({files:['entry.ts'],compilerOptions:chosen.compiler_options}))}];
if(mode==='wrong_source')binding.source_sha256[prefix+'entry.ts']='f'.repeat(64);
if(mode==='unused_package')binding.source_sha256[prefix+'entry.ts']=sha(source);
let programs=0,fallbacks=0,instance,admitted,result,actualBindings=[];
const restores=[];
function poison(object,key){
    const old=object[key];object[key]=()=>{fallbacks++;throw Error('unexpected_fixture_filesystem');};
    restores.push(()=>{object[key]=old;});
}
try{
    if(binding.compiler_version!==ts.version||binding.compiler_source_sha256!==compilerSource)throw Error('fixture_compiler_changed');
    admitted=mode==='plain'?null:admitTypingPackages(wire,policy);
    if(mode==='changed_admitted_manifest')admitted.manifest[0].raw_sha256='f'.repeat(64);
    if(mode==='changed_admitted_buffer')admitted.entries[0].raw.fill(0);
    const compilerEntries=[];
    let total=0;
    const libRoot=path.dirname(tsPath);
    const names=fs.readdirSync(libRoot).filter(name=>/^lib[^/]*\.d\.ts$/.test(name)).sort();
    if(names.length>chosen.limits.compiler_files)throw Error('fixture_library_count');
    for(const name of names){
        const fd=fs.openSync(path.join(libRoot,name),'r');let raw;
        try{
            const size=fs.fstatSync(fd).size;
            if(size>chosen.limits.compiler_file_bytes||size+total>chosen.limits.compiler_bytes)throw Error('fixture_library_budget');
            raw=Buffer.alloc(size+1);let count=0;
            while(count<raw.length){const n=fs.readSync(fd,raw,count,raw.length-count,null);if(!n)break;count+=n;}
            if(count!==size)throw Error('fixture_library_changed');raw=raw.subarray(0,count);total+=count;
        }finally{fs.closeSync(fd);}
        compilerEntries.push({path:'/__sage_ts_image__/compiler/'+name,role:'compiler',raw});
    }
    const packageEntries=admitted?admitted.entries.map(({path,role,raw})=>({path,role,raw})):[];
    if(mode==='missing_entry')packageEntries.splice(packageEntries.findIndex(row=>row.path.endsWith('.d.ts')),1);
    const api=new Proxy(ts,{get(object,key){
        if(key!=='createProgram')return Reflect.get(object,key);
        return options=>{
            programs++;const program=ts.createProgram(options),checker=program.getTypeChecker();
            const file=program.getSourceFile(prefix+'entry.ts');
            actualBindings=file.statements.filter(row=>ts.isImportDeclaration(row)).map(row=>({
                module_sha256:sha(row.moduleSpecifier.text),
                declarations:(checker.getSymbolAtLocation(row.moduleSpecifier)?.declarations||[]).map(declaration=>({
                    path_sha256:sha(declaration.getSourceFile().fileName),text_sha256:sha(declaration.getSourceFile().text)
                }))
            }));
            return program;
        };
    }});
    for(const key of ['readFileSync','statSync','readdirSync','existsSync','realpathSync','openSync'])poison(fs,key);
    for(const key of ['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath'])poison(ts.sys,key);
    instance=createExperiment(api,{entries:[...entries,...compilerEntries,...packageEntries],namespace_complete:mode!=='partial_namespace'},
        binding,chosen,null,admitted);
    if(mode==='mutated_buffers'){
        source.fill(0);for(const row of admitted.entries)row.raw.fill(0);
        admitted.policy.inventory_sha256='f'.repeat(64);admitted.policy.pins={changed:'9.9.9'};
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
Object.assign(result,{fixture_programs:programs,fixture_fallbacks:fallbacks,fixture_bindings:actualBindings});
process.stdout.write(JSON.stringify(result));
