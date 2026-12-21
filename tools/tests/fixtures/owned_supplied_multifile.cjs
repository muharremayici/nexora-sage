'use strict';
// Metadata/byte admission only: never load a compiler or execute target source.
const fs=require('node:fs');
const owner=require('../../core/ts_input_image_experiment.cjs');
const {suppliedPolicies}=require('../../core/supplied_multifile_admission.cjs');
const input=JSON.parse(fs.readFileSync(0,'utf8')),mode=process.argv[2]||'positive';
let {wire,policy,image,context,schemas,expected}=input,programs=0,payloadReads=0;
const hash=owner.hashObject,copy=x=>JSON.parse(JSON.stringify(x));
function anchors(){
    image.package_policy_sha256=hash(policy);
    expected={version:'v1-private-supplied-multifile-binding',package_policy_sha256:hash(policy),
        image_policy_sha256:hash(image),inventory_sha256:policy.inventory_sha256,
        query_context_sha256:hash(context),package_schema_sha256:hash(schemas.package),
        image_schema_sha256:hash(schemas.image),context_schema_sha256:hash(schemas.context),
        binding_schema_sha256:hash(schemas.binding)};
}
if(mode==='missing_expected')expected=null;
if(mode==='missing_policy')policy=null;
if(mode==='missing_context')context=null;
if(mode==='missing_image')image=null;
if(mode==='wrong_inventory')expected.inventory_sha256='0'.repeat(64);
if(mode==='changed_policy')policy.pins['fixture-types']='9.9.9';
if(mode==='changed_context')context.source_roots=['tests/other.ts'];
if(mode==='changed_schema')schemas.package.properties.max_files.enum.push(65);
if(mode==='extra_expected')expected.extra='not allowed';
if(mode==='missing_schema')delete schemas.context;
if(mode==='over_files'){policy.max_files=image.limits.auxiliary_files+1;anchors();}
if(mode==='over_bytes'){policy.max_bytes=image.limits.auxiliary_bytes+1;anchors();}
if(mode==='over_member'){policy.max_file_bytes=image.limits.auxiliary_file_bytes+1;anchors();}
if(mode==='over_requirements'){policy.max_requirements++;anchors();}
if(mode==='image_limit'){image.limits.auxiliary_files++;anchors();}
if(mode==='promoted'){policy.production_enabled=true;anchors();}
if(mode==='claim'){policy.claim_boundary='runtime and production accepted';anchors();}
if(mode==='wrong_package_schema'){policy.schema='config/schemas/owned_multifile_packages.schema.json';anchors();}
if(mode==='wrong_binding_schema'){image.admission_binding_schema='config/schemas/owned_multifile_context.schema.json';anchors();}
if(mode==='context_version'){context.version='v1-private-query-root-context';anchors();}
if(mode==='context_shape'){delete context.project_manifest_ref;anchors();}
if(mode==='context_budget'){context.config_ref.bytes=image.limits.auxiliary_file_bytes+1;anchors();}
if(mode==='bad_alias'){image.compiler_options.paths={'app':['../escape.ts']};anchors();}
if(mode==='metadata_budget'){context.source_roots[0]='x'.repeat(image.limits.metadata_bytes);anchors();}
if(mode==='unsafe_required'){policy.required_program_paths=['../escape.d.ts'];anchors();}
if(mode==='pin_grammar'){policy.pins={'../escape':'2.1.0'};wire.pins={...policy.pins};anchors();}
if(mode==='payload_tamper')wire.files[0].utf8Base64='eA==';
for(const row of wire.files){
    let body=row.utf8Base64;
    Object.defineProperty(row,'utf8Base64',{enumerable:true,get(){payloadReads++;return body;},set(x){body=x;}});
}
let result;
try{
    if(mode==='metadata_only'){
        const held=suppliedPolicies(policy,image,context,schemas,expected,{
            hashObject:hash,bytes:x=>Buffer.byteLength(JSON.stringify(x),'utf8'),
            refuse:code=>{throw Object.assign(Error(code),{code});}});
        result={status:'SUPPLIED_METADATA_BOUND_NOT_BYTE_ADMISSION',binding_sha256:held.binding_sha256};
    }else if(mode==='legacy_image'||mode==='legacy_query'){
        owner.createExperiment(null,{}, {},mode==='legacy_image'?input.legacy_image:input.legacy_query,{},null);
    }else if(mode==='direct_new'){
        owner.admitTypingPackages(wire,policy);
    }else if(mode==='unbound_image'){
        owner.createExperiment(null,{query_context:context},{supplied_admission_sha256:hash(expected)},image,null,{});
    }else{
        const admitted=owner.admitSuppliedTypingPackages(wire,policy,image,context,schemas,expected);
        if(['clone_token','mutated_image','mutated_context','mutated_policy','mutated_binding','missing_image_context','signature'].includes(mode)){
            const binding={supplied_admission_sha256:hash(expected)};
            if(mode==='mutated_image')image.compiler_options.skipLibCheck=!image.compiler_options.skipLibCheck;
            if(mode==='mutated_context')context.source_roots=['tests/other.ts'];
            if(mode==='mutated_policy')admitted.policy.pins['fixture-types']='9.9.9';
            if(mode==='mutated_binding')binding.supplied_admission_sha256='0'.repeat(64);
            const ts={version:'sentinel-no-compiler',createProgram(){programs++;throw Error('compiler_must_not_start');}};
            owner.createExperiment(ts,mode==='missing_image_context'?{}:{query_context:context},binding,image,null,
                mode==='clone_token'?{...admitted}:admitted,mode==='signature'?input.navigation:null);
        }
        result={status:'SUPPLIED_PACKAGE_BYTES_ADMITTED_NOT_IMAGE',files:admitted.entries.length,
            bytes:admitted.raw_bytes,binding_sha256:hash(expected)};
        wire.files[0].utf8Base64='changed after admission';
        result.detached=admitted.entries[0].raw.toString('base64')!=='changed after admission';
    }
}catch(error){result={status:'REFUSED',code:error.code||'unexpected',unexpected:error.code?null:error.message};}
const compilerLoaded=Object.keys(require.cache).some(p=>p.replaceAll('\\','/').includes('/node_modules/typescript/'));
Object.assign(result,{programs,payload_reads:payloadReads,compiler_loaded:compilerLoaded});
process.stdout.write(JSON.stringify(result));
