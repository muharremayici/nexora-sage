'use strict';
// Supplied metadata and an invocation-local virtual-negative index. No IO or resolver.
const posix=require('node:path').posix;
const {moduleReference}=require('./owned_multifile_declarations.cjs');
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)
    &&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const sha=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);

function admitProbeInput(input,scope,service){
    const {refuse,hashObject,bytes,checkBudget}=service;
    try{
        checkBudget();
        if(!exact(input,['version','policy','schemas','expected'])
            ||input.version!=='v1-private-virtual-query-addon'
            ||!exact(input.schemas,['policy','request','expected','observation']))
            refuse('virtual_probe_input_refused');
        const {policy,schemas,expected}=input;
        if(Object.values(schemas).some(s=>!s?.properties||s.type!=='object'
            ||s.additionalProperties!==false))refuse('virtual_probe_schema_refused');
        const actual={version:'v1-private-virtual-query-expected',addon_policy_sha256:hashObject(policy),
            policy_schema_sha256:hashObject(schemas.policy),request_schema_sha256:hashObject(schemas.request),
            observation_schema_sha256:hashObject(schemas.observation),expected_schema_sha256:hashObject(schemas.expected),
            supplied_admission_sha256:scope.supplied_admission_sha256,
            query_context_sha256:scope.query_context_sha256,image_policy_sha256:scope.image_policy_sha256};
        if(!exact(expected,Object.keys(actual))||expected.version!==actual.version
            ||Object.entries(actual).some(([k,v])=>k!=='version'&&(!sha(expected[k])||expected[k]!==v)))
            refuse('virtual_probe_expected_refused');
        const rules=schemas.policy.properties;
        if(!exact(policy,Object.keys(rules))||Object.entries(rules).some(([key,rule])=>
            !Object.hasOwn(rule,'const')||hashObject(policy[key])!==hashObject(rule.const))
            ||schemas.expected.properties.version?.const!==actual.version
            ||schemas.request.properties.version?.const!==input.version
            ||schemas.observation.properties.version?.const!=='v1-private-virtual-query-observation')
            refuse('virtual_probe_policy_refused');
        if(policy.version!=='v1-private-declared-node-query-probes'||policy.scheme!=='node'
            ||policy.source_scope!=='admitted_package_declaration_sourcefile'
            ||policy.anchor_semantics!=='declared_root_taint_region'||policy.namespace!=='closed_virtual_slash'
            ||policy.result_semantics!=='owned_virtual_absence_only'||policy.budget_owner!=='existing_image_limits'
            ||policy.default_enabled!==false||policy.production_enabled!==false||policy.semantic_lineage!==false
            ||!Array.isArray(policy.operations)||!policy.operations.length
            ||policy.operations.some(k=>!['fileExists','readFile','directoryExists','getDirectories'].includes(k))
            ||!Array.isArray(policy.reference_kinds)||!policy.reference_kinds.length
            ||policy.reference_kinds.some(k=>!['import','side_effect_import','export','import_equals','import_type'].includes(k)))
            refuse('virtual_probe_authority_refused');
        const metadataBytes=bytes(input);
        if(metadataBytes>scope.metadata_bytes)refuse('virtual_probe_metadata_budget');
        checkBudget();
        return Object.freeze({policy:JSON.parse(JSON.stringify(policy)),
            policy_sha256:actual.addon_policy_sha256,binding_sha256:hashObject(expected),metadata_bytes:metadataBytes});
    }catch(error){
        if(error?.code)throw error;
        refuse('virtual_probe_input_refused');
    }
}

function createProbeIndex(ts,admitted,service){
    const {project,refuse,digest,hashObject,checkBudget,charge,hasOwnedPath}=service;
    const policy=admitted.policy,roots=new Set(),prefixes=new Set(),references=new Map(),queries=[];
    const counters={eligible_sourcefile_calls:0,parse_invalid_sourcefiles:0,ast_nodes_visited:0,
        literal_references_seen:0,node_references_seen:0};
    let disposed=false;
    const live=()=>{if(disposed)refuse('virtual_probe_index_disposed');checkBudget();};
    const ordinary=part=>/^[A-Za-z0-9_@.-]+$/.test(part)&&part!=='.'&&part!=='..';
    function rootOf(name){
        const prefix=policy.scheme+':';
        if(typeof name!=='string'||!name.startsWith(prefix))return null;
        const parts=name.slice(prefix.length).split('/');
        if(parts.some(p=>!p||!ordinary(p)||p.includes('@')))return null;
        return prefix+parts[0];
    }
    function register(file,record,packageEntry){
        live();
        if(packageEntry?.kind!=='declaration')return;
        counters.eligible_sourcefile_calls++;
        if(!record||file.fileName!==record.path||digest(file.text)!==record.host_sha256)
            refuse('virtual_probe_source_changed');
        if(file.parseDiagnostics.length){counters.parse_invalid_sourcefiles++;return;}
        const nodes=[file];
        while(nodes.length){
            live();const node=nodes.pop();counters.ast_nodes_visited++;
            const {literal,kind}=moduleReference(ts,node);
            if(literal&&ts.isStringLiteralLike(literal)&&policy.reference_kinds.includes(kind)){
                counters.literal_references_seen++;
                const root=rootOf(literal.text);
                if(root){
                    counters.node_references_seen++;
                    const reference={source_path_sha256:digest(file.fileName),source_raw_sha256:record.raw_sha256,
                        source_host_sha256:record.host_sha256,reference_kind:kind,
                        literal_span_utf16:Object.freeze({start:literal.getStart(file),end:literal.getEnd()}),
                        specifier_utf8_sha256:digest(literal.text),root_utf8_sha256:digest(root)};
                    const key=hashObject(reference);
                    if(!references.has(key)){
                        const additions=[];
                        for(let directory=posix.dirname(file.fileName);;directory=posix.dirname(directory)){
                            const prefix=posix.join(directory,'node_modules');
                            if(!prefixes.has(prefix))additions.push(prefix);
                            if(directory==='/')break;
                        }
                        // Retained spelling is charged even though only hashes leave this owner.
                        charge({reference,root:roots.has(root)?null:root,prefixes:additions});
                        references.set(key,Object.freeze(reference));roots.add(root);
                        for(const prefix of additions)prefixes.add(prefix);
                    }
                }
            }
            ts.forEachChild(node,child=>{nodes.push(child);});
        }
    }
    function classify(operation,candidate){
        live();
        if(!policy.operations.includes(operation)||typeof candidate!=='string'
            ||!candidate.startsWith('/')||candidate.startsWith('//')
            ||candidate!==posix.normalize(candidate)||/[\\\x00-\x1f%]/.test(candidate)
            ||candidate.split(':').length!==2)return false;
        const parts=candidate.slice(1).split('/');
        if(parts.some(p=>!p||p==='.'||p==='..'))return false;
        const colon=parts.findIndex(p=>p.includes(':'));
        if(colon<0||parts.some((p,i)=>i!==colon&&!ordinary(p)))return false;
        const region=parts[colon];let root=null;
        for(const known of roots){
            live();
            if(region===known||region.startsWith(known+'.')&&ordinary(region.slice(known.length+1))){
                root=known;break;
            }
        }
        if(root===null)return false;
        if(!candidate.startsWith(project+'/')){
            let ancestor=false;
            for(const prefix of prefixes){live();if(candidate.startsWith(prefix+'/')){ancestor=true;break;}}
            if(!ancestor)return false;
        }
        if(hasOwnedPath(candidate))refuse('virtual_probe_namespace_collision');
        const query=Object.freeze({operation,candidate_utf8_sha256:digest(candidate),
            root_utf8_sha256:digest(root),basis:'declared_root_taint_region_absence'});
        charge(query);queries.push(query);return true;
    }
    function snapshot(){
        live();
        return {version:'v1-private-virtual-query-observation',status:'PRIVATE_VIRTUAL_ABSENCE_NOT_ADMITTED',
            policy_sha256:admitted.policy_sha256,query_probe_binding_sha256:admitted.binding_sha256,
            references:[...references.values()],queries:queries.slice(),
            counters:{...counters,retained_references:references.size,indexed_roots:roots.size,classified_queries:queries.length},
            production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false};
    }
    return Object.freeze({register,classify,snapshot,dispose(){
        disposed=true;roots.clear();prefixes.clear();references.clear();queries.length=0;
    }});
}
module.exports={admitProbeInput,createProbeIndex};
