'use strict';
// Supplied-data checks and same-Program observations only. No filesystem/resolver owner.
const posix=require('node:path').posix;
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)
    &&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const sha=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const relative=value=>typeof value==='string'&&/^[A-Za-z0-9_@./-]+$/.test(value)
    &&value===posix.normalize(value)&&!value.startsWith('/')
    &&!value.split('/').some(part=>!part||part==='.'||part==='..');
const declaration=path=>path.endsWith('.d.ts')||path.endsWith('.d.cts');

function multifilePolicy(policy,refuse){
    if(!Number.isSafeInteger(policy.max_requirements)||policy.max_requirements<1
        ||!Array.isArray(policy.required_resolutions)||!policy.required_resolutions.length
        ||policy.required_resolutions.length>policy.max_requirements
        ||!Array.isArray(policy.required_program_paths)||!policy.required_program_paths.length
        ||new Set(policy.required_program_paths).size!==policy.required_program_paths.length
        ||policy.required_program_paths.some(path=>!relative(path)||!declaration(path)))
        refuse('multifile_requirements_refused');
    const seen=new Set();
    for(const row of policy.required_resolutions){
        if(!exact(row,['source','module','target','mode'])||!relative(row.source)||!relative(row.target)
            ||typeof row.module!=='string'||!row.module||/[\\\x00-\x20]/.test(row.module)
            ||!['import','require','unspecified'].includes(row.mode))refuse('multifile_requirements_refused');
        const key=JSON.stringify(row);
        if(seen.has(key))refuse('multifile_requirements_refused');
        seen.add(key);
    }
}

function multifileKind(path,refuse){
    if(path==='package.json')return 'package_manifest';
    if(declaration(path))return 'declaration';
    refuse('multifile_member_kind_refused');
}

function strictManifest(ts,text,refuse,checkBudget){
    const tree=ts.parseJsonText('package.json',text),pending=[tree];
    if(tree.parseDiagnostics.length)refuse('multifile_manifest_refused');
    while(pending.length){
        checkBudget();const node=pending.pop();
        if(ts.isObjectLiteralExpression(node)){
            const seen=new Set();
            for(const property of node.properties){
                if(!ts.isPropertyAssignment(property)||!ts.isStringLiteral(property.name)
                    ||property.name.text==='__proto__'||seen.has(property.name.text))
                    refuse('multifile_manifest_refused');
                seen.add(property.name.text);
            }
        }
        ts.forEachChild(node,child=>{pending.push(child);});
    }
    let value;try{value=JSON.parse(text);}catch{refuse('multifile_manifest_refused');}
    if(!value||typeof value!=='object'||Array.isArray(value))refuse('multifile_manifest_refused');
    return value;
}

function validateMultifilePackages(ts,files,policy,service){
    const {project,refuse,checkBudget}=service;
    multifilePolicy(policy,refuse);
    for(const [name,version] of Object.entries(policy.pins)){
        checkBudget();const root=project+'/node_modules/'+name+'/',entry=files.get(root+'package.json');
        if(!entry||entry.kind!=='package_manifest'
            ||![...files.values()].some(row=>row.package===name&&row.kind==='declaration'))
            refuse('multifile_manifest_missing');
        const value=strictManifest(ts,new TextDecoder('utf-8',{fatal:true,ignoreBOM:true})
            .decode(entry.raw).replace(/^\ufeff/,''),refuse,checkBudget);
        if(!Object.hasOwn(value,'name')||!Object.hasOwn(value,'version')
            ||value.name!==name||value.version!==version)refuse('multifile_package_identity_refused');
        // Entry conditions remain original manifest data for TypeScript, not a second resolver.
    }
    for(const path of policy.required_program_paths){
        if(files.get(project+'/'+path)?.kind!=='declaration')refuse('multifile_required_member_missing');
    }
    for(const row of policy.required_resolutions){
        if(files.get(project+'/'+row.target)?.kind!=='declaration')refuse('multifile_required_member_missing');
    }
}

function multifileContext(ts,records,context,service){
    const {project,refuse,checkBudget,hashObject}=service;
    if(!exact(context,['version','config_ref','source_roots','ambient_roots','project_manifest_ref'])
        ||context.version!=='v2-private-multifile-query-context')refuse('multifile_context_refused');
    const ref=context.project_manifest_ref,row=records.get(project+'/package.json');
    if(!exact(ref,['raw_sha256','host_sha256','bytes'])||!sha(ref.raw_sha256)||!sha(ref.host_sha256)
        ||!Number.isSafeInteger(ref.bytes)||ref.bytes<1||!row||row.role!=='auxiliary'
        ||row.raw_sha256!==ref.raw_sha256||row.host_sha256!==ref.host_sha256||row.size_bytes!==ref.bytes)
        refuse('multifile_project_manifest_identity');
    strictManifest(ts,row.hostText,refuse,checkBudget);
    return {legacy:{version:'v1-private-query-root-context',config_ref:context.config_ref,
        source_roots:context.source_roots,ambient_roots:context.ambient_roots},
        projectManifestRef:{...ref},contextSha256:hashObject(context)};
}

function moduleReference(ts,node){
    let literal=null,kind=null;
    if(ts.isImportDeclaration(node)){literal=node.moduleSpecifier;kind=node.importClause?'import':'side_effect_import';}
    else if(ts.isExportDeclaration(node)){literal=node.moduleSpecifier;kind='export';}
    else if(ts.isImportEqualsDeclaration(node)&&ts.isExternalModuleReference(node.moduleReference)){
        literal=node.moduleReference.expression;kind='import_equals';
    }else if(ts.isImportTypeNode(node)&&ts.isLiteralTypeNode(node.argument)){
        literal=node.argument.literal;kind='import_type';
    }
    return {literal,kind};
}

function observeMultifile(ts,program,records,packageFiles,policy,reads,query,service){
    const {project,refuse,hashObject,digest,checkBudget}=service;
    if(typeof program.getResolvedModuleFromModuleSpecifier!=='function'
        ||typeof program.getModeForUsageLocation!=='function')refuse('multifile_native_cache_unavailable');
    const resolutions=[],gaps=[],nativeTargets=[],resolvedNames=new Set();
    for(const path of policy.required_program_paths){
        if(!reads.get(project+'/'+path)||!program.getSourceFile(project+'/'+path))
            refuse('multifile_required_read_missing');
    }
    for(const file of program.getSourceFiles()){
        checkBudget();const source=records.get(file.fileName);
        if(!source||digest(file.text)!==source.host_sha256)refuse('multifile_source_text_changed');
        if(!file.fileName.startsWith(project+'/'))continue;
        const ref={source_path_sha256:digest(file.fileName),source_raw_sha256:source.raw_sha256,
            source_host_sha256:source.host_sha256};
        const nodes=[file];let jsx=false;
        for(const [kind,count] of [['path_reference',file.referencedFiles.length],
            ['type_reference',file.typeReferenceDirectives.length],['lib_reference',file.libReferenceDirectives.length]]){
            if(count)gaps.push({kind,source_path_sha256:ref.source_path_sha256,count});
        }
        while(nodes.length){
            checkBudget();const node=nodes.pop(),{literal,kind}=moduleReference(ts,node);
            if(ts.isJsxElement(node)||ts.isJsxSelfClosingElement(node)||ts.isJsxFragment(node))jsx=true;
            if(ts.isCallExpression(node)&&(node.expression.kind===ts.SyntaxKind.ImportKeyword
                ||ts.isIdentifier(node.expression)&&node.expression.text==='require'))
                gaps.push({kind:'dynamic_call',source_path_sha256:ref.source_path_sha256,count:1});
            if(literal&&ts.isStringLiteralLike(literal)){
                const resolved=program.getResolvedModuleFromModuleSpecifier(literal,file)?.resolvedModule;
                const nativeMode=program.getModeForUsageLocation(file,literal);
                const mode=nativeMode===ts.ModuleKind.ESNext?'import':nativeMode===ts.ModuleKind.CommonJS?'require':
                    nativeMode===undefined?'unspecified':null;
                if(mode===null)refuse('multifile_native_mode_unsupported');
                let target=null;
                if(resolved){
                    const held=records.get(resolved.resolvedFileName),actual=program.getSourceFile(resolved.resolvedFileName);
                    if(!held||!actual||digest(actual.text)!==held.host_sha256
                        ||!held.path.startsWith(project+'/')||packageFiles.has(held.path)
                        &&packageFiles.get(held.path).kind!=='declaration')refuse('multifile_resolved_target_unowned');
                    target={path_sha256:digest(held.path),raw_sha256:held.raw_sha256,host_sha256:held.host_sha256};
                    resolvedNames.add(literal.text);
                }
                const resolution={...ref,module_name_sha256:digest(literal.text),kind,
                    start_utf16:literal.getStart(file),end_utf16:literal.getEnd(),mode,
                    status:target?'resolved_to_owned':'no_file_resolution',target};
                resolutions.push(resolution);
                service.providerObserver?.observe(file,literal,kind,resolution);
                nativeTargets.push({source:file.fileName,module:literal.text,target:resolved?.resolvedFileName,mode});
            }
            ts.forEachChild(node,child=>{nodes.push(child);});
        }
        if(jsx)gaps.push({kind:'implicit_jsx_resolution',source_path_sha256:ref.source_path_sha256,count:1});
    }
    for(const required of policy.required_resolutions){
        if(!nativeTargets.some(row=>row.source===project+'/'+required.source&&row.module===required.module
            &&row.target===project+'/'+required.target&&row.mode===required.mode))
            refuse('multifile_required_resolution_missing');
    }
    const files=[...packageFiles].map(([path,entry])=>({path_sha256:digest(path),raw_sha256:entry.raw_sha256,
        host_sha256:entry.host_sha256,role:entry.kind,read_count:reads.get(path)||0,
        reported_source_file:!!program.getSourceFile(path)}));
    return {resolvedNames:[...resolvedNames],observation:{version:'v2-private-multifile-package-reads',
        status:'PRIVATE_MULTIFILE_READS_NOT_ADMITTED',package_policy_sha256:hashObject(policy),
        inventory_sha256:policy.inventory_sha256,files,resolutions,coverage_limits:gaps,
        complete_dependency_closure:false,
        project_manifest:{...query.projectManifestRef,read_count:reads.get(project+'/package.json')||0},
        required_resolutions_verified:policy.required_resolutions.length,
        production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false}};
}

module.exports={moduleReference,multifilePolicy,multifileKind,validateMultifilePackages,multifileContext,observeMultifile};
