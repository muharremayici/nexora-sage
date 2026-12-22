'use strict';
// Pure admission/observation for the existing image host. No resolver or filesystem owner.
const posix=require('node:path').posix;
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)
    &&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const sha=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const relative=value=>typeof value==='string'&&/^[A-Za-z0-9_./-]+$/.test(value)
    &&!value.startsWith('/')&&value===posix.normalize(value)
    &&!value.split('/').some(part=>part==='.'||part==='..'||!part);

function queryOptionsPolicy(policy,refuse,contextSchema='config/schemas/owned_query_context.schema.json'){
    const keys=['target','strict','jsx','esModuleInterop','module','moduleResolution','skipLibCheck',
        'allowImportingTsExtensions','noUncheckedIndexedAccess','exactOptionalPropertyTypes',
        'verbatimModuleSyntax','noEmit','baseUrl','paths'];
    const options=policy.compiler_options;
    if(!exact(options,keys)||options.strict!==true||options.noEmit!==true||options.baseUrl!=='.'
        ||['esModuleInterop','skipLibCheck','allowImportingTsExtensions','noUncheckedIndexedAccess',
            'exactOptionalPropertyTypes','verbatimModuleSyntax'].some(key=>typeof options[key]!=='boolean')
        ||['target','module','moduleResolution','jsx'].some(key=>typeof options[key]!=='string')
        ||policy.query_context_schema!==contextSchema
        ||policy.external_context_mode!=='observe_unowned_references'
        ||!exact(policy.config_declaration,['include','exclude']))refuse('query_config_policy_refused');
    const {include,exclude}=policy.config_declaration,paths=options.paths;
    if(!Array.isArray(include)||!include.length||!Array.isArray(exclude)
        ||include.some(name=>typeof name!=='string'||!name.endsWith('/**/*')||!relative(name.slice(0,-5)))
        ||exclude.some(name=>!relative(name))||!paths||typeof paths!=='object'||Array.isArray(paths)
        ||!Object.keys(paths).length||Object.keys(paths).length>policy.limits.source_files)
        refuse('query_config_policy_refused');
    for(const [name,targets] of Object.entries(paths)){
        const stars=(name.match(/\*/g)||[]).length;
        if(!/^[A-Za-z0-9@_-][A-Za-z0-9@_./*-]*$/.test(name)||stars>1
            ||!relative(name.replace('*','wildcard'))||!Array.isArray(targets)||!targets.length
            ||targets.length>policy.limits.source_files)refuse('query_alias_policy_refused');
        for(const target of targets){
            if(typeof target!=='string'||!target.startsWith('./')
                ||(target.match(/\*/g)||[]).length!==stars||!relative(target.slice(2).replace('*','wildcard')))
                refuse('query_alias_policy_refused');
        }
    }
}

function aliasKeys(name,paths){
    return Object.keys(paths).filter(key=>{
        const star=key.indexOf('*');
        return star<0?name===key:name.length>=key.length-1&&name.startsWith(key.slice(0,star))&&name.endsWith(key.slice(star+1));
    }).sort();
}

function queryExternalReference(name){
    return typeof name==='string'&&/^[A-Za-z0-9@_-][A-Za-z0-9@_./-]*$/.test(name)
        &&!name.split('/').some(part=>part==='.'||part==='..'||!part);
}

function admitQueryConfig(ts,records,policy,context,service){
    const {project,refuse,hashObject,checkBudget}=service,limit=policy.limits;
    const configPath=project+'/tsconfig.json',record=records.get(configPath);
    if(!exact(context,['version','config_ref','source_roots','ambient_roots'])
        ||context.version!=='v1-private-query-root-context'
        ||!exact(context.config_ref,['raw_sha256','host_sha256','bytes'])
        ||!sha(context.config_ref.raw_sha256)||!sha(context.config_ref.host_sha256)
        ||!record||record.role!=='auxiliary'||record.size_bytes!==context.config_ref.bytes
        ||record.raw_sha256!==context.config_ref.raw_sha256||record.host_sha256!==context.config_ref.host_sha256)
        refuse('query_config_identity_refused');
    const tree=ts.parseJsonText(configPath,record.hostText),pending=[tree];
    if(tree.parseDiagnostics.length)refuse('query_config_syntax_refused');
    let visited=0;
    while(pending.length){
        checkBudget();if(++visited>limit.auxiliary_file_bytes)refuse('query_config_ast_budget');
        const node=pending.pop();
        if(ts.isObjectLiteralExpression(node)){
            const names=new Set();
            for(const property of node.properties){
                if(property.name?.text==='__proto__')refuse('query_config_unsafe_key');
                if(!ts.isPropertyAssignment(property)||!ts.isStringLiteral(property.name)||names.has(property.name.text))
                    refuse('query_config_duplicate_key');
                names.add(property.name.text);
            }
        }
        ts.forEachChild(node,child=>{pending.push(child);});
    }
    const errors=[],config=ts.convertToObject(tree,errors);
    if(errors.length||!exact(config,['compilerOptions','include','exclude'])
        ||hashObject(config.compilerOptions)!==hashObject(policy.compiler_options)
        ||hashObject({include:config.include,exclude:config.exclude})!==hashObject(policy.config_declaration))
        refuse('query_config_shape_refused');
    const converted=ts.convertCompilerOptionsFromJson(config.compilerOptions,project,configPath);
    if(converted.errors.length)refuse('query_config_options_refused');
    if(!Array.isArray(context.source_roots)||!context.source_roots.length
        ||context.source_roots.length>limit.source_files||!Array.isArray(context.ambient_roots)
        ||context.ambient_roots.length>limit.auxiliary_files)refuse('query_root_context_refused');
    const roots=[...context.source_roots,...context.ambient_roots],seen=new Set(),rootNames=[];
    for(const [index,name] of roots.entries()){
        checkBudget();
        if(!relative(name)||seen.has(name.toLowerCase())
            ||!config.include.some(pattern=>name.startsWith(pattern.slice(0,-5)+'/'))
            ||config.exclude.some(prefix=>name===prefix||name.startsWith(prefix+'/')))
            refuse('query_root_context_refused');
        seen.add(name.toLowerCase());
        const path=project+'/'+name,row=records.get(path),source=index<context.source_roots.length;
        if(!row||row.role!==(source?'source':'auxiliary')||!source&&!name.endsWith('.d.ts'))
            refuse('query_root_missing_or_role');
        rootNames.push(path);
    }
    const ambient=[],augmentations=[],globalSources=[];
    for(const row of records.values()){
        if(row.role==='compiler'||!row.path.startsWith(project+'/')||row.path.startsWith(project+'/node_modules/')
            ||!/\.tsx?$/.test(row.path))continue;
        checkBudget();
        const file=ts.createSourceFile(row.path,row.hostText,ts.ScriptTarget.Latest,true);
        if(!ts.isExternalModule(file)){
            if(row.role==='auxiliary'&&row.path.endsWith('.d.ts'))ambient.push(row.path.slice(project.length+1));
            else if(row.role==='source')globalSources.push(row.path);
        }
        const nodes=[file];let count=0,augmentation=false;
        while(nodes.length){
            checkBudget();if(++count>limit.source_file_bytes)refuse('query_source_ast_budget');
            const node=nodes.pop();
            if(ts.isModuleDeclaration(node)&&(ts.isStringLiteral(node.name)||node.flags&ts.NodeFlags.GlobalAugmentation))augmentation=true;
            ts.forEachChild(node,child=>{nodes.push(child);});
        }
        if(augmentation)augmentations.push(row.path);
    }
    if(hashObject(ambient.sort())!==hashObject(context.ambient_roots.slice().sort())
        ||globalSources.some(path=>!rootNames.includes(path)))refuse('query_global_context_missing');
    return {config,configRef:{...context.config_ref},contextSha256:hashObject(context),rootNames,
        options:converted.options,optionsSha256:hashObject(converted.options),augmentations:augmentations.sort()};
}

function observeQueryConfig(ts,program,records,query,policy,ownedModules,service){
    const {project,refuse,hashObject,digest,checkBudget}=service;
    if(typeof program.getResolvedModuleFromModuleSpecifier!=='function')refuse('query_resolution_api_missing');
    if(hashObject(program.getRootFileNames())!==hashObject(query.rootNames)
        ||hashObject(program.getCompilerOptions())!==query.optionsSha256)refuse('query_effective_options_changed');
    if(query.augmentations.some(path=>!program.getSourceFile(path)))refuse('query_augmentation_context_missing');
    const aliases=[],unowned=[];
    for(const file of program.getSourceFiles()){
        if(!file.fileName.startsWith(project+'/')||file.fileName.startsWith(project+'/node_modules/'))continue;
        const row=records.get(file.fileName);
        if(!row||digest(file.text)!==row.host_sha256)refuse('query_program_source_changed');
        for(const node of file.statements){
            checkBudget();
            if(!ts.isImportDeclaration(node)&&!ts.isExportDeclaration(node))continue;
            const specifier=node.moduleSpecifier;
            if(!specifier||!ts.isStringLiteral(specifier))continue;
            const name=specifier.text,keys=aliasKeys(name,policy.compiler_options.paths);
            const ref={source_path_sha256:digest(file.fileName),source_host_sha256:row.host_sha256,
                module_name_sha256:digest(name),start_utf16:specifier.getStart(file),end_utf16:specifier.getEnd()};
            if(keys.length){
                const target=program.getResolvedModuleFromModuleSpecifier(specifier,file)?.resolvedModule?.resolvedFileName;
                const held=records.get(target);
                if(!held||!target.startsWith(project+'/')||target.startsWith(project+'/node_modules/')
                    ||!program.getSourceFile(target)||digest(program.getSourceFile(target).text)!==held.host_sha256)
                    refuse('query_alias_resolution_unowned');
                aliases.push({...ref,matching_keys_sha256:hashObject(keys),target_path_sha256:digest(target),
                    target_raw_sha256:held.raw_sha256,target_host_sha256:held.host_sha256});
            }else if(queryExternalReference(name)&&!ownedModules.includes(name))unowned.push(ref);
        }
    }
    const rootRef=path=>({path_sha256:digest(path),role:records.get(path).role,
        raw_sha256:records.get(path).raw_sha256,host_sha256:records.get(path).host_sha256});
    return {version:'v1-private-query-config-observation',status:'PRIVATE_QUERY_CONFIG_NOT_ADMITTED',
        config_ref:query.configRef,query_context_sha256:query.contextSha256,
        declared_options_sha256:hashObject(policy.compiler_options),effective_options_sha256:query.optionsSha256,
        config_declaration_sha256:hashObject(policy.config_declaration),root_files:query.rootNames.map(rootRef),
        augmentation_files:query.augmentations.map(rootRef),alias_resolutions:aliases,unowned_external_references:unowned,
        root_selection:'explicit_query_roots_not_full_include_scan',production_enabled:false,semantic_lineage:false,
        native_project_equivalent:false,cache_eligible:false};
}

module.exports={queryOptionsPolicy,queryExternalReference,admitQueryConfig,observeQueryConfig};
