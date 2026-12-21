'use strict';
// Explicit private metadata admission and same-Program observation. No IO or loader.
const exact=(v,ks)=>v&&typeof v==='object'&&!Array.isArray(v)
 &&Object.keys(v).length===ks.length&&ks.every(k=>Object.hasOwn(v,k));
const sha=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function freezeData(v){
 const work=[v];
 while(work.length){const x=work.pop();if(x&&typeof x==='object'&&!Object.isFrozen(x)){
  for(const child of Object.values(x))if(child&&typeof child==='object')work.push(child);
  Object.freeze(x);
 }}
 return v;
}
function providerExpected(policy,schemas,scope,hashObject){
 return {version:'v1-private-provider-symbol-expected',policy_sha256:hashObject(policy),
  ...Object.fromEntries(Object.entries(schemas).map(([k,v])=>[k+'_schema_sha256',hashObject(v)])),
  base_runtime_binding_sha256:scope.base_runtime_binding_sha256,supplied_admission_sha256:scope.supplied_admission_sha256,
  query_context_sha256:scope.query_context_sha256,image_policy_sha256:scope.image_policy_sha256,
  query_probe_binding_sha256:scope.query_probe_binding_sha256,compiler_version:scope.compiler_version,
  compiler_source_sha256:scope.compiler_source_sha256};
}
function prepareProviderInput(policy,schemas,scope,service){
 const value={version:'v1-private-provider-symbol-request',policy,schemas,expected:providerExpected(policy,schemas,scope,service.hashObject)};
 admitProviderInput(value,scope,service);
 return freezeData(JSON.parse(JSON.stringify(value)));
}
function admitProviderInput(input,scope,service){
 const {refuse,hashObject,bytes,checkBudget}=service;
 try{
  checkBudget();
  if(!exact(input,['version','policy','schemas','expected'])||input.version!=='v1-private-provider-symbol-request'
    ||!exact(input.schemas,['policy','request','expected','observation']))refuse('provider_input_refused');
  const {policy,schemas,expected}=input;
  if(Object.values(schemas).some(s=>s?.type!=='object'||s.additionalProperties!==false||!s.properties))
   refuse('provider_schema_refused');
  const actual=providerExpected(policy,schemas,scope,hashObject);
  if(!exact(expected,Object.keys(actual))||Object.entries(actual).some(([k,v])=>expected[k]!==v)
    ||typeof actual.compiler_version!=='string'||!actual.compiler_version
    ||Object.entries(actual).some(([k,v])=>k.endsWith('_sha256')&&!(k==='query_probe_binding_sha256'&&v===null)&&!sha(v)))
   refuse('provider_expected_refused');
  if(!exact(policy,Object.keys(schemas.policy.properties))
    ||Object.entries(schemas.policy.properties).some(([k,r])=>!Object.hasOwn(r,'const')||hashObject(r.const)!==hashObject(policy[k]))
    ||schemas.request.properties.version?.const!==input.version
    ||schemas.expected.properties.version?.const!==actual.version
    ||schemas.observation.properties.version?.const!=='v1-private-provider-symbol-observation')
   refuse('provider_policy_refused');
  if(policy.version!=='v1-private-provider-symbol-policy'||policy.default_enabled!==false
    ||policy.production_enabled!==false||policy.semantic_lineage!==false
    ||policy.source_scope!=='supplied_v7_package_declaration_sourcefile'||policy.selection!=='no_file_resolution'
    ||policy.phase!=='after_diagnostics_before_receipts'||policy.query_api!=='same_program_checker_getSymbolAtLocation'
    ||policy.alias_handling!=='observe_without_following'||policy.provenance!=='owned_current_program_declarations'
    ||policy.budget_owner!=='existing_image_limits'||!Array.isArray(policy.reference_kinds)||!policy.reference_kinds.length
    ||new Set(policy.reference_kinds).size!==policy.reference_kinds.length
    ||policy.reference_kinds.some(k=>!['import','side_effect_import','export'].includes(k)))
   refuse('provider_authority_refused');
  const size=bytes(input);if(size>scope.metadata_bytes)refuse('provider_metadata_budget');
  checkBudget();
  return freezeData({policy:JSON.parse(JSON.stringify(policy)),policy_sha256:actual.policy_sha256,
   binding_sha256:hashObject(expected),metadata_bytes:size});
 }catch(error){if(error?.code)throw error;refuse('provider_input_refused');}
}
function createProviderObserver(ts,program,records,packageFiles,admitted,service){
 const {refuse,digest,hashObject,checkBudget,charge}=service;
 let sourceFiles=program.getSourceFiles().slice(),fileMap=new Map(sourceFiles.map(f=>[f.fileName,f])),
  touched=new Map(),checker=null,disposed=false,finished=false;
 const rows=[],coverage=[],c={reference_rows_seen:0,eligible_literal_rows:0,checker_accessor_calls:0,
  symbol_queries_attempted:0,symbol_queries_completed:0,unavailable_rows:0,declaration_nodes_inspected:0,
  owned_declaration_rows:0,source_files_validated:0,source_stability_checks:0};
 const live=()=>{if(disposed||finished)refuse('provider_observer_disposed');checkBudget();};
 function touch(file){
  if(!file||fileMap.get(file.fileName)!==file)refuse('provider_declaration_unowned');
  const held=records.get(file.fileName);
  if(!held||typeof file.text!=='string')refuse('provider_declaration_unowned');
  if(!touched.has(file)){
   if(digest(file.text)!==held.host_sha256)refuse('provider_source_changed');
   touched.set(file,held);c.source_files_validated++;
  }
  return held;
 }
 function acquire(){
  if(checker)return checker;
  if(typeof program.getTypeChecker!=='function'||!Number.isSafeInteger(ts.SymbolFlags?.Module)
    ||!ts.SymbolFlags.Module||!Number.isSafeInteger(ts.SymbolFlags?.Alias)||!ts.SymbolFlags.Alias
    ||typeof ts.isExternalModule!=='function'||typeof ts.isSourceFile!=='function'||typeof ts.isModuleDeclaration!=='function')refuse('provider_api_unavailable');
  c.checker_accessor_calls++;checker=program.getTypeChecker();
  if(!checker||typeof checker.getSymbolAtLocation!=='function')refuse('provider_api_unavailable');
  return checker;
 }
 function observe(file,literal,kind,base){
  live();c.reference_rows_seen++;
  if(packageFiles.get(file.fileName)?.kind!=='declaration'||base.status!==admitted.policy.selection
    ||!admitted.policy.reference_kinds.includes(kind))return;
  c.eligible_literal_rows++;const held=touch(file);
  if(literal.getSourceFile()!==file||base.source_path_sha256!==digest(file.fileName)||base.kind!==kind
    ||base.target!==null||!['import','require','unspecified'].includes(base.mode)||base.source_raw_sha256!==held.raw_sha256
    ||base.source_host_sha256!==held.host_sha256||base.module_name_sha256!==digest(literal.text))
   refuse('provider_reference_changed');
  const start=literal.getStart(file),end=literal.getEnd();
  if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<0||end<=start||end>file.text.length
    ||base.start_utf16!==start||base.end_utf16!==end)refuse('provider_reference_changed');
  const row={source_path_sha256:base.source_path_sha256,source_raw_sha256:held.raw_sha256,
   source_host_sha256:held.host_sha256,module_name_sha256:base.module_name_sha256,reference_kind:kind,
   literal_span_utf16:{start,end},native_mode:base.mode,base_resolution_row_sha256:hashObject(base),
   symbol_query_state:'unavailable',declaration_evidence:'none_reported',declarations:[]};
  charge(row);
  if(file.parseDiagnostics?.length){row.symbol_query_state='source_parse_unavailable';c.unavailable_rows++;}
  else{
   let symbol;
   try{const current=acquire();c.symbol_queries_attempted++;symbol=current.getSymbolAtLocation(literal);c.symbol_queries_completed++;}
   catch(error){if(error?.code)throw error;refuse('provider_api_failed');}
   checkBudget();
   if(!symbol)c.unavailable_rows++;
   else{
    if(!Number.isSafeInteger(symbol.flags))refuse('provider_symbol_shape_refused');
    row.symbol_query_state=symbol.flags&ts.SymbolFlags.Alias?'alias_unfollowed':
     symbol.flags&ts.SymbolFlags.Module?'present_module':'present_non_module';
    const declarations=symbol.declarations===undefined?[]:symbol.declarations;
    if(!Array.isArray(declarations))refuse('provider_declaration_shape_refused');
    for(const node of declarations){
     live();c.declaration_nodes_inspected++;
     if(!node||typeof node.getSourceFile!=='function')refuse('provider_declaration_shape_refused');
     const file=node.getSourceFile(),record=touch(file),source=ts.isSourceFile(node);
     const start=source?0:node.getStart(file),end=source?file.text.length:node.getEnd();
     if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<0||end<start||end>file.text.length)
      refuse('provider_declaration_shape_refused');
     const declaration={source_path_sha256:digest(file.fileName),source_raw_sha256:record.raw_sha256,
      source_host_sha256:record.host_sha256,source_role:record.role,
      declaration_span_utf16:{start,end},declaration_form:source?'source_file':ts.isModuleDeclaration(node)?'module_declaration':'other_owned_node',
      source_file_external_module:ts.isExternalModule(file)};
     charge(declaration);row.declarations.push(declaration);c.owned_declaration_rows++;
    }
    if(row.declarations.length)row.declaration_evidence='owned_declarations';
   }
  }
  rows.push(row);
 }
 function finish(){
  live();const current=program.getSourceFiles();
  if(current.length!==sourceFiles.length||current.some((f,i)=>f!==sourceFiles[i]))refuse('provider_program_inventory_changed');
  for(const file of current){checkBudget();c.source_stability_checks++;
   const held=records.get(file.fileName);
   if(!held||digest(file.text)!==held.host_sha256)refuse('provider_source_changed');
  }
  const observation={version:'v1-private-provider-symbol-observation',status:'PRIVATE_SYMBOL_BINDING_NOT_ADMITTED',
   policy_sha256:admitted.policy_sha256,provider_symbol_binding_sha256:admitted.binding_sha256,
   diagnostic_snapshot_phase:'before_provider_symbol_observation',
   selection:{selected:c.eligible_literal_rows,omitted:c.reference_rows_seen-c.eligible_literal_rows},
   rows,counters:{...c},coverage_limits:coverage,
   production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false};
  charge({counters:observation.counters,selection:observation.selection});
  finished=true;return freezeData(observation);
 }
 function failureObservation(){return {version:'v1-private-provider-symbol-failure',status:'PRIVATE_PROVIDER_SYMBOL_REFUSAL_NOT_ADMITTED',
  provider_symbol_binding_sha256:admitted.binding_sha256,counters:{...c},
  production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false};}
 function dispose(){if(disposed)return;disposed=true;checker=null;fileMap.clear();touched.clear();sourceFiles.length=0;
  fileMap=null;touched=null;sourceFiles=null;program=null;records=null;packageFiles=null;ts=null;}
 return Object.freeze({observe,finish,failureObservation,dispose});
}
module.exports={admitProviderInput,prepareProviderInput,createProviderObserver,freezeData};
