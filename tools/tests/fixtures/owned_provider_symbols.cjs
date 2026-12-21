'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const owner=require('../../core/ts_input_image_experiment.cjs');
const {admitProviderInput,createProviderObserver}=require('../../core/owned_provider_symbols.cjs');
const hashObject=owner.hashObject,sha=x=>crypto.createHash('sha256').update(x).digest('hex'),bytes=x=>Buffer.byteLength(JSON.stringify(x));
const mode=process.argv[2];let sameCaptureWireBytes=null;
const input=(()=>{const wire=fs.readFileSync(0,'utf8');
 if(mode==='same-capture')sameCaptureWireBytes=Buffer.byteLength(wire,'utf8');return JSON.parse(wire);})();
const refuse=code=>{throw new owner.ImageRefusal(code);};
function poisoned(fn){
 const restore=[];for(const key of ['readFileSync','writeFileSync','openSync','statSync','readdirSync','existsSync','realpathSync']){
  const old=fs[key];fs[key]=()=>{throw Error('fixture_io_forbidden');};restore.push(()=>{fs[key]=old;});
 }try{return fn();}finally{restore.reverse().forEach(f=>f());}
}

// Pure fixture accounting. The handoff records an owned lifetime barrier, never origin authority.
function sameCaptureNativeCost(value){
 const fail=code=>{const e=new Error(code);e.code=code;throw e;};
 const shape=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)
  &&Object.keys(obj).sort().join('|')===[...keys].sort().join('|');
 const fields=['wire_bytes','compiler_bytes','metadata_bytes','bridge_bytes','limit_bytes','handoff'];
 if(!shape(value,fields))fail('same_capture_cost_unknown');
 for(const key of fields.filter(k=>k!=='handoff'))
  if(!Number.isSafeInteger(value[key])||value[key]<(key==='bridge_bytes'?0:1))fail('same_capture_cost_unknown');
 const h=value.handoff;
 if(!shape(h,['version','phase','compiler_export_cleared','compiler_capsule_disposed',
              'python_raw_compiler_bytes','python_residual_bytes'])
  ||h.version!=='v1-private-same-capture-release'||h.phase!=='native_after_release'
  ||h.compiler_export_cleared!==true||h.compiler_capsule_disposed!==true
  ||h.python_raw_compiler_bytes!==0)fail('same_capture_release_unknown');
 if(!Number.isSafeInteger(h.python_residual_bytes)||h.python_residual_bytes<0)fail('same_capture_cost_unknown');
 // Four Node content forms remain conservative: decoded buffer, image raw/parser/host.
 const reserve=5*value.wire_bytes+4*value.compiler_bytes+2*value.metadata_bytes
  +2*value.bridge_bytes+h.python_residual_bytes;
 if(!Number.isSafeInteger(reserve))fail('same_capture_cost_unknown');
 const cost={phase:h.phase,wire_bytes:value.wire_bytes,compiler_bytes:value.compiler_bytes,
  python_raw_compiler_bytes:h.python_raw_compiler_bytes,python_residual_bytes:h.python_residual_bytes,
  reserve_bytes:reserve,limit_bytes:value.limit_bytes};
 if(reserve>value.limit_bytes){const e=new Error('same_capture_phase_budget');e.code='same_capture_phase_budget';
  e.phase_cost=cost;throw e;}
 return cost;
}

// New mode only: a controlled caller of existing owners, never product admission.
function runSameCaptureComposition(input){
 const assert=require('node:assert/strict'),core=require('../../core/owned_provider_context_brief.cjs');
 const clone=v=>JSON.parse(JSON.stringify(v)),root=path.resolve(__dirname,'../../..'),prefix='/__sage_ts_image__/project/';
 const p=input.packet,b=input.bridge,settings=input.settings,limit=p.image_policy.limits;
 const read=rel=>JSON.parse(fs.readFileSync(path.join(root,rel),'utf8'));
 const policy=settings.private_provider_context_brief,
  schemas=Object.fromEntries(Object.entries(policy.schemas).map(([k,v])=>[k,read(v)])),
  filePolicy=settings.private_provider_context_file_view,
  fileSchemas=Object.fromEntries(Object.entries(filePolicy.schemas).map(([k,v])=>[k,read(v)]));
 let stage='bridge_preflight',programs=0,replays=0,completed=0,fallbacks=0,resolvers=0,sourceParses=0,instance,disposed=false;
 const checks=[],refusals=[],phases={},restore=[];
 const fail=code=>{const e=new Error(code);e.code=code;throw e;};
 const requireFact=(value,code)=>{if(!value)fail(code);};
 const check=(id,fn)=>{fn();checks.push({id,status:'PASS'});};
 function denied(id,fn,code){
  assert.throws(fn,e=>e.code===code);refusals.push({id,code});checks.push({id,status:'PASS'});
 }
 function bridge(value){
  const c=value.capture,o=value.oracle,m=value.mapping,a=value.atlas.MAIN,commit=value.commit;
  requireFact(value.version==='v1-private-same-capture-fixture'&&c&&o&&m,'same_capture_shape');
  requireFact(hashObject(c)===value.capture_sha256,'same_capture_capture_binding');
  requireFact(c.root_sha256===o.root_sha256&&c.project_key===o.project_key&&c.project_key==='MAIN'
   &&sha(a.project.root)===o.root_sha256&&m.root_sha256===o.root_sha256,'same_capture_root');
  requireFact(m.source_plane==='ordinary_source'&&m.source_key==='tests/query.ts'
   &&m.parser_virtual_path===settings.private_owned_text_bridge.virtual_file
   &&m.image_virtual_path===prefix+m.source_key,'same_capture_mapping');
  requireFact(Array.isArray(c.files)&&c.files.length===6&&new Set(c.files.map(x=>x.path)).size===6
   &&hashObject(c.files)===hashObject(o.files)&&Object.keys(c.reads).length===6
   &&c.files.every(row=>c.reads[row.path]===1),'same_capture_roster');
  const src=c.files.find(row=>row.path===m.source_key),file=a.files[m.source_key];
  requireFact(src?.role==='source'&&file?.hash===src.raw_sha256&&file.canonical_file_path===true
   &&file.parser_evidence?.status==='observed','same_capture_atlas_source');
  const auxiliary=a.typescript_auxiliary_inputs;
  requireFact(auxiliary?.status==='captured'&&auxiliary.omitted_files===0
   &&hashObject(auxiliary)===c.auxiliary_context_sha256&&Object.keys(auxiliary.files).length===5
   &&c.files.filter(row=>row.role==='auxiliary').every(row=>{
    const held=auxiliary.files[row.path];return held?.canonical_file_path===true&&held.status==='ok'
     &&held.raw_sha256===row.raw_sha256&&held.host_text_sha256===row.host_sha256&&held.size_bytes===row.bytes;
   }),'same_capture_auxiliary');
  const parentExpected=input.parent_expected;
  requireFact(parentExpected&&commit.state==='complete'&&commit.atlas_sha256===hashObject(value.atlas)
   &&hashObject(commit)===parentExpected.commit_sha256&&commit.atlas_sha256===parentExpected.atlas_sha256
   &&commit.snapshot_id===parentExpected.snapshot_id&&value.validation_sha256===parentExpected.validation_sha256
   &&p.binding.atlas_sha256===commit.atlas_sha256&&p.binding.atlas_snapshot_id===commit.snapshot_id,'same_capture_commit');
  requireFact(/^[a-f0-9]{64}$/.test(value.validation_sha256)&&/^[a-f0-9]{64}$/.test(value.parser_payload_sha256),
   'same_capture_parent_validation');
  return src;
 }
 function guardCost(wire,compiler,ceiling){
  return sameCaptureNativeCost({wire_bytes:wire,compiler_bytes:compiler,metadata_bytes:limit.metadata_bytes,
   bridge_bytes:bytes(b),limit_bytes:ceiling,handoff:input.handoff}).reserve_bytes;
 }
 function projections(result,verified){
  const resolutions=new Map(result.package_observation.resolutions.map(row=>[hashObject(row),row]));
  const c={version:'v1-private-provider-context-carrier',parent_view_sha256:verified.binding.view_sha256,
   image_sha256:result.image_sha256,envelope_sha256:result.envelope_sha256,
   package_read_receipt_sha256:result.package_read_receipt_sha256,query_config_receipt_sha256:result.query_config_receipt_sha256,
   provider_symbol_receipt_sha256:result.provider_symbol_receipt_sha256,package_policy_sha256:hashObject(p.package_policy),
   inventory_sha256:p.package_policy.inventory_sha256,provider_observation:result.provider_symbol_observation,
   source_files:result.source_files,package_files:result.package_observation.files,
   selected_base_rows:result.provider_symbol_observation.rows.map(row=>resolutions.get(row.base_resolution_row_sha256)),
   uri_status:null,uri_receipt_sha256:null};
  const request={version:'v1-private-provider-context-request',package_policy_json:JSON.stringify(p.package_policy),
   module_labels:[{sha256:sha('ambient-token'),label:'ambient-token'}],file_labels:[],presentation:{max_groups:10}};
  const expected={version:'v1-private-provider-context-expected',metadata_bytes:limit.metadata_bytes,
   ...Object.fromEntries(Object.entries(schemas).map(([k,v])=>[k+'_schema_sha256',hashObject(v)])),policy_sha256:hashObject(policy),
   ...Object.fromEntries(['parent_view_sha256','image_sha256','envelope_sha256','provider_symbol_receipt_sha256','package_policy_sha256'].map(k=>[k,c[k]])),
   carrier_sha256:hashObject(c),request_sha256:hashObject(request)};
  const full=core.projectProviderContext(...[c,request,expected,policy,schemas].map(v=>JSON.stringify(v)),limit.metadata_bytes);
  const observation=full.observation,inventory=result.source_files;
  function fileView(source){
   const fschemas={...fileSchemas,provider_observation:schemas.observation,source_files:schemas.carrier.properties.source_files};
   const req={version:filePolicy.request_version,expected_full_observation_sha256:hashObject(observation),
    expected_parent_view_sha256:observation.binding.parent_view_sha256,expected_source_inventory_sha256:hashObject(inventory),
    source_path_sha256:sha(prefix+source),source_label:null,presentation:{max_groups:10,max_occurrences:10}};
   const exp={version:filePolicy.expected_version,metadata_bytes:limit.metadata_bytes,
    parent_view_sha256:observation.binding.parent_view_sha256,full_observation_sha256:hashObject(observation),
    source_inventory_sha256:hashObject(inventory),request_sha256:hashObject(req),policy_sha256:hashObject(filePolicy),
    ...Object.fromEntries(Object.entries(fschemas).map(([k,v])=>[k+'_schema_sha256',hashObject(v)]))};
   return core.projectProviderContextFile(...[observation,inventory,req,exp,filePolicy,fschemas].map(v=>JSON.stringify(v)),limit.metadata_bytes);
  }
  const query=fileView('tests/query.ts'),pack=fileView('node_modules/fixture-types/index.d.ts');
  requireFact(query.observation.source_observed===true&&query.observation.counts.source_selected===0,'same_capture_query_not_empty');
  requireFact(pack.observation.source_observed===true&&pack.observation.counts.source_selected>0,'same_capture_package_not_observed');
  const metadata=bytes({c,request,expected,policy,schemas,filePolicy,fileSchemas,full,query,pack});
  requireFact(metadata<=limit.metadata_bytes,'same_capture_projection_metadata_budget');
  phases.projections=metadata;return {full,query,pack};
 }


 let output;
 try{
  const source=bridge(b);
  check('six_first_read_inputs_and_validated_parent',()=>assert.equal(Object.values(b.capture.reads).reduce((a,n)=>a+n,0),6));
  for(const [id,mutate,code] of [
   ['foreign_root',x=>{x.mapping.root_sha256='0'.repeat(64);},'same_capture_root'],
   ['wrong_source_plane',x=>{x.mapping.source_plane='declaration_header';},'same_capture_mapping'],
   ['stale_virtual_mapping',x=>{x.mapping.image_virtual_path=prefix+'other.ts';},'same_capture_mapping'],
   ['missing_capture',x=>{x.capture.files.pop();x.capture_sha256=hashObject(x.capture);},'same_capture_roster'],
   ['duplicate_capture',x=>{x.capture.files.push(x.capture.files[0]);x.capture_sha256=hashObject(x.capture);},'same_capture_roster'],
   ['foreign_atlas_commit',x=>{x.commit.atlas_sha256='0'.repeat(64);},'same_capture_commit']
  ]){const changed=clone(b);mutate(changed);denied(id,()=>bridge(changed),code);}
  stage='native_cost';
  phases.reserved=guardCost(sameCaptureWireBytes,b.compiler_inventory.bytes,limit.image_bytes);
  stage='compiler_preflight';
  const tsPath=require.resolve('typescript',{paths:[path.join(root,'tools/engines')]}),compilerSha=sha(fs.readFileSync(tsPath)),ts=require(tsPath);
  requireFact(compilerSha===p.binding.compiler_source_sha256&&ts.version===p.binding.compiler_version,'same_capture_compiler_identity');
  const compilerEntries=p.compiler_files.map(row=>{
   const raw=Buffer.from(row.utf8Base64,'base64'),expected=b.compiler_inventory.files[row.name];
   requireFact(expected&&sha(raw)===expected.sha256&&sha(raw.toString('utf8').replace(/^\ufeff/,''))===expected.host_text_sha256,
    'same_capture_compiler_input');
   return {path:'/__sage_ts_image__/compiler/'+row.name,role:'compiler',raw};
  });
  const compilerBytes=compilerEntries.reduce((n,row)=>n+row.raw.length,0);
  requireFact(compilerBytes===b.compiler_inventory.bytes&&new Set(compilerEntries.map(row=>row.path)).size===compilerEntries.length
   &&compilerEntries.length===Object.keys(b.compiler_inventory.files).length,'same_capture_compiler_inventory');
  requireFact(guardCost(sameCaptureWireBytes,compilerBytes,limit.image_bytes)===phases.reserved,'same_capture_cost_unknown');
  denied('unknown_phase_cost',()=>guardCost(undefined,compilerBytes,limit.image_bytes),'same_capture_cost_unknown');
  denied('over_budget_before_program',()=>guardCost(sameCaptureWireBytes,compilerBytes,1),'same_capture_phase_budget');
  const api=new Proxy(ts,{get(o,key){
   if(key==='resolveModuleName')return()=>{resolvers++;fail('same_capture_independent_resolver');};
   if(key==='createSourceFile')return(...args)=>{sourceParses++;return ts.createSourceFile(...args);};
   if(key==='createProgram')return options=>{programs++;requireFact(programs===1,'same_capture_second_program');
    const value=ts.createProgram(options);completed++;return value;};
   return Reflect.get(o,key);
  }});
  stage='supplied_admission';
  const admitted=owner.admitSuppliedTypingPackages(p.packages,p.package_policy,p.image_policy,p.context,p.schemas,p.expected);
  const entries=p.files.map(row=>({path:prefix+row.path,role:row.role,raw:Buffer.from(row.utf8Base64,'base64')}));
  entries.push({path:prefix+'tsconfig.json',role:'auxiliary',raw:Buffer.from(p.config_base64,'base64')},
   {path:prefix+'package.json',role:'auxiliary',raw:Buffer.from(p.project_manifest_base64,'base64')},
   ...compilerEntries,...admitted.entries.map(({path,role,raw})=>({path,role,raw})));
  for(const row of entries.filter(x=>x.role!=='compiler')){
   const expected=b.oracle.files.find(x=>prefix+x.path===row.path);
   requireFact(expected&&expected.bytes===row.raw.length&&expected.raw_sha256===sha(row.raw),'same_capture_source_transport');
  }
  for(const object of [fs,ts.sys])for(const key of object===fs?['readFileSync','openSync','statSync','readdirSync','existsSync','realpathSync']:
   ['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath']){
   const old=object[key];object[key]=()=>{fallbacks++;fail('same_capture_live_fallback');};restore.push(()=>{object[key]=old;});
  }
  const args=[api,{entries,namespace_complete:true,query_context:p.context},p.binding,p.image_policy,null,admitted,null,null,p.provider,
   'v1-private-held-provider-source-role-view'];
  denied('cloned_process_local_admission',()=>{const changed=[...args];changed[5]={...admitted};owner.createExperiment(...changed);},
   'supplied_image_binding_refused');
  requireFact(programs===0,'same_capture_preflight_program');
  stage='image_construction';instance=owner.createExperiment(...args);
  const image=clone(instance.summary),expectedRole=JSON.stringify({image_sha256:image.image_sha256,envelope_sha256:image.envelope_sha256});
  // All expectations here exist before result/replay. No native output supplies them.
  const nativeExpected={version:'v2-private-query-receipt-expected',metadata_bytes:limit.metadata_bytes,
   image_sha256:image.image_sha256,envelope_sha256:image.envelope_sha256,query_probe_binding_sha256:null,
   required_path_sha256:[sha(prefix+'tests/query.ts'),sha(prefix+'src/types.d.ts'),
    ...p.package_policy.required_program_paths.map(name=>sha(prefix+name))],
   provider_expected:clone(p.provider.expected),expected_schema:p.provider.schemas.expected,observation_schema:p.provider.schemas.observation};
  const pinnedExpected=hashObject(nativeExpected),pinnedBinding=clone(p.binding);
  stage='held_source_role';const role=instance.observeSourceRole(sha(prefix+'tests/query.ts'),expectedRole,limit.metadata_bytes);
  check('held_raw_parser_host_roles',()=>{
   assert.equal(role.input_role,'source');for(const key of ['raw_sha256','parser_sha256','host_sha256'])assert.equal(role[key],source[key]);
   assert.equal(role.size_bytes,source.bytes);assert.notEqual(role.raw_sha256,role.host_sha256);assert.equal(programs,0);
  });
  stage='native_replay';replays++;const result=instance.replay(pinnedBinding);
  requireFact(programs===1&&completed===1&&replays===1,'same_capture_program_count');
  const parentIdentity=hashObject(result),resultWire=JSON.stringify(result),expectedWire=JSON.stringify(nativeExpected);
  requireFact(hashObject(nativeExpected)===pinnedExpected,'same_capture_expected_changed');
  requireFact(result.provider_symbol_observation.rows.length>0,'same_capture_provider_empty');
  const selected=new Set(result.source_files.map(row=>row.path_sha256));
  check('native_source_membership_and_package_plane',()=>{
   assert(selected.has(sha(prefix+'tests/query.ts')));
   assert(result.provider_symbol_observation.rows.every(row=>row.source_path_sha256===sha(prefix+'node_modules/fixture-types/index.d.ts')));
  });
  instance.dispose();disposed=true; // No image/Program access in metadata projection.
  stage='receipt_verification';
  const verified=core.verifyProviderReceipt(resultWire,expectedWire,limit.metadata_bytes);
  check('prebound_expected_and_original_result',()=>{
   assert.equal(verified.binding.view_sha256,parentIdentity);assert.equal(verified.binding.verification_expected_sha256,pinnedExpected);
   assert.equal(verified.binding.provider_expected_sha256,hashObject(p.provider.expected));
  });
  phases.verifier=verified.cost.logical_charge_bytes;
  denied('corrupt_provider_receipt',()=>{const changed=clone(result);changed.provider_symbol_receipt_sha256='0'.repeat(64);
   core.verifyProviderReceipt(JSON.stringify(changed),expectedWire,limit.metadata_bytes);},'receipt_provider_refused');
  denied('foreign_expected_image',()=>{const changed=clone(nativeExpected);changed.image_sha256='0'.repeat(64);
   core.verifyProviderReceipt(resultWire,JSON.stringify(changed),limit.metadata_bytes);},'receipt_context_refused');
  stage='brief_and_file_views';const views=projections(result,verified);
  check('query_empty_and_package_nonempty_are_separate',()=>{
   assert.equal(views.query.observation.counts.source_selected,0);assert(views.pack.observation.counts.source_selected>0);
   assert.equal(views.pack.observation.source_grounded_for_inspection,false);
  });
  check('no_admission_or_post_receipt_program',()=>{
   for(const value of [role,verified,views.full.observation,views.query.observation,views.pack.observation])
    for(const key of ['production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority',
     'origin_authenticated','snapshot_bound','source_grounded_for_inspection','one_shot_edit_ready','mutation_proposed'])
     if(Object.hasOwn(value,key))assert.equal(value[key],false);
   assert.equal(hashObject(result),parentIdentity);assert.equal(programs,1);assert.equal(fallbacks,0);assert.equal(resolvers,0);
  });
  requireFact(phases.verifier<=limit.metadata_bytes&&phases.projections<=limit.metadata_bytes,'same_capture_post_metadata_budget');
  output={status:'PRIVATE_SAME_CAPTURE_COMPOSITION_VERIFIED_NOT_ADMITTED',stage:'complete',checks,refusals,
   native_programs:programs,native_programs_completed:completed,native_replays:replays,native_source_parse_calls:sourceParses,
   parser_counts:b.parser_cost.counters.counts,capture_file_reads:Object.values(b.capture.reads).reduce((a,n)=>a+n,0),
   query_selected:views.query.observation.counts.source_selected,package_selected:views.pack.observation.counts.source_selected,
   parent_view_sha256:parentIdentity,prebound_expected_sha256:pinnedExpected,capture_sha256:b.capture_sha256,
   physical_fallbacks:fallbacks,independent_resolvers:resolvers,phases,
   cost_basis:'conservative_logical_forms_and_component_guards_not_heap_or_peak',
   current_target_primary:'unavailable',product_coordinator_implemented:false,
   production_enabled:false,semantic_lineage:false,cache_eligible:false,origin_authenticated:false,publication_authority:false};
 }catch(e){output={status:'REFUSED',stage,code:e.code||'same_capture_assertion_or_unexpected',
  error_message_sha256:sha(String(e.message)),phase_cost:e.phase_cost??null,
  provider_failure_counters:e.provider_symbol_failure_observation?.counters??null,checks,refusals,native_programs:programs,native_programs_completed:completed,
  native_replays:replays,physical_fallbacks:fallbacks,independent_resolvers:resolvers,phases,
  production_enabled:false,origin_authenticated:false,publication_authority:false};}
 finally{
  try{if(instance){instance.dispose();disposed=true;
    denied('disposed_source_role_unavailable',()=>instance.observeSourceRole(sha(prefix+'tests/query.ts'),'{}',1),'image_disposed');}}
  catch(e){if(output?.status!=='REFUSED')output={...output,status:'REFUSED',stage:'cleanup',code:e.code||'same_capture_cleanup'};
   else output.cleanup_code=e.code||'same_capture_cleanup';}
  for(const undo of restore.reverse())undo();
 }
 output.image_disposed=disposed;return output;
}
if(mode==='same-capture'){
 process.stdout.write(JSON.stringify(runSameCaptureComposition(input)));
}else if(mode==='same-capture-budget'){
 const results=poisoned(()=>input.cases.map(row=>{
  try{return {id:row.id,status:'BOUNDED_METADATA_ONLY',cost:sameCaptureNativeCost(row.value)};}
  catch(e){return {id:row.id,status:'REFUSED',code:e.code||'unexpected',phase_cost:e.phase_cost??null};}
 }));
 process.stdout.write(JSON.stringify({results,programs:0,compiler_loaded:false,production_enabled:false}));
}else if(mode==='pre-expectation'){
 const assert=require('node:assert/strict'),tsPath=require.resolve('typescript',{paths:[path.join(path.resolve(__dirname,'../../..'),'tools/engines')]}),ts=require(tsPath),compilerSha=sha(fs.readFileSync(tsPath));
 const results=[],owned=[],observations={};let programCalls=0,queryCalls=0,apiAttempts=0,decoderAttempts=0,querying=false;
 const clone=v=>JSON.parse(JSON.stringify(v)),canonical=v=>Array.isArray(v)?'['+v.map(canonical).join(',')+']':v&&typeof v==='object'?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}':JSON.stringify(v);
 function check(id,fn){if(input.only_control&&input.only_control!==id)return;try{fn();results.push({id,status:'PASS'});}catch(e){results.push({id,status:'FAIL',code:e.code||'assertion'});}}
 function rejects(id,fn,code){check(id,()=>{let actual;try{fn();}catch(e){actual=e.code||'untyped';}if(input.only_control)observations.refusal={expected:code,observed:actual||'not_refused'};assert.equal(actual,code);});}
 function make(options={}){
  const p=clone(input.packet),schemas=clone(input.provider_schemas),policy=clone(input.provider_policy);
  for(const [key,value] of Object.entries(options.limits||{})){p.image_policy.limits[key]=value;p.schemas.image.properties.limits.properties[key].const=value;}
  if(options.missing)p.context.source_roots.push('tests/missing.ts');
  p.expected.image_policy_sha256=hashObject(p.image_policy);p.expected.image_schema_sha256=hashObject(p.schemas.image);p.expected.query_context_sha256=hashObject(p.context);
  Object.assign(p.binding,{policy_sha256:hashObject(p.image_policy),query_context_sha256:hashObject(p.context),supplied_admission_sha256:hashObject(p.expected),compiler_version:ts.version,compiler_source_sha256:compilerSha});
  if(options.pinSize)schemas.observation.description='x'.repeat(options.pinSize);
  const scope={base_runtime_binding_sha256:hashObject(p.binding),supplied_admission_sha256:hashObject(p.expected),query_context_sha256:hashObject(p.context),image_policy_sha256:hashObject(p.image_policy),query_probe_binding_sha256:null,compiler_version:ts.version,compiler_source_sha256:compilerSha};
  const request={version:'v1-private-provider-symbol-request',policy,schemas,expected:{version:'v1-private-provider-symbol-expected',policy_sha256:hashObject(policy),...Object.fromEntries(Object.entries(schemas).map(([k,v])=>[k+'_schema_sha256',hashObject(v)])),...scope}};
  const admitted=owner.admitSuppliedTypingPackages(p.packages,p.package_policy,p.image_policy,p.context,p.schemas,p.expected),prefix='/__sage_ts_image__/project/';
  const entries=p.files.map(row=>({path:prefix+row.path,role:row.role,raw:Buffer.from(row.utf8Base64,'base64')}));
  entries.push({path:prefix+'tsconfig.json',role:'auxiliary',raw:Buffer.from(p.config_base64,'base64')},{path:prefix+'package.json',role:'auxiliary',raw:Buffer.from(p.project_manifest_base64,'base64')},...admitted.entries.map(({path,role,raw})=>({path,role,raw})));
  const api=new Proxy(ts,{get(o,key){if(querying){apiAttempts++;throw Error('query_compiler_access');}if(key==='createProgram')return()=>{programCalls++;throw Error('forbidden_program');};return Reflect.get(o,key);}});
  const image=owner.createExperiment(api,{entries,namespace_complete:true,query_context:p.context},p.binding,p.image_policy,null,admitted,null,null,options.noProvider?null:request,options.default?null:'v1-private-held-provider-source-role-view');owned.push(image);
  return {image,packet:p,request,limit:p.image_policy.limits};
 }
 function query(v,cap=v.limit.metadata_bytes){queryCalls++;const old=TextDecoder.prototype.decode;TextDecoder.prototype.decode=function(){decoderAttempts++;throw Error('query_decode');};querying=true;
  try{return poisoned(()=>v.image.prepareProviderReceiptExpected(cap));}finally{querying=false;TextDecoder.prototype.decode=old;}}
 function deepFrozen(v){if(v&&typeof v==='object'){assert(Object.isFrozen(v));Object.values(v).forEach(deepFrozen);}}
 try{
  const base=make(),out=input.only_control?null:query(base);if(out)observations.positive=out;
  check('actual_image_and_envelope_before_replay',()=>{assert.equal(out.expected.image_sha256,base.image.summary.image_sha256);assert.equal(out.expected.envelope_sha256,base.image.summary.envelope_sha256);assert.equal(out.native_expected_frame_sha256,hashObject(out.expected));assert.equal(programCalls,0);});
  check('provider_schema_and_compiler_roles',()=>{assert.equal(out.expected.provider_expected.compiler_version,ts.version);assert.equal(out.expected.provider_expected.compiler_source_sha256,compilerSha);assert.equal(hashObject(out.expected.expected_schema),out.expected.provider_expected.expected_schema_sha256);assert.equal(hashObject(out.expected.observation_schema),out.expected.provider_expected.observation_schema_sha256);assert.equal(out.expected.query_probe_binding_sha256,null);});
  check('required_roots_from_actual_held_context',()=>{const expected=[...new Set([...base.packet.context.source_roots,...base.packet.context.ambient_roots,...base.packet.package_policy.required_program_paths])].map(x=>sha('/__sage_ts_image__/project/'+x)).sort();assert.deepEqual(out.expected.required_path_sha256,expected);});
  check('detached_and_frozen_no_authority_promotion',()=>{deepFrozen(out);for(const k of ['origin_authenticated','program_executed','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority'])assert.equal(out[k],false);});
  check('caller_request_mutation_cannot_relabel_expected',()=>{base.request.expected.compiler_source_sha256='0'.repeat(64);base.request.schemas.observation.description='changed';assert.equal(query(base).native_expected_frame_sha256,out.native_expected_frame_sha256);});
  check('default_absent_without_explicit_view',()=>assert.equal(make({default:true}).image.prepareProviderReceiptExpected,undefined));
  check('absent_without_actual_provider_admission',()=>assert.equal(make({noProvider:true}).image.prepareProviderReceiptExpected,undefined));
  for(const cap of [0,-1,true,1.5,null,{},NaN,Infinity,base.limit.metadata_bytes+1])rejects('invalid_remaining_'+String(cap),()=>query(base,cap),'provider_expectation_input_refused');
  check('live_argument_getter_never_runs',()=>{let reads=0;const v={valueOf(){reads++;return 1;}};assert.throws(()=>query(base,v),e=>e.code==='provider_expectation_input_refused');assert.equal(reads,0);});
  rejects('extra_argument_refused',()=>base.image.prepareProviderReceiptExpected(base.limit.metadata_bytes,'extra'),'provider_expectation_input_refused');
  rejects('remaining_budget_refusal',()=>query(base,1),'provider_expectation_budget');
  rejects('retained_pin_before_clone_budget',()=>make({pinSize:600000}),'provider_expectation_pin_budget');
  rejects('owner_metadata_limit_not_replaced',()=>query(make({limits:{metadata_bytes:base.image.summary.metadata_bytes+20}})),'provider_expectation_budget');
  rejects('whole_image_limit_not_replaced',()=>query(make({limits:{image_bytes:base.image.summary.content_bytes+base.image.summary.metadata_bytes+20}})),'provider_expectation_budget');
  rejects('missing_declared_root_is_not_guessed',()=>query(make({missing:true})),'query_root_missing_or_role');
  check('exact_allowance_and_one_byte_below',()=>{let cap=out.cost.additional_metadata_bytes,value;for(let i=0;i<20;i++){value=query(base,cap);if(value.cost.additional_metadata_bytes===cap)break;cap=value.cost.additional_metadata_bytes;}assert.equal(value.cost.additional_metadata_bytes,cap);assert.throws(()=>query(base,cap-1),e=>e.code==='provider_expectation_budget');});
  check('full_logical_charge_and_frame_roles',()=>{const c=out.cost;assert.equal(c.output_bytes,Buffer.byteLength(canonical(out)));assert.equal(c.additional_metadata_bytes,c.query_bytes+2*c.required_roster_bytes+2*c.expected_frame_bytes+c.failure_metadata_bytes+c.attempt_metadata_bytes+c.output_bytes);assert.equal(c.logical_charge_bytes,c.owned_metadata_bytes+c.additional_metadata_bytes);assert.equal(c.logical_image_bytes,c.owned_content_bytes+c.logical_charge_bytes);assert(c.provider_pin_reservation_bytes>0&&c.logical_charge_bytes<=c.metadata_limit_bytes&&c.logical_image_bytes<=c.image_limit_bytes);});
  check('disposal_refuses_but_retained_output_is_historical',()=>{const v=make(),result=query(v);v.image.dispose();assert.throws(()=>query(v),e=>e.code==='image_disposed');assert.equal(result.program_executed,false);});
  check('even_rejected_replay_closes_preparation',()=>{const v=make();assert.throws(()=>v.image.replay({}),e=>e.code==='expected_binding_mismatch');assert.throws(()=>query(v),e=>e.code==='provider_expectation_after_replay');assert.equal(programCalls,0);});
  check('nested_attempt_poisoning_is_bounded',()=>{const v=make(),old=crypto.createHash;let once=false;crypto.createHash=function(...args){if(!once){once=true;assert.throws(()=>query(v),e=>e.code==='provider_expectation_reentry');}return old(...args);};try{assert.throws(()=>query(v),e=>e.code==='provider_expectation_reentry');}finally{crypto.createHash=old;}assert.equal(query(v).program_executed,false);});
  check('disposal_during_freeze_cannot_escape',()=>{const v=make(),old=Object.freeze;let once=false;Object.freeze=function(x){if(!once){once=true;v.image.dispose();}return old(x);};try{assert.throws(()=>query(v),e=>e.code==='image_disposed');}finally{Object.freeze=old;}});
  check('replay_attempt_during_freeze_cannot_escape',()=>{const v=make(),old=Object.freeze;let once=false;Object.freeze=function(x){if(!once){once=true;assert.throws(()=>v.image.replay({}),e=>e.code==='expected_binding_mismatch');}return old(x);};try{assert.throws(()=>query(v),e=>e.code==='provider_expectation_after_replay');}finally{Object.freeze=old;}});
  check('zero_query_compiler_decoder_and_program_calls',()=>{assert.equal(apiAttempts,0);assert.equal(decoderAttempts,0);assert.equal(programCalls,0);});
 }finally{owned.forEach(x=>x.dispose());}
 if(input.only_control&&(results.length!==1||results[0].id!==input.only_control))throw Error('fixture_control_selection_empty');
 process.stdout.write(JSON.stringify({status:results.every(x=>x.status==='PASS')?'PASS':'FAIL',mode:'pre_replay_expectation',results,observations,
  queryCalls,programCalls,apiAttempts,decoderAttempts,compiler_loaded_for_fixture_setup:true,authored_image_binding_not_atlas_proof:true,actual_target_runs:0,native_replays:0,production_enabled:false}));


}else if(mode==='coordinator-empty-base'){
 const assert=require('node:assert/strict');let apiReads=0;const results=[];
 const api=new Proxy({},{get(){apiReads++;throw Error('coordinator_api_should_not_be_read');}});
 for(const [id,value] of [['null',null],['undefined',undefined],['number',3],['array',[]],['function',()=>{}]]){
  assert.throws(()=>owner.preparePrivateProviderCoordinator(api,'0'.repeat(64),{base_packet:value},'{}',1),e=>e.code==='coordinator_data_refused');
  results.push({id,status:'PASS'});
 }
 assert.equal(apiReads,0);process.stdout.write(JSON.stringify({status:'PASS',results,apiReads,programs:0,compiler_loaded:false}));
}else if(mode==='private-input-coordinator'){
 const assert=require('node:assert/strict'),root=path.resolve(__dirname,'../../..'),tsPath=require.resolve('typescript',{paths:[path.join(root,'tools/engines')]}),ts=require(tsPath);
 const actualModuleSha=sha(fs.readFileSync(tsPath)),compilerSha=input.fixture_loader_expected.compiler_source_sha256;
 const results=[],clone=x=>JSON.parse(JSON.stringify(x));let programs=0,resolvers=0,ioAttempts=0,images=0,expectedCalls=0,sourceCalls=0,disposals=0;
 let captured=null,fault=null,mutation=null;const originalError=new RangeError('controlled_coordinator_publication'),cleanupError=new Error('controlled_coordinator_cleanup');
 const api=new Proxy(ts,{get(o,key){
  if(key==='createProgram')return()=>{programs++;throw Error('forbidden_program');};
  if(key==='resolveModuleName')return()=>{resolvers++;throw Error('forbidden_resolver');};
  if(key==='parseJsonText'&&mutation)return(...args)=>{assert.throws(()=>{mutation.base_packet.capture.source_bytes++;},TypeError);mutation=null;return Reflect.get(o,key)(...args);};
  return Reflect.get(o,key);
 }});
 function check(id,fn){try{fn();results.push({id,status:'PASS'});}catch(e){results.push({id,status:'FAIL',code:e.code||'assertion',observed:typeof e.actual==='string'&&/^[a-z_]{1,96}$/.test(e.actual)?e.actual:null});}}
 function call(e=clone(input.envelope),f=input.preflight_json,remaining=JSON.parse(input.preflight_json).metadata_limit_bytes,pin=compilerSha){
  return owner.preparePrivateProviderCoordinator(api,pin,e,f,remaining);
 }
 function deny(id,change,code){check(id,()=>{const e=clone(input.envelope),before=images;let error;try{const x=call(e,change(e));x.dispose();}catch(ex){error=ex;}assert.equal(error?.code,code);assert.equal(images,before);});}
 const restore=[],freeze=Object.freeze,seenImages=new WeakSet();
 Object.freeze=function(value){
  if(value&&typeof value.replay==='function'&&typeof value.observeSourceRole==='function'&&!seenImages.has(value)){
   seenImages.add(value);images++;captured=value;
   const d=value.dispose,e=value.prepareProviderReceiptExpected,s=value.observeSourceRole;
   value.dispose=function(...a){disposals++;const result=d.apply(this,a);if(fault==='double')throw cleanupError;return result;};
   value.prepareProviderReceiptExpected=function(...a){expectedCalls++;return e.apply(this,a);};
   value.observeSourceRole=function(...a){sourceCalls++;return s.apply(this,a);};
  }
  if(value?.status==='PRIVATE_PROVIDER_COORDINATOR_PREPARED_NOT_EXECUTED'&&(fault==='publication'||fault==='double'))throw originalError;
  return freeze(value);
 };
 restore.push(()=>{Object.freeze=freeze;});
 for(const object of [fs,ts.sys])for(const key of object===fs?['readFileSync','writeFileSync','openSync','statSync','readdirSync','existsSync','realpathSync']:['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath']){
  const old=object[key];object[key]=()=>{ioAttempts++;throw Error('coordinator_live_io_forbidden');};restore.push(()=>{object[key]=old;});
 }
 let normal,metadata;
 try{
  const transferred=clone(input.envelope);normal=call(transferred);metadata={summary:normal.summary,expected:normal.expected,source_view:normal.source_view};
  check('one_actual_image_and_pre_replay_expectation',()=>{assert.equal(images,1);assert.equal(expectedCalls,1);assert.equal(sourceCalls,11);assert.equal(normal.summary.image_sha256,normal.expected.expected.image_sha256);assert.equal(normal.summary.source_role_view_sha256,hashObject(normal.source_view));});
  check('separate_input_pins_and_native_expectation',()=>{assert.equal(normal.summary.preflight_sha256,hashObject(JSON.parse(input.preflight_json)));assert.notEqual(normal.summary.preflight_sha256,normal.summary.native_expected_frame_sha256);});
  check('original_decoded_tree_ownership_transferred',()=>{assert(Object.isFrozen(transferred));assert(Object.isFrozen(transferred.base_packet.capture.auxiliary_files));assert.throws(()=>{transferred.cost.native_bytes++;},TypeError);});
  check('raw_image_program_and_packet_not_exposed',()=>{assert.deepEqual(Object.keys(normal).sort(),['dispose','expected','source_view','summary','toJSON']);assert.throws(()=>JSON.stringify(normal));assert(!JSON.stringify(metadata).includes('SAGE_COMPILER_JOIN_PRIVATE'));});
  check('false_admission_and_historical_metadata',()=>{assert.equal(normal.summary.scope,'historical_preparation_metadata');for(const key of ['origin_authenticated','loaded_code_attested','program_executed','production_enabled','semantic_lineage','cache_eligible','publication_authority'])assert.equal(normal.summary[key],false);});
  check('phase_and_metadata_charges_fit_existing_limits',()=>{const c=normal.summary.cost,limit=input.envelope.base_packet.image_policy.limits;assert(c.graph_handoff_bytes<=limit.image_bytes);assert(c.native_charge_bytes<=limit.image_bytes);assert(c.metadata_charge_bytes<=limit.metadata_bytes);});
  check('idempotent_disposal_retains_historical_metadata',()=>{assert.equal(normal.dispose(),true);assert.equal(normal.dispose(),false);assert.equal(disposals,1);assert.equal(normal.summary.image_sha256,metadata.summary.image_sha256);assert.throws(()=>captured.observeSourceRole('0'.repeat(64),'{}',1000),e=>e.code==='image_disposed');});
  deny('changed_packet_before_construction',e=>{e.compiler.rows[0].utf8Base64='changed';return input.preflight_json;},'coordinator_packet_mismatch');
  for(const key of ['capture_sha256','compiler_inventory_sha256','compiler_inventory_content_sha256']){
   deny('wrong_input_pin_'+key,()=>{const f=JSON.parse(input.preflight_json);f[key]='0'.repeat(64);return JSON.stringify(f);},'coordinator_input_pins_mismatch');
  }
  deny('wrong_frame_shape',()=>{const f=JSON.parse(input.preflight_json);f.extra=false;return JSON.stringify(f);},'coordinator_preflight_refused');
  deny('malformed_frame_json',()=>'{','coordinator_preflight_refused');
  check('independent_actual_loader_mismatch_before_image',()=>{const before=images;assert.notEqual(actualModuleSha,compilerSha);assert.throws(()=>call(clone(input.envelope),input.preflight_json,2097152,actualModuleSha),e=>e.code==='coordinator_loader_mismatch');assert.equal(images,before);});
  check('preflight_budget_before_image',()=>{const before=images;assert.throws(()=>call(clone(input.envelope),input.preflight_json,1),e=>e.code==='coordinator_preflight_refused');assert.equal(images,before);});
  check('getter_is_refused_without_invocation',()=>{const e=clone(input.envelope);let reads=0;Object.defineProperty(e.cost,'trap',{enumerable:true,get(){reads++;throw Error('getter');}});assert.throws(()=>call(e),x=>x.code==='coordinator_data_refused');assert.equal(reads,0);});
  check('base_packet_getter_is_never_invoked',()=>{let reads=0;const e={};Object.defineProperty(e,'base_packet',{get(){reads++;return input.envelope.base_packet;}});assert.throws(()=>call(e),x=>x.code==='coordinator_data_refused');assert.equal(reads,0);});
  check('cycle_and_non_json_prototype_refuse_before_image',()=>{const before=images,e=clone(input.envelope);e.cost.cycle=e;assert.throws(()=>call(e),x=>x.code==='coordinator_data_refused');const other=clone(input.envelope);other.cost.extra=new Date();assert.throws(()=>call(other),x=>x.code==='coordinator_data_refused');assert.equal(images,before);});
  check('frozen_parent_does_not_hide_mutable_descendants',()=>{const e=clone(input.envelope);freeze(e);const value=call(e);assert(Object.isFrozen(e.base_packet.capture));value.dispose();});
  check('caller_mutation_during_constructor_cannot_relabel_input',()=>{const e=clone(input.envelope);mutation=e;const value=call(e);assert.equal(mutation,null);value.dispose();});
  check('late_output_budget_disposes_actual_image',()=>{const before=disposals,remaining=normal.expected.cost.logical_charge_bytes+1024;assert.throws(()=>call(clone(input.envelope),input.preflight_json,remaining),e=>e.code==='coordinator_budget');assert.equal(disposals,before+1);assert.throws(()=>captured.observeSourceRole('0'.repeat(64),'{}',1000),e=>e.code==='image_disposed');});
  check('publication_error_keeps_original_and_disposes',()=>{const before=disposals;fault='publication';assert.throws(()=>call(),e=>e===originalError);fault=null;assert.equal(disposals,before+1);assert.throws(()=>captured.observeSourceRole('0'.repeat(64),'{}',1000),e=>e.code==='image_disposed');});
  check('double_failure_preserves_primary_and_cleanup',()=>{fault='double';assert.throws(()=>call(),e=>e instanceof AggregateError&&e.cause===originalError&&e.errors[0]===originalError&&e.errors[1]===cleanupError);fault=null;});
  check('no_program_resolver_or_target_io',()=>{assert.equal(programs,0);assert.equal(resolvers,0);assert.equal(ioAttempts,0);});
 }finally{fault=null;normal?.dispose();restore.reverse().forEach(fn=>fn());}
 process.stdout.write(JSON.stringify({status:results.every(x=>x.status==='PASS')?'PASS':'FAIL',mode,results,
  preparation:metadata,images,expectedCalls,sourceCalls,disposals,programs,resolvers,ioAttempts,
  actual_loader_module_sha256:actualModuleSha,positive_loader_basis:'independent_authored_installation_pin_not_actual_installed_capture',
  compiler_api_loaded_for_metadata_setup:true,successful_replays:0,actual_target_runs:0,origin_authenticated:false}));

}else if(mode==='captured-compiler-ingress'){
 const assert=require('node:assert/strict'),root=path.resolve(__dirname,'../../..'),tsPath=require.resolve('typescript',{paths:[path.join(root,'tools/engines')]}),ts=require(tsPath);
 const compilerSha=input.fixture_loader_expected.compiler_source_sha256,results=[],clone=x=>JSON.parse(JSON.stringify(x));
 assert.equal(ts.version,input.fixture_loader_expected.compiler_version);
 let programs=0,resolvers=0,ioAttempts=0;const api=new Proxy(ts,{get(o,key){if(key==='createProgram')return()=>{programs++;throw Error('forbidden_program');};if(key==='resolveModuleName')return()=>{resolvers++;throw Error('forbidden_resolver');};return Reflect.get(o,key);}});
 function check(id,fn){try{fn();results.push({id,status:'PASS'});}catch(e){results.push({id,status:'FAIL',code:e.code||'assertion',observed:typeof e.actual==='string'&&/^[a-z_]{1,96}$/.test(e.actual)?e.actual:null});}}
 function deny(id,mutate,expected,shaValue=compilerSha){check(id,()=>{const e=clone(input.envelope);mutate(e);let code;try{const value=owner.createCapturedProviderCompilerExperiment(api,shaValue,e);value.dispose();}catch(error){code=error.code||'untyped';}assert.equal(code,expected);});}
 const restore=[];for(const object of [fs,ts.sys])for(const key of object===fs?['readFileSync','writeFileSync','openSync','statSync','readdirSync','existsSync','realpathSync']:['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath']){
  const old=object[key];object[key]=()=>{ioAttempts++;throw Error('compiler_join_live_io_forbidden');};restore.push(()=>{object[key]=old;});
 }
 let held,expected;try{
  held=owner.createCapturedProviderCompilerExperiment(api,compilerSha,input.envelope);
  expected=held.image.prepareProviderReceiptExpected(input.envelope.base_packet.image_policy.limits.metadata_bytes);
  check('original_compiler_inventory_and_parent_join',()=>{assert.equal(held.compiler_inventory_sha256,input.envelope.compiler.inventory.inventory_sha256);assert.equal(held.capture_sha256,input.envelope.base_packet.capture_sha256);assert.equal(held.compiler_envelope_sha256,hashObject(input.envelope));});
  check('exact_library_roster_in_actual_held_image',()=>{assert.equal(held.image.summary.file_count,6+input.library_oracle.length);const pins=JSON.stringify({image_sha256:held.image.summary.image_sha256,envelope_sha256:held.image.summary.envelope_sha256});for(const row of input.library_oracle){const view=held.image.observeSourceRole(sha('/__sage_ts_image__/compiler/'+row.name),pins,2097152);assert.equal(view.input_role,'compiler');assert.equal(view.raw_sha256,row.raw_sha256);assert.equal(view.host_sha256,row.host_text_sha256);assert.equal(view.size_bytes,row.bytes);}});
  check('empty_bom_and_unicode_remain_distinct',()=>{assert(input.library_oracle.some(row=>row.bytes===0));assert(input.library_oracle.some(row=>row.bytes===3));assert(input.library_oracle.some(row=>row.raw_sha256!==row.host_text_sha256));});
  check('real_image_prepares_expectation_before_program',()=>{assert.equal(expected.expected.image_sha256,held.image.summary.image_sha256);assert.equal(expected.expected.provider_expected.compiler_source_sha256,compilerSha);assert.equal(expected.program_executed,false);assert.equal(programs,0);});
  check('native_managed_phase_charge_matches_python',()=>assert.equal(held.bridge_logical_charge_bytes,input.envelope.cost.native_bytes));
  check('owned_wrapper_stays_private_non_admitting',()=>{assert.throws(()=>JSON.stringify(held));for(const key of ['origin_authenticated','program_executed','production_enabled','semantic_lineage','cache_eligible'])assert.equal(held[key],false);});
  deny('changed_inventory_pin',e=>{e.compiler.inventory_content_sha256='0'.repeat(64);},'compiler_join_inventory_mismatch');
  deny('independent_loader_module_mismatch',()=>{},'compiler_join_compiler_identity','0'.repeat(64));
  deny('wrong_compiler_invocation',e=>{e.compiler.inventory.collector_run_id='other';e.compiler.inventory_content_sha256=hashObject(e.compiler.inventory);},'compiler_join_compiler_identity');
  deny('missing_library_member',e=>{e.compiler.rows.pop();},'compiler_join_roster_mismatch');
  deny('duplicate_library_member',e=>{e.compiler.rows[1]=clone(e.compiler.rows[0]);},'compiler_join_library_refused');
  deny('unsafe_compiler_name',e=>{e.compiler.rows[0].name='../lib.d.ts';},'compiler_join_library_refused');
  deny('per_file_budget_before_decode',e=>{e.compiler.rows[0].bytes=e.base_packet.image_policy.limits.compiler_file_bytes+1;},'compiler_join_budget');
  deny('changed_library_raw',e=>{const row=e.compiler.rows.find(row=>row.bytes>3),raw=Buffer.from(row.utf8Base64,'base64');raw[raw.length-1]^=1;row.utf8Base64=raw.toString('base64');},'compiler_join_content_mismatch');
  deny('changed_library_host',e=>{const row=e.compiler.rows[0];row.host_text_sha256='0'.repeat(64);e.compiler.inventory.files[row.name].host_text_sha256=row.host_text_sha256;e.compiler.inventory_content_sha256=hashObject(e.compiler.inventory);},'compiler_join_content_mismatch');
  deny('release_barrier_required',e=>{e.handoff.compiler_capsule_disposed=false;},'compiler_join_release_unknown');
  deny('unknown_external_residual',e=>{e.cost.caller_residual_bytes=null;},'compiler_join_cost_unknown');
  deny('fabricated_phase_cost',e=>{e.cost.native_bytes-=1;},'compiler_join_cost_mismatch');
  check('no_program_resolver_or_live_target_io',()=>{assert.equal(programs,0);assert.equal(resolvers,0);assert.equal(ioAttempts,0);});
 }finally{held?.dispose();restore.reverse().forEach(fn=>fn());}
 process.stdout.write(JSON.stringify({status:results.every(row=>row.status==='PASS')?'PASS':'FAIL',mode,results,
  compiler_inventory_sha256:held?.compiler_inventory_sha256,compiler_inventory_content_sha256:held?.compiler_inventory_content_sha256,
  image_sha256:held?.image.summary.image_sha256,envelope_sha256:held?.image.summary.envelope_sha256,
  native_expected_frame_sha256:expected?.native_expected_frame_sha256,bridge_logical_charge_bytes:held?.bridge_logical_charge_bytes,
  expected_logical_charge_bytes:expected?.cost.logical_image_bytes,compiler_files:input.library_oracle.length,
  programs,resolvers,ioAttempts,compiler_api_loaded_for_metadata_setup:true,compiler_module_identity_basis:'authored_installation_fixture_not_executed_code',successful_replays:0,actual_target_runs:0,origin_authenticated:false}));

}else if(mode==='captured-ingress'||mode==='captured-default'){
 const assert=require('node:assert/strict'),root=path.resolve(__dirname,'../../..'),tsPath=require.resolve('typescript',{paths:[path.join(root,'tools/engines')]}),ts=require(tsPath),compilerSha=sha(fs.readFileSync(tsPath));
 let programs=0,resolvers=0,ioAttempts=0;const results=[],clone=x=>JSON.parse(JSON.stringify(x));
 const api=new Proxy(ts,{get(o,key){if(key==='createProgram')return()=>{programs++;throw Error('forbidden_program');};if(key==='resolveModuleName')return()=>{resolvers++;throw Error('forbidden_resolver');};return Reflect.get(o,key);}});
 function check(id,fn){try{fn();results.push({id,status:'PASS'});}catch(e){results.push({id,status:'FAIL',code:e.code||'assertion',observed:typeof e.actual==='string'&&/^[a-z_]{1,96}$/.test(e.actual)?e.actual:null});}}
 function deny(id,mutate,expected){check(id,()=>{const packet=clone(input.packet);mutate(packet);let code;try{const value=owner.createCapturedProviderExperiment(api,compilerSha,packet);value.dispose();}catch(e){code=e.code||'untyped';}assert.equal(code,expected);});}
 const restore=[];for(const object of [fs,ts.sys])for(const key of object===fs?['readFileSync','writeFileSync','openSync','statSync','readdirSync','existsSync','realpathSync']:['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath']){
  const old=object[key];object[key]=()=>{ioAttempts++;throw Error('ingress_live_io_forbidden');};restore.push(()=>{object[key]=old;});
 }
 let held,expected;
 try{
  held=owner.createCapturedProviderExperiment(api,compilerSha,input.packet);
  expected=held.image.prepareProviderReceiptExpected(input.packet.image_policy.limits.metadata_bytes);
  check('same_captured_parent_and_image_envelope',()=>{assert.equal(expected.expected.image_sha256,held.image.summary.image_sha256);assert.equal(expected.expected.envelope_sha256,held.image.summary.envelope_sha256);assert.equal(held.capture_sha256,input.packet.capture_sha256);assert.equal(held.correspondence_sha256,hashObject({capture_sha256:held.capture_sha256,image_sha256:held.image.summary.image_sha256,envelope_sha256:held.image.summary.envelope_sha256}));});
  check('source_and_all_auxiliary_rows_consumed_once',()=>assert.equal(held.image.summary.file_count,Object.keys(input.packet.capture.auxiliary_files).length+1));
  check('actual_loader_compiler_identity_before_program',()=>{assert.equal(expected.expected.provider_expected.compiler_version,ts.version);assert.equal(expected.expected.provider_expected.compiler_source_sha256,compilerSha);assert.equal(programs,0);});
  check('expectation_and_capture_hash_roles_distinct',()=>{assert.equal(expected.native_expected_frame_sha256,hashObject(expected.expected));assert.notEqual(expected.native_expected_frame_sha256,held.capture_sha256);assert.equal(expected.program_executed,false);});
  check('owned_image_not_serializable_or_admitted',()=>{assert.throws(()=>JSON.stringify(held),e=>e.message==='captured_provider_image_not_serializable');for(const key of ['origin_authenticated','program_executed','production_enabled','semantic_lineage','cache_eligible'])assert.equal(held[key],false);});
  if(mode==='captured-ingress'){
  deny('bad_capture_hash',p=>{p.capture_sha256='0'.repeat(64);},'captured_provider_packet_refused');
  deny('different_parent_basis',p=>{p.binding_basis.atlas_sha256='0'.repeat(64);},'captured_provider_binding_refused');
  deny('changed_source_wire',p=>{const row=p.files.find(x=>x.role==='source'),raw=Buffer.from(row.utf8Base64,'base64');raw[0]^=1;row.utf8Base64=raw.toString('base64');},'captured_provider_source_content');
  deny('changed_auxiliary_wire',p=>{const row=p.files.find(x=>x.role==='auxiliary'),raw=Buffer.from(row.utf8Base64,'base64');raw[0]^=1;row.utf8Base64=raw.toString('base64');},'captured_provider_auxiliary_content');
  deny('wrong_host_role',p=>{p.capture.auxiliary_files['src/types.d.ts'].host_text_sha256='f'.repeat(64);p.capture_sha256=hashObject(p.capture);},'captured_provider_held_host_mismatch');
  deny('package_role_still_owned_by_native_gate',p=>{p.packages.files.find(x=>x.path==='package.json').role='declaration';},'typing_package_role_or_budget');
  deny('package_virtual_mapping_still_owned_by_native_gate',p=>{p.packages.files[0].virtual_path='/__sage_ts_image__/project/node_modules/foreign/a.d.ts';},'typing_package_member_refused');
  deny('duplicate_source_mapping',p=>{p.files.push(clone(p.files.find(x=>x.role==='source')));},'captured_provider_source_mapping');
  deny('extra_untransported_auxiliary',p=>{p.capture.auxiliary_files['src/missing.d.ts']=clone(p.capture.auxiliary_files['src/types.d.ts']);p.capture_sha256=hashObject(p.capture);},'captured_provider_roster_mismatch');
  deny('declared_byte_budget_before_decoding',p=>{p.capture.source_bytes=p.image_policy.limits.source_file_bytes+1;p.capture_sha256=hashObject(p.capture);},'captured_provider_budget');
  }
  check('no_live_io_program_or_independent_resolver',()=>{assert.equal(ioAttempts,0);assert.equal(programs,0);assert.equal(resolvers,0);});
 }finally{held?.dispose();restore.reverse().forEach(fn=>fn());}
 process.stdout.write(JSON.stringify({status:results.every(x=>x.status==='PASS')?'PASS':'FAIL',mode:'captured_v7_ingress',results,
  capture_sha256:input.packet.capture_sha256,correspondence_sha256:held?.correspondence_sha256,native_expected_frame_sha256:expected?.native_expected_frame_sha256,
  image_sha256:held?.image.summary.image_sha256,envelope_sha256:held?.image.summary.envelope_sha256,
  bridge_logical_charge_bytes:held?.bridge_logical_charge_bytes,expected_logical_charge_bytes:expected?.cost.logical_image_bytes,
  programs,resolvers,ioAttempts,compiler_loaded_for_metadata_setup:true,actual_target_runs:0,successful_replays:0,origin_authenticated:false}));
}else if(mode==='metadata'){
 const results=poisoned(()=>input.cases.map(row=>{
  try{const value=admitProviderInput(row.request,row.scope,{refuse,hashObject,bytes,checkBudget:()=>{if(row.expired)refuse('capture_timeout');}});
   return {id:row.id,status:'BOUND_METADATA_NOT_IMAGE',binding_sha256:value.binding_sha256};
  }catch(e){return {id:row.id,status:'REFUSED',code:e.code||'unexpected'};}
 }));
 process.stdout.write(JSON.stringify({results,programs:0,compiler_loaded:false}));
}else if(mode==='model'){
 const results=poisoned(()=>input.cases.map(id=>{
  const text="import 'missing';",name='/__sage_ts_image__/project/node_modules/sample/a.d.ts';
  const file={fileName:name,text,parseDiagnostics:[],getSourceFile(){return this;},kind:'source'};
  const other={fileName:'/__sage_ts_image__/project/ambient.d.ts',text:'declare module "missing" {}',kind:'source',getSourceFile(){return this;}};
  const declaration={kind:'module',getSourceFile:()=>other,getStart:()=>0,getEnd:()=>other.text.length};
  const files=[file,other],records=new Map(files.map(f=>[f.fileName,{path:f.fileName,raw_sha256:sha(f.text),host_sha256:sha(f.text),role:'auxiliary'}]));
  let apiCalls=0,charged=0,expiry=false,index;
  const checker={getSymbolAtLocation(){apiCalls++;
   if(id==='throw_api')throw Error('authored');
   if(id==='mutate_after_query')other.text+=' ';
   if(id==='inventory')files.push({fileName:'/new'});
   if(id==='unavailable')return undefined;
   if(id==='no_declarations')return {flags:1};
   if(id==='foreign')return {flags:1,declarations:[{...declaration,getSourceFile:()=>({...other,fileName:'/outside'})}]};
   if(id==='stale')return {flags:1,declarations:[{...declaration,getSourceFile:()=>({...other})}]};
   if(id==='bad_span')return {flags:1,declarations:[{...declaration,getEnd:()=>other.text.length+1}]};
   if(id==='expired_after_query')expiry=true;
   return {flags:id==='alias'?2:id==='nonmodule'?0:1,declarations:[declaration,declaration],private_name:'must-not-serialize'};
  }};
  const program={getSourceFiles:()=>files,getTypeChecker:()=>checker};
  if(id==='missing_api')program.getTypeChecker=undefined;
  const ts={SymbolFlags:{Module:1,Alias:2},isSourceFile:n=>n.kind==='source',isModuleDeclaration:n=>n.kind==='module',isExternalModule:()=>false};
  const held={policy:input.policy,policy_sha256:hashObject(input.policy),binding_sha256:input.binding};
  const literal={text:'missing',getSourceFile:()=>file,getStart:()=>7,getEnd:()=>16};
  const row={source_path_sha256:sha(name),source_raw_sha256:sha(text),source_host_sha256:sha(text),module_name_sha256:sha('missing'),
   kind:'side_effect_import',start_utf16:7,end_utf16:16,mode:'import',status:'no_file_resolution',target:null};
  const packages=new Map([[name,{kind:'declaration'}]]);
  if(id==='parse')file.parseDiagnostics=[{}];
  if(id==='resolved'){row.status='resolved_to_owned';row.target={};}
  if(id==='project')packages.clear();
  if(id==='unsupported'){row.kind='import_type';}
  if(id==='source_changed')records.get(name).host_sha256='0'.repeat(64);
  if(id==='reference')row.module_name_sha256='0'.repeat(64);
  try{
   index=createProviderObserver(ts,program,records,packages,held,{refuse,digest:sha,hashObject,
    checkBudget:()=>{if(expiry||id==='expired')refuse('replay_timeout');},
    charge:value=>{charged+=bytes(value);if(id==='budget')refuse('host_observation_budget');}});
   if(id==='disposed')index.dispose();
   index.observe(file,literal,row.kind,row);
   if(id==='mutate_finish')file.text+=' ';
   const observation=index.finish();
   if(id==='finished')try{index.observe(file,literal,row.kind,row);throw Error('unexpected_live');}catch(e){if(e.code!=='provider_observer_disposed')throw e;}
   return {id,status:'MODEL_OBSERVED_NOT_PROGRAM',observation,apiCalls,charged};
  }catch(e){return {id,status:'REFUSED',code:e.code||'unexpected',failure:index?.failureObservation(),apiCalls};}
  finally{index?.dispose();index?.dispose();}
 }));
 process.stdout.write(JSON.stringify({results,programs:0,compiler_loaded:false}));
}else{
 const root=path.resolve(__dirname,'../../..'),prefix='/__sage_ts_image__/project/';
 const tsPath=require.resolve('typescript',{paths:[path.join(root,'tools/engines')]}),compilerSha=sha(fs.readFileSync(tsPath)),ts=require(tsPath);
 const p=input.packet,binding=p.binding,settings=input.settings;
 let programs=0,completed=0,diagnostics=0,parses=0,programParses=0,postParses=0,phase='prepare',fallbacks=0,resolvers=0,instance,result,heldProgram;
 const api=new Proxy(ts,{get(o,key){
  if(key==='resolveModuleName')return()=>{resolvers++;throw Error('independent_resolver');};
  if(key==='createSourceFile')return(...args)=>{parses++;if(phase==='program')programParses++;if(phase==='post')postParses++;return ts.createSourceFile(...args);};
  if(key==='getPreEmitDiagnostics')return p=>{diagnostics++;return ts.getPreEmitDiagnostics(p);};
  if(key!=='createProgram')return Reflect.get(o,key);
  return options=>{programs++;phase='program';heldProgram=ts.createProgram(options);completed++;phase='post';
   if(mode==='missing_api')return new Proxy(heldProgram,{get(o,k){return k==='getTypeChecker'?undefined:Reflect.get(o,k);}});
   return heldProgram;};
 }});
 const restore=[];
 try{
  if(compilerSha!==binding.compiler_source_sha256||ts.version!==binding.compiler_version)throw Error('compiler_identity');
  let admitted=owner.admitSuppliedTypingPackages(p.packages,p.package_policy,p.image_policy,p.context,p.schemas,p.expected);
  if(mode==='clone')admitted={...admitted};
  const entries=p.files.map(r=>({path:prefix+r.path,role:r.role,raw:Buffer.from(r.utf8Base64,'base64')}));
  entries.push({path:prefix+'tsconfig.json',role:'auxiliary',raw:Buffer.from(p.config_base64,'base64')},
   {path:prefix+'package.json',role:'auxiliary',raw:Buffer.from(p.project_manifest_base64,'base64')});
  entries.push(...p.compiler_files.map(r=>({path:'/__sage_ts_image__/compiler/'+r.name,role:'compiler',raw:Buffer.from(r.utf8Base64,'base64')})));
  entries.push(...admitted.entries.map(({path,role,raw})=>({path,role,raw})));
  for(const object of [fs,ts.sys])for(const key of object===fs?['readFileSync','openSync','statSync','readdirSync','existsSync','realpathSync']:
    ['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath']){
   const old=object[key];object[key]=()=>{fallbacks++;throw Error('physical_fallback');};restore.push(()=>{object[key]=old;});
  }
  instance=owner.createExperiment(api,{entries,namespace_complete:true,query_context:p.context},binding,p.image_policy,
   mode==='profile_metadata'?{}:null,admitted,mode==='navigation'?settings.private_signature_declarations:null,
   p.addon??null,mode==='legacy_null'?null:p.provider);
  if(mode==='mutated')p.provider.policy.selection='changed';
  result=instance.replay(JSON.parse(JSON.stringify(binding)));
  // Data-only membership, never Program.getSourceFile after hashing.
  const required=p.package_policy.required_program_paths.map(path=>sha(prefix+path)),seen=new Set(result.source_files.map(f=>f.path_sha256));
  result={...result,fixture_required_present:required.every(h=>seen.has(h)),fixture_frozen:mode==='legacy_null'?null:Object.isFrozen(result)&&Object.isFrozen(result.host_calls)};
 }catch(e){result={status:'REFUSED',code:e.code||'unexpected',message_sha256:e.code?null:sha(String(e.message)),
  ...(e.provider_symbol_failure_observation?{provider_symbol_failure_observation:e.provider_symbol_failure_observation}:{})};}
 finally{restore.reverse().forEach(f=>f());instance?.dispose();}
 process.stdout.write(JSON.stringify({...result,fixture_programs:programs,fixture_completed:completed,fixture_diagnostics:diagnostics,
  fixture_parse_calls:parses,fixture_program_parses:programParses,fixture_post_parses:postParses,
  fixture_program_files:heldProgram?.getSourceFiles().length||0,fixture_fallbacks:fallbacks,fixture_resolvers:resolvers,fixture_extra_resolutions:resolvers}));
}
