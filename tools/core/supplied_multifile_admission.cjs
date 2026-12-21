'use strict';
// Supplied metadata only. No IO, resolver, compiler or general schema interpreter.
const exact=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)
    &&Object.keys(value).length===keys.length&&keys.every(key=>Object.hasOwn(value,key));
const sha=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);

function suppliedPolicies(policy,image,context,schemas,expected,service){
    const {refuse,hashObject,bytes}=service;
    if(!policy||typeof policy!=='object'||Array.isArray(policy)
        ||!image||typeof image!=='object'||Array.isArray(image)
        ||!context||typeof context!=='object'||Array.isArray(context))
        refuse('supplied_input_required');
    if(!exact(schemas,['package','image','context','binding'])
        ||!schemas.package?.properties||!schemas.image?.properties
        ||!schemas.context?.properties||!schemas.binding?.properties)
        refuse('supplied_schema_bundle_refused');
    const actual={version:'v1-private-supplied-multifile-binding',
        package_policy_sha256:hashObject(policy),image_policy_sha256:hashObject(image),
        inventory_sha256:policy?.inventory_sha256,query_context_sha256:hashObject(context),
        package_schema_sha256:hashObject(schemas.package),image_schema_sha256:hashObject(schemas.image),
        context_schema_sha256:hashObject(schemas.context),binding_schema_sha256:hashObject(schemas.binding)};
    if(!exact(expected,Object.keys(actual))||expected.version!==actual.version
        ||Object.keys(actual).some(key=>key!=='version'&&(!sha(expected[key])||expected[key]!==actual[key])))
        refuse('supplied_expected_binding_refused');
    const p=schemas.package.properties,i=schemas.image.properties,c=schemas.context.properties;
    if(policy?.version!=='v4-private-supplied-multifile-packages'
        ||image?.version!=='v7-private-supplied-multifile-image'
        ||!exact(policy,Object.keys(p))||!exact(image,Object.keys(i))
        ||policy.version!==p.version?.const||policy.schema!==p.schema?.const
        ||image.version!==i.version?.const||image.schema!==i.schema?.const
        ||image.admission_binding_schema!==i.admission_binding_schema?.const
        ||schemas.binding.properties.version?.const!==actual.version
        ||image.package_policy_sha256!==actual.package_policy_sha256)
        refuse('supplied_profile_refused');
    if(policy.claim_boundary!==p.claim_boundary?.const||image.claim_boundary!==i.claim_boundary?.const
        ||policy.default_enabled!==false||policy.production_enabled!==false||policy.semantic_lineage!==false
        ||image.default_enabled!==false||image.production_enabled!==false||image.lineage_enabled!==false)
        refuse('supplied_authority_refused');
    const declared=i.limits?.properties;
    if(!declared||!exact(image.limits,Object.keys(declared))
        ||Object.entries(declared).some(([key,value])=>!Number.isSafeInteger(value.const)
            ||value.const<=0||image.limits[key]!==value.const))refuse('supplied_limits_refused');
    const limit=image.limits;
    if(['max_files','max_bytes','max_file_bytes','max_requirements'].some(key=>
            !Number.isSafeInteger(policy[key])||policy[key]<1)
        ||policy.max_files>limit.auxiliary_files||policy.max_bytes>limit.auxiliary_bytes
        ||policy.max_file_bytes>limit.auxiliary_file_bytes
        ||policy.max_requirements!==p.max_requirements?.const
        ||!policy.pins||typeof policy.pins!=='object'||Array.isArray(policy.pins)
        ||!Object.keys(policy.pins).length||Object.keys(policy.pins).length>policy.max_files
        ||!Array.isArray(policy.required_program_paths)||!policy.required_program_paths.length
        ||policy.required_program_paths.length>policy.max_requirements
        ||!Array.isArray(policy.required_resolutions)||!policy.required_resolutions.length
        ||policy.required_resolutions.length>policy.max_requirements)
        refuse('supplied_budget_refused');
    if(!exact(context,Object.keys(c))||context.version!==c.version?.const
        ||!Array.isArray(context.source_roots)||!context.source_roots.length
        ||context.source_roots.length>limit.source_files||!Array.isArray(context.ambient_roots)
        ||context.ambient_roots.length>limit.auxiliary_files
        ||[...context.source_roots,...context.ambient_roots].some(value=>typeof value!=='string'||!value))
        refuse('supplied_context_refused');
    for(const key of ['config_ref','project_manifest_ref']){
        const ref=context[key];
        if(!exact(ref,['raw_sha256','host_sha256','bytes'])||!sha(ref.raw_sha256)||!sha(ref.host_sha256)
            ||!Number.isSafeInteger(ref.bytes)||ref.bytes<1||ref.bytes>limit.auxiliary_file_bytes)
            refuse('supplied_context_refused');
    }
    // Full schema validation stays with the existing caller-side schema owner.
    // This gate consumes bound declarations and the existing runtime policy guards.
    if(bytes({policy,image,context,schemas,expected})>limit.metadata_bytes)
        refuse('supplied_metadata_budget');
    return Object.freeze({package_policy_sha256:actual.package_policy_sha256,
        image_policy_sha256:actual.image_policy_sha256,query_context_sha256:actual.query_context_sha256,
        binding_sha256:hashObject(expected)});
}

const capturedCompilerAdmissions=new WeakMap();
function createCapturedCompilerProviderImage(ts,compilerSourceSha,e,service){
 const {refuse,hashObject,bytes,digest,compiler,checkBudget}=service;
 if(!exact(e,['version','base_packet','compiler','handoff','cost'])||e.version!=='v1-private-owned-compiler-provider-envelope')
  refuse('compiler_join_envelope_refused');
 const p=e.base_packet,k=e.compiler,h=e.handoff,c=e.cost,limit=p?.image_policy?.limits;
 if(!limit||!exact(k,['inventory','inventory_content_sha256','capture_policy','rows'])
  ||!k.inventory||hashObject(k.inventory)!==k.inventory_content_sha256)refuse('compiler_join_inventory_mismatch');
 suppliedPolicies(p.package_policy,p.image_policy,p.context,p.schemas,p.expected,service);
 const m=k.inventory,cap=k.capture_policy;
 if(m.version!=='v1'||m.status!=='captured'||m.loaded_code_attested!==false||m.snapshot_bound!==false
  ||m.authority!=='producer_preinvocation_installation_capture'||m.scope!=='positive_compiler_library_reads_only'
  ||!sha(m.inventory_sha256)||m.compiler_version!==ts.version||m.installed_module_sha256!==compilerSourceSha
  ||m.collector_run_id!==p.binding_basis.producer_run_id)refuse('compiler_join_compiler_identity');
 if(!cap||['max_directory_entries','max_files','max_file_bytes','max_module_bytes','max_total_bytes'].some(key=>!Number.isSafeInteger(cap[key])||cap[key]<1)
  ||cap.max_files>limit.compiler_files||cap.max_file_bytes>limit.compiler_file_bytes||cap.max_total_bytes>limit.compiler_bytes)refuse('compiler_join_capture_policy');
 if(!Array.isArray(k.rows)||!k.rows.length||k.rows.length>Math.min(cap.max_files,limit.compiler_files)
  ||!m.files||Array.isArray(m.files)||typeof m.files!=='object'||k.rows.length!==Object.keys(m.files).length)refuse('compiler_join_roster_mismatch');
 let total=0,encoded=0;const seen=new Set();
 for(const row of k.rows){
  if(!exact(row,['name','bytes','raw_sha256','host_text_sha256','utf8Base64'])
   ||typeof row.name!=='string'||!/^lib[A-Za-z0-9_.-]*\.d\.ts$/.test(row.name)||seen.has(row.name))refuse('compiler_join_library_refused');
  seen.add(row.name);const fact=m.files[row.name];
  if(!fact||fact.sha256!==row.raw_sha256||fact.host_text_sha256!==row.host_text_sha256||!sha(row.raw_sha256)||!sha(row.host_text_sha256))
   refuse('compiler_join_inventory_mismatch');
  if(!Number.isSafeInteger(row.bytes)||row.bytes<0||row.bytes>Math.min(cap.max_file_bytes,limit.compiler_file_bytes)
   ||typeof row.utf8Base64!=='string'||row.utf8Base64.length!==4*Math.ceil(row.bytes/3))refuse('compiler_join_budget');
  total+=row.bytes;encoded+=row.utf8Base64.length;
 }
 if([...seen].some(name=>!Object.hasOwn(m.files,name))||total>Math.min(cap.max_total_bytes,limit.compiler_bytes))refuse('compiler_join_roster_mismatch');
 if(!exact(h,['version','phase','compiler_export_cleared','compiler_capsule_disposed','python_raw_compiler_bytes'])
  ||h.version!=='v1-private-compiler-release-after-return'||h.phase!=='native_after_owner_return'
  ||h.compiler_export_cleared!==true||h.compiler_capsule_disposed!==true||h.python_raw_compiler_bytes!==0)refuse('compiler_join_release_unknown');
 const keys=['base_wire_bytes','base_content_bytes','base_logical_charge_bytes','compiler_content_bytes','compiler_package_bytes',
  'inventory_metadata_bytes','capture_policy_metadata_bytes','policy_view_bytes','caller_residual_bytes','wire_bytes','metadata_bytes','capture_upper_bound_bytes','build_bytes','native_bytes','limit_bytes'];
 if(!exact(c,['basis',...keys])||c.basis!=='managed_raw_v7_phases_and_declared_residual_not_heap'
  ||keys.some(key=>!Number.isSafeInteger(c[key])||c[key]<0))refuse('compiler_join_cost_unknown');
 const w=bytes(e),meta=w-encoded,bw=bytes(p);
 const baseWires=[...p.files.map(row=>row.utf8Base64),...p.packages.files.map(row=>row.utf8Base64),p.config_base64,p.project_manifest_base64];
 if(baseWires.some(value=>typeof value!=='string'))refuse('compiler_join_base_refused');
 const bc=p.capture.source_bytes+Object.values(p.capture.auxiliary_files).reduce((sum,row)=>sum+row.size_bytes,0);
 const baseCharge=6*bw+4*bc+4*(bw-baseWires.reduce((sum,value)=>sum+value.length,0)),i=bytes(m),r=c.caller_residual_bytes,pkg=c.compiler_package_bytes;
 const capture=baseCharge+cap.max_module_bytes+3*cap.max_file_bytes+2*total+2*pkg+2*i+2*bytes(cap)+2*c.policy_view_bytes+r;
 const build=5*w+2*total+2*pkg+4*meta+2*bw+4*bc+2*bytes(cap)+2*c.policy_view_bytes+r;
 const native=5*w+4*(total+bc)+2*limit.metadata_bytes+2*bw+4*bc+r;
 if(c.base_wire_bytes!==bw||c.base_content_bytes!==bc||c.base_logical_charge_bytes!==baseCharge||c.compiler_content_bytes!==total
  ||c.inventory_metadata_bytes!==i||c.capture_policy_metadata_bytes!==bytes(cap)||c.policy_view_bytes<bytes(cap)
  ||c.wire_bytes!==w||c.metadata_bytes!==meta||c.capture_upper_bound_bytes!==capture
  ||c.build_bytes!==build||c.native_bytes!==native||c.limit_bytes!==limit.image_bytes||pkg>cap.max_file_bytes)
  refuse('compiler_join_cost_mismatch');
 if(meta>limit.metadata_bytes||Math.max(capture,build,native)>limit.image_bytes)refuse('compiler_join_phase_budget');
 checkBudget();const entries=[],facts={};const token=Object.freeze({});
 try{
  for(const row of k.rows){
   const raw=Buffer.from(row.utf8Base64,'base64');
   if(raw.length!==row.bytes||raw.toString('base64')!==row.utf8Base64||digest(raw)!==row.raw_sha256)refuse('compiler_join_content_mismatch');
   let text;try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw).replace(/^\ufeff/,'');}catch{refuse('compiler_join_encoding');}
   if(digest(text)!==row.host_text_sha256)refuse('compiler_join_content_mismatch');
   const path=compiler+'/'+row.name;entries.push({path,role:'compiler',raw});facts[path]=row;
  }
  capturedCompilerAdmissions.set(token,{entries,facts,native_charge_bytes:native,
   inventory_sha256:m.inventory_sha256,inventory_content_sha256:k.inventory_content_sha256,envelope_sha256:hashObject(e)});
  return createCapturedProviderImage(ts,compilerSourceSha,p,service,token);
 }finally{capturedCompilerAdmissions.delete(token);entries.length=0;}
}


function createCapturedProviderImage(ts,compilerSourceSha,p,service,compilerInput=null){
 const {refuse,hashObject,bytes,project,digest,checkBudget}=service;
 const compiler=compilerInput===null?null:capturedCompilerAdmissions.get(compilerInput);
 if(compilerInput!==null&&!compiler)refuse('compiler_join_token_required');
 if(!exact(p,['version','capture','capture_sha256','binding_basis','packages','package_policy','image_policy','context','schemas','expected','files','config_base64','project_manifest_base64','provider_policy','provider_schemas'])
  ||p.version!=='v1-private-captured-provider-packet'||!sha(compilerSourceSha)||!p.capture||hashObject(p.capture)!==p.capture_sha256)refuse('captured_provider_packet_refused');
 if(!p.image_policy||!p.image_policy.limits||!p.binding_basis)refuse('captured_provider_packet_refused');
 const c=p.capture,b=p.binding_basis,limit=p.image_policy.limits;
 if(!exact(b,['atlas_snapshot_id','atlas_sha256','producer_run_id','source_sha256'])
  ||c.atlas_snapshot_id!==b.atlas_snapshot_id||c.atlas_sha256!==b.atlas_sha256||!sha(b.atlas_snapshot_id)||!sha(b.atlas_sha256)
  ||!b.source_sha256||!exact(b.source_sha256,[c.source_key])||b.source_sha256[c.source_key]!==c.source_sha256
  ||!c.auxiliary_files||typeof c.auxiliary_files!=='object'||Array.isArray(c.auxiliary_files))refuse('captured_provider_binding_refused');
 const wireBytes=bytes(p),facts=c.auxiliary_files;
 if(Object.values(facts).some(row=>!row||typeof row!=='object'||!Number.isSafeInteger(row.size_bytes)||row.size_bytes<0))refuse('captured_provider_binding_refused');
 const contentBytes=Object.values(facts).reduce((sum,row)=>sum+row.size_bytes,0);
 if(!Number.isSafeInteger(contentBytes)||contentBytes<0||contentBytes>limit.auxiliary_bytes||wireBytes>limit.image_bytes)refuse('captured_provider_budget');
 const sourceRows=p.files.filter(row=>row.role==='source');
 if(sourceRows.length!==1||sourceRows[0].path!==c.source_key)refuse('captured_provider_source_mapping');
 const expectedBytes=Object.values(facts).reduce((sum,row)=>sum+row.size_bytes,0);
 const sourceWire=sourceRows[0].utf8Base64;
 if(!Number.isSafeInteger(c.source_bytes)||c.source_bytes<0||c.source_bytes>limit.source_file_bytes
  ||typeof sourceWire!=='string'||sourceWire.length!==4*Math.ceil(c.source_bytes/3))refuse('captured_provider_budget');
 const bridgeCharge=compiler?.native_charge_bytes??5*wireBytes+4*(c.source_bytes+expectedBytes)+2*limit.metadata_bytes;
 if(bridgeCharge>limit.image_bytes)refuse('captured_provider_budget');
 const admitted=service.admit(p.packages,p.package_policy,p.image_policy,p.context,p.schemas,p.expected),suppliedSha=hashObject(p.expected);
 checkBudget();
 const source=Buffer.from(sourceWire,'base64');
 if(source.length!==c.source_bytes||source.toString('base64')!==sourceWire)refuse('captured_provider_encoding');
 function decode(wire){if(typeof wire!=='string'||wire.length>4*Math.ceil(limit.auxiliary_file_bytes/3))refuse('captured_provider_budget');const raw=Buffer.from(wire,'base64');if(raw.toString('base64')!==wire)refuse('captured_provider_encoding');return raw;}
 const entries=p.files.map(row=>({path:project+'/'+row.path,role:row.role,raw:row===sourceRows[0]?source:decode(row.utf8Base64)}));
 entries.push({path:project+'/tsconfig.json',role:'auxiliary',raw:decode(p.config_base64)},
  {path:project+'/package.json',role:'auxiliary',raw:decode(p.project_manifest_base64)},
  ...admitted.entries.map(({path,role,raw})=>({path,role,raw})),...(compiler?.entries??[]));
 const seen=new Set();
 for(const row of p.packages.files){const key='node_modules/'+row.package+'/'+row.path;if(row.virtual_path!==project+'/'+key)refuse('captured_provider_package_mapping');}
 for(const row of entries){
  if(seen.has(row.path))refuse('captured_provider_duplicate_path');seen.add(row.path);
  if(row.role==='source'){if(digest(row.raw)!==c.source_sha256)refuse('captured_provider_source_content');}
  else if(row.role!=='compiler'){const key=row.path.slice(project.length+1),fact=facts[key];if(!fact||fact.status!=='ok'||fact.canonical_file_path!==true||fact.size_bytes!==row.raw.length||fact.raw_sha256!==digest(row.raw))refuse('captured_provider_auxiliary_content');}
 }
 if(seen.size!==Object.keys(facts).length+1+(compiler?.entries.length??0))refuse('captured_provider_roster_mismatch');
 const binding={...b,source_sha256:{[project+'/'+c.source_key]:c.source_sha256},
  policy_sha256:hashObject(p.image_policy),query_context_sha256:hashObject(p.context),
  supplied_admission_sha256:suppliedSha,compiler_version:ts.version,compiler_source_sha256:compilerSourceSha};
 const {prepareProviderInput}=require('./owned_provider_symbols.cjs');
 const provider=prepareProviderInput(p.provider_policy,p.provider_schemas,{
  base_runtime_binding_sha256:hashObject(binding),supplied_admission_sha256:suppliedSha,
  query_context_sha256:hashObject(p.context),image_policy_sha256:hashObject(p.image_policy),query_probe_binding_sha256:null,
  compiler_version:ts.version,compiler_source_sha256:compilerSourceSha,metadata_bytes:limit.metadata_bytes},
  {refuse,hashObject,bytes,checkBudget});
 let image;
 try{
  image=service.create(ts,{entries,namespace_complete:true,query_context:p.context},binding,p.image_policy,admitted,provider);
  const expected=JSON.stringify({image_sha256:image.summary.image_sha256,envelope_sha256:image.summary.envelope_sha256});
  for(const row of entries){
   const view=image.observeSourceRole(digest(row.path),expected,limit.metadata_bytes);
   if(view.input_role!==row.role||view.raw_sha256!==digest(row.raw))refuse('captured_provider_held_role_mismatch');
   const fact=row.role==='compiler'?compiler.facts[row.path]:facts[row.path.slice(project.length+1)];
   if(row.role!=='source'&&view.host_sha256!==fact.host_text_sha256)refuse('captured_provider_held_host_mismatch');
  }
  checkBudget();
  const result=Object.freeze({image,capture_sha256:p.capture_sha256,
   correspondence_sha256:hashObject({capture_sha256:p.capture_sha256,image_sha256:image.summary.image_sha256,envelope_sha256:image.summary.envelope_sha256,...(compiler?{compiler_inventory_sha256:compiler.inventory_sha256,compiler_inventory_content_sha256:compiler.inventory_content_sha256}: {})}),
   ...(compiler?{compiler_inventory_sha256:compiler.inventory_sha256,compiler_inventory_content_sha256:compiler.inventory_content_sha256,compiler_envelope_sha256:compiler.envelope_sha256}:{}),
   bridge_logical_charge_bytes:bridgeCharge,status:'PRIVATE_CAPTURED_PROVIDER_IMAGE_NOT_ADMITTED',
   origin_authenticated:false,program_executed:false,production_enabled:false,semantic_lineage:false,cache_eligible:false,
   dispose(){image.dispose();},toJSON(){throw new TypeError('captured_provider_image_not_serializable');}});
  return result;
 }catch(error){image?.dispose();throw error;}
}

function ownCoordinatorTree(root,limit,service){
 const work=[root],seen=new Set(),order=[];let slots=0;
 while(work.length){
  const value=work.pop();if(value===null||typeof value!=='object')service.refuse('coordinator_data_refused');
  if(seen.has(value))service.refuse('coordinator_data_refused');seen.add(value);
  const array=Array.isArray(value),proto=Object.getPrototypeOf(value);
  if(array&&value.length>limit)service.refuse('coordinator_graph_budget');
  if(proto!==(array?Array.prototype:Object.prototype)&&!(proto===null&&!array))service.refuse('coordinator_data_refused');
  const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors);
  if(keys.some(key=>typeof key!=='string')||array&&(keys.length!==value.length+1
   ||Array.from({length:value.length},(_,i)=>String(i)).some(key=>!Object.hasOwn(descriptors,key))))service.refuse('coordinator_data_refused');
  for(const key of keys){
   if(array&&key==='length')continue;
   const d=descriptors[key];if(!d.enumerable||!Object.hasOwn(d,'value'))service.refuse('coordinator_data_refused');
   if(++slots>limit)service.refuse('coordinator_graph_budget');
   const x=d.value;
   if(x!==null&&typeof x==='object')work.push(x);
   else if(x!==null&&!['string','boolean'].includes(typeof x)&&!(typeof x==='number'&&Number.isFinite(x)))service.refuse('coordinator_data_refused');
  }
  order.push(value);service.checkBudget();
 }
 // Postorder also reaches mutable children of an already frozen parent.
 for(let i=order.length-1;i>=0;i--)service.freezeData(order[i]);
 return slots;
}
function prepareCapturedProviderCoordinator(ts,compilerSourceSha,envelope,preflightJson,remainingMetadataBytes,service){
 const {refuse,hashObject,bytes,digest,freezeData,checkBudget,project}=service;
 if(typeof preflightJson!=='string'||!Number.isSafeInteger(remainingMetadataBytes)||remainingMetadataBytes<1
  ||Buffer.byteLength(preflightJson,'utf8')>remainingMetadataBytes)refuse('coordinator_preflight_refused');
 let f;try{f=JSON.parse(preflightJson);}catch{refuse('coordinator_preflight_refused');}
 if(digest(preflightJson)!==hashObject(f))refuse('coordinator_preflight_refused');
 const digests=['packet_sha256','capture_sha256','compiler_inventory_sha256','compiler_inventory_content_sha256','compiler_source_sha256'];
 if(!exact(f,['version',...digests,'compiler_version','producer_run_id','wire_bytes','metadata_limit_bytes','image_limit_bytes'])
  ||f.version!=='v1-private-provider-coordinator-preflight'||digests.some(key=>!sha(f[key]))
  ||typeof f.producer_run_id!=='string'||!f.producer_run_id
  ||['wire_bytes','metadata_limit_bytes','image_limit_bytes'].some(key=>!Number.isSafeInteger(f[key])||f[key]<1)
  ||remainingMetadataBytes>f.metadata_limit_bytes)refuse('coordinator_preflight_refused');
 if(f.compiler_version!==ts.version||f.compiler_source_sha256!==compilerSourceSha)refuse('coordinator_loader_mismatch');
 const preflightBytes=Buffer.byteLength(preflightJson,'utf8');
 if(6*preflightBytes>remainingMetadataBytes||7*f.wire_bytes>f.image_limit_bytes)refuse('coordinator_budget');
 const nodes=ownCoordinatorTree(envelope,remainingMetadataBytes,service);
 if(hashObject(envelope)!==f.packet_sha256||bytes(envelope)!==f.wire_bytes)refuse('coordinator_packet_mismatch');
 const p=envelope.base_packet,c=envelope.compiler?.inventory,limit=p?.image_policy?.limits;
 if(!limit||limit.metadata_bytes!==f.metadata_limit_bytes||limit.image_bytes!==f.image_limit_bytes
  ||p.capture_sha256!==f.capture_sha256||c?.inventory_sha256!==f.compiler_inventory_sha256
  ||hashObject(c)!==f.compiler_inventory_content_sha256||c.compiler_version!==f.compiler_version
  ||c.installed_module_sha256!==f.compiler_source_sha256||p.binding_basis.producer_run_id!==f.producer_run_id)
  refuse('coordinator_input_pins_mismatch');
 const up=envelope.cost;
 const graph=7*f.wire_bytes+6*preflightBytes+2*up.base_wire_bytes+4*up.base_content_bytes+2*limit.metadata_bytes+up.caller_residual_bytes;
 if(!Number.isSafeInteger(graph)||graph>limit.image_bytes||up.native_bytes+6*preflightBytes>limit.image_bytes)refuse('coordinator_budget');
 let held;
 try{
  held=createCapturedCompilerProviderImage(ts,compilerSourceSha,envelope,service);
  const expected=held.image.prepareProviderReceiptExpected(remainingMetadataBytes);
  const source=held.image.observeSourceRole(digest(project+'/'+p.capture.source_key),
   JSON.stringify({image_sha256:held.image.summary.image_sha256,envelope_sha256:held.image.summary.envelope_sha256}),remainingMetadataBytes);
  const summary={version:'v1-private-provider-input-coordinator',status:'PRIVATE_PROVIDER_COORDINATOR_PREPARED_NOT_EXECUTED',
   scope:'historical_preparation_metadata',capture_sha256:f.capture_sha256,preflight_sha256:hashObject(f),
   compiler_inventory_sha256:f.compiler_inventory_sha256,image_sha256:held.image.summary.image_sha256,
   envelope_sha256:held.image.summary.envelope_sha256,native_expected_frame_sha256:expected.native_expected_frame_sha256,
   source_role_view_sha256:hashObject(source),origin_authenticated:false,loaded_code_attested:false,program_executed:false,
   production_enabled:false,semantic_lineage:false,cache_eligible:false,publication_authority:false,
   cost:{basis:'separate_managed_graph_handoff_and_image_phases_not_heap',graph_nodes:nodes,graph_handoff_bytes:graph,
    upstream_native_bytes:up.native_bytes,preflight_bytes:preflightBytes,output_bytes:0,additional_metadata_bytes:0,
    metadata_charge_bytes:0,native_charge_bytes:0}};
  const fixed=6*preflightBytes+2*bytes(expected)+2*bytes(source);
  let previous;do{previous=summary.cost.output_bytes;summary.cost.output_bytes=bytes(summary);
   summary.cost.additional_metadata_bytes=fixed+3*summary.cost.output_bytes;
   summary.cost.metadata_charge_bytes=expected.cost.logical_charge_bytes+source.cost.additional_metadata_bytes+summary.cost.additional_metadata_bytes;
   summary.cost.native_charge_bytes=up.native_bytes+summary.cost.additional_metadata_bytes;
  }while(previous!==summary.cost.output_bytes);
  if(summary.cost.metadata_charge_bytes>remainingMetadataBytes||summary.cost.metadata_charge_bytes>limit.metadata_bytes
   ||summary.cost.native_charge_bytes>limit.image_bytes)refuse('coordinator_budget');
  checkBudget();const frozen=freezeData(summary);checkBudget();let disposed=false;
  return Object.freeze({summary:frozen,expected,source_view:source,
   dispose(){if(disposed)return false;held.dispose();disposed=true;return true;},
   toJSON(){throw new TypeError('private_provider_coordinator_not_serializable');}});
 }catch(primary){
  try{held?.dispose();}catch(cleanup){throw new AggregateError([primary,cleanup],'private_provider_coordinator_cleanup_failed',{cause:primary});}
  throw primary;
 }
}

module.exports={suppliedPolicies,createCapturedProviderImage,createCapturedCompilerProviderImage,prepareCapturedProviderCoordinator};
