'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),Module=require('node:module');
const root=path.resolve(__dirname,'../../..');
const read=p=>JSON.parse(fs.readFileSync(path.join(root,p),'utf8'));
const settings=read('config/analysis_snapshot_lineage_contract.json').artifacts.ts_diagnostics;
const policy=settings.private_provider_context_brief;
const schemas=Object.fromEntries(Object.entries(policy.schemas).map(([k,p])=>[k,read(p)]));
const nativeSchemas={expected:read('config/schemas/owned_provider_symbol_expected.schema.json'),observation:read('config/schemas/owned_provider_symbol_observation.schema.json')};
const {projectProviderContext,projectProviderContextFile,matchProviderContextAdmission,verifyProviderReceipt}=require('../../core/owned_provider_context_brief.cjs');
const {observeProviderContext,observeProviderContextFile}=require('../../../output/reports/private_provider_context_brief_v1.cjs');
const providerParent=require('../../../output/reports/private_query_receipt_observer_v2.cjs');
const fileOnly=process.argv.includes('--file-view-only'),admissionOnly=process.argv.includes('--admission-only'),receiptOnly=process.argv.includes('--receipt-only');
const filePolicy=settings.private_provider_context_file_view;
const fileSchemas=Object.fromEntries(Object.entries(filePolicy.schemas).map(([k,p])=>[k,read(p)]));
const admissionPolicy=admissionOnly?settings.private_provider_context_admission_relation:null;
const admissionSchemas=admissionOnly?{...Object.fromEntries(Object.entries(admissionPolicy.schemas).map(([k,p])=>[k,read(p)])),file_observation:fileSchemas.observation,provider_observation:schemas.observation}:null;
const canon=v=>Array.isArray(v)?'['+v.map(canon).join(',')+']':v&&typeof v==='object'?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}':JSON.stringify(v);
const hash=v=>crypto.createHash('sha256').update(canon(v)).digest('hex'),sha=s=>crypto.createHash('sha256').update(s,'utf8').digest('hex');
const clone=x=>JSON.parse(JSON.stringify(x)),limit=settings.private_supplied_multifile_image.limits.metadata_bytes;
const flags={production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false};
function fresh(){
 const src=sha('/virtual/context.d.ts'),host=sha('synthetic declaration metadata'),dep=sha('/virtual/bundled.d.ts'),depText=sha('bundled declaration metadata');
 const names=['vite','node:fs','chai','chai','ordinary','alias','parse-only','@scope/pkg/subpath'];
 const states=['unavailable','unavailable','present_module','present_module','present_non_module','alias_unfollowed','source_parse_unavailable','unavailable'];
 const declaration={source_path_sha256:dep,source_raw_sha256:depText,source_host_sha256:depText,source_role:'auxiliary',declaration_span_utf16:{start:0,end:10},declaration_form:'module_declaration',source_file_external_module:false};
 const bases=names.map((name,i)=>({source_path_sha256:src,source_raw_sha256:host,source_host_sha256:host,module_name_sha256:sha(name),kind:'import',mode:'import',start_utf16:10+i*10,end_utf16:15+i*10,status:'no_file_resolution',target:null}));
 const rows=bases.map((b,i)=>({source_path_sha256:src,source_raw_sha256:host,source_host_sha256:host,module_name_sha256:b.module_name_sha256,reference_kind:b.kind,native_mode:b.mode,literal_span_utf16:{start:b.start_utf16,end:b.end_utf16},base_resolution_row_sha256:hash(b),symbol_query_state:states[i],declaration_evidence:[2,3,4].includes(i)?'owned_declarations':'none_reported',declarations:[2,3,4].includes(i)?[{...clone(declaration),declaration_form:i===4?'other_owned_node':'module_declaration',declaration_span_utf16:{start:i===4?20:0,end:i===4?30:10}}]:[]}));
 const packagePolicy=clone(settings.private_supplied_multifile_packages);
 const providerExpected={version:'v1-private-provider-symbol-expected',...Object.fromEntries(['policy_sha256','policy_schema_sha256','request_schema_sha256','base_runtime_binding_sha256','supplied_admission_sha256','query_context_sha256','image_policy_sha256','compiler_source_sha256'].map(k=>[k,sha(k)])),expected_schema_sha256:hash(nativeSchemas.expected),observation_schema_sha256:hash(nativeSchemas.observation),query_probe_binding_sha256:null,compiler_version:'synthetic-metadata-only'};
 const provider={version:'v1-private-provider-symbol-observation',status:'PRIVATE_SYMBOL_BINDING_NOT_ADMITTED',policy_sha256:providerExpected.policy_sha256,provider_symbol_binding_sha256:hash(providerExpected),diagnostic_snapshot_phase:'before_provider_symbol_observation',selection:{selected:rows.length,omitted:2},rows,counters:{reference_rows_seen:rows.length+2,eligible_literal_rows:rows.length,checker_accessor_calls:1,symbol_queries_attempted:rows.length,symbol_queries_completed:rows.length,unavailable_rows:4,declaration_nodes_inspected:3,owned_declaration_rows:3,source_files_validated:1,source_stability_checks:2},coverage_limits:[],...flags};
 const result={status:'DIAGNOSTIC_EXPERIMENT_NOT_ADMITTED',image_sha256:sha('image'),envelope_sha256:sha('envelope'),diagnostics:[],host_calls:[],source_files:[{path_sha256:src,text_sha256:host},{path_sha256:dep,text_sha256:depText}],package_observation:{files:[{path_sha256:src,raw_sha256:host,host_sha256:host,read_count:1,reported_source_file:true,role:'declaration'},{path_sha256:dep,raw_sha256:depText,host_sha256:depText,read_count:1,reported_source_file:true,role:'declaration'}],resolutions:bases,package_policy_sha256:hash(packagePolicy),inventory_sha256:packagePolicy.inventory_sha256,...flags},query_config_observation:{...flags},provider_symbol_observation:provider,...flags};
 function frame(keys){return hash(Object.fromEntries(keys.map(k=>[k,result[k]])));}
 result.package_read_receipt_sha256=frame(['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_observation']);
 result.query_config_receipt_sha256=frame(['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_read_receipt_sha256','query_config_observation']);
 result.provider_symbol_receipt_sha256=hash({...Object.fromEntries(['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_read_receipt_sha256','query_config_receipt_sha256','provider_symbol_observation'].map(k=>[k,result[k]])),virtual_query_probe_receipt_sha256:null});
 const parentExpected={version:'v2-private-query-receipt-expected',metadata_bytes:limit,image_sha256:result.image_sha256,envelope_sha256:result.envelope_sha256,query_probe_binding_sha256:null,required_path_sha256:[src],provider_expected:providerExpected,expected_schema:nativeSchemas.expected,observation_schema:nativeSchemas.observation};
 const carrier={version:'v1-private-provider-context-carrier',parent_view_sha256:hash(result),image_sha256:result.image_sha256,envelope_sha256:result.envelope_sha256,package_read_receipt_sha256:result.package_read_receipt_sha256,query_config_receipt_sha256:result.query_config_receipt_sha256,provider_symbol_receipt_sha256:result.provider_symbol_receipt_sha256,package_policy_sha256:hash(packagePolicy),inventory_sha256:packagePolicy.inventory_sha256,provider_observation:provider,source_files:result.source_files,package_files:result.package_observation.files,selected_base_rows:bases,uri_status:null,uri_receipt_sha256:null};
 const request={version:'v1-private-provider-context-request',package_policy_json:canon(packagePolicy),module_labels:[...new Set(names)].map(label=>({sha256:sha(label),label})),file_labels:[],presentation:{max_groups:100}};
 const b={c:carrier,r:request,p:clone(policy),s:clone(schemas),e:{},result,parentExpected,limit};rebind(b);return b;
}
function rebind(b){
 b.e={version:'v1-private-provider-context-expected',metadata_bytes:b.limit,
  ...Object.fromEntries(Object.entries(b.s).map(([k,s])=>[k+'_schema_sha256',hash(s)])),
  policy_sha256:hash(b.p),...Object.fromEntries(['parent_view_sha256','image_sha256','envelope_sha256','provider_symbol_receipt_sha256','package_policy_sha256'].map(k=>[k,b.c[k]])),carrier_sha256:hash(b.c),request_sha256:hash(b.r)};
}
const call=b=>projectProviderContext(canon(b.c),canon(b.r),canon(b.e),canon(b.p),canon(b.s),b.limit);
function adapterCall(b,change){
 const anchor={version:'v1-private-provider-context-anchor',metadata_bytes:b.limit,parent_view_sha256:hash(b.result),policy_sha256:hash(b.p),request_sha256:hash(b.r),
  ...Object.fromEntries(Object.entries(b.s).map(([k,s])=>[k+'_schema_sha256',hash(s)]))};
 if(change)change(anchor);
 return observeProviderContext(canon(b.result),canon(b.parentExpected),canon(b.r),canon(b.p),canon(b.s),canon(anchor),b.limit);
}
const results=[];
function check(id,fn){try{fn();results.push({id,status:'PASS'});}catch(e){results.push({id,status:'FAIL',message:e.message,code:e.code??null});}}
function denied(id,mutate,code){
 check(id,()=>{const b=fresh();mutate(b);rebind(b);assert.throws(()=>call(b),e=>e.code===code);});
}
function rename(b,i,name){
 const row=b.c.provider_observation.rows[i],base=b.c.selected_base_rows[i];
 const old=row.module_name_sha256;row.module_name_sha256=sha(name);base.module_name_sha256=sha(name);row.base_resolution_row_sha256=hash(base);
 b.r.module_labels=b.r.module_labels.filter(x=>x.sha256!==old);if(!b.r.module_labels.some(x=>x.sha256===sha(name)))b.r.module_labels.push({sha256:sha(name),label:name});
}

function fileBind(f) {
 f.r.expected_full_observation_sha256=hash(f.o);
 f.r.expected_parent_view_sha256=f.o.binding.parent_view_sha256;
 f.r.expected_source_inventory_sha256=f.inventory===null?null:hash(f.inventory);
 f.e={version:f.p.expected_version,metadata_bytes:f.limit,parent_view_sha256:f.o.binding.parent_view_sha256,
  full_observation_sha256:hash(f.o),source_inventory_sha256:f.inventory===null?null:hash(f.inventory),
  request_sha256:hash(f.r),policy_sha256:hash(f.p),
  ...Object.fromEntries(Object.entries(f.s).map(([k,v])=>[k+'_schema_sha256',hash(v)]))};
}
function fileFresh(b=fresh()) {
 const full=call(b);
 const f={b,o:clone(full.observation),inventory:clone(b.c.source_files),p:clone(filePolicy),s:{...clone(fileSchemas),provider_observation:clone(schemas.observation),source_files:clone(schemas.carrier.properties.source_files)},limit:b.limit};
 f.r={version:f.p.request_version,expected_full_observation_sha256:hash(f.o),expected_parent_view_sha256:f.o.binding.parent_view_sha256,
  expected_source_inventory_sha256:hash(f.inventory),source_path_sha256:f.inventory[0].path_sha256,source_label:null,presentation:{max_groups:100,max_occurrences:100}};
 fileBind(f);return f;
}
const fileCall=f=>projectProviderContextFile(...[f.o,f.inventory,f.r,f.e,f.p,f.s].map(canon),f.limit);
function fileOptions(b) {
 const f=fileFresh(b);
 return {version:f.p.options_version,request:f.r,policy:f.p,schemas:clone(fileSchemas),
  anchor:{version:'v1-private-provider-context-file-anchor',metadata_bytes:b.limit,parent_view_sha256:hash(b.result),
   full_observation_sha256:hash(f.o),source_inventory_sha256:hash(b.result.source_files),request_sha256:hash(f.r),policy_sha256:hash(f.p),
   request_schema_sha256:hash(fileSchemas.request),observation_schema_sha256:hash(fileSchemas.observation)}};
}
function fileAdapter(b,options=fileOptions(b)) {
 const anchor={version:'v1-private-provider-context-anchor',metadata_bytes:b.limit,parent_view_sha256:hash(b.result),policy_sha256:hash(b.p),request_sha256:hash(b.r),
  ...Object.fromEntries(Object.entries(b.s).map(([k,v])=>[k+'_schema_sha256',hash(v)]))};
 return observeProviderContextFile(...[b.result,b.parentExpected,b.r,b.p,b.s,anchor,options].map(canon),b.limit);
}
function fileDenied(id,mutate,code) {
 check(id,()=>{const f=fileFresh();mutate(f);fileBind(f);assert.throws(()=>fileCall(f),e=>e.code===code);});
}
function fileControls() {
 check('file_complete_same_source_and_owned_nodes',()=>{const f=fileFresh(),v=fileCall(f),o=v.observation;
  assert.equal(o.source_observed,true);assert.equal(o.status,f.p.statuses.observed);assert.equal(o.counts.source_selected,8);
  assert.equal(o.counts.source_declaration_references,3);assert.equal(o.counts.source_unique_declarations,2);
  assert.equal(o.counts.parent_considered,10);assert.equal(o.counts.parent_excluded,2);
  assert.deepEqual(o.groups,f.o.groups);assert.equal(o.binding.source_text_role,'compiler_host_text_sha256');});
 check('file_filter_preserves_original_ordinals_and_parent_counts',()=>{const b=fresh(),base=b.c.selected_base_rows[7],row=b.c.provider_observation.rows[7],dep=b.c.source_files[1];
  Object.assign(base,{source_path_sha256:dep.path_sha256,source_raw_sha256:dep.text_sha256,source_host_sha256:dep.text_sha256});
  Object.assign(row,{source_path_sha256:dep.path_sha256,source_raw_sha256:dep.text_sha256,source_host_sha256:dep.text_sha256,base_resolution_row_sha256:hash(base)});
  rebind(b);const f=fileFresh(b),o=fileCall(f).observation;
  assert.equal(o.counts.parent_selected,8);assert.equal(o.counts.source_selected,7);assert.equal(o.counts.source_excluded,1);
  assert.deepEqual(o.groups.flatMap(g=>g.occurrences).map(x=>x.ordinal).sort((a,b)=>a-b),[0,1,2,3,4,5,6]);});
 check('file_known_empty_uses_positive_inventory',()=>{const f=fileFresh();f.r.source_path_sha256=f.inventory[1].path_sha256;fileBind(f);const o=fileCall(f).observation;
  assert.equal(o.status,f.p.statuses.empty);assert.equal(o.source_observed,true);assert.equal(o.counts.source_selected,0);
  assert.equal(o.counts.source_excluded,8);assert.deepEqual(o.groups,[]);assert.equal(o.source_grounded_for_inspection,false);});
 check('file_missing_inventory_is_unknown_not_empty',()=>{const f=fileFresh();f.inventory=null;fileBind(f);const o=fileCall(f).observation;
  assert.equal(o.status,f.p.statuses.unavailable);assert.equal(o.source_observed,null);assert.equal(o.counts.source_selected,null);
  assert.equal(o.counts.occurrences_omitted,null);assert.equal(o.binding.source_text_sha256,null);});
 check('file_foreign_source_is_unknown_not_clean',()=>{const f=fileFresh();f.r.source_path_sha256=sha('not in this parent');fileBind(f);const o=fileCall(f).observation;
  assert.equal(o.status,f.p.statuses.unavailable);assert.equal(o.source_observed,null);assert.equal(o.counts.source_groups,null);assert.deepEqual(o.groups,[]);});
 check('file_display_and_source_counts_remain_distinct',()=>{const f=fileFresh();f.r.presentation={max_groups:2,max_occurrences:3};fileBind(f);const o=fileCall(f).observation;
  assert.equal(o.counts.source_selected,8);assert.equal(o.counts.source_groups,7);assert.equal(o.counts.occurrences_shown,2);
  assert.equal(o.counts.occurrences_omitted,6);assert.equal(o.counts.groups_shown,2);assert.equal(o.counts.groups_omitted,5);
  assert.equal(o.counts.source_declaration_references,3);assert.equal(o.counts.shown_declaration_references,0);});
 check('file_zero_display_does_not_make_source_empty',()=>{const f=fileFresh();f.r.presentation.max_occurrences=0;fileBind(f);const o=fileCall(f).observation;
  assert.equal(o.status,f.p.statuses.observed);assert.equal(o.counts.source_selected,8);assert.equal(o.counts.occurrences_shown,0);
  assert.equal(o.counts.occurrences_omitted,8);assert.equal(o.counts.groups_omitted,7);});
 check('file_safe_known_label_and_utf16_only',()=>{const f=fileFresh();f.r.source_label='/virtual/context.d.ts';fileBind(f);const v=fileCall(f);
  assert.equal(v.observation.source_label,f.r.source_label);assert(v.text.includes('UTF-16'));
  assert(!v.text.includes('source_range'));assert.equal(v.observation.one_shot_edit_ready,false);});
 fileDenied('file_unbound_request_label_refused',f=>{f.r.source_path_sha256=sha('foreign');f.r.source_label='foreign';},'brief_label_refused');
 fileDenied('file_wrong_label_hash_refused',f=>{f.r.source_label='different';},'brief_label_refused');
 fileDenied('file_duplicate_inventory_refused',f=>f.inventory.push(clone(f.inventory[0])),'file_source_inventory_refused');
 fileDenied('file_host_text_drift_refused',f=>{f.inventory[0].text_sha256=sha('changed host text');},'file_source_inventory_refused');
 fileDenied('file_partial_parent_display_refused',f=>{f.o.counts.groups_omitted=1;},'file_parent_incomplete');
 fileDenied('file_counter_drift_refused',f=>{f.o.counts.parent_selected++;},'file_parent_counts_refused');
 fileDenied('file_duplicate_ordinal_refused',f=>{const rows=f.o.groups.flatMap(g=>g.occurrences);rows[1].ordinal=rows[0].ordinal;},'file_parent_rows_refused');
 fileDenied('file_state_group_mismatch_refused',f=>{f.o.groups[0].symbol_state=f.o.groups[0].symbol_state==='unavailable'?'present_module':'unavailable';},'file_parent_rows_refused');
 fileDenied('file_negative_display_refused',f=>{f.r.presentation.max_occurrences=-1;},'brief_schema_value_refused');
 fileDenied('file_unreviewed_raw_field_refused',f=>{f.r.raw_source='not a metadata field';},'brief_schema_value_refused');
 fileDenied('file_promoted_policy_refused',f=>{f.p.production_enabled=true;},'file_policy_refused');
 fileDenied('file_external_schema_reference_refused',f=>{f.s.observation.properties.groups={$ref:'https://example.invalid/schema#/properties/groups'};},'file_schema_refused');
 fileDenied('file_unknown_schema_pointer_refused',f=>{f.s.observation.properties.groups={$ref:f.p.schema_roots.provider_observation+'#/properties/missing'};},'file_schema_refused');
 fileDenied('file_unsupported_schema_vocabulary_refused',f=>{f.s.request.anyOf=[];},'brief_schema_refused');
 check('file_independent_context_and_schema_anchors',()=>{for(const key of ['parent_view_sha256','full_observation_sha256','source_inventory_sha256','request_sha256','policy_sha256']){
   const f=fileFresh();f.e[key]=sha('independent wrong anchor');assert.throws(()=>fileCall(f),e=>e.code==='file_context_refused');
  }for(const key of Object.keys(fileFresh().s)){const f=fileFresh();f.e[key+'_schema_sha256']=sha('wrong schema');assert.throws(()=>fileCall(f),e=>e.code==='file_schema_binding_refused');}});
 check('file_request_cannot_choose_its_own_parent',()=>{const f=fileFresh();f.r.expected_parent_view_sha256=sha('self chosen');f.e.request_sha256=hash(f.r);
  assert.throws(()=>fileCall(f),e=>e.code==='file_context_refused');});
 check('file_output_detached_frozen_and_inputs_unchanged',()=>{const f=fileFresh(),before=canon([f.o,f.inventory,f.r]),v=fileCall(f);
  assert.equal(canon([f.o,f.inventory,f.r]),before);assert(Object.isFrozen(v.observation.groups[0].occurrences));
  assert.throws(()=>v.observation.groups.pop(),TypeError);f.o.groups.length=0;assert.equal(v.observation.counts.source_selected,8);});
 check('file_live_object_input_refused_without_getters',()=>{let getters=0;const x={get value(){getters++;return 1;}};
  assert.throws(()=>projectProviderContextFile(x,'','','','','',limit),e=>e.code==='file_serialized_input_refused');assert.equal(getters,0);});
 check('file_exact_budget_and_one_byte_below',()=>{const f=fileFresh();let cap=fileCall(f).cost.logical_charge_bytes;
  for(let i=0;i<20;i++){f.limit=cap;fileBind(f);const value=fileCall(f);if(value.cost.logical_charge_bytes===cap)break;cap=value.cost.logical_charge_bytes;}
  f.limit=cap;fileBind(f);assert.equal(fileCall(f).cost.logical_charge_bytes,cap);assert.equal(String(cap).length,String(cap-1).length);
  f.limit=cap-1;fileBind(f);assert.throws(()=>fileCall(f),e=>e.code==='file_metadata_budget');});
 check('file_oversize_wire_refused',()=>{const f=fileFresh();f.r.source_label='x'.repeat(limit);fileBind(f);
  assert.throws(()=>fileCall(f),e=>e.code==='file_metadata_budget');});
 check('file_coherent_metadata_does_not_authenticate_origin',()=>{const f=fileFresh();f.o.binding.parent_view_sha256=sha('fabricated');fileBind(f);const o=fileCall(f).observation;
  for(const k of ['actual_accepted','origin_authenticated','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority','source_grounded_for_inspection','one_shot_edit_ready','mutation_proposed'])assert.equal(o[k],false);});
 check('file_full_companion_and_default_adapter_sibling',()=>{const b=fresh(),before=call(b),legacy=adapterCall(b);const f=fileFresh(b);fileCall(f);
  assert.deepEqual(call(b),before);assert.deepEqual(legacy.projection,before);assert.equal(legacy.version,'v1-private-provider-context-adapter');
  assert(!Object.hasOwn(legacy,'source_inventory'));assert.equal(legacy.origin_authenticated,false);});
 check('file_opt_in_adapter_verifies_parent_once',()=>{const b=fresh(),options=fileOptions(b),original=providerParent.observeProviderReceipt;let calls=0;
  providerParent.observeProviderReceipt=(...args)=>{calls++;return original(...args);};
  let v;try{v=fileAdapter(b,options);}finally{providerParent.observeProviderReceipt=original;}
  assert.equal(calls,1);assert.equal(v.projection.observation.counts.source_selected,8);
  assert.equal(v.full_observation_sha256,options.anchor.full_observation_sha256);assert(v.cost.logical_charge_bytes<=limit);
  assert.equal(v.projection.observation.origin_authenticated,false);assert(!Object.hasOwn(v,'source_inventory'));});
 check('file_opt_in_adapter_independent_anchor_refused',()=>{const b=fresh(),options=fileOptions(b);options.anchor.source_inventory_sha256=sha('wrong parent inventory');
  assert.throws(()=>fileAdapter(b,options),e=>e.code==='file_adapter_anchor_refused');});
 check('file_opt_in_adapter_bad_schema_pin_refused',()=>{const b=fresh(),options=fileOptions(b);options.anchor.request_schema_sha256=sha('wrong request schema');
  assert.throws(()=>fileAdapter(b,options),e=>e.code==='file_adapter_anchor_refused');});
 check('file_adapter_budget_includes_parent_and_new_frames',()=>{const b=fresh();b.limit=adapterCall(b).cost.logical_charge_bytes;b.parentExpected.metadata_bytes=b.limit;rebind(b);
  assert.throws(()=>fileAdapter(b),e=>typeof e.code==='string'&&e.code.endsWith('metadata_budget'));});
}


function admissionBind(v) {
 Object.assign(v.e,{metadata_bytes:v.limit,input_sha256:hash(v.i),current_basis_sha256:hash(v.i.current_basis),producer_basis_sha256:hash(v.i.producer_basis),
  file_observation_sha256:hash(v.i.file_observation),policy_sha256:hash(v.p),schema_bundle_sha256:hash(v.s)});
}
function admissionFresh(file=fileCall(fileFresh()).observation) {
 const current={version:'v1-private-provider-current-basis',target_context_sha256:sha('target'),project_key:'synthetic-project',project_root_sha256:sha('owned root'),source_plane:'ordinary_source',source_key:'src/example.ts',atlas_primary_source:'sqlite_primary',atlas_primary_sha256:sha('storage bytes'),stored_metadata_sha256:sha('selected metadata'),source_policy_sha256:sha('source identity policy'),stored_source_identity:{algorithm:'sha256',role:'atlas_source_text',digest:sha('stored source differs from host')}};
 const scope=['target_context_sha256','project_key','project_root_sha256','source_plane','source_key','atlas_primary_source','atlas_primary_sha256'];
 const native={expected_frame_sha256:sha('native input expectation'),parent_view_sha256:file.binding.parent_view_sha256,full_observation_sha256:file.binding.full_observation_sha256,source_inventory_sha256:file.binding.source_inventory_sha256,source_path_sha256:file.binding.source_path_sha256,host_text_sha256:file.binding.source_text_sha256};
 const correspondence={version:'v1-owned-held-source-role-correspondence',capture_receipt_sha256:sha('held capture'),receipt_sha256:sha('owned role witness'),stored_metadata_sha256:current.stored_metadata_sha256,source_policy_sha256:current.source_policy_sha256,stored_source_identity:clone(current.stored_source_identity),host_text_sha256:native.host_text_sha256};
 const producer={version:'v1-private-provider-producer-basis',...Object.fromEntries(scope.map(k=>[k,current[k]])),atlas_commit:{snapshot_id:'synthetic-owned-commit',canonical_payload_sha256:sha('canonical atlas payload'),binding_sha256:sha('validated full commit')},native,correspondence};
 const v={i:{version:'v1-private-provider-admission-input',current_basis:current,producer_basis:producer,file_observation:clone(file)},p:clone(admissionPolicy),s:clone(admissionSchemas),limit,e:{version:'v1-private-provider-admission-expected',source_identity_policy_sha256:current.source_policy_sha256,anchors:{target_context_sha256:current.target_context_sha256,native_expected_frame_sha256:native.expected_frame_sha256,native_parent_view_sha256:native.parent_view_sha256,capture_receipt_sha256:correspondence.capture_receipt_sha256,correspondence_receipt_sha256:correspondence.receipt_sha256,atlas_commit_binding_sha256:producer.atlas_commit.binding_sha256}}};
 admissionBind(v);return v;
}
const admissionCall=v=>matchProviderContextAdmission(...[v.i,v.e,v.p,v.s].map(canon),v.limit);
function admissionUnavailable(id,mutate,reason) {
 check(id,()=>{const v=admissionFresh();mutate(v);admissionBind(v);const o=admissionCall(v);assert.equal(o.relation,'unavailable');assert.equal(o.eligible_file_observation_sha256,null);assert(o.reason_codes.includes(v.p.reason_codes[reason]),canon(o.reason_codes));});
}
function admissionRefused(id,mutate,code) {
 check(id,()=>{const v=admissionFresh();mutate(v);admissionBind(v);assert.throws(()=>admissionCall(v),e=>e.code===code);});
}
function admissionControls() {
 const authority=['actual_accepted','origin_authenticated','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority','snapshot_bound','source_grounded_for_inspection','one_shot_edit_ready','mutation_proposed'];
 check('ordinary_same_context_with_distinct_host_role',()=>{const v=admissionFresh(),o=admissionCall(v);assert.equal(o.relation,'matched');assert.deepEqual(o.reason_codes,[]);assert.equal(o.eligible_file_observation_sha256,hash(v.i.file_observation));assert.notEqual(v.i.current_basis.stored_source_identity.digest,v.i.producer_basis.native.host_text_sha256);assert.notEqual(o.binding.expected_sha256,v.i.producer_basis.native.expected_frame_sha256);assert.notEqual(o.binding.policy_sha256,v.i.file_observation.binding.policy_sha256);assert(!Object.hasOwn(o,'counts'));for(const k of authority)assert.equal(o[k],false);});
 check('declaration_role_and_json_primary_supported',()=>{const v=admissionFresh();v.i.current_basis.source_plane=v.i.producer_basis.source_plane='declaration_header';v.i.current_basis.source_key=v.i.producer_basis.source_key='types.d.ts';v.i.current_basis.atlas_primary_source=v.i.producer_basis.atlas_primary_source='json_primary';v.i.current_basis.stored_source_identity.role=v.i.producer_basis.correspondence.stored_source_identity.role='declaration_parser_input';admissionBind(v);assert.equal(admissionCall(v).relation,'matched');});
 check('policy_owns_output_status_and_reasons',()=>{const v=admissionFresh();v.p.statuses.matched='SYNTHETIC_MATCH_ONLY';v.p.statuses.unavailable='SYNTHETIC_UNKNOWN';v.p.reason_codes.scope_mismatch='SYNTHETIC_SCOPE';admissionBind(v);assert.equal(admissionCall(v).status,'SYNTHETIC_MATCH_ONLY');v.i.producer_basis.project_key='other';admissionBind(v);const o=admissionCall(v);assert.equal(o.status,'SYNTHETIC_UNKNOWN');assert(o.reason_codes.includes('SYNTHETIC_SCOPE'));});
 check('known_empty_is_unchanged_observation_reference',()=>{const f=fileFresh();f.r.source_path_sha256=f.inventory[1].path_sha256;fileBind(f);const v=admissionFresh(fileCall(f).observation),before=canon(v.i.file_observation);assert.equal(v.i.file_observation.counts.source_selected,0);const o=admissionCall(v);assert.equal(o.relation,'matched');assert.equal(o.eligible_file_observation_sha256,sha(before));assert.equal(canon(v.i.file_observation),before);assert(!Object.hasOwn(o,'groups'));});
 check('unknown_membership_not_zero_or_matched',()=>{const f=fileFresh();f.r.source_path_sha256=sha('outside inventory');fileBind(f);const v=admissionFresh(fileCall(f).observation),o=admissionCall(v);assert.equal(v.i.file_observation.counts.source_selected,null);assert.equal(o.relation,'unavailable');assert.equal(o.eligible_file_observation_sha256,null);});
 for(const key of ['target_context_sha256','project_key','project_root_sha256','source_key'])admissionUnavailable('scope_drift_'+key,v=>v.i.producer_basis[key]=key.endsWith('sha256')?sha('other'):'other','scope_mismatch');
 admissionUnavailable('source_plane_drift',v=>v.i.producer_basis.source_plane='declaration_header','scope_mismatch');
 for(const key of ['atlas_primary_source','atlas_primary_sha256'])admissionUnavailable('atlas_drift_equal_selected_data_'+key,v=>v.i.producer_basis[key]=key.endsWith('sha256')?sha('other atlas'):'json_primary','atlas_identity_mismatch');
 admissionUnavailable('equal_null_context_is_unknown',v=>{v.i.current_basis.target_context_sha256=v.i.producer_basis.target_context_sha256=v.e.anchors.target_context_sha256=null;},'current_basis_unavailable');
 admissionUnavailable('null_commit_not_primary_storage_identity',v=>v.i.producer_basis.atlas_commit.canonical_payload_sha256=null,'producer_basis_unavailable');
 admissionUnavailable('null_anchor_not_positive',v=>{v.e.anchors.capture_receipt_sha256=v.i.producer_basis.correspondence.capture_receipt_sha256=null;},'owner_anchor_unavailable');
 admissionUnavailable('stale_commit_anchor',v=>v.i.producer_basis.atlas_commit.binding_sha256=sha('other'),'owner_anchor_mismatch');
 admissionUnavailable('stale_capture_anchor',v=>v.i.producer_basis.correspondence.capture_receipt_sha256=sha('other'),'owner_anchor_mismatch');
 admissionUnavailable('source_metadata_is_not_text_hash',v=>v.i.producer_basis.correspondence.stored_metadata_sha256=v.i.producer_basis.native.host_text_sha256,'source_metadata_mismatch');
 admissionUnavailable('source_policy_independently_bound',v=>{v.i.current_basis.source_policy_sha256=v.i.producer_basis.correspondence.source_policy_sha256=sha('another policy');},'source_policy_mismatch');
 admissionUnavailable('source_identity_digest_drift',v=>v.i.producer_basis.correspondence.stored_source_identity.digest=sha('other'),'source_identity_mismatch');
 for(const algorithm of ['md5','unknown',null])admissionUnavailable('ineligible_algorithm_'+algorithm,v=>{v.i.current_basis.stored_source_identity.algorithm=v.i.producer_basis.correspondence.stored_source_identity.algorithm=algorithm;},'source_identity_unavailable');
 admissionUnavailable('sha256_name_does_not_convert_md5',v=>{v.i.current_basis.stored_source_identity.digest=v.i.producer_basis.correspondence.stored_source_identity.digest='a'.repeat(32);},'source_identity_unavailable');
 admissionUnavailable('unproved_role_not_inferred',v=>{v.i.current_basis.stored_source_identity.role=v.i.producer_basis.correspondence.stored_source_identity.role=null;},'source_identity_unavailable');
 admissionUnavailable('wrong_known_source_role',v=>{v.i.current_basis.stored_source_identity.role=v.i.producer_basis.correspondence.stored_source_identity.role='declaration_parser_input';},'source_identity_unavailable');
 admissionUnavailable('missing_owned_correspondence',v=>v.i.producer_basis.correspondence.version=null,'source_correspondence_unavailable');
 admissionUnavailable('host_relation_drift',v=>v.i.producer_basis.correspondence.host_text_sha256=sha('other'),'host_correspondence_mismatch');
 for(const key of ['parent_view_sha256','full_observation_sha256','source_inventory_sha256','source_path_sha256','host_text_sha256'])admissionUnavailable('native_binding_drift_'+key,v=>v.i.producer_basis.native[key]=sha('other native role'),'native_binding_mismatch');
 admissionUnavailable('logical_key_hash_is_not_virtual_path',v=>v.i.producer_basis.native.source_path_sha256=sha(v.i.current_basis.source_key),'native_binding_mismatch');
 admissionUnavailable('missing_native_input_frame',v=>v.i.producer_basis.native.expected_frame_sha256=null,'native_membership_unavailable');

 check('each_independent_pin_refuses',()=>{for(const key of ['input_sha256','current_basis_sha256','producer_basis_sha256','file_observation_sha256','policy_sha256','schema_bundle_sha256']){const v=admissionFresh();v.e[key]=sha('wrong pin');assert.throws(()=>admissionCall(v),e=>e.code==='admission_binding_refused');}});
 check('metadata_limit_binding',()=>{const v=admissionFresh();v.e.metadata_bytes--;assert.throws(()=>admissionCall(v),e=>e.code==='admission_binding_refused');});
 admissionRefused('native_frame_cannot_be_parent_view',v=>v.i.producer_basis.native.expected_frame_sha256=v.e.anchors.native_parent_view_sha256,'admission_anchor_role_refused');
 admissionRefused('native_view_cannot_be_expected_frame',v=>v.i.producer_basis.native.parent_view_sha256=v.e.anchors.native_expected_frame_sha256,'admission_anchor_role_refused');
 admissionRefused('unknown_input_field',v=>v.i.primary_verified=true,'brief_schema_value_refused');
 admissionRefused('promoted_file_observation',v=>v.i.file_observation.actual_accepted=true,'brief_schema_value_refused');
 admissionRefused('unknown_basis_field',v=>v.i.current_basis.snapshot_bound=true,'brief_schema_value_refused');
 admissionRefused('wrong_frame_version',v=>v.i.version='v2-private-provider-admission-input','brief_schema_value_refused');
 admissionRefused('policy_cannot_enable_production',v=>v.p.production_enabled=true,'admission_policy_refused');
 admissionRefused('policy_cannot_add_authority',v=>v.p.snapshot_bound=true,'admission_policy_refused');
 admissionRefused('policy_reason_vocabulary_closed',v=>v.p.reason_codes.extra='extra','admission_policy_refused');
 admissionRefused('policy_cannot_collapse_reasons',v=>v.p.reason_codes.scope_mismatch=v.p.reason_codes.current_basis_unavailable,'admission_policy_refused');
 admissionRefused('schema_bundle_closed',v=>v.s.extra={},'admission_schema_refused');
 admissionRefused('unsupported_schema_vocabulary',v=>v.s.input.oneOf=[],'brief_schema_refused');
 admissionRefused('foreign_reference_root',v=>v.s.input.properties.file_observation.properties.version={$ref:'elsewhere.schema.json#/properties/version'},'file_schema_refused');
 admissionRefused('whole_root_reference_unsupported',v=>v.s.input.properties.file_observation={$ref:'owned_provider_context_file_observation.schema.json#'},'file_schema_refused');
 admissionRefused('missing_property_reference',v=>v.s.input.properties.file_observation.properties.version={$ref:'owned_provider_context_file_observation.schema.json#/properties/not_here'},'file_schema_refused');
 admissionRefused('unsafe_number_refused',v=>v.i.file_observation.counts.parent_selected=Number.MAX_SAFE_INTEGER+1,'brief_numeric_refused');
 check('each_original_schema_dependency_pinned',()=>{for(const key of Object.keys(admissionSchemas)){const v=admissionFresh();v.s[key].properties.version.const+='-changed';assert.throws(()=>admissionCall(v),e=>e.code==='admission_binding_refused'||e.code==='brief_schema_value_refused');}});
 check('live_object_never_reads_getter',()=>{let getters=0;const live={get value(){getters++;return 'live';}};assert.throws(()=>matchProviderContextAdmission(live,'','','',limit),e=>e.code==='admission_serialized_input_refused');assert.equal(getters,0);});
 check('malformed_json_refuses',()=>assert.throws(()=>matchProviderContextAdmission('{','{}','{}','{}',limit),e=>e.code==='admission_metadata_refused'));
 check('wire_cap_applies_before_parse',()=>assert.throws(()=>matchProviderContextAdmission(' '.repeat(limit),'{}','{}','{}',limit),e=>e.code==='admission_metadata_budget'));
 check('exact_cap_and_one_byte_below',()=>{const v=admissionFresh(),template=clone(admissionCall(v));let cap=limit;
  for(let step=0;step<20;step++){v.limit=cap;admissionBind(v);const parts=[v.i,v.e,v.p,v.s],wire=parts.map(canon).reduce((n,s)=>n+Buffer.byteLength(s,'utf8'),0),parsed=parts.reduce((n,s)=>n+Buffer.byteLength(canon(s),'utf8'),0);const o=clone(template);Object.assign(o.cost,{input_wire_bytes:wire,parsed_bytes:parsed,limit_bytes:cap});let prior;
   do{prior=o.cost.output_bytes;o.cost.output_bytes=Buffer.byteLength(canon(o),'utf8');o.cost.logical_charge_bytes=wire+parsed+o.cost.resolved_schema_bytes+o.cost.derived_metadata_bytes+o.cost.output_bytes;}while(prior!==o.cost.output_bytes);
   if(cap===o.cost.logical_charge_bytes)break;cap=o.cost.logical_charge_bytes;
  }
  v.limit=cap;admissionBind(v);const out=admissionCall(v);assert.equal(out.cost.logical_charge_bytes,cap);assert.equal(out.cost.output_bytes,Buffer.byteLength(canon(out),'utf8'));assert.equal(out.cost.input_wire_bytes+out.cost.parsed_bytes+out.cost.resolved_schema_bytes+out.cost.derived_metadata_bytes+out.cost.output_bytes,cap);
  v.limit=cap-1;admissionBind(v);assert.throws(()=>admissionCall(v),e=>e.code==='admission_metadata_budget');
 });
 check('frozen_result_detached_and_input_unchanged',()=>{const v=admissionFresh(),before=canon(v),o=admissionCall(v);assert.equal(canon(v),before);assert(Object.isFrozen(o));assert(Object.isFrozen(o.binding));assert(Object.isFrozen(o.cost));assert(Object.isFrozen(o.reason_codes));v.i.current_basis.source_key='later';assert.equal(o.relation,'matched');});
 check('coherent_forgery_is_not_owner_authentication',()=>{const v=admissionFresh();v.i.current_basis.target_context_sha256=v.i.producer_basis.target_context_sha256=v.e.anchors.target_context_sha256=sha('forged self consistent context');admissionBind(v);const o=admissionCall(v);assert.equal(o.relation,'matched');for(const k of authority)assert.equal(o[k],false);});
 check('existing_full_file_and_adapter_defaults_preserved',()=>{const b=fresh(),full=call(b),f=fileFresh(b),file=fileCall(f),adapter=fileAdapter(b);assert.equal(full.observation.counts.parent_selected,8);assert.equal(file.observation.counts.source_selected,8);assert.equal(adapter.projection.observation.counts.parent_selected,8);for(const o of [full.observation,file.observation])assert.equal(o.production_enabled,false);});

}


function receiptBind(b) {
 const r=b.result,frame=keys=>hash(Object.fromEntries(keys.map(k=>[k,r[k]])));
 r.package_read_receipt_sha256=frame(['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_observation']);
 r.query_config_receipt_sha256=frame(['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_read_receipt_sha256','query_config_observation']);
 if(Object.hasOwn(r,'virtual_query_probe_observation'))r.virtual_query_probe_receipt_sha256=frame(['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_read_receipt_sha256','query_config_receipt_sha256','virtual_query_probe_observation']);
 r.provider_symbol_receipt_sha256=hash({...Object.fromEntries(['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_read_receipt_sha256','query_config_receipt_sha256','provider_symbol_observation'].map(k=>[k,r[k]])),virtual_query_probe_receipt_sha256:r.virtual_query_probe_receipt_sha256??null});
}
function receiptFresh(probe=false) {
 const b=fresh(); b.parentExpected=clone(b.parentExpected);
 if(probe){const binding=sha('synthetic probe expectation');b.parentExpected.query_probe_binding_sha256=binding;b.parentExpected.provider_expected.query_probe_binding_sha256=binding;
  b.result.provider_symbol_observation.provider_symbol_binding_sha256=hash(b.parentExpected.provider_expected);
  b.result.virtual_query_probe_observation={status:'PRIVATE_SYNTHETIC_PROBE_NOT_ADMITTED',query_probe_binding_sha256:binding,...flags};receiptBind(b);
 }
 return b;
}
const receiptCall=b=>verifyProviderReceipt(canon(b.result),canon(b.parentExpected),b.limit);
function receiptMutated(id,mutate,code,probe=false) {
 check(id,()=>{const b=receiptFresh(probe);mutate(b);receiptBind(b);assert.throws(()=>receiptCall(b),e=>e.code===code);});
}
function receiptSchemaPins(b) {
 const e=b.parentExpected;e.provider_expected.expected_schema_sha256=hash(e.expected_schema);e.provider_expected.observation_schema_sha256=hash(e.observation_schema);
 b.result.provider_symbol_observation.provider_symbol_binding_sha256=hash(e.provider_expected);
}
function receiptControls() {
 const nativeSchemaBaseline=canon(nativeSchemas);
 const authority=['actual_accepted','origin_authenticated','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority','snapshot_bound','source_grounded_for_inspection','one_shot_edit_ready','mutation_proposed'];
 check('native_and_verifier_expectation_hashes_have_distinct_roles',()=>{const b=receiptFresh(),o=receiptCall(b);assert.equal(o.binding.view_sha256,hash(b.result));assert.equal(o.binding.provider_expected_sha256,hash(b.parentExpected.provider_expected));assert.equal(o.binding.verification_expected_sha256,hash(b.parentExpected));assert.notEqual(o.binding.provider_expected_sha256,o.binding.verification_expected_sha256);assert.notEqual(o.binding.view_sha256,o.binding.verification_expected_sha256);assert.deepEqual(o.receipt_correspondence.map(x=>x.kind),['package','query_config','provider_symbol']);assert(o.required_file_observation.every(x=>x.present));});
 for(const probe of [false,true])check('historical_v2_positive_correspondence_'+probe,()=>{const b=receiptFresh(probe),legacy=providerParent.observeProviderReceipt(canon(b.result),canon(b.parentExpected),b.limit),o=receiptCall(b);assert.equal(o.binding.view_sha256,legacy.view_sha256);assert.deepEqual(o.required_file_observation,legacy.required_file_observation);assert.deepEqual(o.receipt_correspondence.filter(x=>x.kind!=='virtual_query_probe'),legacy.receipt_correspondence);assert.equal(o.receipt_correspondence.length,probe?4:3);});
 check('fractional_native_metrics_preserved_in_view_identity',()=>{const b=receiptFresh();b.result.metrics={capture_ms:1.25,replay_ms:2.75};const o=receiptCall(b);assert.equal(o.binding.view_sha256,hash(b.result));assert.equal(providerParent.observeProviderReceipt(canon(b.result),canon(b.parentExpected),b.limit).view_sha256,o.binding.view_sha256);});
 check('compact_summary_does_not_echo_opaque_parent_fields',()=>{const b=receiptFresh();b.result.opaque={unvalidated:'SYNTHETIC_OPAQUE_MARKER',decimal:1.125};const o=receiptCall(b);assert.equal(o.binding.view_sha256,hash(b.result));assert(!canon(o).includes('SYNTHETIC_OPAQUE_MARKER'));for(const k of ['view','rows','groups','counts','source_files'])assert(!Object.hasOwn(o,k));});
 check('all_authority_flags_remain_false',()=>{const o=receiptCall(receiptFresh());assert.equal(o.scope,'supplied_json_metadata_only');for(const k of authority)assert.equal(o[k],false);});
 check('known_empty_selection_is_not_repository_clean',()=>{const b=receiptFresh(),o=b.result.provider_symbol_observation;o.rows=[];o.selection.selected=0;Object.assign(o.counters,{eligible_literal_rows:0,reference_rows_seen:2,symbol_queries_attempted:0,symbol_queries_completed:0,owned_declaration_rows:0,declaration_nodes_inspected:0,unavailable_rows:0});receiptBind(b);const v=receiptCall(b);assert(v.required_file_observation[0].present);assert(!Object.hasOwn(v,'clean'));assert.equal(v.actual_accepted,false);});
 for(const field of ['package_read_receipt_sha256','query_config_receipt_sha256','virtual_query_probe_receipt_sha256','provider_symbol_receipt_sha256'])check('corrupted_receipt_'+field,()=>{const b=receiptFresh(true);b.result[field]=sha('wrong receipt');assert.throws(()=>receiptCall(b),e=>e.code===(field==='provider_symbol_receipt_sha256'?'receipt_provider_refused':'receipt_correspondence_refused'));});
 receiptMutated('missing_hash_frame_field',b=>delete b.result.diagnostics,'receipt_frame_refused');
 receiptMutated('foreign_image_even_when_receipts_recomputed',b=>b.result.image_sha256=sha('foreign image'),'receipt_context_refused');
 receiptMutated('foreign_envelope_even_when_receipts_recomputed',b=>b.result.envelope_sha256=sha('foreign envelope'),'receipt_context_refused');
 receiptMutated('wrong_provider_expected_binding',b=>b.result.provider_symbol_observation.provider_symbol_binding_sha256=sha('wrong expected'),'receipt_context_refused');
 receiptMutated('wrong_provider_policy_binding',b=>b.result.provider_symbol_observation.policy_sha256=sha('wrong policy'),'receipt_context_refused');
 receiptMutated('wrong_parent_result_status',b=>b.result.status='PASS','receipt_context_refused');
 receiptMutated('duplicate_native_source_identity',b=>b.result.source_files.push(clone(b.result.source_files[0])),'receipt_source_files_refused');
 receiptMutated('unknown_source_row_field',b=>b.result.source_files[0].primary_verified=true,'receipt_source_files_refused');
 receiptMutated('required_source_missing_not_empty',b=>b.parentExpected.required_path_sha256=[sha('missing source')],'receipt_required_file_missing');
 receiptMutated('required_source_list_unique',b=>b.parentExpected.required_path_sha256.push(b.parentExpected.required_path_sha256[0]),'receipt_source_files_refused');
 receiptMutated('required_source_list_nonempty',b=>b.parentExpected.required_path_sha256=[],'receipt_source_files_refused');
 receiptMutated('native_source_inventory_is_required',b=>b.result.source_files=null,'receipt_source_files_refused');
 receiptMutated('duplicate_package_source_uses_shared_join_guard',b=>b.result.package_observation.files.push(clone(b.result.package_observation.files[0])),'brief_source_refused');
 receiptMutated('duplicate_provider_occurrence_uses_shared_join_guard',b=>b.result.provider_symbol_observation.rows.push(clone(b.result.provider_symbol_observation.rows[0])),'brief_occurrence_refused');
 receiptMutated('duplicate_declaration_uses_shared_join_guard',b=>b.result.provider_symbol_observation.rows[2].declarations.push(clone(b.result.provider_symbol_observation.rows[2].declarations[0])),'brief_declaration_refused');
 receiptMutated('provider_base_reference_unavailable',b=>b.result.provider_symbol_observation.rows[0].base_resolution_row_sha256=sha('not supplied'),'receipt_provider_reference_refused');
 receiptMutated('provider_base_status_is_not_file_resolution',b=>{const x=b.result.package_observation.resolutions[0];x.status='resolved';b.result.provider_symbol_observation.rows[0].base_resolution_row_sha256=hash(x);},'receipt_provider_reference_refused');
 receiptMutated('provider_base_target_must_be_null',b=>{const x=b.result.package_observation.resolutions[0];x.target=sha('target');b.result.provider_symbol_observation.rows[0].base_resolution_row_sha256=hash(x);},'receipt_provider_reference_refused');
 receiptMutated('provider_base_span_correspondence',b=>{const x=b.result.package_observation.resolutions[0];x.start_utf16++;b.result.provider_symbol_observation.rows[0].base_resolution_row_sha256=hash(x);},'brief_reference_refused');
 receiptMutated('provider_source_host_correspondence',b=>b.result.source_files[0].text_sha256=sha('other host'),'brief_reference_refused');
 receiptMutated('declaration_host_correspondence',b=>b.result.provider_symbol_observation.rows[2].declarations[0].source_host_sha256=sha('other declaration'),'brief_declaration_refused');
 receiptMutated('declaration_span_order',b=>b.result.provider_symbol_observation.rows[2].declarations[0].declaration_span_utf16.start=20,'brief_declaration_refused');
 receiptMutated('provider_state_consistency',b=>b.result.provider_symbol_observation.rows[2].declaration_evidence='none_reported','brief_state_refused');
 for(const field of ['eligible_literal_rows','reference_rows_seen','symbol_queries_completed','owned_declaration_rows','declaration_nodes_inspected','unavailable_rows'])receiptMutated('shared_counter_'+field,b=>b.result.provider_symbol_observation.counters[field]++,'brief_counts_refused');
 receiptMutated('fractional_provider_counter_refused_by_schema',b=>b.result.provider_symbol_observation.counters.reference_rows_seen=1.5,'brief_schema_value_refused');
 receiptMutated('unsafe_provider_counter_refused_by_schema',b=>b.result.provider_symbol_observation.counters.reference_rows_seen=Number.MAX_SAFE_INTEGER+1,'brief_schema_value_refused');
 receiptMutated('unknown_provider_state_refused_by_schema',b=>b.result.provider_symbol_observation.rows[0].symbol_query_state='new_state','brief_schema_value_refused');
 for(const field of ['production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','actual_accepted','origin_authenticated','publication_authority','snapshot_bound','source_grounded_for_inspection','one_shot_edit_ready','mutation_proposed'])receiptMutated('promoted_parent_'+field,b=>b.result[field]=true,'receipt_admission_refused');
 receiptMutated('promoted_package_context',b=>b.result.package_observation.cache_eligible=true,'receipt_admission_refused');
 receiptMutated('promoted_query_context',b=>b.result.query_config_observation.semantic_lineage=true,'receipt_admission_refused');
 receiptMutated('promoted_probe_context',b=>b.result.virtual_query_probe_observation.production_enabled=true,'receipt_admission_refused',true);
 receiptMutated('unexpected_uri_observation_when_unselected',b=>b.result.virtual_query_probe_observation={...flags},'receipt_uri_context_refused');
 receiptMutated('unexpected_uri_receipt_when_unselected',b=>b.result.virtual_query_probe_receipt_sha256=null,'receipt_uri_context_refused');
 receiptMutated('foreign_uri_expected_binding',b=>b.result.virtual_query_probe_observation.query_probe_binding_sha256=sha('other probe'),'receipt_context_refused',true);
 check('required_uri_receipt_cannot_be_omitted',()=>{const b=receiptFresh(true);delete b.result.virtual_query_probe_receipt_sha256;assert.throws(()=>receiptCall(b),e=>e.code==='receipt_frame_refused');});

 for(const value of ['1',true,1.5,Number.MAX_SAFE_INTEGER+1])receiptMutated('selected_read_count_has_integer_type_'+String(value),b=>b.result.package_observation.files[0].read_count=value,'brief_reference_refused');
 receiptMutated('selected_reported_source_requires_true_boolean',b=>b.result.package_observation.files[0].reported_source_file='yes','brief_reference_refused');
 receiptMutated('unknown_expected_frame_field',b=>b.parentExpected.primary_verified=true,'receipt_expected_refused');
 receiptMutated('wrong_expected_frame_version',b=>b.parentExpected.version='future','receipt_expected_refused');
 receiptMutated('metadata_limit_binding',b=>b.parentExpected.metadata_bytes--,'receipt_expected_refused');
 receiptMutated('native_provider_expected_closed_shape',b=>b.parentExpected.provider_expected.extra=true,'brief_schema_value_refused');
 receiptMutated('native_provider_expected_required_field',b=>delete b.parentExpected.provider_expected.compiler_source_sha256,'brief_schema_value_refused');
 receiptMutated('independent_expected_schema_pin',b=>b.parentExpected.provider_expected.expected_schema_sha256=sha('wrong schema'),'receipt_schema_binding_refused');
 receiptMutated('independent_observation_schema_pin',b=>b.parentExpected.provider_expected.observation_schema_sha256=sha('wrong schema'),'receipt_schema_binding_refused');
 receiptMutated('schema_drift_without_repin',b=>b.parentExpected.expected_schema.properties.compiler_version.minLength=2,'receipt_schema_binding_refused');
 receiptMutated('unsupported_schema_vocabulary',b=>{b.parentExpected.expected_schema.oneOf=[];receiptSchemaPins(b);},'brief_schema_refused');
 receiptMutated('schema_roots_are_closed_objects',b=>{b.parentExpected.observation_schema={type:['object','null']};receiptSchemaPins(b);},'receipt_schema_refused');
 receiptMutated('unsupported_schema_reference',b=>{b.parentExpected.observation_schema.properties.version={$ref:'other.schema.json#'};receiptSchemaPins(b);},'brief_schema_refused');
 check('nonfinite_native_metadata_refused',()=>{const b=receiptFresh();b.result.metrics={duration:'NATIVE_NONFINITE'};const text=canon(b.result).replace('"NATIVE_NONFINITE"','1e999');assert.throws(()=>verifyProviderReceipt(text,canon(b.parentExpected),b.limit),e=>e.code==='brief_numeric_refused');});
 check('live_objects_never_run_getters',()=>{let calls=0;const x={get metadata_bytes(){calls++;return limit;}};assert.throws(()=>verifyProviderReceipt(x,'{}',limit),e=>e.code==='receipt_serialized_input_refused');assert.throws(()=>verifyProviderReceipt('{}',x,limit),e=>e.code==='receipt_serialized_input_refused');assert.equal(calls,0);});
 check('invalid_limits_refused_before_parsing',()=>{for(const x of [0,-1,true,1.5,NaN,Infinity,Number.MAX_SAFE_INTEGER+1])assert.throws(()=>verifyProviderReceipt('{}','{}',x),e=>e.code==='receipt_serialized_input_refused');});
 check('malformed_json_refused',()=>assert.throws(()=>verifyProviderReceipt('{','{}',limit),e=>e.code==='receipt_metadata_refused'));
 check('wire_cap_before_parse',()=>{const b=receiptFresh(),expected=canon(b.parentExpected),old=JSON.parse;JSON.parse=()=>{throw Error('unexpected_parse');};try{assert.throws(()=>verifyProviderReceipt(' '.repeat(limit),expected,limit),e=>e.code==='receipt_metadata_budget');}finally{JSON.parse=old;}});
 check('full_budget_and_shared_join_state_included',()=>{const b=receiptFresh(),o=receiptCall(b),c=o.cost;assert.equal(c.output_bytes,Buffer.byteLength(canon(o),'utf8'));assert(c.join_state_bytes>0&&c.derived_metadata_bytes>=c.join_state_bytes);assert(c.hash_frame_bytes>=2*Buffer.byteLength(canon(b.result),'utf8'));assert.equal(c.logical_charge_bytes,c.input_wire_bytes+c.parsed_bytes+c.derived_metadata_bytes+c.hash_frame_bytes+c.output_bytes);assert(c.logical_charge_bytes<=c.limit_bytes);});
 check('wire_padding_cannot_hide_cost',()=>{const b=receiptFresh(),a=receiptCall(b),o=verifyProviderReceipt(' '.repeat(300)+canon(b.result),canon(b.parentExpected),b.limit);assert.equal(o.cost.input_wire_bytes-a.cost.input_wire_bytes,300);assert.equal(o.cost.parsed_bytes,a.cost.parsed_bytes);assert.equal(o.binding.view_sha256,a.binding.view_sha256);assert(o.cost.logical_charge_bytes>=a.cost.logical_charge_bytes+300);});
 check('exact_cap_and_one_byte_below',()=>{const b=receiptFresh(),template=clone(receiptCall(b)),bytes=v=>Buffer.byteLength(canon(v),'utf8');let cap=b.limit;
  for(let i=0;i<20;i++){b.limit=cap;b.parentExpected.metadata_bytes=cap;const o=clone(template),c=o.cost;c.limit_bytes=cap;c.input_wire_bytes=bytes(b.result)+bytes(b.parentExpected);c.parsed_bytes=c.input_wire_bytes;c.hash_frame_bytes=2*Math.max(bytes(b.result),bytes(b.parentExpected),bytes(b.parentExpected.provider_expected));let previous;do{previous=c.output_bytes;c.output_bytes=bytes(o);c.logical_charge_bytes=c.input_wire_bytes+c.parsed_bytes+c.derived_metadata_bytes+c.hash_frame_bytes+c.output_bytes;}while(previous!==c.output_bytes);if(cap===c.logical_charge_bytes)break;cap=c.logical_charge_bytes;}
  b.limit=cap;b.parentExpected.metadata_bytes=cap;assert.equal(receiptCall(b).cost.logical_charge_bytes,cap);b.limit=cap-1;b.parentExpected.metadata_bytes=cap-1;assert.throws(()=>receiptCall(b),e=>e.code==='receipt_metadata_budget');});
 check('frozen_compact_result_and_no_input_mutation',()=>{const b=receiptFresh(),before=canon(b),o=receiptCall(b);assert.equal(canon(b),before);for(const x of [o,o.binding,o.cost,o.required_file_observation,o.required_file_observation[0],o.receipt_correspondence[0]])assert(Object.isFrozen(x));b.result.provider_symbol_observation.rows=[];assert.equal(o.binding.view_sha256,hash(JSON.parse(before).result));assert(!Object.hasOwn(o,'view'));});
 check('coherent_forgery_is_still_not_execution_or_origin_proof',()=>{const b=receiptFresh();b.result.image_sha256=b.parentExpected.image_sha256=sha('coherent fabricated image');b.result.envelope_sha256=b.parentExpected.envelope_sha256=sha('coherent fabricated envelope');receiptBind(b);const o=receiptCall(b);for(const k of authority)assert.equal(o[k],false);assert.equal(o.scope,'supplied_json_metadata_only');});
 check('schema_negative_cases_do_not_change_shared_fixture_baseline',()=>assert.equal(canon(nativeSchemas),nativeSchemaBaseline));
 check('old_full_and_file_defaults_and_numeric_guards_preserved',()=>{const b=fresh();assert.equal(call(b).observation.counts.parent_selected,8);assert.equal(fileCall(fileFresh(b)).observation.counts.source_selected,8);b.r.presentation.max_groups=1.5;rebind(b);assert.throws(()=>call(b),e=>e.code==='brief_numeric_refused');const other=fresh();other.c.provider_observation.counters.reference_rows_seen=Number.MAX_SAFE_INTEGER+1;rebind(other);assert.throws(()=>call(other),e=>e.code==='brief_numeric_refused');});

}

const restore=[];
for(const key of ['readFileSync','writeFileSync','openSync','statSync','readdirSync','existsSync','realpathSync']){
 const old=fs[key];fs[key]=()=>{throw Error('fixture_io_forbidden');};restore.push(()=>{fs[key]=old;});
}
const oldLoad=Module._load;Module._load=function(name,...args){
 if(/typescript|ts_input_image|ast_sequencer|child_process/.test(name))throw Error('fixture_native_load_forbidden');
 return oldLoad.call(this,name,...args);
};restore.push(()=>{Module._load=oldLoad;});
try{
 if(!fileOnly&&!admissionOnly&&!receiptOnly){
 check('five_states_and_merged_declarations',()=>{const o=call(fresh()).observation;assert.equal(o.counts.parent_selected,8);assert.equal(o.symbol_states.length,5);assert.equal(o.counts.declaration_references,3);assert.equal(o.counts.unique_declarations,2);const chai=o.groups.find(g=>g.label==='chai');assert.equal(chai.occurrences.length,2);assert.equal(chai.symbol_state,'present_module');assert.equal(chai.explicit_pin_fact,'absent_from_bound_explicit_pins');});
 check('marker_cannot_promote_vite',()=>{const o=call(fresh()).observation;assert.equal(o.groups.find(g=>g.label==='vite').symbol_state,'unavailable');assert.equal(o.origin_authenticated,false);});
 check('uri_is_lexical_without_extra_receipt',()=>{const o=call(fresh()).observation;assert.equal(o.groups.find(g=>g.kind==='node_uri').explicit_pin_fact,'not_applicable_to_uri_scheme');assert.equal(o.uri_context.receipt_sha256,null);});
 check('missing_labels_stay_opaque',()=>{const b=fresh();b.r.module_labels=[];rebind(b);const o=call(b).observation;assert(o.groups.every(g=>g.kind==='opaque'&&g.explicit_pin_fact==='unknown'));assert.equal(o.counts.parent_selected,8);});
 check('bound_pin_present_does_not_change_symbol',()=>{const b=fresh(),p=JSON.parse(b.r.package_policy_json);p.pins.chai='supplied-test-version';b.r.package_policy_json=canon(p);b.c.package_policy_sha256=hash(p);rebind(b);assert.equal(call(b).observation.groups.find(g=>g.label==='chai').explicit_pin_fact,'present_in_bound_explicit_pins');});
 for(const name of ['./relative','https://example.invalid/mod','@scope/pkg/../other'])check('unsupported_label_'+name,()=>{const b=fresh();rename(b,0,name);rebind(b);assert.equal(call(b).observation.groups.find(g=>g.occurrences.some(x=>x.ordinal===0)).kind,'unclassified');});
 check('truncation_zero_is_honest',()=>{const b=fresh();b.r.presentation.max_groups=0;rebind(b);const o=call(b).observation;assert.equal(o.counts.occurrences_shown,0);assert.equal(o.counts.occurrences_omitted,8);assert.equal(o.counts.groups_shown,0);assert(o.counts.groups_omitted>0);});
 check('group_state_separation',()=>{const b=fresh();rename(b,6,'chai');rebind(b);assert.equal(call(b).observation.groups.filter(g=>g.label==='chai').length,2);});
 check('stable_order_and_complete_occurrence_ids',()=>{const b=fresh(),one=call(b);b.r.module_labels.reverse();rebind(b);const two=call(b);assert.deepEqual(one.observation.groups,two.observation.groups);assert.deepEqual(one.observation.groups.flatMap(g=>g.occurrences.map(x=>x.ordinal)).sort((a,b)=>a-b),[0,1,2,3,4,5,6,7]);});
 check('frozen_detached_input_and_no_getter',()=>{const b=fresh(),before=canon(b.c),v=call(b);assert(Object.isFrozen(v.observation.groups[0].occurrences[0].declarations));assert.equal(canon(b.c),before);b.c.provider_observation.rows.length=0;assert.equal(v.observation.counts.parent_selected,8);let getters=0;const x={get value(){getters++;return 'live';}};assert.throws(()=>projectProviderContext(x,'','','','',limit),e=>e.code==='brief_serialized_input_refused');assert.equal(getters,0);});
 denied('duplicate_label',b=>b.r.module_labels.push(clone(b.r.module_labels[0])),'brief_label_refused');
 denied('unbound_label',b=>b.r.module_labels.push({sha256:sha('foreign'),label:'foreign'}),'brief_label_refused');
 denied('wrong_label_hash',b=>b.r.module_labels[0].label='changed','brief_label_refused');
 denied('control_label',b=>rename(b,0,'bad\nname'),'brief_label_refused');
 denied('bidi_label',b=>rename(b,0,'bad\u202ename'),'brief_label_refused');
 denied('unpaired_surrogate_label',b=>rename(b,0,'bad\ud800'),'brief_label_refused');
 denied('foreign_file_label',b=>b.r.file_labels=[{sha256:sha('foreign'),label:'foreign'}],'brief_label_refused');
 denied('pin_policy_mismatch',b=>{const p=JSON.parse(b.r.package_policy_json);p.pins={};b.r.package_policy_json=canon(p);},'brief_pin_policy_refused');
 denied('inventory_binding_mismatch',b=>b.c.inventory_sha256=sha('changed inventory'),'brief_pin_policy_refused');
 denied('missing_pin_table',b=>{const p=JSON.parse(b.r.package_policy_json);delete p.pins;b.r.package_policy_json=canon(p);b.c.package_policy_sha256=hash(p);},'brief_pin_policy_refused');
 denied('raw_manifest_field_not_accepted',b=>b.r.manifest_hints={vite:true},'brief_schema_value_refused');
 denied('duplicate_occurrence',b=>{b.c.provider_observation.rows[1]=clone(b.c.provider_observation.rows[0]);b.c.selected_base_rows[1]=clone(b.c.selected_base_rows[0]);},'brief_occurrence_refused');
 denied('base_row_drift',b=>b.c.selected_base_rows[0].end_utf16++,'brief_reference_refused');
 denied('source_text_drift',b=>b.c.source_files[0].text_sha256=sha('changed'),'brief_reference_refused');
 denied('inverted_reference_span',b=>b.c.provider_observation.rows[0].literal_span_utf16.end=0,'brief_reference_refused');
 denied('declaration_hash_drift',b=>b.c.provider_observation.rows[2].declarations[0].source_host_sha256=sha('changed'),'brief_declaration_refused');
 denied('declaration_in_unavailable_state',b=>b.c.provider_observation.rows[2].symbol_query_state='unavailable','brief_state_refused');
 denied('counter_drift',b=>b.c.provider_observation.selection.selected++,'brief_counts_refused');
 denied('uri_reference_without_status',b=>b.c.uri_receipt_sha256=sha('uri'),'brief_uri_context_refused');
 denied('negative_display_limit',b=>b.r.presentation.max_groups=-1,'brief_schema_value_refused');
 denied('promoted_policy',b=>b.p.production_enabled=true,'brief_schema_value_refused');
 check('independent_parent_and_context_refusals',()=>{for(const field of ['parent_view_sha256','image_sha256','envelope_sha256','provider_symbol_receipt_sha256','package_policy_sha256','carrier_sha256','request_sha256','policy_sha256']){const b=fresh();b.e[field]=sha('wrong');assert.throws(()=>call(b),e=>e.code==='brief_context_refused');}});
 check('each_schema_digest_is_bound',()=>{for(const field of Object.keys(schemas)){const b=fresh();b.e[field+'_schema_sha256']=sha('wrong');assert.throws(()=>call(b),e=>e.code==='brief_schema_binding_refused');}});
 denied('unsupported_schema_vocabulary',b=>b.s.carrier.anyOf=[],'brief_schema_refused');
 check('oversize_wire_refused',()=>{const b=fresh();b.r.package_policy_json='x'.repeat(limit);rebind(b);assert.throws(()=>call(b),e=>e.code==='brief_metadata_budget');});
 check('exact_cap_and_one_byte_below',()=>{const b=fresh(),out=call(b);let cap=limit,expectedOut;
  for(let i=0;i<20;i++){b.limit=cap;rebind(b);const parts=[b.c,b.r,b.e,b.p,b.s],wire=parts.map(canon).reduce((n,s)=>n+Buffer.byteLength(s),0),parsed=parts.reduce((n,v)=>n+Buffer.byteLength(canon(v)),0)+Buffer.byteLength(canon(JSON.parse(b.r.package_policy_json)));expectedOut=clone(out);Object.assign(expectedOut.cost,{input_bytes:wire,parsed_bytes:parsed,limit_bytes:cap});const next=wire+parsed+Buffer.byteLength(canon(expectedOut));if(next===cap)break;cap=next;}
  b.limit=cap;rebind(b);assert.equal(call(b).cost.limit_bytes,cap);b.limit=cap-1;rebind(b);assert.throws(()=>call(b),e=>e.code==='brief_metadata_budget');
 });
 check('coherent_fabrication_stays_unadmitted',()=>{const b=fresh();b.c.parent_view_sha256=sha('fabricated parent');rebind(b);const o=call(b).observation;for(const k of ['actual_accepted','origin_authenticated','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority'])assert.equal(o[k],false);});
 check('adapter_parent_without_uri',()=>{const b=fresh(),o=adapterCall(b);assert.equal(o.projection.observation.counts.parent_selected,8);assert.equal(o.cost.limit_bytes,limit);assert(o.cost.logical_charge_bytes<=limit);assert.equal(o.origin_authenticated,false);});
 check('adapter_independent_anchor',()=>{assert.throws(()=>adapterCall(fresh(),a=>a.parent_view_sha256=sha('wrong')),e=>e.code==='brief_adapter_parent_refused');});
 check('adapter_expected_frame_hash_is_not_parent_view',()=>{const b=fresh();assert.notEqual(hash(b.parentExpected),hash(b.result));assert.throws(()=>adapterCall(b,a=>a.parent_view_sha256=hash(b.parentExpected)),e=>e.code==='brief_adapter_parent_refused');});
 check('adapter_policy_anchor',()=>{assert.throws(()=>adapterCall(fresh(),a=>a.policy_sha256=sha('wrong')),e=>e.code==='brief_adapter_anchor_refused');});
 check('adapter_schema_anchor',()=>{assert.throws(()=>adapterCall(fresh(),a=>a.carrier_schema_sha256=sha('wrong')),e=>e.code==='brief_adapter_schema_binding_refused');});
 check('adapter_rejects_parent_receipt_corruption',()=>{const b=fresh();b.result.provider_symbol_receipt_sha256=sha('wrong');assert.throws(()=>adapterCall(b),e=>e.code==='observer_provider_receipt_refused');});
 }
 if(fileOnly)fileControls();
  if(admissionOnly)admissionControls();
  if(receiptOnly)receiptControls();
}finally{restore.reverse().forEach(f=>f());}
process.stdout.write(JSON.stringify({status:results.every(r=>r.status==='PASS')?'PASS':'FAIL',results,new_programs:0,new_parser_batches:0,compiler_loaded:false,io_poisoned_during_projection:true,...(fileOnly?{mode:"file_view"}:admissionOnly?{mode:"admission_relation"}:receiptOnly?{mode:"receipt_verification"}:{})}));
if(results.some(r=>r.status!=='PASS'))process.exitCode=1;
