'use strict';
// Pure supplied-metadata projection. No native/compiler or filesystem access.
const crypto = require('node:crypto');
const canonical = v => Array.isArray(v) ? '[' + v.map(canonical).join(',') + ']'
 : v && typeof v === 'object' ? '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}' : JSON.stringify(v);
const digest = v => crypto.createHash('sha256').update(canonical(v)).digest('hex');
const utf8Hash = v => crypto.createHash('sha256').update(v, 'utf8').digest('hex');
const bytes = v => Buffer.byteLength(canonical(v), 'utf8');
const refuse = code => { throw Object.assign(new Error(code), {code}); };
const exact = (v, keys) => v && typeof v === 'object' && !Array.isArray(v)
 && Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k));
function frozen(v) {
 const work = [v];
 while (work.length) { const x = work.pop(); if (x && typeof x === 'object' && !Object.isFrozen(x)) {
  work.push(...Object.values(x)); Object.freeze(x);
 }}
 return v;
}
function finite(v, numericMode) {
 const accepts = numericMode === 'native_finite_numbers' ? Number.isFinite : Number.isSafeInteger;
 const work = [v];
 while (work.length) { const x = work.pop();
  if (typeof x === 'number' && !accepts(x)) refuse('brief_numeric_refused');
  if (x && typeof x === 'object') work.push(...Object.values(x));
 }
}
function schemaShape(s) {
 const allowed = ['type','additionalProperties','required','properties','items','const','enum','pattern','minimum','minLength'];
 if (!s || typeof s !== 'object' || Array.isArray(s) || Object.keys(s).some(k => !allowed.includes(k))) refuse('brief_schema_refused');
 const types = Array.isArray(s.type) ? s.type : [s.type];
 if (types.some(t => !['string','null','boolean','integer','object','array'].includes(t))
  || s.pattern !== undefined && s.pattern !== '^[a-f0-9]{64}$') refuse('brief_schema_refused');
 if (s.type === 'object') {
  if (s.additionalProperties !== false || !Array.isArray(s.required) || !exact(s.properties,s.required)
   || new Set(s.required).size !== s.required.length) refuse('brief_schema_refused');
  Object.values(s.properties).forEach(schemaShape);
 } else if (s.type === 'array') schemaShape(s.items);
}
function validate(v, s) {
 const type = v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v === 'number' && Number.isSafeInteger(v) ? 'integer' : typeof v;
 if (!(Array.isArray(s.type) ? s.type : [s.type]).includes(type)
  || Object.hasOwn(s,'const') && canonical(v) !== canonical(s.const)
  || s.enum && !s.enum.some(x => canonical(x) === canonical(v))) refuse('brief_schema_value_refused');
 if (typeof v === 'string' && (s.pattern && !/^[a-f0-9]{64}$/.test(v) || s.minLength !== undefined && v.length < s.minLength)
  || typeof v === 'number' && s.minimum !== undefined && v < s.minimum) refuse('brief_schema_value_refused');
 if (s.type === 'object') {
  if (!exact(v,s.required)) refuse('brief_schema_value_refused');
  s.required.forEach(k => validate(v[k],s.properties[k]));
 } else if (s.type === 'array') v.forEach(x => validate(x,s.items));
}
function labelMap(rows, permitted) {
 const map = new Map();
 for (const row of rows) {
  const text = row.label;
  if (map.has(row.sha256) || !permitted.has(row.sha256) || utf8Hash(text) !== row.sha256
   || /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2060-\u206f]/u.test(text)
   || !text.isWellFormed()) refuse('brief_label_refused');
  map.set(row.sha256,text);
 }
 return map;
}
function lexical(name, nameHash) {
 if (name === undefined) return {kind:'opaque',name:'sha256:'+nameHash};
 if (/^node:[a-zA-Z0-9_]+(?:\/[a-zA-Z0-9_]+)*$/.test(name)) return {kind:'node_uri',name:'node: scheme'};
 const parts = name.split('/'), root = name.startsWith('@') ? parts.slice(0,2).join('/') : parts[0];
 if (/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(root)
  && parts.every(x => x && x !== '.' && x !== '..' && /^[a-zA-Z0-9@._-]+$/.test(x))) return {kind:'bare_package',name:root};
 return {kind:'unclassified',name:'sha256:'+nameHash};
}
function joinCarrier(c, measure = false) {
 let declarationStateBytes = 0;
 const o = c.provider_observation, files = new Map(), packages = new Map(), bases = new Map(), occurrences = new Set();
 for (const f of c.source_files) {
  if (files.has(f.path_sha256)) refuse('brief_source_refused');
  files.set(f.path_sha256,f.text_sha256);
 }
 for (const f of c.package_files) {
  if (packages.has(f.path_sha256)) refuse('brief_source_refused');
  packages.set(f.path_sha256,f);
 }
 for (const b of c.selected_base_rows) {
  const key = digest(b); if (bases.has(key)) refuse('brief_occurrence_refused'); bases.set(key,b);
 }
 const seenBases = new Set();
 for (const row of o.rows) {
  const b = bases.get(row.base_resolution_row_sha256), f = packages.get(row.source_path_sha256);
  const occurrence = canonical([row.source_path_sha256,row.literal_span_utf16,row.reference_kind,row.native_mode]);
  if (seenBases.has(row.base_resolution_row_sha256) || occurrences.has(occurrence)) refuse('brief_occurrence_refused');
  seenBases.add(row.base_resolution_row_sha256); occurrences.add(occurrence);
  if (!b || !f || f.role !== 'declaration' || f.reported_source_file !== true || !Number.isSafeInteger(f.read_count) || f.read_count < 1
   || files.get(row.source_path_sha256) !== row.source_host_sha256 || f.host_sha256 !== row.source_host_sha256
   || f.raw_sha256 !== row.source_raw_sha256 || b.source_path_sha256 !== row.source_path_sha256
   || b.source_raw_sha256 !== row.source_raw_sha256 || b.source_host_sha256 !== row.source_host_sha256
   || b.module_name_sha256 !== row.module_name_sha256 || b.kind !== row.reference_kind || b.mode !== row.native_mode
   || b.start_utf16 !== row.literal_span_utf16.start || b.end_utf16 !== row.literal_span_utf16.end
   || row.literal_span_utf16.end <= row.literal_span_utf16.start) refuse('brief_reference_refused');
  if ((row.declarations.length > 0) !== (row.declaration_evidence === 'owned_declarations')
   || ['unavailable','source_parse_unavailable'].includes(row.symbol_query_state) && row.declarations.length) refuse('brief_state_refused');
  const declarations = new Set();
  for (const d of row.declarations) {
   const key = digest(d), f = packages.get(d.source_path_sha256);
   if (declarations.has(key) || d.declaration_span_utf16.end < d.declaration_span_utf16.start
    || files.get(d.source_path_sha256) !== d.source_host_sha256
    || f && (f.raw_sha256 !== d.source_raw_sha256 || f.host_sha256 !== d.source_host_sha256)) refuse('brief_declaration_refused');
   declarations.add(key);
  }
  if (measure) declarationStateBytes = Math.max(declarationStateBytes,bytes([...declarations]));
 }
 const n = o.counters;
 if (bases.size !== seenBases.size || o.selection.selected !== o.rows.length || n.eligible_literal_rows !== o.rows.length
  || o.selection.selected + o.selection.omitted !== n.reference_rows_seen
  || n.checker_accessor_calls > 1 || n.symbol_queries_attempted !== n.symbol_queries_completed
  || n.symbol_queries_completed > o.rows.length || n.owned_declaration_rows !== o.rows.reduce((a,r) => a+r.declarations.length,0)
  || n.declaration_nodes_inspected !== n.owned_declaration_rows
  || n.unavailable_rows !== o.rows.filter(r => ['unavailable','source_parse_unavailable'].includes(r.symbol_query_state)).length) refuse('brief_counts_refused');
 if ((c.uri_status === null) !== (c.uri_receipt_sha256 === null)) refuse('brief_uri_context_refused');
 if (measure) return declarationStateBytes+bytes([...files])+bytes([...packages])+bytes([...bases])+bytes([...occurrences])+bytes([...seenBases]);
}
function projectProviderContext(carrierJson, requestJson, expectedJson, policyJson, schemasJson, limit) {
 try {
  const inputs = [carrierJson,requestJson,expectedJson,policyJson,schemasJson];
  if (!Number.isSafeInteger(limit) || limit < 1 || inputs.some(x => typeof x !== 'string')) refuse('brief_serialized_input_refused');
  const inputBytes = inputs.reduce((n,x) => n+Buffer.byteLength(x,'utf8'),0);
  if (inputBytes > limit) refuse('brief_metadata_budget');
  const [c,r,e,p,s] = inputs.map(x => JSON.parse(x)); [c,r,e,p,s].forEach(finite);
  let parsedBytes = [c,r,e,p,s].reduce((n,x) => n+bytes(x),0);
  if (inputBytes+parsedBytes > limit) refuse('brief_metadata_budget');
  const schemaKeys = ['policy','request','carrier','expected','observation'];
  if (!exact(s,schemaKeys)) refuse('brief_schema_refused');
  schemaKeys.forEach(k => schemaShape(s[k]));
  validate(e,s.expected);
  if (e.metadata_bytes !== limit) refuse('brief_context_refused');
  for (const k of schemaKeys) if (digest(s[k]) !== e[k+'_schema_sha256']) refuse('brief_schema_binding_refused');
  validate(p,s.policy); validate(c,s.carrier); validate(r,s.request);
  if (digest(p) !== e.policy_sha256 || digest(c) !== e.carrier_sha256 || digest(r) !== e.request_sha256
   || ['parent_view_sha256','image_sha256','envelope_sha256','provider_symbol_receipt_sha256','package_policy_sha256'].some(k => c[k] !== e[k])) refuse('brief_context_refused');
  joinCarrier(c);
  const packagePolicy = JSON.parse(r.package_policy_json); finite(packagePolicy);
  parsedBytes += bytes(packagePolicy);
  if (!packagePolicy || typeof packagePolicy !== 'object' || Array.isArray(packagePolicy)
   || !packagePolicy.pins || typeof packagePolicy.pins !== 'object' || Array.isArray(packagePolicy.pins)
   || packagePolicy.default_enabled !== false || packagePolicy.production_enabled !== false || packagePolicy.semantic_lineage !== false
   || Object.entries(packagePolicy.pins).some(([name,version]) => lexical(name,utf8Hash(name)).kind !== 'bare_package'
    || lexical(name,utf8Hash(name)).name !== name || typeof version !== 'string' || !version.length)
   || packagePolicy.inventory_sha256 !== c.inventory_sha256 || digest(packagePolicy) !== c.package_policy_sha256) refuse('brief_pin_policy_refused');
  const moduleIds = new Set(c.provider_observation.rows.map(x => x.module_name_sha256));
  const fileIds = new Set(c.source_files.map(x => x.path_sha256));
  const modules = labelMap(r.module_labels,moduleIds), fileLabels = labelMap(r.file_labels,fileIds);
  const groups = new Map(), states = new Map(), uniqueDeclarations = new Set();
  let declarationReferences = 0;
  c.provider_observation.rows.forEach((row,ordinal) => {
   const name = modules.get(row.module_name_sha256), fact = lexical(name,row.module_name_sha256);
   const pin = fact.kind === 'bare_package' ? Object.hasOwn(packagePolicy.pins,fact.name)
    ? 'present_in_bound_explicit_pins' : 'absent_from_bound_explicit_pins'
    : fact.kind === 'node_uri' ? 'not_applicable_to_uri_scheme' : 'unknown';
   const key = canonical([fact.kind,fact.name,row.symbol_query_state,pin]);
   if (!groups.has(key)) groups.set(key,{kind:fact.kind,label:fact.name,symbol_state:row.symbol_query_state,explicit_pin_fact:pin,occurrences:[]});
   groups.get(key).occurrences.push({...row,ordinal,module_label:name??null,source_label:fileLabels.get(row.source_path_sha256)??null});
   states.set(row.symbol_query_state,(states.get(row.symbol_query_state)||0)+1);
   for (const d of row.declarations) { declarationReferences++; uniqueDeclarations.add(digest(d)); }
  });
  const keys = [...groups.keys()].sort(), count = c.provider_observation.rows.length;
  const shown = keys.slice(0,r.presentation.max_groups).map(k => groups.get(k));
  const shownCount = shown.reduce((n,g) => n+g.occurrences.length,0);
  const observation = {
   version:p.observation_version,status:'PRIVATE_METADATA_PROJECTION_NOT_ADMITTED',
   binding:{parent_view_sha256:c.parent_view_sha256,image_sha256:c.image_sha256,envelope_sha256:c.envelope_sha256,
    provider_symbol_receipt_sha256:c.provider_symbol_receipt_sha256,carrier_sha256:e.carrier_sha256,request_sha256:e.request_sha256,policy_sha256:e.policy_sha256},
   counts:{parent_considered:c.provider_observation.counters.reference_rows_seen,parent_selected:count,parent_excluded:c.provider_observation.selection.omitted,
    group_total:keys.length,groups_shown:shown.length,groups_omitted:keys.length-shown.length,
    occurrences_shown:shownCount,occurrences_omitted:count-shownCount,declaration_references:declarationReferences,unique_declarations:uniqueDeclarations.size},
   symbol_states:[...states.keys()].sort().map(state => ({state,count:states.get(state)})),groups:shown,
   uri_context:{status:c.uri_status,receipt_sha256:c.uri_receipt_sha256},
   coverage_limits:c.provider_observation.coverage_limits,
   claim_boundary:p.claim_boundary,unknowns:p.unknowns,
   actual_accepted:false,origin_authenticated:false,production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false,publication_authority:false
  };
  validate(observation,s.observation);
  const lines = ['Private provider context: '+shownCount+'/'+count+' selected occurrences; '+shown.length+'/'+keys.length+' groups.',
   'Lookup, native symbol state and explicit pin membership are separate facts.'];
  for (const g of shown) {
   lines.push(JSON.stringify(g.label)+' | no_file_resolution | '+g.symbol_state+' | '+g.explicit_pin_fact+' | '+g.occurrences.length+' occurrences');
   for (const row of g.occurrences) lines.push('  #'+row.ordinal+' '+JSON.stringify(row.source_label??('sha256:'+row.source_path_sha256))+' '+JSON.stringify(row.module_label??('sha256:'+row.module_name_sha256))+' UTF-16 '+row.literal_span_utf16.start+'..'+row.literal_span_utf16.end);
  }
  lines.push('Declaration references: '+declarationReferences+'; unique owned nodes: '+uniqueDeclarations.size+'.');
  lines.push('Omitted from display: '+(count-shownCount)+' occurrences in '+(keys.length-shown.length)+' groups.');
  lines.push(...p.unknowns,p.claim_boundary);
  const text = lines.join('\n'), outputBytes = bytes(observation)+Buffer.byteLength(text,'utf8');
  const result = {observation,text,observation_sha256:digest(observation),
   cost:{input_bytes:inputBytes,parsed_bytes:parsedBytes,output_bytes:outputBytes,limit_bytes:limit,charge_basis:'input_utf8_plus_equivalent_parsed_json_and_output_not_heap_or_peak'}};
  if (inputBytes + parsedBytes + bytes(result) > limit) refuse('brief_metadata_budget');
  return frozen(result);
 } catch (error) { if (error?.code) throw error; refuse('brief_metadata_refused'); }
}
// Only declared in-memory dependency schemas may satisfy file-view references.
function fileViewSchema(schema, dependencies, limit) {
 let referencedBytes = 0;
 function resolve(node) {
  if (exact(node,['$ref'])) {
   if (typeof node.$ref !== 'string') refuse('file_schema_refused');
   const parts = node.$ref.split('#');
   if (parts.length !== 2 || !Object.hasOwn(dependencies,parts[0]) || !parts[1].startsWith('/')) refuse('file_schema_refused');
   let target = dependencies[parts[0]];
   for (const encoded of parts[1].slice(1).split('/')) {
    if (/~(?![01])/u.test(encoded)) refuse('file_schema_refused');
    const key = encoded.replace(/~1/g,'/').replace(/~0/g,'~');
    if (!target || typeof target !== 'object' || !Object.hasOwn(target,key)) refuse('file_schema_refused');
    target = target[key];
   }
   const text = canonical(target); referencedBytes += Buffer.byteLength(text,'utf8');
   if (referencedBytes > limit) refuse('file_metadata_budget');
   // Dependency schemas have already passed schemaShape: they contain no $ref.
   return JSON.parse(text);
  }
  if (!node || typeof node !== 'object' || Array.isArray(node)) refuse('file_schema_refused');
  if (Array.isArray(node.type) && node.type.some(t => t === 'object' || t === 'array')) refuse('file_schema_refused');
  const value = {...node};
  if (node.type === 'object' && node.properties && typeof node.properties === 'object')
   value.properties = Object.fromEntries(Object.entries(node.properties).map(([k,v]) => [k,resolve(v)]));
  if (node.type === 'array') value.items = resolve(node.items);
  return value;
 }
 const value = resolve(schema); schemaShape(value); return value;
}
function projectProviderContextFile(observationJson, inventoryJson, requestJson, expectedJson, policyJson, schemasJson, limit) {
 try {
  const wire = [observationJson,inventoryJson,requestJson,expectedJson,policyJson,schemasJson];
  if (!Number.isSafeInteger(limit) || limit < 1 || wire.some(x => typeof x !== 'string')) refuse('file_serialized_input_refused');
  const inputBytes = wire.reduce((n,x) => n+Buffer.byteLength(x,'utf8'),0);
  if (inputBytes > limit) refuse('file_metadata_budget');
  const [o,inventory,r,e,p,s] = wire.map(x => JSON.parse(x)); [o,inventory,r,e,p,s].forEach(finite);
  const parsedBytes = [o,inventory,r,e,p,s].reduce((n,x) => n+bytes(x),0);
  if (inputBytes+parsedBytes > limit) refuse('file_metadata_budget');
  const schemaKeys = ['request','observation','provider_observation','source_files'];
  if (!exact(s,schemaKeys) || s.provider_observation?.type !== 'object' || s.source_files?.type !== 'array') refuse('file_schema_refused');
  schemaShape(s.provider_observation); schemaShape(s.source_files);
  if (!exact(p?.schema_roots,['provider_observation']) || typeof p.schema_roots.provider_observation !== 'string'
   || !/^[a-z0-9_]+\.schema\.json$/.test(p.schema_roots.provider_observation)) refuse('file_policy_refused');
  const dependencies = {[p.schema_roots.provider_observation]:s.provider_observation};
  const requestSchema = fileViewSchema(s.request,dependencies,limit), observationSchema = fileViewSchema(s.observation,dependencies,limit);
  const resolvedSchemaBytes = bytes(requestSchema)+bytes(observationSchema);
  if (inputBytes+parsedBytes+resolvedSchemaBytes > limit) refuse('file_metadata_budget');
  const expectedKeys = ['version','metadata_bytes','parent_view_sha256','full_observation_sha256','source_inventory_sha256','request_sha256','policy_sha256',...schemaKeys.map(k => k+'_schema_sha256')];
  if (!exact(e,expectedKeys) || e.metadata_bytes !== limit || expectedKeys.filter(k => k.endsWith('_sha256') && k !== 'source_inventory_sha256').some(k => typeof e[k] !== 'string' || !/^[a-f0-9]{64}$/.test(e[k]))
   || e.source_inventory_sha256 !== null && (typeof e.source_inventory_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(e.source_inventory_sha256))) refuse('file_context_refused');
  for (const k of schemaKeys) if (digest(s[k]) !== e[k+'_schema_sha256']) refuse('file_schema_binding_refused');
  const policyKeys = ['version','schemas','schema_roots','default_enabled','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','budget_owner','input_scope','request_version','expected_version','observation_version','options_version','scope','source_text_role','statuses'];
  if (!exact(p,policyKeys) || p.version !== 'v1-private-provider-context-file-policy' || !exact(p.schemas,['request','observation'])
   || ['default_enabled','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible'].some(k => p[k] !== false)
   || p.budget_owner !== 'existing_image_limits.metadata_bytes' || !exact(p.statuses,['observed','empty','unavailable'])
   || Object.values(p.statuses).some(v => typeof v !== 'string' || !v.length) || new Set(Object.values(p.statuses)).size !== 3) refuse('file_policy_refused');
  validate(r,requestSchema); validate(o,s.provider_observation);
  if (e.version !== p.expected_version || r.version !== p.request_version || digest(p) !== e.policy_sha256 || digest(r) !== e.request_sha256
   || digest(o) !== e.full_observation_sha256 || o.binding.parent_view_sha256 !== e.parent_view_sha256
   || r.expected_full_observation_sha256 !== e.full_observation_sha256 || r.expected_parent_view_sha256 !== e.parent_view_sha256
   || r.expected_source_inventory_sha256 !== e.source_inventory_sha256 || (inventory === null ? e.source_inventory_sha256 !== null : digest(inventory) !== e.source_inventory_sha256)) refuse('file_context_refused');
  if (o.counts.groups_omitted !== 0 || o.counts.occurrences_omitted !== 0) refuse('file_parent_incomplete');
  const sources = new Map();
  if (inventory !== null) {
   validate(inventory,s.source_files);
   for (const file of inventory) {
    if (sources.has(file.path_sha256)) refuse('file_source_inventory_refused');
    sources.set(file.path_sha256,file.text_sha256);
   }
  }
  const ordinals = new Set(), bases = new Set(), occurrences = new Set(), groups = new Set(), states = new Map(), declarations = new Set();
  let total = 0, declarationReferences = 0;
  const groupKeys = [];
  for (const group of o.groups) {
   const groupKey = canonical([group.kind,group.label,group.symbol_state,group.explicit_pin_fact]);
   if (!group.occurrences.length || groups.has(groupKey)) refuse('file_parent_rows_refused');
   groups.add(groupKey); groupKeys.push(groupKey);
   for (const row of group.occurrences) {
    const key = canonical([row.source_path_sha256,row.literal_span_utf16,row.reference_kind,row.native_mode]);
    if (ordinals.has(row.ordinal) || bases.has(row.base_resolution_row_sha256) || occurrences.has(key)
     || group.symbol_state !== row.symbol_query_state || row.literal_span_utf16.end <= row.literal_span_utf16.start) refuse('file_parent_rows_refused');
    ordinals.add(row.ordinal); bases.add(row.base_resolution_row_sha256); occurrences.add(key); total++;
    if (inventory !== null && sources.get(row.source_path_sha256) !== row.source_host_sha256) refuse('file_source_inventory_refused');
    for (const [value,hash] of [[row.module_label,row.module_name_sha256],[row.source_label,row.source_path_sha256]])
     if (value !== null) labelMap([{sha256:hash,label:value}],new Set([hash]));
    const fact = lexical(row.module_label === null ? undefined : row.module_label,row.module_name_sha256);
    if (fact.kind !== group.kind || fact.name !== group.label) refuse('file_parent_rows_refused');
    states.set(row.symbol_query_state,(states.get(row.symbol_query_state)||0)+1);
    const rowDeclarations = new Set();
    if ((row.declarations.length > 0) !== (row.declaration_evidence === 'owned_declarations')) refuse('file_parent_rows_refused');
    for (const declaration of row.declarations) {
     const id = digest(declaration);
     if (rowDeclarations.has(id) || declaration.declaration_span_utf16.end < declaration.declaration_span_utf16.start) refuse('file_parent_rows_refused');
     if (inventory !== null && sources.get(declaration.source_path_sha256) !== declaration.source_host_sha256) refuse('file_source_inventory_refused');
     rowDeclarations.add(id); declarations.add(id); declarationReferences++;
    }
   }
  }
  const n = o.counts, orderedStates = [...states.keys()].sort().map(state => ({state,count:states.get(state)}));
  if (total !== n.parent_selected || n.parent_considered !== n.parent_selected+n.parent_excluded || n.occurrences_shown !== total
   || n.groups_shown !== o.groups.length || n.group_total !== o.groups.length || declarationReferences !== n.declaration_references
   || declarations.size !== n.unique_declarations || [...ordinals].sort((a,b) => a-b).some((v,i) => v !== i)
   || canonical(groupKeys) !== canonical([...groupKeys].sort()) || canonical(orderedStates) !== canonical(o.symbol_states)) refuse('file_parent_counts_refused');
  if (r.source_label !== null) labelMap([{sha256:r.source_path_sha256,label:r.source_label}],new Set(sources.keys()));
  const known = inventory !== null && sources.has(r.source_path_sha256);
  const selected = known ? o.groups.map(g => ({...g,occurrences:g.occurrences.filter(row => row.source_path_sha256 === r.source_path_sha256)})).filter(g => g.occurrences.length) : [];
  const sourceRows = selected.flatMap(g => g.occurrences), sourceDeclarations = new Set();
  let sourceReferences = 0;
  for (const row of sourceRows) for (const d of row.declarations) {sourceReferences++;sourceDeclarations.add(digest(d));}
  const shown = []; let shownRows = 0, shownReferences = 0; const shownDeclarations = new Set();
  for (const group of selected) {
   if (shown.length >= r.presentation.max_groups || shownRows >= r.presentation.max_occurrences) break;
   const rows = group.occurrences.slice(0,r.presentation.max_occurrences-shownRows);
   if (!rows.length) break;
   shown.push({...group,occurrences:rows}); shownRows += rows.length;
   for (const row of rows) for (const d of row.declarations) {shownReferences++;shownDeclarations.add(digest(d));}
  }
  const sourceLabel = r.source_label ?? sourceRows.find(row => row.source_label !== null)?.source_label ?? null;
  const observation = {version:p.observation_version,status:!known ? p.statuses.unavailable : sourceRows.length ? p.statuses.observed : p.statuses.empty,
   binding:{parent_view_sha256:e.parent_view_sha256,full_observation_sha256:e.full_observation_sha256,source_inventory_sha256:e.source_inventory_sha256,
    source_path_sha256:r.source_path_sha256,source_text_sha256:known ? sources.get(r.source_path_sha256) : null,source_text_role:p.source_text_role,
    request_sha256:e.request_sha256,policy_sha256:e.policy_sha256,schema_bundle_sha256:digest(s)},scope:p.scope,source_observed:known ? true : null,source_label:sourceLabel,
   counts:{parent_considered:n.parent_considered,parent_selected:n.parent_selected,parent_excluded:n.parent_excluded,parent_declaration_references:n.declaration_references,parent_unique_declarations:n.unique_declarations,
    source_selected:known ? sourceRows.length : null,source_excluded:known ? total-sourceRows.length : null,source_groups:known ? selected.length : null,
    source_declaration_references:known ? sourceReferences : null,source_unique_declarations:known ? sourceDeclarations.size : null,
    occurrences_shown:shownRows,occurrences_omitted:known ? sourceRows.length-shownRows : null,groups_shown:shown.length,groups_omitted:known ? selected.length-shown.length : null,
    shown_declaration_references:shownReferences,shown_unique_declarations:shownDeclarations.size},groups:shown,unknowns:o.unknowns,claim_boundary:o.claim_boundary,
   actual_accepted:false,origin_authenticated:false,production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false,publication_authority:false,
   source_grounded_for_inspection:false,one_shot_edit_ready:false,mutation_proposed:false};
  validate(observation,observationSchema);
  const lines = ['Private provider file context: '+observation.status+'.','Requested source: '+JSON.stringify(sourceLabel??('sha256:'+r.source_path_sha256)),
   'Native selection: '+n.parent_selected+'/'+n.parent_considered+' occurrences; '+n.parent_excluded+' excluded.'];
  if (known) lines.push('Source selection: '+sourceRows.length+'; displayed: '+shownRows+'; omitted: '+(sourceRows.length-shownRows)+'.');
  else lines.push('Source membership unavailable; source selection was not evaluated.');
  for (const group of shown) {
   lines.push(JSON.stringify(group.label)+' | '+group.symbol_state+' | '+group.explicit_pin_fact);
   for (const row of group.occurrences) lines.push('  #'+row.ordinal+' '+JSON.stringify(row.module_label??('sha256:'+row.module_name_sha256))+' UTF-16 '+row.literal_span_utf16.start+'..'+row.literal_span_utf16.end);
  }
  lines.push('Selected source declaration references: '+(known ? sourceReferences : 'unknown')+'; unique nodes: '+(known ? sourceDeclarations.size : 'unknown')+'.',
   'Shown declaration references: '+shownReferences+'; unique nodes: '+shownDeclarations.size+'.',...o.unknowns,o.claim_boundary);
  const text = lines.join('\n'), selectionBytes = bytes(selected)+bytes([...sourceDeclarations]);
  const result = {observation,text,observation_sha256:digest(observation),cost:{input_bytes:inputBytes,parsed_bytes:parsedBytes,resolved_schema_bytes:resolvedSchemaBytes,
   selection_metadata_bytes:selectionBytes,output_bytes:bytes(observation)+Buffer.byteLength(text,'utf8'),limit_bytes:limit,logical_charge_bytes:0,
   basis:'UTF-8 frames plus equivalent parsed, resolved-schema, selected and output JSON; not heap or peak memory.'}};
  let previous;
  do {previous=result.cost.logical_charge_bytes;result.cost.logical_charge_bytes=inputBytes+parsedBytes+resolvedSchemaBytes+selectionBytes+bytes(result);} while(previous!==result.cost.logical_charge_bytes);
  if (result.cost.logical_charge_bytes > limit) refuse('file_metadata_budget');
  return frozen(result);
 } catch(error) {if (error?.code) throw error; refuse('file_metadata_refused');}
}

// Relates supplied metadata only. Owners must independently construct expectations.
function matchProviderContextAdmission(inputJson, expectedJson, policyJson, schemasJson, limit) {
 try {
  const wire = [inputJson,expectedJson,policyJson,schemasJson];
  if (!Number.isSafeInteger(limit) || limit < 1 || wire.some(x => typeof x !== 'string')) refuse('admission_serialized_input_refused');
  const inputBytes = wire.reduce((n,x) => n+Buffer.byteLength(x,'utf8'),0);
  if (inputBytes > limit) refuse('admission_metadata_budget');
  const [i,e,p,s] = wire.map(x => JSON.parse(x)); [i,e,p,s].forEach(finite);
  const parsedBytes = [i,e,p,s].reduce((n,x) => n+bytes(x),0);
  if (inputBytes+parsedBytes > limit) refuse('admission_metadata_budget');
  const policyKeys = ['version','schemas','schema_roots','default_enabled','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority','budget_owner','scope','input_version','expected_version','result_version','source_correspondence_version','source_roles','eligible_source_algorithm','statuses','reason_codes'];
  const reasonKeys = ['current_basis_unavailable','producer_basis_unavailable','scope_mismatch','atlas_identity_mismatch','owner_anchor_unavailable','owner_anchor_mismatch','native_membership_unavailable','native_binding_mismatch','source_metadata_mismatch','source_policy_mismatch','source_identity_unavailable','source_identity_mismatch','source_correspondence_unavailable','host_correspondence_mismatch'];
  if (!exact(p,policyKeys) || p.version !== 'v1-private-provider-admission-policy'
   || ['default_enabled','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority'].some(k => p[k] !== false)
   || p.budget_owner !== 'existing_image_limits.metadata_bytes' || p.scope !== 'supplied_metadata_correspondence_only'
   || p.eligible_source_algorithm !== 'sha256' || !exact(p.schemas,['input','expected','result'])
   || Object.entries(p.schemas).some(([k,v]) => v !== 'config/schemas/provider_context_admission_'+k+'.schema.json')
   || !exact(p.schema_roots,['file_observation','provider_observation'])
   || p.schema_roots.file_observation !== 'owned_provider_context_file_observation.schema.json'
   || p.schema_roots.provider_observation !== 'owned_provider_context_brief_observation.schema.json'
   || !exact(p.source_roles,['ordinary_source','declaration_header'])
   || p.source_roles.ordinary_source !== 'atlas_source_text' || p.source_roles.declaration_header !== 'declaration_parser_input'
   || !exact(p.statuses,['matched','unavailable']) || !exact(p.reason_codes,reasonKeys)
   || [...Object.values(p.statuses),...Object.values(p.reason_codes)].some(x => typeof x !== 'string' || !x.length)
   || new Set(Object.values(p.statuses)).size !== 2 || new Set(Object.values(p.reason_codes)).size !== reasonKeys.length
   || p.input_version !== 'v1-private-provider-admission-input' || p.expected_version !== 'v1-private-provider-admission-expected'
   || p.result_version !== 'v1-private-provider-admission-result' || p.source_correspondence_version !== 'v1-owned-held-source-role-correspondence') refuse('admission_policy_refused');
  if (!exact(s,['input','expected','result','file_observation','provider_observation'])) refuse('admission_schema_refused');
  schemaShape(s.provider_observation); schemaShape(s.expected); schemaShape(s.result);
  // Resolve only property references from the two explicitly pinned held roots.
  const providerDependencies = {[p.schema_roots.provider_observation]:s.provider_observation};
  const fileSchema = fileViewSchema(s.file_observation,providerDependencies,limit);
  const fileDependencies = {[p.schema_roots.file_observation]:fileSchema};
  let resolvedBytes = bytes(fileSchema)+bytes(providerDependencies)+bytes(fileDependencies);
  if (inputBytes+parsedBytes+resolvedBytes > limit) refuse('admission_metadata_budget');
  const inputSchema = fileViewSchema(s.input,fileDependencies,limit);
  resolvedBytes += bytes(inputSchema)+bytes(s.expected)+bytes(s.result);
  if (inputBytes+parsedBytes+resolvedBytes > limit) refuse('admission_metadata_budget');
  validate(i,inputSchema); validate(e,s.expected);
  if (i.version !== p.input_version || e.version !== p.expected_version || e.metadata_bytes !== limit
   || e.input_sha256 !== digest(i) || e.current_basis_sha256 !== digest(i.current_basis)
   || e.producer_basis_sha256 !== digest(i.producer_basis) || e.file_observation_sha256 !== digest(i.file_observation)
   || e.policy_sha256 !== digest(p) || e.schema_bundle_sha256 !== digest(s)) refuse('admission_binding_refused');
  const c=i.current_basis, b=i.producer_basis, o=i.file_observation, n=b.native, w=b.correspondence, a=e.anchors;
  const reasons = new Set(), add = key => reasons.add(p.reason_codes[key]);
  const missing = values => values.some(v => v === null);
  const scopeKeys = ['target_context_sha256','project_key','project_root_sha256','source_plane','source_key'];
  const primaryKeys = ['atlas_primary_source','atlas_primary_sha256'];
  if (missing([...scopeKeys,...primaryKeys,'stored_metadata_sha256','source_policy_sha256'].map(k => c[k]))) add('current_basis_unavailable');
  if (missing([...scopeKeys,...primaryKeys].map(k => b[k])) || missing(Object.values(b.atlas_commit))) add('producer_basis_unavailable');
  if (scopeKeys.some(k => c[k] !== b[k])) add('scope_mismatch');
  if (primaryKeys.some(k => c[k] !== b[k])) add('atlas_identity_mismatch');
  if (missing(Object.values(a))) add('owner_anchor_unavailable');
  // An input-expectation digest is not a returned-view digest, even if both are SHA-256.
  if (n.expected_frame_sha256 !== null && n.expected_frame_sha256 !== a.native_expected_frame_sha256 && n.expected_frame_sha256 === a.native_parent_view_sha256
   || n.parent_view_sha256 !== null && n.parent_view_sha256 !== a.native_parent_view_sha256 && n.parent_view_sha256 === a.native_expected_frame_sha256) refuse('admission_anchor_role_refused');
  const anchorPairs = [[c.target_context_sha256,a.target_context_sha256],[b.target_context_sha256,a.target_context_sha256],
   [n.expected_frame_sha256,a.native_expected_frame_sha256],[n.parent_view_sha256,a.native_parent_view_sha256],
   [w.capture_receipt_sha256,a.capture_receipt_sha256],[w.receipt_sha256,a.correspondence_receipt_sha256],[b.atlas_commit.binding_sha256,a.atlas_commit_binding_sha256]];
  if (anchorPairs.some(([v,x]) => v !== x)) add('owner_anchor_mismatch');
  if (missing(Object.values(n))) add('native_membership_unavailable');
  if (o.source_observed !== true) add('native_membership_unavailable');
  const nativePairs = [[n.parent_view_sha256,o.binding.parent_view_sha256],[n.full_observation_sha256,o.binding.full_observation_sha256],
   [n.source_inventory_sha256,o.binding.source_inventory_sha256],[n.source_path_sha256,o.binding.source_path_sha256],[n.host_text_sha256,o.binding.source_text_sha256]];
  if (nativePairs.some(([v,x]) => v !== x)) add('native_binding_mismatch');
  if (c.stored_metadata_sha256 !== w.stored_metadata_sha256) add('source_metadata_mismatch');
  if (c.source_policy_sha256 !== e.source_identity_policy_sha256 || c.source_policy_sha256 !== w.source_policy_sha256) add('source_policy_mismatch');
  const identity = c.stored_source_identity;
  if (identity.algorithm !== p.eligible_source_algorithm || identity.role !== p.source_roles[c.source_plane]
   || typeof identity.digest !== 'string' || !/^[a-f0-9]{64}$/.test(identity.digest)) add('source_identity_unavailable');
  if (canonical(identity) !== canonical(w.stored_source_identity)) add('source_identity_mismatch');
  if (w.version !== p.source_correspondence_version || missing([w.capture_receipt_sha256,w.receipt_sha256,w.stored_metadata_sha256,w.source_policy_sha256,w.host_text_sha256])) add('source_correspondence_unavailable');
  if (w.host_text_sha256 !== n.host_text_sha256 || w.host_text_sha256 !== o.binding.source_text_sha256) add('host_correspondence_mismatch');
  const reasonCodes = [...reasons], matched = reasonCodes.length === 0;
  const result = {version:p.result_version,status:matched?p.statuses.matched:p.statuses.unavailable,relation:matched?'matched':'unavailable',reason_codes:reasonCodes,
   scope:p.scope,eligible_file_observation_sha256:matched?e.file_observation_sha256:null,
   binding:{input_sha256:e.input_sha256,expected_sha256:digest(e),policy_sha256:e.policy_sha256,schema_bundle_sha256:e.schema_bundle_sha256},
   counts_handling:'unchanged_in_referenced_file_observation',
   cost:{input_wire_bytes:inputBytes,parsed_bytes:parsedBytes,resolved_schema_bytes:resolvedBytes,derived_metadata_bytes:bytes(reasonCodes)+bytes(anchorPairs)+bytes(nativePairs),output_bytes:0,logical_charge_bytes:0,limit_bytes:limit},
   actual_accepted:false,origin_authenticated:false,production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false,publication_authority:false,
   snapshot_bound:false,source_grounded_for_inspection:false,one_shot_edit_ready:false,mutation_proposed:false};
  let previous;
  do {previous=result.cost.output_bytes;result.cost.output_bytes=bytes(result);
   result.cost.logical_charge_bytes=inputBytes+parsedBytes+resolvedBytes+result.cost.derived_metadata_bytes+result.cost.output_bytes;
  } while (previous !== result.cost.output_bytes);
  if (result.cost.logical_charge_bytes > limit) refuse('admission_metadata_budget');
  validate(result,s.result);
  return frozen(result);
 } catch(error) {if (error?.code) throw error; refuse('admission_metadata_refused');}
}

// Checks supplied native receipt correspondence; never authenticates its producer.
function verifyProviderReceipt(resultJson, expectedJson, limit) {
 try {
  const wire = [resultJson,expectedJson];
  if (!Number.isSafeInteger(limit) || limit < 1 || wire.some(x => typeof x !== 'string')) refuse('receipt_serialized_input_refused');
  const inputBytes = wire.reduce((n,x) => n+Buffer.byteLength(x,'utf8'),0);
  if (inputBytes > limit) refuse('receipt_metadata_budget');
  const [r,e] = wire.map(x => JSON.parse(x));
  // Actual native duration metrics may be fractional; schema-owned counters remain safe integers.
  finite(r,'native_finite_numbers'); finite(e);
  const parsedBytes = bytes(r)+bytes(e);
  if (inputBytes+parsedBytes > limit) refuse('receipt_metadata_budget');
  const sha = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
  if (!exact(e,['version','metadata_bytes','image_sha256','envelope_sha256','query_probe_binding_sha256','required_path_sha256','provider_expected','expected_schema','observation_schema'])
   || e.version !== 'v2-private-query-receipt-expected' || e.metadata_bytes !== limit || !sha(e.image_sha256) || !sha(e.envelope_sha256)
   || e.query_probe_binding_sha256 !== null && !sha(e.query_probe_binding_sha256)) refuse('receipt_expected_refused');
  const expected=e.provider_expected;
  if (!expected || typeof expected !== 'object' || Array.isArray(expected)) refuse('receipt_expected_refused');
  if (digest(e.expected_schema) !== expected.expected_schema_sha256 || digest(e.observation_schema) !== expected.observation_schema_sha256) refuse('receipt_schema_binding_refused');
  if (e.expected_schema?.type !== 'object' || e.observation_schema?.type !== 'object') refuse('receipt_schema_refused');
  schemaShape(e.expected_schema); schemaShape(e.observation_schema); validate(expected,e.expected_schema);
  if (!r || typeof r !== 'object' || Array.isArray(r)) refuse('receipt_frame_refused');
  const o=r.provider_symbol_observation; validate(o,e.observation_schema);
  const providerExpectedSha=digest(expected);
  if (r.status !== 'DIAGNOSTIC_EXPERIMENT_NOT_ADMITTED' || r.image_sha256 !== e.image_sha256 || r.envelope_sha256 !== e.envelope_sha256
   || o.provider_symbol_binding_sha256 !== providerExpectedSha || o.policy_sha256 !== expected.policy_sha256
   || expected.query_probe_binding_sha256 !== e.query_probe_binding_sha256) refuse('receipt_context_refused');
  const hasProbe=e.query_probe_binding_sha256 !== null;
  if (!hasProbe && (Object.hasOwn(r,'virtual_query_probe_observation') || Object.hasOwn(r,'virtual_query_probe_receipt_sha256'))) refuse('receipt_uri_context_refused');
  if (hasProbe && r.virtual_query_probe_observation?.query_probe_binding_sha256 !== e.query_probe_binding_sha256) refuse('receipt_context_refused');
  const contexts=[r,r.package_observation,r.query_config_observation,o,...(hasProbe?[r.virtual_query_probe_observation]:[])];
  for (const v of contexts) {
   if (!v || ['production_enabled','semantic_lineage','native_project_equivalent'].some(k => v[k] !== false)
    || ['cache_eligible','actual_accepted','origin_authenticated','publication_authority','snapshot_bound','source_grounded_for_inspection','one_shot_edit_ready','mutation_proposed'].some(k => Object.hasOwn(v,k) && v[k] !== false)) refuse('receipt_admission_refused');
  }
  if (!Array.isArray(e.required_path_sha256) || !e.required_path_sha256.length || e.required_path_sha256.some(x => !sha(x))
   || new Set(e.required_path_sha256).size !== e.required_path_sha256.length || !Array.isArray(r.source_files)) refuse('receipt_source_files_refused');
  if (!Array.isArray(r.host_calls) || !Array.isArray(r.package_observation.files) || !Array.isArray(r.package_observation.resolutions)) refuse('receipt_frame_refused');
  const paths=new Set();
  for (const row of r.source_files) {
   if (!exact(row,['path_sha256','text_sha256']) || !sha(row.path_sha256) || !sha(row.text_sha256) || paths.has(row.path_sha256)) refuse('receipt_source_files_refused');
   paths.add(row.path_sha256);
  }
  const present=e.required_path_sha256.map(path_sha256 => ({path_sha256,present:paths.has(path_sha256)}));
  if (present.some(x => !x.present)) refuse('receipt_required_file_missing');
  const resolutions=new Map(r.package_observation.resolutions.map(row => [digest(row),row]));
  const selected=o.rows.map(row => resolutions.get(row.base_resolution_row_sha256));
  if (selected.some(row => !row || row.status !== 'no_file_resolution' || row.target !== null)) refuse('receipt_provider_reference_refused');
  // Reuse all provider relation/count guards. URI receipts are checked separately below.
  const carrier={provider_observation:o,source_files:r.source_files,package_files:r.package_observation.files,selected_base_rows:selected,uri_status:null,uri_receipt_sha256:null};
  const joinStateBytes=joinCarrier(carrier,true),checks=[];
  const derivedBase=bytes(present)+bytes(carrier)+bytes([...paths])+bytes([...resolutions])+bytes(selected)+joinStateBytes;
  let hashWorkBytes=Math.max(bytes(r),bytes(e),bytes(expected));
  if (inputBytes+parsedBytes+derivedBase+hashWorkBytes*2 > limit) refuse('receipt_metadata_budget');
  const check=(kind,keys,field) => {
   if (!sha(r[field]) || keys.some(k => !Object.hasOwn(r,k))) refuse('receipt_frame_refused');
   const frame=Object.fromEntries(keys.map(k => [k,r[k]])); hashWorkBytes=Math.max(hashWorkBytes,bytes(frame));
   if (inputBytes+parsedBytes+derivedBase+bytes(checks)+hashWorkBytes*2 > limit) refuse('receipt_metadata_budget');
   const value=digest(frame); if (value !== r[field]) refuse('receipt_correspondence_refused');
   checks.push({kind,sha256:value,matches:true});
  };
  check('package',['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_observation'],'package_read_receipt_sha256');
  check('query_config',['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_read_receipt_sha256','query_config_observation'],'query_config_receipt_sha256');
  if (hasProbe) check('virtual_query_probe',['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_read_receipt_sha256','query_config_receipt_sha256','virtual_query_probe_observation'],'virtual_query_probe_receipt_sha256');
  const frame={...Object.fromEntries(['image_sha256','envelope_sha256','diagnostics','source_files','host_calls','package_read_receipt_sha256','query_config_receipt_sha256','provider_symbol_observation'].map(k => [k,r[k]])),virtual_query_probe_receipt_sha256:r.virtual_query_probe_receipt_sha256??null};
  hashWorkBytes=Math.max(hashWorkBytes,bytes(frame)); const providerReceipt=digest(frame);
  if (!sha(r.provider_symbol_receipt_sha256) || providerReceipt !== r.provider_symbol_receipt_sha256) refuse('receipt_provider_refused');
  checks.push({kind:'provider_symbol',sha256:providerReceipt,matches:true});
  const derivedBytes=derivedBase+bytes(checks);
  const result={version:'v1-private-core-provider-receipt-verification',status:'PRIVATE_PROVIDER_RECEIPT_CORRESPONDENCE_NOT_ADMITTED',scope:'supplied_json_metadata_only',
   binding:{verification_expected_sha256:digest(e),provider_expected_sha256:providerExpectedSha,view_sha256:digest(r)},
   required_file_observation:present,receipt_correspondence:checks,
   actual_accepted:false,origin_authenticated:false,production_enabled:false,semantic_lineage:false,native_project_equivalent:false,cache_eligible:false,publication_authority:false,
   snapshot_bound:false,source_grounded_for_inspection:false,one_shot_edit_ready:false,mutation_proposed:false,
   cost:{input_wire_bytes:inputBytes,parsed_bytes:parsedBytes,derived_metadata_bytes:derivedBytes,join_state_bytes:joinStateBytes,
    hash_frame_bytes:hashWorkBytes*2,output_bytes:0,logical_charge_bytes:0,limit_bytes:limit,
    basis:'wire_parsed_derived_join_hash_frame_and_output_equivalents_not_heap_or_combined_adapter_fit'}};
  let previous;
  do {previous=result.cost.output_bytes;result.cost.output_bytes=bytes(result);
   result.cost.logical_charge_bytes=inputBytes+parsedBytes+derivedBytes+result.cost.hash_frame_bytes+result.cost.output_bytes;
  } while(previous!==result.cost.output_bytes);
  if (result.cost.logical_charge_bytes > limit) refuse('receipt_metadata_budget');
  return frozen(result);
 } catch(error) {if (error?.code) throw error; refuse('receipt_metadata_refused');}
}
module.exports = {projectProviderContext,projectProviderContextFile,matchProviderContextAdmission,verifyProviderReceipt};
