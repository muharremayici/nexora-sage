'use strict';
// Existing native fixture process; no production entrypoint or raw-image file.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = path.resolve(__dirname, '../../..');
const tsPath = require.resolve('typescript', { paths: [path.join(root, 'tools/engines')] });
const compilerSourceReference = crypto.createHash('sha256').update(fs.readFileSync(tsPath)).digest('hex');
const ts = require(tsPath);
const { createExperiment, hashObject } = require('../../core/ts_input_image_experiment.cjs');
const { createRequire } = require('node:module');
const sha = value => crypto.createHash('sha256').update(value).digest('hex');
const project = '/__sage_ts_image__/project', compiler = '/__sage_ts_image__/compiler';
const mode = process.argv[2];
const policy = JSON.parse(fs.readFileSync(path.join(root, 'config/analysis_snapshot_lineage_contract.json'), 'utf8'))
    .artifacts.ts_diagnostics.private_input_image_experiment;
const sources = {
    'a.ts': '\ufeffimport { value } from "./b";\r\nexport const count: number = value; // \ud83e\uddea\r\n',
    'b.ts': 'export const value = "SAGE_SYNTHETIC_PRIVATE_MARKER";\n',
    'view.tsx': 'export const view = <div />;\n', 'empty.ts': '',
};
if (mode === 'parser_clean' || mode === 'clean') sources['a.ts'] = sources['a.ts'].replace('count: number', 'count: string');
const entries = Object.entries(sources).map(([name, text]) => ({ path: project + '/' + name, role: 'source', raw: Buffer.from(text) }));
entries.push({ path: project + '/jsx.d.ts', role: 'auxiliary', raw: Buffer.from('declare namespace JSX { interface IntrinsicElements { div: {}; } }\n') });
const config = { files: [...Object.keys(sources), 'jsx.d.ts'], compilerOptions: policy.compiler_options };


function heldSourceRoleControls() {
    const assert=require('node:assert/strict'),clone=x=>JSON.parse(JSON.stringify(x));
    const canonical=v=>Array.isArray(v)?'['+v.map(canonical).join(',')+']':v&&typeof v==='object'?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}':JSON.stringify(v);
    const bytes=v=>Buffer.byteLength(canonical(v),'utf8'),version='v1-private-held-provider-source-role-view';
    const results=[],observations=[],owned=[],restore=[];let fsAttempts=0,decoderAttempts=0,programCalls=0;
    const api=Object.create(ts);Object.defineProperty(api,'createProgram',{value:()=>{programCalls++;throw Error('fixture_program_forbidden');}});
    function make(option=version,limits={}) {
        const p=clone(policy);Object.assign(p.limits,limits);
        const rows=entries.map(row=>({...row,raw:Buffer.from(row.raw)}));
        rows.find(row=>row.role==='auxiliary').raw=Buffer.from('\ufeffdeclare namespace JSX { interface IntrinsicElements { div: {}; } }\r\n');
        rows.push({path:project+'/tsconfig.json',role:'auxiliary',raw:Buffer.from(JSON.stringify(config))},
            {path:compiler+'/lib.es2020.full.d.ts',role:'compiler',raw:Buffer.from('// synthetic held library; never replayed\r\n')});
        const binding={atlas_snapshot_id:sha('synthetic snapshot label only'),atlas_sha256:sha('synthetic payload label only'),producer_run_id:'held-role-metadata-fixture',
            policy_sha256:hashObject(p),compiler_version:ts.version,compiler_source_sha256:compilerSourceReference,
            source_sha256:Object.fromEntries(rows.filter(row=>row.role==='source').map(row=>[row.path,sha(row.raw)]))};
        const image=createExperiment(api,{entries:rows,namespace_complete:true},binding,p,null,null,null,null,null,option);owned.push(image);
        return {image,rows,p,expected:JSON.stringify({image_sha256:image.summary.image_sha256,envelope_sha256:image.summary.envelope_sha256})};
    }
    function query(v,key=sha(project+'/a.ts'),expected=v.expected,budget=v.p.limits.metadata_bytes) {
        const decoder=global.TextDecoder;global.TextDecoder=class {constructor(){decoderAttempts++;throw Error('fixture_decoder_forbidden');}};
        try {return v.image.observeSourceRole(key,expected,budget);}finally{global.TextDecoder=decoder;}
    }
    function check(id,fn){try{fn();results.push({id,status:'PASS'});}catch(e){results.push({id,status:'FAIL',code:e.code??null,message:String(e.message).slice(0,1000)});}}
    function rejects(id,fn,code){check(id,()=>assert.throws(fn,e=>e.code===code));}
    function poison(owner,key){if(typeof owner[key]!=='function')return;const old=owner[key];owner[key]=()=>{fsAttempts++;throw Error('fixture_io_forbidden');};restore.push(()=>{owner[key]=old;});}
    const base=make(),defaultImage=make(null);
    for(const key of ['readFileSync','writeFileSync','openSync','statSync','readdirSync','existsSync','realpathSync'])poison(fs,key);
    for(const key of ['readFile','fileExists','directoryExists','readDirectory','getDirectories','realpath'])poison(ts.sys,key);
    try {
        check('ordinary_bom_and_crlf_roles_from_held_record',()=>{const o=query(base),raw=base.rows[0].raw;assert.equal(o.raw_sha256,sha(raw));assert.equal(o.parser_sha256,sha(sources['a.ts']));assert.equal(o.host_sha256,sha(sources['a.ts'].slice(1)));assert.notEqual(o.parser_sha256,o.host_sha256);assert.equal(o.input_role,'source');assert.equal(o.size_bytes,raw.length);observations.push(o);});
        check('auxiliary_declaration_roles_remain_distinct',()=>{const row=base.rows.find(x=>x.path.endsWith('/jsx.d.ts')),o=query(base,sha(row.path));assert.equal(o.raw_sha256,sha(row.raw));assert.equal(o.parser_sha256,o.raw_sha256);assert.notEqual(o.parser_sha256,o.host_sha256);assert.equal(o.input_role,'auxiliary');assert.equal(o.host_sha256,sha(row.raw.subarray(3)));observations.push(o);});
        check('observed_empty_input_is_not_missing',()=>{const o=query(base,sha(project+'/empty.ts'));assert.equal(o.size_bytes,0);assert.equal(o.raw_sha256,sha(''));assert.equal(o.host_sha256,sha(''));observations.push(o);});
        check('compiler_input_role_is_not_Atlas_or_Program_membership',()=>{const o=query(base,sha(compiler+'/lib.es2020.full.d.ts'));assert.equal(o.input_role,'compiler');assert.equal(o.program_source_file_membership,'not_evaluated');assert.equal(o.atlas_correspondence,'not_evaluated');observations.push(o);});
        check('default_instance_keys_and_image_identity_preserved',()=>{assert.deepEqual(Object.keys(defaultImage.image),['replay','dispose','summary']);assert.equal(defaultImage.image.observeSourceRole,undefined);assert.deepEqual(defaultImage.image.summary,base.image.summary);assert.equal(typeof base.image.observeSourceRole,'function');});
        check('all_authority_flags_stay_false_and_no_raw_paths',()=>{const o=query(base);for(const k of ['actual_accepted','origin_authenticated','production_enabled','semantic_lineage','native_project_equivalent','cache_eligible','publication_authority','snapshot_bound','source_grounded_for_inspection','one_shot_edit_ready','mutation_proposed'])assert.equal(o[k],false);assert.equal(o.scope,'held_image_input_only');const text=JSON.stringify(o);for(const marker of ['SAGE_SYNTHETIC_PRIVATE_MARKER','/__sage_ts_image__','hostText','utf8Base64'])assert(!text.includes(marker));assert(!Object.hasOwn(o,'records'));assert(!Object.hasOwn(o,'manifest'));});
        check('frozen_detached_row_and_cost',()=>{const o=query(base);assert(Object.isFrozen(o));assert(Object.isFrozen(o.cost));assert.throws(()=>{o.host_sha256='changed';},TypeError);});
        check('caller_buffer_mutation_cannot_rewrite_held_hashes',()=>{const v=make(),before=query(v);v.rows[0].raw.fill(0);assert.deepEqual(query(v),before);});
        check('repeated_metadata_query_has_no_replay_or_hidden_consumption',()=>assert.deepEqual(query(base),query(base)));
        rejects('missing_source_does_not_become_empty',()=>query(base,sha('absent owned path')),'source_role_view_not_found');
        rejects('wrong_image_pin',()=>query(base,undefined,JSON.stringify({image_sha256:sha('wrong'),envelope_sha256:base.image.summary.envelope_sha256})),'source_role_view_expected_binding_mismatch');
        rejects('wrong_envelope_pin',()=>query(base,undefined,JSON.stringify({image_sha256:base.image.summary.image_sha256,envelope_sha256:sha('wrong')})),'source_role_view_expected_binding_mismatch');
        rejects('malformed_expected_json',()=>query(base,undefined,'{'),'source_role_view_expected_refused');
        rejects('unknown_expected_field',()=>query(base,undefined,JSON.stringify({...JSON.parse(base.expected),verified:true})),'source_role_view_expected_refused');
        rejects('missing_expected_field',()=>query(base,undefined,JSON.stringify({image_sha256:base.image.summary.image_sha256})),'source_role_view_expected_refused');
        rejects('wrong_expected_scalar_type',()=>query(base,undefined,'null'),'source_role_view_expected_refused');
        rejects('wrong_hash_format',()=>query(base,undefined,JSON.stringify({image_sha256:'F'.repeat(64),envelope_sha256:base.image.summary.envelope_sha256})),'source_role_view_expected_refused');
        rejects('path_is_digest_only',()=>query(base,project+'/a.ts'),'source_role_view_input_refused');
        for(const value of [0,-1,true,1.5,NaN,Infinity,Number.MAX_SAFE_INTEGER+1,policy.limits.metadata_bytes+1])rejects('invalid_remaining_budget_'+String(value),()=>query(base,undefined,undefined,value),'source_role_view_input_refused');
        check('live_inputs_do_not_execute_getters_or_coercion',()=>{let called=0;const x={get image_sha256(){called++;return 'bad';},toString(){called++;return 'bad';}};assert.throws(()=>query(base,undefined,x),e=>e.code==='source_role_view_input_refused');assert.throws(()=>query(base,x),e=>e.code==='source_role_view_input_refused');assert.equal(called,0);});
        rejects('extra_method_argument_refused',()=>base.image.observeSourceRole(sha(project+'/a.ts'),base.expected,policy.limits.metadata_bytes,'extra'),'source_role_view_input_refused');
        rejects('unknown_opt_in_version',()=>make('future-view'),'source_role_view_option_refused');
        check('live_opt_in_does_not_read_getter',()=>{let reads=0;const x={get version(){reads++;return version;}};assert.throws(()=>make(x),e=>e.code==='source_role_view_option_refused');assert.equal(reads,0);});
        rejects('explicit_disposal_closes_view',()=>{const v=make();v.image.dispose();query(v);},'image_disposed');
        check('disposal_during_expected_parse_cannot_return_row',()=>{const v=make(),old=JSON.parse;JSON.parse=function(...args){const e=old(...args);v.image.dispose();return e;};try{assert.throws(()=>query(v),e=>e.code==='image_disposed');}finally{JSON.parse=old;}});
        check('caught_reentry_poisons_only_current_attempt',()=>{const v=make(),old=JSON.parse;let once=false;JSON.parse=function(...args){if(!once){once=true;assert.throws(()=>query(v),e=>e.code==='source_role_view_reentry');}return old(...args);};try{assert.throws(()=>query(v),e=>e.code==='source_role_view_reentry');}finally{JSON.parse=old;}assert.equal(query(v).status,'PRIVATE_HELD_IMAGE_SOURCE_ROLE_NOT_ADMITTED');});
        check('disposal_during_output_freeze_cannot_escape',()=>{const v=make(),old=Object.freeze;let once=false;Object.freeze=function(x){if(!once){once=true;v.image.dispose();}return old(x);};try{assert.throws(()=>query(v),e=>e.code==='image_disposed');}finally{Object.freeze=old;}});
        check('injected_path_digest_collision_refuses_ambiguous_selection',()=>{const v=make(),old=crypto.createHash,target=sha(project+'/a.ts'),paths=new Set([project+'/a.ts',project+'/b.ts']);crypto.createHash=function(algorithm){let input;return{update(value){input=value;return this;},digest(encoding){return paths.has(input)?target:old(algorithm).update(input).digest(encoding);}};};try{assert.throws(()=>query(v,target),e=>e.code==='source_role_view_ambiguous');}finally{crypto.createHash=old;}});
        check('complete_logical_cost_includes_held_image_and_output',()=>{const o=query(base),c=o.cost;assert.equal(c.owned_metadata_bytes,base.image.summary.metadata_bytes);assert.equal(c.owned_content_bytes,base.image.summary.content_bytes);assert.equal(c.output_bytes,bytes(o));assert.equal(c.additional_metadata_bytes,c.query_wire_bytes+c.parsed_query_bytes+c.selection_metadata_bytes+c.failure_metadata_bytes+c.attempt_metadata_bytes+c.output_bytes);assert.equal(c.logical_charge_bytes,c.owned_metadata_bytes+c.additional_metadata_bytes);assert.equal(c.logical_image_bytes,c.owned_content_bytes+c.logical_charge_bytes);assert(c.logical_charge_bytes<=policy.limits.metadata_bytes);assert(c.logical_image_bytes<=policy.limits.image_bytes);});
        check('wire_bytes_not_replaced_by_canonical_parse_bytes',()=>{const a=query(base),b=query(base,undefined,' '.repeat(300)+base.expected);assert.equal(b.cost.query_wire_bytes-a.cost.query_wire_bytes,300);assert.equal(b.cost.parsed_query_bytes,a.cost.parsed_query_bytes);assert(b.cost.additional_metadata_bytes>=a.cost.additional_metadata_bytes+300);});
        rejects('wire_budget_checked_before_parse',()=>{const old=JSON.parse;JSON.parse=()=>{throw Error('unexpected_parse');};try{query(base,undefined,' '.repeat(policy.limits.metadata_bytes));}finally{JSON.parse=old;}},'source_role_view_budget');
        rejects('remaining_allowance_does_not_replace_owner_metadata_limit',()=>{const v=make(version,{metadata_bytes:base.image.summary.metadata_bytes+10});query(v);},'source_role_view_budget');
        rejects('metadata_fit_does_not_replace_whole_image_limit',()=>{const v=make(version,{image_bytes:base.image.summary.content_bytes+base.image.summary.metadata_bytes+10});query(v);},'source_role_view_budget');
        check('exact_remaining_cap_and_one_byte_below',()=>{const template=clone(query(base)),key=sha(project+'/a.ts'),expected=JSON.parse(base.expected);let cap=template.cost.additional_metadata_bytes;
            for(let i=0;i<20;i++){const o=clone(template),c=o.cost;c.remaining_metadata_bytes=cap;c.query_wire_bytes=Buffer.byteLength(key)+Buffer.byteLength(base.expected)+bytes(cap);c.parsed_query_bytes=bytes(expected)+bytes(key)+bytes(cap);const before=c.query_wire_bytes+c.parsed_query_bytes+c.selection_metadata_bytes+c.failure_metadata_bytes+c.attempt_metadata_bytes;let previous;do{previous=c.output_bytes;c.output_bytes=bytes(o);c.additional_metadata_bytes=before+c.output_bytes;c.logical_charge_bytes=c.owned_metadata_bytes+c.additional_metadata_bytes;c.logical_image_bytes=c.owned_content_bytes+c.logical_charge_bytes;}while(previous!==c.output_bytes);if(cap===c.additional_metadata_bytes)break;cap=c.additional_metadata_bytes;}
            const out=query(base,key,base.expected,cap);assert.equal(out.cost.additional_metadata_bytes,cap);assert.throws(()=>query(base,key,base.expected,cap-1),e=>e.code==='source_role_view_budget');});
        check('retained_row_is_historical_metadata_after_disposal',()=>{const v=make(),o=query(v);v.image.dispose();assert.equal(o.scope,'held_image_input_only');assert.equal(o.origin_authenticated,false);assert.equal(o.program_source_file_membership,'not_evaluated');assert.throws(()=>query(v),e=>e.code==='image_disposed');});
        check('view_performed_no_IO_decoder_or_Program_calls',()=>{assert.equal(fsAttempts,0);assert.equal(decoderAttempts,0);assert.equal(programCalls,0);});
    } finally {restore.reverse().forEach(fn=>fn());owned.forEach(image=>image.dispose());}
    return {status:results.every(x=>x.status==='PASS')?'PASS':'FAIL',mode:'held_source_role_view',results,observations,
        synthetic_binding_not_atlas_proof:true,compiler_loaded_for_fixture_setup:true,query_fs_attempts:fsAttempts,query_decoder_attempts:decoderAttempts,query_program_calls:programCalls,new_native_replays:0,new_target_runs:0};
}

if (mode === 'held_source_role_view') {
    process.stdout.write(JSON.stringify(heldSourceRoleControls()));
} else if (mode === 'parser' || mode === 'parser_clean') {
    // Feed exact owner-held bytes into the UNCHANGED native parser's actual
    // readFileSync call. Its module/config/toolchain reads retain their owner.
    const original = fs.readFileSync, stat = fs.statSync, write = process.stdout.write;
    let output = '';
    fs.readFileSync = function (candidate, encoding) {
        const row = entries.find(entry => entry.path === String(candidate));
        if (row) return encoding === 'utf8' ? row.raw.toString('utf8') : Buffer.from(row.raw);
        return original.apply(this, arguments);
    };
    fs.statSync = function (candidate) {
        const row = entries.find(entry => entry.path === String(candidate));
        return row ? { mtimeMs: 0, size: row.raw.length, isFile: () => true } : stat.apply(this, arguments);
    };
    process.stdout.write = chunk => { output += String(chunk); return true; };
    const parser = path.join(root, 'tools/engines/ast_sequencer.cjs');
    process.argv = [process.execPath, parser, '--batch-json', ...entries.filter(row => row.role === 'source').map(row => row.path)];
    try { createRequire(parser)(parser); }
    finally { fs.readFileSync = original; fs.statSync = stat; process.stdout.write = write; }
    process.stdout.write(JSON.stringify({ sources, raw: JSON.parse(output), policy_sha256: hashObject(policy),
        compiler_version: ts.version, compiler_source_sha256: compilerSourceReference }));
} else {
    const binding = JSON.parse(process.argv[3]);
    const snapshot = binding.atlas_snapshot_id;
    const modifications = {
        file_budget: ['source_file_bytes', 1], count_budget: ['source_files', 1],
        content_budget: ['source_bytes', 1], directory_budget: ['directories', 1],
        names_budget: ['directory_name_bytes', 1], entries_budget: ['directory_entries', 1],
        metadata_budget: ['metadata_bytes', 1], image_budget: ['image_bytes', 1],
        host_budget: ['host_calls', 1], rss_budget: ['rss_observation_bytes', 1],
    };
    if (modifications[mode]) { const [key, value] = modifications[mode]; policy.limits[key] = value; }
    if (mode === 'count_at_limit') policy.limits.source_files = Object.keys(sources).length;
    if (mode === 'capture_timeout') policy.limits.capture_ms = 1;
    if (mode === 'replay_timeout') policy.limits.replay_ms = 1;
    if (mode === 'bad_policy') policy.production_enabled = true;
    if (mode === 'unknown_policy') policy.version = 'future';
    if (mode === 'bad_number') policy.limits.host_calls = true;
    if (mode === 'unsupported_config') config.extends = './outside.json';
    if (mode === 'wrong_options') config.compilerOptions = { ...config.compilerOptions, noEmit: false };
    entries.push({ path: project + '/tsconfig.json', role: 'auxiliary', raw: Buffer.from(JSON.stringify(config)) });
    const library = path.dirname(tsPath);
    const names = fs.readdirSync(library).filter(name => /^lib[^/]*\.d\.ts$/.test(name)).sort();
    if (names.length > policy.limits.compiler_files) throw new Error('fixture_library_inventory_over_budget');
    let libraryBytes = 0;
    // Fixture preparation, not a new production source capture owner. Bound
    // the actual retained read, including a sentinel, before factory admission.
    for (const name of names) {
        const fd = fs.openSync(path.join(library, name), 'r');
        let raw;
        try {
            const ceiling = Math.min(policy.limits.compiler_file_bytes,
                policy.limits.compiler_bytes - libraryBytes);
            if (ceiling < 0) throw new Error('fixture_library_bytes_over_budget');
            const size = fs.fstatSync(fd).size;
            if (size > ceiling) throw new Error('fixture_library_bytes_over_budget');
            const buffer = Buffer.alloc(size + 1);
            let count = 0, read;
            while (count < buffer.length && (read = fs.readSync(fd, buffer, count, buffer.length - count, null))) count += read;
            if (count > size) throw new Error('fixture_library_changed_or_over_budget');
            raw = buffer.subarray(0, count);
        } finally { fs.closeSync(fd); }
        libraryBytes += raw.length;
        entries.push({ path: compiler + '/' + name, role: 'compiler', raw });
    }
    if (mode === 'bad_encoding') entries[0].raw = Buffer.from([0xff]);
    if (mode === 'tampered_source') entries[0].raw = Buffer.from('export const other = 1;');
    if (mode === 'escaping_import' || mode === 'bare_import') {
        entries[0].raw = Buffer.from(mode === 'escaping_import' ? 'import "../../../outside";' : 'import "react";');
        binding.source_sha256[entries[0].path] = sha(entries[0].raw);
    }
    if (mode === 'missing_blob') entries[0].raw = undefined;
    if (mode === 'bad_path') entries[0].path = project + '/../a.ts';
    if (mode === 'case_collision') entries.push({ ...entries[0], path: project + '/A.ts' });
    if (mode === 'directory_case_collision') {
        entries.push({ path: project + '/X/a.ts', role: 'source', raw: Buffer.from('') });
        entries.push({ path: project + '/x/b.ts', role: 'source', raw: Buffer.from('') });
    }
    if (mode === 'missing_root') entries.splice(entries.findIndex(row => row.path === project + '/empty.ts'), 1);
    if (mode === 'missing_default_lib') entries.splice(entries.findIndex(row => row.path === compiler + '/lib.es2020.full.d.ts'), 1);
    binding.policy_sha256 = hashObject(policy);
    if (mode === 'wrong_compiler') binding.compiler_version = 'unknown';
    if (mode === 'wrong_compiler_reference') binding.compiler_source_sha256 = 'f'.repeat(64);
    let instance, output, fallbackAttempts = 0;
    const restorations = [];
    function poison(owner, key) {
        if (typeof owner[key] !== 'function') return;
        const original = owner[key];
        owner[key] = () => { fallbackAttempts++; const error = new Error('poisoned_fs_attempt'); error.code = 'poisoned_fs_attempt'; throw error; };
        restorations.push(() => { owner[key] = original; });
    }
    let api = ts;
    if (mode.startsWith('host_')) {
        // Failure injection at the real compiler API boundary, not a hidden
        // production switch or a claim that the native compiler made this call.
        api = Object.create(ts);
        Object.defineProperty(api, 'createProgram', { value: options => {
            const host = options.host;
            if (mode === 'host_write') host.writeFile(project + '/out.js', 'never');
            if (mode === 'host_enumeration') host.readDirectory(project);
            if (mode === 'host_realpath') host.realpath(project + '/not-present');
            if (mode === 'host_drive') host.readFile('C:/not-an-image-input');
            if (mode === 'host_absence') {
                if (host.fileExists('/node_modules/available-on-host.ts') !== false
                    || host.readFile(project + '/not-present.ts') !== undefined
                    || host.directoryExists('/outside-fixture') !== false)
                    throw new Error('fixture_virtual_absence_failed');
            }
            return ts.createProgram(options);
        } });
    }
    try {
        if (binding.compiler_source_sha256 !== compilerSourceReference) {
            const error = new Error('preload_source_reference_mismatch'); error.code = 'preload_source_reference_mismatch'; throw error;
        }
        instance = createExperiment(api, { entries, namespace_complete: mode !== 'partial_namespace' }, binding, policy);
        const expected = JSON.parse(JSON.stringify(binding));
        if (mode === 'wrong_atlas') expected.atlas_snapshot_id = 'f'.repeat(64);
        if (mode === 'wrong_run') expected.producer_run_id = 'another';
        if (mode === 'wrong_policy_binding') expected.policy_sha256 = 'f'.repeat(64);
        if (mode === 'mutated_owner_buffer') entries[0].raw.fill(0);
        if (mode === 'disposed') instance.dispose();
        for (const key of ['readFileSync', 'statSync', 'readdirSync', 'existsSync', 'realpathSync', 'openSync']) poison(fs, key);
        for (const key of ['readFile', 'fileExists', 'directoryExists', 'readDirectory', 'getDirectories', 'realpath']) poison(ts.sys, key);
        if (mode === 'poison_probe') fs.readFileSync('/fixture-only-probe');
        output = instance.replay(expected);
        output.fallback_attempts = fallbackAttempts;
        output.requested_atlas_snapshot_id = snapshot;
    } catch (error) {
        output = { status: 'REFUSED', code: error.code || 'unexpected_error',
            fallback_attempts: fallbackAttempts, raw_image_persisted: false };
        if (!error.code) output.unexpected_type = error.constructor.name;
    } finally {
        for (const restore of restorations.reverse()) restore();
        if (instance) instance.dispose();
    }
    process.stdout.write(JSON.stringify(output));
}
