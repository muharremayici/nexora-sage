"""Exact caller-reported versions; synthetic data, no actual ESLint/target run."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from tools.core import artifact_validator, native_eslint_brief as brief
from tools.core import native_eslint_json as normalizer
from tools.core import native_run_log_ingestion as ingestion
from tools.core.analysis_snapshot_lineage import write_lineage_receipt
from tools.core.atlas_integrity import payload_sha256
from tools.tests.test_native_eslint_json import _eslint_fixture, _eslint_result, _eslint_message
from tools.tests.test_native_run_log_ingestion import _run as ingest_fixture, _native_atlas


_FORMATS = ('eslint_9_39_1_json_v1', 'eslint_9_39_4_json_v1')


def _context(tmp_path, version='9.39.4', format_id=None, results=None, stdout=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    target,bundle,manifest=_eslint_fixture(tmp_path)
    manifest['tool']={'name':'eslint','version':version}
    rows=([_eslint_result(target/'源.ts',[_eslint_message()])]
          if results is None else results(target) if callable(results) else results)
    content=json.dumps(rows,ensure_ascii=False).encode('utf-8') if stdout is None else stdout
    (bundle/manifest['stdout']['path']).write_bytes(content)
    manifest['stdout']['sha256']=hashlib.sha256(content).hexdigest()
    atlas,commit=_native_atlas(target,manifest)
    selected=format_id or ('eslint_'+version.replace('.','_')+'_json_v1')
    receipt=ingest_fixture(target,bundle,manifest,diagnostic_format=selected,
        atlas=atlas,atlas_commit=commit,atlas_project='MAIN')
    lineage=write_lineage_receipt(artifact_id='native_run_log_receipt',
        producer='tools.ingest_native_run_logs',artifact_payload=receipt,
        atlas=atlas,atlas_commit=commit,raw_dir=tmp_path/'.raw')
    assert lineage['status']=='COMPLETE'
    return dict(target=target,bundle=bundle,manifest=manifest,receipt=receipt,lineage=lineage,
        atlas=atlas,atlas_commit=commit,project='MAIN',
        target_root_sha256=receipt['identities']['target_root_sha256'])


def _admit(ctx):
    return brief._admit_eslint_review_context(**{k:ctx[k] for k in (
        'receipt','lineage','atlas','atlas_commit','project','target_root_sha256')})


def _rebind(ctx):
    ctx['lineage']['artifact_sha256']=payload_sha256(ctx['receipt'])


def _refused(ctx):
    text=brief.render_eslint_brief(ctx['receipt'])
    view=_admit(ctx)
    assert 'result[' not in text and 'Reported tool:' not in text
    assert view['brief'] is None and view['status'] in {'UNAVAILABLE','MISMATCH','BLOCKED'}
    return text,view


def test_old_exact_version(tmp_path):
    ctx=_context(tmp_path,'9.39.1')
    assert ctx['receipt']['diagnostic_observations']['status']=='OBSERVED'
    assert _admit(ctx)['status']=='BOUND'
    assert 'eslint@9.39.1' in brief.render_eslint_brief(ctx['receipt'])


def test_new_exact_version(tmp_path):
    ctx=_context(tmp_path)
    assert ctx['receipt']['diagnostic_observations']['status']=='OBSERVED'
    assert _admit(ctx)['status']=='BOUND'
    assert 'eslint@9.39.4' in brief.render_eslint_brief(ctx['receipt'])


def test_unknown_version(tmp_path):
    for index,version in enumerate(('9.39.2','9.39.3','10.0.0','custom')):
        ctx=_context(tmp_path/str(index),version,format_id=_FORMATS[1])
        observed=ctx['receipt']['diagnostic_observations']
        assert observed['status']=='UNSUPPORTED_FORMAT' and observed['items']==[]
        assert 'Reported tool:' not in brief.render_eslint_brief(ctx['receipt'])


def test_version_spelling(tmp_path):
    for index,version in enumerate(('v9.39.4','9.39.4 ','9.39.4-next','^9.39.4')):
        ctx=_context(tmp_path/str(index),version,format_id=_FORMATS[1])
        assert ctx['receipt']['diagnostic_observations']['status']=='UNSUPPORTED_FORMAT'


def test_tool_name(tmp_path):
    ctx=_context(tmp_path)
    for index,name in enumerate(('other-eslint','eslint ')):
        manifest=deepcopy(ctx['manifest']);manifest['tool']['name']=name
        payload=ingest_fixture(ctx['target'],ctx['bundle'],manifest,diagnostic_format=_FORMATS[1])
        assert payload['diagnostic_observations']['status']=='UNSUPPORTED_FORMAT'
        assert payload['diagnostic_observations']['items']==[]


def test_format_tool_pair(tmp_path):
    ctx=_context(tmp_path,'9.39.1',format_id=_FORMATS[1])
    observed=ctx['receipt']['diagnostic_observations']
    assert observed['status']=='UNSUPPORTED_FORMAT' and observed['file_results']==[]


def test_format_relabel(tmp_path):
    ctx=_context(tmp_path,'9.39.1')
    ctx['receipt']['diagnostic_observations']['format_id']=_FORMATS[1]
    _rebind(ctx)
    text,view=_refused(ctx)
    assert 'inconsistent_receipt' in text
    assert view['reason_codes']==['inconsistent_receipt']


def test_tool_digest(tmp_path):
    ctx=_context(tmp_path)
    for digest in ('0'*64,None):
        changed=deepcopy(ctx)
        changed['receipt']['identities']['tool_sha256']=digest
        _rebind(changed)
        _refused(changed)


def test_policy_digest(tmp_path):
    ctx=_context(tmp_path)
    ctx['receipt']['diagnostic_observations']['parser_contract_sha256']='0'*64
    _rebind(ctx)
    text,view=_refused(ctx)
    assert 'inconsistent_receipt' in text and view['reason_codes']==['inconsistent_receipt']


def test_family_dispatch(tmp_path,monkeypatch):
    ctx=_context(tmp_path)
    contract=deepcopy(brief._contract())
    contract['normalization']['formats'][_FORMATS[1]]['parser']='other-parser'
    monkeypatch.setattr(brief,'_contract',lambda:contract)
    _refused(ctx)
    assert normalizer._select_eslint_format('missing',contract['normalization'],contract['brief']) is None


def test_registry_row(tmp_path,monkeypatch):
    ctx=_context(tmp_path)
    original=deepcopy(brief._contract())
    for change in ('missing','tool_shape','empty_version'):
        contract=deepcopy(original)
        if change=='missing':
            del contract['normalization']['formats'][_FORMATS[1]]
        elif change=='tool_shape':
            contract['normalization']['formats'][_FORMATS[1]]['tool']['unexpected']=True
        else:
            contract['normalization']['formats'][_FORMATS[1]]['tool']['version']=''
        with monkeypatch.context() as phase:
            phase.setattr(brief,'_contract',lambda:contract)
            _refused(ctx)


def test_brief_v2(tmp_path):
    contract=brief._contract()
    assert contract['brief']['version']=='v2' and 'format_id' not in contract['brief']
    for version in ('9.39.1','9.39.4'):
        ctx=_context(tmp_path/version,version)
        view=_admit(ctx)
        assert view['status']=='BOUND' and 'result[0]' in view['brief']


def test_legacy_policy(tmp_path,monkeypatch):
    ctx=_context(tmp_path)
    original=deepcopy(brief._contract())
    for version in ('v1','v999'):
        contract=deepcopy(original);contract['brief']['version']=version
        with monkeypatch.context() as phase:
            phase.setattr(brief,'_contract',lambda:contract)
            _refused(ctx)


def test_schema_parity():
    contract=brief._contract()
    schema=json.loads((ingestion.CODE_MAPS_DIR/'config/schemas/native_run_log_receipt.schema.json').read_text(encoding='utf-8'))
    ids={key for key,row in contract['normalization']['formats'].items()
         if row['parser']==contract['brief']['parser'] and row['tool']['name']=='eslint'}
    assert set(schema['$defs']['eslint_format_id']['enum'])==ids
    assert len(ids)==2


def test_schema_unknown(tmp_path):
    ctx=_context(tmp_path)
    for unknown in ('eslint_9_39_2_json_v1','eslint_10_json_v1','unowned',None):
        receipt=deepcopy(ctx['receipt'])
        receipt['diagnostic_observations']['format_id']=unknown
        assert artifact_validator.validate_payload('native_run_log_receipt',receipt)


def test_schema_shape(tmp_path):
    ctx=_context(tmp_path)
    for variation in ('count_type','source_index','authority'):
        receipt=deepcopy(ctx['receipt'])
        if variation=='count_type':
            receipt['diagnostic_observations']['file_results'][0]['reported_counts']['errorCount']=False
        elif variation=='source_index':
            receipt['diagnostic_observations']['file_results'][0]['source_input_index']=-1
        else:
            receipt['authority']['historical_execution']='verified'
        assert artifact_validator.validate_payload('native_run_log_receipt',receipt)


def test_schema_vocabulary():
    contract=brief._contract()
    schema=json.loads((ingestion.CODE_MAPS_DIR/'config/schemas/native_run_log_receipt.schema.json').read_text(encoding='utf-8'))
    definition=schema['$defs']['native_diagnostic_format_id']
    known=set(contract['normalization']['formats'])
    for value in [*known,'unowned',None,False]:
        errors=[]
        artifact_validator._validate(value,definition,schema,['format'],errors)
        assert bool(errors)==(value not in known)


def test_vite_preserved(tmp_path):
    from tools.tests.test_native_run_log_ingestion import _fixture
    target,bundle,manifest=_fixture(tmp_path)
    contract=brief._contract()
    format_id=next(k for k,v in contract['normalization']['formats'].items()
                   if v['parser']=='vite_mixed_import_console_v1')
    manifest['tool']=contract['normalization']['formats'][format_id]['tool']
    receipt=ingest_fixture(target,bundle,manifest,diagnostic_format=format_id)
    assert receipt['diagnostic_observations']['coverage']=='single_warning_family_only'
    assert 'eslint_format_not_selected' in brief.render_eslint_brief(receipt)


def test_positive_counts(tmp_path):
    for version in ('9.39.1','9.39.4'):
        rows=lambda target:[_eslint_result(target/'源.ts',[
            _eslint_message(),_eslint_message(severity=1)])]
        ctx=_context(tmp_path/version,version,results=rows)
        observed=ctx['receipt']['diagnostic_observations']
        assert [x['reported_severity'] for x in observed['items']]==[2,1]
        assert observed['file_results'][0]['reported_counts']['warningCount']==1
        assert _admit(ctx)['status']=='BOUND'


def test_suppressed(tmp_path):
    def rows(target):
        suppressed=_eslint_message(suppressions=[{'kind':'directive','justification':'private-reason'}])
        return [_eslint_result(target/'源.ts',[],[suppressed])]
    ctx=_context(tmp_path,results=rows)
    observed=ctx['receipt']['diagnostic_observations']
    assert observed['items'][0]['category']=='suppressed'
    text=_admit(ctx)['brief']
    assert 'suppressed=1' in text and 'cleanliness: not_established' in text
    assert 'private-reason' not in json.dumps(ctx['receipt'])


def test_empty(tmp_path):
    ctx=_context(tmp_path,results=[])
    observed=ctx['receipt']['diagnostic_observations']
    assert observed['status']=='NO_SUPPORTED_OBSERVATIONS' and observed['items']==[]
    view=_admit(ctx)
    assert view['status']=='BOUND' and 'cleanliness: not_established' in view['brief']


def test_fatal_location(tmp_path):
    fatal=_eslint_message(ruleId=None,fatal=True)
    unlocated=_eslint_message()
    for key in ('line','column','endLine','endColumn'):
        unlocated.pop(key,None)
    ctx=_context(tmp_path,results=lambda target:[_eslint_result(target/'源.ts',[fatal,unlocated])])
    items=ctx['receipt']['diagnostic_observations']['items']
    assert items[0]['reported_fatal'] and items[0]['reported_rule_id'] is None
    assert all(value is None for value in items[1]['reported_location'].values())
    assert _admit(ctx)['status']=='BOUND'


def test_privacy(tmp_path):
    message=_eslint_message(message='priv-secret-message',
        fix={'range':[0,1],'text':'priv-secret-fix'},
        suggestions=[{'desc':'priv-secret-suggestion','fix':{'range':[0,1],'text':'priv-secret-edit'}}])
    def rows(target):
        row=_eslint_result(target/'源.ts',[message])
        row.update(source='priv-secret-source',output='priv-secret-output',
                   usedDeprecatedRules=[{'private':'priv-secret-deprecated'}],
                   stats={'private':'priv-secret-stat'})
        return [row]
    ctx=_context(tmp_path,results=rows)
    assert 'priv-secret-' not in json.dumps(ctx['receipt'])
    assert 'priv-secret-' not in _admit(ctx)['brief']


def test_unicode_paths(tmp_path):
    ctx=_context(tmp_path)
    text=brief.render_eslint_brief(ctx['receipt'])
    assert '\\u6e90.ts' in text
    ctx2=_context(tmp_path/'unresolved',results=lambda target:[
        _eslint_result('C:/priv-secret-host/../line\nname.js',[_eslint_message()])])
    text=brief.render_eslint_brief(ctx2['receipt'])
    assert 'unresolved_identifier_sha256=' in text
    assert 'priv-secret-host' not in text


def test_whole_budget(tmp_path,monkeypatch):
    ctx=_context(tmp_path,results=lambda target:[_eslint_result(target/'源.ts',
        [_eslint_message() for _ in range(6)])])
    contract=deepcopy(brief._contract())
    contract['brief']['limits'].update(result_files=1,diagnostic_rows=1,output_characters=2048)
    monkeypatch.setattr(brief,'_contract',lambda:contract)
    text=brief.render_eslint_brief(ctx['receipt'])
    assert len(text)<=2048
    assert 'Shown diagnostic rows: 1/6; omitted diagnostic rows: 5.' in text


def test_reported_version_label(tmp_path):
    ctx=_context(tmp_path)
    text=brief.render_eslint_brief(ctx['receipt'])
    assert 'Reported tool: "eslint@9.39.4" (caller-reported).' in text
    assert 'Historical execution: not_verified' in text
    other=_context(tmp_path/'unsupported','9.39.3',format_id=_FORMATS[1])
    text=brief.render_eslint_brief(other['receipt'])
    assert 'UNSUPPORTED_FORMAT' in text and 'Reported tool:' not in text


def test_held_source(tmp_path):
    ctx=_context(tmp_path)
    assert _admit(ctx)['status']=='BOUND'
    ctx['receipt']['atlas_source_correspondence']['sources'][0]['atlas_hash']='0'*64
    _rebind(ctx)
    view=_admit(ctx)
    assert view['status']=='MISMATCH' and view['brief'] is None
    assert view['reason_codes']==['declared_source_correspondence_mismatch']


def test_no_acquisition(tmp_path,monkeypatch):
    ctx=_context(tmp_path)
    def forbidden(*args,**kwargs):raise AssertionError('No command or capture in a held consumer')
    monkeypatch.setattr(subprocess,'run',forbidden)
    monkeypatch.setattr(subprocess,'Popen',forbidden)
    monkeypatch.setattr(ingestion,'ingest_native_run_logs',forbidden)
    monkeypatch.setattr(ingestion,'_read',forbidden)
    opened=Path.open
    def guarded(path,*args,**kwargs):
        plain=str(path).removeprefix('\\\\?\\')
        assert not plain.startswith(str(ctx['target'])) and not plain.startswith(str(ctx['bundle']))
        return opened(path,*args,**kwargs)
    monkeypatch.setattr(Path,'open',guarded)
    assert 'result[0]' in brief.render_eslint_brief(ctx['receipt'])
    assert _admit(ctx)['status']=='BOUND'


def test_cli_default(tmp_path,capsys):
    from tools import ingest_native_run_logs as cli
    ctx=_context(tmp_path)
    args=['--target-root',str(ctx['target']),'--bundle-root',str(ctx['bundle']),
        '--manifest','manifest.json','--diagnostic-format',_FORMATS[1],
        '--output',str(tmp_path/'receipt.json')]
    assert cli.main(args)==0
    text=capsys.readouterr().out
    assert all(isinstance(json.loads(line),dict) for line in text.splitlines())
    assert 'Reported tool:' not in text and '"active_diagnostics": 1' in text


def test_cli_same_payload(tmp_path,monkeypatch,capsys):
    from tools import ingest_native_run_logs as cli
    ctx=_context(tmp_path)
    original=cli.ingest_native_run_logs
    observed=[];rendered=[];reads=[]
    read=ingestion._read
    def counted(path,*args):
        reads.append(path);return read(path,*args)
    def capture(**kwargs):
        value=original(**kwargs);observed.append(value);return value
    render=brief.render_eslint_brief
    def shown(value):
        assert value is observed[-1];rendered.append(1);return render(value)
    def forbidden(*args,**kwargs):raise AssertionError('No actual tool execution')
    monkeypatch.setattr(ingestion,'_read',counted)
    monkeypatch.setattr(cli,'ingest_native_run_logs',capture)
    monkeypatch.setattr(brief,'render_eslint_brief',shown)
    monkeypatch.setattr(subprocess,'run',forbidden);monkeypatch.setattr(subprocess,'Popen',forbidden)
    assert cli.main(['--target-root',str(ctx['target']),'--bundle-root',str(ctx['bundle']),
        '--manifest','manifest.json','--diagnostic-format',_FORMATS[1],
        '--output',str(tmp_path/'receipt.json'),'--format','brief'])==0
    assert len(observed)==len(rendered)==1
    assert reads.count(ctx['target']/'源.ts')==reads.count(ctx['bundle']/'out.log')==1
    assert 'eslint@9.39.4' in capsys.readouterr().out


def test_private_handoff(tmp_path):
    from tools.tests.test_native_atlas_review_context import _fixture, _namespace, _run
    ctx=_fixture(tmp_path,True)
    manifest=json.loads((ctx['bundle']/'manifest.json').read_text(encoding='utf-8'))
    manifest['tool']['version']='9.39.4'
    ctx['receipt']=ingest_fixture(ctx['target'],ctx['bundle'],manifest,diagnostic_format=_FORMATS[1],
        atlas=ctx['atlas'],atlas_commit=ctx['commit'],atlas_project='MAIN')
    ctx['lineage']=write_lineage_receipt(artifact_id='native_run_log_receipt',
        producer='tools.ingest_native_run_logs',artifact_payload=ctx['receipt'],
        atlas=ctx['atlas'],atlas_commit=ctx['commit'],raw_dir=ctx['raw'])
    for key in ('receipt','lineage'):
        ctx[key+'_bytes']=json.dumps(ctx[key],ensure_ascii=False,indent=2).encode('utf-8')
        ctx[key+'_path'].write_bytes(ctx[key+'_bytes'])
    _namespace(ctx)
    result=_run(ctx)
    assert result['status']=='BOUND' and 'eslint@9.39.4' in result['brief']


def test_authority(tmp_path):
    for version in ('9.39.1','9.39.4'):
        ctx=_context(tmp_path/version,version)
        view=_admit(ctx)
        assert view['authority']==ctx['receipt']['authority']
        assert view['authority']['historical_execution']=='not_verified'
        assert view['authority']['complete_inputs']=='not_established'
        assert view['authority']['release_or_gate_authority']=='none'
