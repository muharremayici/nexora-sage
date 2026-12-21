"""Bounded native observation presentation and private opt-in source handoff."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path, PureWindowsPath

from tools.core.artifact_validator import validate_against_schema, validate_payload
from tools.core.analysis_snapshot_lineage import (
    _contract as _lineage_contract, match_lineage_receipt_digest,
)
from tools.core.atlas_integrity import payload_sha256, validate_atlas_commit
from tools.core.config import CODE_MAPS_DIR
from tools.core.native_run_log_ingestion import _contract, native_source_errors
from tools.core.native_eslint_json import _select_eslint_format
from tools.core.path_identity import strip_current_directory_prefix


def _unavailable(reason):
    return ('ESLint brief unavailable: ' + reason + '.\n'
            'No detail establishes cleanliness, source positions, execution or gate authority.\n')


def _display_source_path(source):
    # Lexical presentation only; never resolve/stat/open a reported identifier.
    path = source['path'].replace('\\', '/')
    if (not path or path.startswith('/') or PureWindowsPath(path).drive or ':' in path
            or '..' in path.split('/') or any(ord(c) < 32 for c in path)):
        return None
    return strip_current_directory_prefix(path)


def _source_label(source):
    path = _display_source_path(source)
    if path is None:
        raise ValueError('invalid_declared_display_path')
    return json.dumps(path, ensure_ascii=True)


def _consistent(receipt, observed, normalization):
    identities = receipt['identities']
    if (observed['parser_contract_sha256'] != payload_sha256(normalization)
            or any(observed[k] != identities[k] for k in
                   ('run_sha256', 'streams_sha256', 'input_observation_sha256'))
            or identities['streams_sha256'] != payload_sha256(receipt['streams'])
            or identities['input_observation_sha256'] != payload_sha256(receipt['inputs'])):
        return False
    if observed['status'] in ('OBSERVED', 'NO_SUPPORTED_OBSERVATIONS'):
        selected = normalization['formats'].get(observed.get('format_id'))
        if (not isinstance(selected, dict)
                or identities.get('tool_sha256') != payload_sha256(selected.get('tool'))):
            return False
    files, sources = observed['file_results'], receipt['inputs']['source']
    for index, file in enumerate(files):
        if file['result_index'] != index:
            return False
        source = file['source_input_index']
        if source is not None:
            if source >= len(sources):
                return False
            _source_label(sources[source])
    counts = [{} for _ in files]
    for item in observed['items']:
        index, category = item['result_index'], item['category']
        occurrence = item['occurrences'][0]
        if index >= len(files) or occurrence['result_index'] != index:
            return False
        current = counts[index]
        if occurrence['message_index'] != current.get(category, 0):
            return False
        current[category] = current.get(category, 0) + 1
        if category == 'active':
            for key, applies in (('errorCount', item['reported_severity'] == 2),
                                 ('warningCount', item['reported_severity'] == 1),
                                 ('fatalErrorCount', item['reported_fatal'])):
                current[key] = current.get(key, 0) + int(applies)
    return all(file['suppressed_count'] == count.get('suppressed', 0)
               and all(file['reported_counts'][key] == count.get(key, 0)
                       for key in ('errorCount', 'warningCount', 'fatalErrorCount'))
               for file, count in zip(files, counts))


def _diagnostic_line(item):
    location = item['reported_location']
    # Do not synthesize columns/endpoints, including for a line-only report.
    position = ','.join(key + '=' + ('unknown' if value is None else str(value))
                        for key, value in location.items())
    return ('  ' + item['category'] + '[' + str(item['occurrences'][0]['message_index']) + ']'
            + ' rule=' + json.dumps(item['reported_rule_id'], ensure_ascii=True)
            + ' severity=' + str(item['reported_severity'])
            + ' fatal=' + str(item['reported_fatal']).lower()
            + ' reported_position={' + position + '}\n')


def render_eslint_brief(receipt):
    """Same-receipt shape/joins only; not authenticity or source reverification."""
    try:
        contract = _contract()
        policy = contract['brief']
        if validate_against_schema(CODE_MAPS_DIR / contract['brief_schema'], 'native_run_log_brief', policy):
            return _unavailable('invalid_presentation_policy')
    except (KeyError, TypeError, ValueError, OSError):
        return _unavailable('presentation_policy_unavailable')
    observed = receipt.get('diagnostic_observations') if isinstance(receipt, dict) else None
    selected = (_select_eslint_format(observed.get('format_id'), contract['normalization'], policy)
                if isinstance(observed, dict) else None)
    if selected is None:
        return _unavailable('eslint_format_not_selected')
    if validate_payload(contract['artifact_id'], receipt):
        return _unavailable('invalid_receipt')
    if receipt['summary']['status'] != 'INGESTED':
        return _unavailable('input_not_ingested')
    try:
        if not _consistent(receipt, observed, contract['normalization']):
            return _unavailable('inconsistent_receipt')
    except ValueError:
        return _unavailable('invalid_declared_display_path')
    return _render_admitted_brief(receipt, observed, policy, selected)


def _render_admitted_brief(receipt, observed, policy, selected, source_roles=None):
    """Present one held, already validated receipt under its captured policy."""
    return _eslint_brief_projection(receipt, observed, policy, selected, source_roles)['text']


def _eslint_brief_projection(receipt, observed, policy, selected, source_roles=None):
    """One presentation algorithm for legacy strings and typed opt-in context."""
    files, items, limits = observed['file_results'], observed['items'], policy['limits']
    tool_line = ''
    if observed['status'] in ('OBSERVED', 'NO_SUPPORTED_OBSERVATIONS'):
        tool = selected['tool']
        tool_line = ('Reported tool: ' + json.dumps(tool['name'] + '@' + tool['version'],
                      ensure_ascii=True) + ' (caller-reported).\n')
    header = ('ESLint captured observations: ' + observed['status'] + ' (' + observed['reason_code'] + ').\n'
        + tool_line
        + 'Run: ' + receipt['identities']['run_sha256'] + '\n'
        + 'Streams: ' + receipt['identities']['streams_sha256'] + '\n'
        + 'Input observation: ' + receipt['identities']['input_observation_sha256'] + '\n'
        + 'Reported results: files=' + str(len(files)) + '; active=' + str(sum(i['category'] == 'active' for i in items))
        + '; suppressed=' + str(sum(i['category'] == 'suppressed' for i in items))
        + '; fatal=' + str(sum(i['reported_fatal'] for i in items)) + '.\n'
        + 'Current declared input correspondence: ' + receipt['summary']['current_input_correspondence'] + '.\n'
        + 'Historical execution: not_verified; positions: reported_not_source_verified; cleanliness: not_established; gate authority: none.\n'
        + policy['boundary'] + '\n')
    def footer(shown_files, shown_items):
        return (f'Shown result files: {shown_files}/{len(files)}; omitted result files: {len(files) - shown_files}. '
                f'Shown diagnostic rows: {shown_items}/{len(items)}; omitted diagnostic rows: {len(items) - shown_items}.\n')
    # Reserve the longest numeric footer before admitting any whole optional line.
    reserve = (f'Shown result files: {len(files)}/{len(files)}; omitted result files: {len(files)}. '
               f'Shown diagnostic rows: {len(items)}/{len(items)}; omitted diagnostic rows: {len(items)}.\n')
    available = limits['output_characters'] - len(header) - len(reserve)
    if available < 0:
        return {'status': 'UNAVAILABLE', 'text': _unavailable('mandatory_context_exceeds_budget'),
                'shown_files': 0, 'shown_items': 0,
                'omitted_files': len(files), 'omitted_items': len(items)}
    by_result = [[] for _ in files]
    for item in items:
        by_result[item['result_index']].append(item)
    lines, shown_files, shown_items = [], 0, 0
    for file, diagnostics in zip(files, by_result):
        source_index = file['source_input_index']
        if source_index is None:
            label = 'unresolved_identifier_sha256=' + file['identifier_sha256'] + ' source_now=unknown'
        else:
            source = receipt['inputs']['source'][source_index]
            label = 'declared_path=' + _source_label(source) + ' source_now=' + source['status']
            if source_roles is not None:
                association = source_roles[source_index]
                label += ' evidence=' + association['evidence_plane'] + ' role=' + association['role']
        line = 'result[' + str(file['result_index']) + '] ' + label + '\n'
        if shown_files >= limits['result_files'] or len(line) > available:
            continue
        lines.append(line)
        shown_files += 1
        available -= len(line)
        for item in diagnostics:
            line = _diagnostic_line(item)
            if shown_items >= limits['diagnostic_rows'] or len(line) > available:
                continue
            lines.append(line)
            shown_items += 1
            available -= len(line)
    return {'status': 'AVAILABLE', 'text': header + ''.join(lines) + footer(shown_files, shown_items),
            'shown_files': shown_files, 'shown_items': shown_items,
            'omitted_files': len(files) - shown_files, 'omitted_items': len(items) - shown_items}


def _admit_eslint_review_context(*, receipt, lineage, atlas, atlas_commit,
                                 project, target_root_sha256, native_source_scope_context=None,
                                 presentation_limit=None, structured_presentation=False):
    """Structural source association only; caller owns storage/current-context capture.

    Inputs are held values, never paths. Installation schemas/policies and the
    Atlas integrity owner may read SAGE metadata, but no target/log is reopened.
    This is not a loader, authenticated run, live freshness check or MCP hook.
    Canonical policy/integrity errors propagate; they cannot yield partial detail.
    """
    def refused(reason, status='UNAVAILABLE'):
        return {'status': status, 'reason_codes': [reason], 'brief': None}

    contract = _contract()
    policy = contract['brief']
    if validate_against_schema(CODE_MAPS_DIR / contract['brief_schema'],
                               'native_run_log_brief', policy):
        return refused('invalid_presentation_policy')
    if validate_payload(contract['artifact_id'], receipt):
        return refused('invalid_receipt')
    observed = receipt.get('diagnostic_observations')
    selected = (_select_eslint_format(observed.get('format_id'), contract['normalization'], policy)
                if isinstance(observed, dict) else None)
    if selected is None:
        return refused('eslint_format_not_selected')
    if receipt['summary']['status'] != 'INGESTED':
        return refused('input_not_ingested')
    if receipt['identities']['target_root_sha256'] != target_root_sha256:
        return refused('selected_target_mismatch', 'MISMATCH')
    if (not isinstance(project, str) or not project or not isinstance(atlas, dict)
            or project not in atlas or not isinstance(atlas[project], dict)
            or not isinstance(atlas_commit, dict)
            or not isinstance(atlas_commit.get('meta'), dict)):
        return refused('atlas_context_unavailable')
    if not all(row['passed'] for row in validate_atlas_commit(atlas, atlas_commit)):
        return refused('atlas_commit_mismatch', 'MISMATCH')
    snapshot = atlas_commit['snapshot_id']
    source = receipt.get('atlas_source_correspondence', {})
    if source.get('project') != project:
        return refused('selected_project_mismatch', 'MISMATCH')
    if source.get('status') != 'MATCH':
        return refused('source_correspondence_unavailable')
    if source.get('atlas_snapshot_id') != snapshot:
        return refused('source_snapshot_mismatch', 'MISMATCH')
    if native_source_errors(receipt, atlas, native_source_scope_context=native_source_scope_context):
        return refused('declared_source_correspondence_mismatch', 'MISMATCH')
    artifact = contract['artifact_id']
    registration = _lineage_contract()['artifacts'][artifact]
    digest = payload_sha256(receipt)
    status, _, errors = match_lineage_receipt_digest(lineage, artifact_id=artifact,
        artifact_sha256=digest, expected_snapshot_id=snapshot)
    if status != 'BOUND':
        return {'status': status, 'reason_codes': errors, 'brief': None}
    if (lineage['producer'] != registration['producer']
            or lineage['atlas_sha256'] != atlas_commit['atlas_sha256']):
        return refused('lineage_producer_or_atlas_mismatch', 'MISMATCH')
    if any(_display_source_path(row) is None for row in receipt['inputs']['source']):
        return refused('invalid_declared_display_path')
    if not _consistent(receipt, observed, contract['normalization']):
        return refused('inconsistent_receipt')
    view_policy = policy
    if presentation_limit is not None:
        if type(presentation_limit) is not int or not 1 <= presentation_limit <= policy['limits']['output_characters']:
            raise ValueError('native_mcp_presentation_limit_invalid')
        view_policy = deepcopy(policy)
        view_policy['limits']['output_characters'] = presentation_limit
    view = _eslint_brief_projection(receipt, observed, view_policy, selected,
        source_roles=source['sources'] if source.get('profile') is not None else None)
    result = {'status': 'BOUND', 'reason_codes': [], 'project': project,
        'scope': source['scope'], 'atlas_snapshot_id': snapshot,
        'receipt_sha256': digest, 'authority': dict(receipt['authority']),
        'brief': view['text']}
    if structured_presentation:
        result['presentation'] = {key: value for key, value in view.items() if key != 'text'}
    return result


def _capture_eslint_review_context(*, target_dir, expected_target_root, project,
        maximum_document_bytes, maximum_total_bytes, maximum_atlas_bytes, maximum_parts,
        context_profile='private_v1'):
    """Private request-owned capture/admission; no MCP or actual command entry.

    Namespace/pair capture and Atlas/commit have separate read snapshots. Exact
    identity joins establish recorded source association, not global atomicity.
    Native primary, fallback, current-source and historical execution remain
    outside this protocol. Full Atlas is released after this local admission.
    """
    from tools.core.native_run_log_ingestion import _capture_native_review_artifacts
    from tools.core.native_run_log_ingestion import _load_native_atlas_review_context

    limits = (maximum_document_bytes, maximum_total_bytes, maximum_atlas_bytes, maximum_parts)
    if any(type(value) is not int or value < 1 for value in limits):
        raise ValueError("atlas_review_limits_invalid")
    if type(project) is not str or not project or project == '*':
        raise ValueError("atlas_review_project_required")
    contract = _contract()
    presentation_limit = None
    if context_profile == 'private_v1':
        if validate_against_schema(CODE_MAPS_DIR / contract['atlas_review_context_schema'],
                'native_atlas_review_context', contract['atlas_review_context']):
            raise ValueError("atlas_review_policy_invalid")
    elif context_profile == 'mcp_v1':
        policy, bounded, _ = _native_mcp_policy(contract)
        if limits != tuple(bounded[key] for key in (
                'maximum_document_bytes', 'maximum_total_bytes', 'maximum_atlas_bytes', 'maximum_parts')):
            raise ValueError('native_mcp_limit_override')
        presentation_limit = policy['presentation']['inner_brief_characters']
    else:
        raise ValueError('native_mcp_profile_unsupported')
    capture = _capture_native_review_artifacts(target_dir=target_dir,
        expected_target_root=expected_target_root, maximum_document_bytes=maximum_document_bytes,
        maximum_total_bytes=maximum_total_bytes)
    atlas, commit, provenance = _load_native_atlas_review_context(capture,
        maximum_atlas_bytes=maximum_atlas_bytes, maximum_document_bytes=maximum_document_bytes,
        maximum_parts=maximum_parts, remaining_bytes=maximum_total_bytes-capture.total_bytes)
    receipt, lineage = capture.receipt, capture.lineage
    result = _admit_eslint_review_context(receipt=receipt, lineage=lineage,
        atlas=atlas, atlas_commit=commit, project=project,
        target_root_sha256=receipt['identities']['target_root_sha256'],
        native_source_scope_context=capture.native_source_scope_context,
        presentation_limit=presentation_limit, structured_presentation=context_profile == 'mcp_v1')
    result['capture_provenance'] = {
        'namespace_pointer_sha256': capture.namespace_pointer_sha256,
        'namespace_manifest_sha256': capture.namespace_manifest_sha256,
        'receipt_file_sha256': capture.receipt_file_sha256,
        'lineage_file_sha256': capture.lineage_file_sha256,
        'atlas_identity': provenance['atlas_identity'],
        'atlas_commit_identity': provenance['commit_identity'],
        'total_input_bytes': capture.total_bytes + provenance['total_input_bytes'],
        'scope': 'captured_generation_recorded_source_association_only'}
    if context_profile == 'mcp_v1':
        result['capture_provenance']['generation_id'] = capture.generation.name
    return result


def _native_mcp_policy(contract=None):
    """One explicit MCP profile; the private_v1 flag is never promoted."""
    contract = _contract() if contract is None else contract
    policy = contract.get('mcp_review')
    if (not isinstance(policy, dict) or validate_against_schema(
            CODE_MAPS_DIR / 'config/schemas/native_eslint_mcp_review_policy.schema.json',
            'native_eslint_mcp_review_policy', policy)):
        raise ValueError('native_mcp_policy_invalid')
    if not policy['enabled']:
        raise ValueError('native_mcp_disabled')
    caps = policy['capture_limits']
    bounds = {
        'maximum_document_bytes': contract['limits'][caps['document_bytes_ref'].split('.')[1]],
        'maximum_total_bytes': contract['limits'][caps['total_bytes_ref'].split('.')[1]],
        'maximum_atlas_bytes': contract['limits'][caps['atlas_bytes_ref'].split('.')[1]],
        'maximum_parts': caps['maximum_parts'],
    }
    output = contract['brief']['limits'][policy['presentation']['final_characters_ref'].split('.')[-1]]
    if (any(type(value) is not int or value < 1 for value in bounds.values())
            or type(output) is not int or output < policy['presentation']['inner_brief_characters']):
        raise ValueError('native_mcp_policy_invalid')
    return policy, bounds, output


def _native_mcp_request(target_root, project, family, output_format):
    policy, bounds, output = _native_mcp_policy()
    from tools.core.db import get_current_tenant
    if get_current_tenant():
        raise ValueError('native_review_redirected_scope_unsupported')
    request_limits = policy['request_limits']
    if (type(target_root) is not str or not target_root or target_root != target_root.strip()
            or len(target_root) > request_limits['target_root_characters']
            or any(ord(char) < 32 for char in target_root) or not Path(target_root).is_absolute()
            or type(project) is not str or not project or project != project.strip()
            or project == '*' or len(project) > request_limits['project_characters']
            or any(ord(char) < 32 for char in project)):
        raise ValueError('native_mcp_request_invalid')
    if family != policy['family']:
        raise ValueError('native_mcp_family_unsupported')
    if output_format not in policy['formats']:
        raise ValueError('native_mcp_format_unsupported')
    return bounds, output


def _native_mcp_failure(error, output_format='brief'):
    """Content-free error taxonomy: never echo a path or exception message."""
    code = error.args[0] if isinstance(error, ValueError) and error.args else ''
    code = code if type(code) is str else ''
    request = {'native_mcp_request_invalid', 'native_mcp_family_unsupported', 'native_mcp_format_unsupported'}
    policy = {'native_mcp_policy_invalid', 'native_mcp_disabled', 'native_mcp_profile_unsupported',
              'native_mcp_limit_override', 'native_mcp_presentation_limit_invalid'}
    budgets = {'bounded_json_byte_budget_exceeded', 'native_review_byte_budget_exceeded',
               'atlas_review_body_budget', 'atlas_review_partition_budget', 'atlas_review_total_budget',
               'atlas_review_commit_budget', 'atlas_review_inline_budget'}
    reason = ('invalid_request' if code in request else 'policy_unavailable' if code in policy
              else 'resource_limit' if code in budgets else 'evidence_unavailable')
    return _native_mcp_failure_text('INVALID_REQUEST' if code in request else 'UNAVAILABLE', reason, output_format)


def _native_mcp_failure_text(status, reason, output_format):
    body = {'schema': 'nexora_native_observation_context_v1', 'status': status, 'reason_code': reason,
            'scope': 'recorded_declared_source_association_only',
            'claim_boundary': 'No diagnostic detail or cleanliness, execution, gate or mutation authority is established.'}
    if output_format == 'json':
        return json.dumps(body, ensure_ascii=True, separators=(',', ':'))
    return 'Native observation context: ' + status + '\n' + reason + '\n' + body['claim_boundary'] + '\n'


def _native_mcp_response(result, *, family, project, output_format, maximum_characters):
    if result['status'] != 'BOUND':
        return _native_mcp_failure_text(
            'MISMATCH' if result['status'] == 'MISMATCH' else 'UNAVAILABLE', 'source_association_unavailable', output_format)
    if result['presentation']['status'] != 'AVAILABLE':
        return _native_mcp_failure_text('UNAVAILABLE', 'presentation_budget_exceeded', output_format)
    capture = result['capture_provenance']
    body = {'schema': 'nexora_native_observation_context_v1', 'status': 'BOUND', 'family': family,
        'project': project, 'captured_generation_id': capture['generation_id'],
        'atlas_snapshot_id': result['atlas_snapshot_id'], 'receipt_sha256': result['receipt_sha256'],
        'freshness': 'captured_current_at_request_start',
        'scope': 'recorded_declared_source_association_only', 'authority': result['authority'],
        'capture_provenance': {key: capture[key] for key in (
            'namespace_pointer_sha256', 'namespace_manifest_sha256', 'receipt_file_sha256',
            'lineage_file_sha256', 'atlas_identity', 'atlas_commit_identity', 'total_input_bytes')},
        'presentation': result['presentation'], 'brief': result['brief']}
    if output_format == 'json':
        text = json.dumps(body, ensure_ascii=True, separators=(',', ':'))
    else:
        metadata = {key: value for key, value in body.items() if key != 'brief'}
        text = ('Native observation context: BOUND\n' + json.dumps(metadata, ensure_ascii=True,
                separators=(',', ':')) + '\n' + body['brief'])
    if len(text) > maximum_characters:
        return _native_mcp_failure_text('UNAVAILABLE', 'output_budget_exceeded', output_format)
    return text
