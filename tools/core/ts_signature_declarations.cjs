'use strict'
const posix = require('node:path').posix

function signaturePolicy(value, refuse) {
    const keys = ['version', 'schema', 'default_enabled', 'production_enabled', 'lineage_enabled',
        'profile', 'max_queries', 'max_declarations']
    if (!value || typeof value !== 'object' || Array.isArray(value)
        || Object.keys(value).sort().join(',') !== keys.sort().join(',')
        || value.version !== 'v1-private-property-signatures'
        || value.schema !== 'config/schemas/private_signature_declarations.schema.json'
        || value.profile !== 'synthetic_owned_property_signature_inventory'
        || [value.default_enabled, value.production_enabled, value.lineage_enabled].some(flag => flag !== false)
        || !Number.isSafeInteger(value.max_queries) || value.max_queries < 1 || value.max_queries > 8
        || !Number.isSafeInteger(value.max_declarations) || value.max_declarations < 1 || value.max_declarations > 12)
        refuse('signature_policy_invalid')
    return Object.freeze({...value})
}

function signatureRequest(value, policy, refuse) {
    if (!policy || !value || typeof value !== 'object' || Array.isArray(value)
        || Object.keys(value).sort().join(',') !== 'policy_sha256,queries'
        || !/^[a-f0-9]{64}$/.test(value.policy_sha256)
        || !Array.isArray(value.queries) || !value.queries.length || value.queries.length > policy.max_queries)
        refuse('signature_request_invalid')
    const seen = new Set()
    const queries = value.queries.map(query => {
        const keys = ['file', 'source_sha256', 'host_sha256', 'start_utf16', 'end_utf16', 'member', 'form']
        if (!query || typeof query !== 'object' || Array.isArray(query)
            || Object.keys(query).sort().join(',') !== keys.sort().join(',')
            || typeof query.file !== 'string' || !/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.ts$/.test(query.file)
            || posix.normalize(query.file) !== query.file
            || !/^[a-f0-9]{64}$/.test(query.source_sha256) || !/^[a-f0-9]{64}$/.test(query.host_sha256)
            || !Number.isSafeInteger(query.start_utf16) || query.start_utf16 < 0
            || !Number.isSafeInteger(query.end_utf16) || query.end_utf16 <= query.start_utf16
            || typeof query.member !== 'string' || !/^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/.test(query.member)
            || !['expression_property_access', 'qualified_type_query'].includes(query.form))
            refuse('signature_request_invalid')
        const key = [query.file, query.start_utf16, query.end_utf16].join(':')
        if (seen.has(key)) refuse('signature_request_invalid')
        seen.add(key)
        return Object.freeze({...query})
    })
    return Object.freeze({policy_sha256: value.policy_sha256, queries: Object.freeze(queries)})
}

function declarationNavigation(ts, program, records, project, request, policy, diagnostics, checkBudget) {
    const checker = program.getTypeChecker()
    const rows = []
    const source = file => {
        const held = records.get(file.fileName)
        return held && held.role === 'source' && held.hostText === file.text ? held : null
    }
    function span(node) {
        const file = node.getSourceFile()
        const held = source(file)
        if (!held || !file.fileName.startsWith(project + '/')) return null
        const start = node.getStart(file), end = node.getEnd()
        if (start < 0 || end <= start || end > file.text.length) return null
        const first = file.getLineAndCharacterOfPosition(start)
        const last = file.getLineAndCharacterOfPosition(end)
        return {input_ref: {file: file.fileName.slice(project.length + 1), source_sha256: held.raw_sha256,
            host_sha256: held.host_sha256}, start_utf16: start, end_utf16: end,
            line: first.line + 1, column: first.character + 1, end_line: last.line + 1, end_column: last.character + 1}
    }
    for (const query of request.queries) {
        checkBudget()
        const output = {query, status: 'withheld', signature_count: 0, declarations: [], blockers: []}
        rows.push(output)
        const file = program.getSourceFile(project + '/' + query.file)
        const held = file && source(file)
        if (!held || held.raw_sha256 !== query.source_sha256 || held.host_sha256 !== query.host_sha256) {
            output.blockers.push('query_source_changed_or_missing')
            continue
        }
        let selected
        function find(node) {
            checkBudget()
            if (node.getStart(file) === query.start_utf16 && node.getEnd() === query.end_utf16) selected = node
            if (node.pos <= query.start_utf16 && node.end >= query.end_utf16) ts.forEachChild(node, find)
        }
        find(file)
        const property = selected && ts.isPropertyAccessExpression(selected) && !selected.questionDotToken
            && query.form === 'expression_property_access'
        const qualified = selected && ts.isQualifiedName(selected) && ts.isTypeQueryNode(selected.parent)
            && query.form === 'qualified_type_query'
        const receiver = property ? selected.expression : qualified ? selected.left : null
        const member = property ? selected.name : qualified ? selected.right : null
        if (!receiver || !ts.isIdentifier(receiver) || !member || member.text !== query.member) {
            output.blockers.push('query_syntax_unsupported')
            continue
        }
        const receiverSymbol = checker.getSymbolAtLocation(receiver)
        const receiverType = checker.getTypeAtLocation(receiver)
        const unsafe = ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Never
        if (receiverSymbol?.declarations?.length !== 1 || receiverType.flags & unsafe
            || receiverType.isUnion() || receiverType.isIntersection()) {
            output.blockers.push('receiver_binding_unsupported')
            continue
        }
        const propertySymbol = checker.getPropertyOfType(receiverType, query.member)
        if (!propertySymbol || checker.getSymbolAtLocation(member) !== propertySymbol) {
            output.blockers.push('property_binding_unavailable')
            continue
        }
        if (diagnostics.length) {
            output.blockers.push('compiler_diagnostics_present')
            continue
        }
        const type = checker.getTypeOfSymbolAtLocation(propertySymbol, selected)
        if (type.flags & unsafe || type.isUnion()) {
            output.blockers.push('property_type_unsupported')
            continue
        }
        const signatures = checker.getSignaturesOfType(type, ts.SignatureKind.Call)
        output.signature_count = signatures.length
        if (!signatures.length || signatures.length > policy.max_declarations) {
            output.blockers.push(signatures.length ? 'signature_group_budget' : 'no_call_signatures')
            continue
        }
        const declarations = []
        const seen = new Set()
        for (const signature of signatures) {
            checkBudget()
            const declaration = signature.getDeclaration()
            const location = declaration && span(declaration)
            if (!location) break
            const key = [location.input_ref.file, location.start_utf16, location.end_utf16].join(':')
            if (seen.has(key)) break
            seen.add(key)
            declarations.push(location)
        }
        if (declarations.length !== signatures.length) {
            output.blockers.push('signature_declarations_incomplete')
            continue
        }
        output.status = 'available'
        output.declarations = declarations
    }
    return rows
}
module.exports = {signaturePolicy, signatureRequest, declarationNavigation}
