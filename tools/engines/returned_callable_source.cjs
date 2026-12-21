// Source-only observer of an already held callable traversal; no file/AST reads.
const VERSION = 'v3-direct-returned-callable-source';
const COVERAGE = 'source_file_top_level_direct_return_anonymous_callable_own_body_calls';

function createReturnedCallableObserver(ts, sourceFile, node, fn, context, resolveTarget, cap) {
    const empty = (status, reason) => ({version: VERSION, coverage: COVERAGE,
        status, reason, source_hash: context.sourceHash, offset_unit: 'utf16_code_units',
        return_kind: null, owner_callable_kind: null,
        owner: null, body: null, return_statement: null, return_expression: null,
        callback: null, callback_body: null, callback_kind: null,
        outer_parameter_bindings: [],
        records: [], call_count: 0, omitted: 0, runtime_execution: 'not_established'});
    const evidence = empty('not_applicable', 'owner_shape_unsupported');
    const parameters = new WeakMap();
    function registerParameter(declaration) {
        if (!parameters.has(declaration)) {
            const index = evidence.outer_parameter_bindings.length;
            parameters.set(declaration, index);
            evidence.outer_parameter_bindings.push({binding_index: index,
                parameter_name: declaration.name.text,
                spans: {parameter_declaration: context.span(declaration),
                    parameter_binding: context.span(declaration.name)}});
        }
        return parameters.get(declaration);
    }
    const unsupportedModifier = value => value.asteriskToken || value.modifiers?.some(
        mod => mod.kind === ts.SyntaxKind.AsyncKeyword || mod.kind === ts.SyntaxKind.DeclareKeyword);
    const statement = node && ts.isVariableDeclaration(node) ? node.parent?.parent : node;
    const functionOwner = node && ts.isFunctionDeclaration(node) && node === fn;
    const variableOwner = node && fn && ts.isVariableDeclaration(node) && node.initializer === fn
        && ts.isVariableDeclarationList(node.parent) && (node.parent.flags & ts.NodeFlags.Const)
        && node.parent.declarations.length === 1 && ts.isVariableStatement(statement)
        && (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn));
    let active = !!(fn?.body && (ts.isBlock(fn.body) || ts.isArrowFunction(fn)) && (functionOwner || variableOwner)
        && statement?.parent === sourceFile && node.name && ts.isIdentifier(node.name)
        && context.topNames.get(node.name.text) === 1 && !unsupportedModifier(fn));
    let callback = null, terminal = null, returns = 0;
    if (active) {
        const explicit = ts.isBlock(fn.body);
        terminal = explicit ? fn.body.statements.at(-1) : null;
        const returnedExpression = explicit
            ? (terminal && ts.isReturnStatement(terminal) ? terminal.expression : null) : fn.body;
        let expression = returnedExpression;
        while (expression && ts.isParenthesizedExpression(expression)) expression = expression.expression;
        callback = expression && (ts.isArrowFunction(expression)
            || ts.isFunctionExpression(expression) && !expression.name) ? expression : null;
        active = !!(callback?.body && !unsupportedModifier(callback));
        if (!active) Object.assign(evidence, empty('not_applicable', 'direct_return_shape_unsupported'));
        else if (sourceFile.parseDiagnostics?.length) {
            active = false;
            Object.assign(evidence, empty('unavailable', 'source_parse_diagnostics'));
        } else Object.assign(evidence, {status: 'observed', reason: null,
            return_kind: explicit ? 'explicit_statement' : 'implicit_arrow_expression',
            owner_callable_kind: functionOwner ? 'function_declaration'
                : ts.isArrowFunction(fn) ? 'arrow' : 'function_expression',
            owner: context.span(node), body: context.span(fn.body),
            return_statement: explicit ? context.span(terminal) : null,
            return_expression: context.span(returnedExpression),
            callback: context.span(callback), callback_body: context.span(callback.body),
            callback_kind: ts.isArrowFunction(callback) ? 'arrow' : 'function_expression'});
    }
    return {evidence,
        firstFormal(symbolAt) {
            const parentReady = active && ['observed', 'incomplete_scan'].includes(evidence.status);
            const parameter = parentReady ? fn.parameters[0] : null;
            const ready = parameter && context.requiredParameter(parameter, fn, symbolAt);
            return {version: 'v1-returned-owner-first-required-formal',
                source_hash: context.sourceHash, offset_unit: 'utf16_code_units',
                status: ready ? 'observed' : 'not_applicable',
                reason: ready ? null : parentReady ? 'first_formal_unsupported' : 'returned_owner_unavailable',
                owner: parentReady ? context.span(node) : null,
                formal_parameter_index: ready ? 0 : null, parameter_name: ready ? parameter.name.text : null,
                spans: ready ? {parameter_declaration: context.span(parameter),
                    parameter_binding: context.span(parameter.name)} : {}};
        },
        visit(inner, depth) {
            if (!active) return;
            if (depth === 0 && ts.isReturnStatement(inner)) returns += 1;
            if (depth !== 1 || !ts.isCallExpression(inner)
                || inner.getStart(sourceFile) < callback.body.getStart(sourceFile)
                || inner.end > callback.body.end) return;
            const ordinal = evidence.call_count++;
            if (ordinal >= cap) { evidence.omitted += 1; return; }
            const spans = {call: context.span(inner), callee: context.span(inner.expression)};
            const target = resolveTarget(inner, fn, registerParameter);
            evidence.records.push({call_index: ordinal, ...target,
                spans: {...spans, ...(target.spans || {})}});
        },
        finish() {
            if (!active) return;
            if (evidence.return_kind === 'explicit_statement' && returns !== 1)
                Object.assign(evidence, empty('not_applicable', 'direct_return_shape_unsupported'));
            else {
                evidence.status = evidence.omitted ? 'incomplete_scan' : 'observed';
                context.registerReturnedRoot?.(node, fn, callback, evidence);
            }
        },
        fail() { Object.assign(evidence, empty('unavailable', 'single_file_binding_unavailable')); },
    };
}

// Observe only the existing file traversal. No extra walk, file read or v3 mutation.
function createScopedCallObserver(ts, sourceFile, context, symbolAt, cap) {
    const stack = [], bound = [], states = new WeakMap(), boundSymbols = new WeakSet();
    const unwrap = value => {
        while (value && ts.isParenthesizedExpression(value)) value = value.expression;
        return value;
    };
    const modifierUnsupported = value => value.asteriskToken || value.modifiers?.length;
    function methodOwner(node, parent) {
        if (!ts.isMethodDeclaration(node) || !ts.isIdentifier(node.name) || modifierUnsupported(node)
                || node.name.getText(sourceFile) !== node.name.text || !node.body || !ts.isBlock(node.body)
                || !ts.isObjectLiteralExpression(node.parent)) return null;
        const anchor = context.returnedRoots.get(parent);
        if (!anchor) return null;
        let expression = node.parent;
        while (expression.parent && ts.isParenthesizedExpression(expression.parent)) expression = expression.parent;
        const statement = expression.parent;
        if (!ts.isReturnStatement(statement) || unwrap(statement.expression) !== node.parent) return null;
        return {anchor, method: node, object: node.parent, statement};
    }
    function state(anchor) {
        if (!states.has(anchor)) states.set(anchor, {records: [], count: 0, failed: false});
        return states.get(anchor);
    }
    return {
        bind(symbol, node) {
            const anchor = context.returnedRootNodes.get(node);
            if (anchor && !boundSymbols.has(symbol)) { boundSymbols.add(symbol); bound.push({anchor, symbol}); }
        },
        enter(node) {
            const parent = stack.at(-1), owner = methodOwner(node, parent?.node);
            const scoped = ts.isFunctionLike(node) || ts.isClassDeclaration(node) || ts.isClassExpression(node);
            if (scoped) stack.push({node, owner});
            const current = stack.at(-1)?.owner;
            if (current && ts.isCallExpression(node)) {
                const held = state(current.anchor), index = held.count++;
                if (index < cap) {
                    try {
                        const target = context.sameFileCall(node, symbolAt);
                        const {declaration, target_name, ...witness} = target;
                        const argument = target.status === 'observed'
                            ? context.argumentBinding(node, declaration, current.method, symbolAt)
                            : {status: 'unsupported_shape', reason: 'base_call_unavailable'};
                        if (argument.source_const_binding_kind) {
                            argument.source_binding_kind = argument.source_const_binding_kind;
                            delete argument.source_const_binding_kind;
                        }
                        held.records.push({owner: current, call: {call_index: index, ...witness,
                            ...(target.status === 'observed' ? {target_name} : {}),
                            spans: {call: context.span(node), callee: context.span(node.expression), ...(target.spans || {})},
                            argument: {call_index: index, ...argument}}});
                    } catch (_err) { held.failed = true; }
                }
            }
            return scoped;
        },
        leave(scoped) { if (scoped) stack.pop(); },
        finish() {
            for (const {anchor, symbol} of bound) {
                const held = state(anchor), owners = [], ownerIndices = new Map(), records = [];
                const slots = Math.max(0, cap - anchor.evidence.records.length);
                if (!held.failed) for (const row of held.records.slice(0, slots)) {
                    const method = row.owner.method;
                    if (!ownerIndices.has(method)) {
                        ownerIndices.set(method, owners.length);
                        owners.push({owner_index: owners.length, kind: 'returned_object_method', name: method.name.text,
                            spans: {declaration: context.span(method), body: context.span(method.body),
                                object: context.span(row.owner.object), return_statement: context.span(row.owner.statement)}});
                    }
                    records.push({...row.call, owner_index: ownerIndices.get(method)});
                }
                symbol.direct_returned_callable_scoped_call_evidence = {
                    version: 'v1-returned-object-method-same-file-source',
                    coverage: 'direct_returned_callback_explicit_object_method_own_calls',
                    status: held.failed ? 'unavailable' : records.length < held.count ? 'incomplete_scan' : 'observed',
                    reason: held.failed ? 'single_file_binding_unavailable' : null,
                    source_hash: context.sourceHash, offset_unit: 'utf16_code_units',
                    owner: anchor.evidence.owner, callback: anchor.evidence.callback,
                    owners, records, call_count: held.failed ? 0 : held.count,
                    omitted: held.failed ? 0 : held.count - records.length,
                    runtime_execution: 'not_established'};
            }
        },
    };
}

module.exports = {VERSION, COVERAGE, createReturnedCallableObserver, createScopedCallObserver};
