// Finite source observations for the React ecosystem analyzer. No target code is evaluated.
const ts = require('typescript');
const { collectPendingFlow, pendingExportSurface } = require('./react_pending_flow.cjs');
const { collectControlProps } = require('./react_control_props.cjs');

function unparen(node) {
    while (node && ts.isParenthesizedExpression(node)) node = node.expression;
    return node;
}

function returned(fn) {
    if (!fn.body) return;
    if (!ts.isBlock(fn.body)) return unparen(fn.body);
    const statements = fn.body.statements.filter(ts.isReturnStatement);
    if (statements.length === 1) return unparen(statements[0].expression);
}

function collectMutationFeedback(file, hash, symbolAt) {
    const hooks = [], consumers = [], renderers = [], indicators = [], slots = [];
    const pendingFlow = [];
    const controlProps = [];
    const imports = new Map(), exported = new Set(), declarations = [], reactNamespaces = new Set();
    const line = node => file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
    const named = node => node && ts.isIdentifier(node) ? node.text : '';
    for (const stmt of file.statements) {
        if (ts.isImportDeclaration(stmt)) {
            const clause = stmt.importClause, bindings = clause?.namedBindings;
            if (stmt.moduleSpecifier.text === 'react' && clause && !clause.isTypeOnly) {
                if (clause.name) reactNamespaces.add(clause.name.text);
                if (bindings && ts.isNamespaceImport(bindings)) reactNamespaces.add(bindings.name.text);
            }
            if (!clause?.isTypeOnly && bindings && ts.isNamedImports(bindings)) {
                for (const el of bindings.elements) {
                    if (!el.isTypeOnly) imports.set(el.name.text, {
                        spec: stmt.moduleSpecifier.text, name: (el.propertyName || el.name).text
                    });
                }
            }
        }
        if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && !stmt.isTypeOnly &&
            stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                if (!el.propertyName && !el.isTypeOnly) exported.add(el.name.text);
            }
        }
        const direct = stmt.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) &&
            !stmt.modifiers?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword);
        if (ts.isFunctionDeclaration(stmt) && stmt.name) {
            declarations.push([stmt.name.text, stmt]);
            if (direct) exported.add(stmt.name.text);
        }
        if (!ts.isVariableStatement(stmt) || !(stmt.declarationList.flags & ts.NodeFlags.Const)) continue;
        for (const decl of stmt.declarationList.declarations) {
            const name = named(decl.name);
            if (!name || !decl.initializer) continue;
            if (direct) exported.add(name);
            let fn = unparen(decl.initializer);
            if (ts.isCallExpression(fn) && ts.isPropertyAccessExpression(fn.expression) &&
                fn.expression.name.text === 'forwardRef' && reactNamespaces.has(named(fn.expression.expression)) &&
                fn.arguments.length === 1) fn = fn.arguments[0];
            if (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) declarations.push([name, fn]);
        }
    }
    for (const [name, fn] of declarations) {
        const root = returned(fn);
        if (!root) continue;
        if (exported.has(name)) controlProps.push(...collectControlProps(file, name, fn, symbolAt));
        for (const row of collectPendingFlow(file, name, fn, root, symbolAt)) {
            pendingFlow.push({...row, named_export: exported.has(name)});
        }
        const blocked = new Set();
        function bindings(node) {
            if (ts.isIdentifier(node)) blocked.add(node.text);
            else if (node.elements) for (const el of node.elements) if (el.name) bindings(el.name);
        }
        for (const param of fn.parameters) bindings(param.name);
        if (ts.isBlock(fn.body)) for (const stmt of fn.body.statements) {
            if (ts.isVariableStatement(stmt)) for (const decl of stmt.declarationList.declarations) bindings(decl.name);
            if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) && stmt.name) bindings(stmt.name);
        }
        const binding = id => !blocked.has(id) && imports.get(id);
        if (ts.isCallExpression(root) && /^use[A-Z]/.test(name) && exported.has(name)) {
            const ref = binding(named(root.expression));
            if (ref?.spec === '@tanstack/react-query' && ref.name === 'useMutation') hooks.push({name, line: line(root)});
        }
        if (!/^[A-Z]/.test(name) || !(ts.isJsxElement(root) || ts.isJsxFragment(root) || ts.isJsxSelfClosingElement(root))) continue;
        const calls = new Map();
        if (ts.isBlock(fn.body)) for (const stmt of fn.body.statements) {
            if (!ts.isVariableStatement(stmt) || !(stmt.declarationList.flags & ts.NodeFlags.Const)) continue;
            for (const decl of stmt.declarationList.declarations) {
                const call = decl.initializer, result = named(decl.name);
                if (!result || !call || !ts.isCallExpression(call)) continue;
                const ref = binding(named(call.expression));
                if (ref && /^use[A-Z]/.test(ref.name)) {
                    const record = {hook: ref.name, spec: ref.spec, owner: name, line: line(call), sites: []};
                    calls.set(result, record);
                    consumers.push(record);
                }
            }
        }
        const props = new Set();
        const first = fn.parameters[0]?.name;
        if (first && ts.isObjectBindingPattern(first)) for (const el of first.elements) {
            if (!el.dotDotDotToken && !el.propertyName && !el.initializer && named(el.name)) props.add(el.name.text);
        }
        function slotFor(node) {
            let slot = {};
            for (let part = node; part && part !== root; part = part.parent) {
                if (ts.isJsxAttribute(part)) {
                    const opening = part.parent.parent;
                    const ref = binding(named(opening.tagName));
                    if (slot.prop || !ref || opening.attributes.properties.some(ts.isJsxSpreadAttribute)) return null;
                    slot = {component: ref.name, spec: ref.spec, prop: part.name.text};
                } else if (!(ts.isJsxOpeningElement(part) || ts.isJsxSelfClosingElement(part) ||
                    ts.isJsxElement(part) || ts.isJsxFragment(part) || ts.isJsxExpression(part) ||
                    ts.isJsxAttributes(part) || ts.isParenthesizedExpression(part))) {
                    return null;
                }
            }
            return slot;
        }
        function visit(node) {
            if (ts.isFunctionLike(node)) return; // JSX in other callbacks has a different binding scope.
            if (ts.isJsxElement(node) && exported.has(name) && named(node.openingElement.tagName) === 'span' &&
                node.children.some(c => ts.isJsxText(c) && /^loading(?:\.\.\.|…)?$/i.test(c.text.trim()))) {
                const placement = slotFor(node);
                if (placement && !placement.prop) indicators.push({name, line: line(node)});
            }
            if (ts.isJsxExpression(node) && node.parent && (ts.isJsxElement(node.parent) || ts.isJsxFragment(node.parent))) {
                const expr = node.expression;
                const directChild = slotFor(node);
                if (directChild && !directChild.prop && props.has(named(expr)) && exported.has(name))
                    slots.push({name, prop: expr.text, line: line(expr)});
                if (expr && ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken &&
                    directChild && !directChild.prop && props.has(named(expr.left)) && ts.isJsxSelfClosingElement(expr.right) && exported.has(name)) {
                    const ref = binding(named(expr.right.tagName));
                    if (ref) renderers.push({name, prop: expr.left.text, indicator: ref.name, spec: ref.spec, line: line(expr)});
                }
            }
            if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
                const tag = named(node.tagName), attrs = node.attributes.properties;
                const slot = slotFor(node);
                if (slot && !attrs.some(ts.isJsxSpreadAttribute) && !attrs.some(a => a.name?.text === 'hidden')) {
                    for (const a of attrs) {
                        const e = a.initializer && ts.isJsxExpression(a.initializer) && a.initializer.expression;
                        if (!e || attrs.filter(x => x.name?.text === a.name.text).length !== 1) continue;
                        if (ts.isPropertyAccessExpression(e) && !e.questionDotToken && e.name.text === 'isPending') {
                            const call = calls.get(named(e.expression)), ref = binding(tag);
                            if (call && tag === 'button' && a.name.text === 'disabled')
                                call.sites.push({kind: 'disabled_button', slot, line: line(a)});
                            else if (call && ref) call.sites.push({kind: 'prop', prop: a.name.text, component: ref.name, spec: ref.spec, slot, line: line(a)});
                        }
                        // Absence is scoped to a plain directly returned action button, never the whole screen.
                        if (tag === 'button' && a.name.text === 'onClick' && ts.isArrowFunction(e) && !e.parameters.length &&
                            ts.isJsxElement(root) && root.openingElement === node && root.children.every(ts.isJsxText) &&
                            attrs.length === 1 && ts.isCallExpression(e.body) && ts.isPropertyAccessExpression(e.body.expression) &&
                            ['mutate', 'mutateAsync'].includes(e.body.expression.name.text)) {
                            const call = calls.get(named(e.body.expression.expression));
                            if (call) call.sites.push({kind: 'plain_action_button', line: line(a)});
                        }
                    }
                }
            }
            ts.forEachChild(node, visit);
        }
        visit(root);
    }
    const stars = file.statements.filter(s => ts.isExportDeclaration(s) && !s.isTypeOnly && !s.exportClause);
    const pureBarrel = stars.length > 0 && stars.length === file.statements.length;
    return {version: 1, source_hash: hash, hooks, consumers, renderers, indicators, slots, pendingFlow,
        pendingExports: pendingExportSurface(file), controlProps,
        mixedStars: stars.length > 0 && !pureBarrel,
        stars: pureBarrel ? stars.map(s => ({spec: s.moduleSpecifier.text, line: line(s)})) : []};
}

module.exports = { collectMutationFeedback };
