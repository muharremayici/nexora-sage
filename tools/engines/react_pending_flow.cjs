// Finite, file-local value flow. Every identifier comparison uses the parser's existing binding context.
const ts = require('typescript');
const {namedImport, spreadInspector} = require('./react_control_props.cjs');

function pendingExportSurface(file) {
    const names = [], stars = [];
    let complete = ts.isExternalModule(file);
    for (const stmt of file.statements) {
        if (ts.isExportDeclaration(stmt)) {
            if (stmt.isTypeOnly) continue;
            if (stmt.exportClause) {
                if (ts.isNamedExports(stmt.exportClause)) {
                    for (const el of stmt.exportClause.elements) if (!el.isTypeOnly) names.push(el.name.text);
                } else names.push(stmt.exportClause.name.text);
            } else if (stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
                stars.push({spec: stmt.moduleSpecifier.text, line: file.getLineAndCharacterOfPosition(stmt.getStart(file)).line + 1});
            } else complete = false;
        } else if (ts.isExportAssignment(stmt)) {
            if (stmt.isExportEquals) complete = false;
        } else if (stmt.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) &&
                   !stmt.modifiers.some(m => m.kind === ts.SyntaxKind.DefaultKeyword)) {
            if (ts.isTypeAliasDeclaration(stmt) || ts.isInterfaceDeclaration(stmt)) continue;
            if (ts.isVariableStatement(stmt)) {
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name)) names.push(decl.name.text);
                    else complete = false;
                }
            } else if (stmt.name && ts.isIdentifier(stmt.name)) names.push(stmt.name.text);
            else complete = false;
        }
    }
    return {names, stars, complete};
}

function collectPendingFlow(file, owner, fn, root, symbolAt) {
    if (!fn.body || !ts.isBlock(fn.body) || fn.asteriskToken ||
        fn.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword)) return [];
    const hook = /^use[A-Z]/.test(owner);
    const tuple = hook && ts.isArrayLiteralExpression(root);
    const controller = hook && ts.isObjectLiteralExpression(root);
    const component = /^[A-Z]/.test(owner) &&
        (ts.isJsxFragment(root) || ts.isJsxElement(root) || ts.isJsxSelfClosingElement(root));
    if (!tuple && !controller && !component) return [];
    const line = n => file.getLineAndCharacterOfPosition(n.getStart(file)).line + 1;
    const name = n => n && ts.isIdentifier(n) ? n.text : undefined;
    const unwrap = n => n && ts.isParenthesizedExpression(n) ? unwrap(n.expression) : n;
    const sole = n => {
        const declarations = symbolAt(n)?.declarations;
        return declarations?.length === 1 ? declarations[0] : undefined;
    };
    function imported(call) {
        if (!call || !ts.isCallExpression(call) || call.questionDotToken || !name(call.expression)) return;
        return namedImport(call.expression, symbolAt);
    }
    const decls = fn.body.statements.filter(s => ts.isVariableStatement(s) &&
        (s.declarationList.flags & ts.NodeFlags.Const)).flatMap(s => [...s.declarationList.declarations]);
    const records = [];
    const excludes = spreadInspector(fn, symbolAt);
    if (hook) {
        let returns = 0;
        function lookForReturn(node) {
            if (ts.isFunctionLike(node) || ts.isClassLike(node)) return;
            if (ts.isReturnStatement(node)) returns++;
            else ts.forEachChild(node, lookForReturn);
        }
        lookForReturn(fn.body);
        if (returns !== 1) return [];
    }
    if (tuple && root.elements.length === 2 &&
        !root.elements.some(ts.isSpreadElement) && name(root.elements[1])) {
        const result = sole(root.elements[1]);
        if (!decls.includes(result)) return [];
        let value = result, copyLine;
        const memo = result.initializer, memoRef = imported(memo);
        if (memoRef?.spec === 'react' && memoRef.imported === 'useMemo') {
            const [cb, deps] = memo.arguments;
            if (memo.arguments.length !== 2 || !ts.isArrowFunction(cb) || cb.parameters.length ||
                cb.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword) ||
                !ts.isArrayLiteralExpression(deps) || deps.elements.length !== 1) return [];
            const obj = unwrap(cb.body);
            if (!ts.isObjectLiteralExpression(obj)) return [];
            const spread = obj.properties[obj.properties.length - 1];
            if (!spread || !ts.isSpreadAssignment(spread) || !name(spread.expression) || !name(deps.elements[0])) return [];
            value = sole(spread.expression);
            if (!decls.includes(value) || sole(deps.elements[0]) !== value) return [];
            copyLine = line(spread);
        }
        const ref = imported(value.initializer);
        if (ref?.spec === '@tanstack/react-query' && ref.imported === 'useMutation') {
            records.push({kind: 'tuple_result', owner, call: line(value.initializer), returned: line(root),
                ...(copyLine ? {copy: copyLine} : {})});
        }
        return records;
    }
    function pendingBinding(pattern) {
        if (!pattern || !ts.isObjectBindingPattern(pattern)) return;
        return pattern.elements.find(el => !el.dotDotDotToken && !el.initializer && name(el.name) &&
            name(el.propertyName || el.name) === 'isPending');
    }
    for (const decl of decls) {
        if (!(controller && ts.isArrayBindingPattern(decl.name)) &&
            !(component && ts.isObjectBindingPattern(decl.name))) continue;
        const ref = imported(decl.initializer);
        if (!ref || !/^use[A-Z]/.test(ref.imported)) continue;
        if (controller) {
            const second = decl.name.elements[1];
            if (!second || !ts.isBindingElement(second) || second.dotDotDotToken || second.initializer) continue;
            const binding = pendingBinding(second.name);
            if (!binding) continue;
            for (const [i, prop] of root.properties.entries()) {
                if (name(prop.name) !== 'isPending') continue;
                const output = ts.isShorthandPropertyAssignment(prop) ? prop : prop.initializer;
                if (!output || !(ts.isShorthandPropertyAssignment(output) || ts.isIdentifier(output)) ||
                    sole(output) !== binding || root.properties.slice(i + 1).some(p => ts.isSpreadAssignment(p) ||
                        !p.name || ts.isComputedPropertyName(p.name) || p.name.text === 'isPending')) continue;
                records.push({kind: 'controller_result', owner, ...ref, call: line(decl.initializer),
                    binding: line(binding), returned: line(prop)});
            }
        } else {
            const binding = pendingBinding(decl.name);
            if (!binding) continue;
            function visit(node) {
                // Follow only JSX in the returned tree, not callbacks, slot props or computed branches.
                if (ts.isJsxFragment(node)) return node.children.forEach(visit);
                if (!ts.isJsxElement(node) && !ts.isJsxSelfClosingElement(node)) return;
                const tag = ts.isJsxElement(node) ? node.openingElement : node;
                const attrs = tag.attributes.properties;
                for (const [i, attr] of attrs.entries()) {
                    if (!ts.isJsxAttribute(attr) || !['disabled', 'loading'].includes(attr.name.text)) continue;
                    const expr = attr.initializer && ts.isJsxExpression(attr.initializer) && attr.initializer.expression;
                    if (!name(expr) || sole(expr) !== binding || !name(tag.tagName)) continue;
                    const later = attrs.slice(i + 1);
                    if (later.some(a => ts.isJsxAttribute(a) && a.name.text === attr.name.text)) continue;
                    const tagImport = namedImport(tag.tagName, symbolAt);
                    const overrides = later.filter(a => ts.isJsxSpreadAttribute(a) && !excludes(a.expression, attr.name.text));
                    records.push({kind: 'jsx_prop', owner, ...ref, call: line(decl.initializer), binding: line(binding),
                        element: tag.tagName.text, prop: attr.name.text, site: line(attr),
                        ...(tagImport?.spec.startsWith('.') ? {component_import: tagImport} : {}),
                        override_lines: overrides.map(line), may_override: overrides.length > 0});
                }
                if (ts.isJsxElement(node)) node.children.forEach(visit);
            }
            visit(root);
        }
    }
    return records;
}

module.exports = {collectPendingFlow, pendingExportSurface};
