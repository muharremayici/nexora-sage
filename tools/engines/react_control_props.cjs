// Source-only observations for a prop forwarded to disabled in the returned JSX tree.
const ts = require('typescript');

function unwrap(node) {
    while (node && ts.isParenthesizedExpression(node)) node = node.expression;
    return node;
}

function declaration(id, symbolAt) {
    if (!id || !ts.isIdentifier(id)) return;
    const ds = symbolAt(id)?.declarations;
    return ds?.length === 1 ? ds[0] : undefined;
}

function namedImport(id, symbolAt) {
    const el = declaration(id, symbolAt);
    if (el && ts.isImportSpecifier(el) && !el.isTypeOnly && !el.parent.parent.isTypeOnly)
        return {spec: el.parent.parent.parent.moduleSpecifier.text, imported: (el.propertyName || el.name).text};
}

const isConst = decl => ts.isVariableDeclaration(decl) && !!(decl.parent.flags & ts.NodeFlags.Const);
const keyOf = node => node && (ts.isIdentifier(node) || ts.isStringLiteral(node)) ? node.text : undefined;

function literalExcludes(node, key) {
    return node && ts.isObjectLiteralExpression(node) && node.properties.every(p =>
        (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && keyOf(p.name) && keyOf(p.name) !== key);
}

function returnValues(fn) {
    if (!fn.body || fn.asteriskToken || fn.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword)) return [];
    if (!ts.isBlock(fn.body)) return [unwrap(fn.body)];
    const values = [];
    function visit(node) {
        if (ts.isFunctionLike(node) || ts.isClassLike(node)) return;
        if (ts.isReturnStatement(node)) values.push(unwrap(node.expression));
        else ts.forEachChild(node, visit);
    }
    visit(fn.body);
    return values;
}

function spreadInspector(fn, symbolAt) {
    const safeUses = new Map();
    function usedOnlyAsSpread(binding) {
        if (!safeUses.has(binding)) {
            let safe = true;
            function visit(n) {
                // Shorthand properties can have a property symbol distinct from the value symbol.
                if (n !== binding.name && ts.isIdentifier(n) && n.text === binding.name.text &&
                    (declaration(n, symbolAt) === binding || ts.isShorthandPropertyAssignment(n.parent)) &&
                    !ts.isJsxSpreadAttribute(n.parent)) safe = false;
                if (safe) ts.forEachChild(n, visit);
            }
            visit(fn);
            safeUses.set(binding, safe);
        }
        return safeUses.get(binding);
    }
    return (expr, key) => {
        if (literalExcludes(expr, key)) return true;
        const value = declaration(expr, symbolAt);
        if (!value || !value.name || !ts.isIdentifier(value.name) || value.pos < fn.pos ||
            value.end > fn.end || !usedOnlyAsSpread(value)) return false;
        if (ts.isBindingElement(value) && value.dotDotDotToken && ts.isObjectBindingPattern(value.parent)) {
            return value.parent.elements.some(el => !el.dotDotDotToken && keyOf(el.propertyName || el.name) === key);
        }
        if (!isConst(value)) return false;
        if (literalExcludes(value.initializer, key)) return true;
        if (!value.initializer || !ts.isCallExpression(value.initializer)) return false;
        const callee = declaration(value.initializer.expression, symbolAt);
        const helper = callee && isConst(callee) ? unwrap(callee.initializer) : undefined;
        if (!helper || !(ts.isArrowFunction(helper) || ts.isFunctionExpression(helper))) return false;
        const returns = returnValues(helper);
        return returns.length > 0 && returns.every(v => !v || literalExcludes(v, key) ||
            (ts.isIdentifier(v) && v.text === 'undefined' && !symbolAt(v)?.declarations?.length));
    };
}

function collectControlProps(file, component, fn, symbolAt) {
    if (!/^[A-Z]/.test(component) || fn.parameters.length !== 1) return [];
    const param = fn.parameters[0], bindings = new Map(), sites = [];
    const line = n => file.getLineAndCharacterOfPosition(n.getStart(file)).line + 1;
    function referencedBefore(def, read) {
        let found = false;
        function visit(n) {
            if (n.pos >= read.pos || found) return;
            if (ts.isIdentifier(n) && n.text === def.name.text &&
                (declaration(n, symbolAt) === def || ts.isShorthandPropertyAssignment(n.parent)) && n !== def.name)
                found = true;
            else ts.forEachChild(n, visit);
        }
        visit(fn.body);
        return found;
    }
    function simpleParameterUses(el) {
        let safe = true;
        function visit(n) {
            if (ts.isIdentifier(n) && n.text === el.name.text && declaration(n, symbolAt) === el) {
                const parent = n.parent;
                if (!(ts.isJsxExpression(parent) ||
                      (ts.isPrefixUnaryExpression(parent) && parent.operator === ts.SyntaxKind.ExclamationToken) ||
                      (ts.isConditionalExpression(parent) && parent.condition === n))) safe = false;
            }
            if (safe) ts.forEachChild(n, visit);
        }
        visit(fn.body);
        return safe;
    }
    function bind(pattern, origin, themeLine) {
        if (!ts.isObjectBindingPattern(pattern)) return;
        for (const el of pattern.elements) {
            const prop = keyOf(el.propertyName || el.name);
            if (!el.initializer && !el.dotDotDotToken && ts.isIdentifier(el.name) && ['disabled', 'loading'].includes(prop) &&
                (pattern !== param.name || simpleParameterUses(el)))
                bindings.set(el, {component, prop, binding_line: line(el), origin, ...(themeLine ? {theme_line: themeLine} : {})});
        }
    }
    bind(param.name, 'parameter');
    if (ts.isBlock(fn.body)) for (const stmt of fn.body.statements) {
        if (!ts.isVariableStatement(stmt)) continue;
        for (const d of stmt.declarationList.declarations) {
            if (!isConst(d) || !ts.isObjectBindingPattern(d.name)) continue;
            const source = declaration(d.initializer, symbolAt);
            if (source === param && !referencedBefore(param, d.initializer)) bind(d.name, 'parameter');
            else if (source && isConst(source) && !referencedBefore(source, d.initializer)) {
                const call = source.initializer;
                if (!call || !ts.isCallExpression(call) || call.arguments.length !== 1) continue;
                const ref = namedImport(call.expression, symbolAt), options = call.arguments[0];
                if (ref?.spec !== '@mui/material/styles' || ref.imported !== 'useThemeProps' ||
                    !ts.isObjectLiteralExpression(options) ||
                    !options.properties.every(p => ts.isPropertyAssignment(p) && keyOf(p.name))) continue;
                const arg = options.properties.filter(p => keyOf(p.name) === 'props');
                if (arg.length === 1 && declaration(arg[0].initializer, symbolAt) === param &&
                    !referencedBefore(param, arg[0].initializer))
                    bind(d.name, 'after_theme_props', line(call));
            }
        }
    }
    if (!bindings.size) return [];
    const roots = returnValues(fn);
    if (roots.length !== 1 || !roots[0]) return [];
    const excludes = spreadInspector(fn, symbolAt);
    function walk(node, guards) {
        node = unwrap(node);
        if (!node) return;
        if (ts.isConditionalExpression(node)) {
            const test = node.condition;
            // Keep a navigable line even for conditions outside these identifier/boolean forms.
            const label = test.getText(file);
            const guard = {line: line(test), ...(/^[\w$ !&|()]{1,80}$/.test(label) ? {condition: label} : {})};
            walk(node.whenTrue, [...guards, {...guard, when: true}]);
            walk(node.whenFalse, [...guards, {...guard, when: false}]);
        } else if (ts.isJsxExpression(node)) walk(node.expression, guards);
        else if (ts.isJsxFragment(node)) node.children.forEach(child => walk(child, guards));
        else if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node)) {
            const tag = ts.isJsxElement(node) ? node.openingElement : node;
            const attrs = tag.attributes.properties;
            for (const [i, a] of attrs.entries()) {
                if (a.name?.text !== 'disabled' || !a.initializer || !ts.isJsxExpression(a.initializer) ||
                    !ts.isIdentifier(tag.tagName) || attrs.slice(i + 1).some(p => p.name?.text === 'disabled')) continue;
                const b = bindings.get(declaration(unwrap(a.initializer.expression), symbolAt));
                if (!b) continue;
                const clicks = attrs.filter(p => p.name?.text === 'onClick');
                const handler = clicks.length === 1 && clicks[0].initializer && ts.isJsxExpression(clicks[0].initializer)
                    ? clicks[0].initializer.expression : undefined;
                sites.push({...b, element: tag.tagName.text, attribute: 'disabled', line: line(a),
                    column: file.getLineAndCharacterOfPosition(a.getStart(file)).character + 1, guards,
                    ...(handler && ts.isIdentifier(handler) ? {declared_on_click: handler.text} : {}),
                    possible_override_lines: attrs.slice(i + 1).filter(p =>
                        ts.isJsxSpreadAttribute(p) && !excludes(p.expression, 'disabled')).map(line)});
            }
            if (ts.isJsxElement(node)) node.children.forEach(child => walk(child, guards));
        }
    }
    walk(roots[0], []);
    return sites;
}

module.exports = {collectControlProps, namedImport, spreadInspector};
