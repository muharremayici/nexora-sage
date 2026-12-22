'use strict';
// Shared lexical formatting only. The caller owns the compiler and SourceFile.
const path = require('node:path');
const { createHash } = require('node:crypto');

function diagnosticPayload(ts, diag, projectRoot, messageFormatter = null) {
    const message = messageFormatter ? messageFormatter(diag.messageText) : ts.flattenDiagnosticMessageText(diag.messageText, '\n');
    let file = '', line = 1, character = 1;
    if (diag.file) {
        file = String(path.relative(projectRoot, diag.file.fileName) || '').replace(/\\/g, '/');
        const pos = diag.file.getLineAndCharacterOfPosition(diag.start || 0);
        line = pos.line + 1;
        character = pos.character + 1;
    }
    return {code: `TS${diag.code}`, category: ts.DiagnosticCategory[diag.category] || 'Unknown',
        file, line, character, message};
}


/** Index only emitted diagnostics against the held Program objects and their existing digest rows. */
function programDiagnosticLocations(diagnostics, rows, manifestFiles, checkedFiles, runId, project) {
    if (!runId || !rows.length) return null;
    const indexes = new Map();
    for (let i = 0; i < rows.length; i++) {
        const file = diagnostics[i].file;
        if (file && !file.isDeclarationFile) indexes.set(file, -1);
    }
    for (let i = 0; i < manifestFiles.length; i++) {
        const file = manifestFiles[i];
        if (indexes.has(file)) indexes.set(file, indexes.get(file) === -1 ? i : -2);
    }

    const locations = rows.map((row, i) => {
        const {file, start} = diagnostics[i];
        const index = indexes.get(file);
        if (index === undefined || index < 0 || !Number.isSafeInteger(start) || start < 0 || start > file.text.length) return null;
        const checked = checkedFiles[index];
        if (row.file !== checked.file || !Number.isSafeInteger(row.line) || row.line < 1
                || !Number.isSafeInteger(row.character) || row.character < 1) return null;
        const frame = ['program-diagnostic-location-v1', runId, project, i, index, checked.sha256,
            row.file, row.code, row.line, row.character, start];
        return {manifest_index: index, start_utf16: start,
            coordinate_sha256: createHash('sha256').update(JSON.stringify(frame), 'utf8').digest('hex')};
    });
    return {version: 'v1', rows: locations};
}


function boundedDiagnosticMessage(input, limits, reserve) {
    const fail = code => { throw Object.assign(new Error(code), {outputBudgetError:true}); };
    let bytes = 0, nodes = 0;
    const chunks = [], active = new Set();
    reserve(2); // Serialized message quotes; subsequent reservations include escaping.
    function append(text) {
        if (typeof text !== "string") fail("OUTPUT_MESSAGE_SHAPE");
        for (const scalar of text) {
            const point = scalar.codePointAt(0);
            if (point >= 0xd800 && point <= 0xdfff) fail("OUTPUT_UNICODE");
            const size = Buffer.byteLength(scalar,"utf8");
            if (size > limits.max_message_utf8_bytes - bytes) fail("OUTPUT_MESSAGE_LIMIT");
            bytes += size;
            reserve(point < 32 || scalar === '"' || scalar === "\\" ?
                Buffer.byteLength(JSON.stringify(scalar),"utf8")-2 : size);
        }
        chunks.push(text);
    }
    const stack = [{value:input,indent:0,entered:false,index:0}];
    while (stack.length) {
        const frame = stack[stack.length-1], value = frame.value;
        if (!frame.entered) {
            if (++nodes > limits.max_message_chain_nodes) fail("OUTPUT_MESSAGE_NODES");
            if ((value === undefined || typeof value === "string") && stack.length > 1) fail("OUTPUT_MESSAGE_SHAPE");
            if (value === undefined) { stack.pop(); continue; }
            if (typeof value === "string") { append(value); stack.pop(); continue; }
            if (!value || typeof value !== "object" || active.has(value)
                    || typeof value.messageText !== "string"
                    || value.next !== undefined && !Array.isArray(value.next)) fail("OUTPUT_MESSAGE_SHAPE");
            if (frame.indent) {
                const spaces = frame.indent * 2;
                if (!Number.isSafeInteger(spaces) || spaces + 1 > limits.max_message_utf8_bytes-bytes)
                    fail("OUTPUT_MESSAGE_LIMIT");
                append("\n"); append(" ".repeat(spaces));
            }
            append(value.messageText);
            active.add(value); frame.entered = true;
        }
        if (frame.index < (value.next?.length || 0)) {
            stack.push({value:value.next[frame.index++],indent:frame.indent+1,entered:false,index:0});
        } else { active.delete(value); stack.pop(); }
    }
    return chunks.join("");
}

module.exports = { diagnosticPayload, programDiagnosticLocations, boundedDiagnosticMessage };
