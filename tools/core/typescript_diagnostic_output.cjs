"use strict";
// Optional syntax transaction. No generic transport or process-memory claim.
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const {boundedDiagnosticMessage} = require("./typescript_diagnostic_payload.cjs");
const {normalizeOutputBudget} = require("./typescript_collector_workload.cjs");
const digest = value => crypto.createHash("sha256").update(value).digest("hex");
const fail = code => { throw Object.assign(new Error(code), {outputBudgetError:true}); };

// Yield small JSON spelling tokens without whole-string escaping/UTF-8 allocation.
function* stringTokens(value) {
  yield '"';
  for (const scalar of value) {
    const point = scalar.codePointAt(0);
    if (point >= 0xd800 && point <= 0xdfff) fail("OUTPUT_UNICODE");
    yield point < 32 || scalar === '"' || scalar === "\\" ? JSON.stringify(scalar).slice(1,-1) : scalar;
  }
  yield '"';
}

function* jsonTokens(value, depth, maximum, active = new Set()) {
  if (value === null) { yield "null"; return; }
  if (typeof value === "string") { yield* stringTokens(value); return; }
  if (typeof value === "boolean" || typeof value === "number" && Number.isFinite(value)) {
    yield JSON.stringify(value); return;
  }
  if (typeof value !== "object" || depth >= maximum || active.has(value)) fail("OUTPUT_JSON_DOMAIN");
  const array = Array.isArray(value);
  if (!array && Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)
    fail("OUTPUT_JSON_DOMAIN");
  // Reject hooks, accessors, symbols, sparse arrays and non-enumerable evidence.
  const keys = Reflect.ownKeys(value);
  if (keys.some(key => typeof key !== "string")) fail("OUTPUT_JSON_DOMAIN");
  const names = array ? keys.filter(key => key !== "length") : keys;
  if (array && (names.length !== value.length || names.some((key,i) => key !== String(i))))
    fail("OUTPUT_JSON_DOMAIN");
  for (const key of names) {
    const property = Object.getOwnPropertyDescriptor(value,key);
    if (!property.enumerable || !Object.hasOwn(property,"value") || key === "toJSON") fail("OUTPUT_JSON_DOMAIN");
  }
  active.add(value);
  yield array ? "[" : "{";
  let index = 0;
  for (const key of names) {
    if (index++) yield ",";
    if (!array) { yield* stringTokens(key); yield ":"; }
    yield* jsonTokens(value[key],depth+1,maximum,active);
  }
  yield array ? "]" : "}";
  active.delete(value);
}

function createOutputOwner(request, hashPolicy, outputPath, io = fs) {
  const requestSha = hashPolicy(request);
  let reserved = 0, bytes = 0, partialHash = digest(""), stage = null;
  let completed = false;
  function terminal(status,error) {
    return {kind:"syntax_diagnostic_output",version:"v1",status,request_sha256:requestSha,
      bytes,sha256:partialHash,error};
  }
  return {
    request,
    message(value) {
      return boundedDiagnosticMessage(value,request,amount => {
        if (amount > request.max_artifact_utf8_bytes - reserved) fail("OUTPUT_MESSAGE_RESERVATION");
        reserved += amount;
      });
    },
    write(payload) {
      io.mkdirSync(path.dirname(outputPath),{recursive:true});
      // One bounded retained failure stage; never overwrite another transaction.
      stage = outputPath + ".syntax-output-" + crypto.randomUUID() + ".partial";
      const stream = crypto.createHash("sha256");
      let fd = null, used = 0;
      const buffer = Buffer.alloc(Math.min(request.json_chunk_bytes,request.max_artifact_utf8_bytes));
      function flush() {
        let offset = 0;
        while (offset < used) {
          const written = io.writeSync(fd,buffer,offset,used-offset,null);
          if (!Number.isSafeInteger(written) || written <= 0 || written > used-offset) fail("OUTPUT_WRITE");
          stream.update(buffer.subarray(offset,offset+written));
          bytes += written; offset += written;
        }
        used = 0;
      }
      function token(text) {
        const size = Buffer.byteLength(text,"utf8");
        if (size > request.max_artifact_utf8_bytes - bytes - used) fail("OUTPUT_ARTIFACT_LIMIT");
        // Tokens are scalars/JSON syntax/numbers; split into the existing finite buffer.
        const tokenBytes = Buffer.from(text,"utf8");
        for (let offset=0;offset<tokenBytes.length;) {
          const count = Math.min(buffer.length-used,tokenBytes.length-offset);
          tokenBytes.copy(buffer,used,offset,offset+count);
          used += count; offset += count;
          if (used === buffer.length) flush();
        }
      }
      try {
        fd=io.openSync(stage,"wx");
        for (const text of jsonTokens(payload,0,request.max_json_depth)) token(text);
        token("\n"); flush();
        io.fsyncSync(fd);
        const closing=fd;fd=null;io.closeSync(closing);
        partialHash=stream.copy().digest("hex");
        io.renameSync(stage,outputPath);
        completed=true;
        return terminal("COMPLETE",null);
      } catch(error) {
        partialHash=stream.copy().digest("hex");
        if (fd !== null) { const closing=fd;fd=null;try {io.closeSync(closing);} catch {} }
        throw error;
      }
    },
    failure(error) {
      if (completed) fail("OUTPUT_TERMINAL_STATE");
      return terminal("FAILED",error?.outputBudgetError ? error.message : "OUTPUT_IO");
    },
  };
}

function loadOutputOwner(args,runId,policy,hashPolicy,semantic,outputPath) {
  const request = normalizeOutputBudget(args,runId,policy,hashPolicy,semantic);
  return request === null ? null : createOutputOwner(request,hashPolicy,outputPath);
}
module.exports = {loadOutputOwner,createOutputOwner};
