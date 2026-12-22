"use strict";
// Pure request/scope contracts; the collector owns I/O and central policy loading.
const crypto = require("node:crypto");
const path = require("node:path");

function positiveArgument(args, key, fallback) {
  if (!Object.prototype.hasOwnProperty.call(args, key)) return fallback;
  if (typeof args[key] !== "string" || !args[key].trim()) throw new Error("collector_workload_argument_invalid:" + key);
  const number = Number(args[key]);
  if (!Number.isSafeInteger(number) || number < 1) throw new Error("collector_workload_argument_invalid:" + key);
  return number;
}

function resolveCollectorWorkload(args, p, hashPolicy) {
  if (!p || p.version !== "v1" || p.root_identity_version !== "v1-parse-root-sequence"
      || p.qualification !== "counts_and_declared_deadline_only_not_coverage"
      || !Number.isSafeInteger(p.root_files_per_project) || p.root_files_per_project < 1
      || !p.diagnostics_per_project
      || Object.keys(p.diagnostics_per_project).sort().join(",") !== "pipeline,standalone"
      || Object.values(p.diagnostics_per_project).some(v => !Number.isSafeInteger(v) || v < 1)) {
    throw new Error("collector_workload_policy_unavailable");
  }
  const entry = args.workloadEntry === undefined ? "standalone" : args.workloadEntry;
  if (!["pipeline", "standalone"].includes(entry)) throw new Error("collector_workload_entry_invalid");
  const policySha = hashPolicy(p);
  if ((entry === "pipeline" || args.workloadPolicySha256 !== undefined)
      && args.workloadPolicySha256 !== policySha) throw new Error("collector_workload_policy_mismatch");
  let timeout = null;
  if (entry === "pipeline" || args.workloadTimeoutSeconds !== undefined) {
    if (typeof args.workloadTimeoutSeconds !== "string" || !args.workloadTimeoutSeconds.trim()) {
      throw new Error("collector_workload_timeout_invalid");
    }
    timeout = Number(args.workloadTimeoutSeconds);
    if (!Number.isFinite(timeout) || timeout <= 0) throw new Error("collector_workload_timeout_invalid");
  }
  const maxFiles = positiveArgument(args, "maxFiles", p.root_files_per_project);
  const maxDiagnostics = positiveArgument(args, "maxDiagnostics", p.diagnostics_per_project[entry]);
  return {maxFiles, maxDiagnostics, policy: p, metadata: {
    version: p.version, policy_sha256: policySha, entry_point: entry,
    mode: String(args.semantic || "false").toLowerCase() === "true" ? "semantic" : "syntax",
    root_files_per_project: maxFiles, diagnostics_per_project: maxDiagnostics, count_scope: "per_project",
    supervisor_timeout_seconds: timeout, timeout_scope: "invocation", qualification: p.qualification,
  }};
}

function rootSequenceIdentity(names, root, version) {
  const digest = crypto.createHash("sha256").update(version + "\0", "utf8");
  const seen = new Set();
  let complete = true, nameBytes = 0;
  for (const file of names) {
    const relative = path.relative(root, file).replace(/\\/g, "/");
    const bytes = Buffer.from(relative, "utf8");
    if (!relative || path.isAbsolute(relative) || relative.includes(":")
        || relative.split("/").some(part => !part || part === "." || part === "..")
        || bytes.toString("utf8") !== relative || seen.has(relative)) complete = false;
    seen.add(relative);
    nameBytes += bytes.length;
    digest.update(String(bytes.length) + ":").update(bytes).update("\0");
  }
  return {version, order: "compiler_parse_order", entries: names.length, name_bytes: nameBytes,
    complete, sha256: complete ? digest.digest("hex") : null};
}

function syntaxScopeObservation(input) {
  const {projectRoot, parsed, projectRootNames, rootNames, checkedRoots, parseComplete,
    boundaryDropped, diagnosticStopped, diagnosticCount, emittedCount, policy} = input;
  const before = rootSequenceIdentity(projectRootNames, projectRoot, policy.root_identity_version);
  const selected = rootSequenceIdentity(rootNames, projectRoot, policy.root_identity_version);
  const checked = rootSequenceIdentity(checkedRoots, projectRoot, policy.root_identity_version);
  const reasons = [];
  if (!parseComplete) reasons.push("config_access_incomplete");
  if (parsed.errors.length) reasons.push("config_diagnostics");
  if (projectRootNames.length !== parsed.fileNames.length) reasons.push("roots_outside_scope");
  if (rootNames.length < projectRootNames.length) reasons.push("root_limit");
  if (boundaryDropped) reasons.push("checked_boundary_denied");
  if (diagnosticStopped) reasons.push("diagnostic_limit");
  if (diagnosticCount > emittedCount) reasons.push("diagnostic_output_limit");
  if (![before, selected, checked].every(row => row.complete)) reasons.push("root_identity_unavailable");
  return {version: policy.root_identity_version, authority: "observed_names_not_snapshot_admission",
    pre_cap_roots: before, selected_roots: selected, checked_roots: checked,
    configured_roots: parsed.fileNames.length, stop_reasons: reasons};
}


const SOURCE_SCOPE = "checked_syntax_source_reads";
const EMPTY_RAW_SHA = crypto.createHash("sha256").update("").digest("hex");
const sourceNeed = condition => { if (!condition) throw new Error("SOURCE_ENVELOPE_INVALID"); };
const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const sourceObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
const sourceKeys = (value, keys) => sourceObject(value) && Object.keys(value).length === keys.length && keys.every(key => own(value, key));
const sourceNumber = value => Number.isSafeInteger(value) && value >= 0;
const sourceDigest = value => typeof value === "string" && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
const sourceFile = value => typeof value === "string" && !!value && !/[\\:\0]/.test(value)
  && !value.startsWith("/") && !value.split("/").some(part => !part || part === "." || part === "..");

function normalizeSourceEnvelope(value, runId, policy, policySha) {
  sourceNeed(policy?.version === "v1" && policy.scope === SOURCE_SCOPE
    && policy.activation === "explicit_internal_request_only" && policy.qualification === "explicit_syntax_source_reads_only");
  sourceNeed(sourceKeys(value, ["version", "scope", "collector_run_id", "policy_sha256", "read_chunk_bytes", "projects"])
    && value.version === "v1" && value.scope === SOURCE_SCOPE && typeof runId === "string" && !!runId
    && value.collector_run_id === runId && sourceDigest(policySha) && value.policy_sha256 === policySha
    && sourceNumber(value.read_chunk_bytes) && value.read_chunk_bytes > 0
    && sourceObject(value.projects) && Object.keys(value.projects).length > 0);
  let total = 0;
  for (const [key, project] of Object.entries(value.projects)) {
    sourceNeed(!!key && key.trim() === key && !/[/\\:\0]/.test(key)
      && sourceKeys(project, ["project_root", "files"]) && typeof project.project_root === "string"
      && path.isAbsolute(project.project_root) && !/[\\\0]/.test(project.project_root)
      && !project.project_root.split("/").some(part => part === "." || part === "..") && sourceObject(project.files));
    for (const [file, entry] of Object.entries(project.files)) {
      sourceNeed(sourceFile(file) && sourceObject(entry));
      if (entry.status === "unavailable") { sourceNeed(sourceKeys(entry, ["status"])); continue; }
      sourceNeed(sourceKeys(entry, ["status", "role", "raw_bytes", "raw_sha256", "source_text_sha256"])
        && entry.status === "admitted" && ["ordinary", "auxiliary_declaration", "ordinary_and_auxiliary"].includes(entry.role)
        && sourceNumber(entry.raw_bytes) && sourceDigest(entry.raw_sha256)
        && (entry.raw_bytes === 0) === (entry.raw_sha256 === EMPTY_RAW_SHA)
        && (entry.role === "auxiliary_declaration" ? entry.source_text_sha256 === null : sourceDigest(entry.source_text_sha256)));
      total += entry.raw_bytes + 1;
      sourceNeed(sourceNumber(total));
    }
  }
  return value;
}

function sourceReadPlan(frame, project, projectRoot, rootNames) {
  sourceNeed(own(frame.projects, project));
  const input = frame.projects[project];
  sourceNeed(input.project_root === projectRoot.replace(/\\/g, "/"));
  const seen = new Set(), rows = [];
  let payloadAllowance = 0;
  for (const absolute of rootNames) {
    const file = path.relative(projectRoot, absolute).replace(/\\/g, "/");
    sourceNeed(sourceFile(file) && !seen.has(file) && own(input.files, file) && input.files[file].status === "admitted");
    seen.add(file);
    const entry = input.files[file];
    payloadAllowance += entry.raw_bytes;
    sourceNeed(sourceNumber(payloadAllowance + rows.length + 1));
    rows.push({file, absolute, ...entry});
  }
  return {rows, payloadAllowance, ioAllowance: payloadAllowance + rows.length};
}


const OUTPUT_SCOPE = "checked_syntax_diagnostic_output";
const OUTPUT_PARAMETERS = {
  outputMaxMessageBytes:"max_message_utf8_bytes",
  outputMaxChainNodes:"max_message_chain_nodes",
  outputMaxArtifactBytes:"max_artifact_utf8_bytes",
  outputMaxJsonDepth:"max_json_depth",
  outputChunkBytes:"json_chunk_bytes",
};
function normalizeOutputBudget(args,runId,policy,hashPolicy,semantic) {
  const keys = [...Object.keys(OUTPUT_PARAMETERS),"outputPolicySha256"];
  if (!keys.some(key => own(args,key))) return null;
  const need = value => {if (!value) throw new Error("OUTPUT_REQUEST_INVALID");};
  need(!semantic && args.workloadEntry === "pipeline"
    && typeof runId === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(runId)
    && policy?.version === "v1" && policy.scope === OUTPUT_SCOPE
    && policy.activation === "explicit_internal_request_only"
    && policy.qualification === "native_artifact_only_not_process_memory"
    && keys.every(key => typeof args[key] === "string" && !!args[key])
    && args.outputPolicySha256 === hashPolicy(policy));
  const result={version:"v1",scope:OUTPUT_SCOPE,collector_run_id:runId,
    policy_sha256:args.outputPolicySha256};
  for (const [key,field] of Object.entries(OUTPUT_PARAMETERS)) {
    const value=positiveArgument(args,key,null); need(value !== null);
    result[field]=value;
  }
  return result;
}

module.exports = {normalizeOutputBudget,resolveCollectorWorkload, syntaxScopeObservation, normalizeSourceEnvelope, sourceReadPlan, SOURCE_SCOPE};
