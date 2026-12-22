"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { TextDecoder } = require("util");

const normalize = (value) => String(value).replace(/\\/g, "/");
const digest = (value) => crypto.createHash("sha256").update(value).digest("hex");

function readBounded(file, limit) {
  const descriptor = fs.openSync(file, "r");
  try {
    const bytes = Buffer.alloc(limit + 1);
    let used = 0;
    while (used < bytes.length) {
      const count = fs.readSync(descriptor, bytes, used, bytes.length - used, null);
      if (!count) break;
      used += count;
    }
    if (used > limit) throw new Error("config_owner_byte_budget");
    return bytes.subarray(0, used);
  } finally {
    fs.closeSync(descriptor);
  }
}

function loadConfigOwners(file, runId, policy) {
  const state = { projects: {}, error: null, reads: new Map(), bytes: 0 };
  if (!file) return state;
  try {
    const limit = policy?.atlas_auxiliary_inputs?.max_total_bytes;
    if (!Number.isSafeInteger(limit) || limit < 1) throw new Error("owner_manifest_budget");
    const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(readBounded(file, limit)));
    if (payload.version !== "v1" || !runId || payload.collector_run_id !== runId
        || !payload.projects || Array.isArray(payload.projects) || typeof payload.projects !== "object") {
      throw new Error("owner_manifest_identity");
    }
    state.projects = payload.projects;
  } catch {
    state.error = "owner_manifest_unavailable";
  }
  return state;
}

function prepareConfigOwner(state, project, projectRoot, workspaceRoot, filename, policy, runId, contextHash) {
  if (state.error) throw new Error(state.error);
  if (!Object.prototype.hasOwnProperty.call(state.projects, project)) return null;
  const input = state.projects[project];
  const limits = policy?.atlas_auxiliary_inputs;
  const selection = policy?.configuration_owner_candidate;
  const canonical = (value) => normalize(path.resolve(value));
  const inside = (root, candidate) => {
    const relative = path.relative(root, candidate);
    return relative === "" || (relative !== ".." && !relative.startsWith(".." + path.sep) && !path.isAbsolute(relative));
  };
  if (!input || input.version !== "v1" || input.status !== "candidate" || input.project !== project
      || selection?.version !== "v1" || selection?.scope !== "candidate_metadata_only"
      || selection?.membership_authority !== false
      || JSON.stringify(selection?.lookup_order) !== JSON.stringify(["source_project_root", "workspace_root"])
      || input.input_policy_identity !== contextHash({ selection, filename, capture: limits })
      || !/^[0-9a-f]{64}$/.test(input.input_identity || "")) {
    throw new Error("config_owner_context_unavailable");
  }
  for (const [name, expected] of [["project_root", projectRoot], ["workspace_root", workspaceRoot]]) {
    if (typeof input[name] !== "string" || !path.isAbsolute(input[name])
        || canonical(input[name]) !== canonical(expected)
        || canonical(fs.realpathSync.native(expected)) !== canonical(expected)) {
      throw new Error("config_owner_root_mismatch");
    }
  }
  const relative = input.config_file;
  if (typeof relative !== "string" || relative.includes("\\") || relative.includes(":")
      || relative.split("/").some((part) => !part || part === "." || part === "..")
      || path.isAbsolute(relative)) throw new Error("config_owner_path_invalid");
  const config = path.resolve(workspaceRoot, relative);
  const local = path.join(projectRoot, filename);
  if (!inside(workspaceRoot, config) || ![canonical(local), canonical(path.join(workspaceRoot, filename))].includes(canonical(config))
      || canonical(input.config_owner_root) !== canonical(path.dirname(config))
      || canonical(fs.realpathSync.native(config)) !== canonical(config)) {
    throw new Error("config_owner_path_invalid");
  }
  if (canonical(config) !== canonical(local)) {
    try {
      fs.lstatSync(local);
      throw new Error("config_owner_local_appeared");
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  }
  if (!Number.isSafeInteger(limits?.max_file_bytes) || limits.max_file_bytes < 1
      || !Number.isSafeInteger(limits?.max_total_bytes) || limits.max_total_bytes < 1
      || !Number.isSafeInteger(input.size_bytes) || input.size_bytes < 0
      || input.size_bytes > limits.max_file_bytes) throw new Error("config_owner_budget");
  const key = canonical(config);
  if (!state.reads.has(key)) {
    const remaining = limits.max_total_bytes - state.bytes;
    if (remaining < 1) throw new Error("config_owner_byte_budget");
    const raw = readBounded(config, Math.min(remaining, limits.max_file_bytes));
    const text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    state.bytes += raw.length;
    state.reads.set(key, { text, size: raw.length, raw: digest(raw), host: digest(text) });
  }
  const read = state.reads.get(key);
  if (input.raw_sha256 !== read.raw || input.host_text_sha256 !== read.host || input.size_bytes !== read.size) {
    throw new Error("config_owner_content_mismatch");
  }
  return {
    file: config, base: path.dirname(config), text: read.text,
    proof: { ...input, status: "matched", collector_run_id: runId },
  };
}

module.exports = { loadConfigOwners, prepareConfigOwner };
