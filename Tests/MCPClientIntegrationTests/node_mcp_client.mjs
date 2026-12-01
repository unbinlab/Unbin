#!/usr/bin/env node
/**
 * Independent Node.js MCP stdio client (Client B for F02).
 * Spawns the compiled Unbin binary in `mcp` mode, negotiates protocol 2025-03-26,
 * discovers tools, reproduces a full static investigation, and verifies structured errors.
 */
import { spawn } from "node:child_process";
import readline from "node:readline";
import assert from "node:assert/strict";

const [binaryPath, ghidraJsonPath, factsJsonPath] = process.argv.slice(2);
if (!binaryPath || !ghidraJsonPath || !factsJsonPath) {
  console.error("Usage: node node_mcp_client.mjs <RevoReverse_bin> <ghidra.json> <facts.json>");
  process.exit(2);
}

const proc = spawn(
  binaryPath,
  ["mcp", "--target-id", "node_target", "--ghidra-json", ghidraJsonPath, "--facts-json", factsJsonPath],
  { stdio: ["pipe", "pipe", "pipe"] }
);

let stderrText = "";
proc.stderr.on("data", (chunk) => {
  stderrText += chunk.toString("utf8");
});

const rl = readline.createInterface({ input: proc.stdout });
const pending = new Map();

rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.id !== undefined && pending.has(msg.id)) {
    const resolve = pending.get(msg.id);
    pending.delete(msg.id);
    resolve(msg);
  }
});

let nextId = 1;
function request(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timeout waiting for ${method}`)), 10000);
    pending.set(id, (msg) => {
      clearTimeout(timer);
      resolve(msg);
    });
    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
}

function notify(method, params = {}) {
  proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
}

function parseToolPayload(resp) {
  assert.ok(resp.result, `Expected result in response: ${JSON.stringify(resp)}`);
  const isError = resp.result.isError;
  const text = resp.result.content[0].text;
  return { isError, payload: JSON.parse(text) };
}

try {
  // 1. Initialize
  const initResp = await request("initialize", {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: "independent-node-mcp-client", version: "1.0.0" },
  });
  assert.equal(initResp.result.protocolVersion, "2025-03-26");
  assert.equal(initResp.result.serverInfo.name, "unbin-readonly-mcp");
  notify("notifications/initialized");

  // 2. Discover tools
  const listResp = await request("tools/list");
  assert.ok(listResp.result.tools.length >= 9);

  // 3. Overview
  const ov = parseToolPayload(
    await request("tools/call", { name: "unbin_get_target_overview", arguments: { target_id: "node_target" } })
  );
  assert.equal(ov.isError, false);
  assert.equal(ov.payload.functionCount, 3);

  // 4. Paginated function search
  const fns = parseToolPayload(
    await request("tools/call", {
      name: "unbin_search_functions",
      arguments: { target_id: "node_target", offset: 0, limit: 2 },
    })
  );
  assert.equal(fns.isError, false);
  assert.equal(fns.payload.total, 3);
  assert.equal(fns.payload.hasMore, true);
  assert.equal(fns.payload.items.length, 2);

  // 5. Function detail
  const detail = parseToolPayload(
    await request("tools/call", {
      name: "unbin_get_function_detail",
      arguments: { target_id: "node_target", entry_address: "0x100003f60" },
    })
  );
  assert.equal(detail.isError, false);
  assert.equal(detail.payload.name, "_verify_token");

  // 6. Mach-O evidence correlation
  const macho = parseToolPayload(
    await request("tools/call", {
      name: "unbin_correlate_macho_evidence",
      arguments: { target_id: "node_target" },
    })
  );
  assert.equal(macho.isError, false);
  assert.equal(macho.payload.links.length, 1);

  // 7. Target isolation violation check
  const iso = parseToolPayload(
    await request("tools/call", {
      name: "unbin_get_target_overview",
      arguments: { target_id: "../escape" },
    })
  );
  assert.equal(iso.isError, true);
  assert.equal(iso.payload.error_code, "TARGET_ISOLATION_VIOLATION");

  console.log(JSON.stringify({ client: "node", status: "PASS", tools_discovered: listResp.result.tools.length }));
} finally {
  proc.stdin.end();
  proc.kill();
}
