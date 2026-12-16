#!/usr/bin/env node
/** Measured timings for mcp-a2a-gateway. Run: node scripts/benchmark.mjs [--quick] */

import { createServer } from "node:http";
import { platform, version } from "node:process";

import { AuditLog, verifyAudit } from "../dist/audit.js";
import { GatewayServer } from "../dist/mcp.js";
import { parsePolicy } from "../dist/policy.js";
import { redactText } from "../dist/redact.js";

const quick = process.argv.includes("--quick");

function timed(fn, repeats = 3) {
  const samples = [];
  for (let run = 0; run < repeats; run += 1) {
    const start = performance.now();
    fn();
    samples.push(performance.now() - start);
  }
  samples.sort((a, b) => a - b);
  return samples[Math.floor(samples.length / 2)] / 1000;
}

function rate(count, seconds) {
  return `${Math.round(count / seconds).toLocaleString("en-US")}/s`;
}

function startStub() {
  return new Promise((resolve) => {
    const server = createServer((request, response) => {
      let body = "";
      request.setEncoding("utf8");
      request.on("data", (chunk) => {
        body += chunk;
      });
      request.on("end", () => {
        const parsed = JSON.parse(body);
        response.end(JSON.stringify({
          jsonrpc: "2.0",
          id: parsed.id,
          result: { parts: [{ text: "Technician T-17 is free 08:00-12:00." }] },
        }));
      });
    });
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port });
    });
  });
}

const POLICY = {
  version: 1,
  agents: {
    dispatch: {
      url: "http://127.0.0.1:1/a2a",
      callsPerMinute: 600,
      tools: {
        check_schedule: {
          skill: "check_schedule",
          description: "availability",
          inputSchema: { type: "object", properties: {} },
        },
      },
    },
  },
};

async function main() {
  console.log(`mcp-a2a-gateway 0.2.0 | Node ${version} | ${platform} ${process.arch}`);
  console.log(`mode: ${quick ? "quick" : "full"}\n`);

  const redactRuns = quick ? 2_000 : 20_000;
  const text = `auth Bearer ${"b".repeat(20)} key sk-${"a".repeat(24)} password=hunter2hunter2`;
  const redactSeconds = timed(() => {
    for (let index = 0; index < redactRuns; index += 1) redactText(text);
  });
  console.log(`redactText                   ${redactRuns.toLocaleString("en-US")} calls        ${(redactSeconds * 1000).toFixed(1).padStart(8)} ms   ${rate(redactRuns, redactSeconds)}`);

  const policyRuns = quick ? 500 : 5_000;
  const policySeconds = timed(() => {
    for (let index = 0; index < policyRuns; index += 1) parsePolicy(POLICY);
  });
  console.log(`parsePolicy                  ${policyRuns.toLocaleString("en-US")} parses       ${(policySeconds * 1000).toFixed(1).padStart(8)} ms   ${rate(policyRuns, policySeconds)}`);

  const auditRuns = quick ? 2_000 : 20_000;
  let tick = 0;
  const log = new AuditLog(undefined, () => tick++);
  const auditSeconds = timed(() => {
    for (let index = 0; index < auditRuns; index += 1) {
      log.append({ tool: "check_schedule", agent: "dispatch", decision: "allowed", request: `req-${index}`, response: "ok", redactions: 0 });
    }
  });
  console.log(`audit append (sha256 chain)  ${auditRuns.toLocaleString("en-US")} entries      ${(auditSeconds * 1000).toFixed(1).padStart(8)} ms   ${rate(auditRuns, auditSeconds)}`);

  const verifySeconds = timed(() => verifyAudit(log.entries));
  console.log(`audit verify                 ${auditRuns.toLocaleString("en-US")} entries      ${(verifySeconds * 1000).toFixed(1).padStart(8)} ms   ${rate(auditRuns, verifySeconds)}`);

  const { server, port } = await startStub();
  const policy = parsePolicy({
    ...POLICY,
    agents: { dispatch: { ...POLICY.agents.dispatch, url: `http://127.0.0.1:${port}/a2a` } },
  });
  let rateTick = 0;
  const gateway = new GatewayServer({
    policy,
    audit: new AuditLog(undefined, () => tick++),
    clock: () => (rateTick += 1000),
  });
  const calls = quick ? 100 : 1_000;
  const start = performance.now();
  for (let index = 0; index < calls; index += 1) {
    const response = await gateway.handle({
      jsonrpc: "2.0",
      id: index,
      method: "tools/call",
      params: { name: "check_schedule", arguments: { technician: "T-17" } },
    });
    if (response.result.isError) throw new Error("benchmark call failed");
  }
  const callSeconds = (performance.now() - start) / 1000;
  console.log(`tools/call over HTTP (local) ${calls.toLocaleString("en-US")} calls        ${(callSeconds * 1000).toFixed(1).padStart(8)} ms   ${rate(calls, callSeconds)}`);
  server.close();
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
