#!/usr/bin/env node
/** CLI: mcp server, policy validation, redaction preview, audit verify, demo. */

import { mkdirSync } from "node:fs";
import { createServer } from "node:http";
import { dirname } from "node:path";

import { AuditLog, loadAudit, verifyAudit } from "./audit.js";
import { runLlmCli } from "./llm_gateway.js";
import { GatewayServer } from "./mcp.js";
import { PolicyError, exposedTools, loadPolicy, parsePolicy, type GatewayPolicy } from "./policy.js";
import { redactText } from "./redact.js";

interface Flags {
  values: Record<string, string>;
  json: boolean;
  positionals: string[];
}

function parseFlags(args: string[]): Flags {
  const values: Record<string, string> = {};
  const positionals: string[] = [];
  let json = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (arg === "--json") {
      json = true;
    } else if (arg.startsWith("--")) {
      const value = args[index + 1];
      if (value === undefined) throw new Error(`flag ${arg} needs a value`);
      values[arg.slice(2)] = value;
      index += 1;
    } else {
      positionals.push(arg);
    }
  }
  return { values, json, positionals };
}

function fail(message: string): never {
  process.stderr.write(`error: ${message}\n`);
  process.exit(2);
}

async function commandMcp(args: string[]): Promise<number> {
  const flags = parseFlags(args);
  const policyPath = flags.values.policy;
  if (!policyPath) fail("mcp requires --policy PATH");
  let policy: GatewayPolicy;
  try {
    policy = loadPolicy(policyPath);
  } catch (error) {
    return fail((error as Error).message);
  }
  let audit: AuditLog | undefined;
  const auditPath = flags.values.audit;
  if (auditPath) {
    mkdirSync(dirname(auditPath), { recursive: true });
    audit = new AuditLog(auditPath);
  }
  const server = new GatewayServer(audit ? { policy, audit } : { policy });
  await server.serve(process.stdin, process.stdout);
  return 0;
}

function commandValidate(args: string[]): number {
  const flags = parseFlags(args);
  const policyPath = flags.values.policy;
  if (!policyPath) fail("validate requires --policy PATH");
  try {
    const policy = loadPolicy(policyPath);
    const tools = exposedTools(policy);
    if (flags.json) {
      process.stdout.write(`${JSON.stringify({ ok: true, agents: Object.keys(policy.agents).length, tools: tools.map((tool) => tool.name) })}\n`);
    } else {
      process.stdout.write(`policy ok: ${Object.keys(policy.agents).length} agents, ${tools.length} tools\n`);
      for (const tool of tools) process.stdout.write(`  ${tool.name} -> ${tool.agent}\n`);
    }
    return 0;
  } catch (error) {
    const message = error instanceof PolicyError ? error.message : (error as Error).message;
    process.stderr.write(`error: ${message}\n`);
    return 2;
  }
}

function commandRedact(args: string[]): number {
  const flags = parseFlags(args);
  const text = flags.positionals.join(" ");
  if (text === "") fail("redact needs text");
  const result = redactText(text);
  if (flags.json) {
    process.stdout.write(`${JSON.stringify({ redactions: result.redactions, kinds: result.kinds, text: result.text })}\n`);
  } else {
    process.stdout.write(`redactions: ${result.redactions}${result.kinds.length ? ` (${result.kinds.join(", ")})` : ""}\n`);
    process.stdout.write(`${result.text}\n`);
  }
  return 0;
}

function commandAudit(args: string[]): number {
  const [subcommand, path] = args;
  if ((subcommand !== "verify" && subcommand !== "report") || !path) {
    fail("audit requires: audit verify|report FILE [--json]");
  }
  try {
    const entries = loadAudit(path);
    const report = verifyAudit(entries);
    if (subcommand === "verify") {
      if (args.includes("--json")) {
        process.stdout.write(`${JSON.stringify(report)}\n`);
      } else if (report.ok) {
        process.stdout.write(`verified: true | ${report.checked} entries | head ${report.headHash.slice(0, 16)}...\n`);
      } else {
        process.stdout.write(`verified: false | ${report.checked} entries | entry ${report.failure!.seq}: ${report.failure!.reason}\n`);
      }
      return report.ok ? 0 : 1;
    }
    const decisions: Record<string, number> = {};
    const tools: Record<string, number> = {};
    let redactions = 0;
    for (const entry of entries) {
      decisions[entry.decision] = (decisions[entry.decision] ?? 0) + 1;
      tools[entry.tool] = (tools[entry.tool] ?? 0) + 1;
      redactions += entry.redactions;
    }
    const summary = { verified: report.ok, entries: entries.length, headHash: report.headHash, decisions, tools, redactions };
    if (args.includes("--json")) {
      process.stdout.write(`${JSON.stringify(summary)}\n`);
    } else {
      process.stdout.write(`entries: ${entries.length} | verified ${report.ok} | head ${report.headHash.slice(0, 16)}...\n`);
      process.stdout.write(`decisions: ${Object.entries(decisions).sort().map(([key, count]) => `${key}=${count}`).join(", ") || "(none)"}\n`);
      process.stdout.write(`tools: ${Object.entries(tools).sort().map(([key, count]) => `${key}=${count}`).join(", ") || "(none)"}\n`);
      process.stdout.write(`redactions: ${redactions}\n`);
    }
    return report.ok ? 0 : 1;
  } catch (error) {
    return fail((error as Error).message);
  }
}

interface StubAgent {
  url: string;
  close: () => Promise<void>;
}

function startStubAgent(): Promise<StubAgent> {
  const sessionToken = ["session", "9f2c", "aa71", "5d4e"].join("-");
  return new Promise((resolve, reject) => {
    const server = createServer((request, response) => {
      let body = "";
      request.setEncoding("utf8");
      request.on("data", (chunk: string) => {
        body += chunk;
        if (body.length > 1024 * 1024) request.destroy();
      });
      request.on("end", () => {
        let parsed: Record<string, unknown>;
        try {
          parsed = JSON.parse(body) as Record<string, unknown>;
        } catch {
          response.writeHead(400).end("bad json");
          return;
        }
        const params = parsed.params as Record<string, unknown>;
        const message = params.message as Record<string, unknown>;
        const parts = message.parts as Array<Record<string, unknown>>;
        const args = JSON.parse(String(parts[0]!.text)) as Record<string, unknown>;
        const argumentsValue = args.arguments as Record<string, unknown>;
        const reply = `Technician ${String(argumentsValue.technician)} is free 08:00-12:00. echo=${JSON.stringify(args)} auth=Bearer ${sessionToken}`;
        response.writeHead(200, { "content-type": "application/json" });
        response.end(JSON.stringify({
          jsonrpc: "2.0",
          id: parsed.id,
          result: { parts: [{ kind: "text", text: reply }] },
        }));
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") {
        reject(new Error("stub agent did not bind a TCP port"));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${address.port}/a2a`,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

async function commandDemo(args: string[]): Promise<number> {
  const flags = parseFlags(args);
  const stub = await startStubAgent();
  const runtimeKey = ["sk", "demo", "0a9c3f5e7b1d2c4a"].join("-");
  const policy = parsePolicy({
    version: 1,
    agents: {
      dispatch: {
        url: stub.url,
        callsPerMinute: 60,
        tools: {
          check_schedule: {
            skill: "check_schedule",
            description: "Look up technician availability for a work order.",
            inputSchema: {
              type: "object",
              properties: {
                window: { type: "string" },
                technician: { type: "string" },
              },
              required: ["window", "technician"],
            },
          },
        },
      },
    },
  });
  let tick = 0;
  const auditPath = flags.values.audit;
  if (auditPath) mkdirSync(dirname(auditPath), { recursive: true });
  const audit = new AuditLog(auditPath, () => tick++);
  const server = new GatewayServer({ policy, audit });
  try {
    const init = await server.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    const listed = await server.handle({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const call = await server.handle({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "check_schedule",
        arguments: { window: "2026-03-05 morning", technician: "T-17", api_key: runtimeKey },
      },
    });
    const denied = await server.handle({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "delete_work_order", arguments: {} },
    });
    const verify = verifyAudit(audit.entries);
    if (flags.json) {
      process.stdout.write(`${JSON.stringify({ init, listed, call, denied, audit: verify })}\n`);
    } else {
      const initResult = init!.result as Record<string, unknown>;
      const listedResult = listed!.result as Record<string, unknown>;
      const callResult = call!.result as { content: Array<{ text: string }> };
      const deniedResult = denied!.result as { content: Array<{ text: string }> };
      process.stdout.write(`initialize: server ${String((initResult.serverInfo as Record<string, unknown>).name)} (${String(initResult.protocolVersion)})\n`);
      const tools = listedResult.tools as Array<{ name: string }>;
      process.stdout.write(`tools: ${tools.map((tool) => tool.name).join(", ")}\n`);
      process.stdout.write(`call check_schedule: ${callResult.content[0]!.text}\n`);
      process.stdout.write(`call delete_work_order: ${deniedResult.content[0]!.text}\n`);
      process.stdout.write(`audit: ${verify.checked} entries | verified ${verify.ok} | head ${verify.headHash.slice(0, 16)}...\n`);
    }
    return 0;
  } finally {
    await stub.close();
  }
}

async function main(): Promise<number> {
  const [command, ...rest] = process.argv.slice(2);
  switch (command) {
    case "mcp":
      return commandMcp(rest);
    case "validate":
      return commandValidate(rest);
    case "redact":
      return commandRedact(rest);
    case "audit":
      return commandAudit(rest);
    case "demo":
      return commandDemo(rest);
    case "llm":
      return runLlmCli(rest);
    case "--version":
      process.stdout.write("mcp-a2a-gateway 0.2.1\n");
      return 0;
    default:
      process.stdout.write(
        "usage: mcp-a2a-gateway {mcp --policy FILE [--audit FILE] | validate --policy FILE | redact TEXT | audit verify|report FILE | demo | llm providers|models|vault|ask|usage} [--json]\n",
      );
      return 2;
  }
}

main().then((code) => process.exit(code)).catch((error: unknown) => {
  process.stderr.write(`error: ${(error as Error).message}\n`);
  process.exit(1);
});
