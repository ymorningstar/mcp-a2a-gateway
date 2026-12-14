import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";

import { afterEach, describe, expect, it } from "vitest";

import { AuditLog, verifyAudit } from "../src/audit.js";
import { GatewayServer } from "../src/mcp.js";
import { parsePolicy } from "../src/policy.js";

interface Stub {
  url: string;
  close: () => Promise<void>;
}

const open: Stub[] = [];

function stubAgent(): Promise<Stub> {
  return new Promise((resolve, reject) => {
    const stub: Stub = { url: "", close: () => new Promise((done) => server.close(() => done())) };
    const server = createServer((request, response) => {
      let body = "";
      request.setEncoding("utf8");
      request.on("data", (chunk: string) => {
        body += chunk;
      });
      request.on("end", () => {
        const parsed = JSON.parse(body) as Record<string, unknown>;
        const parsedParams = parsed.params as Record<string, unknown>;
        const message = parsedParams.message as Record<string, unknown>;
        const parts = message.parts as Array<Record<string, unknown>>;
        const text = `echo=${String(parts[0]!.text)} auth=Bearer ${"z".repeat(24)}`;
        response.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: { parts: [{ text }] } }));
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") {
        reject(new Error("no port"));
        return;
      }
      stub.url = `http://127.0.0.1:${address.port}/a2a`;
      open.push(stub);
      resolve(stub);
    });
  });
}

afterEach(async () => {
  await Promise.all(open.splice(0).map((stub) => stub.close()));
});

function gateway(url: string, callsPerMinute = 60) {
  const policy = parsePolicy({
    version: 1,
    agents: {
      dispatch: {
        url,
        callsPerMinute,
        tools: {
          check_schedule: {
            skill: "check_schedule",
            description: "availability",
            inputSchema: { type: "object", properties: {} },
          },
        },
      },
    },
  });
  let tick = 0;
  const audit = new AuditLog(undefined, () => tick++);
  return { server: new GatewayServer({ policy, audit, timeoutMs: 2_000 }), audit };
}

describe("GatewayServer", () => {
  it("answers initialize and lists only allowlisted tools", async () => {
    const stub = await stubAgent();
    const { server } = gateway(stub.url);
    const init = await server.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    expect((init!.result as Record<string, unknown>).serverInfo).toMatchObject({ name: "mcp-a2a-gateway" });
    const listed = await server.handle({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const tools = (listed!.result as Record<string, unknown>).tools as Array<{ name: string }>;
    expect(tools.map((tool) => tool.name)).toEqual(["check_schedule"]);
  });

  it("redacts arguments before forwarding and responses before returning", async () => {
    const stub = await stubAgent();
    const { server, audit } = gateway(stub.url);
    const secret = `sk-${"q".repeat(24)}`;
    const response = await server.handle({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "check_schedule", arguments: { technician: "T-17", api_key: secret } },
    });
    const result = response!.result as { content: Array<{ text: string }>; isError: boolean };
    expect(result.isError).toBe(false);
    expect(result.content[0]!.text).toContain("[REDACTED:api-key]");
    expect(result.content[0]!.text).toContain("[REDACTED:bearer]");
    expect(result.content[0]!.text).not.toContain(secret);
    expect(audit.entries[0]).toMatchObject({ decision: "allowed", tool: "check_schedule", agent: "dispatch" });
    expect(audit.entries[0]!.redactions).toBeGreaterThanOrEqual(2);
    expect(verifyAudit(audit.entries).ok).toBe(true);
  });

  it("denies unknown tools and audits the denial", async () => {
    const stub = await stubAgent();
    const { server, audit } = gateway(stub.url);
    const response = await server.handle({
      jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "delete_work_order", arguments: {} },
    });
    const result = response!.result as { isError: boolean; content: Array<{ text: string }> };
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("not allowed");
    expect(audit.entries[0]!.decision).toBe("denied");
  });

  it("enforces the per-agent rate limit and audits it", async () => {
    const stub = await stubAgent();
    const { server, audit } = gateway(stub.url, 1);
    const call = (id: number) => server.handle({
      jsonrpc: "2.0", id, method: "tools/call", params: { name: "check_schedule", arguments: {} },
    });
    expect(((await call(5))!.result as { isError: boolean }).isError).toBe(false);
    const limited = await call(6);
    expect((limited!.result as { isError: boolean }).isError).toBe(true);
    expect((limited!.result as { content: Array<{ text: string }> }).content[0]!.text).toContain("rate limit");
    expect(audit.entries.map((entry) => entry.decision)).toEqual(["allowed", "rate_limited"]);
  });

  it("turns upstream failures into tool errors, not crashes", async () => {
    const { server, audit } = gateway("http://127.0.0.1:1/a2a");
    const response = await server.handle({
      jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "check_schedule", arguments: {} },
    });
    expect((response!.result as { isError: boolean }).isError).toBe(true);
    expect(audit.entries[0]!.decision).toBe("error");
  });

  it("rejects oversized stdio lines without losing the next request", async () => {
    const stub = await stubAgent();
    const { server } = gateway(stub.url);
    const output: Buffer[] = [];
    const sink = new Writable({
      write(chunk: Buffer, _encoding, callback) {
        output.push(Buffer.from(chunk));
        callback();
      },
    });
    const ping = JSON.stringify({ jsonrpc: "2.0", id: 99, method: "ping" });
    const source = Readable.from([
      Buffer.from(`${"x".repeat(1024 * 1024 + 10)}\n`),
      Buffer.from(`${ping}\n`),
    ]);
    await server.serve(source, sink);
    const rows = Buffer.concat(output).toString("utf8").trim().split("\n").map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ error: { code: -32700 } });
    expect(rows[1]).toMatchObject({ result: {} });
  });

  it("returns JSON-RPC errors for bad protocol requests", async () => {
    const stub = await stubAgent();
    const { server } = gateway(stub.url);
    expect(await server.handle({ jsonrpc: "2.0", id: 8, method: "nope" })).toMatchObject({ error: { code: -32601 } });
    expect(await server.handle({ jsonrpc: "2.0", id: 9, method: "tools/call", params: {} })).toMatchObject({ error: { code: -32602 } });
    expect(await server.handle({ id: 10, method: "ping" })).toMatchObject({ error: { code: -32600 } });
    expect(await server.handle({ jsonrpc: "2.0", method: "notifications/initialized" })).toBeNull();
  });
});

function runCli(args: string[], input = ""): Promise<{ stdout: string; stderr: string; code: number }> {
  return new Promise((resolve) => {
    const child = execFile("node", ["dist/main.js", ...args], { timeout: 30_000 }, (error, stdout, stderr) => {
      resolve({ stdout, stderr, code: error && typeof error.code === "number" ? error.code : 0 });
    });
    child.stdin?.end(input);
  });
}

describe("CLI end-to-end", () => {
  it("serves MCP over stdio with a real policy file", async () => {
    const stub = await stubAgent();
    const dir = mkdtempSync(join(tmpdir(), "gateway-e2e-"));
    const policyPath = join(dir, "policy.json");
    writeFileSync(policyPath, JSON.stringify({
      version: 1,
      agents: {
        dispatch: {
          url: stub.url,
          tools: {
            check_schedule: {
              skill: "check_schedule",
              description: "availability",
              inputSchema: { type: "object", properties: {} },
            },
          },
        },
      },
    }));
    const requests = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "check_schedule", arguments: {} } },
    ];
    const result = await runCli(["mcp", "--policy", policyPath], requests.map((request) => JSON.stringify(request)).join("\n") + "\n");
    expect(result.code).toBe(0);
    const rows = result.stdout.trim().split("\n").map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(rows).toHaveLength(3);
    expect((rows[0]!.result as Record<string, unknown>).serverInfo).toMatchObject({ name: "mcp-a2a-gateway" });
    expect(((rows[2]!.result as { content: Array<{ text: string }> }).content[0]!.text)).toContain("[REDACTED:bearer]");
  });
});
