import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { AuditLog } from "../src/audit.js";

function runCli(args: string[]): Promise<{ stdout: string; stderr: string; code: number }> {
  return new Promise((resolve) => {
    execFile("node", ["dist/main.js", ...args], { timeout: 30_000 }, (error, stdout, stderr) => {
      resolve({ stdout, stderr, code: error && typeof error.code === "number" ? error.code : 0 });
    });
  });
}

describe("CLI", () => {
  it("validates the example policy", async () => {
    const result = await runCli(["validate", "--policy", "examples/policy.json"]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("policy ok: 2 agents, 3 tools");
    expect(result.stdout).toContain("check_parts -> inventory");
  });

  it("returns exit 2 for invalid policies with a message on stderr", async () => {
    const dir = mkdtempSync(join(tmpdir(), "gateway-cli-"));
    const path = join(dir, "bad.json");
    writeFileSync(path, JSON.stringify({ version: 1, agents: {} }));
    const result = await runCli(["validate", "--policy", path]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("non-empty object");
  });

  it("previews redaction", async () => {
    const secret = `sk-${"r".repeat(24)}`;
    const result = await runCli(["redact", `token ${secret} password=hunter2hunter2`, "--json"]);
    const payload = JSON.parse(result.stdout) as { redactions: number; text: string };
    expect(payload.redactions).toBe(2);
    expect(payload.text).not.toContain(secret);
    expect(payload.text).not.toContain("hunter2");
  });

  it("verifies an audit file and detects tampering", async () => {
    const dir = mkdtempSync(join(tmpdir(), "gateway-cli-"));
    const path = join(dir, "audit.jsonl");
    let tick = 0;
    const log = new AuditLog(path, () => tick++);
    log.append({ tool: "a", agent: "dispatch", decision: "allowed", request: "r", response: "s", redactions: 0 });
    log.append({ tool: "b", agent: "dispatch", decision: "denied", request: "r", response: "s", redactions: 1 });
    const ok = await runCli(["audit", "verify", path]);
    expect(ok.code).toBe(0);
    expect(ok.stdout).toContain("verified: true | 2 entries");

    const lines = readFileSync(path, "utf8").trim().split("\n");
    const tampered = JSON.parse(lines[1]!) as Record<string, unknown>;
    tampered.decision = "allowed";
    lines[1] = JSON.stringify(tampered);
    writeFileSync(path, lines.join("\n") + "\n");
    const bad = await runCli(["audit", "verify", path, "--json"]);
    expect(bad.code).toBe(1);
    expect((JSON.parse(bad.stdout) as { ok: boolean }).ok).toBe(false);
  });

  it("summarizes an audit file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "gateway-cli-"));
    const path = join(dir, "audit.jsonl");
    let tick = 0;
    const log = new AuditLog(path, () => tick++);
    log.append({ tool: "check_schedule", agent: "dispatch", decision: "allowed", request: "r", response: "s", redactions: 2 });
    log.append({ tool: "delete_work_order", agent: "none", decision: "denied", request: "", response: "", redactions: 0 });
    log.append({ tool: "check_parts", agent: "inventory", decision: "error", request: "r", response: "", redactions: 0, error: "timeout" });
    const result = await runCli(["audit", "report", path, "--json"]);
    expect(result.code).toBe(0);
    const summary = JSON.parse(result.stdout) as { decisions: Record<string, number>; redactions: number };
    expect(summary.decisions).toEqual({ allowed: 1, denied: 1, error: 1 });
    expect(summary.redactions).toBe(2);
  });

  it("runs the demo end to end and exits 0", async () => {
    const result = await runCli(["demo", "--json"]);
    expect(result.code).toBe(0);
    const payload = JSON.parse(result.stdout) as { audit: { ok: boolean }; call: { result: { content: Array<{ text: string }> } } };
    expect(payload.audit.ok).toBe(true);
    expect(payload.call.result.content[0]!.text).toContain("[REDACTED:api-key]");
  });

  it("prints usage and exits 2 for unknown commands", async () => {
    const result = await runCli(["wat"]);
    expect(result.code).toBe(2);
    expect(result.stdout).toContain("usage:");
  });
});
