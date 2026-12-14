import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { AuditLog, GENESIS, hashEntry, loadAudit, verifyAudit } from "../src/audit.js";

function makeLog(): AuditLog {
  let tick = 0;
  return new AuditLog(undefined, () => tick++);
}

describe("AuditLog", () => {
  it("chains hashes and verifies clean entries", () => {
    const log = makeLog();
    const first = log.append({ tool: "a", agent: "dispatch", decision: "allowed", request: "r1", response: "s1", redactions: 0 });
    const second = log.append({ tool: "b", agent: "dispatch", decision: "denied", request: "r2", response: "s2", redactions: 1, error: "no" });
    expect(first.prevHash).toBe(GENESIS);
    expect(second.prevHash).toBe(first.hash);
    expect(first.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(verifyAudit(log.entries)).toEqual({ ok: true, checked: 2, headHash: second.hash });
  });

  it("detects payload tampering", () => {
    const log = makeLog();
    log.append({ tool: "a", agent: "dispatch", decision: "allowed", request: "r", response: "s", redactions: 0 });
    log.entries[0]!.tool = "tampered";
    const report = verifyAudit(log.entries);
    expect(report.ok).toBe(false);
    expect(report.failure?.reason).toContain("hash mismatch");
  });

  it("detects broken links and bad sequences", () => {
    const log = makeLog();
    log.append({ tool: "a", agent: "d", decision: "allowed", request: "", response: "", redactions: 0 });
    log.entries[0]!.prevHash = "f".repeat(64);
    expect(verifyAudit(log.entries).failure?.reason).toContain("prevHash");

    const log2 = makeLog();
    log2.append({ tool: "a", agent: "d", decision: "allowed", request: "", response: "", redactions: 0 });
    log2.entries[0]!.seq = 5;
    expect(verifyAudit(log2.entries).failure?.reason).toContain("expected seq");
  });

  it("recomputes the documented hash body", () => {
    const log = makeLog();
    const entry = log.append({ tool: "a", agent: "d", decision: "allowed", request: "req", response: "res", redactions: 0 });
    const { hash, ...partial } = entry;
    expect(hashEntry(partial)).toBe(hash);
  });

  it("writes and reloads a JSONL file", () => {
    const dir = mkdtempSync(join(tmpdir(), "gateway-audit-"));
    const path = join(dir, "audit.jsonl");
    const log = new AuditLog(path, () => 1);
    log.append({ tool: "a", agent: "d", decision: "allowed", request: "r", response: "s", redactions: 0 });
    log.append({ tool: "b", agent: "d", decision: "error", request: "r", response: "", redactions: 2, error: "boom" });
    expect(readFileSync(path, "utf8").trim().split("\n")).toHaveLength(2);
    const loaded = loadAudit(path);
    expect(verifyAudit(loaded).ok).toBe(true);
    expect(loaded[1]?.error).toBe("boom");
  });

  it("rejects empty files and non-object lines on load", () => {
    const dir = mkdtempSync(join(tmpdir(), "gateway-audit-"));
    const empty = join(dir, "empty.jsonl");
    writeFileSync(empty, "\n");
    expect(() => loadAudit(empty)).toThrow(/empty/);
    const bad = join(dir, "bad.jsonl");
    writeFileSync(bad, "[]\n");
    expect(() => loadAudit(bad)).toThrow(/must be an object/);
  });
});
