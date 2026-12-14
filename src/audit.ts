/** Hash-chained JSONL audit of every policy decision and routed call. */

import { createHash } from "node:crypto";
import { appendFileSync, readFileSync } from "node:fs";

export const AUDIT_FORMAT = "mcp-a2a-audit/1";
export const GENESIS = "0".repeat(64);
export const MAX_ENTRIES = 200_000;
export const MAX_LINE_BYTES = 1024 * 1024;
const HEX64 = /^[0-9a-f]{64}$/;

export type Decision = "allowed" | "denied" | "rate_limited" | "error";

export interface AuditEntry {
  format: typeof AUDIT_FORMAT;
  seq: number;
  timestamp: number;
  tool: string;
  agent: string;
  decision: Decision;
  requestHash: string;
  responseHash: string;
  redactions: number;
  error: string | null;
  prevHash: string;
  hash: string;
}

export interface AuditInput {
  tool: string;
  agent: string;
  decision: Decision;
  request: string;
  response: string;
  redactions: number;
  error?: string | null;
}

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`)
    .join(",")}}`;
}

function bodyOf(entry: Omit<AuditEntry, "hash">): Record<string, unknown> {
  return {
    format: entry.format,
    seq: entry.seq,
    timestamp: entry.timestamp,
    tool: entry.tool,
    agent: entry.agent,
    decision: entry.decision,
    requestHash: entry.requestHash,
    responseHash: entry.responseHash,
    redactions: entry.redactions,
    error: entry.error,
    prevHash: entry.prevHash,
  };
}

export function hashEntry(entry: Omit<AuditEntry, "hash">): string {
  return sha256(stableStringify(bodyOf(entry)));
}

export class AuditLog {
  readonly entries: AuditEntry[] = [];

  constructor(
    private readonly sink?: string,
    private readonly clock: () => number = Date.now,
  ) {}

  get headHash(): string {
    const last = this.entries[this.entries.length - 1];
    return last ? last.hash : GENESIS;
  }

  append(input: AuditInput): AuditEntry {
    if (this.entries.length >= MAX_ENTRIES) {
      throw new Error(`audit is full (${MAX_ENTRIES} entries)`);
    }
    const partial: Omit<AuditEntry, "hash"> = {
      format: AUDIT_FORMAT,
      seq: this.entries.length,
      timestamp: this.clock(),
      tool: input.tool,
      agent: input.agent,
      decision: input.decision,
      requestHash: sha256(input.request),
      responseHash: sha256(input.response),
      redactions: input.redactions,
      error: input.error ?? null,
      prevHash: this.headHash,
    };
    const entry: AuditEntry = { ...partial, hash: hashEntry(partial) };
    if (this.sink) appendFileSync(this.sink, `${JSON.stringify(entry)}\n`, "utf8");
    this.entries.push(entry);
    return entry;
  }
}

export interface VerifyReport {
  ok: boolean;
  checked: number;
  headHash: string;
  failure?: { seq: number; reason: string };
}

export function verifyAudit(entries: AuditEntry[]): VerifyReport {
  let previous = GENESIS;
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index]!;
    if (entry.seq !== index) {
      return { ok: false, checked: index, headHash: previous, failure: { seq: index, reason: `expected seq ${index}, found ${entry.seq}` } };
    }
    if (entry.format !== AUDIT_FORMAT) {
      return { ok: false, checked: index, headHash: previous, failure: { seq: index, reason: "unsupported audit format" } };
    }
    if (entry.prevHash !== previous) {
      return { ok: false, checked: index, headHash: previous, failure: { seq: index, reason: "prevHash does not match the previous entry" } };
    }
    if (!HEX64.test(entry.hash) || !HEX64.test(entry.requestHash) || !HEX64.test(entry.responseHash)) {
      return { ok: false, checked: index, headHash: previous, failure: { seq: index, reason: "hashes must be 64 lowercase hex characters" } };
    }
    const { hash, ...partial } = entry;
    if (hash !== hashEntry(partial)) {
      return { ok: false, checked: index, headHash: previous, failure: { seq: index, reason: "hash mismatch - entry was modified" } };
    }
    previous = entry.hash;
  }
  return { ok: true, checked: entries.length, headHash: previous };
}

export function loadAudit(path: string): AuditEntry[] {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new Error(`cannot read audit: ${(error as Error).message}`);
  }
  if (text.trim() === "") throw new Error("audit file is empty");
  const entries: AuditEntry[] = [];
  const lines = text.split("\n");
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index]!;
    if (index === lines.length - 1 && raw === "") break;
    if (raw.trim() === "") throw new Error(`blank line at ${index + 1}`);
    if (Buffer.byteLength(raw, "utf8") > MAX_LINE_BYTES) {
      throw new Error(`line ${index + 1} exceeds ${MAX_LINE_BYTES} bytes`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new Error(`invalid JSON on line ${index + 1}: ${(error as Error).message}`);
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error(`line ${index + 1} must be an object`);
    }
    entries.push(parsed as AuditEntry);
    if (entries.length > MAX_ENTRIES) throw new Error(`audit exceeds ${MAX_ENTRIES} entries`);
  }
  return entries;
}
