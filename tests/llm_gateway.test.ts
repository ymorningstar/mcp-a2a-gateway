import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import {
  CATALOG,
  CircuitBreaker,
  GatewayError,
  KeyVault,
  LLMGateway,
  UsageLedger,
  offlineAnswer,
  parseChain,
  type Transport,
} from "../src/llm_gateway.js";

const MASTER = Buffer.from(Array.from({ length: 32 }, (_, index) => index));
const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "gateway-llm-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function makeGateway(transport: Transport, options: { retries?: number; threshold?: number; sleeps?: number[] } = {}) {
  const dir = tempDir();
  const vault = new KeyVault(path.join(dir, "vault.json"), MASTER);
  const ledger = new UsageLedger(path.join(dir, "usage.jsonl"));
  const sleeps = options.sleeps ?? [];
  const gateway = new LLMGateway({
    vault,
    ledger,
    transport,
    sleep: async (ms) => { sleeps.push(ms); },
    random: () => 0.5,
    retries: options.retries ?? 0,
    breakerThreshold: options.threshold ?? 1,
    breakerCooldownMs: 3_600_000,
  });
  return { gateway, vault, ledger };
}

describe("provider catalog", () => {
  it("has at least 64 providers and every kind", () => {
    expect(CATALOG.length).toBeGreaterThanOrEqual(64);
    expect(new Set(CATALOG.map((provider) => provider.id)).size).toBe(CATALOG.length);
    expect(new Set(CATALOG.map((provider) => provider.kind))).toEqual(new Set(["free", "cloud", "local", "custom"]));
    expect(CATALOG.some((provider) => provider.baseUrl.includes("{base_url}"))).toBe(true);
  });
});

describe("encrypted key vault", () => {
  it("round-trips keys without writing plaintext", () => {
    const dir = tempDir();
    const vaultPath = path.join(dir, "vault.json");
    const vault = new KeyVault(vaultPath, MASTER);
    vault.set("openai", "sk-test-secret-value");
    const raw = readFileSync(vaultPath, "utf8");
    expect(raw).not.toContain("sk-test-secret-value");
    expect(JSON.parse(raw).algorithm).toBe("AES-256-GCM");
    expect(vault.get("openai")).toBe("sk-test-secret-value");
    expect(vault.providers()).toEqual(["openai"]);

    const wrong = new KeyVault(vaultPath, Buffer.alloc(32, 7));
    expect(() => wrong.get("openai")).toThrow(GatewayError);
    expect(vault.remove("openai")).toBe(true);
    expect(vault.get("openai")).toBeUndefined();
  });

  it("rejects unknown providers", () => {
    const vault = new KeyVault(path.join(tempDir(), "vault.json"), MASTER);
    expect(() => vault.set("nope", "x")).toThrow(/unknown provider/);
  });
});

describe("model discovery", () => {
  it("uses live models when available", async () => {
    const { gateway } = makeGateway(async () => ({
      status: 200,
      body: { data: [{ id: "live-a" }, { id: "live-b" }] },
    }));
    const result = await gateway.discoverModels("openai");
    expect(result.source).toBe("live");
    expect(result.models).toEqual(["live-a", "live-b"]);
  });

  it("falls back to curated models when the call fails", async () => {
    const { gateway } = makeGateway(async () => ({ status: 503, body: { error: "down" } }));
    const result = await gateway.discoverModels("openai");
    expect(result.source).toBe("curated");
    expect(result.models).toEqual(CATALOG[0]!.models);
    expect(result.error).toContain("503");
  });
});

describe("fallback chains", () => {
  it("fails over from the first provider to the second", async () => {
    const calls: string[] = [];
    const transport: Transport = async (_method, url) => {
      calls.push(url);
      if (url.includes("api.openai.com")) return { status: 500, body: { error: "boom" } };
      return { status: 200, body: { content: [{ text: "answered by anthropic" }] } };
    };
    const { gateway, vault, ledger } = makeGateway(transport);
    vault.set("openai", "key-openai");
    vault.set("anthropic", "key-anthropic");
    const answer = await gateway.ask("hello", { chain: "openai:gpt-4.1-mini,anthropic:claude-sonnet-4-5" });

    expect(answer.provider).toBe("anthropic");
    expect(answer.text).toBe("answered by anthropic");
    expect(answer.mode).toBe("live");
    expect(calls[0]).toContain("api.openai.com");
    expect(answer.attempts[0]!.status).toBe("error");
    expect(answer.attempts[1]!.status).toBe("ok");
    const rows = ledger.tail(10);
    expect(rows.map((row) => row.status)).toEqual(["error", "ok"]);
    expect(JSON.stringify(rows)).not.toContain("key-openai");
  });

  it("retries 429 with jittered backoff, then succeeds", async () => {
    const responses = [
      { status: 429, body: { error: "slow down" } },
      { status: 429, body: { error: "slow down" } },
      { status: 200, body: { choices: [{ message: { content: "finally" } }] } },
    ];
    let index = 0;
    const sleeps: number[] = [];
    const { gateway, vault } = makeGateway(async () => responses[index++]!, { retries: 2, sleeps });
    vault.set("openai", "key");
    const answer = await gateway.ask("hello", { chain: "openai:gpt-4.1-mini" });

    expect(answer.text).toBe("finally");
    expect(sleeps).toHaveLength(2);
    for (const [position, delay] of sleeps.entries()) {
      const base = Math.pow(2, position) * 1000;
      expect(delay).toBeGreaterThanOrEqual(base * 0.5);
      expect(delay).toBeLessThanOrEqual(base * 1.5);
    }
  });

  it("opens the circuit and skips the failed provider", async () => {
    const calls: string[] = [];
    const transport: Transport = async (_method, url) => {
      calls.push(url);
      if (url.includes("api.openai.com")) return { status: 500, body: {} };
      return { status: 200, body: { content: [{ text: "second" }] } };
    };
    const { gateway, vault } = makeGateway(transport, { threshold: 1 });
    vault.set("openai", "k");
    vault.set("anthropic", "k");
    const chain = "openai:gpt-4.1-mini,anthropic:claude-sonnet-4-5";
    await gateway.ask("one", { chain });
    calls.length = 0;
    await gateway.ask("two", { chain });

    expect(calls.every((url) => !url.includes("api.openai.com"))).toBe(true);
    expect(gateway.breaker.state("openai")).toBe("open");
  });

  it("does not call the network when a key is missing", async () => {
    const { gateway, ledger } = makeGateway(async () => {
      throw new Error("transport must not be called");
    });
    await expect(gateway.ask("hello", { chain: "openai:gpt-4.1-mini" })).rejects.toThrow(GatewayError);
    expect(ledger.tail(5).map((row) => row.status)).toEqual(["no-key"]);
  });
});

describe("offline mode", () => {
  it("is explicit and deterministic without a transport call", async () => {
    const { gateway, ledger } = makeGateway(async () => {
      throw new Error("offline mode must not call the transport");
    });
    const answer = await gateway.ask("summarise", {
      offline: true,
      context: "line one\nline two\n\nline three",
    });
    expect(answer.mode).toBe("offline-deterministic");
    expect(answer.text).toContain("line one line two line three");
    expect(ledger.tail(1)[0]!.mode).toBe("offline-deterministic");
    expect(offlineAnswer("only a prompt")).toContain("[offline deterministic]");
  });

  it("falls back to offline when every provider fails and context exists", async () => {
    const { gateway, vault } = makeGateway(async () => ({ status: 502, body: {} }));
    vault.set("openai", "k");
    const answer = await gateway.ask("question", { chain: "openai:gpt-4.1-mini", context: "cached notes" });
    expect(answer.mode).toBe("offline-deterministic");
    expect(answer.provider).toBe("offline");
    expect(answer.attempts[0]!.status).toBe("error");
  });
});

describe("helpers", () => {
  it("parses chains with defaults and rejects unknown providers", () => {
    expect(parseChain("openai:custom-model,ollama")).toEqual([
      { provider: "openai", model: "custom-model" },
      { provider: "ollama", model: "llama3.2" },
    ]);
    expect(() => parseChain("not-a-provider:x")).toThrow(GatewayError);
  });

  it("breaker reopens after cooldown", () => {
    let now = 0;
    const breaker = new CircuitBreaker(1, 1000, () => now);
    breaker.failure("openai");
    expect(breaker.allow("openai")).toBe(false);
    now = 1001;
    expect(breaker.allow("openai")).toBe(true);
  });
});
