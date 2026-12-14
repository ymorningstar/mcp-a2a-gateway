import { describe, expect, it } from "vitest";

import { redactText, redactValue } from "../src/redact.js";

const key = (prefix: string) => `${prefix}${"a".repeat(24)}`;

describe("redactText", () => {
  it("redacts bearer tokens and api keys", () => {
    const text = `auth Bearer ${"b".repeat(20)} key ${key("sk-")}`;
    const result = redactText(text);
    expect(result.text).toContain("[REDACTED:bearer]");
    expect(result.text).toContain("[REDACTED:api-key]");
    expect(result.redactions).toBe(2);
    expect(result.kinds).toEqual(["api-key", "bearer"]);
  });

  it("redacts password pairs and private key blocks", () => {
    const begin = "-----BEGIN RSA " + "PRIVATE KEY-----";
    const end = "-----END RSA " + "PRIVATE KEY-----";
    const pem = [begin, "m".repeat(40), end].join("\n");
    const result = redactText(`password=hunter2hunter2\n${pem}`);
    expect(result.text).toContain("[REDACTED:password]");
    expect(result.text).toContain("[REDACTED:private-key]");
    expect(result.text).not.toContain("hunter2");
  });

  it("redacts aws, github, and slack shaped tokens", () => {
    const text = [
      `AKIA${"A".repeat(16)}`,
      `ghp_${"c".repeat(24)}`,
      `xoxb-${"d".repeat(12)}`,
    ].join(" ");
    const result = redactText(text);
    expect(result.redactions).toBe(3);
    expect(result.text).not.toMatch(/AKIA|ghp_|xoxb-/);
  });

  it("leaves ordinary text untouched", () => {
    const result = redactText("Technician T-17 is free 08:00-12:00.");
    expect(result.redactions).toBe(0);
    expect(result.text).toBe("Technician T-17 is free 08:00-12:00.");
  });
});

describe("redactValue", () => {
  it("walks nested objects and arrays and counts every leaf", () => {
    const secret = key("sk-");
    const result = redactValue({
      arguments: { api_key: secret, nested: ["Bearer " + "e".repeat(20), 42, true] },
      empty: null,
    });
    expect(result.redactions).toBe(2);
    expect(JSON.stringify(result.value)).not.toContain(secret);
    expect(result.kinds).toEqual(["api-key", "bearer"]);
  });
});
