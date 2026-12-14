/** Provider-shaped secret redaction for outbound arguments and inbound text. */

interface Pattern {
  kind: string;
  re: RegExp;
}

const PATTERNS: Pattern[] = [
  {
    kind: "private-key",
    re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  { kind: "bearer", re: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi },
  { kind: "api-key", re: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
  { kind: "aws-access-key", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: "github-token", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
  { kind: "slack-token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: "password", re: /\b(password|passwd|pwd)\s*[=:]\s*[^\s"',;]{6,}/gi },
];

export interface RedactionResult {
  text: string;
  redactions: number;
  kinds: string[];
}

export function redactText(input: string): RedactionResult {
  let text = input;
  let redactions = 0;
  const kinds = new Set<string>();
  for (const { kind, re } of PATTERNS) {
    const before = text;
    text = text.replace(re, `[REDACTED:${kind}]`);
    if (text !== before) {
      const matches = before.match(re) ?? [];
      redactions += matches.length;
      kinds.add(kind);
    }
  }
  return { text, redactions, kinds: [...kinds].sort() };
}

export interface ValueRedaction {
  value: unknown;
  redactions: number;
  kinds: string[];
}

/** Walk JSON-shaped arguments, redacting every string leaf. */
export function redactValue(value: unknown): ValueRedaction {
  const kinds = new Set<string>();
  let redactions = 0;
  const walk = (node: unknown): unknown => {
    if (typeof node === "string") {
      const result = redactText(node);
      redactions += result.redactions;
      for (const kind of result.kinds) kinds.add(kind);
      return result.text;
    }
    if (Array.isArray(node)) return node.map(walk);
    if (node !== null && typeof node === "object") {
      const out: Record<string, unknown> = {};
      for (const [key, item] of Object.entries(node as Record<string, unknown>)) {
        out[key] = walk(item);
      }
      return out;
    }
    return node;
  };
  return { value: walk(value), redactions, kinds: [...kinds].sort() };
}
