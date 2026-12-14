/** Minimal A2A client: one JSON-RPC message/send over HTTP, bounded and timed. */

export type A2AErrorKind = "transport" | "timeout" | "protocol" | "too-large";

export class A2AError extends Error {
  constructor(
    public readonly kind: A2AErrorKind,
    message: string,
  ) {
    super(message);
    this.name = "A2AError";
  }
}

export interface SendOptions {
  url: string;
  token?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
  fetchImpl?: typeof fetch;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 1024 * 1024;

function extractText(result: unknown): string | undefined {
  if (typeof result === "string") return result;
  if (typeof result !== "object" || result === null) return undefined;
  const candidates: unknown[] = [];
  const record = result as Record<string, unknown>;
  candidates.push(record.parts, record.artifact, record.message);
  const parts: string[] = [];
  for (const candidate of candidates) {
    let list: unknown = candidate;
    if (typeof candidate === "object" && candidate !== null && !Array.isArray(candidate)) {
      const nested = candidate as Record<string, unknown>;
      list = nested.parts ?? nested;
    }
    if (!Array.isArray(list)) continue;
    for (const part of list) {
      if (typeof part === "string") {
        parts.push(part);
      } else if (typeof part === "object" && part !== null) {
        const item = part as Record<string, unknown>;
        if (typeof item.text === "string") parts.push(item.text);
      }
    }
    if (parts.length > 0) break;
  }
  return parts.length > 0 ? parts.join("\n") : undefined;
}

async function readBounded(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new A2AError("too-large", `agent response exceeds ${maxBytes} bytes`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function sendMessage(options: SendOptions, text: string): Promise<string> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxResponseBytes ?? DEFAULT_MAX_BYTES;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (options.token) headers.authorization = `Bearer ${options.token}`;
  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: crypto.randomUUID(),
    method: "message/send",
    params: { message: { role: "user", parts: [{ kind: "text", text }] } },
  });
  let response: Response;
  try {
    response = await fetchImpl(options.url, {
      method: "POST",
      headers,
      body,
      signal: controller.signal,
    });
  } catch (error) {
    if (controller.signal.aborted) {
      throw new A2AError("timeout", `agent did not answer within ${timeoutMs} ms`);
    }
    throw new A2AError("transport", `agent request failed: ${(error as Error).message}`);
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) {
    throw new A2AError("transport", `agent returned HTTP ${response.status}`);
  }
  const lengthHeader = response.headers.get("content-length");
  if (lengthHeader && Number(lengthHeader) > maxBytes) {
    throw new A2AError("too-large", `agent response exceeds ${maxBytes} bytes`);
  }
  const raw = await readBounded(response, maxBytes);
  let payload: unknown;
  try {
    payload = JSON.parse(raw);
  } catch {
    throw new A2AError("protocol", "agent response is not JSON");
  }
  if (typeof payload !== "object" || payload === null) {
    throw new A2AError("protocol", "agent response must be a JSON object");
  }
  const record = payload as Record<string, unknown>;
  if (record.error !== undefined) {
    const error = record.error as Record<string, unknown>;
    const message = typeof error?.message === "string" ? error.message : "agent returned a JSON-RPC error";
    throw new A2AError("protocol", message);
  }
  const textOut = extractText(record.result);
  if (textOut === undefined) {
    throw new A2AError("protocol", "agent response has no text parts");
  }
  return textOut;
}
