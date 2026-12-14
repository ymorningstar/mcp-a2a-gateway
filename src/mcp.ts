/** MCP stdio server that routes allowlisted tools through the policy gate. */

import { A2AError, sendMessage } from "./a2a.js";
import { AuditLog } from "./audit.js";
import { exposedTools, resolveTool, type GatewayPolicy } from "./policy.js";
import { RateLimiter } from "./ratelimit.js";
import { redactText, redactValue } from "./redact.js";

export const PROTOCOL_VERSION = "2025-06-18";
export const MAX_LINE_BYTES = 1024 * 1024;

interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: unknown;
  method?: unknown;
  params?: unknown;
}

interface ToolCallResult {
  content: Array<{ type: "text"; text: string }>;
  isError: boolean;
}

function rpcError(id: unknown, code: number, message: string): Record<string, unknown> {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

export interface GatewayOptions {
  policy: GatewayPolicy;
  audit?: AuditLog;
  fetchImpl?: typeof fetch;
  env?: Record<string, string | undefined>;
  clock?: () => number;
  timeoutMs?: number;
}

export class GatewayServer {
  private readonly audit: AuditLog;
  private readonly limiter: RateLimiter;
  private readonly fetchImpl?: typeof fetch;
  private readonly env: Record<string, string | undefined>;
  private readonly timeoutMs?: number;

  constructor(private readonly options: GatewayOptions) {
    this.audit = options.audit ?? new AuditLog();
    this.limiter = new RateLimiter(
      Object.fromEntries(
        Object.entries(options.policy.agents).map(([name, agent]) => [name, agent.callsPerMinute]),
      ),
      options.clock ?? Date.now,
    );
    if (options.fetchImpl) this.fetchImpl = options.fetchImpl;
    this.env = options.env ?? process.env;
    if (options.timeoutMs !== undefined) this.timeoutMs = options.timeoutMs;
  }

  private auditDecision(
    tool: string,
    agent: string,
    decision: "allowed" | "denied" | "rate_limited" | "error",
    request: string,
    response: string,
    redactions: number,
    error: string | null = null,
  ): void {
    this.audit.append({ tool, agent, decision, request, response, redactions, error });
  }

  private async callTool(name: string, argumentsValue: unknown): Promise<ToolCallResult> {
    const resolved = resolveTool(this.options.policy, name);
    if (!resolved) {
      this.auditDecision(name, "none", "denied", "", "", 0, "tool is not in the policy allowlist");
      return { content: [{ type: "text", text: `tool ${name} is not allowed by policy` }], isError: true };
    }
    const { agentName, agent, tool } = resolved;
    if (!this.limiter.allow(agentName)) {
      this.auditDecision(name, agentName, "rate_limited", "", "", 0, "per-agent rate limit exceeded");
      return { content: [{ type: "text", text: `rate limit exceeded for agent ${agentName}` }], isError: true };
    }
    const redactedArgs = redactValue(argumentsValue ?? {});
    const requestText = JSON.stringify({ skill: tool.skill, arguments: redactedArgs.value });
    const token = agent.tokenEnv ? this.env[agent.tokenEnv] : undefined;
    let remoteText: string;
    try {
      const sendOptions: Parameters<typeof sendMessage>[0] = { url: agent.url };
      if (token) sendOptions.token = token;
      if (this.fetchImpl) sendOptions.fetchImpl = this.fetchImpl;
      if (this.timeoutMs !== undefined) sendOptions.timeoutMs = this.timeoutMs;
      remoteText = await sendMessage(sendOptions, requestText);
    } catch (error) {
      const a2aError = error instanceof A2AError ? error : new A2AError("transport", String(error));
      this.auditDecision(name, agentName, "error", requestText, "", redactedArgs.redactions, a2aError.message);
      return { content: [{ type: "text", text: `agent ${agentName} failed: ${a2aError.message}` }], isError: true };
    }
    const redactedResponse = redactText(remoteText);
    this.auditDecision(
      name,
      agentName,
      "allowed",
      requestText,
      redactedResponse.text,
      redactedArgs.redactions + redactedResponse.redactions,
    );
    return { content: [{ type: "text", text: redactedResponse.text }], isError: false };
  }

  async handle(request: JsonRpcRequest): Promise<Record<string, unknown> | null> {
    if (typeof request !== "object" || request === null || request.jsonrpc !== "2.0") {
      return rpcError(null, -32600, "invalid JSON-RPC 2.0 request");
    }
    const id = request.id;
    const notification = !("id" in request);
    const method = request.method;
    if (typeof method !== "string") return rpcError(id, -32600, "method must be a string");

    let result: Record<string, unknown>;
    if (method === "initialize") {
      const params = (request.params ?? {}) as Record<string, unknown>;
      const protocol = typeof params.protocolVersion === "string" && params.protocolVersion !== ""
        ? params.protocolVersion
        : PROTOCOL_VERSION;
      result = {
        protocolVersion: protocol,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "mcp-a2a-gateway", version: "0.1.0" },
        instructions: "Only tools present in the policy file are exposed. Arguments and responses are redacted.",
      };
    } else if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return null;
    } else if (method === "ping") {
      result = {};
    } else if (method === "tools/list") {
      result = {
        tools: exposedTools(this.options.policy).map((tool) => ({
          name: tool.name,
          description: `${tool.description} (agent: ${tool.agent})`,
          inputSchema: tool.inputSchema,
        })),
      };
    } else if (method === "tools/call") {
      const params = request.params;
      if (typeof params !== "object" || params === null) {
        return rpcError(id, -32602, "tools/call requires params");
      }
      const record = params as Record<string, unknown>;
      if (typeof record.name !== "string") return rpcError(id, -32602, "tools/call requires a tool name");
      if (record.arguments !== undefined && (typeof record.arguments !== "object" || record.arguments === null)) {
        return rpcError(id, -32602, "tool arguments must be an object");
      }
      const callResult = await this.callTool(record.name, record.arguments ?? {});
      result = callResult as unknown as Record<string, unknown>;
    } else {
      return rpcError(id, -32601, `unknown method ${JSON.stringify(method)}`);
    }
    if (notification) return null;
    return { jsonrpc: "2.0", id, result };
  }

  private async handleLine(line: string, stdout: NodeJS.WritableStream): Promise<void> {
    if (line.trim() === "") return;
    let response: Record<string, unknown> | null;
    let request: JsonRpcRequest;
    try {
      request = JSON.parse(line) as JsonRpcRequest;
    } catch (error) {
      response = rpcError(null, -32700, `parse error: ${(error as Error).message}`);
      stdout.write(`${JSON.stringify(response)}\n`);
      return;
    }
    try {
      response = await this.handle(request);
    } catch (error) {
      response = rpcError(request.id ?? null, -32603, `internal error: ${(error as Error).name}`);
    }
    if (response) stdout.write(`${JSON.stringify(response)}\n`);
  }

  async serve(stdin: NodeJS.ReadableStream, stdout: NodeJS.WritableStream): Promise<void> {
    let buffer = "";
    let dropping = false;
    for await (const chunk of stdin) {
      buffer += chunk.toString();
      for (;;) {
        const newline = buffer.indexOf("\n");
        if (newline === -1) break;
        const rawLine = buffer.slice(0, newline).replace(/\r$/, "");
        buffer = buffer.slice(newline + 1);
        if (dropping) {
          dropping = false;
          continue;
        }
        if (Buffer.byteLength(rawLine, "utf8") > MAX_LINE_BYTES) {
          stdout.write(`${JSON.stringify(rpcError(null, -32700, `request exceeds ${MAX_LINE_BYTES} bytes`))}\n`);
          continue;
        }
        await this.handleLine(rawLine, stdout);
      }
      if (!dropping && Buffer.byteLength(buffer, "utf8") > MAX_LINE_BYTES) {
        dropping = true;
        buffer = "";
        stdout.write(`${JSON.stringify(rpcError(null, -32700, `request exceeds ${MAX_LINE_BYTES} bytes`))}\n`);
      } else if (dropping) {
        buffer = "";
      }
    }
    if (!dropping) await this.handleLine(buffer.replace(/\r$/, ""), stdout);
  }
}
