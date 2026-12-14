/** Strict policy parsing: default deny comes from what is absent here. */

import { readFileSync } from "node:fs";

export class PolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyError";
  }
}

export interface ToolPolicy {
  skill: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface AgentPolicy {
  url: string;
  tokenEnv?: string;
  callsPerMinute: number;
  tools: Record<string, ToolPolicy>;
}

export interface GatewayPolicy {
  version: 1;
  agents: Record<string, AgentPolicy>;
  deny: string[];
}

const DENY_RE = /^[a-z][a-z0-9_-]{0,62}\*?$/;

export function isDenied(policy: GatewayPolicy, toolName: string): boolean {
  return policy.deny.some((pattern) =>
    pattern.endsWith("*") ? toolName.startsWith(pattern.slice(0, -1)) : toolName === pattern,
  );
}

const NAME_RE = /^[a-z][a-z0-9_-]{0,63}$/;
const ENV_RE = /^[A-Z][A-Z0-9_]{0,63}$/;

function fail(message: string): never {
  throw new PolicyError(message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertKeys(value: Record<string, unknown>, allowed: string[], where: string): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      fail(`${where}: unknown field ${JSON.stringify(key)}`);
    }
  }
}

function requireString(value: unknown, where: string, max: number): string {
  if (typeof value !== "string" || value.trim() === "") {
    fail(`${where} must be a non-empty string`);
  }
  if (value.length > max) fail(`${where} exceeds ${max} characters`);
  return value;
}

function parseAgent(name: string, raw: unknown): AgentPolicy {
  if (!NAME_RE.test(name)) fail(`agent name ${JSON.stringify(name)} is invalid`);
  if (!isRecord(raw)) fail(`agents.${name} must be an object`);
  assertKeys(raw, ["url", "tokenEnv", "callsPerMinute", "tools"], `agents.${name}`);
  const url = requireString(raw.url, `agents.${name}.url`, 2048);
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    fail(`agents.${name}.url is not a valid URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    fail(`agents.${name}.url must use http or https`);
  }
  if (raw.tokenEnv !== undefined) {
    const tokenEnv = requireString(raw.tokenEnv, `agents.${name}.tokenEnv`, 64);
    if (!ENV_RE.test(tokenEnv)) fail(`agents.${name}.tokenEnv must be an env var name`);
  }
  const rate = raw.callsPerMinute ?? 60;
  if (typeof rate !== "number" || !Number.isInteger(rate) || rate < 1 || rate > 600) {
    fail(`agents.${name}.callsPerMinute must be an integer between 1 and 600`);
  }
  if (!isRecord(raw.tools) || Object.keys(raw.tools).length === 0) {
    fail(`agents.${name}.tools must be a non-empty object`);
  }
  const tools: Record<string, ToolPolicy> = {};
  for (const [toolName, toolRaw] of Object.entries(raw.tools)) {
    if (!NAME_RE.test(toolName)) fail(`tool name ${JSON.stringify(toolName)} is invalid`);
    if (!isRecord(toolRaw)) fail(`agents.${name}.tools.${toolName} must be an object`);
    assertKeys(toolRaw, ["skill", "description", "inputSchema"], `agents.${name}.tools.${toolName}`);
    const skill = requireString(
      toolRaw.skill,
      `agents.${name}.tools.${toolName}.skill`,
      200,
    );
    const description = requireString(
      toolRaw.description,
      `agents.${name}.tools.${toolName}.description`,
      500,
    );
    if (!isRecord(toolRaw.inputSchema)) {
      fail(`agents.${name}.tools.${toolName}.inputSchema must be an object`);
    }
    tools[toolName] = { skill, description, inputSchema: toolRaw.inputSchema };
  }
  const agent: AgentPolicy = { url, callsPerMinute: rate, tools };
  if (typeof raw.tokenEnv === "string") agent.tokenEnv = raw.tokenEnv;
  return agent;
}

export function parsePolicy(raw: unknown): GatewayPolicy {
  if (!isRecord(raw)) fail("policy must be an object");
  assertKeys(raw, ["version", "agents", "deny"], "policy");
  if (raw.version !== 1) fail("policy.version must be 1");
  if (!isRecord(raw.agents) || Object.keys(raw.agents).length === 0) {
    fail("policy.agents must be a non-empty object");
  }
  let deny: string[] = [];
  if (raw.deny !== undefined) {
    if (!Array.isArray(raw.deny) || raw.deny.length > 100) {
      fail("policy.deny must be an array of at most 100 patterns");
    }
    deny = raw.deny.map((pattern) => {
      if (typeof pattern !== "string" || !DENY_RE.test(pattern)) {
        fail(`policy.deny pattern ${JSON.stringify(pattern)} is invalid`);
      }
      return pattern;
    });
  }
  const agents: Record<string, AgentPolicy> = {};
  const seenTools = new Set<string>();
  for (const [name, agentRaw] of Object.entries(raw.agents)) {
    const agent = parseAgent(name, agentRaw);
    for (const toolName of Object.keys(agent.tools)) {
      if (seenTools.has(toolName)) fail(`tool ${JSON.stringify(toolName)} is defined twice`);
      seenTools.add(toolName);
    }
    agents[name] = agent;
  }
  return { version: 1, agents, deny };
}

export function loadPolicy(path: string): GatewayPolicy {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new PolicyError(`cannot read policy: ${(error as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new PolicyError(`invalid policy JSON: ${(error as Error).message}`);
  }
  return parsePolicy(parsed);
}

export interface ExposedTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  agent: string;
}

export function exposedTools(policy: GatewayPolicy): ExposedTool[] {
  const tools: ExposedTool[] = [];
  for (const [agentName, agent] of Object.entries(policy.agents)) {
    for (const [name, tool] of Object.entries(agent.tools)) {
      if (isDenied(policy, name)) continue;
      tools.push({
        name,
        description: tool.description,
        inputSchema: tool.inputSchema,
        agent: agentName,
      });
    }
  }
  return tools.sort((a, b) => a.name.localeCompare(b.name));
}

export interface ResolvedTool {
  agentName: string;
  agent: AgentPolicy;
  tool: ToolPolicy;
}

export function resolveTool(policy: GatewayPolicy, name: string): ResolvedTool | undefined {
  if (isDenied(policy, name)) return undefined;
  for (const [agentName, agent] of Object.entries(policy.agents)) {
    const tool = agent.tools[name];
    if (tool) return { agentName, agent, tool };
  }
  return undefined;
}
