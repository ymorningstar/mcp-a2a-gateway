import { describe, expect, it } from "vitest";

import { PolicyError, exposedTools, isDenied, parsePolicy, resolveTool } from "../src/policy.js";

const valid = {
  version: 1,
  agents: {
    dispatch: {
      url: "http://127.0.0.1:8787/a2a",
      callsPerMinute: 30,
      tools: {
        check_schedule: {
          skill: "check_schedule",
          description: "Look up technician availability.",
          inputSchema: { type: "object", properties: { window: { type: "string" } } },
        },
      },
    },
  },
};

function clone(): Record<string, unknown> {
  return JSON.parse(JSON.stringify(valid)) as Record<string, unknown>;
}

describe("parsePolicy", () => {
  it("accepts a valid policy and lists tools with their agent", () => {
    const policy = parsePolicy(clone());
    const tools = exposedTools(policy);
    expect(tools).toHaveLength(1);
    expect(tools[0]).toMatchObject({ name: "check_schedule", agent: "dispatch" });
    expect(resolveTool(policy, "check_schedule")?.agentName).toBe("dispatch");
    expect(resolveTool(policy, "delete_work_order")).toBeUndefined();
  });

  it("rejects unknown fields at every level", () => {
    const top = clone();
    top.extra = true;
    expect(() => parsePolicy(top)).toThrow(PolicyError);

    const agent = clone();
    (agent.agents as Record<string, Record<string, unknown>>).dispatch!.extra = 1;
    expect(() => parsePolicy(agent)).toThrow(/unknown field/);
  });

  it("rejects invalid names, urls, rates, and tools", () => {
    const badName = clone();
    badName.agents = { "Bad Name": (valid.agents.dispatch) };
    expect(() => parsePolicy(badName)).toThrow(/agent name/);

    const badUrl = clone();
    (badUrl.agents as Record<string, Record<string, unknown>>).dispatch!.url = "file:///etc/passwd";
    expect(() => parsePolicy(badUrl)).toThrow(/http or https/);

    const badRate = clone();
    (badRate.agents as Record<string, Record<string, unknown>>).dispatch!.callsPerMinute = 0;
    expect(() => parsePolicy(badRate)).toThrow(/callsPerMinute/);

    const badEnv = clone();
    (badEnv.agents as Record<string, Record<string, unknown>>).dispatch!.tokenEnv = "not an env";
    expect(() => parsePolicy(badEnv)).toThrow(/tokenEnv/);

    const noTools = clone();
    (noTools.agents as Record<string, Record<string, unknown>>).dispatch!.tools = {};
    expect(() => parsePolicy(noTools)).toThrow(/non-empty object/);
  });

  it("rejects duplicate tool names across agents", () => {
    const policy = clone();
    (policy.agents as Record<string, unknown>).inventory = {
      url: "http://127.0.0.1:8788/a2a",
      tools: {
        check_schedule: { skill: "x", description: "duplicate", inputSchema: {} },
      },
    };
    expect(() => parsePolicy(policy)).toThrow(/defined twice/);
  });

  it("applies deny patterns even when a tool is defined", () => {
    const policy = clone();
    (policy.agents as Record<string, Record<string, unknown>>).dispatch!.tools = {
      check_schedule: { skill: "check_schedule", description: "ok", inputSchema: {} },
      delete_work_order: { skill: "delete_work_order", description: "danger", inputSchema: {} },
    };
    policy.deny = ["delete_*"];
    const parsed = parsePolicy(policy);
    expect(isDenied(parsed, "delete_work_order")).toBe(true);
    expect(isDenied(parsed, "check_schedule")).toBe(false);
    expect(exposedTools(parsed).map((tool) => tool.name)).toEqual(["check_schedule"]);
    expect(resolveTool(parsed, "delete_work_order")).toBeUndefined();
    expect(resolveTool(parsed, "check_schedule")).toBeDefined();
  });

  it("rejects malformed deny patterns", () => {
    const policy = clone();
    policy.deny = ["UPPER"];
    expect(() => parsePolicy(policy)).toThrow(/deny pattern/);
    const tooMany = clone();
    tooMany.deny = Array.from({ length: 101 }, (_, index) => `tool${index}`);
    expect(() => parsePolicy(tooMany)).toThrow(/at most 100/);
  });

  it("rejects a missing or unsupported version", () => {
    const missing = clone();
    delete missing.version;
    expect(() => parsePolicy(missing)).toThrow(/version must be 1/);
    expect(() => parsePolicy({ version: 2, agents: {} })).toThrow(/version must be 1/);
  });
});
