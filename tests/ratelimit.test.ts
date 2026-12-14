import { describe, expect, it } from "vitest";

import { RateLimiter } from "../src/ratelimit.js";

describe("RateLimiter", () => {
  it("allows the burst then blocks until refill", () => {
    let now = 0;
    const limiter = new RateLimiter({ dispatch: 2 }, () => now);
    expect(limiter.allow("dispatch")).toBe(true);
    expect(limiter.allow("dispatch")).toBe(true);
    expect(limiter.allow("dispatch")).toBe(false);
    now = 60_000;
    expect(limiter.allow("dispatch")).toBe(true);
  });

  it("denies unknown agents by default", () => {
    const limiter = new RateLimiter({ dispatch: 5 }, () => 0);
    expect(limiter.allow("unknown")).toBe(false);
  });
});
