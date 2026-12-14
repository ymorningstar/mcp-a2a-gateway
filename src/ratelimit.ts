/** Per-agent token bucket, refilled continuously. */

export class TokenBucket {
  private tokens: number;
  private lastRefill: number;
  readonly capacity: number;
  private readonly refillPerMs: number;

  constructor(callsPerMinute: number, now: number) {
    this.capacity = callsPerMinute;
    this.tokens = callsPerMinute;
    this.refillPerMs = callsPerMinute / 60_000;
    this.lastRefill = now;
  }

  tryConsume(now: number): boolean {
    const elapsed = Math.max(0, now - this.lastRefill);
    this.tokens = Math.min(this.capacity, this.tokens + elapsed * this.refillPerMs);
    this.lastRefill = now;
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
}

export class RateLimiter {
  private readonly buckets = new Map<string, TokenBucket>();

  constructor(
    private readonly limits: Record<string, number>,
    private readonly clock: () => number = Date.now,
  ) {}

  allow(agent: string): boolean {
    const limit = this.limits[agent] ?? 0;
    if (limit <= 0) return false;
    let bucket = this.buckets.get(agent);
    if (!bucket) {
      bucket = new TokenBucket(limit, this.clock());
      this.buckets.set(agent, bucket);
    }
    return bucket.tryConsume(this.clock());
  }
}
