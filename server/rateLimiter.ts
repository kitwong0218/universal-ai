import express from "express";

export interface RateLimitConsumeResult {
  allowed: boolean;
  count: number;
  remaining: number;
  resetAt: number;
}

export interface RateLimitStore {
  consume(key: string, now: number, windowMs: number, maxRequests: number): RateLimitConsumeResult;
  size(): number;
  getStats(): RateLimiterStats;
  clear(): void;
}

export interface RateLimiterStats {
  size: number;
  maxKeys: number;
  prunedExpired: number;
  evictedOverflow: number;
  blockedRequests: number;
}

interface BucketEntry {
  timestamps: number[];
  lastSeenAt: number;
}

/**
 * Bounded in-memory sliding-window rate-limit store.
 * - Strictly caps Map size (`maxKeys`) to prevent memory exhaustion via rotating session/IP keys.
 * - Periodically prunes expired buckets.
 * - On capacity overflow:
 *   1. Sweeps expired entries first.
 *   2. If still full, prefers evicting the oldest low-count entry (<= 2 hits) so active attackers
 *      cannot easily wipe their own rate-limit block by rotating fake session cookies.
 *   3. Falls back to evicting the globally oldest entry if all entries are high-count.
 *
 * Multi-instance note:
 * For horizontal scaling across multiple Node instances, inject a shared `RateLimitStore`
 * backed by Redis (e.g., INCR + EXPIRE / Lua sliding window) or PostgreSQL.
 */
export class BoundedMemoryRateLimitStore implements RateLimitStore {
  private readonly buckets = new Map<string, BucketEntry>();
  private readonly maxKeys: number;
  private readonly sweepIntervalMs: number;
  private lastSweepAt = 0;
  private prunedExpired = 0;
  private evictedOverflow = 0;
  private blockedRequests = 0;

  constructor(options?: { maxKeys?: number; sweepIntervalMs?: number }) {
    this.maxKeys = Math.max(16, Math.floor(options?.maxKeys ?? 2000));
    this.sweepIntervalMs = Math.max(1000, Math.floor(options?.sweepIntervalMs ?? 30_000));
  }

  private pruneExpired(now: number, windowMs: number): number {
    let removed = 0;
    for (const [k, entry] of this.buckets.entries()) {
      if (entry.timestamps.length === 0 || now - entry.lastSeenAt >= windowMs) {
        this.buckets.delete(k);
        removed++;
      }
    }
    this.prunedExpired += removed;
    this.lastSweepAt = now;
    return removed;
  }

  private evictOneForCapacity(): void {
    let candidateKey: string | undefined;
    let candidateSeen = Infinity;

    // Pass 1: evict oldest low-activity key so high-count penalized attackers remain blocked
    for (const [k, entry] of this.buckets.entries()) {
      if (entry.timestamps.length <= 2 && entry.lastSeenAt < candidateSeen) {
        candidateKey = k;
        candidateSeen = entry.lastSeenAt;
      }
    }

    // Pass 2: if every key is heavily active, evict the globally oldest entry
    if (!candidateKey) {
      const oldest = this.buckets.keys().next();
      if (!oldest.done) {
        candidateKey = oldest.value;
      }
    }

    if (candidateKey) {
      this.buckets.delete(candidateKey);
      this.evictedOverflow++;
    }
  }

  consume(key: string, now: number, windowMs: number, maxRequests: number): RateLimitConsumeResult {
    const safeKey = String(key || "anon").slice(0, 160);

    if (now - this.lastSweepAt >= this.sweepIntervalMs || this.buckets.size > this.maxKeys) {
      this.pruneExpired(now, windowMs);
    }

    const existing = this.buckets.get(safeKey);
    if (!existing) {
      if (this.buckets.size >= this.maxKeys) {
        this.pruneExpired(now, windowMs);
      }
      if (this.buckets.size >= this.maxKeys) {
        this.evictOneForCapacity();
      }
      const next: BucketEntry = { timestamps: [now], lastSeenAt: now };
      this.buckets.set(safeKey, next);
      return {
        allowed: maxRequests >= 1,
        count: 1,
        remaining: Math.max(0, maxRequests - 1),
        resetAt: now + windowMs,
      };
    }

    const recent = existing.timestamps.filter((ts) => now - ts < windowMs);
    // Refresh insertion order for O(1) oldest fallback
    this.buckets.delete(safeKey);

    if (recent.length >= maxRequests) {
      existing.timestamps = recent;
      existing.lastSeenAt = now;
      this.buckets.set(safeKey, existing);
      this.blockedRequests++;
      return {
        allowed: false,
        count: recent.length,
        remaining: 0,
        resetAt: recent[0] + windowMs,
      };
    }

    recent.push(now);
    existing.timestamps = recent;
    existing.lastSeenAt = now;
    this.buckets.set(safeKey, existing);

    return {
      allowed: true,
      count: recent.length,
      remaining: Math.max(0, maxRequests - recent.length),
      resetAt: recent[0] + windowMs,
    };
  }

  size(): number {
    return this.buckets.size;
  }

  getStats(): RateLimiterStats {
    return {
      size: this.buckets.size,
      maxKeys: this.maxKeys,
      prunedExpired: this.prunedExpired,
      evictedOverflow: this.evictedOverflow,
      blockedRequests: this.blockedRequests,
    };
  }

  clear(): void {
    this.buckets.clear();
    this.prunedExpired = 0;
    this.evictedOverflow = 0;
    this.blockedRequests = 0;
    this.lastSweepAt = 0;
  }
}

export interface RateLimiterOptions {
  scope: string;
  maxRequests: number;
  windowMs?: number;
  ipMaxRequests?: number;
  store?: RateLimitStore;
  maxKeys?: number;
  nowFn?: () => number;
}

export interface RateLimiterMiddleware {
  handler: (
    req: express.Request & { trustedSessionId?: string },
    res: express.Response,
    next: express.NextFunction
  ) => void;
  store: RateLimitStore;
}

/**
 * Dual-key Express rate limiter (per session + per IP fallback) with strict memory bounds.
 * Rotating session cookies from the same IP will still be throttled by the per-IP limit.
 */
export function createBoundedRateLimiter(options: RateLimiterOptions): RateLimiterMiddleware {
  const windowMs = Math.max(1000, options.windowMs ?? 60_000);
  const maxRequests = Math.max(1, options.maxRequests);
  const ipMaxRequests = Math.max(maxRequests, options.ipMaxRequests ?? Math.ceil(maxRequests * 2));
  const store = options.store ?? new BoundedMemoryRateLimitStore({ maxKeys: options.maxKeys ?? 2000 });
  const nowFn = options.nowFn ?? Date.now;

  const handler: RateLimiterMiddleware["handler"] = (req, res, next) => {
    const now = nowFn();
    const rawIp = req.ip || req.socket?.remoteAddress || "unknown-ip";
    const ipKey = `${options.scope}:ip:${rawIp.slice(0, 64)}`;
    const ipResult = store.consume(ipKey, now, windowMs, ipMaxRequests);

    if (!ipResult.allowed) {
      res.setHeader("Retry-After", String(Math.max(1, Math.ceil((ipResult.resetAt - now) / 1000))));
      res.status(429).json({
        error: "请求过于频繁，请稍后再试。",
        code: "RATE_LIMITED",
      });
      return;
    }

    if (req.trustedSessionId) {
      const sidKey = `${options.scope}:sid:${req.trustedSessionId.slice(0, 96)}`;
      const sidResult = store.consume(sidKey, now, windowMs, maxRequests);
      if (!sidResult.allowed) {
        res.setHeader("Retry-After", String(Math.max(1, Math.ceil((sidResult.resetAt - now) / 1000))));
        res.status(429).json({
          error: "请求过于频繁，请稍后再试。",
          code: "RATE_LIMITED",
        });
        return;
      }
    }

    next();
  };

  return { handler, store };
}
