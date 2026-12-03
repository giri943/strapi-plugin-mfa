// Fixed-window counter in memory; a backstop on top of the per-user lockout.
export function createRateLimiter(options: { limit: number; windowMs: number; maxKeys?: number }) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  const maxKeys = options.maxKeys ?? 10_000;

  return {
    take(key: string, now = Date.now()): { ok: boolean; retryAt: number } {
      let entry = hits.get(key);
      if (!entry || entry.resetAt <= now) {
        if (hits.size >= maxKeys) {
          for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
        }
        entry = { count: 0, resetAt: now + options.windowMs };
        hits.set(key, entry);
      }
      entry.count += 1;
      return { ok: entry.count <= options.limit, retryAt: entry.resetAt };
    },
  };
}
