/**
 * Client-side security hardening utilities:
 * - External URL scheme validation (XSS / javascript: URI defense)
 * - CSV formula injection sanitization
 * - Sliding-window client rate limiter against automated UI/SDK abuse
 */

export function sanitizeExternalUrl(rawUrl: string | undefined | null): string | null {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function escapeCsvCell(value: string | number | boolean | null | undefined): string {
  const str = String(value ?? '');
  // Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  const escaped = neutralized.replace(/"/g, '""');
  return `"${escaped}"`;
}

const rateBuckets = new Map<string, number[]>();

/**
 * Sliding-window client-side rate limiter to throttle automated bot loops
 * targeting public OSINT providers via UI or postMessage SDK calls.
 */
export function consumeRateBudget(
  bucketKey: string,
  maxActions = 15,
  windowMs = 60_000,
): { allowed: boolean; retryAfterSeconds: number } {
  const now = Date.now();
  const windowStart = now - windowMs;
  const timestamps = (rateBuckets.get(bucketKey) ?? []).filter((ts) => ts > windowStart);

  if (timestamps.length >= maxActions) {
    const oldest = timestamps[0] ?? now;
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    rateBuckets.set(bucketKey, timestamps);
    return { allowed: false, retryAfterSeconds };
  }

  timestamps.push(now);
  rateBuckets.set(bucketKey, timestamps);
  return { allowed: true, retryAfterSeconds: 0 };
}

export function clearRateLimitBuckets(): void {
  rateBuckets.clear();
}
