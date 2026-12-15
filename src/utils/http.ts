export interface HttpGuardOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxRetries?: number;
  signal?: AbortSignal;
}

export interface HttpGuardResult<T> {
  ok: boolean;
  status: number | null;
  data: T | null;
  error?: string;
  rateLimited?: boolean;
}

const lastHostRequestAt = new Map<string, number>();
const MIN_HOST_GAP_MS = 120;

async function throttleHost(url: string, signal?: AbortSignal): Promise<void> {
  try {
    const host = new URL(url).hostname;
    const prev = lastHostRequestAt.get(host) ?? 0;
    const elapsed = Date.now() - prev;
    if (elapsed < MIN_HOST_GAP_MS) {
      const waitMs = MIN_HOST_GAP_MS - elapsed;
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(resolve, waitMs);
        signal?.addEventListener(
          'abort',
          () => {
            clearTimeout(timer);
            reject(new DOMException('Aborted', 'AbortError'));
          },
          { once: true },
        );
      });
    }
    lastHostRequestAt.set(host, Date.now());
  } catch {
    // Ignore URL parsing errors here; fetch will handle them
  }
}

export async function fetchJsonWithGuard<T>(
  url: string,
  options: HttpGuardOptions = {},
): Promise<HttpGuardResult<T>> {
  const { method = 'GET', headers = {}, timeoutMs = 9000, maxRetries = 1, signal } = options;

  let attempt = 0;
  while (attempt <= maxRetries) {
    if (signal?.aborted) {
      return { ok: false, status: null, data: null, error: 'Request cancelled.' };
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
    const onParentAbort = () => controller.abort();
    signal?.addEventListener('abort', onParentAbort, { once: true });

    try {
      await throttleHost(url, controller.signal);
      const response = await fetch(url, {
        method,
        headers,
        signal: controller.signal,
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
      });

      clearTimeout(timeoutId);
      signal?.removeEventListener('abort', onParentAbort);

      if (response.status === 429) {
        if (attempt < maxRetries) {
          attempt += 1;
          await new Promise((r) => setTimeout(r, 400 * attempt));
          continue;
        }
        return {
          ok: false,
          status: 429,
          data: null,
          rateLimited: true,
          error: 'Provider free-tier rate limit reached (HTTP 429).',
        };
      }

      if (response.status >= 500 && attempt < maxRetries) {
        attempt += 1;
        await new Promise((r) => setTimeout(r, 350 * attempt));
        continue;
      }

      if (!response.ok) {
        return {
          ok: false,
          status: response.status,
          data: null,
          error: `Provider returned HTTP ${response.status}.`,
        };
      }

      const text = await response.text();
      if (!text.trim()) {
        return { ok: false, status: response.status, data: null, error: 'Empty response body.' };
      }

      const parsed = JSON.parse(text) as T;
      return { ok: true, status: response.status, data: parsed };
    } catch (err) {
      clearTimeout(timeoutId);
      signal?.removeEventListener('abort', onParentAbort);

      if (signal?.aborted) {
        return { ok: false, status: null, data: null, error: 'Request cancelled.' };
      }
      const isTimeout = err instanceof DOMException && err.name === 'AbortError';
      if (attempt < maxRetries && !isTimeout) {
        attempt += 1;
        await new Promise((r) => setTimeout(r, 250 * attempt));
        continue;
      }
      return {
        ok: false,
        status: null,
        data: null,
        error: isTimeout
          ? `Provider timed out after ${timeoutMs}ms.`
          : err instanceof Error
            ? err.message
            : 'Network or CORS request failed.',
      };
    }
  }

  return { ok: false, status: null, data: null, error: 'Maximum retry attempts exceeded.' };
}
