export interface HttpGuardOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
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

export async function fetchTextWithGuard(
  url: string,
  options: HttpGuardOptions = {},
): Promise<HttpGuardResult<string>> {
  const { method = 'GET', headers = {}, body, timeoutMs = 9500, maxRetries = 1, signal } = options;

  let attempt = 0;
  while (attempt <= maxRetries) {
    if (signal?.aborted) {
      return { ok: false, status: null, data: null, error: 'Request cancelled.' };
    }

    const controller = new AbortController();
    const onParentAbort = () => controller.abort();
    signal?.addEventListener('abort', onParentAbort, { once: true });
    let timeoutId: ReturnType<typeof setTimeout> | undefined;

    try {
      await throttleHost(url, controller.signal);
      timeoutId = setTimeout(() => controller.abort(), timeoutMs);

      const response = await fetch(url, {
        method,
        headers,
        body,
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
      return { ok: true, status: response.status, data: text };
    } catch (err) {
      if (timeoutId !== undefined) clearTimeout(timeoutId);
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

const nextHostSlotAt = new Map<string, number>();
const MIN_HOST_GAP_MS = 45;

async function throttleHost(url: string, signal?: AbortSignal): Promise<void> {
  try {
    const host = new URL(url).hostname;
    const now = Date.now();
    const scheduled = Math.max(now, nextHostSlotAt.get(host) ?? 0);
    nextHostSlotAt.set(host, scheduled + MIN_HOST_GAP_MS);
    const waitMs = scheduled - now;
    if (waitMs > 0) {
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
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
  }
}

export async function fetchJsonWithGuard<T>(
  url: string,
  options: HttpGuardOptions = {},
): Promise<HttpGuardResult<T>> {
  const { method = 'GET', headers = {}, body, timeoutMs = 9500, maxRetries = 1, signal } = options;

  let attempt = 0;
  while (attempt <= maxRetries) {
    if (signal?.aborted) {
      return { ok: false, status: null, data: null, error: 'Request cancelled.' };
    }

    const controller = new AbortController();
    const onParentAbort = () => controller.abort();
    signal?.addEventListener('abort', onParentAbort, { once: true });
    let timeoutId: ReturnType<typeof setTimeout> | undefined;

    try {
      await throttleHost(url, controller.signal);
      timeoutId = setTimeout(() => controller.abort(), timeoutMs);

      const response = await fetch(url, {
        method,
        headers,
        body,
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
      if (timeoutId !== undefined) clearTimeout(timeoutId);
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
