import { runDomainScopeAnalysis, type FullAnalysisBundle } from '@/services/analyze-target';
import { consumeRateBudget } from '@/utils/security';
import { validateTarget, type ValidationOutcome } from '@/utils/validation';

export interface DomainScopeBrowserApi {
  version: string;
  mode: 'serverless-browser';
  validate: (target: string) => ValidationOutcome;
  analyze: (target: string) => Promise<FullAnalysisBundle>;
}

declare global {
  interface Window {
    DomainScope?: DomainScopeBrowserApi;
  }
}

export function createDomainScopeApi(): DomainScopeBrowserApi {
  return {
    version: '1.0.0',
    mode: 'serverless-browser',
    validate: (target: string) => validateTarget(target),
    analyze: async (target: string) => {
      const checked = validateTarget(target);
      if (!checked.ok || !checked.target) {
        throw new Error(checked.error ?? 'Invalid target.');
      }
      return runDomainScopeAnalysis(checked.target);
    },
  };
}

let listenerRegistered = false;

export function initDomainScopeBrowserApi(): void {
  if (typeof window === 'undefined') return;
  const api = createDomainScopeApi();
  window.DomainScope = api;

  if (listenerRegistered) return;
  listenerRegistered = true;

  window.addEventListener('message', (event: MessageEvent<unknown>) => {
    const data = event.data;
    if (
      typeof data !== 'object' ||
      data === null ||
      (data as { type?: unknown }).type !== 'DOMAINSCOPE_ANALYZE_REQUEST'
    ) {
      return;
    }

    const requestId =
      typeof (data as { requestId?: unknown }).requestId === 'string'
        ? (data as { requestId: string }).requestId
        : undefined;
    const rawTarget =
      typeof (data as { target?: unknown }).target === 'string'
        ? (data as { target: string }).target.slice(0, 300)
        : '';

    const replyTarget = event.source as Window | null;
    if (!replyTarget || typeof replyTarget.postMessage !== 'function') return;

    const targetOrigin = event.origin && event.origin !== 'null' ? event.origin : '*';
    const budget = consumeRateBudget('sdk-postmessage', 10, 60_000);
    if (!budget.allowed) {
      replyTarget.postMessage(
        {
          type: 'DOMAINSCOPE_ANALYZE_RESULT',
          requestId,
          ok: false,
          error: `Client rate limit exceeded. Retry in ${budget.retryAfterSeconds}s.`,
        },
        targetOrigin,
      );
      return;
    }

    void api
      .analyze(rawTarget)
      .then((bundle) => {
        replyTarget.postMessage(
          {
            type: 'DOMAINSCOPE_ANALYZE_RESULT',
            requestId,
            ok: true,
            data: bundle.analysis,
          },
          targetOrigin,
        );
      })
      .catch((err: unknown) => {
        replyTarget.postMessage(
          {
            type: 'DOMAINSCOPE_ANALYZE_RESULT',
            requestId,
            ok: false,
            error: err instanceof Error ? err.message : 'Analysis failed.',
          },
          targetOrigin,
        );
      });
  });
}
