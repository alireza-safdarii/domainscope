import type { ObservatoryData, ProviderResult } from '@/types/intelligence';
import { fetchJsonWithGuard } from '@/utils/http';

interface RawObservatoryV2Response {
  id?: number;
  details_url?: string;
  scanned_at?: string;
  error?: string | null;
  grade?: string;
  score?: number;
  status_code?: number;
  tests_failed?: number;
  tests_passed?: number;
  tests_quantity?: number;
}

export async function queryMdnObservatory(
  hostname: string,
  signal?: AbortSignal,
): Promise<ProviderResult<ObservatoryData>> {
  const timestamp = new Date().toISOString();
  const url = `https://observatory-api.mdn.mozilla.net/api/v2/scan?host=${encodeURIComponent(hostname)}`;

  const res = await fetchJsonWithGuard<RawObservatoryV2Response>(url, {
    method: 'POST',
    timeoutMs: 10000,
    maxRetries: 1,
    signal,
  });

  if (!res.ok || !res.data || res.data.error) {
    const fallbackHttpError =
      res.status === 422
        ? 'MDN HTTP Observatory could not scan this host (HTTP 422 — host unreachable, non-standard HTTPS, or blocked from Mozilla scanner).'
        : res.error;
    return {
      value: null,
      status: res.rateLimited ? 'unavailable' : 'error',
      source: 'Mozilla MDN HTTP Observatory v2',
      sourceUrl: 'https://developer.mozilla.org/en-US/observatory',
      timestamp,
      confidence: 'unknown',
      availability: res.rateLimited ? 'rate_limited' : 'error',
      error:
        res.data?.error ?? fallbackHttpError ?? 'MDN HTTP Observatory scan could not complete.',
      evidence: [],
    };
  }

  const d = res.data;
  return {
    value: {
      grade: d.grade,
      score: d.score,
      testsPassed: d.tests_passed,
      testsFailed: d.tests_failed,
      testsQuantity: d.tests_quantity,
      detailsUrl: d.details_url,
      scannedAt: d.scanned_at,
      httpsRedirect:
        typeof d.status_code === 'number' ? d.status_code >= 200 && d.status_code < 400 : undefined,
    },
    status: 'ok',
    source: 'Mozilla MDN HTTP Observatory v2',
    sourceUrl: d.details_url ?? 'https://developer.mozilla.org/en-US/observatory',
    timestamp,
    confidence: 'high',
    availability: 'available',
    evidence: [
      `MDN HTTP Observatory returned grade ${d.grade ?? 'Unknown'} (${d.tests_passed ?? 0}/${d.tests_quantity ?? 0} checks passed).`,
    ],
  };
}
