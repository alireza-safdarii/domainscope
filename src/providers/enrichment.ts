import type { CveEnrichmentInfo, HistoricalEvent, TrancoRankInfo } from '@/types/intelligence';
import { fetchJsonWithGuard } from '@/utils/http';

interface TrancoResponse {
  ranks?: Array<{ date: string; rank: number }>;
  domain?: string;
}

interface WaybackAvailableResponse {
  archived_snapshots?: {
    closest?: {
      available?: boolean;
      url?: string;
      timestamp?: string;
      status?: string;
    };
  };
}

interface FirstEpssResponse {
  data?: Array<{
    cve?: string;
    epss?: string;
    percentile?: string;
  }>;
}

interface CirclCveResponse {
  id?: string;
  summary?: string;
  cvss?: number;
  cveMetadata?: { cveId?: string };
  containers?: {
    cna?: {
      descriptions?: Array<{ lang?: string; value?: string }>;
    };
  };
}

function formatWaybackTimestamp(raw: string): string {
  // Format YYYYMMDDHHmmss -> ISO string
  if (!/^\d{14}$/.test(raw)) return new Date().toISOString();
  const y = raw.slice(0, 4);
  const m = raw.slice(4, 6);
  const d = raw.slice(6, 8);
  const hh = raw.slice(8, 10);
  const mm = raw.slice(10, 12);
  const ss = raw.slice(12, 14);
  return `${y}-${m}-${d}T${hh}:${mm}:${ss}Z`;
}

export async function queryTrancoRank(
  apexDomain: string,
  signal?: AbortSignal,
): Promise<TrancoRankInfo | null> {
  const res = await fetchJsonWithGuard<TrancoResponse>(
    `https://tranco-list.eu/api/ranks/domain/${encodeURIComponent(apexDomain)}`,
    { timeoutMs: 6000, maxRetries: 0, signal },
  );
  if (!res.ok || !res.data?.ranks || res.data.ranks.length === 0) return null;
  const latest = res.data.ranks[0];
  if (!latest) return null;
  return {
    latestRank: latest.rank,
    latestDate: latest.date,
    historyCount: res.data.ranks.length,
  };
}

export async function queryWaybackSnapshot(
  domain: string,
  signal?: AbortSignal,
): Promise<HistoricalEvent | null> {
  const res = await fetchJsonWithGuard<WaybackAvailableResponse>(
    `https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`,
    { timeoutMs: 6500, maxRetries: 0, signal },
  );
  const closest = res.ok ? res.data?.archived_snapshots?.closest : undefined;
  if (!closest?.available || !closest.url || !closest.timestamp) return null;
  return {
    category: 'Archive',
    timestamp: formatWaybackTimestamp(closest.timestamp),
    summary: `Latest Internet Archive Wayback snapshot captured (HTTP ${closest.status ?? '200'})`,
    details: closest.url,
    referenceUrl: closest.url,
    source: 'Internet Archive Wayback Availability',
  };
}

export async function enrichCvesWithEpssAndCircl(
  cveIds: string[],
  signal?: AbortSignal,
): Promise<Record<string, CveEnrichmentInfo>> {
  const unique = Array.from(new Set(cveIds)).slice(0, 10);
  if (unique.length === 0) return {};

  const out: Record<string, CveEnrichmentInfo> = {};
  for (const id of unique) {
    out[id] = { cve: id };
  }

  const [epssRes, ...circlResults] = await Promise.allSettled([
    fetchJsonWithGuard<FirstEpssResponse>(
      `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(unique.join(','))}`,
      { timeoutMs: 6500, maxRetries: 0, signal },
    ),
    ...unique
      .slice(0, 3)
      .map((id) =>
        fetchJsonWithGuard<CirclCveResponse>(
          `https://cve.circl.lu/api/cve/${encodeURIComponent(id)}`,
          { timeoutMs: 6500, maxRetries: 0, signal },
        ),
      ),
  ]);

  if (epssRes.status === 'fulfilled' && epssRes.value.ok && epssRes.value.data?.data) {
    for (const row of epssRes.value.data.data) {
      if (!row.cve) continue;
      const existing = out[row.cve] ?? { cve: row.cve };
      const score = row.epss ? Number.parseFloat(row.epss) : undefined;
      const pct = row.percentile ? Number.parseFloat(row.percentile) : undefined;
      if (score !== undefined && !Number.isNaN(score)) existing.epssScore = score;
      if (pct !== undefined && !Number.isNaN(pct)) existing.epssPercentile = pct;
      out[row.cve] = existing;
    }
  }

  circlResults.forEach((outcome, idx) => {
    const id = unique[idx];
    if (!id || outcome.status !== 'fulfilled' || !outcome.value.ok || !outcome.value.data) return;
    const d = outcome.value.data;
    const desc =
      d.summary ??
      d.containers?.cna?.descriptions?.find((x) => x.lang === 'en')?.value ??
      d.containers?.cna?.descriptions?.[0]?.value;
    const existing = out[id] ?? { cve: id };
    if (desc) existing.summary = desc.slice(0, 240);
    if (typeof d.cvss === 'number') existing.cvss = d.cvss;
    out[id] = existing;
  });

  return out;
}
