import type {
  BreachFinding,
  CveEnrichmentInfo,
  HistoricalEvent,
  ProviderResult,
  TrancoRankInfo,
} from '@/types/intelligence';
import { fetchJsonWithGuard, fetchTextWithGuard } from '@/utils/http';
import { parseIpv4Bytes, parseIpv6Groups } from '@/utils/validation';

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

export interface HostSearchEntry {
  hostname: string;
  ip?: string;
  source: string;
}

/*
 * Inspired by passive subdomain + IP correlation patterns in:
 * - https://github.com/projectdiscovery/subfinder (MIT)
 * - https://github.com/musana/CF-Hero
 * Adapted cleanly for browser CORS using HackerTarget HostSearch.
 */
export async function queryHackerTargetHostSearch(
  apexDomain: string,
  signal?: AbortSignal,
): Promise<HostSearchEntry[]> {
  const res = await fetchTextWithGuard(
    `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(apexDomain)}`,
    { timeoutMs: 7000, maxRetries: 0, signal },
  );
  if (!res.ok || !res.data) return [];
  const trimmed = res.data.trim();
  if (!trimmed || /^error\b/i.test(trimmed) || /API count exceeded/i.test(trimmed)) return [];

  const suffix = `.${apexDomain.toLowerCase()}`;
  const out: HostSearchEntry[] = [];
  for (const line of trimmed.split(/\r?\n/)) {
    const [rawHost, rawIp] = line.split(',');
    const hostname = (rawHost ?? '').trim().toLowerCase().replace(/\.$/, '');
    const ip = (rawIp ?? '').trim();
    if (!hostname || (hostname !== apexDomain.toLowerCase() && !hostname.endsWith(suffix))) {
      continue;
    }
    const validIp = parseIpv4Bytes(ip) !== null || parseIpv6Groups(ip) !== null ? ip : undefined;
    out.push({ hostname, ip: validIp, source: 'HackerTarget HostSearch' });
  }
  return out;
}

interface RawHibpBreach {
  Name?: string;
  Title?: string;
  Domain?: string;
  BreachDate?: string;
  PwnCount?: number;
  Description?: string;
  DataClasses?: string[];
  IsVerified?: boolean;
}

let hibpCatalogCache: { expiresAt: number; data: RawHibpBreach[] } | null = null;

export async function queryHibpBreachesCatalog(
  apexDomain: string,
  signal?: AbortSignal,
): Promise<ProviderResult<BreachFinding[]>> {
  const timestamp = new Date().toISOString();
  let catalog: RawHibpBreach[] | null =
    hibpCatalogCache && hibpCatalogCache.expiresAt > Date.now() ? hibpCatalogCache.data : null;

  if (!catalog) {
    const res = await fetchJsonWithGuard<RawHibpBreach[]>(
      'https://haveibeenpwned.com/api/v3/breaches',
      { timeoutMs: 8500, maxRetries: 0, signal },
    );
    if (!res.ok || !Array.isArray(res.data)) {
      return {
        value: null,
        status: res.rateLimited ? 'unavailable' : 'error',
        source: 'Have I Been Pwned Public Breaches Catalog',
        sourceUrl: 'https://haveibeenpwned.com/PwnedWebsites',
        timestamp,
        confidence: 'unknown',
        availability: res.rateLimited ? 'rate_limited' : 'error',
        error: res.error ?? 'Could not fetch Have I Been Pwned public breaches catalog.',
        evidence: [],
      };
    }
    catalog = res.data;
    hibpCatalogCache = { expiresAt: Date.now() + 5 * 60_000, data: catalog };
  }

  const targetLower = apexDomain.toLowerCase();
  const suffix = `.${targetLower}`;
  const matches: BreachFinding[] = [];

  for (const row of catalog) {
    const breachDom = (row.Domain ?? '').trim().toLowerCase();
    if (!breachDom) continue;
    if (breachDom === targetLower || breachDom.endsWith(suffix)) {
      matches.push({
        name: row.Name ?? row.Title ?? breachDom,
        title: row.Title ?? row.Name ?? breachDom,
        domain: breachDom,
        breachDate: row.BreachDate ?? 'Unknown',
        pwnCount: typeof row.PwnCount === 'number' ? row.PwnCount : undefined,
        dataClasses: Array.isArray(row.DataClasses) ? row.DataClasses : [],
        description: row.Description
          ? row.Description.replace(/<[^>]+>/g, '').slice(0, 320)
          : undefined,
        isVerified: Boolean(row.IsVerified),
        source: 'Have I Been Pwned Public Breaches Catalog',
        referenceUrl: `https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(row.Name ?? '')}`,
      });
    }
  }

  return {
    value: matches,
    status: 'ok',
    source: 'Have I Been Pwned Public Breaches Catalog',
    sourceUrl: 'https://haveibeenpwned.com/PwnedWebsites',
    timestamp,
    confidence: 'high',
    availability: 'available',
    evidence: [
      `Checked ${catalog.length} public incident(s) in Have I Been Pwned; ${matches.length} matched ${apexDomain}.`,
    ],
  };
}

/**
 * Privacy-preserving HIBP k-Anonymity password/credential SHA-1 check.
 * Only transmits the first 5 uppercase hex chars of SHA-1; full hash stays in browser.
 */
export async function checkHibpPwnedHashRange(
  secretPlaintext: string,
  signal?: AbortSignal,
): Promise<{ ok: boolean; count: number; prefix: string; error?: string }> {
  const bytes = new TextEncoder().encode(secretPlaintext);
  const hashBuf = await crypto.subtle.digest('SHA-1', bytes);
  const fullHex = Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  const prefix = fullHex.slice(0, 5);
  const suffix = fullHex.slice(5);

  const res = await fetchTextWithGuard(`https://api.pwnedpasswords.com/range/${prefix}`, {
    timeoutMs: 6000,
    maxRetries: 0,
    signal,
  });

  if (!res.ok || !res.data) {
    return { ok: false, count: 0, prefix, error: res.error ?? 'HIBP range lookup failed.' };
  }

  for (const line of res.data.split(/\r?\n/)) {
    const [lineSuffix, rawCount] = line.split(':');
    if (lineSuffix?.trim().toUpperCase() === suffix) {
      const count = Number.parseInt((rawCount ?? '0').trim(), 10);
      return { ok: true, count: Number.isNaN(count) ? 1 : count, prefix };
    }
  }
  return { ok: true, count: 0, prefix };
}

interface CirclSearchResult {
  results?: {
    fkie_nvd?: Array<
      [
        string,
        {
          id?: string;
          published?: string;
          descriptions?: Array<{ lang?: string; value?: string }>;
          metrics?: {
            cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
            cvssMetricV2?: Array<{ cvssData?: { baseScore?: number } }>;
          };
        },
      ]
    >;
  };
}

export async function queryCirclVendorProductCves(
  vendor: string,
  product: string,
  signal?: AbortSignal,
): Promise<Array<{ cve: string; cvss?: number; summary?: string }>> {
  const cleanVendor = vendor.toLowerCase().replace(/[^a-z0-9_.-]/g, '');
  const cleanProduct = product.toLowerCase().replace(/[^a-z0-9_.-]/g, '');
  if (!cleanVendor || !cleanProduct) return [];

  const res = await fetchJsonWithGuard<CirclSearchResult>(
    `https://cve.circl.lu/api/search/${encodeURIComponent(cleanVendor)}/${encodeURIComponent(cleanProduct)}`,
    { timeoutMs: 7000, maxRetries: 0, signal },
  );
  if (!res.ok || !res.data?.results?.fkie_nvd) return [];

  const entries = res.data.results.fkie_nvd
    .map(([, item]) => {
      const cve = item.id ?? '';
      const score =
        item.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
        item.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore;
      const desc =
        item.descriptions?.find((d) => d.lang === 'en')?.value ?? item.descriptions?.[0]?.value;
      return {
        cve,
        cvss: typeof score === 'number' ? score : undefined,
        summary: desc?.slice(0, 180),
        published: item.published ?? '',
      };
    })
    .filter((item) => /^CVE-\d{4}-\d+$/i.test(item.cve))
    .sort((a, b) => b.published.localeCompare(a.published))
    .slice(0, 5)
    .map(({ cve, cvss, summary }) => ({ cve, cvss, summary }));

  return entries;
}
