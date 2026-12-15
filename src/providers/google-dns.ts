import type { DnsQueryBundle, DnsRecordEntry, ProviderResult } from '@/types/intelligence';
import { decodeDnsWireResponse, encodeDnsQueryBase64Url } from '@/utils/dns-wire';
import { fetchJsonWithGuard } from '@/utils/http';
import { parseIpv4Bytes, parseIpv6Groups } from '@/utils/validation';

interface GoogleDnsAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface GoogleDnsResponse {
  Status: number;
  AD?: boolean;
  Answer?: GoogleDnsAnswer[];
}

const DNS_RECORD_TYPES: Array<{ typeName: string; typeCode: number }> = [
  { typeName: 'A', typeCode: 1 },
  { typeName: 'AAAA', typeCode: 28 },
  { typeName: 'MX', typeCode: 15 },
  { typeName: 'NS', typeCode: 2 },
  { typeName: 'TXT', typeCode: 16 },
  { typeName: 'CNAME', typeCode: 5 },
  { typeName: 'SOA', typeCode: 6 },
  { typeName: 'CAA', typeCode: 257 },
];

const TYPE_CODE_TO_NAME = new Map<number, string>([
  ...DNS_RECORD_TYPES.map((t) => [t.typeCode, t.typeName] as const),
  [12, 'PTR'],
  [43, 'DS'],
  [46, 'RRSIG'],
  [48, 'DNSKEY'],
  [52, 'TLSA'],
]);

interface DohEndpoint {
  name: string;
  format: 'json' | 'wire';
  buildUrl: (name: string, typeName: string) => string;
  headers?: Record<string, string>;
}

const DOH_ENDPOINTS: DohEndpoint[] = [
  {
    name: 'Cloudflare DoH',
    format: 'json',
    buildUrl: (name, typeName) =>
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}&do=1`,
    headers: { Accept: 'application/dns-json' },
  },
  {
    name: 'Google DoH',
    format: 'json',
    buildUrl: (name, typeName) =>
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}&do=1`,
  },
  {
    name: 'Mozilla Cloudflare DoH',
    format: 'json',
    buildUrl: (name, typeName) =>
      `https://mozilla.cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}&do=1`,
    headers: { Accept: 'application/dns-json' },
  },
  {
    name: 'AliDNS DoH',
    format: 'json',
    buildUrl: (name, typeName) =>
      `https://dns.alidns.com/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}`,
  },
  {
    name: 'Quad9 DoH',
    format: 'wire',
    buildUrl: (name, typeName) =>
      `https://dns.quad9.net/dns-query?dns=${encodeDnsQueryBase64Url(name, typeName)}`,
    headers: { Accept: 'application/dns-message' },
  },
  {
    name: 'ControlD DoH',
    format: 'wire',
    buildUrl: (name, typeName) =>
      `https://freedns.controld.com/p0?dns=${encodeDnsQueryBase64Url(name, typeName)}`,
    headers: { Accept: 'application/dns-message' },
  },
];

const DOH_TIMEOUT_MS = 7500;
let preferredEndpointIndex: number | null = null;
let warmupPromise: Promise<number | null> | null = null;
let allOfflineUntil = 0;

// Bounded concurrency semaphore for DoH requests to stay well within public rate limits
let activeDohCount = 0;
const dohWaitQueue: Array<() => void> = [];
const MAX_CONCURRENT_DOH = 6;

async function withDohSlot<T>(fn: () => Promise<T>, signal?: AbortSignal): Promise<T> {
  if (activeDohCount >= MAX_CONCURRENT_DOH) {
    await new Promise<void>((resolve, reject) => {
      const onReady = () => resolve();
      dohWaitQueue.push(onReady);
      signal?.addEventListener(
        'abort',
        () => {
          const idx = dohWaitQueue.indexOf(onReady);
          if (idx >= 0) dohWaitQueue.splice(idx, 1);
          reject(new DOMException('Aborted', 'AbortError'));
        },
        { once: true },
      );
    });
  }
  activeDohCount += 1;
  try {
    return await fn();
  } finally {
    activeDohCount -= 1;
    const next = dohWaitQueue.shift();
    if (next) next();
  }
}

// Short-TTL cache to deduplicate identical DoH lookups within an analysis run
const dohCache = new Map<
  string,
  {
    expiresAt: number;
    promise: Promise<{
      entries: DnsRecordEntry[];
      allEntries: DnsRecordEntry[];
      adFlag?: boolean;
      resolver: string;
      error?: string;
    }>;
  }
>();
const DOH_CACHE_TTL_MS = 60_000;

export function clearDohCache(): void {
  dohCache.clear();
  preferredEndpointIndex = null;
  warmupPromise = null;
  allOfflineUntil = 0;
}

function normalizeDnsData(raw: string, typeName: string): string {
  const cleaned = raw.trim();
  if (typeName === 'TXT') {
    return cleaned.replace(/^"|"$/g, '').replace(/"\s+"/g, '');
  }
  return cleaned;
}

interface SingleEndpointAttempt {
  ok: boolean;
  endpointIndex: number;
  resolver: string;
  statusCode?: number;
  allEntries: DnsRecordEntry[];
  adFlag?: boolean;
  error?: string;
}

async function querySingleEndpoint(
  endpoint: DohEndpoint,
  endpointIndex: number,
  name: string,
  typeName: string,
  signal?: AbortSignal,
): Promise<SingleEndpointAttempt> {
  if (endpoint.format === 'wire') {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(new Error('timeout')), DOH_TIMEOUT_MS);
    const onAbort = () => controller.abort();
    signal?.addEventListener('abort', onAbort, { once: true });

    try {
      const res = await fetch(endpoint.buildUrl(name, typeName), {
        method: 'GET',
        headers: endpoint.headers,
        signal: controller.signal,
      });
      if (!res.ok) {
        return {
          ok: false,
          endpointIndex,
          resolver: endpoint.name,
          allEntries: [],
          error: `Provider returned HTTP ${res.status}.`,
        };
      }
      const ct = (res.headers.get('content-type') ?? '').toLowerCase();
      if (ct && !ct.includes('dns-message') && !ct.includes('octet-stream')) {
        return {
          ok: false,
          endpointIndex,
          resolver: endpoint.name,
          allEntries: [],
          error: `Unexpected DNS wire Content-Type: ${ct}.`,
        };
      }

      const buf = await res.arrayBuffer();
      const decoded = decodeDnsWireResponse(buf, endpoint.name);
      return {
        ok: decoded.status === 0 || decoded.status === 3,
        endpointIndex,
        resolver: endpoint.name,
        statusCode: decoded.status,
        allEntries: decoded.entries,
        adFlag: decoded.adFlag,
        error:
          decoded.status !== 0 && decoded.status !== 3 ? `DNS RCODE ${decoded.status}.` : undefined,
      };
    } catch (err) {
      return {
        ok: false,
        endpointIndex,
        resolver: endpoint.name,
        allEntries: [],
        error: signal?.aborted
          ? 'Request aborted by caller.'
          : err instanceof Error && err.name === 'AbortError'
            ? `Provider timed out after ${DOH_TIMEOUT_MS}ms.`
            : err instanceof Error
              ? err.message
              : 'Wire DoH fetch failed.',
      };
    } finally {
      clearTimeout(timeoutId);
      signal?.removeEventListener('abort', onAbort);
    }
  }

  const res = await fetchJsonWithGuard<GoogleDnsResponse>(endpoint.buildUrl(name, typeName), {
    headers: endpoint.headers,
    timeoutMs: DOH_TIMEOUT_MS,
    maxRetries: 0,
    signal,
  });

  if (res.ok && res.data && typeof res.data.Status === 'number') {
    const answers = res.data.Answer ?? [];
    const allEntries: DnsRecordEntry[] = answers.map((ans) => {
      const resolvedType = TYPE_CODE_TO_NAME.get(ans.type) ?? `TYPE${ans.type}`;
      return {
        name: ans.name.replace(/\.$/, ''),
        type: ans.type,
        typeName: resolvedType,
        ttl: ans.TTL,
        data: normalizeDnsData(ans.data, resolvedType),
        resolver: endpoint.name,
        adFlag: res.data?.AD,
      };
    });
    return {
      ok: res.data.Status === 0 || res.data.Status === 3,
      endpointIndex,
      resolver: endpoint.name,
      statusCode: res.data.Status,
      allEntries,
      adFlag: res.data.AD,
      error:
        res.data.Status !== 0 && res.data.Status !== 3
          ? `DNS RCODE ${res.data.Status}.`
          : undefined,
    };
  }

  return {
    ok: false,
    endpointIndex,
    resolver: endpoint.name,
    allEntries: [],
    error: res.error ?? 'DNS lookup failed.',
  };
}

/**
 * Concurrently probes all configured DoH resolvers once to select the fastest
 * reachable endpoint on the user's network instead of stalling sequentially on blocked hosts.
 */
async function ensureFastestDohEndpoint(
  probeName: string,
  probeType: string,
  signal?: AbortSignal,
): Promise<number | null> {
  if (preferredEndpointIndex !== null) {
    return preferredEndpointIndex;
  }
  if (Date.now() < allOfflineUntil) {
    return null;
  }
  if (warmupPromise) {
    return warmupPromise;
  }

  warmupPromise = (async () => {
    try {
      const winnerIndex = await Promise.any(
        DOH_ENDPOINTS.map(async (ep, idx) => {
          const attempt = await querySingleEndpoint(ep, idx, probeName, probeType, signal);
          if (!attempt.ok) {
            throw new Error(attempt.error ?? 'Endpoint probe failed');
          }
          return idx;
        }),
      );
      preferredEndpointIndex = winnerIndex;
      allOfflineUntil = 0;
      return winnerIndex;
    } catch {
      if (!signal?.aborted) {
        allOfflineUntil = Date.now() + 10_000;
      }
      return null;
    } finally {
      warmupPromise = null;
    }
  })();

  return warmupPromise;
}

export async function queryDohRecord(
  name: string,
  typeName: string,
  signal?: AbortSignal,
): Promise<{
  entries: DnsRecordEntry[];
  allEntries: DnsRecordEntry[];
  adFlag?: boolean;
  resolver: string;
  error?: string;
}> {
  const cacheKey = `${name.toLowerCase()}|${typeName.toUpperCase()}`;
  const cached = dohCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.promise;
  }

  const runPromise = (async () => {
    // Select fastest reachable DoH resolver concurrently before queueing all record lookups
    const selectedIdx = await ensureFastestDohEndpoint(name, typeName, signal);
    if (selectedIdx === null && Date.now() < allOfflineUntil) {
      return {
        entries: [],
        allEntries: [],
        resolver: 'Public DoH Resolvers',
        error: 'All public DoH resolvers timed out or were unreachable from this browser.',
      };
    }

    return withDohSlot(async () => {
      const startIdx = preferredEndpointIndex ?? 0;
      const order = [
        ...DOH_ENDPOINTS.map((ep, idx) => ({ ep, idx })).slice(startIdx),
        ...DOH_ENDPOINTS.map((ep, idx) => ({ ep, idx })).slice(0, startIdx),
      ];

      let lastError = 'DNS lookup failed.';
      for (const { ep, idx } of order) {
        if (signal?.aborted) break;
        const attempt = await querySingleEndpoint(ep, idx, name, typeName, signal);

        if (attempt.ok) {
          preferredEndpointIndex = idx;
          const entries = attempt.allEntries.filter((entry) => entry.typeName === typeName);
          return {
            entries,
            allEntries: attempt.allEntries,
            adFlag: attempt.adFlag,
            resolver: attempt.resolver,
          };
        }

        lastError = attempt.error ?? lastError;
      }

      return {
        entries: [],
        allEntries: [],
        resolver: 'Public DoH Resolvers',
        error: lastError,
      };
    }, signal);
  })().catch((err: unknown) => ({
    entries: [] as DnsRecordEntry[],
    allEntries: [] as DnsRecordEntry[],
    resolver: 'Public DoH Resolvers',
    error: err instanceof Error ? err.message : 'DNS lookup aborted.',
  }));

  dohCache.set(cacheKey, { expiresAt: Date.now() + DOH_CACHE_TTL_MS, promise: runPromise });
  return runPromise;
}

export async function queryAllDomainDns(
  domain: string,
  signal?: AbortSignal,
): Promise<ProviderResult<DnsQueryBundle>> {
  const timestamp = new Date().toISOString();
  const settled = await Promise.allSettled(
    DNS_RECORD_TYPES.map((t) => queryDohRecord(domain, t.typeName, signal)),
  );

  const records: Record<string, DnsRecordEntry[]> = {};
  const errors: Record<string, string> = {};
  const resolversUsed = new Set<string>();
  let dnssecValidated: boolean | null = null;
  let successCount = 0;

  settled.forEach((outcome, idx) => {
    const typeInfo = DNS_RECORD_TYPES[idx];
    if (!typeInfo) return;
    if (outcome.status === 'fulfilled') {
      const val = outcome.value;
      if (val.error) {
        errors[typeInfo.typeName] = val.error;
        records[typeInfo.typeName] = [];
      } else {
        successCount += 1;
        records[typeInfo.typeName] = val.entries;
        resolversUsed.add(val.resolver);
        if (typeof val.adFlag === 'boolean' && dnssecValidated === null) {
          dnssecValidated = val.adFlag;
        }
      }
    } else {
      errors[typeInfo.typeName] = 'DNS query failed unexpectedly.';
      records[typeInfo.typeName] = [];
    }
  });

  const totalRecords = Object.values(records).reduce((sum, list) => sum + list.length, 0);

  if (successCount === 0) {
    return {
      value: null,
      status: 'error',
      source: 'Cloudflare / Google / Mozilla / AliDNS / Quad9 / ControlD DoH',
      sourceUrl: 'https://cloudflare-dns.com/',
      timestamp,
      confidence: 'unknown',
      availability: 'error',
      error: Object.values(errors)[0] ?? 'All DNS record queries failed.',
      evidence: [],
    };
  }

  return {
    value: {
      records,
      dnssecValidated,
      resolversUsed: Array.from(resolversUsed),
      errors,
    },
    status: Object.keys(errors).length > 0 ? 'partial' : 'ok',
    source: Array.from(resolversUsed).join(' / ') || 'Cloudflare DoH',
    sourceUrl: 'https://cloudflare-dns.com/',
    timestamp,
    confidence: 'high',
    availability: 'available',
    evidence: [
      `Queried ${successCount}/${DNS_RECORD_TYPES.length} DNS record types (${totalRecords} records returned).`,
    ],
  };
}

export async function queryTxtRecord(hostname: string, signal?: AbortSignal): Promise<string[]> {
  const res = await queryDohRecord(hostname, 'TXT', signal);
  return res.entries.filter((e) => e.typeName === 'TXT').map((e) => e.data);
}

export async function queryPtrRecord(ip: string, signal?: AbortSignal): Promise<string[]> {
  let arpaName = '';
  if (ip.includes('.')) {
    arpaName = `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
  } else if (ip.includes(':')) {
    const groups = parseIpv6Groups(ip);
    if (!groups) return [];
    const hex = groups.map((g) => g.toString(16).padStart(4, '0')).join('');
    arpaName = `${hex.split('').reverse().join('.')}.ip6.arpa`;
  }
  if (!arpaName) return [];
  const res = await queryDohRecord(arpaName, 'PTR', signal);
  return res.entries.map((e) => e.data.replace(/\.$/, ''));
}

export async function resolveHostBasic(
  hostname: string,
  signal?: AbortSignal,
): Promise<{ resolves: boolean; ips: string[]; cnameTarget?: string }> {
  // Single DoH type=A query also returns CNAME hops in Answer
  const aRes = await queryDohRecord(hostname, 'A', signal);
  const ips = aRes.allEntries
    .filter((e) => e.typeName === 'A' && parseIpv4Bytes(e.data) !== null)
    .map((e) => e.data);
  const cname = aRes.allEntries.find((e) => e.typeName === 'CNAME')?.data.replace(/\.$/, '');
  return {
    resolves: ips.length > 0,
    ips,
    cnameTarget: cname,
  };
}
