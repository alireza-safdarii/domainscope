import type { DnsQueryBundle, DnsRecordEntry, ProviderResult } from '@/types/intelligence';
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
  buildUrl: (name: string, typeName: string) => string;
  headers?: Record<string, string>;
}

const DOH_ENDPOINTS: DohEndpoint[] = [
  {
    name: 'Google DoH',
    buildUrl: (name, typeName) =>
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}&do=1`,
  },
  {
    name: 'Cloudflare DoH',
    buildUrl: (name, typeName) =>
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}&do=1`,
    headers: { Accept: 'application/dns-json' },
  },
  {
    name: 'Mozilla Cloudflare DoH',
    buildUrl: (name, typeName) =>
      `https://mozilla.cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}&do=1`,
    headers: { Accept: 'application/dns-json' },
  },
  {
    name: 'AliDNS DoH',
    buildUrl: (name, typeName) =>
      `https://dns.alidns.com/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}`,
  },
];

let preferredEndpointIndex = 0;

function normalizeDnsData(raw: string, typeName: string): string {
  const cleaned = raw.trim();
  if (typeName === 'TXT') {
    return cleaned.replace(/^"|"$/g, '').replace(/"\s+"/g, '');
  }
  return cleaned;
}

async function queryDohRecord(
  name: string,
  typeName: string,
  signal?: AbortSignal,
): Promise<{ entries: DnsRecordEntry[]; adFlag?: boolean; resolver: string; error?: string }> {
  const order = [
    ...DOH_ENDPOINTS.slice(preferredEndpointIndex),
    ...DOH_ENDPOINTS.slice(0, preferredEndpointIndex),
  ];

  let lastError = 'DNS lookup failed.';
  for (const endpoint of order) {
    if (signal?.aborted) break;
    const res = await fetchJsonWithGuard<GoogleDnsResponse>(endpoint.buildUrl(name, typeName), {
      headers: endpoint.headers,
      timeoutMs: 6500,
      maxRetries: 0,
      signal,
    });

    if (res.ok && res.data && typeof res.data.Status === 'number') {
      const idx = DOH_ENDPOINTS.indexOf(endpoint);
      if (idx >= 0) preferredEndpointIndex = idx;

      const answers = res.data.Answer ?? [];
      const entries: DnsRecordEntry[] = answers
        .map((ans) => {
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
        })
        .filter((entry) => entry.typeName === typeName);

      return { entries, adFlag: res.data.AD, resolver: endpoint.name };
    }

    lastError = res.error ?? lastError;
  }

  return {
    entries: [],
    resolver: 'Public DoH Resolvers',
    error: lastError,
  };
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
      source: 'Google / Cloudflare / Mozilla / AliDNS DoH',
      sourceUrl: 'https://dns.google/',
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
    source: Array.from(resolversUsed).join(' / ') || 'Google DoH',
    sourceUrl: 'https://dns.google/',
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
  const [aRes, cnameRes] = await Promise.all([
    queryDohRecord(hostname, 'A', signal),
    queryDohRecord(hostname, 'CNAME', signal),
  ]);
  const ips = aRes.entries
    .filter((e) => e.typeName === 'A' && parseIpv4Bytes(e.data) !== null)
    .map((e) => e.data);
  const cname = cnameRes.entries.find((e) => e.typeName === 'CNAME')?.data.replace(/\.$/, '');
  return {
    resolves: ips.length > 0,
    ips,
    cnameTarget: cname,
  };
}
