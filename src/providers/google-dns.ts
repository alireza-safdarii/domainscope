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
  [46, 'RRSIG'],
  [43, 'DS'],
  [48, 'DNSKEY'],
]);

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
  const googleUrl = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}&do=1`;
  const googleRes = await fetchJsonWithGuard<GoogleDnsResponse>(googleUrl, {
    timeoutMs: 6500,
    maxRetries: 1,
    signal,
  });

  if (googleRes.ok && googleRes.data) {
    const answers = googleRes.data.Answer ?? [];
    const entries: DnsRecordEntry[] = answers
      .map((ans) => {
        const resolvedType = TYPE_CODE_TO_NAME.get(ans.type) ?? `TYPE${ans.type}`;
        return {
          name: ans.name.replace(/\.$/, ''),
          type: ans.type,
          typeName: resolvedType,
          ttl: ans.TTL,
          data: normalizeDnsData(ans.data, resolvedType),
          resolver: 'Google DoH',
          adFlag: googleRes.data?.AD,
        };
      })
      .filter((entry) => entry.typeName === typeName);
    return { entries, adFlag: googleRes.data.AD, resolver: 'Google DoH' };
  }

  // Fallback to Cloudflare DoH
  const cfUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(typeName)}&do=1`;
  const cfRes = await fetchJsonWithGuard<GoogleDnsResponse>(cfUrl, {
    headers: { Accept: 'application/dns-json' },
    timeoutMs: 6500,
    maxRetries: 0,
    signal,
  });

  if (cfRes.ok && cfRes.data) {
    const answers = cfRes.data.Answer ?? [];
    const entries: DnsRecordEntry[] = answers
      .map((ans) => {
        const resolvedType = TYPE_CODE_TO_NAME.get(ans.type) ?? `TYPE${ans.type}`;
        return {
          name: ans.name.replace(/\.$/, ''),
          type: ans.type,
          typeName: resolvedType,
          ttl: ans.TTL,
          data: normalizeDnsData(ans.data, resolvedType),
          resolver: 'Cloudflare DoH',
          adFlag: cfRes.data?.AD,
        };
      })
      .filter((entry) => entry.typeName === typeName);
    return { entries, adFlag: cfRes.data.AD, resolver: 'Cloudflare DoH' };
  }

  return {
    entries: [],
    resolver: 'Google DoH / Cloudflare DoH',
    error: googleRes.error ?? cfRes.error ?? 'DNS lookup failed.',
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
      source: 'Google DoH & Cloudflare DoH',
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
