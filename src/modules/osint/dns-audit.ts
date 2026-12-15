import type { DnsAuditResult, DnsQueryBundle } from '@/types/intelligence';
import { resolveHostBasic } from '@/providers/google-dns';
import { fetchJsonWithGuard } from '@/utils/http';

interface DohJsonResponse {
  Answer?: Array<{ type: number; data: string }>;
}

const DNSSEC_ALG_MAP: Record<number, { name: string; strength: 'strong' | 'legacy' | 'unknown' }> =
  {
    5: { name: 'RSA/SHA-1 (Alg 5)', strength: 'legacy' },
    7: { name: 'RSASHA1-NSEC3-SHA1 (Alg 7)', strength: 'legacy' },
    8: { name: 'RSA/SHA-256 (Alg 8)', strength: 'strong' },
    10: { name: 'RSA/SHA-512 (Alg 10)', strength: 'strong' },
    13: { name: 'ECDSA P-256 / SHA-256 (Alg 13)', strength: 'strong' },
    14: { name: 'ECDSA P-384 / SHA-384 (Alg 14)', strength: 'strong' },
    15: { name: 'Ed25519 (Alg 15)', strength: 'strong' },
    16: { name: 'Ed448 (Alg 16)', strength: 'strong' },
  };

function parseCaaData(raw: string): { flags: number; tag: string; value: string } | null {
  const match = raw.trim().match(/^(\d+)\s+(issue|issuewild|iodef)\s+"?([^"]+)"?$/i);
  if (!match) return null;
  return {
    flags: Number.parseInt(match[1] ?? '0', 10),
    tag: (match[2] ?? '').toLowerCase(),
    value: (match[3] ?? '').trim(),
  };
}

export async function auditDnsSecurity(
  domain: string,
  dns: DnsQueryBundle | null,
  signal?: AbortSignal,
): Promise<DnsAuditResult> {
  const [dsRes, dnskeyRes] = await Promise.allSettled([
    fetchJsonWithGuard<DohJsonResponse>(
      `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=DS`,
      { timeoutMs: 5500, maxRetries: 0, signal },
    ),
    fetchJsonWithGuard<DohJsonResponse>(
      `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=DNSKEY`,
      { timeoutMs: 5500, maxRetries: 0, signal },
    ),
  ]);

  const dnssecDsCount =
    dsRes.status === 'fulfilled' && dsRes.value.ok
      ? (dsRes.value.data?.Answer?.filter((a) => a.type === 43).length ?? 0)
      : 0;

  const algSeen = new Set<number>();
  const dnssecAlgorithms: DnsAuditResult['dnssecAlgorithms'] = [];
  if (dnskeyRes.status === 'fulfilled' && dnskeyRes.value.ok) {
    for (const ans of dnskeyRes.value.data?.Answer ?? []) {
      if (ans.type !== 48) continue;
      // DNSKEY format: flags protocol algorithm publicKey
      const parts = ans.data.trim().split(/\s+/);
      const algId = Number.parseInt(parts[2] ?? '', 10);
      if (!Number.isNaN(algId) && !algSeen.has(algId)) {
        algSeen.add(algId);
        const info = DNSSEC_ALG_MAP[algId];
        dnssecAlgorithms.push({
          algorithmId: algId,
          name: info?.name ?? `Algorithm ${algId}`,
          strength: info?.strength ?? 'unknown',
        });
      }
    }
  }

  const caaPolicies = (dns?.records.CAA ?? [])
    .map((r) => parseCaaData(r.data))
    .filter((p): p is NonNullable<typeof p> => p !== null);

  const nsHosts = (dns?.records.NS ?? [])
    .map((r) => r.data.replace(/\.$/, '').toLowerCase())
    .slice(0, 6);

  const nsRecords: DnsAuditResult['nsDiversity']['nameservers'] = [];
  const asnSet = new Set<number>();

  await Promise.allSettled(
    nsHosts.map(async (nsHost) => {
      const resolved = await resolveHostBasic(nsHost, signal);
      const ip = resolved.ips[0];
      if (!ip) {
        nsRecords.push({ host: nsHost });
        return;
      }
      const netRes = await fetchJsonWithGuard<{ data?: { asns?: string[] } }>(
        `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`,
        { timeoutMs: 5500, maxRetries: 0, signal },
      );
      const rawAsn = netRes.ok ? netRes.data?.data?.asns?.[0] : undefined;
      const asn = rawAsn ? Number.parseInt(rawAsn.replace(/^AS/i, ''), 10) : undefined;
      if (asn && !Number.isNaN(asn)) asnSet.add(asn);
      nsRecords.push({ host: nsHost, ip, asn: asn && !Number.isNaN(asn) ? asn : undefined });
    }),
  );

  const distinctAsnCount = asnSet.size;
  const singlePointOfFailure =
    nsRecords.length > 0 && distinctAsnCount > 0 ? distinctAsnCount === 1 : null;

  return {
    dnssecDsCount,
    dnssecAlgorithms,
    caaPolicies,
    nsDiversity: {
      nameservers: nsRecords.sort((a, b) => a.host.localeCompare(b.host)),
      distinctAsnCount,
      singlePointOfFailure,
    },
  };
}
