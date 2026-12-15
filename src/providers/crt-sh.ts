import type { CertTransparencyEntry, ProviderResult } from '@/types/intelligence';
import { fetchJsonWithGuard } from '@/utils/http';

interface CertSpotterIssuance {
  id: string;
  tbs_sha256?: string;
  cert_sha256?: string;
  dns_names?: string[];
  not_before?: string;
  not_after?: string;
  issuer?: { friendly_name?: string; name?: string };
}

interface CrtShEntry {
  id: number;
  issuer_ca_id?: number;
  issuer_name?: string;
  common_name?: string;
  name_value?: string;
  not_before?: string;
  not_after?: string;
  serial_number?: string;
}

function parseIssuerCommonName(issuer: string): string {
  const oMatch = issuer.match(/O=([^,]+)/);
  const cnMatch = issuer.match(/CN=([^,]+)/);
  if (oMatch?.[1] && cnMatch?.[1]) {
    return `${oMatch[1].trim()} (${cnMatch[1].trim()})`;
  }
  return cnMatch?.[1]?.trim() ?? oMatch?.[1]?.trim() ?? issuer;
}

export async function queryCertificateTransparency(
  apexDomain: string,
  signal?: AbortSignal,
): Promise<ProviderResult<CertTransparencyEntry[]>> {
  const timestamp = new Date().toISOString();
  const certSpotterUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(apexDomain)}&include_subdomains=true&expand=dns_names&expand=issuer`;
  const crtShUrl = `https://crt.sh/?q=${encodeURIComponent(apexDomain)}&output=json`;

  const [csResult, crtResult] = await Promise.allSettled([
    fetchJsonWithGuard<CertSpotterIssuance[]>(certSpotterUrl, {
      timeoutMs: 9000,
      maxRetries: 0,
      signal,
    }),
    fetchJsonWithGuard<CrtShEntry[]>(crtShUrl, {
      timeoutMs: 8500,
      maxRetries: 0,
      signal,
    }),
  ]);

  const entries: CertTransparencyEntry[] = [];
  const seenKeys = new Set<string>();
  const sources: string[] = [];
  const errors: string[] = [];

  if (csResult.status === 'fulfilled' && csResult.value.ok && Array.isArray(csResult.value.data)) {
    sources.push('SSLMate Cert Spotter');
    for (const item of csResult.value.data.slice(0, 120)) {
      const names = (item.dns_names ?? []).map((n) => n.toLowerCase());
      const key = item.cert_sha256 ?? item.tbs_sha256 ?? `cs-${item.id}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      entries.push({
        id: `cs-${item.id}`,
        issuerName: item.issuer?.friendly_name ?? item.issuer?.name ?? 'Unknown Issuer',
        commonName: names[0],
        dnsNames: names,
        notBefore: item.not_before,
        notAfter: item.not_after,
        sha256Fingerprint: item.cert_sha256,
        isWildcard: names.some((n) => n.startsWith('*.')),
        source: 'SSLMate Cert Spotter',
      });
    }
  } else if (csResult.status === 'fulfilled' && csResult.value.error) {
    errors.push(`Cert Spotter: ${csResult.value.error}`);
  }

  if (
    crtResult.status === 'fulfilled' &&
    crtResult.value.ok &&
    Array.isArray(crtResult.value.data)
  ) {
    sources.push('crt.sh');
    for (const row of crtResult.value.data.slice(0, 150)) {
      const names = (row.name_value ?? row.common_name ?? '')
        .split(/\r?\n/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      const dedupeKey = row.serial_number ?? `crt-${row.id}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);
      entries.push({
        id: `crt-${row.id}`,
        issuerName: row.issuer_name ? parseIssuerCommonName(row.issuer_name) : 'Unknown Issuer',
        commonName: row.common_name?.toLowerCase(),
        dnsNames: Array.from(new Set(names)),
        notBefore: row.not_before,
        notAfter: row.not_after,
        serialNumber: row.serial_number,
        isWildcard: names.some((n) => n.startsWith('*.')),
        source: 'crt.sh',
      });
    }
  } else if (crtResult.status === 'fulfilled' && crtResult.value.error) {
    errors.push(`crt.sh: ${crtResult.value.error}`);
  }

  if (sources.length === 0) {
    const rateLimited =
      (csResult.status === 'fulfilled' && csResult.value.rateLimited) ||
      (crtResult.status === 'fulfilled' && crtResult.value.rateLimited);
    return {
      value: null,
      status: rateLimited ? 'unavailable' : 'error',
      source: 'Cert Spotter / crt.sh',
      sourceUrl: 'https://crt.sh/',
      timestamp,
      confidence: 'unknown',
      availability: rateLimited ? 'rate_limited' : 'error',
      error: errors.join(' | ') || 'Certificate Transparency lookup failed.',
      evidence: [],
    };
  }

  // Sort newest first
  entries.sort((a, b) => {
    const ta = a.notBefore ? Date.parse(a.notBefore) : 0;
    const tb = b.notBefore ? Date.parse(b.notBefore) : 0;
    return tb - ta;
  });

  return {
    value: entries,
    status: errors.length > 0 ? 'partial' : 'ok',
    source: sources.join(' + '),
    sourceUrl: 'https://sslmate.com/certspotter/',
    timestamp,
    confidence: 'high',
    availability: 'available',
    evidence: [
      `Retrieved ${entries.length} Certificate Transparency record(s) from ${sources.join(' & ')}.`,
      ...(errors.length > 0 ? [`Fallback notice: ${errors.join(' | ')}`] : []),
    ],
  };
}
