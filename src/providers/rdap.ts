import type { ProviderResult, RdapDomainData } from '@/types/intelligence';
import { fetchJsonWithGuard } from '@/utils/http';

interface RawRdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RawRdapEntity {
  roles?: string[];
  publicIds?: Array<{ type?: string; identifier?: string }>;
  vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
  entities?: RawRdapEntity[];
}

interface RawRdapNameserver {
  ldhName?: string;
}

interface RawRdapResponse {
  ldhName?: string;
  handle?: string;
  status?: string[];
  events?: RawRdapEvent[];
  nameservers?: RawRdapNameserver[];
  entities?: RawRdapEntity[];
  secureDNS?: { delegationSigned?: boolean };
  links?: Array<{ rel?: string; href?: string }>;
}

function extractVcardField(entity: RawRdapEntity, fieldName: string): string | undefined {
  const rows = entity.vcardArray?.[1];
  if (!Array.isArray(rows)) return undefined;
  for (const row of rows) {
    if (Array.isArray(row) && row[0] === fieldName && typeof row[3] === 'string') {
      const value = row[3].trim();
      if (value && !/redacted/i.test(value)) {
        return value;
      }
    }
  }
  return undefined;
}

interface NetworkCalcWhoisResponse {
  status?: string;
  hostname?: string;
  whois?: {
    domain_status?: string | null;
    registrar?: string | null;
    registrar_iana_id?: number | string | null;
    registry_domain_id?: string | null;
    registry_created_date?: string | null;
    registry_expiration_date?: string | null;
  } | null;
}

const DIRECT_TLD_RDAP_SERVERS: Record<string, string> = {
  com: 'https://rdap.verisign.com/com/v1/domain/',
  net: 'https://rdap.verisign.com/net/v1/domain/',
  org: 'https://rdap.publicinterestregistry.org/rdap/domain/',
};

function parseRdapPayload(
  raw: RawRdapResponse,
  fallbackUrl: string,
  apexDomain: string,
): RdapDomainData {
  const events = raw.events ?? [];
  const findEvent = (action: string) =>
    events.find((e) => e.eventAction?.toLowerCase() === action)?.eventDate;

  let registrar: string | undefined;
  let registrarIanaId: string | undefined;
  const publicContacts: Array<{ role: string; name?: string; organization?: string }> = [];

  for (const entity of raw.entities ?? []) {
    const roles = entity.roles ?? [];
    const fn = extractVcardField(entity, 'fn');
    const org = extractVcardField(entity, 'org');

    if (roles.includes('registrar')) {
      registrar = fn ?? org ?? registrar;
      registrarIanaId = entity.publicIds?.find((p) => p.type === 'IANA Registrar ID')?.identifier;
    } else if (fn || org) {
      publicContacts.push({
        role: roles[0] ?? 'contact',
        name: fn,
        organization: org,
      });
    }
  }

  const nameservers = (raw.nameservers ?? [])
    .map((ns) => ns.ldhName?.toLowerCase())
    .filter((ns): ns is string => Boolean(ns));

  return {
    ldhName: raw.ldhName,
    handle: raw.handle,
    registrar,
    registrarIanaId,
    registrationDate: findEvent('registration'),
    expirationDate: findEvent('expiration'),
    updatedDate: findEvent('last changed') ?? findEvent('last update of rdap database'),
    statuses: raw.status ?? [],
    nameservers,
    dnssecSigned: raw.secureDNS?.delegationSigned,
    publicContacts,
    rdapUrl: (raw.links?.find((l) => l.rel === 'self')?.href ?? fallbackUrl) || apexDomain,
  };
}

export async function queryRdapDomain(
  apexDomain: string,
  signal?: AbortSignal,
): Promise<ProviderResult<RdapDomainData>> {
  const timestamp = new Date().toISOString();
  const url = `https://rdap.org/domain/${encodeURIComponent(apexDomain)}`;
  const tld = apexDomain.split('.').pop()?.toLowerCase() ?? '';

  const res = await fetchJsonWithGuard<RawRdapResponse>(url, {
    headers: { Accept: 'application/rdap+json, application/json' },
    timeoutMs: 9000,
    maxRetries: 1,
    signal,
  });

  if (res.ok && res.data) {
    const data = parseRdapPayload(res.data, url, apexDomain);
    return {
      value: data,
      status: 'ok',
      source: 'RDAP.org',
      sourceUrl: data.rdapUrl,
      timestamp,
      confidence: 'high',
      availability: 'available',
      evidence: [`RDAP response received for ${res.data.ldhName ?? apexDomain}.`],
    };
  }

  // Fallback 1: Direct CORS-enabled TLD registry RDAP when rdap.org is blocked/unreachable
  const directBase = DIRECT_TLD_RDAP_SERVERS[tld];
  if (directBase && res.status !== 404) {
    const directUrl = `${directBase}${encodeURIComponent(apexDomain)}`;
    const directRes = await fetchJsonWithGuard<RawRdapResponse>(directUrl, {
      headers: { Accept: 'application/rdap+json, application/json' },
      timeoutMs: 8000,
      maxRetries: 0,
      signal,
    });
    if (directRes.ok && directRes.data) {
      const data = parseRdapPayload(directRes.data, directUrl, apexDomain);
      return {
        value: data,
        status: 'ok',
        source: `Direct Registry RDAP (.${tld})`,
        sourceUrl: data.rdapUrl,
        timestamp,
        confidence: 'high',
        availability: 'available',
        evidence: [
          `Direct registry RDAP response received for ${directRes.data.ldhName ?? apexDomain}.`,
        ],
      };
    }
  }

  // Fallback 2: NetworkCalc CORS WHOIS endpoint
  const whoisUrl = `https://networkcalc.com/api/dns/whois/${encodeURIComponent(apexDomain)}`;
  const whoisRes = await fetchJsonWithGuard<NetworkCalcWhoisResponse>(whoisUrl, {
    timeoutMs: 7500,
    maxRetries: 0,
    signal,
  });
  const w = whoisRes.data?.whois;
  const hasWhoisData = Boolean(
    whoisRes.ok &&
    whoisRes.data?.status === 'OK' &&
    w &&
    (w.registrar || w.registry_created_date || w.registry_expiration_date || w.domain_status),
  );

  if (hasWhoisData && w) {
    const data: RdapDomainData = {
      ldhName: apexDomain.toUpperCase(),
      handle: w.registry_domain_id ?? undefined,
      registrar: w.registrar ?? undefined,
      registrarIanaId: w.registrar_iana_id ? String(w.registrar_iana_id) : undefined,
      registrationDate: w.registry_created_date ?? undefined,
      expirationDate: w.registry_expiration_date ?? undefined,
      statuses: w.domain_status ? [w.domain_status] : [],
      nameservers: [],
      publicContacts: [],
      rdapUrl: whoisUrl,
    };
    return {
      value: data,
      status: 'ok',
      source: 'NetworkCalc WHOIS API',
      sourceUrl: whoisUrl,
      timestamp,
      confidence: 'medium',
      availability: 'available',
      evidence: [`WHOIS registration metadata retrieved for ${apexDomain} via NetworkCalc.`],
    };
  }

  const unavailableRegistry = res.status === 404;
  return {
    value: null,
    status: unavailableRegistry ? 'unavailable' : res.rateLimited ? 'unavailable' : 'error',
    source: 'RDAP.org / Registry RDAP / NetworkCalc WHOIS',
    sourceUrl: url,
    timestamp,
    confidence: 'unknown',
    availability: unavailableRegistry
      ? 'unavailable_browser_limitation'
      : res.rateLimited
        ? 'rate_limited'
        : 'error',
    error: unavailableRegistry
      ? `The .${tld || 'target'} registry does not publish a public RDAP server or browser-accessible WHOIS JSON (legacy port-43 WHOIS cannot run directly in browser JavaScript).`
      : (res.error ?? 'RDAP & WHOIS domain lookups failed or were unreachable.'),
    evidence: [],
  };
}
