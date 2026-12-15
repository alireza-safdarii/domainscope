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

export async function queryRdapDomain(
  apexDomain: string,
  signal?: AbortSignal,
): Promise<ProviderResult<RdapDomainData>> {
  const timestamp = new Date().toISOString();
  const url = `https://rdap.org/domain/${encodeURIComponent(apexDomain)}`;
  const res = await fetchJsonWithGuard<RawRdapResponse>(url, {
    headers: { Accept: 'application/rdap+json, application/json' },
    timeoutMs: 9000,
    maxRetries: 1,
    signal,
  });

  if (!res.ok || !res.data) {
    return {
      value: null,
      status: res.rateLimited ? 'unavailable' : 'error',
      source: 'RDAP.org',
      sourceUrl: url,
      timestamp,
      confidence: 'unknown',
      availability: res.rateLimited ? 'rate_limited' : 'error',
      error: res.error ?? 'RDAP domain lookup failed (TLD registry may not support CORS/RDAP).',
      evidence: [],
    };
  }

  const raw = res.data;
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

  const data: RdapDomainData = {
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
    rdapUrl: raw.links?.find((l) => l.rel === 'self')?.href ?? url,
  };

  return {
    value: data,
    status: 'ok',
    source: 'RDAP.org',
    sourceUrl: data.rdapUrl,
    timestamp,
    confidence: 'high',
    availability: 'available',
    evidence: [`RDAP response received for ${raw.ldhName ?? apexDomain}.`],
  };
}
