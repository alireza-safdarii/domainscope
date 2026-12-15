import type { HistoricalEvent, IpIntelligenceData, ProviderResult } from '@/types/intelligence';
import { queryPtrRecord } from '@/providers/google-dns';
import { fetchJsonWithGuard } from '@/utils/http';

interface RipeNetworkInfo {
  data?: { asns?: string[]; prefix?: string };
}

interface RipeRpki {
  data?: { status?: string };
}

interface RipeRoutingStatus {
  data?: {
    first_seen?: { time?: string; origin?: string };
    last_seen?: { time?: string; origin?: string };
    visibility?: { v4?: { total_ris_peers?: number; ris_peers_seeing?: number } };
  };
}

interface RipeAbuseContact {
  data?: { abuse_contacts?: string[] };
}

interface RipeAsOverview {
  data?: { holder?: string; announced?: boolean };
}

interface RipeRoutingHistory {
  data?: {
    by_origin?: Array<{
      origin?: string;
      prefixes?: Array<{
        prefix?: string;
        timelines?: Array<{ starttime?: string; endtime?: string }>;
      }>;
    }>;
  };
}

interface GeoJsResponse {
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  latitude?: string;
  longitude?: string;
  organization_name?: string;
  asn?: number;
}

interface IpWhoIsResponse {
  success?: boolean;
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  connection?: { asn?: number; org?: string; isp?: string };
}

interface InternetDbResponse {
  ip?: string;
  ports?: number[];
  cpes?: string[];
  hostnames?: string[];
  tags?: string[];
  vulns?: string[];
}

interface RdapIpResponse {
  name?: string;
  handle?: string;
  country?: string;
  startAddress?: string;
  endAddress?: string;
}

export async function querySingleIpIntelligence(
  ip: string,
  signal?: AbortSignal,
): Promise<{ intel: IpIntelligenceData; routingHistory: HistoricalEvent[] }> {
  const version: 4 | 6 = ip.includes(':') ? 6 : 4;
  const sources = new Set<string>();
  const routingHistory: HistoricalEvent[] = [];

  const [ptrRes, netInfoRes, geoJsRes, ipWhoRes, internetDbRes, abuseRes, rdapIpRes] =
    await Promise.allSettled([
      queryPtrRecord(ip, signal),
      fetchJsonWithGuard<RipeNetworkInfo>(
        `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`,
        { timeoutMs: 7500, signal },
      ),
      fetchJsonWithGuard<GeoJsResponse>(
        `https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`,
        { timeoutMs: 7000, signal },
      ),
      fetchJsonWithGuard<IpWhoIsResponse>(`https://ipwho.is/${encodeURIComponent(ip)}`, {
        timeoutMs: 7000,
        signal,
      }),
      fetchJsonWithGuard<InternetDbResponse>(
        `https://internetdb.shodan.io/${encodeURIComponent(ip)}`,
        { timeoutMs: 7000, maxRetries: 0, signal },
      ),
      fetchJsonWithGuard<RipeAbuseContact>(
        `https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodeURIComponent(ip)}`,
        { timeoutMs: 7500, signal },
      ),
      fetchJsonWithGuard<RdapIpResponse>(`https://rdap.db.ripe.net/ip/${encodeURIComponent(ip)}`, {
        headers: { Accept: 'application/rdap+json, application/json' },
        timeoutMs: 6500,
        maxRetries: 0,
        signal,
      }),
    ]);

  let asn: number | undefined;
  let prefix: string | undefined;
  if (netInfoRes.status === 'fulfilled' && netInfoRes.value.ok && netInfoRes.value.data?.data) {
    sources.add('RIPEstat');
    const firstAsn = netInfoRes.value.data.data.asns?.[0];
    if (firstAsn) {
      const parsedAsn = Number.parseInt(firstAsn.replace(/^AS/i, ''), 10);
      if (!Number.isNaN(parsedAsn)) asn = parsedAsn;
    }
    prefix = netInfoRes.value.data.data.prefix;
  }

  let country: string | undefined;
  let countryCode: string | undefined;
  let region: string | undefined;
  let city: string | undefined;
  let latitude: number | undefined;
  let longitude: number | undefined;
  let isp: string | undefined;
  let organization: string | undefined;

  if (ipWhoRes.status === 'fulfilled' && ipWhoRes.value.ok && ipWhoRes.value.data?.success) {
    sources.add('ipwho.is');
    const d = ipWhoRes.value.data;
    country = d.country;
    countryCode = d.country_code;
    region = d.region;
    city = d.city;
    latitude = d.latitude;
    longitude = d.longitude;
    isp = d.connection?.isp;
    organization = d.connection?.org;
    if (!asn && d.connection?.asn) asn = d.connection.asn;
  }

  if (geoJsRes.status === 'fulfilled' && geoJsRes.value.ok && geoJsRes.value.data) {
    sources.add('GeoJS');
    const g = geoJsRes.value.data;
    country = country ?? g.country;
    countryCode = countryCode ?? g.country_code;
    region = region ?? g.region;
    city = city ?? g.city;
    if (latitude === undefined && g.latitude) latitude = Number.parseFloat(g.latitude);
    if (longitude === undefined && g.longitude) longitude = Number.parseFloat(g.longitude);
    organization = organization ?? g.organization_name;
    if (!asn && g.asn) asn = g.asn;
  }

  let asnName: string | undefined;
  let rpkiStatus: IpIntelligenceData['rpkiStatus'];
  let bgpAnnounced: boolean | null = null;

  if (asn && prefix) {
    const [rpkiRes, asRes, routingRes, histRes] = await Promise.allSettled([
      fetchJsonWithGuard<RipeRpki>(
        `https://stat.ripe.net/data/rpki-validation/data.json?resource=${asn}&prefix=${encodeURIComponent(prefix)}`,
        { timeoutMs: 7000, signal },
      ),
      fetchJsonWithGuard<RipeAsOverview>(
        `https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`,
        { timeoutMs: 7000, signal },
      ),
      fetchJsonWithGuard<RipeRoutingStatus>(
        `https://stat.ripe.net/data/routing-status/data.json?resource=${encodeURIComponent(prefix)}`,
        { timeoutMs: 7000, signal },
      ),
      fetchJsonWithGuard<RipeRoutingHistory>(
        `https://stat.ripe.net/data/routing-history/data.json?resource=${encodeURIComponent(prefix)}`,
        { timeoutMs: 7500, signal },
      ),
    ]);

    if (rpkiRes.status === 'fulfilled' && rpkiRes.value.ok && rpkiRes.value.data?.data?.status) {
      sources.add('RIPEstat RPKI');
      const s = rpkiRes.value.data.data.status.toLowerCase();
      if (s === 'valid' || s === 'invalid' || s === 'unknown') {
        rpkiStatus = s;
      } else {
        rpkiStatus = 'not_found';
      }
    }

    if (asRes.status === 'fulfilled' && asRes.value.ok && asRes.value.data?.data) {
      asnName = asRes.value.data.data.holder;
      if (typeof asRes.value.data.data.announced === 'boolean') {
        bgpAnnounced = asRes.value.data.data.announced;
      }
    }

    if (routingRes.status === 'fulfilled' && routingRes.value.ok && routingRes.value.data?.data) {
      const seeing = routingRes.value.data.data.visibility?.v4?.ris_peers_seeing;
      if (typeof seeing === 'number') {
        bgpAnnounced = seeing > 0;
      }
    }

    if (histRes.status === 'fulfilled' && histRes.value.ok && histRes.value.data?.data?.by_origin) {
      for (const item of histRes.value.data.data.by_origin.slice(0, 6)) {
        const originAsn = item.origin ? `AS${item.origin}` : 'Unknown ASN';
        for (const p of (item.prefixes ?? []).slice(0, 3)) {
          const latest = p.timelines?.[p.timelines.length - 1];
          if (latest?.starttime) {
            routingHistory.push({
              category: 'BGP Routing',
              timestamp: latest.starttime,
              summary: `Prefix ${p.prefix ?? prefix} announced by ${originAsn}`,
              details: latest.endtime
                ? `Observed window: ${latest.starttime} to ${latest.endtime}`
                : undefined,
              source: 'RIPEstat Routing History',
            });
          }
        }
      }
    }
  }

  let openPorts: number[] = [];
  let cpes: string[] = [];
  let cves: string[] = [];
  let tags: string[] = [];
  let hostnames: string[] = [];

  if (internetDbRes.status === 'fulfilled' && internetDbRes.value.ok && internetDbRes.value.data) {
    sources.add('Shodan InternetDB');
    const idb = internetDbRes.value.data;
    openPorts = idb.ports ?? [];
    cpes = idb.cpes ?? [];
    cves = idb.vulns ?? [];
    tags = idb.tags ?? [];
    hostnames = idb.hostnames ?? [];
  }

  const reverseDns = ptrRes.status === 'fulfilled' ? ptrRes.value : [];
  if (reverseDns.length > 0) sources.add('Google DoH PTR');

  const abuseContacts =
    abuseRes.status === 'fulfilled' && abuseRes.value.ok
      ? (abuseRes.value.data?.data?.abuse_contacts ?? [])
      : [];

  let rir: string | undefined;
  if (rdapIpRes.status === 'fulfilled' && rdapIpRes.value.ok && rdapIpRes.value.data) {
    sources.add('RIPE RDAP');
    rir = rdapIpRes.value.data.name;
    organization = organization ?? rdapIpRes.value.data.name;
  }

  return {
    intel: {
      ip,
      version,
      reverseDns,
      country,
      countryCode,
      region,
      city,
      latitude,
      longitude,
      isp,
      organization: organization ?? asnName,
      asn,
      asnName,
      prefix,
      rir,
      abuseContacts,
      rpkiStatus,
      bgpAnnounced,
      openPorts,
      cpes,
      cves,
      tags,
      hostnames,
      sources: Array.from(sources),
    },
    routingHistory,
  };
}

export async function queryIpBundle(
  ips: string[],
  signal?: AbortSignal,
): Promise<{ result: ProviderResult<IpIntelligenceData[]>; routingHistory: HistoricalEvent[] }> {
  const timestamp = new Date().toISOString();
  const uniqueIps = Array.from(new Set(ips)).slice(0, 6);

  if (uniqueIps.length === 0) {
    return {
      result: {
        value: [],
        status: 'unavailable',
        source: 'RIPEstat / GeoJS / ipwho.is / Shodan InternetDB',
        timestamp,
        confidence: 'unknown',
        availability: 'unavailable_browser_limitation',
        error: 'No resolved IPv4/IPv6 addresses available for IP intelligence enrichment.',
        evidence: [],
      },
      routingHistory: [],
    };
  }

  const settled = await Promise.allSettled(
    uniqueIps.map((ip) => querySingleIpIntelligence(ip, signal)),
  );

  const items: IpIntelligenceData[] = [];
  const history: HistoricalEvent[] = [];
  for (const outcome of settled) {
    if (outcome.status === 'fulfilled') {
      items.push(outcome.value.intel);
      history.push(...outcome.value.routingHistory);
    }
  }

  return {
    result: {
      value: items,
      status: items.length > 0 ? 'ok' : 'error',
      source: 'RIPEstat + Shodan InternetDB + GeoJS / ipwho.is',
      sourceUrl: 'https://stat.ripe.net/',
      timestamp,
      confidence: items.length > 0 ? 'high' : 'unknown',
      availability: items.length > 0 ? 'available' : 'error',
      evidence: items.map(
        (item) =>
          `${item.ip}: ${item.asn ? `AS${item.asn}` : 'ASN unknown'}${item.prefix ? ` (${item.prefix})` : ''}`,
      ),
    },
    routingHistory: history,
  };
}
