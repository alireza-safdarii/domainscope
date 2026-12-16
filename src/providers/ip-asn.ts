import type { HistoricalEvent, IpIntelligenceData, ProviderResult } from '@/types/intelligence';
import { queryPtrRecord } from '@/providers/google-dns';
import { fetchJsonWithGuard, fetchTextWithGuard } from '@/utils/http';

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

interface OnionooResponse {
  relays?: Array<{
    nickname?: string;
    running?: boolean;
    flags?: string[];
    exit_probability?: number;
  }>;
}

interface PeeringDbResponse {
  data?: Array<{
    name?: string;
    info_type?: string;
    info_traffic?: string;
    info_scope?: string;
    looking_glass?: string;
    policy_general?: string;
  }>;
}

interface RipeAnnouncedPrefixesResponse {
  data?: {
    prefixes?: Array<{ prefix?: string }>;
  };
}

interface RipeRoutingConsistencyResponse {
  data?: {
    exports?: Array<{ in_bgp?: boolean; in_whois?: boolean }>;
    prefixes?: Array<{ in_bgp?: boolean; in_whois?: boolean }>;
  };
}

interface RipeAsnNeighboursResponse {
  data?: {
    neighbour_counts?: { left?: number; right?: number; uncertain?: number };
    neighbours?: Array<{ asn?: number; type?: string; power?: number }>;
  };
}

interface RipeMaxMindGeoResponse {
  data?: {
    located_resources?: Array<{
      locations?: Array<{
        country?: string;
        city?: string;
        latitude?: number;
        longitude?: number;
      }>;
    }>;
  };
}

interface RipeWhoisResponse {
  data?: {
    records?: Array<Array<{ key?: string; value?: string }>>;
  };
}

export function parseHackerTargetReverseIp(raw: string): {
  domains: string[];
  status: 'ok' | 'rate_limited' | 'none' | 'error';
} {
  const trimmed = raw.trim();
  if (!trimmed) return { domains: [], status: 'none' };
  if (/API count exceeded/i.test(trimmed)) {
    return { domains: [], status: 'rate_limited' };
  }
  if (/No DNS A records found/i.test(trimmed)) {
    return { domains: [], status: 'none' };
  }
  if (/^error\b/i.test(trimmed)) {
    return { domains: [], status: 'error' };
  }

  const HOST_REGEX = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\.[a-z]{2,}$/i;
  const domains = Array.from(
    new Set(
      trimmed
        .split(/\r?\n/)
        .map((line) => line.trim().toLowerCase().replace(/\.$/, ''))
        .filter((line) => HOST_REGEX.test(line)),
    ),
  );
  return { domains, status: domains.length > 0 ? 'ok' : 'none' };
}

export async function querySingleIpIntelligence(
  ip: string,
  signal?: AbortSignal,
  includeReverseIp = true,
): Promise<{ intel: IpIntelligenceData; routingHistory: HistoricalEvent[] }> {
  const version: 4 | 6 = ip.includes(':') ? 6 : 4;
  const sources = new Set<string>();
  const routingHistory: HistoricalEvent[] = [];

  const [
    ptrRes,
    netInfoRes,
    geoJsRes,
    maxMindRes,
    internetDbRes,
    abuseRes,
    onionooRes,
    whoisRes,
    reverseIpRes,
  ] = await Promise.allSettled([
    queryPtrRecord(ip, signal),
    fetchJsonWithGuard<RipeNetworkInfo>(
      `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`,
      { timeoutMs: 9000, signal },
    ),
    fetchJsonWithGuard<GeoJsResponse>(
      `https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`,
      { timeoutMs: 7000, signal },
    ),
    fetchJsonWithGuard<RipeMaxMindGeoResponse>(
      `https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=${encodeURIComponent(ip)}`,
      { timeoutMs: 7500, maxRetries: 0, signal },
    ),
    fetchJsonWithGuard<InternetDbResponse>(
      `https://internetdb.shodan.io/${encodeURIComponent(ip)}`,
      { timeoutMs: 7000, maxRetries: 0, signal },
    ),
    fetchJsonWithGuard<RipeAbuseContact>(
      `https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodeURIComponent(ip)}`,
      { timeoutMs: 9000, signal },
    ),
    fetchJsonWithGuard<OnionooResponse>(
      `https://onionoo.torproject.org/details?search=${encodeURIComponent(ip)}`,
      { timeoutMs: 6500, maxRetries: 0, signal },
    ),
    fetchJsonWithGuard<RipeWhoisResponse>(
      `https://stat.ripe.net/data/whois/data.json?resource=${encodeURIComponent(ip)}`,
      { timeoutMs: 7500, maxRetries: 0, signal },
    ),
    includeReverseIp
      ? fetchTextWithGuard(
          `https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(ip)}`,
          { timeoutMs: 7000, maxRetries: 0, signal },
        )
      : Promise.resolve({ ok: false, status: null, data: null }),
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

  if (geoJsRes.status === 'fulfilled' && geoJsRes.value.ok && geoJsRes.value.data) {
    sources.add('GeoJS');
    const g = geoJsRes.value.data;
    country = g.country;
    countryCode = g.country_code;
    region = g.region;
    city = g.city;
    if (g.latitude) latitude = Number.parseFloat(g.latitude);
    if (g.longitude) longitude = Number.parseFloat(g.longitude);
    organization = g.organization_name;
    if (!asn && g.asn) asn = g.asn;
  } else {
    const ipWhoFallback = await fetchJsonWithGuard<IpWhoIsResponse>(
      `https://ipwho.is/${encodeURIComponent(ip)}`,
      { timeoutMs: 7000, maxRetries: 0, signal },
    );
    if (ipWhoFallback.ok && ipWhoFallback.data?.success) {
      sources.add('ipwho.is');
      const d = ipWhoFallback.data;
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
  }

  // Enrich missing city / countryCode / coordinates from RIPEstat MaxMind Geo Lite
  if (maxMindRes.status === 'fulfilled' && maxMindRes.value.ok) {
    const loc = maxMindRes.value.data?.data?.located_resources?.[0]?.locations?.[0];
    if (loc) {
      sources.add('RIPEstat MaxMind');
      if (!countryCode && loc.country) countryCode = loc.country;
      if (!country && loc.country) country = loc.country;
      if (!city && loc.city) city = loc.city;
      if (latitude === undefined && typeof loc.latitude === 'number') latitude = loc.latitude;
      if (longitude === undefined && typeof loc.longitude === 'number') longitude = loc.longitude;
    }
  }

  let rirWhois: IpIntelligenceData['rirWhois'];
  if (whoisRes.status === 'fulfilled' && whoisRes.value.ok && whoisRes.value.data?.data?.records) {
    const flattened = whoisRes.value.data.data.records.flat();
    const findVal = (key: string) =>
      flattened.find((r) => r.key?.toLowerCase() === key)?.value?.trim();
    const mntBy = Array.from(
      new Set(
        flattened
          .filter(
            (r): r is { key: string; value: string } =>
              r.key?.toLowerCase() === 'mnt-by' && typeof r.value === 'string',
          )
          .map((r) => r.value.trim()),
      ),
    );
    const netname = findVal('netname');
    const descr = findVal('descr');
    const whoisCountry = findVal('country');
    const inetnum = findVal('inetnum') ?? findVal('inet6num');
    if (netname || descr || inetnum || whoisCountry) {
      rirWhois = { netname, descr, country: whoisCountry, inetnum, mntBy };
      if (!countryCode && whoisCountry) countryCode = whoisCountry;
    }
  }

  let asnName: string | undefined;
  let rpkiStatus: IpIntelligenceData['rpkiStatus'];
  let bgpAnnounced: boolean | null = null;
  let peeringDb: IpIntelligenceData['peeringDb'];
  let announcedPrefixCount: number | undefined;
  let announcedPrefixesSample: string[] | undefined;
  let routingConsistencyOk: boolean | null = null;
  let asnNeighbours: IpIntelligenceData['asnNeighbours'];

  if (asn && prefix) {
    const [
      rpkiRes,
      asRes,
      routingRes,
      histRes,
      peeringDbRes,
      announcedRes,
      consistencyRes,
      neighboursRes,
    ] = await Promise.allSettled([
      fetchJsonWithGuard<RipeRpki>(
        `https://stat.ripe.net/data/rpki-validation/data.json?resource=${asn}&prefix=${encodeURIComponent(prefix)}`,
        { timeoutMs: 7000, signal },
      ),
      fetchJsonWithGuard<RipeAsOverview>(
        `https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`,
        { timeoutMs: 9000, signal },
      ),
      fetchJsonWithGuard<RipeRoutingStatus>(
        `https://stat.ripe.net/data/routing-status/data.json?resource=${encodeURIComponent(prefix)}`,
        { timeoutMs: 7000, signal },
      ),
      fetchJsonWithGuard<RipeRoutingHistory>(
        `https://stat.ripe.net/data/routing-history/data.json?resource=${encodeURIComponent(prefix)}`,
        { timeoutMs: 7500, signal },
      ),
      fetchJsonWithGuard<PeeringDbResponse>(`https://www.peeringdb.com/api/net?asn=${asn}`, {
        timeoutMs: 6500,
        maxRetries: 0,
        signal,
      }),
      fetchJsonWithGuard<RipeAnnouncedPrefixesResponse>(
        `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${asn}`,
        { timeoutMs: 6500, maxRetries: 0, signal },
      ),
      fetchJsonWithGuard<RipeRoutingConsistencyResponse>(
        `https://stat.ripe.net/data/as-routing-consistency/data.json?resource=AS${asn}`,
        { timeoutMs: 6500, maxRetries: 0, signal },
      ),
      fetchJsonWithGuard<RipeAsnNeighboursResponse>(
        `https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${asn}`,
        { timeoutMs: 6500, maxRetries: 0, signal },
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

    if (
      peeringDbRes.status === 'fulfilled' &&
      peeringDbRes.value.ok &&
      peeringDbRes.value.data?.data?.[0]
    ) {
      sources.add('PeeringDB');
      const p = peeringDbRes.value.data.data[0];
      peeringDb = {
        name: p.name,
        infoType: p.info_type || undefined,
        infoTraffic: p.info_traffic || undefined,
        infoScope: p.info_scope || undefined,
        lookingGlass: p.looking_glass || undefined,
        policyGeneral: p.policy_general || undefined,
      };
    }

    if (
      announcedRes.status === 'fulfilled' &&
      announcedRes.value.ok &&
      announcedRes.value.data?.data?.prefixes
    ) {
      const list = announcedRes.value.data.data.prefixes
        .map((x) => x.prefix)
        .filter((x): x is string => Boolean(x));
      announcedPrefixCount = list.length;
      announcedPrefixesSample = list.slice(0, 6);
    }

    if (
      consistencyRes.status === 'fulfilled' &&
      consistencyRes.value.ok &&
      consistencyRes.value.data?.data?.prefixes
    ) {
      const items = consistencyRes.value.data.data.prefixes;
      if (items.length > 0) {
        routingConsistencyOk = items.every((p) => p.in_bgp === p.in_whois || p.in_whois);
      }
    }

    if (
      neighboursRes.status === 'fulfilled' &&
      neighboursRes.value.ok &&
      neighboursRes.value.data?.data?.neighbours
    ) {
      const list = neighboursRes.value.data.data.neighbours;
      const numericNeighbours = list.filter(
        (n): n is { asn: number; type?: string; power?: number } => typeof n.asn === 'number',
      );
      const left = numericNeighbours.filter((n) => n.type === 'left').map((n) => n.asn);
      const right = numericNeighbours.filter((n) => n.type === 'right').map((n) => n.asn);
      const peers = numericNeighbours
        .filter(
          (n): n is { asn: number; type: string; power?: number } => typeof n.type === 'string',
        )
        .sort((a, b) => (b.power ?? 0) - (a.power ?? 0))
        .slice(0, 12)
        .map((n) => ({
          asn: n.asn,
          type:
            n.type === 'left'
              ? ('left' as const)
              : n.type === 'right'
                ? ('right' as const)
                : ('uncertain' as const),
          power: n.power ?? 0,
        }));
      asnNeighbours = {
        left: Array.from(new Set(left)).slice(0, 10),
        right: Array.from(new Set(right)).slice(0, 15),
        uncertain: neighboursRes.value.data.data.neighbour_counts?.uncertain ?? 0,
        peers,
      };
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

  const rir: string | undefined = undefined;

  let torRelay: IpIntelligenceData['torRelay'];
  if (onionooRes.status === 'fulfilled' && onionooRes.value.ok && onionooRes.value.data?.relays) {
    sources.add('Tor Onionoo');
    const relay = onionooRes.value.data.relays[0];
    if (relay) {
      const flags = relay.flags ?? [];
      torRelay = {
        running: Boolean(relay.running),
        isExit: flags.includes('Exit') || (relay.exit_probability ?? 0) > 0,
        flags,
        nickname: relay.nickname,
      };
    }
  }

  const coHostedMap = new Map<string, string>();
  let reverseIpStatus: IpIntelligenceData['reverseIpStatus'] = 'none';

  if (reverseIpRes.status === 'fulfilled' && reverseIpRes.value.ok && reverseIpRes.value.data) {
    const parsedRev = parseHackerTargetReverseIp(reverseIpRes.value.data);
    reverseIpStatus = parsedRev.status;
    if (parsedRev.domains.length > 0) {
      sources.add('HackerTarget Reverse IP');
      for (const d of parsedRev.domains.slice(0, 60)) {
        coHostedMap.set(d, 'HackerTarget Reverse IP');
      }
    }
  }

  for (const h of hostnames) {
    const clean = h.trim().toLowerCase().replace(/\.$/, '');
    if (clean && !coHostedMap.has(clean)) {
      coHostedMap.set(clean, 'Shodan InternetDB');
    }
  }
  for (const ptr of reverseDns) {
    const clean = ptr.trim().toLowerCase().replace(/\.$/, '');
    if (clean && !coHostedMap.has(clean)) {
      coHostedMap.set(clean, 'PTR Record');
    }
  }

  const coHostedDomains = Array.from(coHostedMap.entries()).map(([domain, source]) => ({
    domain,
    source,
  }));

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
      coHostedDomains,
      reverseIpStatus,
      torRelay,
      peeringDb,
      announcedPrefixCount,
      announcedPrefixesSample,
      routingConsistencyOk,
      asnNeighbours,
      rirWhois,
      sources: Array.from(sources),
    },
    routingHistory,
  };
}

export async function queryIpBundle(
  ips: string[],
  signal?: AbortSignal,
  options: { maxIps?: number; reverseIpLimit?: number } = {},
): Promise<{ result: ProviderResult<IpIntelligenceData[]>; routingHistory: HistoricalEvent[] }> {
  const timestamp = new Date().toISOString();
  const maxIps = options.maxIps ?? 15;
  const reverseIpLimit = options.reverseIpLimit ?? 3;
  const uniqueIps = Array.from(new Set(ips)).slice(0, maxIps);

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
    uniqueIps.map((ip, idx) => querySingleIpIntelligence(ip, signal, idx < reverseIpLimit)),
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
