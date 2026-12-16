import { UNAVAILABLE_PROVIDER_DISCLOSURES } from '@/config/providers';
import { evaluateDomainHealth } from '@/modules/health/evaluate-health';
import { auditDnsSecurity } from '@/modules/osint/dns-audit';
import {
  analyzeEmailInfrastructure,
  type EmailAnalysisResult,
} from '@/modules/osint/email-analysis';
import { detectPassiveOriginExposure } from '@/modules/osint/origin-exposure';
import { buildRelationshipGraph } from '@/modules/osint/relationship-graph';
import { analyzePassiveSubdomains, type SubdomainBundle } from '@/modules/osint/subdomain-analysis';
import { analyzeTyposquats } from '@/modules/osint/typosquat-analysis';
import {
  enrichCvesWithEpssAndCircl,
  queryHackerTargetHostSearch,
  queryHibpBreachesCatalog,
  queryTrancoRank,
  queryWaybackSnapshot,
  type HostSearchEntry,
} from '@/providers/enrichment';
import { queryCertificateTransparency } from '@/providers/crt-sh';
import { queryAllDomainDns } from '@/providers/google-dns';
import { queryIpBundle } from '@/providers/ip-asn';
import {
  buildInitialHostTechMatrix,
  fetchLiveHttpHeaders,
  queryGitHubPublicMentions,
  queryNvdOrCirclProductCves,
  queryXposedOrNotEmails,
  runDistributedNetworkCheck,
  scanHostTechLanguageAndCves,
} from '@/providers/live-recon';
import { queryMdnObservatory } from '@/providers/observatory';
import { queryRdapDomain } from '@/providers/rdap';
import { queryThreatAndReputation } from '@/providers/reputation';
import {
  detectTechnologiesAndRelationships,
  parseHttpHeadersForTechnologies,
} from '@/providers/technology';
import type {
  BreachFinding,
  CertTransparencyEntry,
  CveEnrichmentInfo,
  DistributedCheckReport,
  DnsAuditResult,
  DnsQueryBundle,
  DomainScopeAnalysis,
  EmailBreachExposure,
  GitHubRepoMention,
  HistoricalEvent,
  HostTechCveEntry,
  LiveHttpHeaderSnapshot,
  ModuleLoadStatus,
  ObservatoryData,
  ProviderResult,
  RdapDomainData,
  SectionId,
  SubdomainFinding,
  ThreatFinding,
  TrancoRankInfo,
  TyposquatFinding,
  ValidatedTarget,
} from '@/types/intelligence';
import { computeScanDiff, getPreviousSnapshot, saveAnalysisSnapshot } from '@/utils/storage';
import { parseIpv4Bytes, parseIpv6Groups } from '@/utils/validation';

export interface FullAnalysisBundle {
  analysis: DomainScopeAnalysis;
  email: EmailAnalysisResult | null;
  wildcardDetected: boolean | null;
}

export type SectionStatusMap = Record<SectionId, ModuleLoadStatus>;

export interface AnalysisProgressPayload {
  bundle: FullAnalysisBundle;
  sectionStatuses: SectionStatusMap;
}

export function createInitialSectionStatuses(isDomain: boolean): SectionStatusMap {
  return {
    overview: 'loading',
    health: 'loading',
    registration: isDomain ? 'loading' : 'success',
    dns: isDomain ? 'loading' : 'success',
    subdomains: isDomain ? 'loading' : 'success',
    typosquats: isDomain ? 'loading' : 'success',
    ip: 'loading',
    asn: 'loading',
    certificates: isDomain ? 'loading' : 'success',
    email: isDomain ? 'loading' : 'success',
    technologies: 'loading',
    relationships: 'loading',
    threats: 'loading',
    breaches: isDomain ? 'loading' : 'success',
    exposure: 'loading',
    historical: 'loading',
    pqc: 'loading',
    tools: 'success',
    graph: 'loading',
  };
}

function emptyProviderResult<T>(
  source: string,
  error: string,
  availability: ProviderResult<T>['availability'] = 'unavailable_browser_limitation',
): ProviderResult<T> {
  return {
    value: null,
    status: 'unavailable',
    source,
    timestamp: new Date().toISOString(),
    confidence: 'unknown',
    availability,
    error,
    evidence: [],
  };
}

function mapProviderToTick(res: ProviderResult<unknown>): ModuleLoadStatus {
  if (res.status === 'ok') return 'success';
  if (res.status === 'partial') return 'warning';
  return 'error';
}

export async function runDomainScopeAnalysis(
  target: ValidatedTarget,
  signal?: AbortSignal,
  onProgress?: (payload: AnalysisProgressPayload) => void,
): Promise<FullAnalysisBundle> {
  const analyzedAt = new Date().toISOString();
  const apexDomain = target.apexDomain ?? target.normalized;
  const statuses = createInitialSectionStatuses(target.kind === 'domain');

  let dnsResult: ProviderResult<DnsQueryBundle> = emptyProviderResult(
    'DoH / NetworkCalc DNS',
    'DNS lookups apply to domain targets.',
  );
  let rdapResult: ProviderResult<RdapDomainData> = emptyProviderResult(
    'RDAP.org',
    'Domain RDAP applies to domain targets.',
  );
  let certResult: ProviderResult<CertTransparencyEntry[]> = emptyProviderResult(
    'Cert Spotter / crt.sh',
    'Certificate Transparency applies to domain targets.',
  );
  let obsResult: ProviderResult<ObservatoryData> = emptyProviderResult(
    'MDN HTTP Observatory v2',
    'HTTP Observatory applies to domain targets.',
  );
  let breachResult: ProviderResult<BreachFinding[]> = emptyProviderResult(
    'Have I Been Pwned Public Breaches',
    'Breach domain lookup applies to domain targets.',
  );
  let hostSearchItems: HostSearchEntry[] = [];
  let subdomainResult: ProviderResult<SubdomainFinding[]> = emptyProviderResult(
    'CT + OTX + HackerTarget HostSearch',
    'Subdomain discovery applies to domain targets.',
  );
  let ipBundleResult: ProviderResult<
    DomainScopeAnalysis['ips']['value'] extends infer U ? NonNullable<U> : never
  > = emptyProviderResult('RIPEstat / GeoJS / Shodan', 'Loading IP intelligence...');
  let repProviderResult: ProviderResult<ThreatFinding[]> = emptyProviderResult(
    'AlienVault OTX / OpenPhish',
    'Loading threat intelligence...',
  );
  let historicalProviderResult: ProviderResult<HistoricalEvent[]> = emptyProviderResult(
    'Historical Timeline',
    'Loading historical intelligence...',
  );
  let emailAnalysis: EmailAnalysisResult | null = null;
  let dnsAudit: DnsAuditResult | null = null;
  let typosquats: TyposquatFinding[] = [];
  let trancoRank: TrancoRankInfo | null = null;
  let wildcardDetected: boolean | null = null;
  let cveEnrichments: Record<string, CveEnrichmentInfo> = {};
  let liveHttpHeaders: LiveHttpHeaderSnapshot | null = null;
  let distributedChecks: DistributedCheckReport | null = null;
  let emailExposures: EmailBreachExposure[] = [];
  let publicMentions: GitHubRepoMention[] = [];
  let hostTechMatrix: HostTechCveEntry[] = [];

  const emitSnapshot = (extra: Partial<DomainScopeAnalysis> = {}): FullAnalysisBundle => {
    const bundle: FullAnalysisBundle = {
      analysis: {
        target,
        analyzedAt,
        healthIndicators: extra.healthIndicators ?? [],
        dns: dnsResult,
        rdap: rdapResult,
        certificates: certResult,
        subdomains: subdomainResult,
        ips: ipBundleResult,
        observatory: obsResult,
        threats: repProviderResult,
        breaches: breachResult,
        technologies: extra.technologies ?? [],
        externalRelationships: extra.externalRelationships ?? [],
        historical: historicalProviderResult,
        exposure: extra.exposure ?? {
          openServices: [],
          danglingSubdomains: [],
          securityPostureWarnings: [],
          unavailableChecks: [],
          originExposureClues: [],
        },
        typosquats,
        dnsAudit,
        pqcReadiness: extra.pqcReadiness ?? {
          shodanPqcTagged: false,
          dnssecModernCrypto: null,
          clientReportSigning: 'ML-DSA-65 + SHA3-512',
          notes: [],
        },
        trancoRank,
        cveEnrichments,
        scanDiff: extra.scanDiff ?? null,
        liveHttpHeaders,
        distributedChecks,
        emailExposures,
        publicMentions,
        hostTechMatrix,
        graph: extra.graph ?? { nodes: [], edges: [] },
        unavailableProviders: UNAVAILABLE_PROVIDER_DISCLOSURES,
        sourcesUsed: extra.sourcesUsed ?? [],
      },
      email: emailAnalysis,
      wildcardDetected,
    };
    onProgress?.({ bundle, sectionStatuses: { ...statuses } });
    return bundle;
  };

  emitSnapshot();

  // Stage 1: Independent non-blocking telemetry
  if (target.kind === 'domain') {
    await Promise.allSettled([
      queryAllDomainDns(target.normalized, signal).then((res) => {
        dnsResult = res;
        statuses.dns = mapProviderToTick(res);
        emitSnapshot();
      }),
      queryRdapDomain(apexDomain, signal).then((res) => {
        rdapResult = res;
        statuses.registration = mapProviderToTick(res);
        emitSnapshot();
      }),
      queryCertificateTransparency(apexDomain, signal).then((res) => {
        certResult = res;
        statuses.certificates = mapProviderToTick(res);
        emitSnapshot();
      }),
      queryMdnObservatory(target.normalized, signal).then((res) => {
        obsResult = res;
        emitSnapshot();
      }),
      queryHibpBreachesCatalog(apexDomain, signal).then((res) => {
        breachResult = res;
        statuses.breaches = mapProviderToTick(res);
        emitSnapshot();
      }),
      queryHackerTargetHostSearch(apexDomain, signal).then((items) => {
        hostSearchItems = items;
      }),
    ]);
  }

  const resolvedIps =
    target.kind === 'domain'
      ? [
          ...(dnsResult.value?.records.A ?? [])
            .map((r) => r.data)
            .filter((ip) => parseIpv4Bytes(ip) !== null),
          ...(dnsResult.value?.records.AAAA ?? [])
            .map((r) => r.data)
            .filter((ip) => parseIpv6Groups(ip) !== null),
        ]
      : [target.normalized];

  const dohAvailable = target.kind !== 'domain' || dnsResult.status !== 'error';

  // Stage 2: Enriched IP/ASN, Threat, Email, DNS Audit, Lookalikes, Tranco, Wayback + Live CORS OSINT
  const [
    ipOutcome,
    repOutcome,
    emailOutcome,
    dnsAuditOutcome,
    typosquatOutcome,
    trancoOutcome,
    waybackOutcome,
    headersOutcome,
    distOutcome,
    ghOutcome,
  ] = await Promise.allSettled([
    queryIpBundle(resolvedIps, signal).then((bundle) => {
      ipBundleResult = bundle.result;
      const tick =
        bundle.result.status === 'ok'
          ? 'success'
          : bundle.result.status === 'partial'
            ? 'warning'
            : 'error';
      statuses.ip = tick;
      statuses.asn = tick;
      emitSnapshot();
      return bundle;
    }),
    queryThreatAndReputation(target.normalized, target.kind, resolvedIps, signal).then((res) => {
      statuses.threats = mapProviderToTick(res);
      emitSnapshot();
      return res;
    }),
    (target.kind === 'domain'
      ? analyzeEmailInfrastructure(target.normalized, dnsResult.value, signal)
      : Promise.resolve(null)
    ).then((res) => {
      emailAnalysis = res;
      statuses.email =
        target.kind !== 'domain' ? 'success' : dnsResult.status === 'error' ? 'error' : 'success';
      emitSnapshot();
      return res;
    }),
    (target.kind === 'domain'
      ? auditDnsSecurity(target.normalized, dnsResult.value, signal)
      : Promise.resolve(null)
    ).then((res) => {
      dnsAudit = res;
      return res;
    }),
    (target.kind === 'domain' && dohAvailable
      ? analyzeTyposquats(apexDomain, signal)
      : Promise.resolve([] as TyposquatFinding[])
    ).then((res) => {
      typosquats = res;
      statuses.typosquats = !dohAvailable ? 'error' : 'success';
      emitSnapshot();
      return res;
    }),
    (target.kind === 'domain' ? queryTrancoRank(apexDomain, signal) : Promise.resolve(null)).then(
      (res) => {
        trancoRank = res;
        return res;
      },
    ),
    target.kind === 'domain'
      ? queryWaybackSnapshot(target.normalized, signal)
      : Promise.resolve(null),
    fetchLiveHttpHeaders(target.normalized, signal),
    runDistributedNetworkCheck(
      target.normalized,
      target.kind === 'domain' ? 'http' : 'ping',
      signal,
    ),
    queryGitHubPublicMentions(target.normalized, signal),
  ]);

  if (headersOutcome.status === 'fulfilled') {
    liveHttpHeaders = headersOutcome.value;
  }
  if (distOutcome.status === 'fulfilled') {
    distributedChecks = distOutcome.value;
  }
  if (ghOutcome.status === 'fulfilled') {
    publicMentions = ghOutcome.value;
  }

  // Automated role/discovered email breach check via XposedOrNot Public API (CORS-open)
  if (target.kind === 'domain') {
    const soaEmails = (dnsResult.value?.records.SOA ?? [])
      .map((r) => {
        const parts = r.data.trim().split(/\s+/);
        const rname = parts[1];
        if (!rname || !rname.includes('.')) return '';
        const dotIdx = rname.indexOf('.');
        return `${rname.slice(0, dotIdx)}@${rname.slice(dotIdx + 1).replace(/\.$/, '')}`;
      })
      .filter((e) => e.includes('@'));
    emailExposures = await queryXposedOrNotEmails(apexDomain, soaEmails, signal).catch(() => []);
  }

  const routingHistory: HistoricalEvent[] =
    ipOutcome.status === 'fulfilled' ? [...ipOutcome.value.routingHistory] : [];
  const repValue = repOutcome.status === 'fulfilled' ? repOutcome.value : null;
  const resolvedEmail = emailOutcome.status === 'fulfilled' ? emailOutcome.value : null;
  const resolvedDnsAudit = dnsAuditOutcome.status === 'fulfilled' ? dnsAuditOutcome.value : null;
  const resolvedTyposquats = typosquatOutcome.status === 'fulfilled' ? typosquatOutcome.value : [];
  const resolvedTranco = trancoOutcome.status === 'fulfilled' ? trancoOutcome.value : null;
  const waybackEvent = waybackOutcome.status === 'fulfilled' ? waybackOutcome.value : null;

  emailAnalysis = resolvedEmail;
  dnsAudit = resolvedDnsAudit;
  typosquats = resolvedTyposquats;
  trancoRank = resolvedTranco;

  if (target.kind === 'domain') {
    const subBundle: ProviderResult<SubdomainBundle> = await analyzePassiveSubdomains({
      apexDomain,
      certificates: certResult.value ?? [],
      otxSubdomains: repValue?.value?.passiveSubdomains ?? [],
      hostSearchSubdomains: hostSearchItems,
      skipDohResolution: !dohAvailable,
      signal,
    });
    wildcardDetected = subBundle.value?.wildcardDetected ?? null;
    subdomainResult = {
      ...subBundle,
      value: subBundle.value?.findings ?? [],
    };
    statuses.subdomains =
      subdomainResult.status === 'ok'
        ? 'success'
        : subdomainResult.status === 'partial'
          ? 'warning'
          : 'error';
  }

  const certs = certResult.value ?? [];
  const subItems = subdomainResult.value ?? [];

  // Map every resolved IP -> list of hostnames (root + subdomains) and enrich all extra subdomain IPs
  const ipOwnersMap = new Map<string, Set<string>>();
  for (const rIp of resolvedIps) {
    const set = ipOwnersMap.get(rIp) ?? new Set<string>();
    set.add(target.normalized);
    ipOwnersMap.set(rIp, set);
  }
  for (const sub of subItems) {
    for (const sIp of sub.resolvedIps) {
      if (parseIpv4Bytes(sIp) === null && parseIpv6Groups(sIp) === null) continue;
      const set = ipOwnersMap.get(sIp) ?? new Set<string>();
      set.add(sub.hostname);
      ipOwnersMap.set(sIp, set);
    }
  }

  const rootIpSet = new Set(resolvedIps);
  const extraSubdomainIps = Array.from(ipOwnersMap.keys()).filter((ip) => !rootIpSet.has(ip));
  let mergedIpItems = [...(ipBundleResult.value ?? [])];

  if (extraSubdomainIps.length > 0) {
    const subIpBundle = await queryIpBundle(extraSubdomainIps, signal, {
      maxIps: 15,
      reverseIpLimit: 2,
    }).catch(() => null);
    if (subIpBundle) {
      const existingIpSet = new Set(mergedIpItems.map((i) => i.ip));
      for (const item of subIpBundle.result.value ?? []) {
        if (!existingIpSet.has(item.ip)) {
          mergedIpItems.push(item);
          existingIpSet.add(item.ip);
        }
      }
      routingHistory.push(...subIpBundle.routingHistory);
      const mergedTick = mergedIpItems.length > 0 ? 'success' : statuses.ip;
      statuses.ip = mergedTick;
      statuses.asn = mergedTick;
      ipBundleResult = {
        ...ipBundleResult,
        value: mergedIpItems,
        status: mergedIpItems.length > 0 ? 'ok' : ipBundleResult.status,
        error: mergedIpItems.length > 0 ? undefined : ipBundleResult.error,
        evidence: [
          ...ipBundleResult.evidence,
          `Enriched ${subIpBundle.result.value?.length ?? 0} additional unique IP(s) resolved from discovered subdomains.`,
        ],
      };
      emitSnapshot();
    }
  }

  mergedIpItems = mergedIpItems.map((item) => ({
    ...item,
    discoveredVia: Array.from(ipOwnersMap.get(item.ip) ?? []),
  }));
  ipBundleResult = {
    ...ipBundleResult,
    value: mergedIpItems,
  };
  const ipItems = mergedIpItems;

  const { technologies, relationships } = detectTechnologiesAndRelationships({
    dns: dnsResult.value,
    ips: ipItems,
    certificates: certs,
    observatory: obsResult.value,
  });

  // Merge automatically fetched live HTTP header technologies (HackerTarget / Globalping)
  const headerTechLookup = new Map<string, { vendor: string; product: string; version?: string }>();
  if (liveHttpHeaders?.rawHeaders) {
    const parsedLive = parseHttpHeadersForTechnologies(liveHttpHeaders.rawHeaders);
    for (const hTech of parsedLive.findings) {
      headerTechLookup.set(hTech.name, {
        vendor: hTech.vendor,
        product: hTech.product,
        version: hTech.version,
      });
      if (!technologies.some((t) => t.name.toLowerCase() === hTech.name.toLowerCase())) {
        technologies.push({
          name: hTech.name,
          version: hTech.version,
          category: hTech.category,
          confidence: 'high',
          evidence: `Live HTTP header (${hTech.headerEvidence})`,
          source: liveHttpHeaders.source,
        });
      }
    }
  }

  // Correlate CVEs & EPSS for detected IP CVEs + up to 3 CPE / live-header products via NIST NVD & CIRCL
  const allCves = Array.from(new Set(ipItems.flatMap((i) => i.cves)));
  cveEnrichments =
    allCves.length > 0 ? await enrichCvesWithEpssAndCircl(allCves, signal).catch(() => ({})) : {};

  const cveCandidateTechs = technologies
    .filter((t) => Boolean(t.cpe) || headerTechLookup.has(t.name))
    .slice(0, 3);
  await Promise.allSettled(
    cveCandidateTechs.map(async (tech) => {
      const cpeParts = (tech.cpe ?? '').split(':');
      const headerMeta = headerTechLookup.get(tech.name);
      const vendor = cpeParts[3] ?? headerMeta?.vendor;
      const product = cpeParts[4] ?? headerMeta?.product;
      const version = tech.version ?? headerMeta?.version;
      const matchedIpCves = ipItems
        .filter((ip) => ip.cpes.includes(tech.cpe ?? ''))
        .flatMap((ip) => ip.cves);
      const uniqueIpCves = Array.from(new Set(matchedIpCves)).slice(0, 5);
      if (uniqueIpCves.length > 0) {
        tech.associatedCves = uniqueIpCves.map((cve) => ({
          cve,
          cvss: cveEnrichments[cve]?.cvss,
          summary: cveEnrichments[cve]?.summary,
          epssScore: cveEnrichments[cve]?.epssScore,
        }));
      } else if (vendor && product) {
        const nvdMatches = await queryNvdOrCirclProductCves(
          vendor,
          product,
          version,
          signal,
          tech.cpe,
        ).catch(() => []);
        if (nvdMatches.length > 0) {
          tech.associatedCves = nvdMatches;
        }
      }
    }),
  );

  statuses.technologies = 'success';
  statuses.relationships = 'success';

  const threatsList: ThreatFinding[] = [...(repValue?.value?.findings ?? [])];
  for (const ip of ipItems) {
    if (ip.torRelay?.running) {
      threatsList.push({
        id: `tor-${ip.ip}`,
        category: 'malicious_ip',
        classification: 'indicator',
        title: `Tor ${ip.torRelay.isExit ? 'Exit Node' : 'Relay'} Observed (${ip.ip})`,
        description: `Tor Project Onionoo reports ${ip.ip} as an active Tor relay${ip.torRelay.nickname ? ` (${ip.torRelay.nickname})` : ''}. Flags: ${ip.torRelay.flags.join(', ') || 'Running'}.`,
        source: 'Tor Project Onionoo',
        referenceUrl: `https://metrics.torproject.org/rs.html#search/${encodeURIComponent(ip.ip)}`,
        tags: ['tor', ...(ip.torRelay.isExit ? ['exit-node'] : ['relay'])],
      });
    }
    for (const cve of ip.cves.slice(0, 10)) {
      const enr = cveEnrichments[cve];
      const epssText =
        enr?.epssScore !== undefined
          ? ` EPSS exploitation probability: ${(enr.epssScore * 100).toFixed(2)}% (percentile ${((enr.epssPercentile ?? 0) * 100).toFixed(1)}%).`
          : '';
      const summaryText = enr?.summary ? ` ${enr.summary}` : '';
      threatsList.push({
        id: `cve-${ip.ip}-${cve}`,
        category: 'vulnerability',
        classification: 'indicator',
        title: `${cve} on ${ip.ip}`,
        description: `Passively correlated vulnerability identifier from Shodan InternetDB for ${ip.ip}.${epssText}${summaryText}`,
        source:
          enr?.epssScore !== undefined ? 'Shodan InternetDB + FIRST EPSS' : 'Shodan InternetDB',
        referenceUrl: `https://nvd.nist.gov/vuln/detail/${cve}`,
        tags: ['cve', 'passive'],
      });
    }
  }

  for (const breach of breachResult.value ?? []) {
    threatsList.push({
      id: `breach-${breach.name}`,
      category: 'pulse',
      classification: breach.isVerified ? 'confirmed' : 'indicator',
      title: `Public Breach Record: ${breach.title} (${breach.breachDate})`,
      description: `Have I Been Pwned lists ${breach.domain} in the ${breach.title} breach${breach.pwnCount ? ` (${breach.pwnCount.toLocaleString()} accounts)` : ''}. Exposed classes: ${breach.dataClasses.join(', ') || 'Unknown'}.`,
      source: breach.source,
      timestamp: breach.breachDate,
      referenceUrl: breach.referenceUrl,
      tags: ['breach', 'hibp'],
    });
  }

  for (const exp of emailExposures) {
    if (exp.exposed && exp.breaches.length > 0) {
      threatsList.push({
        id: `xposed-${exp.email}`,
        category: 'pulse',
        classification: 'confirmed',
        title: `Email Exposure Observed: ${exp.email}`,
        description: `XposedOrNot matched ${exp.email} across ${exp.breaches.length} public breach(es): ${exp.breaches.slice(0, 6).join(', ')}.`,
        source: exp.source,
        tags: ['breach', 'xposedornot'],
      });
    }
  }

  repProviderResult = {
    value: threatsList,
    status:
      repValue?.status === 'error' && ipItems.length === 0 ? 'error' : (repValue?.status ?? 'ok'),
    source: repValue?.source ?? 'AlienVault OTX + OpenPhish Public Feed',
    sourceUrl: repValue?.sourceUrl,
    timestamp: analyzedAt,
    confidence: repValue?.confidence ?? 'medium',
    availability: repValue?.availability ?? 'available',
    error: repValue?.error,
    evidence: repValue?.evidence ?? [],
  };

  const historicalEvents: HistoricalEvent[] = [
    ...(waybackEvent ? [waybackEvent] : []),
    ...routingHistory,
    ...(repValue?.value?.passiveDnsHistory ?? []),
    ...certs.slice(0, 20).map((c) => ({
      category: 'Certificate' as const,
      timestamp: c.notBefore ?? c.notAfter ?? analyzedAt,
      summary: `Certificate issued by ${c.issuerName} for ${c.commonName ?? c.dnsNames[0] ?? apexDomain}`,
      details: c.notAfter ? `Validity window: ${c.notBefore ?? '?'} to ${c.notAfter}` : undefined,
      source: c.source,
    })),
  ].sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));

  historicalProviderResult = {
    value: historicalEvents,
    status: historicalEvents.length > 0 ? 'ok' : 'partial',
    source: 'CT Logs + Wayback + RIPEstat Routing History',
    timestamp: analyzedAt,
    confidence: historicalEvents.length > 0 ? 'medium' : 'unknown',
    availability: 'available',
    evidence: [`Aggregated ${historicalEvents.length} historical timeline event(s).`],
  };
  statuses.historical = historicalEvents.length > 0 ? 'success' : 'warning';

  const danglingSubdomains = subItems.filter((s) => Boolean(s.danglingIndicator));
  const securityPostureWarnings: string[] = [];
  if (
    liveHttpHeaders?.missingSecurityHeaders &&
    liveHttpHeaders.missingSecurityHeaders.length > 0
  ) {
    securityPostureWarnings.push(
      `Live HTTP headers (${liveHttpHeaders.source}) missing recommended security headers: ${liveHttpHeaders.missingSecurityHeaders.join(', ')}.`,
    );
  }
  if (obsResult.value && (obsResult.value.testsFailed ?? 0) > 0) {
    securityPostureWarnings.push(
      `MDN HTTP Observatory reported ${obsResult.value.testsFailed} failed HTTP security header/configuration check(s) (Grade ${obsResult.value.grade ?? 'Unknown'}).`,
    );
  }
  const adminOrDevSubs = subItems.filter((s) =>
    /(^|\.)(admin|login|sso|auth|vpn|dev|staging|stage|test|qa|portal|internal)\./i.test(
      s.hostname,
    ),
  );
  if (adminOrDevSubs.length > 0) {
    securityPostureWarnings.push(
      `Passively observed ${adminOrDevSubs.length} potential login/admin/staging hostname(s) in CT/passive DNS: ${adminOrDevSubs
        .slice(0, 5)
        .map((s) => s.hostname)
        .join(', ')}.`,
    );
  }

  const originExposureClues =
    target.kind === 'domain'
      ? detectPassiveOriginExposure({
          technologies,
          primaryIps: ipItems.filter((i) => rootIpSet.has(i.ip)),
          allIps: ipItems,
          subdomains: subItems,
          email: emailAnalysis,
          historical: historicalEvents,
        })
      : [];
  statuses.exposure = 'success';

  const shodanPqcTagged = ipItems.some((ip) =>
    ip.tags.some((t) => t.toLowerCase().includes('pqc')),
  );
  const dnssecModernCrypto =
    resolvedDnsAudit && resolvedDnsAudit.dnssecAlgorithms.length > 0
      ? resolvedDnsAudit.dnssecAlgorithms.every((a) => a.strength === 'strong')
      : null;

  const pqcReadiness = {
    shodanPqcTagged,
    dnssecModernCrypto,
    clientReportSigning: 'ML-DSA-65 + SHA3-512' as const,
    notes: [
      shodanPqcTagged
        ? 'Shodan InternetDB observed a PQC tag on resolved infrastructure.'
        : 'No PQC TLS tag observed in Shodan InternetDB (browser JS cannot directly inspect live TLS KEM negotiation).',
      dnssecModernCrypto === true
        ? 'DNSSEC uses modern elliptic-curve/SHA-256+ algorithms.'
        : dnssecModernCrypto === false
          ? 'Legacy DNSSEC SHA-1 algorithms detected; consider upgrading to ECDSA P-256 or Ed25519.'
          : 'DNSSEC algorithm strength not observed.',
      'DomainScope supports client-side ML-DSA-65 (FIPS 204) + SHA3-512 signing for exported JSON reports via @noble/post-quantum.',
    ],
  };
  statuses.pqc = 'success';

  const healthIndicators = evaluateDomainHealth({
    kind: target.kind,
    targetName: target.normalized,
    dns: dnsResult,
    certificates: certResult,
    observatory: obsResult,
    ips: ipBundleResult,
    reputation: repValue ?? emptyProviderResult('OTX', 'Unavailable'),
    email: resolvedEmail,
    trancoRank: resolvedTranco,
  });
  statuses.health = healthIndicators.some((h) => h.status === 'Problem')
    ? 'error'
    : healthIndicators.every((h) => h.status === 'Unknown')
      ? 'warning'
      : 'success';

  const graph = buildRelationshipGraph({
    target,
    dns: dnsResult.value,
    subdomains: subItems,
    ips: ipItems,
    certificates: certs,
    email: resolvedEmail,
    technologies,
    relationships,
    threats: threatsList,
  });
  statuses.graph = graph.nodes.length > 0 ? 'success' : 'warning';
  statuses.overview = 'success';

  const sourcesUsed = [
    ...(target.kind === 'domain'
      ? [
          { name: dnsResult.source, status: dnsResult.status, timestamp: dnsResult.timestamp },
          { name: rdapResult.source, status: rdapResult.status, timestamp: rdapResult.timestamp },
          { name: certResult.source, status: certResult.status, timestamp: certResult.timestamp },
          { name: obsResult.source, status: obsResult.status, timestamp: obsResult.timestamp },
          {
            name: breachResult.source,
            status: breachResult.status,
            timestamp: breachResult.timestamp,
          },
        ]
      : []),
    {
      name: ipBundleResult.source,
      status: ipBundleResult.status,
      timestamp: ipBundleResult.timestamp,
    },
    {
      name: repProviderResult.source,
      status: repProviderResult.status,
      timestamp: repProviderResult.timestamp,
    },
    ...(liveHttpHeaders
      ? [
          {
            name: liveHttpHeaders.source,
            status: liveHttpHeaders.rawHeaders ? ('ok' as const) : ('error' as const),
            timestamp: liveHttpHeaders.fetchedAt,
          },
        ]
      : []),
    ...(distributedChecks
      ? [
          {
            name: distributedChecks.provider,
            status: distributedChecks.nodes.length > 0 ? ('ok' as const) : ('error' as const),
            timestamp: distributedChecks.checkedAt,
          },
        ]
      : []),
  ];

  const previousSnap = getPreviousSnapshot(target.normalized);
  const scanDiff = computeScanDiff(
    {
      ips: ipBundleResult,
      subdomains: subdomainResult,
      certificates: certResult,
      dns: dnsResult,
    },
    previousSnap,
  );

  // Build unified multi-host matrix (Root + ALL Subdomains + Related SAN & Co-Hosted Domains)
  const interimAnalysisForMatrix: DomainScopeAnalysis = {
    target,
    analyzedAt,
    healthIndicators,
    dns: dnsResult,
    rdap: rdapResult,
    certificates: certResult,
    subdomains: subdomainResult,
    ips: ipBundleResult,
    observatory: obsResult,
    threats: repProviderResult,
    breaches: breachResult,
    technologies,
    externalRelationships: relationships,
    historical: historicalProviderResult,
    exposure: {
      openServices: [],
      danglingSubdomains,
      securityPostureWarnings,
      unavailableChecks: [],
      originExposureClues,
    },
    typosquats,
    dnsAudit,
    pqcReadiness,
    trancoRank,
    cveEnrichments,
    scanDiff,
    liveHttpHeaders,
    distributedChecks,
    emailExposures,
    publicMentions,
    graph,
    unavailableProviders: UNAVAILABLE_PROVIDER_DISCLOSURES,
    sourcesUsed,
  };
  hostTechMatrix = buildInitialHostTechMatrix(interimAnalysisForMatrix);

  // Auto-inspect live headers & CVEs for up to 2 top resolving subdomains on initial load
  const autoIpCache = new Map(ipItems.map((i) => [i.ip, { cpes: i.cpes, cves: i.cves }]));
  const autoCveCache = new Map<string, Array<{ cve: string; cvss?: number; summary?: string }>>();
  const prioritySubIndices = hostTechMatrix
    .map((entry, idx) => ({ entry, idx }))
    .filter(({ entry }) => entry.relation === 'Subdomain' && entry.resolvedIps.length > 0)
    .slice(0, 2);

  await Promise.allSettled(
    prioritySubIndices.map(async ({ entry, idx }) => {
      const updated = await scanHostTechLanguageAndCves(entry, autoIpCache, autoCveCache, signal);
      hostTechMatrix[idx] = updated;
    }),
  );

  const finalBundle = emitSnapshot({
    healthIndicators,
    technologies,
    externalRelationships: relationships,
    exposure: {
      openServices: ipItems.flatMap((ip) =>
        ip.openPorts.map((port) => ({
          ip: ip.ip,
          port,
          cpes: ip.cpes,
          cves: ip.cves,
          source: 'Shodan InternetDB',
        })),
      ),
      danglingSubdomains,
      securityPostureWarnings,
      unavailableChecks: [
        'Active port scanning and banner grabbing are prohibited/impossible in browser JavaScript.',
        'Direct third-party HTML/robots.txt/header crawling is blocked by browser CORS unless the destination opts in; use the Header Lab or passive MDN Observatory.',
      ],
      originExposureClues,
    },
    pqcReadiness,
    scanDiff,
    graph,
    sourcesUsed,
  });

  saveAnalysisSnapshot(finalBundle.analysis);
  return finalBundle;
}
