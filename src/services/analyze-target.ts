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
  queryTrancoRank,
  queryWaybackSnapshot,
} from '@/providers/enrichment';
import { queryCertificateTransparency } from '@/providers/crt-sh';
import { queryAllDomainDns } from '@/providers/google-dns';
import { queryIpBundle } from '@/providers/ip-asn';
import { queryMdnObservatory } from '@/providers/observatory';
import { queryRdapDomain } from '@/providers/rdap';
import { queryThreatAndReputation } from '@/providers/reputation';
import { detectTechnologiesAndRelationships } from '@/providers/technology';
import type {
  CertTransparencyEntry,
  CveEnrichmentInfo,
  DnsAuditResult,
  DnsQueryBundle,
  DomainScopeAnalysis,
  HistoricalEvent,
  ObservatoryData,
  ProviderResult,
  RdapDomainData,
  SubdomainFinding,
  ThreatFinding,
  TrancoRankInfo,
  TyposquatFinding,
  ValidatedTarget,
} from '@/types/intelligence';
import { parseIpv4Bytes, parseIpv6Groups } from '@/utils/validation';

export interface FullAnalysisBundle {
  analysis: DomainScopeAnalysis;
  email: EmailAnalysisResult | null;
  wildcardDetected: boolean | null;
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

export async function runDomainScopeAnalysis(
  target: ValidatedTarget,
  signal?: AbortSignal,
): Promise<FullAnalysisBundle> {
  const analyzedAt = new Date().toISOString();
  const apexDomain = target.apexDomain ?? target.normalized;

  let dnsResult: ProviderResult<DnsQueryBundle> = emptyProviderResult(
    'DoH',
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

  if (target.kind === 'domain') {
    const [dnsOutcome, rdapOutcome, certOutcome, obsOutcome] = await Promise.allSettled([
      queryAllDomainDns(target.normalized, signal),
      queryRdapDomain(apexDomain, signal),
      queryCertificateTransparency(apexDomain, signal),
      queryMdnObservatory(target.normalized, signal),
    ]);

    if (dnsOutcome.status === 'fulfilled') dnsResult = dnsOutcome.value;
    if (rdapOutcome.status === 'fulfilled') rdapResult = rdapOutcome.value;
    if (certOutcome.status === 'fulfilled') certResult = certOutcome.value;
    if (obsOutcome.status === 'fulfilled') obsResult = obsOutcome.value;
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

  const [
    ipOutcome,
    repOutcome,
    emailOutcome,
    dnsAuditOutcome,
    typosquatOutcome,
    trancoOutcome,
    waybackOutcome,
  ] = await Promise.allSettled([
    queryIpBundle(resolvedIps, signal),
    queryThreatAndReputation(target.normalized, target.kind, resolvedIps, signal),
    target.kind === 'domain'
      ? analyzeEmailInfrastructure(target.normalized, dnsResult.value, signal)
      : Promise.resolve(null),
    target.kind === 'domain'
      ? auditDnsSecurity(target.normalized, dnsResult.value, signal)
      : Promise.resolve(null),
    target.kind === 'domain' && dohAvailable
      ? analyzeTyposquats(apexDomain, signal)
      : Promise.resolve([] as TyposquatFinding[]),
    target.kind === 'domain' ? queryTrancoRank(apexDomain, signal) : Promise.resolve(null),
    target.kind === 'domain'
      ? queryWaybackSnapshot(target.normalized, signal)
      : Promise.resolve(null),
  ]);

  const ipBundle =
    ipOutcome.status === 'fulfilled'
      ? ipOutcome.value
      : {
          result: emptyProviderResult<[]>('RIPEstat', 'IP intelligence lookup failed.', 'error'),
          routingHistory: [] as HistoricalEvent[],
        };

  const repResult =
    repOutcome.status === 'fulfilled'
      ? repOutcome.value
      : emptyProviderResult<never>(
          'AlienVault OTX / StopForumSpam',
          'Reputation lookup failed.',
          'error',
        );

  const emailAnalysis = emailOutcome.status === 'fulfilled' ? emailOutcome.value : null;
  const dnsAudit: DnsAuditResult | null =
    dnsAuditOutcome.status === 'fulfilled' ? dnsAuditOutcome.value : null;
  const typosquats: TyposquatFinding[] =
    typosquatOutcome.status === 'fulfilled' ? typosquatOutcome.value : [];
  const trancoRank: TrancoRankInfo | null =
    trancoOutcome.status === 'fulfilled' ? trancoOutcome.value : null;
  const waybackEvent: HistoricalEvent | null =
    waybackOutcome.status === 'fulfilled' ? waybackOutcome.value : null;

  let subdomainResult: ProviderResult<SubdomainFinding[]> = emptyProviderResult(
    'CT + OTX Passive DNS',
    'Subdomain discovery applies to domain targets.',
  );
  let wildcardDetected: boolean | null = null;

  if (target.kind === 'domain') {
    const subBundle: ProviderResult<SubdomainBundle> = await analyzePassiveSubdomains({
      apexDomain,
      certificates: certResult.value ?? [],
      otxSubdomains: repResult.value?.passiveSubdomains ?? [],
      skipDohResolution: !dohAvailable,
      signal,
    });
    wildcardDetected = subBundle.value?.wildcardDetected ?? null;
    subdomainResult = {
      ...subBundle,
      value: subBundle.value?.findings ?? [],
    };
  }

  const certs = certResult.value ?? [];
  const ipItems = ipBundle.result.value ?? [];
  const subItems = subdomainResult.value ?? [];

  const { technologies, relationships } = detectTechnologiesAndRelationships({
    dns: dnsResult.value,
    ips: ipItems,
    certificates: certs,
    observatory: obsResult.value,
  });

  const allCves = Array.from(new Set(ipItems.flatMap((i) => i.cves)));
  const cveEnrichments: Record<string, CveEnrichmentInfo> =
    allCves.length > 0 ? await enrichCvesWithEpssAndCircl(allCves, signal).catch(() => ({})) : {};

  const threatsList: ThreatFinding[] = [...(repResult.value?.findings ?? [])];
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

  const threatsProviderResult: ProviderResult<ThreatFinding[]> = {
    value: threatsList,
    status: repResult.status === 'error' && ipItems.length === 0 ? 'error' : repResult.status,
    source: repResult.source,
    sourceUrl: repResult.sourceUrl,
    timestamp: analyzedAt,
    confidence: repResult.confidence,
    availability: repResult.availability,
    error: repResult.error,
    evidence: repResult.evidence,
  };

  const historicalEvents: HistoricalEvent[] = [
    ...(waybackEvent ? [waybackEvent] : []),
    ...ipBundle.routingHistory,
    ...(repResult.value?.passiveDnsHistory ?? []),
    ...certs.slice(0, 20).map((c) => ({
      category: 'Certificate' as const,
      timestamp: c.notBefore ?? c.notAfter ?? analyzedAt,
      summary: `Certificate issued by ${c.issuerName} for ${c.commonName ?? c.dnsNames[0] ?? apexDomain}`,
      details: c.notAfter ? `Validity window: ${c.notBefore ?? '?'} to ${c.notAfter}` : undefined,
      source: c.source,
    })),
  ].sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));

  const historicalResult: ProviderResult<HistoricalEvent[]> = {
    value: historicalEvents,
    status: historicalEvents.length > 0 ? 'ok' : 'partial',
    source: 'CT Logs + OTX Passive DNS + RIPEstat Routing History',
    timestamp: analyzedAt,
    confidence: historicalEvents.length > 0 ? 'medium' : 'unknown',
    availability: 'available',
    evidence: [`Aggregated ${historicalEvents.length} historical timeline event(s).`],
  };

  const danglingSubdomains = subItems.filter((s) => Boolean(s.danglingIndicator));
  const securityPostureWarnings: string[] = [];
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
          primaryIps: ipItems,
          subdomains: subItems,
          email: emailAnalysis,
          historical: historicalEvents,
        })
      : [];

  const shodanPqcTagged = ipItems.some((ip) =>
    ip.tags.some((t) => t.toLowerCase().includes('pqc')),
  );
  const dnssecModernCrypto =
    dnsAudit && dnsAudit.dnssecAlgorithms.length > 0
      ? dnsAudit.dnssecAlgorithms.every((a) => a.strength === 'strong')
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

  const healthIndicators = evaluateDomainHealth({
    kind: target.kind,
    targetName: target.normalized,
    dns: dnsResult,
    certificates: certResult,
    observatory: obsResult,
    ips: ipBundle.result,
    reputation: repResult,
    email: emailAnalysis,
    trancoRank,
  });

  const graph = buildRelationshipGraph({
    target,
    dns: dnsResult.value,
    subdomains: subItems,
    ips: ipItems,
    certificates: certs,
    email: emailAnalysis,
    technologies,
    relationships,
    threats: threatsList,
  });

  const sourcesUsed = [
    ...(target.kind === 'domain'
      ? [
          { name: dnsResult.source, status: dnsResult.status, timestamp: dnsResult.timestamp },
          { name: rdapResult.source, status: rdapResult.status, timestamp: rdapResult.timestamp },
          { name: certResult.source, status: certResult.status, timestamp: certResult.timestamp },
          { name: obsResult.source, status: obsResult.status, timestamp: obsResult.timestamp },
        ]
      : []),
    {
      name: ipBundle.result.source,
      status: ipBundle.result.status,
      timestamp: ipBundle.result.timestamp,
    },
    { name: repResult.source, status: repResult.status, timestamp: repResult.timestamp },
  ];

  return {
    analysis: {
      target,
      analyzedAt,
      healthIndicators,
      dns: dnsResult,
      rdap: rdapResult,
      certificates: certResult,
      subdomains: subdomainResult,
      ips: ipBundle.result,
      observatory: obsResult,
      threats: threatsProviderResult,
      technologies,
      externalRelationships: relationships,
      historical: historicalResult,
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
          'Publicly indexed document search (e.g., search-engine dorking) requires private APIs or server scraping.',
        ],
        originExposureClues,
      },
      typosquats,
      dnsAudit,
      pqcReadiness,
      trancoRank,
      cveEnrichments,
      graph,
      unavailableProviders: UNAVAILABLE_PROVIDER_DISCLOSURES,
      sourcesUsed,
    },
    email: emailAnalysis,
    wildcardDetected,
  };
}
