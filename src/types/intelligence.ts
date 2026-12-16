export type TargetKind = 'domain' | 'ipv4' | 'ipv6';

export type HealthStatus = 'Clean' | 'Warning' | 'Problem' | 'Unknown';

export type ConfidenceLevel = 'high' | 'medium' | 'low' | 'unknown';

export type ProviderAvailability =
  | 'available'
  | 'rate_limited'
  | 'unavailable_key_required'
  | 'unavailable_cors_blocked'
  | 'unavailable_browser_limitation'
  | 'error';

export type ProviderResponseStatus = 'ok' | 'partial' | 'unavailable' | 'error';

export interface ProviderResult<T> {
  value: T | null;
  status: ProviderResponseStatus;
  source: string;
  sourceUrl?: string;
  timestamp: string;
  confidence: ConfidenceLevel;
  availability: ProviderAvailability;
  error?: string;
  evidence: string[];
}

export interface ValidatedTarget {
  raw: string;
  normalized: string;
  kind: TargetKind;
  apexDomain?: string;
  subdomain?: string;
  isSubdomain?: boolean;
}

export interface DnsRecordEntry {
  name: string;
  type: number;
  typeName: string;
  ttl: number;
  data: string;
  resolver: string;
  adFlag?: boolean;
}

export interface DnsQueryBundle {
  records: Record<string, DnsRecordEntry[]>;
  dnssecValidated: boolean | null;
  resolversUsed: string[];
  errors: Record<string, string>;
}

export interface RdapDomainData {
  ldhName?: string;
  handle?: string;
  registrar?: string;
  registrarIanaId?: string;
  registrationDate?: string;
  expirationDate?: string;
  updatedDate?: string;
  statuses: string[];
  nameservers: string[];
  dnssecSigned?: boolean;
  publicContacts: Array<{ role: string; name?: string; organization?: string }>;
  rdapUrl?: string;
}

export interface CertTransparencyEntry {
  id: string;
  issuerName: string;
  commonName?: string;
  dnsNames: string[];
  notBefore?: string;
  notAfter?: string;
  serialNumber?: string;
  sha256Fingerprint?: string;
  isWildcard: boolean;
  source: string;
}

export interface SubdomainFinding {
  hostname: string;
  source: string;
  firstSeen?: string;
  lastSeen?: string;
  resolves?: boolean | null;
  resolvedIps: string[];
  cnameTarget?: string;
  danglingIndicator?: string;
}

export interface IpIntelligenceData {
  ip: string;
  version: 4 | 6;
  reverseDns: string[];
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  isp?: string;
  organization?: string;
  asn?: number;
  asnName?: string;
  prefix?: string;
  rir?: string;
  abuseContacts: string[];
  rpkiStatus?: 'valid' | 'invalid' | 'unknown' | 'not_found';
  bgpAnnounced?: boolean | null;
  openPorts: number[];
  cpes: string[];
  cves: string[];
  tags: string[];
  hostnames: string[];
  coHostedDomains: Array<{ domain: string; source: string }>;
  reverseIpStatus?: 'ok' | 'rate_limited' | 'none' | 'error';
  torRelay?: {
    running: boolean;
    isExit: boolean;
    flags: string[];
    nickname?: string;
  };
  peeringDb?: {
    name?: string;
    infoType?: string;
    infoTraffic?: string;
    infoScope?: string;
    lookingGlass?: string;
    policyGeneral?: string;
  };
  announcedPrefixCount?: number;
  announcedPrefixesSample?: string[];
  routingConsistencyOk?: boolean | null;
  asnNeighbours?: {
    left: number[];
    right: number[];
    uncertain: number;
    peers: Array<{ asn: number; type: 'left' | 'right' | 'uncertain'; power: number }>;
  };
  rirWhois?: {
    netname?: string;
    descr?: string;
    country?: string;
    inetnum?: string;
    mntBy?: string[];
  };
  discoveredVia?: string[];
  sources: string[];
}

export interface ObservatoryData {
  grade?: string;
  score?: number;
  testsPassed?: number;
  testsFailed?: number;
  testsQuantity?: number;
  detailsUrl?: string;
  scannedAt?: string;
  httpsRedirect?: boolean;
  hsts?: boolean;
  csp?: boolean;
  serverHeader?: string;
  rawTests?: Record<string, { pass: boolean; result: string; score_description?: string }>;
}

export interface ThreatFinding {
  id: string;
  category: 'phishing' | 'malware' | 'abuse' | 'malicious_ip' | 'pulse' | 'vulnerability';
  classification: 'confirmed' | 'indicator';
  title: string;
  description: string;
  source: string;
  timestamp?: string;
  referenceUrl?: string;
  tags: string[];
}

export interface TechnologyFinding {
  name: string;
  version?: string;
  cpe?: string;
  category:
    | 'Web Server'
    | 'CDN'
    | 'WAF'
    | 'Cloud / Hosting'
    | 'DNS Provider'
    | 'Email Provider'
    | 'CMS / Framework'
    | 'Analytics / Verification'
    | 'Payment / SaaS'
    | 'Programming Language'
    | 'Security';
  confidence: ConfidenceLevel;
  evidence: string;
  source: string;
  associatedCves?: Array<{ cve: string; cvss?: number; summary?: string; epssScore?: number }>;
}

export interface BreachFinding {
  name: string;
  title: string;
  domain: string;
  breachDate: string;
  pwnCount?: number;
  dataClasses: string[];
  description?: string;
  isVerified: boolean;
  source: string;
  referenceUrl?: string;
}

export interface ScanDiffSummary {
  previousAnalyzedAt: string;
  addedIps: string[];
  removedIps: string[];
  addedSubdomains: string[];
  removedSubdomains: string[];
  addedCerts: number;
  mxChanged: boolean;
}

export type ModuleLoadStatus = 'loading' | 'success' | 'warning' | 'error';

export type SectionId =
  | 'overview'
  | 'health'
  | 'registration'
  | 'dns'
  | 'subdomains'
  | 'typosquats'
  | 'ip'
  | 'asn'
  | 'certificates'
  | 'email'
  | 'technologies'
  | 'relationships'
  | 'threats'
  | 'breaches'
  | 'exposure'
  | 'historical'
  | 'pqc'
  | 'tools'
  | 'graph';

export interface ExternalRelationship {
  entity: string;
  role:
    | 'DNS Provider'
    | 'Cloud / Hosting Provider'
    | 'CDN / WAF'
    | 'Certificate Authority'
    | 'Email Provider'
    | 'Third-Party SaaS / Verification'
    | 'Payment Infrastructure'
    | 'External Service';
  evidence: string;
  confidence: ConfidenceLevel;
  source: string;
}

export interface HistoricalEvent {
  category: 'Certificate' | 'Passive DNS' | 'BGP Routing' | 'Registration' | 'Archive';
  timestamp: string;
  summary: string;
  details?: string;
  referenceUrl?: string;
  source: string;
}

export interface TrancoRankInfo {
  latestRank: number;
  latestDate: string;
  historyCount: number;
}

export interface CveEnrichmentInfo {
  cve: string;
  epssScore?: number;
  epssPercentile?: number;
  summary?: string;
  cvss?: number;
}

export interface HealthIndicator {
  id: 'domain_reputation' | 'ssl_certificate' | 'ip_reputation' | 'email_reputation';
  title: string;
  status: HealthStatus;
  summary: string;
  details: string[];
  distinctions: string[];
  sources: string[];
  confidence: ConfidenceLevel;
}

export interface GraphNodeData {
  id: string;
  label: string;
  type:
    | 'domain'
    | 'subdomain'
    | 'dns_record'
    | 'ip'
    | 'asn'
    | 'provider'
    | 'certificate'
    | 'email'
    | 'technology'
    | 'threat';
  source: string;
  confidence: ConfidenceLevel;
  evidence: string[];
  metadata?: Record<string, string | number | boolean>;
}

export interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  relationship: string;
  evidence: string;
  confidence: ConfidenceLevel;
  providerSource: string;
}

export interface ProviderUnavailableEntry {
  provider: string;
  category: string;
  reason: string;
  message: string;
}

export interface DomainScopeAnalysis {
  target: ValidatedTarget;
  analyzedAt: string;
  healthIndicators: HealthIndicator[];
  dns: ProviderResult<DnsQueryBundle>;
  rdap: ProviderResult<RdapDomainData>;
  certificates: ProviderResult<CertTransparencyEntry[]>;
  subdomains: ProviderResult<SubdomainFinding[]>;
  ips: ProviderResult<IpIntelligenceData[]>;
  observatory: ProviderResult<ObservatoryData>;
  threats: ProviderResult<ThreatFinding[]>;
  breaches: ProviderResult<BreachFinding[]>;
  technologies: TechnologyFinding[];
  externalRelationships: ExternalRelationship[];
  historical: ProviderResult<HistoricalEvent[]>;
  exposure: {
    openServices: Array<{
      ip: string;
      port: number;
      cpes: string[];
      cves: string[];
      source: string;
    }>;
    danglingSubdomains: SubdomainFinding[];
    securityPostureWarnings: string[];
    unavailableChecks: string[];
    originExposureClues: OriginExposureClue[];
  };
  typosquats: TyposquatFinding[];
  dnsAudit: DnsAuditResult | null;
  pqcReadiness: PqcReadinessAssessment;
  trancoRank: TrancoRankInfo | null;
  cveEnrichments: Record<string, CveEnrichmentInfo>;
  scanDiff: ScanDiffSummary | null;
  liveHttpHeaders?: LiveHttpHeaderSnapshot | null;
  distributedChecks?: DistributedCheckReport | null;
  emailExposures?: EmailBreachExposure[];
  publicMentions?: GitHubRepoMention[];
  hostTechMatrix?: HostTechCveEntry[];
  graph: {
    nodes: GraphNodeData[];
    edges: GraphEdgeData[];
  };
  unavailableProviders: ProviderUnavailableEntry[];
  sourcesUsed: Array<{ name: string; status: ProviderResponseStatus; timestamp: string }>;
}

export interface DistributedCheckNodeResult {
  node: string;
  country?: string;
  city?: string;
  ok: boolean | null;
  statusLabel: string;
  latencyMs?: number;
  resolvedAddress?: string;
}

export interface DistributedCheckReport {
  checkType: 'http' | 'ping' | 'dns' | 'tcp';
  target: string;
  provider: 'Check-Host.net JSON API' | 'Globalping API';
  checkedAt: string;
  reportUrl?: string;
  nodes: DistributedCheckNodeResult[];
  error?: string;
}

export interface LiveHttpHeaderSnapshot {
  rawHeaders: string;
  source: string;
  fetchedAt: string;
  statusLine?: string;
  missingSecurityHeaders: string[];
  error?: string;
}

export interface EmailBreachExposure {
  email: string;
  exposed: boolean;
  breaches: string[];
  source: string;
  error?: string;
}

export interface GitHubRepoMention {
  fullName: string;
  htmlUrl: string;
  description?: string;
  stars: number;
  updatedAt: string;
}

export interface HostTechCveEntry {
  host: string;
  relation: 'Root Target' | 'Subdomain' | 'Related SAN Domain' | 'Co-Hosted Domain';
  resolvedIps: string[];
  status: 'idle' | 'scanning' | 'scanned' | 'error';
  headerSource?: string;
  statusLine?: string;
  languages: string[];
  technologies: Array<{
    name: string;
    version?: string;
    category: string;
    evidence: string;
    source: string;
    vendor?: string;
    product?: string;
  }>;
  cves: Array<{
    cve: string;
    cvss?: number;
    summary?: string;
    product?: string;
    source: string;
  }>;
  missingSecurityHeaders: string[];
  error?: string;
}

export interface TyposquatFinding {
  candidate: string;
  mutationType: string;
  resolves: boolean;
  ips: string[];
  hasMx: boolean;
  source: string;
}

export interface OriginExposureClue {
  indicator: string;
  ip: string;
  asn?: number;
  asnName?: string;
  evidence: string;
  source: string;
}

export interface DnsAuditResult {
  dnssecDsCount: number;
  dnssecAlgorithms: Array<{
    algorithmId: number;
    name: string;
    strength: 'strong' | 'legacy' | 'unknown';
  }>;
  caaPolicies: Array<{ tag: string; value: string; flags: number }>;
  nsDiversity: {
    nameservers: Array<{ host: string; ip?: string; asn?: number; asnName?: string }>;
    distinctAsnCount: number;
    singlePointOfFailure: boolean | null;
  };
}

export interface PqcReadinessAssessment {
  shodanPqcTagged: boolean;
  dnssecModernCrypto: boolean | null;
  clientReportSigning: 'ML-DSA-65 + SHA3-512';
  notes: string[];
}
