import type { ConfidenceLevel, DomainScopeAnalysis } from '@/types/intelligence';

export type AsmNavSectionId =
  | 'overview'
  | 'discovery'
  | 'assets'
  | 'attack-surface'
  | 'exposure'
  | 'technology'
  | 'attack-paths'
  | 'findings'
  | 'asset-diff'
  | 'monitoring'
  | 'reports'
  | 'settings';

export type RiskSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type VerificationLabel = 'Verified' | 'Partially Verified' | 'Inaccessible' | 'Unknown';
export type BusinessCriticality = 'Critical' | 'High' | 'Medium' | 'Low';
export type AssetEnvironment = 'Production' | 'Staging' | 'Development' | 'Shadow' | 'Unknown';
export type FindingWorkflowStatus = 'open' | 'in_progress' | 'resolved' | 'false_positive';

export type AsmAssetType =
  | 'root_domain'
  | 'subdomain'
  | 'ip'
  | 'asn'
  | 'certificate'
  | 'technology'
  | 'endpoint'
  | 'imported_service';

export interface AsmAsset {
  id: string;
  targetRoot: string;
  name: string;
  type: AsmAssetType;
  inScope: boolean;
  verification: VerificationLabel;
  criticality: BusinessCriticality;
  environment: AssetEnvironment;
  owner: string;
  businessDescription: string;
  tags: string[];
  sources: string[];
  firstSeen: string;
  lastSeen: string;
  isPotentialShadowIt: boolean;
  shadowItReason?: string;
  metadata: Record<string, string | number | boolean>;
}

export interface AsmFinding {
  id: string;
  targetRoot: string;
  title: string;
  affectedAsset: string;
  severity: RiskSeverity;
  evidence: string;
  confidence: ConfidenceLevel;
  detectionMethod: string;
  remediation: string;
  detectedAt: string;
  sourceProvider: string;
  previousState?: string;
  currentState: string;
  status: FindingWorkflowStatus;
  priority: 'P1' | 'P2' | 'P3' | 'P4';
  notes: string;
}

export interface NormalizedImportedService {
  id: string;
  targetRoot: string;
  hostIp: string;
  hostname?: string;
  port: number;
  protocol: 'tcp' | 'udp';
  state: 'open' | 'filtered' | 'closed' | 'unknown';
  serviceName: string;
  product?: string;
  version?: string;
  sourceFormat: 'nmap-xml' | 'nmap-json';
  importedAt: string;
  scanLabel: string;
}

export interface AsmSnapshot {
  id: string;
  targetRoot: string;
  capturedAt: string;
  postureScore: number;
  summaryCounts: {
    totalAssets: number;
    subdomains: number;
    uniqueIps: number;
    dnsRecords: number;
    technologies: number;
    exposedEndpoints: number;
    findingsTotal: number;
    criticalAssets: number;
    highRiskAssets: number;
  };
  subdomains: string[];
  ips: string[];
  dnsSignatures: string[];
  technologies: string[];
  hostingProviders: string[];
  exposedEndpoints: string[];
  certIds: Array<{ id: string; notAfter?: string; label: string }>;
  securityHeaders: {
    observatoryGrade?: string;
    httpsRedirect?: boolean;
    hsts?: boolean;
    csp?: boolean;
  };
  findingsCountBySeverity: Record<RiskSeverity, number>;
  analysis?: DomainScopeAnalysis;
}

export interface AsmDiffResult {
  baselineId: string;
  baselineCapturedAt: string;
  currentId: string;
  currentCapturedAt: string;
  newSubdomains: string[];
  removedSubdomains: string[];
  newIps: string[];
  removedIps: string[];
  changedDnsRecords: { added: string[]; removed: string[] };
  newTechnologies: string[];
  removedTechnologies: string[];
  changedHostingProviders: { added: string[]; removed: string[] };
  newlyExposedEndpoints: string[];
  removedExposedEndpoints: string[];
  newCertificates: string[];
  expiredCertificates: string[];
  securityHeaderChanges: string[];
  riskScoreDelta: number;
  postureScoreDelta: number;
}

export interface AttackPathStep {
  nodeId: string;
  label: string;
  type: string;
}

export interface AttackPath {
  id: string;
  title: string;
  priorityScore: number;
  severity: RiskSeverity;
  confidence: ConfidenceLevel;
  steps: AttackPathStep[];
  evidence: string;
  relatedFindingCount: number;
  disclaimer: string;
}

export interface PostureScoreBreakdown {
  score: number;
  deductions: Array<{ label: string; points: number; severity: RiskSeverity; reason: string }>;
  summary: string;
}

export interface ScopeRuleConfig {
  targetRoot: string;
  authorizedDomains: string[];
  strictScopeOnly: boolean;
  ownershipToken: string;
  ownershipVerified: boolean;
  ownershipMethod?: 'dns-txt' | 'http-well-known';
  lastVerifiedAt?: string;
}

export interface MonitoringAlert {
  id: string;
  targetRoot: string;
  timestamp: string;
  severity: RiskSeverity;
  message: string;
}

export interface AsmPreferences {
  theme: 'dark' | 'light';
  monitoringEnabled: boolean;
  monitoringIntervalMinutes: number;
  desktopNotifications: boolean;
}

export interface AsmBackupPayload {
  schema: 'domainscope-asm-backup/v1';
  exportedAt: string;
  targets: ScopeRuleConfig[];
  assets: AsmAsset[];
  snapshots: AsmSnapshot[];
  findings: AsmFinding[];
  importedServices: NormalizedImportedService[];
  alerts: MonitoringAlert[];
  preferences: AsmPreferences;
}
