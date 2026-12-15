import type {
  AsmAsset,
  AsmDiffResult,
  AsmFinding,
  AsmSnapshot,
  NormalizedImportedService,
  PostureScoreBreakdown,
  RiskSeverity,
} from '@/types/asm';
import type { DomainScopeAnalysis } from '@/types/intelligence';

function diffArrays(prev: string[], curr: string[]): { added: string[]; removed: string[] } {
  const prevSet = new Set(prev);
  const currSet = new Set(curr);
  return {
    added: curr.filter((x) => !prevSet.has(x)),
    removed: prev.filter((x) => !currSet.has(x)),
  };
}

export function createAsmSnapshot(params: {
  analysis: DomainScopeAnalysis;
  assets: AsmAsset[];
  findings: AsmFinding[];
  posture: PostureScoreBreakdown;
  importedServices: NormalizedImportedService[];
}): AsmSnapshot {
  const { analysis, assets, findings, posture, importedServices } = params;
  const dnsEntries: string[] = [];
  if (analysis.dns.value) {
    for (const [typeName, rows] of Object.entries(analysis.dns.value.records)) {
      for (const r of rows) {
        dnsEntries.push(`${typeName}:${r.data}`);
      }
    }
  }

  const ips = (analysis.ips.value ?? []).map((i) => i.ip);
  const hostingProviders = Array.from(
    new Set(
      (analysis.ips.value ?? [])
        .map((i) => i.organization ?? i.asnName ?? i.isp)
        .filter((x): x is string => Boolean(x)),
    ),
  );
  const exposedEndpoints = [
    ...analysis.exposure.openServices.map((s) => `${s.ip}:${s.port}`),
    ...importedServices.filter((s) => s.state === 'open').map((s) => `${s.hostIp}:${s.port}`),
  ];

  const findingsCountBySeverity: Record<RiskSeverity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  for (const f of findings) {
    if (f.status === 'resolved' || f.status === 'false_positive') continue;
    findingsCountBySeverity[f.severity] += 1;
  }

  const subdomains = (analysis.subdomains.value ?? []).map((s) => s.hostname);
  const technologies = analysis.technologies.map(
    (t) => `${t.name}${t.version ? ` ${t.version}` : ''}`,
  );
  const dnsRecordCount = dnsEntries.length;

  return {
    id: `snap:${analysis.target.normalized}:${analysis.analyzedAt}`,
    targetRoot: analysis.target.normalized,
    capturedAt: analysis.analyzedAt,
    postureScore: posture.score,
    summaryCounts: {
      totalAssets: assets.length,
      subdomains: subdomains.length,
      uniqueIps: new Set(ips).size,
      dnsRecords: dnsRecordCount,
      technologies: technologies.length,
      exposedEndpoints: new Set(exposedEndpoints).size,
      findingsTotal: findings.filter(
        (f) => f.status !== 'resolved' && f.status !== 'false_positive',
      ).length,
      criticalAssets: assets.filter((a) => a.criticality === 'Critical').length,
      highRiskAssets: assets.filter((a) => a.criticality === 'High' || a.criticality === 'Critical')
        .length,
    },
    subdomains: Array.from(new Set(subdomains)),
    ips: Array.from(new Set(ips)),
    dnsSignatures: Array.from(new Set(dnsEntries)),
    technologies: Array.from(new Set(technologies)),
    hostingProviders,
    exposedEndpoints: Array.from(new Set(exposedEndpoints)),
    certIds: (analysis.certificates.value ?? []).slice(0, 60).map((c) => ({
      id: c.sha256Fingerprint || c.id,
      notAfter: c.notAfter,
      label: `${c.issuerName}: ${c.commonName ?? c.dnsNames[0] ?? analysis.target.normalized}`,
    })),
    securityHeaders: {
      observatoryGrade: analysis.observatory.value?.grade,
      httpsRedirect: analysis.observatory.value?.httpsRedirect,
      hsts: analysis.observatory.value?.hsts,
      csp: analysis.observatory.value?.csp,
    },
    findingsCountBySeverity,
  };
}

export function compareAsmSnapshots(baseline: AsmSnapshot, current: AsmSnapshot): AsmDiffResult {
  const subDiff = diffArrays(baseline.subdomains, current.subdomains);
  const ipDiff = diffArrays(baseline.ips, current.ips);
  const dnsDiff = diffArrays(baseline.dnsSignatures, current.dnsSignatures);
  const techDiff = diffArrays(baseline.technologies, current.technologies);
  const hostDiff = diffArrays(baseline.hostingProviders, current.hostingProviders);
  const endpointDiff = diffArrays(baseline.exposedEndpoints, current.exposedEndpoints);

  const baseCertMap = new Set(baseline.certIds.map((c) => c.id));
  const newCertificates = current.certIds.filter((c) => !baseCertMap.has(c.id)).map((c) => c.label);

  const nowMs = Date.now();
  const baseExpiredSet = new Set(
    baseline.certIds.filter((c) => c.notAfter && Date.parse(c.notAfter) < nowMs).map((c) => c.id),
  );
  const expiredCertificates = current.certIds
    .filter((c) => c.notAfter && Date.parse(c.notAfter) < nowMs && !baseExpiredSet.has(c.id))
    .map((c) => `${c.label} (${c.notAfter?.slice(0, 10)})`);

  const securityHeaderChanges: string[] = [];
  if (baseline.securityHeaders.observatoryGrade !== current.securityHeaders.observatoryGrade) {
    securityHeaderChanges.push(
      `Observatory Grade: ${baseline.securityHeaders.observatoryGrade ?? 'Unknown'} → ${current.securityHeaders.observatoryGrade ?? 'Unknown'}`,
    );
  }
  if (baseline.securityHeaders.hsts !== current.securityHeaders.hsts) {
    securityHeaderChanges.push(
      `HSTS: ${String(baseline.securityHeaders.hsts ?? 'Unknown')} → ${String(current.securityHeaders.hsts ?? 'Unknown')}`,
    );
  }
  if (baseline.securityHeaders.csp !== current.securityHeaders.csp) {
    securityHeaderChanges.push(
      `CSP: ${String(baseline.securityHeaders.csp ?? 'Unknown')} → ${String(current.securityHeaders.csp ?? 'Unknown')}`,
    );
  }

  const baseRiskSum =
    baseline.findingsCountBySeverity.Critical * 4 +
    baseline.findingsCountBySeverity.High * 3 +
    baseline.findingsCountBySeverity.Medium * 2 +
    baseline.findingsCountBySeverity.Low;
  const currRiskSum =
    current.findingsCountBySeverity.Critical * 4 +
    current.findingsCountBySeverity.High * 3 +
    current.findingsCountBySeverity.Medium * 2 +
    current.findingsCountBySeverity.Low;

  return {
    baselineId: baseline.id,
    baselineCapturedAt: baseline.capturedAt,
    currentId: current.id,
    currentCapturedAt: current.capturedAt,
    newSubdomains: subDiff.added,
    removedSubdomains: subDiff.removed,
    newIps: ipDiff.added,
    removedIps: ipDiff.removed,
    changedDnsRecords: dnsDiff,
    newTechnologies: techDiff.added,
    removedTechnologies: techDiff.removed,
    changedHostingProviders: hostDiff,
    newlyExposedEndpoints: endpointDiff.added,
    removedExposedEndpoints: endpointDiff.removed,
    newCertificates,
    expiredCertificates,
    securityHeaderChanges,
    riskScoreDelta: currRiskSum - baseRiskSum,
    postureScoreDelta: current.postureScore - baseline.postureScore,
  };
}
