import type {
  AsmAsset,
  AsmFinding,
  NormalizedImportedService,
  PostureScoreBreakdown,
  RiskSeverity,
} from '@/types/asm';
import type { EmailAnalysisResult } from '@/modules/osint/email-analysis';
import type { DomainScopeAnalysis } from '@/types/intelligence';

const SEVERITY_DEDUCTIONS: Record<RiskSeverity, number> = {
  Critical: 18,
  High: 10,
  Medium: 5,
  Low: 2,
  Informational: 0,
};

export function evaluateAsmFindingsAndRisk(params: {
  analysis: DomainScopeAnalysis;
  email: EmailAnalysisResult | null;
  assets: AsmAsset[];
  existingFindings: AsmFinding[];
  importedServices: NormalizedImportedService[];
}): { findings: AsmFinding[]; posture: PostureScoreBreakdown } {
  const { analysis, email, assets, existingFindings, importedServices } = params;
  const targetRoot = analysis.target.normalized;
  const detectedAt = analysis.analyzedAt;
  const prevMap = new Map(existingFindings.map((f) => [f.id, f]));
  const findings: AsmFinding[] = [];

  const pushFinding = (draft: {
    id: string;
    title: string;
    affectedAsset: string;
    severity: RiskSeverity;
    evidence: string;
    confidence: AsmFinding['confidence'];
    detectionMethod: string;
    remediation: string;
    sourceProvider: string;
    currentState: string;
  }) => {
    const prev = prevMap.get(draft.id);
    const defaultPriority: AsmFinding['priority'] =
      draft.severity === 'Critical'
        ? 'P1'
        : draft.severity === 'High'
          ? 'P2'
          : draft.severity === 'Medium'
            ? 'P3'
            : 'P4';

    findings.push({
      id: draft.id,
      targetRoot,
      title: draft.title,
      affectedAsset: draft.affectedAsset,
      severity: draft.severity,
      evidence: draft.evidence,
      confidence: draft.confidence,
      detectionMethod: draft.detectionMethod,
      remediation: draft.remediation,
      detectedAt,
      sourceProvider: draft.sourceProvider,
      previousState: prev?.currentState,
      currentState: draft.currentState,
      status: prev?.status ?? 'open',
      priority: prev?.priority ?? defaultPriority,
      notes: prev?.notes ?? '',
    });
  };

  // 1. Threats & Confirmed Incidents (OTX, OpenPhish, HIBP Breaches)
  for (const t of analysis.threats.value ?? []) {
    if (t.category === 'vulnerability') continue; // Handled below with EPSS/CPE specifics
    pushFinding({
      id: `find:${targetRoot}:threat:${t.id}`,
      title: t.title,
      affectedAsset: targetRoot,
      severity:
        t.classification === 'confirmed'
          ? t.category === 'phishing' || t.category === 'malware'
            ? 'Critical'
            : 'High'
          : 'Medium',
      evidence: t.description,
      confidence: t.classification === 'confirmed' ? 'high' : 'medium',
      detectionMethod: 'Passive threat feed correlation',
      remediation:
        'Investigate reported IOCs, verify DNS/hosting integrity, and rotate exposed credentials or delist false positives.',
      sourceProvider: t.source,
      currentState: `${t.classification}: ${t.category}`,
    });
  }

  // 2. Dangling DNS / Subdomain Takeover Risk
  for (const sub of analysis.exposure.danglingSubdomains) {
    pushFinding({
      id: `find:${targetRoot}:dangling:${sub.hostname}`,
      title: `Potential Subdomain Takeover / Dangling CNAME (${sub.hostname})`,
      affectedAsset: sub.hostname,
      severity: /s3|github|heroku|azure|netlify|vercel|cloudfront/i.test(
        sub.danglingIndicator ?? '',
      )
        ? 'High'
        : 'Medium',
      evidence: sub.danglingIndicator ?? 'Unresolved CNAME record observed in DNS.',
      confidence: 'medium',
      detectionMethod: 'Passive CT + DoH CNAME/A resolution',
      remediation:
        'Remove stale DNS CNAME records pointing to deprovisioned third-party cloud resources or reclaim the target service.',
      sourceProvider: sub.source,
      currentState: `CNAME -> ${sub.cnameTarget ?? 'Unclaimed target'} (NXDOMAIN)`,
    });
  }

  // 3. Passive Origin IP Clues behind CDN
  for (const clue of analysis.exposure.originExposureClues) {
    pushFinding({
      id: `find:${targetRoot}:origin:${clue.ip}`,
      title: `Potential Origin IP Exposure Outside CDN (${clue.ip})`,
      affectedAsset: clue.indicator,
      severity: 'High',
      evidence: clue.evidence,
      confidence: 'medium',
      detectionMethod: 'Passive CDN bypass indicator analysis (CT/HostSearch/MX)',
      remediation:
        'Restrict origin firewall ingress strictly to CDN IP ranges and migrate unproxied subdomains or MX records off origin hosts.',
      sourceProvider: clue.source,
      currentState: `Origin IP candidate: ${clue.ip}`,
    });
  }

  // 4. Shodan InternetDB Correlated CVEs (only observed CVEs — never fabricated)
  for (const ip of analysis.ips.value ?? []) {
    if (ip.rpkiStatus === 'invalid') {
      pushFinding({
        id: `find:${targetRoot}:rpki:${ip.ip}`,
        title: `RPKI Invalid BGP Prefix (${ip.prefix ?? ip.ip})`,
        affectedAsset: ip.ip,
        severity: 'High',
        evidence: `RIPEstat RPKI validation returned "invalid" for AS${ip.asn ?? '?'} announcing ${ip.prefix ?? ip.ip}.`,
        confidence: 'high',
        detectionMethod: 'RIPEstat RPKI Validation API',
        remediation:
          'Contact upstream ASN operator to align ROA (Route Origin Authorization) records.',
        sourceProvider: 'RIPEstat RPKI',
        currentState: 'RPKI Invalid',
      });
    }

    for (const cve of ip.cves.slice(0, 8)) {
      const enr = analysis.cveEnrichments[cve];
      const epss = enr?.epssScore;
      const cvss = enr?.cvss;
      const severity: RiskSeverity =
        (cvss !== undefined && cvss >= 9) || (epss !== undefined && epss >= 0.5)
          ? 'Critical'
          : (cvss !== undefined && cvss >= 7) || (epss !== undefined && epss >= 0.1)
            ? 'High'
            : 'Medium';

      pushFinding({
        id: `find:${targetRoot}:cve:${ip.ip}:${cve}`,
        title: `Passively Correlated CVE: ${cve} on ${ip.ip}`,
        affectedAsset: ip.ip,
        severity,
        evidence:
          `Shodan InternetDB correlated ${cve} on ${ip.ip}${cvss !== undefined ? ` (CVSS ${cvss})` : ''}${epss !== undefined ? ` • EPSS ${(epss * 100).toFixed(2)}%` : ''}. ${enr?.summary ?? ''}`.trim(),
        confidence: 'medium',
        detectionMethod: 'Passive IP/CPE indexing (Shodan InternetDB + FIRST EPSS + CIRCL)',
        remediation:
          'Verify installed package/service version on the host and apply vendor security patches if confirmed vulnerable.',
        sourceProvider: 'Shodan InternetDB + FIRST EPSS',
        currentState: `CVE indexed on ${ip.ip}`,
      });
    }
  }

  // 5. Email & DNS Security Configuration Findings
  if (email && analysis.target.kind === 'domain') {
    if (!email.isNullMx && email.dmarcPolicy === 'missing') {
      pushFinding({
        id: `find:${targetRoot}:dmarc-missing`,
        title: 'Missing DMARC Policy',
        affectedAsset: targetRoot,
        severity: 'Medium',
        evidence: 'No v=DMARC1 TXT record discovered at _dmarc.' + targetRoot,
        confidence: 'high',
        detectionMethod: 'Passive DNS TXT lookup',
        remediation:
          'Publish a DMARC record starting with p=none for monitoring, then enforce p=quarantine or p=reject.',
        sourceProvider: analysis.dns.source,
        currentState: 'DMARC Missing',
      });
    }
    if (!email.isNullMx && email.spfQualifier === 'pass (+all)') {
      pushFinding({
        id: `find:${targetRoot}:spf-plus-all`,
        title: 'Permissive SPF Policy (+all)',
        affectedAsset: targetRoot,
        severity: 'High',
        evidence: `SPF record allows arbitrary senders (+all): ${email.spfRecord ?? ''}`,
        confidence: 'high',
        detectionMethod: 'Passive SPF syntax audit',
        remediation: 'Replace +all with ~all or -all to prevent unauthorized domain spoofing.',
        sourceProvider: analysis.dns.source,
        currentState: 'SPF +all',
      });
    }
    if (email.spfExceedsLimit) {
      pushFinding({
        id: `find:${targetRoot}:spf-lookup-limit`,
        title: 'SPF Exceeds RFC 7208 10-DNS-Lookup Limit',
        affectedAsset: targetRoot,
        severity: 'Low',
        evidence: `Recursive SPF evaluation counted ${email.spfLookupCount}/10 lookups (${email.spfIncludedDomains.join(', ')}).`,
        confidence: 'high',
        detectionMethod: 'Recursive SPF TXT inspection',
        remediation:
          'Consolidate or flatten SPF include mechanisms so total lookups stay at or below 10.',
        sourceProvider: analysis.dns.source,
        currentState: `${email.spfLookupCount} SPF lookups`,
      });
    }
  }

  // 6. MDN Observatory HTTP Security Header Findings
  if (analysis.observatory.value && (analysis.observatory.value.testsFailed ?? 0) > 0) {
    const failed = analysis.observatory.value.testsFailed ?? 0;
    const grade = analysis.observatory.value.grade ?? 'Unknown';
    pushFinding({
      id: `find:${targetRoot}:observatory-headers`,
      title: `Web HTTP Security Header Weaknesses (Grade ${grade})`,
      affectedAsset: targetRoot,
      severity: failed >= 4 || /^[DF]/i.test(grade) ? 'Medium' : 'Low',
      evidence: `Mozilla MDN HTTP Observatory reported ${failed}/${analysis.observatory.value.testsQuantity ?? '?'} failed HTTP checks (Grade ${grade}).`,
      confidence: 'high',
      detectionMethod: 'Mozilla MDN HTTP Observatory v2 passive scan',
      remediation:
        'Enable Strict-Transport-Security (HSTS), Content-Security-Policy (CSP), X-Frame-Options, and X-Content-Type-Options.',
      sourceProvider: 'Mozilla MDN HTTP Observatory v2',
      currentState: `Observatory Grade ${grade}`,
    });
  }

  // 7. Certificate Expiration Check
  const nowMs = Date.now();
  const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
  for (const cert of (analysis.certificates.value ?? []).slice(0, 10)) {
    if (!cert.notAfter) continue;
    const expMs = Date.parse(cert.notAfter);
    if (Number.isNaN(expMs)) continue;
    if (expMs < nowMs) {
      pushFinding({
        id: `find:${targetRoot}:cert-expired:${cert.id}`,
        title: `Expired CT Certificate (${cert.commonName ?? targetRoot})`,
        affectedAsset: cert.commonName ?? targetRoot,
        severity: 'Informational',
        evidence: `Historical CT log certificate issued by ${cert.issuerName} expired on ${cert.notAfter.slice(0, 10)}.`,
        confidence: 'high',
        detectionMethod: 'Certificate Transparency timeline check',
        remediation:
          'Verify whether hostnames on this historical certificate are decommissioned or using a renewed certificate.',
        sourceProvider: cert.source,
        currentState: `Expired ${cert.notAfter.slice(0, 10)}`,
      });
    } else if (expMs - nowMs < thirtyDaysMs && cert.dnsNames.includes(targetRoot)) {
      pushFinding({
        id: `find:${targetRoot}:cert-expiring:${cert.id}`,
        title: `Primary Certificate Expiring Within 30 Days`,
        affectedAsset: targetRoot,
        severity: 'Medium',
        evidence: `CT certificate (${cert.issuerName}) expires on ${cert.notAfter.slice(0, 10)}.`,
        confidence: 'high',
        detectionMethod: 'Certificate Transparency expiration check',
        remediation: 'Ensure automated ACME/CA renewal completes before expiration.',
        sourceProvider: cert.source,
        currentState: `Expires ${cert.notAfter.slice(0, 10)}`,
      });
    }
  }

  // 8. Potential Shadow IT & Authorized Imported Open Sensitive Services
  const shadowCount = assets.filter((a) => a.isPotentialShadowIt).length;
  if (shadowCount > 0) {
    pushFinding({
      id: `find:${targetRoot}:shadow-it`,
      title: `Potential Shadow IT / Unmanaged Assets (${shadowCount})`,
      affectedAsset: targetRoot,
      severity: 'Low',
      evidence: `Identified ${shadowCount} candidate asset(s) with dev/staging/legacy labels, unresolved CT entries, or expired certificates.`,
      confidence: 'low',
      detectionMethod: 'Passive CT + DNS heuristic classification',
      remediation:
        'Review flagged hostnames with asset owners to confirm authorized production usage or decommission.',
      sourceProvider: 'DomainScope ASM Shadow IT Engine',
      currentState: `${shadowCount} candidate(s)`,
    });
  }

  for (const svc of importedServices) {
    if (svc.state === 'open' && [21, 22, 23, 3306, 5432, 6379].includes(svc.port)) {
      pushFinding({
        id: `find:${targetRoot}:imported-svc:${svc.hostIp}:${svc.port}`,
        title: `Authorized Scan: Sensitive Service Exposed (${svc.serviceName}:${svc.port})`,
        affectedAsset: svc.hostIp,
        severity: [23, 3306, 5432, 6379].includes(svc.port) ? 'Critical' : 'High',
        evidence: `${svc.scanLabel} reported ${svc.hostIp}:${svc.port}/${svc.protocol} open (${svc.serviceName} ${svc.product ?? ''} ${svc.version ?? ''}).`,
        confidence: 'high',
        detectionMethod: `Authorized external scan import (${svc.sourceFormat})`,
        remediation:
          'Restrict administrative/database ports behind VPN, Zero-Trust tunnel, or firewall allowlists.',
        sourceProvider: svc.scanLabel,
        currentState: `Open ${svc.port}/${svc.protocol}`,
      });
    }
  }

  // 9. Missing Security Headers from Live CORS-Safe Inspection (when Observatory absent)
  if (
    !analysis.observatory.value?.grade &&
    analysis.liveHttpHeaders?.missingSecurityHeaders &&
    analysis.liveHttpHeaders.missingSecurityHeaders.length > 0
  ) {
    pushFinding({
      id: `find:${targetRoot}:live-missing-sec-headers`,
      title: `Missing Security Headers (${analysis.liveHttpHeaders.missingSecurityHeaders.length})`,
      affectedAsset: targetRoot,
      severity: 'Low',
      evidence: `${analysis.liveHttpHeaders.source} reported missing headers: ${analysis.liveHttpHeaders.missingSecurityHeaders.join(', ')}.`,
      confidence: 'medium',
      detectionMethod: 'CORS-safe live HTTP response header probe',
      remediation:
        'Configure Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, and X-Content-Type-Options at edge/web server.',
      sourceProvider: analysis.liveHttpHeaders.source,
      currentState: `Missing ${analysis.liveHttpHeaders.missingSecurityHeaders.join(', ')}`,
    });
  }

  for (const exp of analysis.emailExposures ?? []) {
    if (exp.exposed && exp.breaches.length > 0) {
      pushFinding({
        id: `find:${targetRoot}:xposed:${exp.email}`,
        title: `Breach Exposure for Role/SOA Email (${exp.email})`,
        affectedAsset: targetRoot,
        severity: 'Medium',
        evidence: `${exp.email} matched ${exp.breaches.length} breach(es): ${exp.breaches.slice(0, 6).join(', ')}.`,
        confidence: 'medium',
        detectionMethod: 'Automated XposedOrNot public email lookup',
        remediation: 'Enforce MFA and rotate passwords/tokens for exposed role mailboxes.',
        sourceProvider: exp.source,
        currentState: `${exp.breaches.length} breach(es)`,
      });
    }
  }

  // Sort findings by severity rank
  const rankOrder: Record<RiskSeverity, number> = {
    Critical: 0,
    High: 1,
    Medium: 2,
    Low: 3,
    Informational: 4,
  };
  findings.sort((a, b) => rankOrder[a.severity] - rankOrder[b.severity]);

  // Explainable Posture Score (100 minus active open/in_progress finding deductions)
  let score = 100;
  const deductions: PostureScoreBreakdown['deductions'] = [];
  for (const f of findings) {
    if (f.status === 'resolved' || f.status === 'false_positive') continue;
    const pts = SEVERITY_DEDUCTIONS[f.severity];
    if (pts > 0) {
      score = Math.max(0, score - pts);
      deductions.push({
        label: f.title,
        points: pts,
        severity: f.severity,
        reason: f.evidence.slice(0, 140),
      });
    }
  }

  return {
    findings,
    posture: {
      score,
      deductions: deductions.slice(0, 10),
      summary:
        deductions.length === 0
          ? 'No active security deductions observed across current ASM findings.'
          : `${deductions.length} active finding(s) deducted ${100 - score} point(s) from baseline 100.`,
    },
  };
}
