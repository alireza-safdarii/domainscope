import type {
  AsmAsset,
  AsmFinding,
  AttackPath,
  NormalizedImportedService,
  RiskSeverity,
} from '@/types/asm';
import type { EmailAnalysisResult } from '@/modules/osint/email-analysis';
import type { DomainScopeAnalysis } from '@/types/intelligence';

const SEVERITY_WEIGHT: Record<RiskSeverity, number> = {
  Critical: 50,
  High: 35,
  Medium: 20,
  Low: 10,
  Informational: 3,
};

export function discoverAttackPaths(params: {
  analysis: DomainScopeAnalysis;
  email: EmailAnalysisResult | null;
  assets: AsmAsset[];
  findings: AsmFinding[];
  importedServices: NormalizedImportedService[];
}): AttackPath[] {
  const { analysis, email, assets, findings, importedServices } = params;
  const root = analysis.target.normalized;
  const paths: AttackPath[] = [];
  const findingsByAsset = new Map<string, AsmFinding[]>();

  for (const f of findings) {
    if (f.status === 'resolved' || f.status === 'false_positive') continue;
    const arr = findingsByAsset.get(f.affectedAsset) ?? [];
    arr.push(f);
    findingsByAsset.set(f.affectedAsset, arr);
  }

  const assetCritBoost = (name: string) => {
    const a = assets.find((x) => x.name === name);
    if (!a) return 5;
    return a.criticality === 'Critical' ? 20 : a.criticality === 'High' ? 14 : 8;
  };

  // Chain 1: Root Domain -> IP -> Open Service / CVE (Shodan or Imported Nmap)
  for (const ip of analysis.ips.value ?? []) {
    const ipFindings = findingsByAsset.get(ip.ip) ?? [];
    const importedForIp = importedServices.filter((s) => s.hostIp === ip.ip && s.state === 'open');
    const portCount = ip.openPorts.length + importedForIp.length;

    if (portCount > 0 || ip.cves.length > 0) {
      const topSeverity: RiskSeverity =
        ipFindings[0]?.severity ?? (ip.cves.length > 0 ? 'High' : 'Medium');
      const score =
        SEVERITY_WEIGHT[topSeverity] +
        assetCritBoost(ip.ip) +
        Math.min(20, portCount * 2 + ip.cves.length * 4);

      const endpointLabel =
        importedForIp.length > 0
          ? `Services: ${importedForIp
              .map((s) => `${s.serviceName}:${s.port}`)
              .slice(0, 4)
              .join(', ')}`
          : `Ports: ${ip.openPorts.slice(0, 6).join(', ')}`;

      paths.push({
        id: `path:ip:${ip.ip}`,
        title: `External Infrastructure Chain via ${ip.ip}`,
        priorityScore: Math.min(100, score),
        severity: topSeverity,
        confidence: importedForIp.length > 0 ? 'high' : 'medium',
        steps: [
          { nodeId: `domain:${root}`, label: root, type: 'domain' },
          { nodeId: `ip:${ip.ip}`, label: ip.ip, type: 'ip' },
          { nodeId: `svc:${ip.ip}`, label: endpointLabel || 'Indexed Ports', type: 'endpoint' },
          ...(ip.asn
            ? [
                {
                  nodeId: `asn:${ip.asn}`,
                  label: `AS${ip.asn} ${ip.asnName ?? ''}`.trim(),
                  type: 'asn',
                },
              ]
            : []),
        ],
        evidence: `${root} resolves to ${ip.ip} (${ip.organization ?? ip.asnName ?? 'Unknown ISP'}) with ${ip.openPorts.length} InternetDB port(s), ${importedForIp.length} imported service(s), and ${ip.cves.length} passive CVE(s).`,
        relatedFindingCount: ipFindings.length,
        disclaimer:
          'Potential exposure chain derived from passive/imported evidence; not proof of exploitability.',
      });
    }
  }

  // Chain 2: Subdomain -> Dangling CNAME / Shadow IT -> Potential Unclaimed Cloud Service
  for (const sub of analysis.exposure.danglingSubdomains.slice(0, 6)) {
    const subFindings = findingsByAsset.get(sub.hostname) ?? [];
    paths.push({
      id: `path:dangling:${sub.hostname}`,
      title: `Dangling DNS Takeover Chain (${sub.hostname})`,
      priorityScore: Math.min(100, SEVERITY_WEIGHT.High + assetCritBoost(sub.hostname) + 12),
      severity: 'High',
      confidence: 'medium',
      steps: [
        { nodeId: `domain:${root}`, label: root, type: 'domain' },
        { nodeId: `sub:${sub.hostname}`, label: sub.hostname, type: 'subdomain' },
        {
          nodeId: `cname:${sub.cnameTarget ?? sub.hostname}`,
          label: sub.cnameTarget ?? 'Unclaimed CNAME',
          type: 'dns_record',
        },
      ],
      evidence: sub.danglingIndicator ?? `CNAME on ${sub.hostname} fails active A resolution.`,
      relatedFindingCount: Math.max(1, subFindings.length),
      disclaimer:
        'Potential subdomain takeover chain requiring manual verification of cloud resource reclamation.',
    });
  }

  // Chain 3: Domain -> Subdomain/MX -> Origin IP Outside CDN
  for (const clue of analysis.exposure.originExposureClues.slice(0, 5)) {
    paths.push({
      id: `path:origin:${clue.ip}`,
      title: `Potential CDN Origin Bypass Chain (${clue.indicator})`,
      priorityScore: Math.min(100, SEVERITY_WEIGHT.High + assetCritBoost(clue.indicator) + 10),
      severity: 'High',
      confidence: 'medium',
      steps: [
        { nodeId: `domain:${root}`, label: root, type: 'domain' },
        { nodeId: `clue:${clue.indicator}`, label: clue.indicator, type: 'subdomain' },
        { nodeId: `ip:${clue.ip}`, label: `${clue.ip} (Outside CDN)`, type: 'ip' },
      ],
      evidence: clue.evidence,
      relatedFindingCount: 1,
      disclaimer:
        'Potential origin infrastructure exposure inferred passively; direct origin reachability is not probed.',
    });
  }

  // Chain 4: Domain -> Web App Technology / Security Headers -> Weak Configuration
  if (analysis.observatory.value && (analysis.observatory.value.testsFailed ?? 0) > 0) {
    paths.push({
      id: `path:webapp:${root}`,
      title: `Web Application Security Posture Chain (${root})`,
      priorityScore: Math.min(
        100,
        SEVERITY_WEIGHT.Medium + Math.min(20, (analysis.observatory.value.testsFailed ?? 0) * 3),
      ),
      severity: (analysis.observatory.value.testsFailed ?? 0) >= 4 ? 'Medium' : 'Low',
      confidence: 'high',
      steps: [
        { nodeId: `domain:${root}`, label: root, type: 'domain' },
        {
          nodeId: `webapp:${root}`,
          label: `HTTPS Web App (Observatory ${analysis.observatory.value.grade ?? '?'})`,
          type: 'technology',
        },
        {
          nodeId: `finding:headers:${root}`,
          label: `${analysis.observatory.value.testsFailed} Failed Security Checks`,
          type: 'threat',
        },
      ],
      evidence: `Mozilla MDN Observatory observed grade ${analysis.observatory.value.grade ?? 'Unknown'} with ${analysis.observatory.value.testsFailed} missing/weak HTTP security header checks.`,
      relatedFindingCount: 1,
      disclaimer:
        'Header configuration weakness increases client-side exposure; verify application impact.',
    });
  }

  // Chain 5: Domain -> DNS Email Policy -> Spoofing Surface
  if (
    email &&
    analysis.target.kind === 'domain' &&
    !email.isNullMx &&
    email.dmarcPolicy === 'missing'
  ) {
    paths.push({
      id: `path:email:${root}`,
      title: `Email Domain Spoofing Exposure (${root})`,
      priorityScore: SEVERITY_WEIGHT.Medium + 15,
      severity: 'Medium',
      confidence: 'high',
      steps: [
        { nodeId: `domain:${root}`, label: root, type: 'domain' },
        { nodeId: `dns:dmarc:${root}`, label: 'DNS _dmarc (Missing)', type: 'dns_record' },
        { nodeId: `ext:mail:${root}`, label: 'External Recipient Spoofing Risk', type: 'threat' },
      ],
      evidence: `Domain ${root} lacks a DMARC policy (p=quarantine/reject) in public DNS.`,
      relatedFindingCount: 1,
      disclaimer:
        'Represents email authentication gap observed in DNS; actual mail delivery behavior depends on receiver filtering.',
    });
  }

  return paths.sort((a, b) => b.priorityScore - a.priorityScore);
}
