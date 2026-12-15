import type { DomainScopeAnalysis, SubdomainFinding } from '@/types/intelligence';

export interface ShadowItSignal {
  assetName: string;
  reason: string;
  environmentHint: 'Staging' | 'Development' | 'Shadow';
}

const SHADOW_PATTERNS: Array<{
  pattern: RegExp;
  reason: string;
  env: 'Staging' | 'Development' | 'Shadow';
}> = [
  {
    pattern: /(^|\.)(old|legacy|archive|bak|backup|temp|tmp|v1|beta|alpha|demo|poc|sandbox)\./i,
    reason:
      'Legacy, temporary, or sandbox naming pattern observed in CT/DNS logs (Potential Shadow IT).',
    env: 'Shadow',
  },
  {
    pattern: /(^|\.)(dev|staging|stage|uat|qa|test|preprod|int)\./i,
    reason: 'Pre-production/development environment hostname exposed in public DNS or CT logs.',
    env: 'Development',
  },
  {
    pattern:
      /(^|\.)(cpanel|whm|webmail|autodiscover|vpn|jenkins|grafana|kibana|gitlab|jira|wiki|admin)\./i,
    reason: 'Management or internal tooling portal hostname publicly observable.',
    env: 'Shadow',
  },
];

export function detectPotentialShadowIt(
  analysis: DomainScopeAnalysis,
  subdomains: SubdomainFinding[],
): Map<string, ShadowItSignal> {
  const map = new Map<string, ShadowItSignal>();

  for (const sub of subdomains) {
    if (sub.danglingIndicator) {
      map.set(sub.hostname, {
        assetName: sub.hostname,
        reason: `Potential Shadow IT — Dangling DNS indicator: ${sub.danglingIndicator}`,
        environmentHint: 'Shadow',
      });
      continue;
    }

    for (const rule of SHADOW_PATTERNS) {
      if (rule.pattern.test(sub.hostname)) {
        map.set(sub.hostname, {
          assetName: sub.hostname,
          reason: rule.reason,
          environmentHint: rule.env,
        });
        break;
      }
    }

    // Subdomain seen in historical CT logs but no longer resolving in DNS
    if (!map.has(sub.hostname) && sub.resolves === false) {
      map.set(sub.hostname, {
        assetName: sub.hostname,
        reason:
          'Issued public TLS certificate observed in CT logs, but hostname currently fails DNS resolution (possible decommissioned or unmanaged asset).',
        environmentHint: 'Shadow',
      });
    }
  }

  // Flag expired CT certs referencing subdomains
  const nowMs = Date.now();
  for (const cert of analysis.certificates.value ?? []) {
    if (cert.notAfter && Date.parse(cert.notAfter) < nowMs) {
      for (const dnsName of cert.dnsNames) {
        const clean = dnsName.replace(/^\*\./, '').toLowerCase();
        if (clean !== analysis.target.normalized && !map.has(clean)) {
          map.set(clean, {
            assetName: clean,
            reason: `Expired certificate (${cert.notAfter.slice(0, 10)}) in CT history may indicate an unmaintained service.`,
            environmentHint: 'Shadow',
          });
        }
      }
    }
  }

  return map;
}
