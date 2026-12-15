import type { CertTransparencyEntry, ProviderResult, SubdomainFinding } from '@/types/intelligence';
import { resolveHostBasic } from '@/providers/google-dns';

const DANGLING_CNAME_PATTERNS: Array<{ pattern: RegExp; service: string }> = [
  { pattern: /\.github\.io$/i, service: 'GitHub Pages' },
  { pattern: /\.herokuapp\.com$/i, service: 'Heroku' },
  { pattern: /\.azurewebsites\.net$/i, service: 'Azure App Service' },
  { pattern: /\.cloudapp\.azure\.com$/i, service: 'Azure CloudApp' },
  { pattern: /\.s3[.-].*amazonaws\.com$/i, service: 'Amazon S3' },
  { pattern: /\.cloudfront\.net$/i, service: 'AWS CloudFront' },
  { pattern: /\.netlify\.app$/i, service: 'Netlify' },
  { pattern: /\.vercel\.app$/i, service: 'Vercel' },
  { pattern: /\.pantheonsite\.io$/i, service: 'Pantheon' },
  { pattern: /\.zendesk\.com$/i, service: 'Zendesk' },
  { pattern: /\.myshopify\.com$/i, service: 'Shopify' },
  { pattern: /\.bitbucket\.io$/i, service: 'Bitbucket' },
];

export interface SubdomainBundle {
  findings: SubdomainFinding[];
  wildcardDetected: boolean | null;
}

export async function analyzePassiveSubdomains(params: {
  apexDomain: string;
  certificates: CertTransparencyEntry[];
  otxSubdomains: Array<{ hostname: string; firstSeen?: string; lastSeen?: string; source: string }>;
  hostSearchSubdomains?: Array<{ hostname: string; ip?: string; source: string }>;
  skipDohResolution?: boolean;
  signal?: AbortSignal;
}): Promise<ProviderResult<SubdomainBundle>> {
  const {
    apexDomain,
    certificates,
    otxSubdomains,
    hostSearchSubdomains = [],
    skipDohResolution = false,
    signal,
  } = params;
  const timestamp = new Date().toISOString();

  const map = new Map<string, SubdomainFinding>();
  const suffix = `.${apexDomain.toLowerCase()}`;

  const upsert = (
    hostnameRaw: string,
    source: string,
    firstSeen?: string,
    lastSeen?: string,
    ip?: string,
  ) => {
    const clean = hostnameRaw.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    if (!clean || (clean !== apexDomain && !clean.endsWith(suffix))) return;
    if (clean === apexDomain) return;

    const existing = map.get(clean);
    if (!existing) {
      map.set(clean, {
        hostname: clean,
        source,
        firstSeen,
        lastSeen,
        resolves: ip ? true : null,
        resolvedIps: ip ? [ip] : [],
      });
    } else {
      if (!existing.source.includes(source)) {
        existing.source = `${existing.source}, ${source}`;
      }
      if (firstSeen && (!existing.firstSeen || firstSeen < existing.firstSeen)) {
        existing.firstSeen = firstSeen;
      }
      if (lastSeen && (!existing.lastSeen || lastSeen > existing.lastSeen)) {
        existing.lastSeen = lastSeen;
      }
      if (ip && !existing.resolvedIps.includes(ip)) {
        existing.resolvedIps.push(ip);
        existing.resolves = true;
      }
    }
  };

  for (const cert of certificates) {
    for (const name of cert.dnsNames) {
      upsert(name, cert.source, cert.notBefore, cert.notAfter);
    }
  }

  for (const item of otxSubdomains) {
    upsert(item.hostname, item.source, item.firstSeen, item.lastSeen);
  }

  for (const item of hostSearchSubdomains) {
    upsert(item.hostname, item.source, undefined, undefined, item.ip);
  }

  const allFindings = Array.from(map.values()).sort((a, b) => a.hostname.localeCompare(b.hostname));

  if (skipDohResolution) {
    return {
      value: {
        findings: allFindings,
        wildcardDetected: null,
      },
      status: allFindings.length > 0 ? 'partial' : 'unavailable',
      source: 'Certificate Transparency + OTX Passive DNS',
      timestamp,
      confidence: allFindings.length > 0 ? 'medium' : 'unknown',
      availability: 'available',
      evidence: [
        `Discovered ${allFindings.length} passive subdomain(s) without brute-forcing; live DoH resolution skipped because DoH resolvers were unreachable.`,
      ],
    };
  }

  // Wildcard DNS check using non-brute-force random label probe
  let wildcardDetected: boolean | null = null;
  try {
    const probe = `ds-wc-probe-749201.${apexDomain}`;
    const probeRes = await resolveHostBasic(probe, signal);
    wildcardDetected = probeRes.resolves;
  } catch {
    wildcardDetected = null;
  }

  // Resolve up to 10 passive subdomains via DoH to verify active DNS & check dangling CNAMEs
  const toResolve = allFindings.slice(0, 10);
  await Promise.allSettled(
    toResolve.map(async (sub) => {
      const res = await resolveHostBasic(sub.hostname, signal);
      sub.resolves = res.resolves;
      sub.resolvedIps = res.ips;
      sub.cnameTarget = res.cnameTarget;

      if (res.cnameTarget && !res.resolves) {
        const matched = DANGLING_CNAME_PATTERNS.find((p) => p.pattern.test(res.cnameTarget ?? ''));
        if (matched) {
          sub.danglingIndicator = `Potential dangling CNAME to ${matched.service} (${res.cnameTarget}) without active A resolution.`;
        } else {
          sub.danglingIndicator = `Unresolved CNAME target (${res.cnameTarget}) — verify DNS hygiene.`;
        }
      }
    }),
  );

  return {
    value: {
      findings: allFindings,
      wildcardDetected,
    },
    status: allFindings.length > 0 ? 'ok' : 'partial',
    source: 'Certificate Transparency + OTX Passive DNS + DoH Resolution',
    timestamp,
    confidence: allFindings.length > 0 ? 'high' : 'medium',
    availability: 'available',
    evidence: [
      `Discovered ${allFindings.length} passive subdomain(s) without brute-forcing; wildcard DNS ${wildcardDetected === true ? 'detected' : wildcardDetected === false ? 'not detected' : 'unknown'}.`,
    ],
  };
}
