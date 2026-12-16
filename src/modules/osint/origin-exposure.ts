import type {
  HistoricalEvent,
  IpIntelligenceData,
  OriginExposureClue,
  SubdomainFinding,
  TechnologyFinding,
} from '@/types/intelligence';
import type { EmailAnalysisResult } from '@/modules/osint/email-analysis';
import { isNonRoutableIpv4, parseIpv4Bytes } from '@/utils/validation';

const CDN_NAME_REGEX =
  /cloudflare|arvancloud|arvan|akamai|fastly|cloudfront|incapsula|imperva|edgecast|sucuri|stackpath|ddos-guard|bunny/i;
const SENSITIVE_ORIGIN_LABELS =
  /^(direct|origin|mail|smtp|cpanel|whm|webmail|ftp|dev|staging|stage|backend|internal|ssh|vpn|admin)\./i;

export function detectPassiveOriginExposure(params: {
  technologies: TechnologyFinding[];
  primaryIps: IpIntelligenceData[];
  allIps?: IpIntelligenceData[];
  subdomains: SubdomainFinding[];
  email: EmailAnalysisResult | null;
  historical: HistoricalEvent[];
}): OriginExposureClue[] {
  const { technologies, primaryIps, allIps = primaryIps, subdomains, email, historical } = params;

  const isBehindCdn =
    technologies.some((t) => t.category === 'CDN' || t.category === 'WAF') ||
    primaryIps.some((ip) => CDN_NAME_REGEX.test(`${ip.asnName ?? ''} ${ip.organization ?? ''}`));

  if (!isBehindCdn) return [];

  const primaryIpSet = new Set(primaryIps.map((i) => i.ip));
  const ipOrgMap = new Map(
    allIps.map((i) => [i.ip, `${i.asnName ?? ''} ${i.organization ?? ''} ${i.isp ?? ''}`]),
  );
  const clues: OriginExposureClue[] = [];
  const seenIps = new Set<string>();

  for (const sub of subdomains) {
    if (!sub.resolves || sub.resolvedIps.length === 0) continue;
    for (const ip of sub.resolvedIps) {
      if (primaryIpSet.has(ip) || seenIps.has(ip)) continue;
      if (parseIpv4Bytes(ip) && isNonRoutableIpv4(ip)) continue;
      const asnInfo = ipOrgMap.get(ip) ?? '';
      if (CDN_NAME_REGEX.test(asnInfo)) continue;
      if (SENSITIVE_ORIGIN_LABELS.test(sub.hostname) || !sub.cnameTarget?.match(CDN_NAME_REGEX)) {
        seenIps.add(ip);
        clues.push({
          indicator: sub.hostname,
          ip,
          evidence: `Unproxied subdomain ${sub.hostname} resolves directly to ${ip}${asnInfo.trim() ? ` (${asnInfo.trim()})` : ''} outside CDN edge IPs (${Array.from(primaryIpSet).join(', ') || 'None'}).`,
          source: sub.source,
        });
      }
    }
  }

  if (email) {
    for (const mx of email.mxRecords) {
      for (const ip of mx.ips) {
        if (primaryIpSet.has(ip) || seenIps.has(ip)) continue;
        if (CDN_NAME_REGEX.test(ipOrgMap.get(ip) ?? '')) continue;
        seenIps.add(ip);
        clues.push({
          indicator: `MX ${mx.exchange}`,
          ip,
          evidence: `Mail exchanger ${mx.exchange} resolves to ${ip}; self-hosted MX infrastructure can expose origin hosting IP/ASN ranges.`,
          source: 'DoH MX/A',
        });
      }
    }

    // Check SPF TXT ip4: entries for direct server IP leaks
    if (email.spfRecord) {
      const spfMatches = email.spfRecord.matchAll(
        /\bip4:((?:\d{1,3}\.){3}\d{1,3})(?:\/(\d{1,2}))?/gi,
      );
      for (const m of spfMatches) {
        const ip = m[1];
        const prefixLen = m[2] ? Number.parseInt(m[2], 10) : 32;
        if (!ip || prefixLen < 24) continue;
        if (primaryIpSet.has(ip) || seenIps.has(ip)) continue;
        if (
          parseIpv4Bytes(ip) &&
          !isNonRoutableIpv4(ip) &&
          !CDN_NAME_REGEX.test(ipOrgMap.get(ip) ?? '')
        ) {
          seenIps.add(ip);
          clues.push({
            indicator: `SPF TXT (${m[0]})`,
            ip,
            evidence: `SPF authorization record explicitly lists ${m[0]}, potentially exposing the origin mail/app server IP.`,
            source: 'DNS TXT (SPF)',
          });
        }
      }
    }
  }

  for (const ev of historical) {
    if (ev.category !== 'Passive DNS') continue;
    const ipMatch = ev.summary.match(/\b((?:\d{1,3}\.){3}\d{1,3})\b/);
    const ip = ipMatch?.[1];
    if (!ip || primaryIpSet.has(ip) || seenIps.has(ip)) continue;
    if (parseIpv4Bytes(ip) && !isNonRoutableIpv4(ip)) {
      seenIps.add(ip);
      clues.push({
        indicator: 'Historical Passive DNS IP',
        ip,
        evidence: `${ev.summary} (historical observation — verify whether still active or decommissioned).`,
        source: ev.source,
      });
    }
    if (clues.length >= 10) break;
  }

  return clues.slice(0, 10);
}
