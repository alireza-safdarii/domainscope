import type {
  CertTransparencyEntry,
  DnsQueryBundle,
  HealthIndicator,
  HealthStatus,
  IpIntelligenceData,
  ObservatoryData,
  ProviderResult,
  TargetKind,
  ThreatFinding,
  TrancoRankInfo,
} from '@/types/intelligence';
import type { EmailAnalysisResult } from '@/modules/osint/email-analysis';
import type { ReputationBundle } from '@/providers/reputation';

export function evaluateDomainHealth(params: {
  kind: TargetKind;
  targetName: string;
  dns: ProviderResult<DnsQueryBundle>;
  certificates: ProviderResult<CertTransparencyEntry[]>;
  observatory: ProviderResult<ObservatoryData>;
  ips: ProviderResult<IpIntelligenceData[]>;
  reputation: ProviderResult<ReputationBundle>;
  email: EmailAnalysisResult | null;
  trancoRank?: TrancoRankInfo | null;
}): HealthIndicator[] {
  const { kind, targetName, dns, certificates, observatory, ips, reputation, email, trancoRank } =
    params;

  // 1. Domain Reputation
  const domainRep = ((): HealthIndicator => {
    if (kind !== 'domain') {
      return {
        id: 'domain_reputation',
        title: 'Domain Reputation',
        status: 'Unknown',
        summary: 'Target is an IP address rather than a domain name.',
        details: [
          'Domain reputation applies to domain names; inspect IP Reputation for this address.',
        ],
        distinctions: ['Domain reputation is evaluated separately from underlying IP reputation.'],
        sources: [],
        confidence: 'unknown',
      };
    }

    if (reputation.status === 'error' || !reputation.value) {
      return {
        id: 'domain_reputation',
        title: 'Domain Reputation',
        status: 'Unknown',
        summary: 'Public domain reputation feeds could not be reached.',
        details: [reputation.error ?? 'Public threat intelligence provider unavailable.'],
        distinctions: [
          'Commercial threat feeds requiring private API keys (VirusTotal, URLhaus, ThreatFox) are unavailable in serverless mode.',
        ],
        sources: [reputation.source],
        confidence: 'unknown',
      };
    }

    const findings = reputation.value.findings;
    const confirmedMalicious = findings.filter(
      (f) =>
        f.classification === 'confirmed' && (f.category === 'malware' || f.category === 'phishing'),
    );
    const pulseIndicators = findings.filter((f) => f.classification === 'indicator');

    let status: HealthStatus = 'Clean';
    let summary = `No phishing, malware, or malicious domain reports observed for ${targetName} across available public feeds.`;

    if (confirmedMalicious.length > 0) {
      status = 'Problem';
      summary = `${confirmedMalicious.length} confirmed malware or phishing association(s) reported in public intelligence.`;
    } else if (pulseIndicators.length > 0) {
      status = 'Warning';
      summary = `${pulseIndicators.length} public threat intelligence indicator(s) reference this domain.`;
    }

    return {
      id: 'domain_reputation',
      title: 'Domain Reputation',
      status,
      summary,
      details: [
        `Active threat indicators: ${pulseIndicators.length} (OTX referenced pulses: ${reputation.value.otxPulseCount})`,
        `AlienVault OTX malware samples: ${reputation.value.otxMalwareCount}`,
        ...(trancoRank
          ? [
              `Tranco Research Rank: #${trancoRank.latestRank.toLocaleString()} (${trancoRank.latestDate})`,
            ]
          : []),
      ],
      distinctions: [
        'Domain reputation is distinct from IP reputation; shared hosting or CDN IPs may carry unrelated reports.',
      ],
      sources: [reputation.source],
      confidence: reputation.confidence,
    };
  })();

  // 2. SSL Certificate
  const sslCert = ((): HealthIndicator => {
    if (kind !== 'domain') {
      return {
        id: 'ssl_certificate',
        title: 'SSL Certificate',
        status: 'Unknown',
        summary:
          'Direct TLS hostname certificates cannot be reliably evaluated for a bare IP without a hostname.',
        details: [
          'Provide a domain name to inspect Certificate Transparency logs and HTTPS posture.',
        ],
        distinctions: ['Browser JavaScript cannot perform raw TLS socket handshakes.'],
        sources: [],
        confidence: 'unknown',
      };
    }

    const certs = certificates.value ?? [];
    const obs = observatory.value;

    if (certs.length === 0 && !obs) {
      return {
        id: 'ssl_certificate',
        title: 'SSL Certificate',
        status: 'Unknown',
        summary: 'Certificate Transparency and HTTPS posture data could not be retrieved.',
        details: [
          certificates.error ?? observatory.error ?? 'Public CT / Observatory lookup unavailable.',
        ],
        distinctions: [
          'Browsers cannot directly inspect raw peer TLS certificate chains; DomainScope relies on Certificate Transparency logs and MDN HTTP Observatory.',
        ],
        sources: [certificates.source, observatory.source],
        confidence: 'unknown',
      };
    }

    const now = Date.now();
    const matchingCerts = certs.filter((c) =>
      c.dnsNames.some(
        (n) => n === targetName || (n.startsWith('*.') && targetName.endsWith(n.slice(1))),
      ),
    );
    const activeMatching = matchingCerts.filter((c) => {
      const exp = c.notAfter ? Date.parse(c.notAfter) : NaN;
      return !Number.isNaN(exp) && exp > now;
    });

    const latestCert = activeMatching[0] ?? matchingCerts[0] ?? certs[0];
    const expMs = latestCert?.notAfter ? Date.parse(latestCert.notAfter) : NaN;
    const daysLeft = !Number.isNaN(expMs)
      ? Math.floor((expMs - now) / (1000 * 60 * 60 * 24))
      : null;

    let status: HealthStatus = 'Clean';
    let summary = 'Active public SSL/TLS certificate observed in Certificate Transparency logs.';

    if (obs && obs.httpsRedirect === false) {
      status = 'Warning';
      summary = 'HTTPS availability or redirect posture returned a warning from MDN Observatory.';
    }
    if (daysLeft !== null && daysLeft < 0) {
      status = 'Problem';
      summary =
        'Most recent matching Certificate Transparency record appears expired with no newer issuance observed.';
    } else if (daysLeft !== null && daysLeft <= 14) {
      status = 'Warning';
      summary = `Observed certificate expires within ${daysLeft} day(s).`;
    } else if (activeMatching.length === 0 && certs.length > 0) {
      status = 'Warning';
      summary =
        'Certificates were found for related hostnames, but no active matching SAN certificate was confirmed.';
    }

    const details: string[] = [];
    if (latestCert) {
      details.push(`Issuer: ${latestCert.issuerName}`);
      if (latestCert.notAfter) {
        details.push(
          `Expiration: ${latestCert.notAfter.slice(0, 10)}${daysLeft !== null ? ` (${daysLeft} days)` : ''}`,
        );
      }
      details.push(
        `Hostname SAN match: ${matchingCerts.length > 0 ? 'Verified in CT logs' : 'Not directly matched'}`,
      );
    }
    if (obs?.grade) {
      details.push(`MDN HTTP Observatory HTTPS posture: Grade ${obs.grade}`);
    }

    return {
      id: 'ssl_certificate',
      title: 'SSL Certificate',
      status,
      summary,
      details,
      distinctions: [
        'Verified via public Certificate Transparency logs and MDN Observatory rather than raw browser TLS socket inspection.',
      ],
      sources: [certificates.source, observatory.source].filter(Boolean),
      confidence: activeMatching.length > 0 ? 'high' : 'medium',
    };
  })();

  // 3. IP Reputation
  const ipRep = ((): HealthIndicator => {
    const ipList = ips.value ?? [];
    if (ipList.length === 0) {
      return {
        id: 'ip_reputation',
        title: 'IP Reputation',
        status: 'Unknown',
        summary: 'No public IP address could be resolved or enriched.',
        details: [ips.error ?? 'DNS A/AAAA resolution did not return a public IP.'],
        distinctions: [
          'IP reputation evaluates hosting/edge IPs separately from domain and email sending reputation.',
        ],
        sources: [ips.source],
        confidence: 'unknown',
      };
    }

    const abuseHit = reputation.value?.ipAbuseHit ?? false;
    const allCves = ipList.flatMap((i) => i.cves);
    const maliciousIpFindings = (reputation.value?.findings ?? []).filter(
      (f: ThreatFinding) => f.category === 'malicious_ip' || f.category === 'abuse',
    );

    let status: HealthStatus = 'Clean';
    let summary = `Resolved ${ipList.length} public IP(s) with no public abuse or blacklist hits in available sources.`;

    if (abuseHit || maliciousIpFindings.some((f) => f.classification === 'confirmed')) {
      status = 'Problem';
      summary = 'Public IP abuse or malicious infrastructure reports detected.';
    } else if (allCves.length > 0 || maliciousIpFindings.length > 0) {
      status = 'Warning';
      summary = `${allCves.length} passive CVE reference(s) or threat pulse indicator(s) associated with resolved IP infrastructure.`;
    }

    return {
      id: 'ip_reputation',
      title: 'IP Reputation',
      status,
      summary,
      details: ipList
        .slice(0, 3)
        .map(
          (i) =>
            `${i.ip} — ${i.asn ? `AS${i.asn}` : 'ASN Unknown'} (${i.organization ?? i.isp ?? 'Unknown Org'})`,
        ),
      distinctions: [
        'Website/CDN IP reputation does not equal email sending IP reputation.',
        'Key-gated DNSBLs (Spamhaus over public DoH, AbuseIPDB) are excluded without private credentials.',
      ],
      sources: [ips.source, reputation.source].filter(Boolean),
      confidence: 'medium',
    };
  })();

  // 4. Email Reputation
  const emailRep = ((): HealthIndicator => {
    if (kind !== 'domain' || !email || dns.status === 'error' || !dns.value) {
      return {
        id: 'email_reputation',
        title: 'Email Reputation',
        status: 'Unknown',
        summary:
          kind !== 'domain'
            ? 'Email authentication (MX/SPF/DKIM/DMARC) applies to domain names, not bare IP addresses.'
            : 'Public DNS records could not be retrieved; email security status cannot be determined.',
        details: dns.error ? [dns.error] : [],
        distinctions: ['Absence from a blacklist does not guarantee email delivery to inboxes.'],
        sources: dns.source ? [dns.source] : [],
        confidence: 'unknown',
      };
    }

    const hasMx = email.mxRecords.length > 0;
    const hasSpf = Boolean(email.spfRecord);
    const hasDmarc = Boolean(email.dmarcRecord);
    const dmarcEnforced = email.dmarcPolicy === 'quarantine' || email.dmarcPolicy === 'reject';

    let status: HealthStatus = 'Clean';
    let summary = 'MX, SPF, and enforcing DMARC policy detected in public DNS.';

    if (!hasMx && !hasSpf && !hasDmarc) {
      status = 'Problem';
      summary =
        'No MX, SPF, or DMARC records found; domain lacks basic email authentication protections.';
    } else if (email.spfQualifier === 'pass (+all)' || email.spfExceedsLimit) {
      status = 'Problem';
      summary = email.spfExceedsLimit
        ? `SPF exceeds RFC 7208 10-DNS-lookup limit (${email.spfLookupCount}/10), causing PermError.`
        : 'SPF record uses +all, allowing any IP address to authorize mail for this domain.';
    } else if (!hasSpf || !hasDmarc || !dmarcEnforced) {
      status = 'Warning';
      summary = !hasSpf
        ? 'SPF record is missing.'
        : !hasDmarc
          ? 'DMARC record is missing; spoofing protection is incomplete.'
          : 'DMARC is in monitoring mode (p=none) without quarantine or reject enforcement.';
    }

    const details = [
      `MX records: ${
        email.mxRecords.length > 0
          ? email.mxRecords
              .map((m) => m.exchange)
              .slice(0, 3)
              .join(', ')
          : 'None found'
      }`,
      `SPF: ${email.spfRecord ? `${email.spfQualifier} (${email.spfLookupCount}/10 DNS lookups)` : 'Missing'}`,
      `DMARC: ${email.dmarcRecord ? `p=${email.dmarcPolicy}` : 'Missing'}`,
      `DKIM (common selectors): ${email.dkimSelectorsFound.length > 0 ? email.dkimSelectorsFound.map((d) => d.selector).join(', ') : 'No common selector discovered passively'}`,
      `MTA-STS: ${email.mtaStsRecord ? 'Configured' : 'Not detected'} • BIMI: ${email.bimiRecord ? 'Configured' : 'Not detected'}`,
    ];

    return {
      id: 'email_reputation',
      title: 'Email Reputation',
      status,
      summary,
      details,
      distinctions: [
        'Email sending IP reputation (MX/SPF senders) is separate from web server IP reputation.',
        'Absence from a blacklist and valid SPF/DMARC records do not guarantee email deliverability to recipient inboxes.',
      ],
      sources: ['Google DoH / Cloudflare DoH'],
      confidence: 'high',
    };
  })();

  return [domainRep, sslCert, ipRep, emailRep];
}
