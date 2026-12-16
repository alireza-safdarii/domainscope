import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { detectPassiveOriginExposure } from '@/modules/osint/origin-exposure';
import {
  checkHibpPwnedHashRange,
  enrichCvesWithEpssAndCircl,
  queryHackerTargetHostSearch,
  queryHibpBreachesCatalog,
  queryTrancoRank,
  queryWaybackSnapshot,
} from '@/providers/enrichment';
import { parseHackerTargetReverseIp } from '@/providers/ip-asn';
import { checkOpenPhishFeed, clearOpenPhishCache } from '@/providers/reputation';
import { FAKE_TEST_HTTP_HEADERS, parseHttpHeadersForTechnologies } from '@/providers/technology';
import { createStixBundle } from '@/utils/export-report';
import {
  clearRateLimitBuckets,
  consumeRateBudget,
  escapeCsvCell,
  sanitizeExternalUrl,
} from '@/utils/security';

function requestUrlToString(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

describe('Additional Keyless CORS Providers', () => {
  beforeEach(() => {
    clearOpenPhishCache();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('detects confirmed phishing URLs from OpenPhish public feed', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          new Response('https://login.evil-phish.test/auth\nhttps://other.test/a', { status: 200 }),
        ),
      ),
    );

    const res = await checkOpenPhishFeed('evil-phish.test');
    expect(res.checked).toBe(true);
    expect(res.matchedUrls).toEqual(['https://login.evil-phish.test/auth']);
  });

  it('parses Tranco rank and Wayback Machine snapshot cleanly', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = requestUrlToString(input);
        if (url.includes('tranco-list.eu')) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                domain: 'iana.org',
                ranks: [{ date: '2026-12-14', rank: 1185 }],
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              archived_snapshots: {
                closest: {
                  available: true,
                  url: 'https://web.archive.org/web/20261212023542/https://iana.org/',
                  timestamp: '20261212023542',
                  status: '200',
                },
              },
            }),
            { status: 200 },
          ),
        );
      }),
    );

    const tranco = await queryTrancoRank('iana.org');
    expect(tranco?.latestRank).toBe(1185);

    const wb = await queryWaybackSnapshot('iana.org');
    expect(wb?.category).toBe('Archive');
    expect(wb?.timestamp).toBe('2026-12-12T02:35:42Z');
  });

  it('enriches CVEs with FIRST EPSS and CIRCL CVE metadata', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = requestUrlToString(input);
        if (url.includes('api.first.org')) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                data: [{ cve: 'CVE-2024-3094', epss: '0.75123', percentile: '0.994' }],
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({ id: 'CVE-2024-3094', summary: 'XZ Utils backdoor', cvss: 10.0 }),
            { status: 200 },
          ),
        );
      }),
    );

    const enriched = await enrichCvesWithEpssAndCircl(['CVE-2024-3094']);
    expect(enriched['CVE-2024-3094']?.epssScore).toBeCloseTo(0.75123, 4);
    expect(enriched['CVE-2024-3094']?.summary).toBe('XZ Utils backdoor');
    expect(enriched['CVE-2024-3094']?.cvss).toBe(10.0);
  });

  it('parses HackerTarget reverse IP results and handles rate-limit / empty responses safely', () => {
    const ok = parseHackerTargetReverseIp('iana.com\niana.net\niana.org\nrs.iana.org\n');
    expect(ok.status).toBe('ok');
    expect(ok.domains).toEqual(['iana.com', 'iana.net', 'iana.org', 'rs.iana.org']);

    const limited = parseHackerTargetReverseIp(
      'API count exceeded - Increase Quota with Membership',
    );
    expect(limited.status).toBe('rate_limited');
    expect(limited.domains).toEqual([]);

    const empty = parseHackerTargetReverseIp('No DNS A records found for 192.0.2.1');
    expect(empty.status).toBe('none');
    expect(empty.domains).toEqual([]);
  });

  it('parses fake HTTP response headers for technology fingerprinting and security gaps', () => {
    const { findings, missingSecurityHeaders } =
      parseHttpHeadersForTechnologies(FAKE_TEST_HTTP_HEADERS);
    expect(findings.some((f) => f.name === 'Nginx' && f.version === '1.18.0')).toBe(true);
    expect(findings.some((f) => f.name === 'PHP' && f.version === '7.4.33')).toBe(true);
    expect(findings.some((f) => f.name === 'WordPress' && f.version === '5.8.2')).toBe(true);
    expect(findings.some((f) => f.name === 'Cloudflare Proxy / WAF')).toBe(true);
    expect(missingSecurityHeaders).toContain('content-security-policy');
    expect(missingSecurityHeaders).toContain('x-frame-options');
  });

  it('correlates HackerTarget HostSearch, HIBP public breaches, and HIBP k-Anonymity range', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = requestUrlToString(input);
        if (url.includes('hackertarget.com/hostsearch')) {
          return Promise.resolve(
            new Response('api.example.com,198.51.100.10\nmail.example.com,198.51.100.20', {
              status: 200,
            }),
          );
        }
        if (url.includes('haveibeenpwned.com/api/v3/breaches')) {
          return Promise.resolve(
            new Response(
              JSON.stringify([
                {
                  Name: 'ExampleBreach',
                  Title: 'Example Corp',
                  Domain: 'example.com',
                  BreachDate: '2023-05-01',
                  PwnCount: 12000,
                  DataClasses: ['Email addresses', 'Passwords'],
                  IsVerified: true,
                },
              ]),
              { status: 200 },
            ),
          );
        }
        if (url.includes('api.pwnedpasswords.com/range/')) {
          // SHA-1('password') = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
          return Promise.resolve(
            new Response('1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\n', { status: 200 }),
          );
        }
        return Promise.resolve(new Response('Not Found', { status: 404 }));
      }),
    );

    const hosts = await queryHackerTargetHostSearch('example.com');
    expect(hosts).toHaveLength(2);
    expect(hosts[0]?.ip).toBe('198.51.100.10');

    const breaches = await queryHibpBreachesCatalog('example.com');
    expect(breaches.status).toBe('ok');
    expect(breaches.value?.[0]?.title).toBe('Example Corp');

    const range = await checkHibpPwnedHashRange('password');
    expect(range.ok).toBe(true);
    expect(range.prefix).toBe('5BAA6');
    expect(range.count).toBe(9545824);
  });

  it('enforces XSS URL sanitization, CSV injection neutralization, rate limiting, and STIX 2.1 export', () => {
    clearRateLimitBuckets();
    expect(sanitizeExternalUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeExternalUrl('https://check-host.net/check-http?host=example.com')).toBe(
      'https://check-host.net/check-http?host=example.com',
    );
    expect(escapeCsvCell('=CMD("calc")')).toBe('"\'=CMD(""calc"")"');

    expect(consumeRateBudget('test-bot', 2, 60_000).allowed).toBe(true);
    expect(consumeRateBudget('test-bot', 2, 60_000).allowed).toBe(true);
    expect(consumeRateBudget('test-bot', 2, 60_000).allowed).toBe(false);

    const bundle = createStixBundle({
      target: {
        raw: 'example.com',
        normalized: 'example.com',
        kind: 'domain',
        apexDomain: 'example.com',
      },
      analyzedAt: '2026-12-15T18:00:00Z',
      healthIndicators: [],
      dns: {
        value: null,
        status: 'unavailable',
        source: 'DoH',
        timestamp: '',
        confidence: 'unknown',
        availability: 'error',
        evidence: [],
      },
      rdap: {
        value: null,
        status: 'unavailable',
        source: 'RDAP',
        timestamp: '',
        confidence: 'unknown',
        availability: 'error',
        evidence: [],
      },
      certificates: {
        value: [],
        status: 'ok',
        source: 'CT',
        timestamp: '',
        confidence: 'medium',
        availability: 'available',
        evidence: [],
      },
      subdomains: {
        value: [],
        status: 'ok',
        source: 'CT',
        timestamp: '',
        confidence: 'medium',
        availability: 'available',
        evidence: [],
      },
      ips: {
        value: [
          {
            ip: '93.184.216.34',
            version: 4,
            reverseDns: [],
            abuseContacts: [],
            openPorts: [443],
            cpes: [],
            cves: ['CVE-2024-0001'],
            tags: [],
            hostnames: [],
            coHostedDomains: [],
            asn: 15133,
            asnName: 'Edgecast',
            sources: ['RIPEstat'],
          },
        ],
        status: 'ok',
        source: 'RIPEstat',
        timestamp: '',
        confidence: 'high',
        availability: 'available',
        evidence: [],
      },
      observatory: {
        value: null,
        status: 'unavailable',
        source: 'Obs',
        timestamp: '',
        confidence: 'unknown',
        availability: 'error',
        evidence: [],
      },
      threats: {
        value: [],
        status: 'ok',
        source: 'OTX',
        timestamp: '',
        confidence: 'medium',
        availability: 'available',
        evidence: [],
      },
      breaches: {
        value: [],
        status: 'ok',
        source: 'HIBP',
        timestamp: '',
        confidence: 'high',
        availability: 'available',
        evidence: [],
      },
      technologies: [],
      externalRelationships: [],
      historical: {
        value: [],
        status: 'ok',
        source: 'CT',
        timestamp: '',
        confidence: 'medium',
        availability: 'available',
        evidence: [],
      },
      exposure: {
        openServices: [],
        danglingSubdomains: [],
        securityPostureWarnings: [],
        unavailableChecks: [],
        originExposureClues: [],
      },
      typosquats: [],
      dnsAudit: null,
      pqcReadiness: {
        shodanPqcTagged: false,
        dnssecModernCrypto: null,
        clientReportSigning: 'ML-DSA-65 + SHA3-512',
        notes: [],
      },
      trancoRank: null,
      cveEnrichments: {},
      scanDiff: null,
      graph: { nodes: [], edges: [] },
      unavailableProviders: [],
      sourcesUsed: [],
    });
    expect(bundle.type).toBe('bundle');
    expect(
      (bundle.objects as Array<{ type: string }>).some((o) => o.type === 'vulnerability'),
    ).toBe(true);
  });

  it('detects direct origin IP leaks via subdomains and SPF ip4 while ignoring secondary CDN IPs', () => {
    const clues = detectPassiveOriginExposure({
      technologies: [
        {
          name: 'Cloudflare',
          category: 'CDN',
          confidence: 'high',
          evidence: 'NS cloudflare.com',
          source: 'DoH',
        },
      ],
      primaryIps: [
        {
          ip: '104.21.10.5',
          version: 4,
          reverseDns: [],
          asnName: 'CLOUDFLARENET',
          abuseContacts: [],
          openPorts: [],
          cpes: [],
          cves: [],
          tags: [],
          hostnames: [],
          coHostedDomains: [],
          sources: ['RIPEstat'],
        },
      ],
      allIps: [
        {
          ip: '104.21.10.5',
          version: 4,
          reverseDns: [],
          asnName: 'CLOUDFLARENET',
          abuseContacts: [],
          openPorts: [],
          cpes: [],
          cves: [],
          tags: [],
          hostnames: [],
          coHostedDomains: [],
          sources: ['RIPEstat'],
        },
        {
          ip: '172.67.20.9',
          version: 4,
          reverseDns: [],
          asnName: 'CLOUDFLARENET',
          abuseContacts: [],
          openPorts: [],
          cpes: [],
          cves: [],
          tags: [],
          hostnames: [],
          coHostedDomains: [],
          sources: ['RIPEstat'],
        },
        {
          ip: '93.184.216.34',
          version: 4,
          reverseDns: [],
          asnName: 'HETZNER-AS',
          abuseContacts: [],
          openPorts: [],
          cpes: [],
          cves: [],
          tags: [],
          hostnames: [],
          coHostedDomains: [],
          sources: ['RIPEstat'],
        },
      ],
      subdomains: [
        {
          hostname: 'www.target.example',
          source: 'CT',
          resolves: true,
          resolvedIps: ['172.67.20.9'],
        },
        {
          hostname: 'direct.target.example',
          source: 'CT',
          resolves: true,
          resolvedIps: ['93.184.216.34'],
        },
      ],
      email: {
        mxRecords: [],
        isNullMx: false,
        spfRecord: 'v=spf1 ip4:45.33.32.156 ~all',
        spfQualifier: 'softfail (~all)',
        spfLookupCount: 0,
        spfExceedsLimit: false,
        spfIncludedDomains: [],
        dmarcRecord: null,
        dmarcPolicy: 'missing',
        dkimSelectorsFound: [],
        dkimCheckedSelectors: [],
        mtaStsRecord: null,
        tlsRptRecord: null,
        bimiRecord: null,
        daneTlsaRecords: [],
        emailProviderGuess: null,
        mxIpReputationTargets: [],
        notes: [],
      },
      historical: [],
    });

    expect(clues.some((c) => c.ip === '172.67.20.9')).toBe(false);
    expect(
      clues.some((c) => c.ip === '93.184.216.34' && c.indicator === 'direct.target.example'),
    ).toBe(true);
    expect(clues.some((c) => c.ip === '45.33.32.156' && c.indicator.includes('SPF TXT'))).toBe(
      true,
    );
  });
});
