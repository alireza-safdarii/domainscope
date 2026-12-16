import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildInitialHostTechMatrix,
  fetchLiveHttpHeaders,
  queryGitHubPublicMentions,
  queryNvdOrCirclProductCves,
  queryXposedOrNotEmails,
  runDistributedNetworkCheck,
  scanHostTechLanguageAndCves,
} from '@/providers/live-recon';
import { parseHttpHeadersForTechnologies } from '@/providers/technology';
import type { DomainScopeAnalysis, ProviderResult } from '@/types/intelligence';

function requestUrlToString(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

describe('Live Automated Browser Recon Providers (Check-Host, Globalping, Headers, NVD, XposedOrNot, GitHub)', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('executes Check-Host JSON API probes and normalizes node telemetry', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = requestUrlToString(input);
        if (url.includes('/check-http?')) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                ok: 1,
                request_id: 'req123',
                permanent_link: 'https://check-host.net/check-report/req123',
                nodes: {
                  'de4.node.check-host.net': ['de', 'Germany', 'Frankfurt'],
                },
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              'de4.node.check-host.net': [[1, 0.145, 'OK', '200', '93.184.216.34']],
            }),
            { status: 200 },
          ),
        );
      }),
    );

    const res = await runDistributedNetworkCheck('iana.org', 'http');
    expect(res.provider).toBe('Check-Host.net JSON API');
    expect(res.nodes).toHaveLength(1);
    expect(res.nodes[0]?.ok).toBe(true);
    expect(res.nodes[0]?.statusLabel).toContain('HTTP 200');
    expect(res.nodes[0]?.latencyMs).toBe(145);
  });

  it('falls back to Globalping API when Check-Host is unavailable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = requestUrlToString(input);
        if (url.includes('check-host.net')) {
          return Promise.resolve(new Response('Blocked', { status: 403 }));
        }
        if (url.endsWith('/v1/measurements')) {
          return Promise.resolve(new Response(JSON.stringify({ id: 'gp-1' }), { status: 202 }));
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: 'finished',
              results: [
                {
                  probe: { country: 'US', city: 'New York', network: 'Cloudflare' },
                  result: {
                    status: 'finished',
                    statusCode: 200,
                    statusCodeName: 'OK',
                    resolvedAddress: '1.1.1.1',
                    timings: { total: 42 },
                  },
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }),
    );

    const res = await runDistributedNetworkCheck('iana.org', 'http');
    expect(res.provider).toBe('Globalping API');
    expect(res.nodes[0]?.statusLabel).toBe('HTTP 200 OK');
    expect(res.nodes[0]?.city).toBe('New York');
  });

  it('fetches live HTTP headers via HackerTarget and detects missing security headers', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          new Response('HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nX-Frame-Options: SAMEORIGIN', {
            status: 200,
          }),
        ),
      ),
    );

    const headers = await fetchLiveHttpHeaders('iana.org');
    expect(headers.source).toBe('HackerTarget HTTP Headers');
    expect(headers.rawHeaders).toContain('nginx/1.18.0');
    expect(headers.missingSecurityHeaders).toContain('content-security-policy');
  });

  it('queries NIST NVD API v2 for technology CVEs', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              vulnerabilities: [
                {
                  cve: {
                    id: 'CVE-2021-23017',
                    descriptions: [{ lang: 'en', value: 'Off-by-one in nginx DNS resolver.' }],
                    metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.7 } }] },
                  },
                },
              ],
            }),
            { status: 200 },
          ),
        ),
      ),
    );

    const cves = await queryNvdOrCirclProductCves('f5', 'nginx', '1.18.0');
    expect(cves).toHaveLength(1);
    expect(cves[0]?.cve).toBe('CVE-2021-23017');
    expect(cves[0]?.cvss).toBe(7.7);
  });

  it('checks domain role/SOA emails on XposedOrNot and public mentions on GitHub', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = requestUrlToString(input);
        if (url.includes('xposedornot.com')) {
          if (url.includes('admin%40acme.example')) {
            return Promise.resolve(
              new Response(JSON.stringify({ breaches: [['Collection1', 'LinkedIn']] }), {
                status: 200,
              }),
            );
          }
          return Promise.resolve(
            new Response(JSON.stringify({ Error: 'Not found' }), { status: 200 }),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  full_name: 'user/acme-recon',
                  html_url: 'https://github.com/user/acme-recon',
                  description: 'Config notes for acme.example',
                  stargazers_count: 12,
                  updated_at: '2026-12-10T00:00:00Z',
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }),
    );

    const emails = await queryXposedOrNotEmails('acme.example', []);
    const admin = emails.find((e) => e.email === 'admin@acme.example');
    expect(admin?.exposed).toBe(true);
    expect(admin?.breaches).toContain('Collection1');

    const repos = await queryGitHubPublicMentions('acme.example');
    expect(repos).toHaveLength(1);
    expect(repos[0]?.fullName).toBe('user/acme-recon');
  });

  it('detects backend programming languages & frameworks from headers and cookies', () => {
    const phpParsed = parseHttpHeadersForTechnologies(
      'HTTP/1.1 200 OK\r\nServer: openresty/1.21.4\r\nSet-Cookie: PHPSESSID=abc; path=/',
    );
    expect(
      phpParsed.findings.some((f) => f.name === 'PHP' && f.category === 'Programming Language'),
    ).toBe(true);
    expect(phpParsed.findings.some((f) => f.name === 'OpenResty')).toBe(true);

    const aspParsed = parseHttpHeadersForTechnologies(
      'HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nX-AspNet-Version: 4.0.30319\r\nSet-Cookie: ASP.NET_SessionId=xyz',
    );
    expect(
      aspParsed.findings.some((f) => f.name.includes('ASP.NET') && f.version === '4.0.30319'),
    ).toBe(true);

    const javaNodePy = parseHttpHeadersForTechnologies(
      'Server: gunicorn/21.2.0\r\nSet-Cookie: JSESSIONID=1; connect.sid=2',
    );
    expect(javaNodePy.findings.some((f) => f.name === 'Python')).toBe(true);
    expect(javaNodePy.findings.some((f) => f.name.includes('Java'))).toBe(true);
    expect(javaNodePy.findings.some((f) => f.name === 'Node.js')).toBe(true);
  });

  it('builds host matrix across subdomains, SANs, and co-hosted domains and scans single host with NVD CVEs', async () => {
    const okRes = <T>(value: T, source: string): ProviderResult<T> => ({
      value,
      status: 'ok',
      source,
      timestamp: '2026-12-16T00:00:00Z',
      confidence: 'high',
      availability: 'available',
      evidence: [],
    });
    const emptyRes = <T>(source: string): ProviderResult<T> => ({
      value: null,
      status: 'unavailable',
      source,
      timestamp: '2026-12-16T00:00:00Z',
      confidence: 'unknown',
      availability: 'unavailable_browser_limitation',
      evidence: [],
    });

    const fixture: DomainScopeAnalysis = {
      target: {
        raw: 'acme.example',
        normalized: 'acme.example',
        kind: 'domain',
        apexDomain: 'acme.example',
      },
      analyzedAt: '2026-12-16T00:00:00Z',
      healthIndicators: [],
      dns: emptyRes('DoH'),
      rdap: emptyRes('RDAP'),
      certificates: okRes(
        [
          {
            id: 'c1',
            issuerName: "Let's Encrypt",
            dnsNames: ['acme.example', 'portal.related.org'],
            isWildcard: false,
            source: 'CT',
          },
        ],
        'CT',
      ),
      subdomains: okRes(
        [
          {
            hostname: 'api.acme.example',
            source: 'CT',
            resolves: true,
            resolvedIps: ['93.184.216.34'],
          },
        ],
        'CT',
      ),
      ips: okRes(
        [
          {
            ip: '93.184.216.34',
            version: 4,
            reverseDns: [],
            abuseContacts: [],
            openPorts: [443],
            cpes: ['cpe:/a:openbsd:openssh:8.4p1'],
            cves: [],
            tags: [],
            hostnames: [],
            coHostedDomains: [{ domain: 'neighbor.example', source: 'HackerTarget' }],
            sources: ['Shodan InternetDB'],
          },
        ],
        'Shodan',
      ),
      observatory: emptyRes('MDN'),
      threats: emptyRes('OTX'),
      breaches: emptyRes('HIBP'),
      technologies: [],
      externalRelationships: [],
      historical: emptyRes('History'),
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
    };

    const matrix = buildInitialHostTechMatrix(fixture);
    expect(matrix.some((r) => r.host === 'acme.example' && r.relation === 'Root Target')).toBe(
      true,
    );
    expect(matrix.some((r) => r.host === 'api.acme.example' && r.relation === 'Subdomain')).toBe(
      true,
    );
    expect(
      matrix.some((r) => r.host === 'related.org' && r.relation === 'Related SAN Domain'),
    ).toBe(true);
    expect(
      matrix.some((r) => r.host === 'neighbor.example' && r.relation === 'Co-Hosted Domain'),
    ).toBe(true);

    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = requestUrlToString(input);
        if (url.includes('globalping.io/v1/measurements') && !url.includes('/gp-sub')) {
          return Promise.resolve(new Response(JSON.stringify({ id: 'gp-sub' }), { status: 202 }));
        }
        if (url.includes('/gp-sub')) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                status: 'finished',
                results: [
                  {
                    result: {
                      status: 'finished',
                      statusCode: 200,
                      statusCodeName: 'OK',
                      rawHeaders: 'Server: nginx/1.18.0\r\nSet-Cookie: PHPSESSID=123',
                    },
                  },
                ],
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              vulnerabilities: [
                {
                  cve: {
                    id: 'CVE-2021-23017',
                    descriptions: [
                      { lang: 'en', value: 'nginx resolver off-by-one vulnerability' },
                    ],
                    metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.7 } }] },
                  },
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }),
    );

    const apiRow = matrix.find((r) => r.host === 'api.acme.example');
    expect(apiRow).toBeDefined();
    if (!apiRow) return;
    const scanned = await scanHostTechLanguageAndCves(
      apiRow,
      new Map([['93.184.216.34', { cpes: ['cpe:/a:openbsd:openssh:8.4p1'], cves: [] }]]),
      new Map(),
    );
    expect(scanned.status).toBe('scanned');
    expect(scanned.languages).toContain('PHP');
    expect(scanned.technologies.some((t) => t.name === 'Nginx' && t.version === '1.18.0')).toBe(
      true,
    );
    expect(scanned.cves.some((c) => c.cve === 'CVE-2021-23017')).toBe(true);
  });
});
