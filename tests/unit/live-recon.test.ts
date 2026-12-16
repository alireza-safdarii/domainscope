import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  fetchLiveHttpHeaders,
  queryGitHubPublicMentions,
  queryNvdOrCirclProductCves,
  queryXposedOrNotEmails,
  runDistributedNetworkCheck,
} from '@/providers/live-recon';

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
});
