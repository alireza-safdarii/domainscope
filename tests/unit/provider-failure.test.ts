import { afterEach, describe, expect, it, vi } from 'vitest';
import { queryCertificateTransparency } from '@/providers/crt-sh';
import { queryAllDomainDns } from '@/providers/google-dns';

function requestUrlToString(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

describe('Provider Resilience & Error Handling', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('falls back to Cloudflare DoH when Google DoH fails', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrlToString(input);
      if (url.includes('dns.google')) {
        return Promise.resolve(new Response('Service Unavailable', { status: 503 }));
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [{ name: 'example.com.', type: 1, TTL: 300, data: '93.184.216.34' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/dns-json' } },
        ),
      );
    });

    vi.stubGlobal('fetch', fetchMock);
    const res = await queryAllDomainDns('example.com');
    expect(res.status).not.toBe('error');
    expect(res.value?.resolversUsed).toContain('Cloudflare DoH');
    expect(res.value?.records.A?.[0]?.data).toBe('93.184.216.34');
  });

  it('handles crt.sh HTTP 502 gracefully while preserving Cert Spotter results', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrlToString(input);
      if (url.includes('crt.sh')) {
        return Promise.resolve(new Response('Bad Gateway', { status: 502 }));
      }
      return Promise.resolve(
        new Response(
          JSON.stringify([
            {
              id: '101',
              cert_sha256: 'abc123',
              dns_names: ['example.com', 'www.example.com'],
              not_before: '2026-01-01T00:00:00Z',
              not_after: '2026-12-31T00:00:00Z',
              issuer: { friendly_name: "Let's Encrypt" },
            },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );
    });

    vi.stubGlobal('fetch', fetchMock);
    const res = await queryCertificateTransparency('example.com');
    expect(res.status).toBe('partial');
    expect(res.value).toHaveLength(1);
    expect(res.value?.[0]?.issuerName).toBe("Let's Encrypt");
  });
});
