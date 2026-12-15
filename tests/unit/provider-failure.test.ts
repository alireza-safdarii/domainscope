import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { queryCertificateTransparency } from '@/providers/crt-sh';
import { clearDohCache, queryAllDomainDns } from '@/providers/google-dns';
import { queryMdnObservatory } from '@/providers/observatory';
import { queryRdapDomain } from '@/providers/rdap';

function requestUrlToString(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

describe('Provider Resilience & Error Handling', () => {
  beforeEach(() => {
    clearDohCache();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('falls back to Google DoH when Cloudflare DoH fails', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrlToString(input);
      if (url.includes('cloudflare-dns.com')) {
        return Promise.resolve(new Response('Service Unavailable', { status: 503 }));
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [{ name: 'example.com.', type: 1, TTL: 300, data: '93.184.216.34' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );
    });

    vi.stubGlobal('fetch', fetchMock);
    const res = await queryAllDomainDns('example.com');
    expect(res.status).not.toBe('error');
    expect(res.value?.resolversUsed).toContain('Google DoH');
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

  it('filters DNSSEC RRSIG (type 46) records out of A and AAAA answer sets', async () => {
    const fetchMock = vi.fn(() =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [
              { name: 'iana.org.', type: 1, TTL: 300, data: '192.0.43.8' },
              {
                name: 'iana.org.',
                type: 46,
                TTL: 300,
                data: 'A 8 2 300 20270101000000 20261201000000 12345 iana.org. SIGNATURE',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      ),
    );

    vi.stubGlobal('fetch', fetchMock);
    const res = await queryAllDomainDns('iana.org');
    expect(res.value?.dnssecValidated).toBe(true);
    expect(res.value?.records.A).toHaveLength(1);
    expect(res.value?.records.A?.[0]?.data).toBe('192.0.43.8');
  });

  it('falls back to Quad9 RFC 8484 binary wire DoH when JSON DoH endpoints fail', async () => {
    const wireBytes = new Uint8Array([
      0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 7, 114, 97, 100, 115,
      104, 105, 100, 3, 99, 111, 109, 0, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
      0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 185, 79, 158, 45,
    ]);

    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrlToString(input);
      if (url.includes('dns.quad9.net')) {
        return Promise.resolve(
          new Response(wireBytes, {
            status: 200,
            headers: { 'Content-Type': 'application/dns-message' },
          }),
        );
      }
      return Promise.resolve(new Response('Blocked', { status: 503 }));
    });

    vi.stubGlobal('fetch', fetchMock);
    const res = await queryAllDomainDns('radshid.com');
    expect(res.status).not.toBe('error');
    expect(res.value?.resolversUsed).toContain('Quad9 DoH');
    expect(res.value?.records.A?.[0]?.data).toBe('185.79.158.45');
  });

  it('maps MDN Observatory HTTP 422 to a clear host-unreachable explanation', async () => {
    const fetchMock = vi.fn(() => Promise.resolve(new Response('Unprocessable', { status: 422 })));
    vi.stubGlobal('fetch', fetchMock);

    const res = await queryMdnObservatory('radshid.com');
    expect(res.status).toBe('error');
    expect(res.error).toContain('HTTP 422');
    expect(res.error).toContain('Mozilla scanner');
  });

  it('falls back to NetworkCalc REST DNS when all DoH resolvers fail', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrlToString(input);
      if (url.includes('networkcalc.com/api/dns/lookup/')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: 'OK',
              hostname: 'radshid.com',
              records: {
                A: [{ address: '185.79.158.45', ttl: 30 }],
                CNAME: [],
                MX: [{ exchange: 'mail.radshid.com', priority: 1 }],
                NS: [{ nameserver: 'e.ns.arvancdn.ir' }],
                SOA: [{ nameserver: 'e.ns.arvancdn.ir', hostmaster: 'hostmaster.arvancloud.ir' }],
                TXT: ['v=spf1 mx ~all'],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        );
      }
      return Promise.resolve(new Response('Blocked', { status: 503 }));
    });

    vi.stubGlobal('fetch', fetchMock);
    const res = await queryAllDomainDns('radshid.com');
    expect(res.status).not.toBe('error');
    expect(res.value?.resolversUsed).toContain('NetworkCalc DNS REST');
    expect(res.value?.records.A?.[0]?.data).toBe('185.79.158.45');
    expect(res.value?.records.MX?.[0]?.data).toBe('1 mail.radshid.com');
  });

  it('falls back to Verisign direct RDAP and explains unsupported .ir registries clearly', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrlToString(input);
      if (url.includes('rdap.org/domain/radshid.com')) {
        return Promise.resolve(new Response('Blocked', { status: 503 }));
      }
      if (url.includes('rdap.verisign.com/com/v1/domain/radshid.com')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ldhName: 'RADSHID.COM',
              handle: '1676769638_DOMAIN_COM-VRSN',
              status: ['client transfer prohibited'],
              nameservers: [{ ldhName: 'E.NS.ARVANCDN.IR' }],
              entities: [
                {
                  roles: ['registrar'],
                  vcardArray: ['vcard', [['fn', {}, 'text', 'Tucows Domains Inc.']]],
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/rdap+json' } },
          ),
        );
      }
      if (url.includes('rdap.org/domain/radshid.ir')) {
        return Promise.resolve(new Response('Not Found', { status: 404 }));
      }
      if (url.includes('networkcalc.com/api/dns/whois/radshid.ir')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: 'OK',
              hostname: 'radshid.ir',
              whois: { registrar: null, registry_created_date: null },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        );
      }
      return Promise.resolve(new Response('Not Found', { status: 404 }));
    });

    vi.stubGlobal('fetch', fetchMock);
    const comRes = await queryRdapDomain('radshid.com');
    expect(comRes.status).toBe('ok');
    expect(comRes.source).toBe('Direct Registry RDAP (.com)');
    expect(comRes.value?.registrar).toBe('Tucows Domains Inc.');

    const irRes = await queryRdapDomain('radshid.ir');
    expect(irRes.status).toBe('unavailable');
    expect(irRes.error).toContain('.ir registry does not publish a public RDAP server');
  });
});
