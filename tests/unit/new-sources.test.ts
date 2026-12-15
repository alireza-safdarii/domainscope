import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  enrichCvesWithEpssAndCircl,
  queryTrancoRank,
  queryWaybackSnapshot,
} from '@/providers/enrichment';
import { parseHackerTargetReverseIp } from '@/providers/ip-asn';
import { checkOpenPhishFeed, clearOpenPhishCache } from '@/providers/reputation';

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
});
