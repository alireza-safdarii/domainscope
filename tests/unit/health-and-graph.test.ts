import { describe, expect, it } from 'vitest';
import { evaluateDomainHealth } from '@/modules/health/evaluate-health';
import { buildRelationshipGraph } from '@/modules/osint/relationship-graph';
import { computeSha3_512Digest } from '@/utils/export-report';
import type { ProviderResult } from '@/types/intelligence';

const VALID_STATUSES = new Set(['Clean', 'Warning', 'Problem', 'Unknown']);

function emptyRes<T>(source: string): ProviderResult<T> {
  return {
    value: null,
    status: 'error',
    source,
    timestamp: '2026-12-15T00:00:00Z',
    confidence: 'unknown',
    availability: 'error',
    error: 'Simulated failure',
    evidence: [],
  };
}

describe('Domain Health Evaluation & Relationship Graph', () => {
  it('returns exactly 4 health indicators with valid statuses and Unknown on missing data', () => {
    const indicators = evaluateDomainHealth({
      kind: 'domain',
      targetName: 'example.com',
      dns: emptyRes('DoH'),
      certificates: emptyRes('Cert Spotter'),
      observatory: emptyRes('MDN Observatory'),
      ips: emptyRes('RIPEstat'),
      reputation: emptyRes('OTX'),
      email: null,
    });

    expect(indicators).toHaveLength(4);
    for (const ind of indicators) {
      expect(VALID_STATUSES.has(ind.status)).toBe(true);
      expect(ind.status).toBe('Unknown');
    }
  });

  it('builds graph nodes and edges strictly from supplied evidence', () => {
    const graph = buildRelationshipGraph({
      target: {
        raw: 'example.com',
        normalized: 'example.com',
        kind: 'domain',
        apexDomain: 'example.com',
      },
      dns: null,
      subdomains: [
        {
          hostname: 'www.example.com',
          source: 'Cert Spotter',
          resolves: true,
          resolvedIps: ['93.184.216.34'],
        },
      ],
      ips: [
        {
          ip: '93.184.216.34',
          version: 4,
          reverseDns: [],
          asn: 15133,
          asnName: 'Edgecast',
          abuseContacts: [],
          openPorts: [],
          cpes: [],
          cves: [],
          tags: [],
          hostnames: [],
          sources: ['RIPEstat'],
        },
      ],
      certificates: [],
      email: null,
      technologies: [],
      relationships: [],
      threats: [],
    });

    expect(graph.nodes.some((n) => n.id === 'domain:example.com')).toBe(true);
    expect(graph.nodes.some((n) => n.id === 'sub:www.example.com')).toBe(true);
    expect(graph.nodes.some((n) => n.id === 'asn:15133')).toBe(true);
    expect(graph.edges.every((e) => e.evidence.length > 0 && e.providerSource.length > 0)).toBe(
      true,
    );
  });

  it('computes deterministic SHA3-512 integrity digests', () => {
    const d1 = computeSha3_512Digest('domainscope-test');
    const d2 = computeSha3_512Digest('domainscope-test');
    expect(d1).toBe(d2);
    expect(d1).toHaveLength(128);
  });
});
