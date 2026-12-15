import { describe, expect, it } from 'vitest';
import { evaluateDomainHealth } from '@/modules/health/evaluate-health';
import { buildRelationshipGraph } from '@/modules/osint/relationship-graph';
import { generateBoundedPermutations } from '@/modules/osint/typosquat-analysis';
import { computeSha3_512Digest, createSignedReportEnvelope } from '@/utils/export-report';
import type { DomainScopeAnalysis, ProviderResult } from '@/types/intelligence';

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

describe('Domain Health Evaluation, Lookalikes, PQC Signing & Graph', () => {
  it('returns exactly 4 health indicators with Unknown on DNS/provider failure (no false Problem)', () => {
    const indicators = evaluateDomainHealth({
      kind: 'domain',
      targetName: 'example.com',
      dns: emptyRes('DoH'),
      certificates: emptyRes('Cert Spotter'),
      observatory: emptyRes('MDN Observatory'),
      ips: emptyRes('RIPEstat'),
      reputation: emptyRes('OTX'),
      email: {
        mxRecords: [],
        isNullMx: false,
        spfRecord: null,
        spfQualifier: 'missing',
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
          coHostedDomains: [],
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

  it('generates bounded lookalike domain permutations excluding the target itself', () => {
    const perms = generateBoundedPermutations('example.com');
    expect(perms.length).toBeGreaterThan(5);
    expect(perms.length).toBeLessThanOrEqual(22);
    expect(perms.some((p) => p.candidate === 'example.com')).toBe(false);
    expect(perms.some((p) => p.candidate === 'example.net')).toBe(true);
  });

  it('computes deterministic SHA3-512 digests and valid ML-DSA-65 signed report envelopes', () => {
    const d1 = computeSha3_512Digest('domainscope-test');
    const d2 = computeSha3_512Digest('domainscope-test');
    expect(d1).toBe(d2);
    expect(d1).toHaveLength(128);

    const minimalAnalysis: DomainScopeAnalysis = {
      target: { raw: 'iana.org', normalized: 'iana.org', kind: 'domain', apexDomain: 'iana.org' },
      analyzedAt: '2026-12-15T00:00:00Z',
      healthIndicators: [],
      dns: emptyRes('DoH'),
      rdap: emptyRes('RDAP'),
      certificates: emptyRes('CT'),
      subdomains: emptyRes('CT'),
      ips: emptyRes('RIPEstat'),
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

    const envelope = createSignedReportEnvelope(minimalAnalysis, true);
    expect(envelope.integrity.pqcSignature?.algorithm).toBe('ML-DSA-65 (FIPS 204)');
    expect(envelope.integrity.pqcSignature?.selfVerified).toBe(true);
    expect(envelope.integrity.pqcSignature?.signatureHex.length).toBeGreaterThan(100);
  });
});
