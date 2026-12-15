import { beforeEach, describe, expect, it } from 'vitest';
import { buildNormalizedAsmAssets } from '@/modules/asm/asset-inventory';
import { discoverAttackPaths } from '@/modules/asm/attack-paths';
import { compareAsmSnapshots, createAsmSnapshot } from '@/modules/asm/diff-engine';
import {
  importAuthorizedScanContent,
  parseNmapJsonScan,
  parseNmapXmlScan,
} from '@/modules/asm/nmap-importer';
import { evaluateAsmFindingsAndRisk } from '@/modules/asm/risk-engine';
import {
  buildOwnershipToken,
  createDefaultScopeConfig,
  isAssetInScope,
} from '@/modules/asm/scope-and-ownership';
import { detectPotentialShadowIt } from '@/modules/asm/shadow-it';
import type { DomainScopeAnalysis, ProviderResult } from '@/types/intelligence';
import {
  clearAllAsmDatabase,
  exportFullAsmBackup,
  importFullAsmBackup,
  saveTargetConfig,
} from '@/utils/asm-db';
import { buildAsmHtmlReport } from '@/utils/asm-reports';

function okRes<T>(value: T, source: string): ProviderResult<T> {
  return {
    value,
    status: 'ok',
    source,
    timestamp: '2026-12-15T12:00:00Z',
    confidence: 'high',
    availability: 'available',
    evidence: ['fixture'],
  };
}

function emptyRes<T>(source: string): ProviderResult<T> {
  return {
    value: null,
    status: 'unavailable',
    source,
    timestamp: '2026-12-15T12:00:00Z',
    confidence: 'unknown',
    availability: 'unavailable_browser_limitation',
    evidence: [],
  };
}

function createSampleAnalysis(analyzedAt = '2026-12-15T12:00:00Z'): DomainScopeAnalysis {
  return {
    target: {
      raw: 'acme.example',
      normalized: 'acme.example',
      kind: 'domain',
      apexDomain: 'acme.example',
    },
    analyzedAt,
    healthIndicators: [],
    dns: okRes(
      {
        records: {
          A: [
            {
              name: 'acme.example',
              type: 1,
              typeName: 'A',
              ttl: 300,
              data: '93.184.216.34',
              resolver: 'DoH',
            },
          ],
        },
        dnssecValidated: true,
        resolversUsed: ['Google DoH'],
        errors: {},
      },
      'Google DoH',
    ),
    rdap: emptyRes('RDAP'),
    certificates: okRes(
      [
        {
          id: 'ct-1',
          issuerName: "Let's Encrypt",
          commonName: 'legacy-dev.acme.example',
          dnsNames: ['legacy-dev.acme.example', 'acme.example'],
          notBefore: '2025-01-01T00:00:00Z',
          notAfter: '2025-04-01T00:00:00Z',
          isWildcard: false,
          source: 'Cert Spotter',
        },
      ],
      'Cert Spotter',
    ),
    subdomains: okRes(
      [
        {
          hostname: 'legacy-dev.acme.example',
          source: 'Cert Spotter',
          resolves: false,
          resolvedIps: [],
        },
        {
          hostname: 'portal.acme.example',
          source: 'Cert Spotter',
          resolves: true,
          resolvedIps: ['93.184.216.34'],
          cnameTarget: 'unclaimed.azurewebsites.net',
          danglingIndicator: 'Potential dangling CNAME target',
        },
      ],
      'Cert Spotter',
    ),
    ips: okRes(
      [
        {
          ip: '93.184.216.34',
          version: 4,
          reverseDns: ['edge.acme.example'],
          asn: 15133,
          asnName: 'Edgecast',
          organization: 'Edgecast Networks',
          abuseContacts: [],
          openPorts: [80, 443, 8443],
          cpes: ['cpe:/a:nginx:nginx:1.18.0'],
          cves: ['CVE-2021-23017'],
          tags: [],
          hostnames: ['acme.example'],
          coHostedDomains: [{ domain: 'unrelated-neighbor.org', source: 'HackerTarget' }],
          sources: ['RIPEstat', 'Shodan InternetDB'],
        },
      ],
      'RIPEstat',
    ),
    observatory: okRes(
      {
        grade: 'C-',
        score: 45,
        hsts: false,
        csp: false,
        httpsRedirect: true,
      },
      'MDN Observatory',
    ),
    threats: okRes([], 'OTX'),
    breaches: emptyRes('HIBP'),
    technologies: [
      {
        name: 'nginx',
        version: '1.18.0',
        category: 'Web Server',
        confidence: 'medium',
        evidence: 'Shodan CPE',
        source: 'Shodan InternetDB',
      },
    ],
    externalRelationships: [],
    historical: emptyRes('History'),
    exposure: {
      openServices: [
        {
          ip: '93.184.216.34',
          port: 443,
          cpes: ['cpe:/a:nginx:nginx:1.18.0'],
          cves: ['CVE-2021-23017'],
          source: 'Shodan InternetDB',
        },
      ],
      danglingSubdomains: [
        {
          hostname: 'portal.acme.example',
          source: 'DoH',
          resolves: true,
          resolvedIps: ['93.184.216.34'],
          cnameTarget: 'unclaimed.azurewebsites.net',
          danglingIndicator: 'Potential dangling CNAME target',
        },
      ],
      securityPostureWarnings: [],
      unavailableChecks: [],
      originExposureClues: [],
    },
    typosquats: [],
    dnsAudit: null,
    pqcReadiness: {
      shodanPqcTagged: false,
      dnssecModernCrypto: true,
      clientReportSigning: 'ML-DSA-65 + SHA3-512',
      notes: [],
    },
    trancoRank: null,
    cveEnrichments: {
      'CVE-2021-23017': {
        cve: 'CVE-2021-23017',
        epssScore: 0.42,
        epssPercentile: 0.91,
      },
    },
    scanDiff: null,
    graph: { nodes: [], edges: [] },
    unavailableProviders: [],
    sourcesUsed: [],
  };
}

describe('ASM Engines (Discovery, Scope, Risk, Diff, Nmap Import, Reports, IndexedDB Backup)', () => {
  beforeEach(async () => {
    await clearAllAsmDatabase();
  });

  it('parses Nmap XML and JSON scan results cleanly and rejects malformed input', () => {
    const xml = `<?xml version="1.0"?>
      <nmaprun scanner="nmap">
        <host>
          <address addr="93.184.216.34" addrtype="ipv4" />
          <hostnames><hostname name="api.acme.example" /></hostnames>
          <ports>
            <port protocol="tcp" portid="443"><state state="open" /><service name="https" product="nginx" version="1.24" /></port>
            <port protocol="tcp" portid="22"><state state="filtered" /><service name="ssh" /></port>
          </ports>
        </host>
      </nmaprun>`;
    const parsedXml = parseNmapXmlScan(xml, 'acme.example');
    expect(parsedXml).toHaveLength(2);
    expect(parsedXml[0]?.hostIp).toBe('93.184.216.34');
    expect(parsedXml[0]?.state).toBe('open');
    expect(parsedXml[0]?.product).toBe('nginx');

    const json = JSON.stringify([
      { ip: '1.1.1.1', port: 53, protocol: 'udp', state: 'open', service: 'domain' },
    ]);
    const parsedJson = parseNmapJsonScan(json, 'acme.example');
    expect(parsedJson).toHaveLength(1);
    expect(parsedJson[0]?.protocol).toBe('udp');

    expect(() => importAuthorizedScanContent('not valid json or xml', 'acme.example')).toThrow();
  });

  it('enforces scope boundaries and deterministic ownership tokens', () => {
    const scope = createDefaultScopeConfig('acme.example');
    expect(buildOwnershipToken('ACME.EXAMPLE')).toBe(scope.ownershipToken);
    expect(isAssetInScope('api.acme.example', scope)).toBe(true);
    expect(isAssetInScope('unrelated-neighbor.org', scope)).toBe(false);
    expect(isAssetInScope('93.184.216.34', scope)).toBe(true);
  });

  it('detects potential Shadow IT and builds normalized inventory with scope segregation', () => {
    const analysis = createSampleAnalysis();
    const shadow = detectPotentialShadowIt(analysis, analysis.subdomains.value ?? []);
    expect(shadow.has('legacy-dev.acme.example')).toBe(true);
    expect(shadow.get('portal.acme.example')?.reason).toMatch(/Potential Shadow IT/i);

    const assets = buildNormalizedAsmAssets({
      analysis,
      scope: createDefaultScopeConfig('acme.example'),
      existingAssets: [],
      importedServices: [],
    });

    const neighbor = assets.find((a) => a.name === 'unrelated-neighbor.org');
    expect(neighbor?.inScope).toBe(false);
    expect(neighbor?.tags).toContain('out-of-scope');
  });

  it('evaluates explainable findings, Posture Score deductions, and attack path priority', () => {
    const analysis = createSampleAnalysis();
    const assets = buildNormalizedAsmAssets({
      analysis,
      scope: createDefaultScopeConfig('acme.example'),
      existingAssets: [],
      importedServices: [],
    });

    const { findings, posture } = evaluateAsmFindingsAndRisk({
      analysis,
      email: null,
      assets,
      existingFindings: [],
      importedServices: [],
    });

    expect(findings.length).toBeGreaterThanOrEqual(3);
    expect(posture.score).toBeLessThan(100);
    expect(posture.deductions.length).toBeGreaterThan(0);

    // Marking findings as false_positive restores posture score points
    const triaged = findings.map((f) => ({ ...f, status: 'false_positive' as const }));
    const afterTriage = evaluateAsmFindingsAndRisk({
      analysis,
      email: null,
      assets,
      existingFindings: triaged,
      importedServices: [],
    });
    expect(afterTriage.posture.score).toBe(100);

    const paths = discoverAttackPaths({
      analysis,
      email: null,
      assets,
      findings,
      importedServices: [],
    });
    expect(paths.some((p) => p.id.startsWith('path:dangling:'))).toBe(true);
    expect(paths.every((p) => p.disclaimer.length > 10)).toBe(true);
  });

  it('computes accurate snapshot diffs (added/removed subdomains, tech, IPs, score delta)', () => {
    const baseAnalysis = createSampleAnalysis('2026-12-14T12:00:00Z');
    const currAnalysis = createSampleAnalysis('2026-12-15T12:00:00Z');
    if (currAnalysis.subdomains.value) {
      currAnalysis.subdomains.value.push({
        hostname: 'new-api.acme.example',
        source: 'CT',
        resolves: true,
        resolvedIps: ['1.2.3.4'],
      });
    }
    currAnalysis.technologies.push({
      name: 'React',
      category: 'CMS / Framework',
      confidence: 'medium',
      evidence: 'DOM',
      source: 'Scanner',
    });

    const baseSnap = createAsmSnapshot({
      analysis: baseAnalysis,
      assets: [],
      findings: [],
      posture: {
        score: 72,
        deductions: [],
        summary: 'baseline',
      },
      importedServices: [],
    });
    const currSnap = createAsmSnapshot({
      analysis: currAnalysis,
      assets: [],
      findings: [],
      posture: {
        score: 80,
        deductions: [],
        summary: 'improved',
      },
      importedServices: [],
    });

    const diff = compareAsmSnapshots(baseSnap, currSnap);
    expect(diff.newSubdomains).toContain('new-api.acme.example');
    expect(diff.newTechnologies).toContain('React');
    expect(diff.postureScoreDelta).toBe(8);
  });

  it('escapes HTML safely in ASM executive reports and round-trips local backups', async () => {
    const analysis = createSampleAnalysis();
    const html = buildAsmHtmlReport({
      analysis,
      scope: createDefaultScopeConfig('acme.example'),
      assets: [],
      findings: [
        {
          id: 'f1',
          targetRoot: 'acme.example',
          title: '<script>alert(1)</script>',
          affectedAsset: 'acme.example',
          severity: 'High',
          evidence: '<b>raw</b>',
          confidence: 'high',
          detectionMethod: 'test',
          remediation: 'fix',
          detectedAt: analysis.analyzedAt,
          sourceProvider: 'test',
          currentState: 'open',
          status: 'open',
          priority: 'P1',
          notes: '',
        },
      ],
      posture: {
        score: 82,
        deductions: [],
        summary: 'test',
      },
      attackPaths: [],
      diff: null,
      snapshots: [],
    });

    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('1. Executive Summary');
    expect(html).toContain('10. Recommended Remediation');

    await saveTargetConfig(createDefaultScopeConfig('acme.example'));
    const backup = await exportFullAsmBackup();
    const json = JSON.stringify(backup);
    await clearAllAsmDatabase();
    const restored = await importFullAsmBackup(json);
    expect(restored.ok).toBe(true);
  });
});
