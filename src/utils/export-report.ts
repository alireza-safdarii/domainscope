import { sha3_512 } from '@noble/hashes/sha3';
import { bytesToHex } from '@noble/hashes/utils';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { DomainScopeAnalysis } from '@/types/intelligence';
import { escapeCsvCell } from '@/utils/security';

export function computeSha3_512Digest(content: string): string {
  const bytes = new TextEncoder().encode(content);
  return bytesToHex(sha3_512(bytes));
}

export interface SignedReportEnvelope {
  schema: 'domainscope-report/v1';
  integrity: {
    algorithm: 'SHA3-512';
    digest: string;
    pqcSignature?: {
      algorithm: 'ML-DSA-65 (FIPS 204)';
      publicKeyHex: string;
      signatureHex: string;
      selfVerified: boolean;
      note: string;
    };
  };
  analysis: DomainScopeAnalysis;
}

export function createSignedReportEnvelope(
  analysis: DomainScopeAnalysis,
  withMlDsa = false,
): SignedReportEnvelope {
  const payload = JSON.stringify(analysis, null, 2);
  const sha3Digest = computeSha3_512Digest(payload);

  if (!withMlDsa) {
    return {
      schema: 'domainscope-report/v1',
      integrity: {
        algorithm: 'SHA3-512',
        digest: sha3Digest,
      },
      analysis,
    };
  }

  const keys = ml_dsa65.keygen();
  const digestBytes = new TextEncoder().encode(sha3Digest);
  const signature = ml_dsa65.sign(digestBytes, keys.secretKey);
  const selfVerified = ml_dsa65.verify(signature, digestBytes, keys.publicKey);

  return {
    schema: 'domainscope-report/v1',
    integrity: {
      algorithm: 'SHA3-512',
      digest: sha3Digest,
      pqcSignature: {
        algorithm: 'ML-DSA-65 (FIPS 204)',
        publicKeyHex: bytesToHex(keys.publicKey),
        signatureHex: bytesToHex(signature),
        selfVerified,
        note: 'Ephemeral session ML-DSA-65 signature over the SHA3-512 report digest via @noble/post-quantum.',
      },
    },
    analysis,
  };
}

function triggerDownload(content: string, mime: string, filename: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportAnalysisAsJson(analysis: DomainScopeAnalysis, signedPqc = false): void {
  const envelope = createSignedReportEnvelope(analysis, signedPqc);
  const suffix = signedPqc ? '-pqc-signed.json' : '.json';
  triggerDownload(
    JSON.stringify(envelope, null, 2),
    'application/json;charset=utf-8',
    `domainscope-${analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}${suffix}`,
  );
}

export function exportAnalysisAsMarkdown(analysis: DomainScopeAnalysis): void {
  const lines: string[] = [
    `# DomainScope Intelligence Report: ${analysis.target.normalized}`,
    '',
    `- **Target Type**: ${analysis.target.kind.toUpperCase()}`,
    `- **Analyzed At (UTC)**: ${analysis.analyzedAt}`,
    `- **Execution Mode**: 100% Serverless (Browser-Side)`,
    '',
    '## Domain Health Indicators',
    '',
    ...analysis.healthIndicators.map((h) => `- **${h.title}**: \`${h.status}\` — ${h.summary}`),
    '',
    '## IP & ASN Infrastructure',
    '',
    ...(analysis.ips.value && analysis.ips.value.length > 0
      ? analysis.ips.value.map(
          (ip) =>
            `- **${ip.ip}**: ASN ${ip.asn ? `AS${ip.asn}` : 'Unknown'} (${ip.asnName ?? ip.organization ?? 'Unknown'}) | Prefix: ${ip.prefix ?? 'Unknown'} | RPKI: ${ip.rpkiStatus ?? 'unknown'}`,
        )
      : ['- No public IP intelligence collected.']),
    '',
    '## Active Lookalike / Typosquatting Candidates',
    '',
    ...(analysis.typosquats.length > 0
      ? analysis.typosquats.map(
          (t) =>
            `- **${t.candidate}** (${t.mutationType}) → ${t.ips.join(', ')}${t.hasMx ? ' [MX active]' : ''}`,
        )
      : ['- No resolving lookalike permutations detected in bounded set.']),
    '',
    '## Threat Intelligence',
    '',
    ...(analysis.threats.value && analysis.threats.value.length > 0
      ? analysis.threats.value.map(
          (t) =>
            `- [${t.classification.toUpperCase()}] **${t.title}** (${t.source}) — ${t.description}`,
        )
      : ['- No threat indicators found in queried public sources.']),
    '',
    '## Disclosed Unavailable Providers',
    '',
    ...analysis.unavailableProviders.map((u) => `- **${u.provider}**: ${u.message}`),
  ];

  const markdown = lines.join('\n');
  const digest = computeSha3_512Digest(markdown);
  const full = `${markdown}\n\n---\nSHA3-512 Digest: \`${digest}\`\n`;

  triggerDownload(
    full,
    'text/markdown;charset=utf-8',
    `domainscope-${analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}.md`,
  );
}

/*
 * STIX 2.1 bundle serializer inspired by OASIS CTI / MISP / OpenCTI object conventions
 * (https://github.com/OpenCTI-Platform/opencti). Implemented independently in TypeScript.
 */
export function createStixBundle(analysis: DomainScopeAnalysis): Record<string, unknown> {
  const now = analysis.analyzedAt;
  const objects: Array<Record<string, unknown>> = [];
  const safeId = (prefix: string, seed: string) =>
    `${prefix}--${computeSha3_512Digest(seed).slice(0, 8)}-${computeSha3_512Digest(seed).slice(8, 12)}-4${computeSha3_512Digest(seed).slice(13, 16)}-8${computeSha3_512Digest(seed).slice(17, 20)}-${computeSha3_512Digest(seed).slice(20, 32)}`;

  const identityId = safeId('identity', 'domainscope-serverless');
  objects.push({
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: now,
    modified: now,
    name: 'DomainScope Serverless Intelligence',
    identity_class: 'system',
  });

  const primaryType =
    analysis.target.kind === 'domain'
      ? 'domain-name'
      : analysis.target.kind === 'ipv4'
        ? 'ipv4-addr'
        : 'ipv6-addr';
  const primaryId = safeId(primaryType, analysis.target.normalized);
  objects.push({
    type: primaryType,
    spec_version: '2.1',
    id: primaryId,
    value: analysis.target.normalized,
  });

  for (const ip of analysis.ips.value ?? []) {
    const ipType = ip.version === 6 ? 'ipv6-addr' : 'ipv4-addr';
    const ipId = safeId(ipType, ip.ip);
    if (ipId !== primaryId) {
      objects.push({
        type: ipType,
        spec_version: '2.1',
        id: ipId,
        value: ip.ip,
      });
      objects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: safeId('relationship', `${primaryId}->${ipId}`),
        created: now,
        modified: now,
        relationship_type: 'resolves-to',
        source_ref: primaryId,
        target_ref: ipId,
      });
    }
    if (ip.asn) {
      const asnId = safeId('autonomous-system', `AS${ip.asn}`);
      objects.push({
        type: 'autonomous-system',
        spec_version: '2.1',
        id: asnId,
        number: ip.asn,
        name: ip.asnName ?? ip.organization ?? `AS${ip.asn}`,
      });
      objects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: safeId('relationship', `${ipId}->${asnId}`),
        created: now,
        modified: now,
        relationship_type: 'belongs-to',
        source_ref: ipId,
        target_ref: asnId,
      });
    }
    for (const cve of ip.cves) {
      const vulnId = safeId('vulnerability', cve);
      objects.push({
        type: 'vulnerability',
        spec_version: '2.1',
        id: vulnId,
        created: now,
        modified: now,
        name: cve,
        external_references: [{ source_name: 'NVD', external_id: cve }],
      });
    }
  }

  for (const sub of (analysis.subdomains.value ?? []).slice(0, 50)) {
    const subId = safeId('domain-name', sub.hostname);
    objects.push({
      type: 'domain-name',
      spec_version: '2.1',
      id: subId,
      value: sub.hostname,
    });
  }

  return {
    type: 'bundle',
    id: safeId('bundle', `${analysis.target.normalized}:${now}`),
    objects,
  };
}

export function exportAnalysisAsStix(analysis: DomainScopeAnalysis): void {
  const bundle = createStixBundle(analysis);
  triggerDownload(
    JSON.stringify(bundle, null, 2),
    'application/stix+json;charset=utf-8',
    `domainscope-${analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}-stix21.json`,
  );
}

export function exportIocsAsCsv(analysis: DomainScopeAnalysis): void {
  const rows: Array<[string, string, string, string]> = [
    ['ioc_type', 'ioc_value', 'source', 'notes'],
    ['target', analysis.target.normalized, 'User Target', analysis.target.kind],
  ];

  for (const ip of analysis.ips.value ?? []) {
    rows.push([
      `ipv${ip.version}`,
      ip.ip,
      ip.sources.join(' | ') || 'Public DoH / RIPEstat',
      `${ip.asn ? `AS${ip.asn} ` : ''}${ip.country ?? ''}`.trim(),
    ]);
    for (const cve of ip.cves) {
      rows.push(['cve', cve, 'Shodan InternetDB', `Observed on ${ip.ip}`]);
    }
  }

  for (const sub of analysis.subdomains.value ?? []) {
    rows.push(['subdomain', sub.hostname, sub.source, sub.resolvedIps.join(', ')]);
  }

  for (const cert of analysis.certificates.value ?? []) {
    if (cert.sha256Fingerprint) {
      rows.push(['sha256_cert', cert.sha256Fingerprint, cert.source, cert.commonName ?? '']);
    }
  }

  const csv = rows.map((row) => row.map((cell) => escapeCsvCell(cell)).join(',')).join('\n');
  triggerDownload(
    csv,
    'text/csv;charset=utf-8',
    `domainscope-${analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}-iocs.csv`,
  );
}
