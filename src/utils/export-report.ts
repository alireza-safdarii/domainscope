import { sha3_512 } from '@noble/hashes/sha3';
import { bytesToHex } from '@noble/hashes/utils';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { DomainScopeAnalysis } from '@/types/intelligence';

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
