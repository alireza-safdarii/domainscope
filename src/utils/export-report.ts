import { sha3_512 } from '@noble/hashes/sha3';
import { bytesToHex } from '@noble/hashes/utils';
import type { DomainScopeAnalysis } from '@/types/intelligence';

export function computeSha3_512Digest(content: string): string {
  const bytes = new TextEncoder().encode(content);
  return bytesToHex(sha3_512(bytes));
}

export function exportAnalysisAsJson(analysis: DomainScopeAnalysis): void {
  const payload = JSON.stringify(analysis, null, 2);
  const sha3_512Digest = computeSha3_512Digest(payload);
  const envelope = JSON.stringify(
    {
      schema: 'domainscope-report/v1',
      integrity: {
        algorithm: 'SHA3-512',
        digest: sha3_512Digest,
        note: 'Client-side integrity digest computed via @noble/hashes.',
      },
      analysis,
    },
    null,
    2,
  );

  const blob = new Blob([envelope], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `domainscope-${analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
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

  const blob = new Blob([full], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `domainscope-${analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}.md`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
