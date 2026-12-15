import type {
  AsmAsset,
  AsmDiffResult,
  AsmFinding,
  AsmSnapshot,
  AttackPath,
  PostureScoreBreakdown,
  ScopeRuleConfig,
} from '@/types/asm';
import type { DomainScopeAnalysis } from '@/types/intelligence';
import { computeSha3_512Digest } from '@/utils/export-report';
import { escapeCsvCell } from '@/utils/security';

export interface AsmExecutiveReportInput {
  analysis: DomainScopeAnalysis;
  scope: ScopeRuleConfig;
  assets: AsmAsset[];
  findings: AsmFinding[];
  posture: PostureScoreBreakdown;
  attackPaths: AttackPath[];
  diff: AsmDiffResult | null;
  snapshots: AsmSnapshot[];
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function downloadBlob(content: string, mime: string, filename: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function buildAsmHtmlReport(input: AsmExecutiveReportInput): string {
  const { analysis, scope, assets, findings, posture, attackPaths, diff } = input;
  const target = escapeHtml(analysis.target.normalized);
  const subdomains = analysis.subdomains.value ?? [];
  const ips = analysis.ips.value ?? [];
  const openFindings = findings.filter(
    (f) => f.status !== 'resolved' && f.status !== 'false_positive',
  );

  const findingRows = openFindings
    .map(
      (f) =>
        `<tr><td><strong>${escapeHtml(f.severity)}</strong></td><td>${escapeHtml(f.title)}</td><td><code>${escapeHtml(f.affectedAsset)}</code></td><td>${escapeHtml(f.evidence)}</td><td>${escapeHtml(f.remediation)}</td></tr>`,
    )
    .join('');

  const assetRows = assets
    .slice(0, 100)
    .map(
      (a) =>
        `<tr><td><code>${escapeHtml(a.name)}</code></td><td>${escapeHtml(a.type)}</td><td>${escapeHtml(a.criticality)}</td><td>${escapeHtml(a.environment)}</td><td>${escapeHtml(a.verification)}</td><td>${a.inScope ? 'In-Scope' : 'Out-of-Scope'}</td></tr>`,
    )
    .join('');

  const techRows = analysis.technologies
    .map(
      (t) =>
        `<li><strong>${escapeHtml(t.name)}${t.version ? ` v${escapeHtml(t.version)}` : ''}</strong> (${escapeHtml(t.category)}) — ${escapeHtml(t.evidence)}</li>`,
    )
    .join('');

  const pathRows = attackPaths
    .map(
      (p) =>
        `<li><strong>[${escapeHtml(p.severity)} • Score ${p.priorityScore}] ${escapeHtml(p.title)}</strong>: ${p.steps.map((s) => escapeHtml(s.label)).join(' → ')}<br/><small>${escapeHtml(p.evidence)} (${escapeHtml(p.disclaimer)})</small></li>`,
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>DomainScope ASM Report — ${target}</title>
<style>
  body { font-family: Inter, system-ui, sans-serif; color: #0f172a; background: #ffffff; max-width: 1024px; margin: 32px auto; padding: 0 20px; line-height: 1.5; }
  h1, h2 { border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; margin-top: 28px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 16px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi strong { display: block; font-size: 22px; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; }
  code { background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }
  @media print { body { margin: 0; } }
</style>
</head>
<body>
  <h1>DomainScope ASM Executive Report: ${target}</h1>
  <p>Generated: ${escapeHtml(analysis.analyzedAt)} • Serverless Browser Execution</p>

  <h2>1. Executive Summary</h2>
  <div class="grid">
    <div class="kpi">Posture Score<strong>${posture.score} / 100</strong></div>
    <div class="kpi">Total Assets<strong>${assets.length}</strong></div>
    <div class="kpi">Active Findings<strong>${openFindings.length}</strong></div>
    <div class="kpi">Subdomains<strong>${subdomains.length}</strong></div>
    <div class="kpi">Unique IPs<strong>${ips.length}</strong></div>
    <div class="kpi">Attack Paths<strong>${attackPaths.length}</strong></div>
  </div>
  <p>${escapeHtml(posture.summary)}</p>

  <h2>2. Scope &amp; Ownership Verification</h2>
  <p>Root Target: <code>${escapeHtml(scope.targetRoot)}</code> • Authorized Scope: ${scope.authorizedDomains.map((d) => `<code>${escapeHtml(d)}</code>`).join(', ')} • Ownership Status: <strong>${scope.ownershipVerified ? 'Verified' : 'Unverified (Passive Checks Only)'}</strong></p>

  <h2>3. Asset Inventory (${assets.length} total, showing up to 100)</h2>
  <table><thead><tr><th>Asset</th><th>Type</th><th>Criticality</th><th>Env</th><th>Verification</th><th>Scope</th></tr></thead><tbody>${assetRows || '<tr><td colspan="6">No assets stored.</td></tr>'}</tbody></table>

  <h2>4. Subdomain Inventory (${subdomains.length})</h2>
  <p>${
    subdomains
      .slice(0, 60)
      .map((s) => `<code>${escapeHtml(s.hostname)}</code>`)
      .join(', ') || 'None discovered.'
  }</p>

  <h2>5. Infrastructure Intelligence</h2>
  <ul>${ips.map((i) => `<li><code>${escapeHtml(i.ip)}</code> — ${i.asn ? `AS${i.asn}` : 'ASN Unknown'} (${escapeHtml(i.organization ?? i.asnName ?? 'Unknown')}) • ${escapeHtml([i.city, i.country].filter(Boolean).join(', ') || 'Location Unknown')}</li>`).join('') || '<li>No public IP infrastructure resolved.</li>'}</ul>

  <h2>6. Technology Inventory</h2>
  <ul>${techRows || '<li>No technologies detected passively.</li>'}</ul>

  <h2>7. Exposure Findings (${openFindings.length} active)</h2>
  <table><thead><tr><th>Risk</th><th>Finding</th><th>Asset</th><th>Evidence</th><th>Recommended Remediation</th></tr></thead><tbody>${findingRows || '<tr><td colspan="5">No open security findings.</td></tr>'}</tbody></table>

  <h2>8. Risk Assessment &amp; Potential Attack Paths</h2>
  <ul>${pathRows || '<li>No multi-hop exposure paths identified.</li>'}</ul>

  <h2>9. Attack Surface Changes (Asset Diff)</h2>
  <p>${diff ? `Baseline ${escapeHtml(diff.baselineCapturedAt)} → Current ${escapeHtml(diff.currentCapturedAt)}: +${diff.newSubdomains.length}/-${diff.removedSubdomains.length} subdomains, +${diff.newIps.length}/-${diff.removedIps.length} IPs, Posture Delta ${diff.postureScoreDelta >= 0 ? `+${diff.postureScoreDelta}` : diff.postureScoreDelta}.` : 'Only one snapshot captured so far; capture another scan to compute diff.'}</p>

  <h2>10. Recommended Remediation</h2>
  <ol>${
    openFindings.length > 0
      ? openFindings
          .slice(0, 20)
          .map(
            (f) =>
              `<li><strong>[${escapeHtml(f.priority)}] ${escapeHtml(f.title)}</strong> (${escapeHtml(f.affectedAsset)}): ${escapeHtml(f.remediation)}</li>`,
          )
          .join('')
      : '<li>No open remediations required. Maintain periodic monitoring and TLS hygiene.</li>'
  }</ol>
</body>
</html>`;
}

export function downloadAsmHtmlReport(input: AsmExecutiveReportInput): void {
  const html = buildAsmHtmlReport(input);
  downloadBlob(
    html,
    'text/html;charset=utf-8',
    `domainscope-asm-${input.analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}.html`,
  );
}

export function downloadAsmJsonReport(input: AsmExecutiveReportInput): void {
  const payload = {
    schema: 'domainscope-asm-report/v1',
    generatedAt: new Date().toISOString(),
    ...input,
  };
  const body = JSON.stringify(payload, null, 2);
  const digest = computeSha3_512Digest(body);
  downloadBlob(
    JSON.stringify({ integrity: { algorithm: 'SHA3-512', digest }, report: payload }, null, 2),
    'application/json;charset=utf-8',
    `domainscope-asm-${input.analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}.json`,
  );
}

export function downloadAsmCsvReport(input: AsmExecutiveReportInput): void {
  const rows: Array<Array<string | number>> = [
    [
      'record_kind',
      'severity_or_criticality',
      'asset_or_title',
      'status_or_env',
      'evidence_or_sources',
    ],
    ...input.findings.map((f) => [
      'finding',
      f.severity,
      `${f.title} (${f.affectedAsset})`,
      f.status,
      f.evidence,
    ]),
    ...input.assets.map((a) => [
      'asset',
      a.criticality,
      a.name,
      `${a.environment} / ${a.verification}`,
      a.sources.join(' | '),
    ]),
  ];
  const csv = rows.map((r) => r.map((c) => escapeCsvCell(c)).join(',')).join('\n');
  downloadBlob(
    csv,
    'text/csv;charset=utf-8',
    `domainscope-asm-${input.analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}.csv`,
  );
}

export function printAsmPdfReport(input: AsmExecutiveReportInput): void {
  const html = buildAsmHtmlReport(input);
  const blobUrl = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
  const popup = window.open(blobUrl, '_blank');
  if (popup) {
    popup.addEventListener(
      'load',
      () => {
        popup.focus();
        popup.print();
        setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
      },
      { once: true },
    );
    return;
  }
  URL.revokeObjectURL(blobUrl);
  window.print();
}
