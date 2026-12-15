import type { DnsQueryBundle } from '@/types/intelligence';
import { queryPtrRecord, queryTxtRecord, resolveHostBasic } from '@/providers/google-dns';

export interface EmailAnalysisResult {
  mxRecords: Array<{ priority: number; exchange: string; ips: string[]; ptrs: string[] }>;
  spfRecord: string | null;
  spfQualifier:
    'hardfail (-all)' | 'softfail (~all)' | 'neutral (?all)' | 'pass (+all)' | 'missing' | 'custom';
  dmarcRecord: string | null;
  dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'missing';
  dkimSelectorsFound: Array<{ selector: string; record: string }>;
  dkimCheckedSelectors: string[];
  emailProviderGuess: string | null;
  mxIpReputationTargets: string[];
  notes: string[];
}

const COMMON_DKIM_SELECTORS = [
  'google',
  'selector1',
  'selector2',
  'k1',
  's1',
  's2',
  'default',
  'dkim',
];

function parseSpfQualifier(spf: string | null): EmailAnalysisResult['spfQualifier'] {
  if (!spf) return 'missing';
  const lower = spf.toLowerCase();
  if (/\s-all(\s|$)/.test(lower)) return 'hardfail (-all)';
  if (/\s~all(\s|$)/.test(lower)) return 'softfail (~all)';
  if (/\s\?all(\s|$)/.test(lower)) return 'neutral (?all)';
  if (/\s\+?all(\s|$)/.test(lower)) return 'pass (+all)';
  return 'custom';
}

function parseDmarcPolicy(dmarc: string | null): EmailAnalysisResult['dmarcPolicy'] {
  if (!dmarc) return 'missing';
  const match = dmarc.match(/\bp\s*=\s*(reject|quarantine|none)\b/i);
  const val = match?.[1]?.toLowerCase();
  if (val === 'reject' || val === 'quarantine' || val === 'none') return val;
  return 'missing';
}

function inferEmailProvider(mxHosts: string[], spf: string | null): string | null {
  const combined = `${mxHosts.join(' ')} ${spf ?? ''}`.toLowerCase();
  if (combined.includes('google.com') || combined.includes('_spf.google.com'))
    return 'Google Workspace';
  if (combined.includes('protection.outlook.com')) return 'Microsoft 365';
  if (combined.includes('pphosted.com')) return 'Proofpoint';
  if (combined.includes('mimecast.com')) return 'Mimecast';
  if (combined.includes('protonmail.ch') || combined.includes('proton.ch')) return 'Proton Mail';
  if (combined.includes('zoho.')) return 'Zoho Mail';
  if (combined.includes('cloudflare.net')) return 'Cloudflare Email Routing';
  if (combined.includes('amazonses.com')) return 'Amazon SES';
  return null;
}

export async function analyzeEmailInfrastructure(
  domain: string,
  dns: DnsQueryBundle | null,
  signal?: AbortSignal,
): Promise<EmailAnalysisResult> {
  const rawMx = dns?.records.MX ?? [];
  const mxParsed = rawMx
    .map((entry) => {
      const parts = entry.data.trim().split(/\s+/);
      const priority = Number.parseInt(parts[0] ?? '0', 10);
      const exchange = (parts[1] ?? parts[0] ?? '').replace(/\.$/, '').toLowerCase();
      return { priority: Number.isNaN(priority) ? 0 : priority, exchange };
    })
    .filter((m) => Boolean(m.exchange))
    .sort((a, b) => a.priority - b.priority);

  const txtRecords = (dns?.records.TXT ?? []).map((t) => t.data);
  const spfRecord = txtRecords.find((t) => /^v=spf1\b/i.test(t.trim())) ?? null;

  const [dmarcTxts, ...dkimResults] = await Promise.all([
    queryTxtRecord(`_dmarc.${domain}`, signal).catch(() => [] as string[]),
    ...COMMON_DKIM_SELECTORS.map((sel) =>
      queryTxtRecord(`${sel}._domainkey.${domain}`, signal)
        .then((txts) => ({ selector: sel, txts }))
        .catch(() => ({ selector: sel, txts: [] as string[] })),
    ),
  ]);

  const dmarcRecord = dmarcTxts.find((t) => /^v=DMARC1\b/i.test(t.trim())) ?? null;
  const dkimSelectorsFound = dkimResults
    .map((item) => {
      const match = item.txts.find((t) => /v=DKIM1|p=/i.test(t));
      return match ? { selector: item.selector, record: match } : null;
    })
    .filter((item): item is { selector: string; record: string } => item !== null);

  // Resolve top 3 MX host IPs and PTR records passively via DoH (no SMTP probing)
  const mxRecords: EmailAnalysisResult['mxRecords'] = [];
  const mxIpSet = new Set<string>();

  await Promise.all(
    mxParsed.slice(0, 3).map(async (mx) => {
      const resolved = await resolveHostBasic(mx.exchange, signal).catch(() => ({
        resolves: false,
        ips: [] as string[],
      }));
      const firstIp = resolved.ips[0];
      const ptrs = firstIp ? await queryPtrRecord(firstIp, signal).catch(() => [] as string[]) : [];
      resolved.ips.forEach((ip) => mxIpSet.add(ip));
      mxRecords.push({
        priority: mx.priority,
        exchange: mx.exchange,
        ips: resolved.ips,
        ptrs,
      });
    }),
  );

  for (const mx of mxParsed.slice(3)) {
    mxRecords.push({ priority: mx.priority, exchange: mx.exchange, ips: [], ptrs: [] });
  }

  mxRecords.sort((a, b) => a.priority - b.priority);

  const notes: string[] = [
    'All checks use passive public DNS-over-HTTPS queries; no SMTP connections were opened.',
    'Custom DKIM selectors cannot be enumerated from DNS alone without a signed message header; only standard public selectors were checked.',
    'Absence from public blacklists or valid SPF/DMARC records does not guarantee inbox deliverability.',
  ];

  return {
    mxRecords,
    spfRecord,
    spfQualifier: parseSpfQualifier(spfRecord),
    dmarcRecord,
    dmarcPolicy: parseDmarcPolicy(dmarcRecord),
    dkimSelectorsFound,
    dkimCheckedSelectors: COMMON_DKIM_SELECTORS,
    emailProviderGuess: inferEmailProvider(
      mxParsed.map((m) => m.exchange),
      spfRecord,
    ),
    mxIpReputationTargets: Array.from(mxIpSet),
    notes,
  };
}
