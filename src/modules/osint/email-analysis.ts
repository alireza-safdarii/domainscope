import type { DnsQueryBundle } from '@/types/intelligence';
import {
  queryDohRecord,
  queryPtrRecord,
  queryTxtRecord,
  resolveHostBasic,
} from '@/providers/google-dns';

/*
 * Email DNS security audit patterns (SPF recursion tree, Null-MX RFC 7505, MTA-STS, TLS-RPT, BIMI, DANE)
 * inspired by:
 * - https://github.com/globalcyberalliance/domain-security-scanner (Apache-2.0)
 * - https://github.com/marmot7775/dns-audit (MIT)
 * Implemented cleanly for serverless browser DoH / REST DNS.
 */
export interface SpfTreeNode {
  domain: string;
  record: string;
  lookupsAdded: number;
  children: SpfTreeNode[];
}

export interface EmailAnalysisResult {
  mxRecords: Array<{ priority: number; exchange: string; ips: string[]; ptrs: string[] }>;
  isNullMx: boolean;
  spfRecord: string | null;
  spfQualifier:
    'hardfail (-all)' | 'softfail (~all)' | 'neutral (?all)' | 'pass (+all)' | 'missing' | 'custom';
  spfLookupCount: number;
  spfExceedsLimit: boolean;
  spfIncludedDomains: string[];
  spfTree?: SpfTreeNode;
  dmarcRecord: string | null;
  dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'missing';
  dkimSelectorsFound: Array<{ selector: string; record: string }>;
  dkimCheckedSelectors: string[];
  mtaStsRecord: string | null;
  tlsRptRecord: string | null;
  bimiRecord: string | null;
  daneTlsaRecords: Array<{ mxHost: string; record: string }>;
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

export async function countSpfDnsLookups(
  initialSpf: string | null,
  signal?: AbortSignal,
  rootDomain = 'domain',
): Promise<{ lookupCount: number; includedDomains: string[]; tree?: SpfTreeNode }> {
  if (!initialSpf) return { lookupCount: 0, includedDomains: [] };

  let lookupCount = 0;
  const visited = new Set<string>();
  const includedDomains: string[] = [];

  async function walk(domainName: string, record: string, depth: number): Promise<SpfTreeNode> {
    const node: SpfTreeNode = {
      domain: domainName,
      record,
      lookupsAdded: 0,
      children: [],
    };
    if (depth > 5 || lookupCount > 15 || signal?.aborted) return node;
    const tokens = record.trim().split(/\s+/);
    const nextIncludes: string[] = [];

    for (const tok of tokens) {
      const lower = tok.toLowerCase();
      if (lower.startsWith('include:')) {
        lookupCount += 1;
        node.lookupsAdded += 1;
        const target = tok.slice(8).trim().toLowerCase();
        if (target && !visited.has(target)) {
          visited.add(target);
          includedDomains.push(target);
          nextIncludes.push(target);
        }
      } else if (lower.startsWith('redirect=')) {
        lookupCount += 1;
        node.lookupsAdded += 1;
        const target = tok.slice(9).trim().toLowerCase();
        if (target && !visited.has(target)) {
          visited.add(target);
          includedDomains.push(target);
          nextIncludes.push(target);
        }
      } else if (/^(?:\+|-|~|\?)?(?:a|mx|ptr|exists)(?::|\/|$)/.test(lower)) {
        lookupCount += 1;
        node.lookupsAdded += 1;
      }
    }

    const childNodes = await Promise.all(
      nextIncludes.map(async (dom) => {
        const txts = await queryTxtRecord(dom, signal).catch(() => [] as string[]);
        const subSpf = txts.find((t) => /^v=spf1\b/i.test(t.trim()));
        if (subSpf) {
          return walk(dom, subSpf, depth + 1);
        }
        return {
          domain: dom,
          record: '(missing or unresolvable TXT)',
          lookupsAdded: 0,
          children: [],
        };
      }),
    );
    node.children = childNodes;
    return node;
  }

  const tree = await walk(rootDomain, initialSpf, 0);
  return { lookupCount, includedDomains, tree };
}

async function queryTlsaRecord(mxHost: string, signal?: AbortSignal): Promise<string[]> {
  const res = await queryDohRecord(`_25._tcp.${mxHost}`, 'TLSA', signal);
  return res.entries.map((a) => a.data);
}

export async function analyzeEmailInfrastructure(
  domain: string,
  dns: DnsQueryBundle | null,
  signal?: AbortSignal,
): Promise<EmailAnalysisResult> {
  const rawMx = dns?.records.MX ?? [];
  const isNullMx = rawMx.some((entry) => /^\s*0\s+\.?\s*$/.test(entry.data.trim()));
  const mxParsed = rawMx
    .map((entry) => {
      const parts = entry.data.trim().split(/\s+/);
      const priority = Number.parseInt(parts[0] ?? '0', 10);
      const exchange = (parts[1] ?? parts[0] ?? '').replace(/\.$/, '').toLowerCase();
      return { priority: Number.isNaN(priority) ? 0 : priority, exchange };
    })
    .filter((m) => Boolean(m.exchange) && m.exchange !== '.')
    .sort((a, b) => a.priority - b.priority);

  const txtRecords = (dns?.records.TXT ?? []).map((t) => t.data);
  const spfRecord = txtRecords.find((t) => /^v=spf1\b/i.test(t.trim())) ?? null;

  const [dmarcTxts, mtaStsTxts, tlsRptTxts, bimiTxts, spfStats, ...dkimResults] = await Promise.all(
    [
      queryTxtRecord(`_dmarc.${domain}`, signal).catch(() => [] as string[]),
      queryTxtRecord(`_mta-sts.${domain}`, signal).catch(() => [] as string[]),
      queryTxtRecord(`_smtp._tls.${domain}`, signal).catch(() => [] as string[]),
      queryTxtRecord(`default._bimi.${domain}`, signal).catch(() => [] as string[]),
      countSpfDnsLookups(spfRecord, signal, domain),
      ...COMMON_DKIM_SELECTORS.map((sel) =>
        queryTxtRecord(`${sel}._domainkey.${domain}`, signal)
          .then((txts) => ({ selector: sel, txts }))
          .catch(() => ({ selector: sel, txts: [] as string[] })),
      ),
    ],
  );

  const dmarcRecord = dmarcTxts.find((t) => /^v=DMARC1\b/i.test(t.trim())) ?? null;
  const mtaStsRecord = mtaStsTxts.find((t) => /^v=STSv1\b/i.test(t.trim())) ?? null;
  const tlsRptRecord = tlsRptTxts.find((t) => /^v=TLSRPTv1\b/i.test(t.trim())) ?? null;
  const bimiRecord = bimiTxts.find((t) => /^v=BIMI1\b/i.test(t.trim())) ?? null;

  const dkimSelectorsFound = dkimResults
    .map((item) => {
      const match = item.txts.find((t) => /v=DKIM1|p=/i.test(t));
      return match ? { selector: item.selector, record: match } : null;
    })
    .filter((item): item is { selector: string; record: string } => item !== null);

  // Resolve top 3 MX host IPs, PTR, and DANE TLSA records passively via DoH (no SMTP probing)
  const mxRecords: EmailAnalysisResult['mxRecords'] = [];
  const mxIpSet = new Set<string>();
  const daneTlsaRecords: Array<{ mxHost: string; record: string }> = [];

  await Promise.all(
    mxParsed.slice(0, 3).map(async (mx) => {
      const [resolved, tlsa] = await Promise.all([
        resolveHostBasic(mx.exchange, signal).catch(() => ({
          resolves: false,
          ips: [] as string[],
        })),
        queryTlsaRecord(mx.exchange, signal).catch(() => [] as string[]),
      ]);
      for (const rec of tlsa) {
        daneTlsaRecords.push({ mxHost: mx.exchange, record: rec });
      }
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
    isNullMx,
    spfRecord,
    spfQualifier: parseSpfQualifier(spfRecord),
    spfLookupCount: spfStats.lookupCount,
    spfExceedsLimit: spfStats.lookupCount > 10,
    spfIncludedDomains: spfStats.includedDomains,
    spfTree: spfStats.tree,
    dmarcRecord,
    dmarcPolicy: parseDmarcPolicy(dmarcRecord),
    dkimSelectorsFound,
    dkimCheckedSelectors: COMMON_DKIM_SELECTORS,
    mtaStsRecord,
    tlsRptRecord,
    bimiRecord,
    daneTlsaRecords,
    emailProviderGuess: inferEmailProvider(
      mxParsed.map((m) => m.exchange),
      spfRecord,
    ),
    mxIpReputationTargets: Array.from(mxIpSet),
    notes,
  };
}
