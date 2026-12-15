import type {
  HistoricalEvent,
  ProviderResult,
  TargetKind,
  ThreatFinding,
} from '@/types/intelligence';
import { fetchJsonWithGuard, fetchTextWithGuard } from '@/utils/http';

const OPENPHISH_FEED_URL =
  'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt';

let cachedOpenPhishHosts: { expiresAt: number; urlsByHost: Map<string, string[]> } | null = null;

export function clearOpenPhishCache(): void {
  cachedOpenPhishHosts = null;
}

export async function checkOpenPhishFeed(
  targetDomain: string,
  signal?: AbortSignal,
): Promise<{ matchedUrls: string[]; checked: boolean }> {
  const now = Date.now();
  if (!cachedOpenPhishHosts || cachedOpenPhishHosts.expiresAt <= now) {
    const res = await fetchTextWithGuard(OPENPHISH_FEED_URL, {
      timeoutMs: 6500,
      maxRetries: 0,
      signal,
    });
    if (!res.ok || !res.data) {
      return { matchedUrls: [], checked: false };
    }
    const map = new Map<string, string[]>();
    for (const rawLine of res.data.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      try {
        const host = new URL(line).hostname.toLowerCase();
        const existing = map.get(host);
        if (existing) {
          if (existing.length < 5) existing.push(line);
        } else {
          map.set(host, [line]);
        }
      } catch {
        // Ignore malformed URLs in public feed
      }
    }
    cachedOpenPhishHosts = { expiresAt: now + 5 * 60 * 1000, urlsByHost: map };
  }

  const matchedUrls: string[] = [];
  const lower = targetDomain.toLowerCase();
  for (const [host, urls] of cachedOpenPhishHosts.urlsByHost.entries()) {
    if (host === lower || host.endsWith(`.${lower}`)) {
      matchedUrls.push(...urls);
    }
  }
  return { matchedUrls: matchedUrls.slice(0, 10), checked: true };
}

interface OtxPulse {
  id: string;
  name?: string;
  description?: string;
  created?: string;
  modified?: string;
  tags?: string[];
  adversary?: string;
}

interface OtxGeneralResponse {
  pulse_info?: {
    count?: number;
    pulses?: OtxPulse[];
  };
  validation?: Array<{ source?: string; message?: string; name?: string }>;
}

interface OtxMalwareResponse {
  data?: Array<{ hash?: string; date?: string; detections?: Record<string, string | null> }>;
  count?: number;
}

interface OtxPassiveDnsResponse {
  passive_dns?: Array<{
    address?: string;
    first?: string;
    last?: string;
    hostname?: string;
    record_type?: string;
    asn?: string;
  }>;
}

interface StopForumSpamResponse {
  success?: number;
  ip?: {
    appears?: number;
    frequency?: number;
    confidence?: number;
    lastseen?: string;
  };
}

export interface ReputationBundle {
  findings: ThreatFinding[];
  passiveDnsHistory: HistoricalEvent[];
  passiveSubdomains: Array<{
    hostname: string;
    firstSeen?: string;
    lastSeen?: string;
    source: string;
  }>;
  ipAbuseHit: boolean;
  otxPulseCount: number;
  otxMalwareCount: number;
}

export async function queryThreatAndReputation(
  target: string,
  kind: TargetKind,
  resolvedIps: string[],
  signal?: AbortSignal,
): Promise<ProviderResult<ReputationBundle>> {
  const timestamp = new Date().toISOString();
  const otxType = kind === 'domain' ? 'domain' : kind === 'ipv4' ? 'IPv4' : 'IPv6';
  const base = `https://otx.alienvault.com/api/v1/indicators/${otxType}/${encodeURIComponent(target)}`;

  const primaryIp = kind === 'domain' ? resolvedIps[0] : target;

  const [generalRes, malwareRes, passiveDnsRes, sfsRes, openPhishRes] = await Promise.allSettled([
    fetchJsonWithGuard<OtxGeneralResponse>(`${base}/general`, { timeoutMs: 9000, signal }),
    fetchJsonWithGuard<OtxMalwareResponse>(`${base}/malware`, { timeoutMs: 8500, signal }),
    fetchJsonWithGuard<OtxPassiveDnsResponse>(`${base}/passive_dns`, { timeoutMs: 8500, signal }),
    primaryIp && !primaryIp.includes(':')
      ? fetchJsonWithGuard<StopForumSpamResponse>(
          `https://api.stopforumspam.org/api?ip=${encodeURIComponent(primaryIp)}&json`,
          { timeoutMs: 7000, signal },
        )
      : Promise.resolve({
          ok: false,
          status: null,
          data: null,
          error: 'IPv4 not available for StopForumSpam.',
        }),
    kind === 'domain'
      ? checkOpenPhishFeed(target, signal)
      : Promise.resolve({ matchedUrls: [] as string[], checked: false }),
  ]);

  const findings: ThreatFinding[] = [];
  const passiveDnsHistory: HistoricalEvent[] = [];
  const passiveSubdomains: Array<{
    hostname: string;
    firstSeen?: string;
    lastSeen?: string;
    source: string;
  }> = [];
  const sources: string[] = [];
  const errors: string[] = [];

  let otxPulseCount = 0;
  let otxMalwareCount = 0;
  let ipAbuseHit = false;

  if (generalRes.status === 'fulfilled' && generalRes.value.ok && generalRes.value.data) {
    sources.push('AlienVault OTX');
    const pulses = generalRes.value.data.pulse_info?.pulses ?? [];
    otxPulseCount = generalRes.value.data.pulse_info?.count ?? pulses.length;

    const isKnownFalsePositive = (generalRes.value.data.validation ?? []).some(
      (v) => v.name && /whitelist|false/i.test(v.name),
    );

    if (!isKnownFalsePositive) {
      for (const pulse of pulses.slice(0, 15)) {
        const text =
          `${pulse.name ?? ''} ${pulse.description ?? ''} ${(pulse.tags ?? []).join(' ')}`.toLowerCase();
        const category: ThreatFinding['category'] = text.includes('phish')
          ? 'phishing'
          : text.includes('malware') || text.includes('ransom') || text.includes('trojan')
            ? 'malware'
            : kind !== 'domain'
              ? 'malicious_ip'
              : 'pulse';

        findings.push({
          id: `otx-pulse-${pulse.id}`,
          category,
          classification: 'indicator',
          title: pulse.name ?? 'AlienVault OTX Threat Pulse',
          description:
            pulse.description?.slice(0, 260) ||
            'Target appears in a community-contributed threat intelligence pulse. Treat as an investigative indicator requiring context.',
          source: 'AlienVault OTX',
          timestamp: pulse.modified ?? pulse.created,
          referenceUrl: `https://otx.alienvault.com/pulse/${pulse.id}`,
          tags: pulse.tags?.slice(0, 6) ?? [],
        });
      }
    }
  } else if (generalRes.status === 'fulfilled' && generalRes.value.error) {
    errors.push(`OTX general: ${generalRes.value.error}`);
  }

  if (malwareRes.status === 'fulfilled' && malwareRes.value.ok && malwareRes.value.data) {
    const samples = malwareRes.value.data.data ?? [];
    otxMalwareCount = malwareRes.value.data.count ?? samples.length;
    for (const sample of samples.slice(0, 10)) {
      if (!sample.hash) continue;
      findings.push({
        id: `otx-malware-${sample.hash.slice(0, 16)}`,
        category: 'malware',
        classification: 'confirmed',
        title: `Associated Malware Sample (${sample.hash.slice(0, 12)}...)`,
        description: `SHA-256 / file hash ${sample.hash} observed communicating with or referencing ${target} in AlienVault OTX telemetry.`,
        source: 'AlienVault OTX Malware',
        timestamp: sample.date,
        tags: ['malware-sample'],
      });
    }
  }

  if (passiveDnsRes.status === 'fulfilled' && passiveDnsRes.value.ok && passiveDnsRes.value.data) {
    const rows = passiveDnsRes.value.data.passive_dns ?? [];
    const seenSub = new Set<string>();
    for (const row of rows.slice(0, 40)) {
      if (row.first && row.address) {
        passiveDnsHistory.push({
          category: 'Passive DNS',
          timestamp: row.first,
          summary: `${row.hostname ?? target} → ${row.address} (${row.record_type ?? 'DNS'})`,
          details: row.last
            ? `Historical observation window: ${row.first} to ${row.last}`
            : undefined,
          source: 'AlienVault OTX Passive DNS',
        });
      }
      if (
        kind === 'domain' &&
        row.hostname &&
        row.hostname.toLowerCase().endsWith(`.${target}`) &&
        !seenSub.has(row.hostname.toLowerCase())
      ) {
        seenSub.add(row.hostname.toLowerCase());
        passiveSubdomains.push({
          hostname: row.hostname.toLowerCase(),
          firstSeen: row.first,
          lastSeen: row.last,
          source: 'AlienVault OTX Passive DNS',
        });
      }
    }
  }

  if (sfsRes.status === 'fulfilled' && sfsRes.value.ok && sfsRes.value.data?.ip) {
    sources.push('StopForumSpam');
    const sfs = sfsRes.value.data.ip;
    if ((sfs.appears ?? 0) > 0) {
      ipAbuseHit = true;
      findings.push({
        id: `sfs-${primaryIp ?? target}`,
        category: 'abuse',
        classification: (sfs.confidence ?? 0) >= 50 ? 'confirmed' : 'indicator',
        title: `IP Abuse Reports on ${primaryIp ?? target}`,
        description: `Reported ${sfs.frequency ?? 1} time(s) in StopForumSpam public abuse feed (confidence ${sfs.confidence ?? 0}%).`,
        source: 'StopForumSpam',
        timestamp: sfs.lastseen,
        tags: ['abuse', 'spam'],
      });
    }
  }

  if (openPhishRes.status === 'fulfilled' && openPhishRes.value.checked) {
    sources.push('OpenPhish Public Feed');
    for (const url of openPhishRes.value.matchedUrls) {
      findings.push({
        id: `openphish-${url.slice(0, 48)}`,
        category: 'phishing',
        classification: 'confirmed',
        title: 'Active Phishing URL in OpenPhish Feed',
        description: `URL ${url} matched in the live OpenPhish public feed.`,
        source: 'OpenPhish Public Feed',
        referenceUrl: 'https://openphish.com/',
        tags: ['phishing', 'openphish'],
      });
    }
  }

  if (sources.length === 0) {
    return {
      value: null,
      status: 'error',
      source: 'AlienVault OTX / StopForumSpam',
      timestamp,
      confidence: 'unknown',
      availability: 'error',
      error: errors.join(' | ') || 'Public threat intelligence providers did not respond.',
      evidence: [],
    };
  }

  return {
    value: {
      findings,
      passiveDnsHistory,
      passiveSubdomains,
      ipAbuseHit,
      otxPulseCount,
      otxMalwareCount,
    },
    status: errors.length > 0 ? 'partial' : 'ok',
    source: sources.join(' + '),
    sourceUrl: 'https://otx.alienvault.com/',
    timestamp,
    confidence: 'medium',
    availability: 'available',
    error: errors.length > 0 ? errors.join(' | ') : undefined,
    evidence: [
      `OTX pulses: ${otxPulseCount}, OTX malware samples: ${otxMalwareCount}, StopForumSpam hit: ${ipAbuseHit ? 'yes' : 'no'}.`,
    ],
  };
}
