import type { DomainScopeAnalysis, ScanDiffSummary, TargetKind } from '@/types/intelligence';

export interface ScanHistoryItem {
  target: string;
  kind: TargetKind;
  analyzedAt: string;
}

export interface ScanBaselineSnapshot {
  target: string;
  analyzedAt: string;
  ips: string[];
  subdomains: string[];
  certFingerprints: string[];
  mxHosts: string[];
}

const HISTORY_KEY = 'domainscope_scan_history_v1';
const SNAPSHOTS_KEY = 'domainscope_scan_snapshots_v1';
const MAX_HISTORY = 12;

export function getScanHistory(): ScanHistoryItem[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is ScanHistoryItem =>
        typeof item === 'object' &&
        item !== null &&
        typeof (item as ScanHistoryItem).target === 'string' &&
        typeof (item as ScanHistoryItem).analyzedAt === 'string' &&
        ((item as ScanHistoryItem).kind === 'domain' ||
          (item as ScanHistoryItem).kind === 'ipv4' ||
          (item as ScanHistoryItem).kind === 'ipv6'),
    );
  } catch {
    return [];
  }
}

export function recordScanHistory(entry: ScanHistoryItem): ScanHistoryItem[] {
  try {
    const existing = getScanHistory().filter((item) => item.target !== entry.target);
    const updated = [entry, ...existing].slice(0, MAX_HISTORY);
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
    return updated;
  } catch {
    return [];
  }
}

export function removeScanHistoryItem(target: string): ScanHistoryItem[] {
  try {
    const updated = getScanHistory().filter((item) => item.target !== target);
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
    const snaps = Object.fromEntries(
      Object.entries(loadSnapshotsMap()).filter(([key]) => key !== target),
    );
    window.localStorage.setItem(SNAPSHOTS_KEY, JSON.stringify(snaps));
    return updated;
  } catch {
    return [];
  }
}

export function clearScanHistory(): void {
  try {
    window.localStorage.removeItem(HISTORY_KEY);
    window.localStorage.removeItem(SNAPSHOTS_KEY);
  } catch {
    // Ignore storage unavailability
  }
}

function loadSnapshotsMap(): Record<string, ScanBaselineSnapshot> {
  try {
    const raw = window.localStorage.getItem(SNAPSHOTS_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return {};
    const safe: Record<string, ScanBaselineSnapshot> = Object.create(null) as Record<
      string,
      ScanBaselineSnapshot
    >;
    for (const [k, v] of Object.entries(parsed)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (
        typeof v === 'object' &&
        v !== null &&
        typeof (v as ScanBaselineSnapshot).target === 'string'
      ) {
        safe[k] = v as ScanBaselineSnapshot;
      }
    }
    return safe;
  } catch {
    return {};
  }
}

export function getPreviousSnapshot(target: string): ScanBaselineSnapshot | null {
  const map = loadSnapshotsMap();
  return map[target] ?? null;
}

export function computeScanDiff(
  current: Pick<DomainScopeAnalysis, 'ips' | 'subdomains' | 'certificates' | 'dns'>,
  previous: ScanBaselineSnapshot | null,
): ScanDiffSummary | null {
  if (!previous) return null;

  const currentIps = Array.from(new Set((current.ips.value ?? []).map((i) => i.ip)));
  const prevIpSet = new Set(previous.ips);
  const currIpSet = new Set(currentIps);

  const currentSubs = Array.from(new Set((current.subdomains.value ?? []).map((s) => s.hostname)));
  const prevSubSet = new Set(previous.subdomains);
  const currSubSet = new Set(currentSubs);

  const currentCertIds = (current.certificates.value ?? []).map((c) => c.sha256Fingerprint || c.id);
  const prevCertSet = new Set(previous.certFingerprints);
  const addedCerts = currentCertIds.filter((id) => !prevCertSet.has(id)).length;

  const currentMx = (current.dns.value?.records.MX ?? []).map((m) => m.data).sort();
  const prevMxSorted = [...previous.mxHosts].sort();
  const mxChanged =
    currentMx.length !== prevMxSorted.length || currentMx.some((v, idx) => v !== prevMxSorted[idx]);

  return {
    previousAnalyzedAt: previous.analyzedAt,
    addedIps: currentIps.filter((ip) => !prevIpSet.has(ip)),
    removedIps: previous.ips.filter((ip) => !currIpSet.has(ip)),
    addedSubdomains: currentSubs.filter((s) => !prevSubSet.has(s)),
    removedSubdomains: previous.subdomains.filter((s) => !currSubSet.has(s)),
    addedCerts,
    mxChanged,
  };
}

export function saveAnalysisSnapshot(analysis: DomainScopeAnalysis): void {
  try {
    const map = loadSnapshotsMap();
    const entries = Object.entries(map).filter(([key]) => key !== analysis.target.normalized);
    const snapshot: ScanBaselineSnapshot = {
      target: analysis.target.normalized,
      analyzedAt: analysis.analyzedAt,
      ips: (analysis.ips.value ?? []).map((i) => i.ip),
      subdomains: (analysis.subdomains.value ?? []).map((s) => s.hostname).slice(0, 120),
      certFingerprints: (analysis.certificates.value ?? [])
        .map((c) => c.sha256Fingerprint || c.id)
        .slice(0, 80),
      mxHosts: (analysis.dns.value?.records.MX ?? []).map((m) => m.data),
    };
    const nextMap: Record<string, ScanBaselineSnapshot> = Object.fromEntries([
      [analysis.target.normalized, snapshot],
      ...entries.slice(0, MAX_HISTORY - 1),
    ]);
    window.localStorage.setItem(SNAPSHOTS_KEY, JSON.stringify(nextMap));
  } catch {
    // Ignore storage quota / private mode
  }
}
