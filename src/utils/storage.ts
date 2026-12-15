import type { TargetKind } from '@/types/intelligence';

export interface ScanHistoryItem {
  target: string;
  kind: TargetKind;
  analyzedAt: string;
}

const HISTORY_KEY = 'domainscope_scan_history_v1';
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
    return updated;
  } catch {
    return [];
  }
}

export function clearScanHistory(): void {
  try {
    window.localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Ignore storage unavailability
  }
}
