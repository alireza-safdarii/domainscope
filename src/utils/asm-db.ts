import type {
  AsmAsset,
  AsmBackupPayload,
  AsmFinding,
  AsmPreferences,
  AsmSnapshot,
  MonitoringAlert,
  NormalizedImportedService,
  ScopeRuleConfig,
} from '@/types/asm';

const DB_NAME = 'domainscope_asm_v1';
const DB_VERSION = 1;

const STORES = {
  targets: 'targets',
  assets: 'assets',
  snapshots: 'snapshots',
  findings: 'findings',
  importedScans: 'imported_scans',
  alerts: 'alerts',
  preferences: 'preferences',
} as const;

export const DEFAULT_ASM_PREFERENCES: AsmPreferences = {
  theme: 'dark',
  monitoringEnabled: false,
  monitoringIntervalMinutes: 15,
  desktopNotifications: false,
};

// In-memory fallback for environments without global indexedDB (e.g., jsdom tests)
const memoryFallback = {
  targets: new Map<string, ScopeRuleConfig>(),
  assets: new Map<string, AsmAsset>(),
  snapshots: new Map<string, AsmSnapshot>(),
  findings: new Map<string, AsmFinding>(),
  importedScans: new Map<string, NormalizedImportedService>(),
  alerts: new Map<string, MonitoringAlert>(),
  preferences: { ...DEFAULT_ASM_PREFERENCES },
};

function hasIndexedDb(): boolean {
  return typeof indexedDB !== 'undefined';
}

function openAsmDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORES.targets)) {
        db.createObjectStore(STORES.targets, { keyPath: 'targetRoot' });
      }
      if (!db.objectStoreNames.contains(STORES.assets)) {
        const s = db.createObjectStore(STORES.assets, { keyPath: 'id' });
        s.createIndex('by_target', 'targetRoot', { unique: false });
      }
      if (!db.objectStoreNames.contains(STORES.snapshots)) {
        const s = db.createObjectStore(STORES.snapshots, { keyPath: 'id' });
        s.createIndex('by_target', 'targetRoot', { unique: false });
      }
      if (!db.objectStoreNames.contains(STORES.findings)) {
        const s = db.createObjectStore(STORES.findings, { keyPath: 'id' });
        s.createIndex('by_target', 'targetRoot', { unique: false });
      }
      if (!db.objectStoreNames.contains(STORES.importedScans)) {
        const s = db.createObjectStore(STORES.importedScans, { keyPath: 'id' });
        s.createIndex('by_target', 'targetRoot', { unique: false });
      }
      if (!db.objectStoreNames.contains(STORES.alerts)) {
        const s = db.createObjectStore(STORES.alerts, { keyPath: 'id' });
        s.createIndex('by_target', 'targetRoot', { unique: false });
      }
      if (!db.objectStoreNames.contains(STORES.preferences)) {
        db.createObjectStore(STORES.preferences, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB.'));
  });
}

async function idbGetAll<T>(storeName: string, targetRoot?: string): Promise<T[]> {
  const db = await openAsmDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const store = tx.objectStore(storeName);
    const req =
      targetRoot && store.indexNames.contains('by_target')
        ? store.index('by_target').getAll(targetRoot)
        : store.getAll();
    req.onsuccess = () => {
      db.close();
      resolve(Array.isArray(req.result) ? (req.result as T[]) : []);
    };
    req.onerror = () => {
      db.close();
      reject(req.error ?? new Error('IndexedDB read failed.'));
    };
  });
}

async function idbPutMany(storeName: string, items: unknown[]): Promise<void> {
  if (items.length === 0) return;
  const db = await openAsmDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    const store = tx.objectStore(storeName);
    for (const item of items) {
      store.put(item);
    }
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error('IndexedDB write failed.'));
    };
  });
}

async function idbClearAll(): Promise<void> {
  const db = await openAsmDatabase();
  return new Promise((resolve, reject) => {
    const names = Array.from(db.objectStoreNames);
    const tx = db.transaction(names, 'readwrite');
    for (const name of names) {
      tx.objectStore(name).clear();
    }
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error('IndexedDB clear failed.'));
    };
  });
}

export async function getAllTargetsConfig(): Promise<ScopeRuleConfig[]> {
  if (!hasIndexedDb()) return Array.from(memoryFallback.targets.values());
  return idbGetAll<ScopeRuleConfig>(STORES.targets);
}

export async function saveTargetConfig(config: ScopeRuleConfig): Promise<void> {
  if (!hasIndexedDb()) {
    memoryFallback.targets.set(config.targetRoot, config);
    return;
  }
  await idbPutMany(STORES.targets, [config]);
}

export async function getAssetsByTarget(targetRoot?: string): Promise<AsmAsset[]> {
  if (!hasIndexedDb()) {
    const all = Array.from(memoryFallback.assets.values());
    return targetRoot ? all.filter((a) => a.targetRoot === targetRoot) : all;
  }
  return idbGetAll<AsmAsset>(STORES.assets, targetRoot);
}

export async function saveAssets(items: AsmAsset[]): Promise<void> {
  if (!hasIndexedDb()) {
    for (const item of items) memoryFallback.assets.set(item.id, item);
    return;
  }
  await idbPutMany(STORES.assets, items);
}

export async function getSnapshotsByTarget(targetRoot?: string): Promise<AsmSnapshot[]> {
  const rows = !hasIndexedDb()
    ? Array.from(memoryFallback.snapshots.values()).filter(
        (s) => !targetRoot || s.targetRoot === targetRoot,
      )
    : await idbGetAll<AsmSnapshot>(STORES.snapshots, targetRoot);
  return rows.sort((a, b) => Date.parse(b.capturedAt) - Date.parse(a.capturedAt));
}

export async function saveSnapshot(snapshot: AsmSnapshot): Promise<void> {
  if (!hasIndexedDb()) {
    memoryFallback.snapshots.set(snapshot.id, snapshot);
    return;
  }
  await idbPutMany(STORES.snapshots, [snapshot]);
}

export async function getFindingsByTarget(targetRoot?: string): Promise<AsmFinding[]> {
  if (!hasIndexedDb()) {
    const all = Array.from(memoryFallback.findings.values());
    return targetRoot ? all.filter((f) => f.targetRoot === targetRoot) : all;
  }
  return idbGetAll<AsmFinding>(STORES.findings, targetRoot);
}

export async function saveFindings(items: AsmFinding[]): Promise<void> {
  if (!hasIndexedDb()) {
    for (const item of items) memoryFallback.findings.set(item.id, item);
    return;
  }
  await idbPutMany(STORES.findings, items);
}

export async function getImportedServicesByTarget(
  targetRoot?: string,
): Promise<NormalizedImportedService[]> {
  if (!hasIndexedDb()) {
    const all = Array.from(memoryFallback.importedScans.values());
    return targetRoot ? all.filter((s) => s.targetRoot === targetRoot) : all;
  }
  return idbGetAll<NormalizedImportedService>(STORES.importedScans, targetRoot);
}

export async function saveImportedServices(items: NormalizedImportedService[]): Promise<void> {
  if (!hasIndexedDb()) {
    for (const item of items) memoryFallback.importedScans.set(item.id, item);
    return;
  }
  await idbPutMany(STORES.importedScans, items);
}

export async function getAlertsByTarget(targetRoot?: string): Promise<MonitoringAlert[]> {
  const rows = !hasIndexedDb()
    ? Array.from(memoryFallback.alerts.values()).filter(
        (a) => !targetRoot || a.targetRoot === targetRoot,
      )
    : await idbGetAll<MonitoringAlert>(STORES.alerts, targetRoot);
  return rows.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
}

export async function saveAlerts(items: MonitoringAlert[]): Promise<void> {
  if (!hasIndexedDb()) {
    for (const item of items) memoryFallback.alerts.set(item.id, item);
    return;
  }
  await idbPutMany(STORES.alerts, items);
}

export async function getAsmPreferences(): Promise<AsmPreferences> {
  if (!hasIndexedDb()) return { ...memoryFallback.preferences };
  const rows = await idbGetAll<AsmPreferences & { id: string }>(STORES.preferences);
  const found = rows.find((r) => r.id === 'default');
  if (!found) return { ...DEFAULT_ASM_PREFERENCES };
  return {
    theme: found.theme === 'light' ? 'light' : 'dark',
    monitoringEnabled: found.monitoringEnabled,
    monitoringIntervalMinutes:
      typeof found.monitoringIntervalMinutes === 'number' ? found.monitoringIntervalMinutes : 15,
    desktopNotifications: found.desktopNotifications,
  };
}

export async function saveAsmPreferences(prefs: AsmPreferences): Promise<void> {
  if (!hasIndexedDb()) {
    memoryFallback.preferences = { ...prefs };
    return;
  }
  await idbPutMany(STORES.preferences, [{ ...prefs, id: 'default' }]);
}

export async function deleteTargetHistory(targetRoot: string): Promise<void> {
  if (!hasIndexedDb()) {
    memoryFallback.targets.delete(targetRoot);
    for (const [k, v] of memoryFallback.assets.entries()) {
      if (v.targetRoot === targetRoot) memoryFallback.assets.delete(k);
    }
    for (const [k, v] of memoryFallback.snapshots.entries()) {
      if (v.targetRoot === targetRoot) memoryFallback.snapshots.delete(k);
    }
    for (const [k, v] of memoryFallback.findings.entries()) {
      if (v.targetRoot === targetRoot) memoryFallback.findings.delete(k);
    }
    for (const [k, v] of memoryFallback.importedScans.entries()) {
      if (v.targetRoot === targetRoot) memoryFallback.importedScans.delete(k);
    }
    for (const [k, v] of memoryFallback.alerts.entries()) {
      if (v.targetRoot === targetRoot) memoryFallback.alerts.delete(k);
    }
    return;
  }

  const [assets, snapshots, findings, imports, alerts] = await Promise.all([
    getAssetsByTarget(targetRoot),
    getSnapshotsByTarget(targetRoot),
    getFindingsByTarget(targetRoot),
    getImportedServicesByTarget(targetRoot),
    getAlertsByTarget(targetRoot),
  ]);

  const db = await openAsmDatabase();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(
      [
        STORES.targets,
        STORES.assets,
        STORES.snapshots,
        STORES.findings,
        STORES.importedScans,
        STORES.alerts,
      ],
      'readwrite',
    );
    tx.objectStore(STORES.targets).delete(targetRoot);
    for (const a of assets) tx.objectStore(STORES.assets).delete(a.id);
    for (const s of snapshots) tx.objectStore(STORES.snapshots).delete(s.id);
    for (const f of findings) tx.objectStore(STORES.findings).delete(f.id);
    for (const i of imports) tx.objectStore(STORES.importedScans).delete(i.id);
    for (const al of alerts) tx.objectStore(STORES.alerts).delete(al.id);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error('Failed to delete target history.'));
    };
  });
}

export async function clearAllAsmDatabase(): Promise<void> {
  memoryFallback.targets.clear();
  memoryFallback.assets.clear();
  memoryFallback.snapshots.clear();
  memoryFallback.findings.clear();
  memoryFallback.importedScans.clear();
  memoryFallback.alerts.clear();
  memoryFallback.preferences = { ...DEFAULT_ASM_PREFERENCES };
  if (hasIndexedDb()) {
    await idbClearAll();
  }
}

export async function exportFullAsmBackup(): Promise<AsmBackupPayload> {
  const [targets, assets, snapshots, findings, importedServices, alerts, preferences] =
    await Promise.all([
      getAllTargetsConfig(),
      getAssetsByTarget(),
      getSnapshotsByTarget(),
      getFindingsByTarget(),
      getImportedServicesByTarget(),
      getAlertsByTarget(),
      getAsmPreferences(),
    ]);

  return {
    schema: 'domainscope-asm-backup/v1',
    exportedAt: new Date().toISOString(),
    targets,
    assets,
    snapshots,
    findings,
    importedServices,
    alerts,
    preferences,
  };
}

export async function importFullAsmBackup(rawJson: string): Promise<{
  ok: boolean;
  importedCounts: { assets: number; snapshots: number; findings: number; services: number };
  error?: string;
}> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return {
      ok: false,
      importedCounts: { assets: 0, snapshots: 0, findings: 0, services: 0 },
      error: 'Backup file is not valid JSON.',
    };
  }

  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    (parsed as { schema?: unknown }).schema !== 'domainscope-asm-backup/v1'
  ) {
    return {
      ok: false,
      importedCounts: { assets: 0, snapshots: 0, findings: 0, services: 0 },
      error: 'Unsupported backup schema. Expected domainscope-asm-backup/v1.',
    };
  }

  const payload = parsed as Partial<AsmBackupPayload>;
  const targets = Array.isArray(payload.targets) ? payload.targets : [];
  const assets = Array.isArray(payload.assets) ? payload.assets : [];
  const snapshots = Array.isArray(payload.snapshots) ? payload.snapshots : [];
  const findings = Array.isArray(payload.findings) ? payload.findings : [];
  const importedServices = Array.isArray(payload.importedServices) ? payload.importedServices : [];
  const alerts = Array.isArray(payload.alerts) ? payload.alerts : [];

  await Promise.all([
    ...targets.map((t) => saveTargetConfig(t)),
    saveAssets(assets),
    ...snapshots.map((s) => saveSnapshot(s)),
    saveFindings(findings),
    saveImportedServices(importedServices),
    saveAlerts(alerts),
    payload.preferences ? saveAsmPreferences(payload.preferences) : Promise.resolve(),
  ]);

  return {
    ok: true,
    importedCounts: {
      assets: assets.length,
      snapshots: snapshots.length,
      findings: findings.length,
      services: importedServices.length,
    },
  };
}
