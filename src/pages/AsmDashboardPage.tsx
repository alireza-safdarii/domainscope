import {
  Activity,
  AlertTriangle,
  BarChart3,
  Cpu,
  FileText,
  GitCompare,
  Globe,
  Layers,
  Network,
  Radar,
  RefreshCw,
  Settings,
  ShieldAlert,
  Waypoints,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useParams } from 'react-router-dom';
import { RiskAwareSurfaceMap } from '@/components/asm/AsmChartsAndGraphs';
import {
  AsmAssetsAndImportPanel,
  AsmAttackPathsPanel,
  AsmDiffPanel,
  AsmFindingsPanel,
  AsmMonitoringPanel,
  AsmOverviewPanel,
  AsmReportsPanel,
  AsmSettingsPanel,
} from '@/components/asm/AsmWorkspacePanels';
import { Footer } from '@/components/common/Footer';
import { Header } from '@/components/common/Header';
import { TargetSearchForm } from '@/components/common/TargetSearchForm';
import {
  CertificatesSection,
  DnsSection,
  EmailSection,
  ExposureSection,
  HistoricalSection,
  IpAndAsnSection,
  RegistrationSection,
  SubdomainsSection,
  TechnologiesSection,
} from '@/components/osint/OsintModulesView';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useDomainAnalysis } from '@/hooks/useDomainAnalysis';
import { compareAsmSnapshots } from '@/modules/asm/diff-engine';
import { importAuthorizedScanContent } from '@/modules/asm/nmap-importer';
import { createDefaultScopeConfig } from '@/modules/asm/scope-and-ownership';
import { runAsmCorrelationOffThread, runAsmDiffOffThread } from '@/modules/asm/worker-client';
import type {
  AsmAsset,
  AsmDiffResult,
  AsmFinding,
  AsmNavSectionId,
  AsmPreferences,
  AsmSnapshot,
  AttackPath,
  MonitoringAlert,
  NormalizedImportedService,
  PostureScoreBreakdown,
  ScopeRuleConfig,
} from '@/types/asm';
import {
  clearAllAsmDatabase,
  DEFAULT_ASM_PREFERENCES,
  deleteTargetHistory,
  exportFullAsmBackup,
  getAlertsByTarget,
  getAllTargetsConfig,
  getAsmPreferences,
  getAssetsByTarget,
  getFindingsByTarget,
  getImportedServicesByTarget,
  getSnapshotsByTarget,
  importFullAsmBackup,
  saveAlerts,
  saveAsmPreferences,
  saveAssets,
  saveFindings,
  saveImportedServices,
  saveSnapshot,
  saveTargetConfig,
} from '@/utils/asm-db';
import { escapeCsvCell } from '@/utils/security';
import { applyTheme } from '@/utils/theme';
import { validateTarget } from '@/utils/validation';

const ASM_NAV: Array<{ id: AsmNavSectionId; label: string; icon: typeof Activity }> = [
  { id: 'overview', label: 'Overview', icon: BarChart3 },
  { id: 'discovery', label: 'Domain Discovery', icon: Globe },
  { id: 'assets', label: 'Assets', icon: Layers },
  { id: 'attack-surface', label: 'Attack Surface Map', icon: Network },
  { id: 'exposure', label: 'Exposure Intelligence', icon: AlertTriangle },
  { id: 'technology', label: 'Technology Intelligence', icon: Cpu },
  { id: 'attack-paths', label: 'Attack Paths', icon: Waypoints },
  { id: 'findings', label: 'Security Findings', icon: ShieldAlert },
  { id: 'asset-diff', label: 'Asset Diff', icon: GitCompare },
  { id: 'monitoring', label: 'Monitoring', icon: Radar },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function AsmDashboardPage() {
  const { target: rawTargetParam = '' } = useParams<{ target: string }>();
  const decodedTarget = useMemo(() => {
    try {
      return decodeURIComponent(rawTargetParam || 'iana.org');
    } catch {
      return rawTargetParam || 'iana.org';
    }
  }, [rawTargetParam]);

  const validation = useMemo(() => validateTarget(decodedTarget), [decodedTarget]);
  const validTarget = validation.ok && validation.target ? validation.target : null;
  const targetRoot = validTarget?.normalized ?? 'iana.org';

  const [activeNav, setActiveNav] = useState<AsmNavSectionId>('overview');
  const { data, sectionStatuses, isFetching, refetch } = useDomainAnalysis(validTarget);

  const [scope, setScope] = useState<ScopeRuleConfig>(() => createDefaultScopeConfig(targetRoot));
  const [assets, setAssets] = useState<AsmAsset[]>([]);
  const [findings, setFindings] = useState<AsmFinding[]>([]);
  const [posture, setPosture] = useState<PostureScoreBreakdown>({
    score: 100,
    deductions: [],
    summary: 'Waiting for initial telemetry...',
  });
  const [attackPaths, setAttackPaths] = useState<AttackPath[]>([]);
  const [snapshots, setSnapshots] = useState<AsmSnapshot[]>([]);
  const [importedServices, setImportedServices] = useState<NormalizedImportedService[]>([]);
  const [alerts, setAlerts] = useState<MonitoringAlert[]>([]);
  const [preferences, setPreferences] = useState<AsmPreferences>(DEFAULT_ASM_PREFERENCES);
  const [baseSnapId, setBaseSnapId] = useState('');
  const [currSnapId, setCurrSnapId] = useState('');
  const [computedDiff, setComputedDiff] = useState<AsmDiffResult | null>(null);
  const lastSavedSnapshotTs = useRef<string>('');

  // Load persisted IndexedDB state for targetRoot
  const hydrateFromDb = useCallback(async () => {
    const [
      allTargets,
      storedAssets,
      storedFindings,
      storedSnaps,
      storedImports,
      storedAlerts,
      prefs,
    ] = await Promise.all([
      getAllTargetsConfig(),
      getAssetsByTarget(targetRoot),
      getFindingsByTarget(targetRoot),
      getSnapshotsByTarget(targetRoot),
      getImportedServicesByTarget(targetRoot),
      getAlertsByTarget(targetRoot),
      getAsmPreferences(),
    ]);

    const foundScope = allTargets.find((t) => t.targetRoot === targetRoot);
    setScope(foundScope ?? createDefaultScopeConfig(targetRoot));
    setAssets(storedAssets);
    setFindings(storedFindings);
    setSnapshots(storedSnaps);
    setImportedServices(storedImports);
    setAlerts(storedAlerts);
    setPreferences(prefs);
    if (storedSnaps.length >= 2) {
      setBaseSnapId(storedSnaps[1]?.id ?? '');
      setCurrSnapId(storedSnaps[0]?.id ?? '');
    }
  }, [targetRoot]);

  useEffect(() => {
    lastSavedSnapshotTs.current = '';
    void hydrateFromDb();
  }, [hydrateFromDb]);

  // Run off-thread Web Worker ASM correlation when live scan finishes
  useEffect(() => {
    if (!data || sectionStatuses.overview === 'loading') return;
    if (lastSavedSnapshotTs.current === data.analysis.analyzedAt) return;
    lastSavedSnapshotTs.current = data.analysis.analyzedAt;

    void (async () => {
      const [allTargets, existingAssets, existingFindings, existingImports, existingSnaps] =
        await Promise.all([
          getAllTargetsConfig(),
          getAssetsByTarget(targetRoot),
          getFindingsByTarget(targetRoot),
          getImportedServicesByTarget(targetRoot),
          getSnapshotsByTarget(targetRoot),
        ]);

      const activeScope =
        allTargets.find((t) => t.targetRoot === targetRoot) ?? createDefaultScopeConfig(targetRoot);
      await saveTargetConfig(activeScope);

      const out = await runAsmCorrelationOffThread({
        analysis: data.analysis,
        email: data.email,
        scope: activeScope,
        existingAssets,
        existingFindings,
        importedServices: existingImports,
      });

      await Promise.all([
        saveAssets(out.assets),
        saveFindings(out.findings),
        saveSnapshot(out.snapshot),
      ]);

      const nextSnaps = [out.snapshot, ...existingSnaps];
      setScope(activeScope);
      setAssets(out.assets);
      setFindings(out.findings);
      setPosture(out.posture);
      setAttackPaths(out.attackPaths);
      setSnapshots(nextSnaps);

      if (existingSnaps.length > 0 && existingSnaps[0]) {
        const diff = await runAsmDiffOffThread(existingSnaps[0], out.snapshot);
        setBaseSnapId(existingSnaps[0].id);
        setCurrSnapId(out.snapshot.id);
        setComputedDiff(diff);

        if (diff.newSubdomains.length > 0 || diff.newlyExposedEndpoints.length > 0) {
          const alertItem: MonitoringAlert = {
            id: `alert:${targetRoot}:${Date.now()}`,
            targetRoot,
            timestamp: new Date().toISOString(),
            severity: diff.newlyExposedEndpoints.length > 0 ? 'High' : 'Medium',
            message: `Drift detected on ${targetRoot}: +${diff.newSubdomains.length} subdomain(s), +${diff.newlyExposedEndpoints.length} exposed endpoint(s).`,
          };
          await saveAlerts([alertItem]);
          setAlerts((prev) => [alertItem, ...prev]);
        }
      }
    })();
  }, [data, sectionStatuses.overview, targetRoot]);

  // Active-Tab Continuous Monitoring Scheduler (only runs while tab is open)
  useEffect(() => {
    if (!preferences.monitoringEnabled) return;
    const ms = Math.max(1, preferences.monitoringIntervalMinutes) * 60_000;
    const timer = window.setInterval(() => {
      void refetch();
    }, ms);
    return () => window.clearInterval(timer);
  }, [preferences.monitoringEnabled, preferences.monitoringIntervalMinutes, refetch]);

  const handleSelectDiffSnapshots = async (bId: string, cId: string) => {
    setBaseSnapId(bId);
    setCurrSnapId(cId);
    const b = snapshots.find((s) => s.id === bId);
    const c = snapshots.find((s) => s.id === cId);
    if (b && c) {
      const res = await runAsmDiffOffThread(b, c).catch(() => compareAsmSnapshots(b, c));
      setComputedDiff(res);
    }
  };

  const handleUpdateAsset = async (updated: AsmAsset) => {
    setAssets((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
    await saveAssets([updated]);
  };

  const handleUpdateFinding = async (updated: AsmFinding) => {
    setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
    await saveFindings([updated]);
  };

  const handleImportScan = async (raw: string, label: string) => {
    const parsed = importAuthorizedScanContent(raw, targetRoot, label);
    await saveImportedServices(parsed);
    const allImported = await getImportedServicesByTarget(targetRoot);
    setImportedServices(allImported);
    if (data) {
      const out = await runAsmCorrelationOffThread({
        analysis: data.analysis,
        email: data.email,
        scope,
        existingAssets: assets,
        existingFindings: findings,
        importedServices: allImported,
      });
      await Promise.all([saveAssets(out.assets), saveFindings(out.findings)]);
      setAssets(out.assets);
      setFindings(out.findings);
      setPosture(out.posture);
      setAttackPaths(out.attackPaths);
    }
  };

  const handleSaveScope = async (next: ScopeRuleConfig) => {
    setScope(next);
    await saveTargetConfig(next);
  };

  const handleToggleTheme = async (theme: 'dark' | 'light') => {
    applyTheme(theme);
    const nextPrefs = { ...preferences, theme };
    setPreferences(nextPrefs);
    await saveAsmPreferences(nextPrefs);
  };

  const handleUpdatePrefs = async (nextPrefs: AsmPreferences) => {
    setPreferences(nextPrefs);
    await saveAsmPreferences(nextPrefs);
  };

  const handleExportBackup = async () => {
    const backup = await exportFullAsmBackup();
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domainscope-asm-backup-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImportBackup = async (rawJson: string) => {
    const res = await importFullAsmBackup(rawJson);
    if (!res.ok) {
      throw new Error(res.error ?? 'Backup restore failed.');
    }
    await hydrateFromDb();
  };

  const handleDeleteTargetHistory = async () => {
    await deleteTargetHistory(targetRoot);
    await hydrateFromDb();
  };

  const handleClearDb = async () => {
    await clearAllAsmDatabase();
    applyTheme('dark');
    await hydrateFromDb();
  };

  const handleExportFindingsCsv = () => {
    const rows = [
      [
        'severity',
        'priority',
        'status',
        'title',
        'affected_asset',
        'confidence',
        'evidence',
        'remediation',
      ],
      ...findings.map((f) => [
        f.severity,
        f.priority,
        f.status,
        f.title,
        f.affectedAsset,
        f.confidence,
        f.evidence,
        f.remediation,
      ]),
    ];
    const csv = rows.map((r) => r.map((c) => escapeCsvCell(c)).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domainscope-findings-${targetRoot}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground">
      <Header />

      {/* Top ASM Control Bar */}
      <div className="border-b border-border bg-surface/60">
        <div className="mx-auto max-w-7xl px-4 py-4 sm:px-6 lg:px-8 space-y-3">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-bold text-foreground font-mono">{targetRoot}</h1>
                <Badge variant="accent">ASM Console</Badge>
                <Badge variant={scope.ownershipVerified ? 'clean' : 'warning'}>
                  {scope.ownershipVerified ? 'Verified Owner' : 'Passive Scope'}
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground mt-0.5">
                IndexedDB Local ASM • Posture Score: {posture.score}/100 • Snapshots:{' '}
                {snapshots.length}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={isFetching}
                onClick={() => void refetch()}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? 'animate-spin' : ''}`} />
                {isFetching ? 'Scanning...' : 'Run Discovery'}
              </Button>
            </div>
          </div>
          <div className="max-w-xl">
            <TargetSearchForm initialValue={targetRoot} compact baseRoute="/asm" />
          </div>
        </div>
      </div>

      <div className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
        {!validTarget ? (
          <Card className="border-critical/40">
            <CardHeader>
              <CardTitle className="text-critical">Invalid Scope Target</CardTitle>
              <CardDescription>{validation.error}</CardDescription>
            </CardHeader>
          </Card>
        ) : (
          <div className="flex flex-col gap-6 lg:flex-row">
            {/* Mobile Section Picker */}
            <div className="lg:hidden">
              <select
                aria-label="ASM Navigation Section"
                value={activeNav}
                onChange={(e) => setActiveNav(e.target.value as AsmNavSectionId)}
                className="w-full rounded-lg border border-border bg-card px-3 py-2 text-sm text-foreground"
              >
                {ASM_NAV.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.label}
                  </option>
                ))}
              </select>
            </div>

            {/* 12-Section ASM Sidebar */}
            <aside className="hidden lg:block w-60 shrink-0" aria-label="ASM Sidebar Navigation">
              <nav className="sticky top-20 space-y-1 rounded-xl border border-border bg-card p-2.5">
                {ASM_NAV.map((item) => {
                  const Icon = item.icon;
                  const active = activeNav === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setActiveNav(item.id)}
                      className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium transition-colors ${
                        active
                          ? 'bg-accent/15 text-accent border border-accent/30'
                          : 'text-muted-foreground hover:bg-surface hover:text-foreground'
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </nav>
            </aside>

            <main className="min-w-0 flex-1 space-y-6">
              {!data ? (
                <Card>
                  <CardContent className="p-8 text-center text-sm text-muted-foreground">
                    Initializing ASM telemetry pipeline...
                  </CardContent>
                </Card>
              ) : (
                <>
                  {activeNav === 'overview' && (
                    <AsmOverviewPanel
                      analysis={data.analysis}
                      assets={assets}
                      findings={findings}
                      posture={posture}
                      snapshots={snapshots}
                      diff={computedDiff}
                      attackPaths={attackPaths}
                      onNavigate={(sec) => setActiveNav(sec)}
                    />
                  )}
                  {activeNav === 'discovery' && (
                    <div className="space-y-6">
                      <RegistrationSection analysis={data.analysis} />
                      <DnsSection analysis={data.analysis} />
                      <SubdomainsSection
                        analysis={data.analysis}
                        wildcardDetected={data.wildcardDetected}
                      />
                      <IpAndAsnSection analysis={data.analysis} mode="ip" />
                      <IpAndAsnSection analysis={data.analysis} mode="asn" />
                      <CertificatesSection analysis={data.analysis} />
                      <EmailSection email={data.email} />
                      <HistoricalSection analysis={data.analysis} />
                    </div>
                  )}
                  {activeNav === 'assets' && (
                    <AsmAssetsAndImportPanel
                      assets={assets}
                      importedServices={importedServices}
                      onUpdateAsset={(a) => void handleUpdateAsset(a)}
                      onImportScanText={(raw, label) => void handleImportScan(raw, label)}
                    />
                  )}
                  {activeNav === 'attack-surface' && (
                    <RiskAwareSurfaceMap
                      targetName={targetRoot}
                      nodes={data.analysis.graph.nodes}
                      edges={data.analysis.graph.edges}
                      assets={assets}
                      findings={findings}
                    />
                  )}
                  {activeNav === 'exposure' && <ExposureSection analysis={data.analysis} />}
                  {activeNav === 'technology' && <TechnologiesSection analysis={data.analysis} />}
                  {activeNav === 'attack-paths' && <AsmAttackPathsPanel paths={attackPaths} />}
                  {activeNav === 'findings' && (
                    <AsmFindingsPanel
                      findings={findings}
                      onUpdateFinding={(f) => void handleUpdateFinding(f)}
                      onExportReport={handleExportFindingsCsv}
                    />
                  )}
                  {activeNav === 'asset-diff' && (
                    <AsmDiffPanel
                      snapshots={snapshots}
                      selectedBaseId={baseSnapId}
                      selectedCurrId={currSnapId}
                      diff={computedDiff}
                      onSelectSnapshots={(b, c) => void handleSelectDiffSnapshots(b, c)}
                    />
                  )}
                  {activeNav === 'monitoring' && (
                    <AsmMonitoringPanel
                      targetRoot={targetRoot}
                      lastScanAt={data.analysis.analyzedAt}
                      preferences={preferences}
                      alerts={alerts}
                      onUpdatePreferences={(p) => void handleUpdatePrefs(p)}
                      onTriggerScanNow={() => void refetch()}
                    />
                  )}
                  {activeNav === 'reports' && (
                    <AsmReportsPanel
                      reportInput={{
                        analysis: data.analysis,
                        scope,
                        assets,
                        findings,
                        posture,
                        attackPaths,
                        diff: computedDiff,
                        snapshots,
                      }}
                    />
                  )}
                  {activeNav === 'settings' && (
                    <AsmSettingsPanel
                      scope={scope}
                      preferences={preferences}
                      analysis={data.analysis}
                      onSaveScope={(s) => void handleSaveScope(s)}
                      onToggleTheme={(t) => void handleToggleTheme(t)}
                      onExportBackup={() => void handleExportBackup()}
                      onImportBackup={handleImportBackup}
                      onDeleteTargetHistory={() => void handleDeleteTargetHistory()}
                      onClearAllDb={() => void handleClearDb()}
                    />
                  )}
                </>
              )}
            </main>
          </div>
        )}
      </div>

      <Footer />
    </div>
  );
}
