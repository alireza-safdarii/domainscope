import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Database,
  Download,
  FileCode,
  FileSpreadsheet,
  FileText,
  Moon,
  Pause,
  Play,
  Printer,
  ShieldCheck,
  Sun,
  Trash2,
  Upload,
} from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import {
  AssetGrowthChart,
  AttackPathsGraph,
  RiskDistributionChart,
} from '@/components/asm/AsmChartsAndGraphs';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { DISCLOSED_PUBLIC_PROVIDERS, UNAVAILABLE_PROVIDER_DISCLOSURES } from '@/config/providers';
import {
  verifyDomainOwnershipViaDnsTxt,
  verifyDomainOwnershipViaHttpFile,
} from '@/modules/asm/scope-and-ownership';
import type {
  AsmAsset,
  AsmDiffResult,
  AsmFinding,
  AsmPreferences,
  AsmSnapshot,
  AssetEnvironment,
  AttackPath,
  BusinessCriticality,
  FindingWorkflowStatus,
  MonitoringAlert,
  NormalizedImportedService,
  PostureScoreBreakdown,
  RiskSeverity,
  ScopeRuleConfig,
} from '@/types/asm';
import type { DomainScopeAnalysis } from '@/types/intelligence';
import {
  downloadAsmCsvReport,
  downloadAsmHtmlReport,
  downloadAsmJsonReport,
  printAsmPdfReport,
  type AsmExecutiveReportInput,
} from '@/utils/asm-reports';

function severityBadgeVariant(sev: RiskSeverity): 'problem' | 'warning' | 'accent' | 'default' {
  if (sev === 'Critical' || sev === 'High') return 'problem';
  if (sev === 'Medium') return 'warning';
  if (sev === 'Low') return 'accent';
  return 'default';
}

export function AsmOverviewPanel({
  analysis,
  assets,
  findings,
  posture,
  snapshots,
  diff,
  attackPaths,
  onNavigate,
}: {
  analysis: DomainScopeAnalysis;
  assets: AsmAsset[];
  findings: AsmFinding[];
  posture: PostureScoreBreakdown;
  snapshots: AsmSnapshot[];
  diff: AsmDiffResult | null;
  attackPaths: AttackPath[];
  onNavigate: (sec: 'assets' | 'findings' | 'attack-paths' | 'asset-diff') => void;
}) {
  const activeFindings = findings.filter(
    (f) => f.status !== 'resolved' && f.status !== 'false_positive',
  );
  const dnsCount = analysis.dns.value
    ? Object.values(analysis.dns.value.records).reduce((s, l) => s + l.length, 0)
    : 0;
  const exposedCount =
    analysis.exposure.openServices.length +
    assets.filter((a) => a.type === 'imported_service').length;

  const kpis = [
    { label: 'Total Assets', value: assets.length },
    { label: 'Subdomains', value: (analysis.subdomains.value ?? []).length },
    { label: 'Unique IPs', value: (analysis.ips.value ?? []).length },
    { label: 'DNS Records', value: dnsCount },
    { label: 'Technologies', value: analysis.technologies.length },
    { label: 'Exposed Endpoints', value: exposedCount },
    { label: 'Active Findings', value: activeFindings.length },
    {
      label: 'Critical Assets',
      value: assets.filter((a) => a.criticality === 'Critical').length,
    },
    {
      label: 'High-Risk Assets',
      value: assets.filter((a) => a.criticality === 'High' || a.criticality === 'Critical').length,
    },
    {
      label: 'New Assets (Diff)',
      value: diff ? diff.newSubdomains.length + diff.newIps.length : 0,
    },
    {
      label: 'Removed Assets (Diff)',
      value: diff ? diff.removedSubdomains.length + diff.removedIps.length : 0,
    },
    { label: 'Attack Paths', value: attackPaths.length },
  ];

  return (
    <div className="space-y-6">
      {/* Posture Score Card */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>ASM Security Posture Score</CardTitle>
              <CardDescription>{posture.summary}</CardDescription>
            </div>
            <div className="flex items-center gap-2">
              <span
                className={`text-3xl font-bold font-mono ${
                  posture.score >= 80
                    ? 'text-success'
                    : posture.score >= 55
                      ? 'text-warning'
                      : 'text-critical'
                }`}
              >
                {posture.score}
              </span>
              <span className="text-xs text-muted-foreground">/ 100</span>
            </div>
          </div>
        </CardHeader>
        {posture.deductions.length > 0 && (
          <CardContent className="space-y-1.5 text-xs">
            <p className="font-semibold text-foreground">Explainable Score Deductions:</p>
            {posture.deductions.map((d) => (
              <div
                key={`${d.label}-${d.reason}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-surface px-3 py-1.5"
              >
                <span className="text-foreground">
                  <Badge variant={severityBadgeVariant(d.severity)} className="mr-2">
                    -{d.points} pts
                  </Badge>
                  {d.label}
                </span>
                <span className="text-muted-foreground truncate max-w-md">{d.reason}</span>
              </div>
            ))}
          </CardContent>
        )}
      </Card>

      {/* Calculated KPI Grid */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
        {kpis.map((k) => (
          <Card key={k.label}>
            <CardContent className="p-3.5">
              <p className="text-[11px] uppercase tracking-wide text-muted-foreground">{k.label}</p>
              <p className="mt-1 text-2xl font-bold font-mono text-foreground">{k.value}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <RiskDistributionChart findings={findings} />
        <AssetGrowthChart snapshots={snapshots} />
      </div>

      {/* Recent Changes & Recent Findings */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm">Recent Attack Surface Changes</CardTitle>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => onNavigate('asset-diff')}
              >
                View Diff
              </Button>
            </div>
          </CardHeader>
          <CardContent className="text-xs space-y-1.5">
            {!diff ? (
              <p className="text-muted-foreground">
                Baseline snapshot saved in IndexedDB. Run another discovery scan later to inspect
                diff changes.
              </p>
            ) : (
              <>
                <p className="text-foreground">
                  Subdomains: +{diff.newSubdomains.length} / -{diff.removedSubdomains.length}
                </p>
                <p className="text-foreground">
                  IP Addresses: +{diff.newIps.length} / -{diff.removedIps.length}
                </p>
                <p className="text-foreground">
                  Posture Delta:{' '}
                  {diff.postureScoreDelta >= 0
                    ? `+${diff.postureScoreDelta}`
                    : diff.postureScoreDelta}{' '}
                  pts
                </p>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm">Top Active Findings</CardTitle>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => onNavigate('findings')}
              >
                Triage All
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {activeFindings.length === 0 ? (
              <p className="text-success">No active security findings observed.</p>
            ) : (
              activeFindings.slice(0, 4).map((f) => (
                <div
                  key={f.id}
                  className="flex items-center justify-between gap-2 rounded border border-border bg-surface px-2.5 py-1.5"
                >
                  <span className="truncate text-foreground">{f.title}</span>
                  <Badge variant={severityBadgeVariant(f.severity)}>{f.severity}</Badge>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

export function AsmAssetsAndImportPanel({
  assets,
  importedServices,
  onUpdateAsset,
  onImportScanText,
}: {
  assets: AsmAsset[];
  importedServices: NormalizedImportedService[];
  onUpdateAsset: (asset: AsmAsset) => void;
  onImportScanText: (raw: string, label: string) => void;
}) {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [scopeFilter, setScopeFilter] = useState<'all' | 'in' | 'out' | 'shadow'>('all');
  const [page, setPage] = useState(0);
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [scanText, setScanText] = useState('');
  const [scanLabel, setScanLabel] = useState('Authorized Nmap Scan');
  const [importFeedback, setImportFeedback] = useState<string | null>(null);

  const pageSize = 20;
  const filtered = assets.filter((a) => {
    if (typeFilter !== 'all' && a.type !== typeFilter) return false;
    if (scopeFilter === 'in' && !a.inScope) return false;
    if (scopeFilter === 'out' && a.inScope) return false;
    if (scopeFilter === 'shadow' && !a.isPotentialShadowIt) return false;
    if (search.trim() && !a.name.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const slice = filtered.slice(page * pageSize, (page + 1) * pageSize);
  const selected = assets.find((a) => a.id === selectedAssetId) ?? null;

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setScanText(text);
    setScanLabel(file.name);
    try {
      onImportScanText(text, file.name);
      setImportFeedback(`Imported services from ${file.name}.`);
    } catch (err) {
      setImportFeedback(err instanceof Error ? err.message : 'Import failed.');
    }
  };

  return (
    <div className="space-y-6 text-xs">
      <Card>
        <CardHeader>
          <CardTitle>Asset Inventory &amp; Criticality Management ({filtered.length})</CardTitle>
          <CardDescription>
            Normalized assets persisted in IndexedDB with scope enforcement, verification labels,
            and Shadow IT indicators.
          </CardDescription>
          <div className="flex flex-col gap-2 pt-2 sm:flex-row">
            <Input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(0);
              }}
              placeholder="Search assets..."
              className="h-9 text-xs"
            />
            <select
              aria-label="Filter by asset type"
              value={typeFilter}
              onChange={(e) => {
                setTypeFilter(e.target.value);
                setPage(0);
              }}
              className="rounded-md border border-border bg-background px-3 py-1.5 text-foreground"
            >
              <option value="all">All Types</option>
              <option value="root_domain">Root Domain</option>
              <option value="subdomain">Subdomain</option>
              <option value="ip">IP Address</option>
              <option value="asn">ASN</option>
              <option value="technology">Technology</option>
              <option value="imported_service">Imported Service</option>
            </select>
            <select
              aria-label="Filter by scope and Shadow IT"
              value={scopeFilter}
              onChange={(e) => {
                setScopeFilter(e.target.value as 'all' | 'in' | 'out' | 'shadow');
                setPage(0);
              }}
              className="rounded-md border border-border bg-background px-3 py-1.5 text-foreground"
            >
              <option value="all">All Scope</option>
              <option value="in">In-Scope Only</option>
              <option value="out">Out-of-Scope</option>
              <option value="shadow">Potential Shadow IT</option>
            </select>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="border-b border-border text-muted-foreground">
                <tr>
                  <th className="py-2 pr-3">Asset</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Criticality</th>
                  <th className="py-2 pr-3">Env</th>
                  <th className="py-2 pr-3">Verification</th>
                  <th className="py-2">Scope / Flags</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {slice.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => setSelectedAssetId(a.id)}
                    className="cursor-pointer hover:bg-surface/70"
                  >
                    <td className="py-2 pr-3 font-mono text-foreground">{a.name}</td>
                    <td className="py-2 pr-3">{a.type}</td>
                    <td className="py-2 pr-3">
                      <Badge
                        variant={
                          a.criticality === 'Critical' || a.criticality === 'High'
                            ? 'problem'
                            : 'default'
                        }
                      >
                        {a.criticality}
                      </Badge>
                    </td>
                    <td className="py-2 pr-3">{a.environment}</td>
                    <td className="py-2 pr-3">{a.verification}</td>
                    <td className="py-2 flex flex-wrap gap-1">
                      <Badge variant={a.inScope ? 'clean' : 'warning'}>
                        {a.inScope ? 'In-Scope' : 'Out-of-Scope'}
                      </Badge>
                      {a.isPotentialShadowIt && (
                        <Badge variant="warning">Potential Shadow IT</Badge>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {totalPages > 1 && (
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">
                Page {page + 1} of {totalPages}
              </span>
              <div className="flex gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={page === 0}
                  onClick={() => setPage((p) => p - 1)}
                >
                  Previous
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={page + 1 >= totalPages}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </Button>
              </div>
            </div>
          )}

          {selected && (
            <div className="rounded-lg border border-accent/40 bg-surface p-4 space-y-3">
              <div className="flex items-center justify-between">
                <p className="font-mono font-semibold text-sm text-foreground">{selected.name}</p>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => setSelectedAssetId(null)}
                >
                  Close
                </Button>
              </div>
              {selected.shadowItReason && <p className="text-warning">{selected.shadowItReason}</p>}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <label className="text-muted-foreground block mb-1">Business Criticality</label>
                  <select
                    value={selected.criticality}
                    onChange={(e) =>
                      onUpdateAsset({
                        ...selected,
                        criticality: e.target.value as BusinessCriticality,
                      })
                    }
                    className="w-full rounded border border-border bg-background px-2 py-1.5 text-foreground"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="text-muted-foreground block mb-1">Environment</label>
                  <select
                    value={selected.environment}
                    onChange={(e) =>
                      onUpdateAsset({
                        ...selected,
                        environment: e.target.value as AssetEnvironment,
                      })
                    }
                    className="w-full rounded border border-border bg-background px-2 py-1.5 text-foreground"
                  >
                    <option value="Production">Production</option>
                    <option value="Staging">Staging</option>
                    <option value="Development">Development</option>
                    <option value="Shadow">Shadow</option>
                    <option value="Unknown">Unknown</option>
                  </select>
                </div>
                <div>
                  <label className="text-muted-foreground block mb-1">Asset Owner</label>
                  <Input
                    value={selected.owner}
                    onChange={(e) => onUpdateAsset({ ...selected, owner: e.target.value })}
                    placeholder="e.g. Platform SecOps"
                    className="h-8 text-xs"
                  />
                </div>
                <div>
                  <label className="text-muted-foreground block mb-1">Custom Tags (comma)</label>
                  <Input
                    value={selected.tags.join(', ')}
                    onChange={(e) =>
                      onUpdateAsset({
                        ...selected,
                        tags: e.target.value
                          .split(',')
                          .map((t) => t.trim())
                          .filter(Boolean),
                      })
                    }
                    placeholder="external, edge, pci"
                    className="h-8 text-xs"
                  />
                </div>
              </div>
              <div>
                <label className="text-muted-foreground block mb-1">Business Description</label>
                <Input
                  value={selected.businessDescription}
                  onChange={(e) =>
                    onUpdateAsset({ ...selected, businessDescription: e.target.value })
                  }
                  placeholder="Purpose and data sensitivity..."
                  className="h-8 text-xs"
                />
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Authorized Port & Service Scan Importer (Nmap XML / JSON) */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            Authorized Port &amp; Service Intelligence (Nmap XML / JSON Import)
          </CardTitle>
          <CardDescription className="text-xs">
            Browsers cannot open raw TCP sockets for arbitrary port scanning. Import authorized Nmap
            XML (`-oX`) or JSON results to normalize and correlate open services with discovered
            assets.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={scanLabel}
              onChange={(e) => setScanLabel(e.target.value)}
              placeholder="Scan label"
              className="h-9 max-w-xs text-xs"
            />
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-border bg-surface px-3 py-2 text-xs text-foreground hover:bg-muted">
              <Upload className="h-3.5 w-3.5" />
              Upload Nmap XML / JSON
              <input
                type="file"
                accept=".xml,.json,text/xml,application/json"
                onChange={(e) => void handleFileUpload(e)}
                className="sr-only"
              />
            </label>
          </div>
          <textarea
            value={scanText}
            onChange={(e) => setScanText(e.target.value)}
            rows={4}
            placeholder="Or paste Nmap XML (<nmaprun>...</nmaprun>) or JSON service array..."
            className="w-full rounded-lg border border-border bg-background p-3 font-mono text-xs text-foreground"
          />
          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="button"
              size="sm"
              disabled={!scanText.trim()}
              onClick={() => {
                try {
                  onImportScanText(scanText, scanLabel);
                  setImportFeedback('Authorized scan parsed and stored in IndexedDB.');
                } catch (err) {
                  setImportFeedback(err instanceof Error ? err.message : 'Import failed.');
                }
              }}
            >
              Parse &amp; Correlate Scan
            </Button>
            {importFeedback && <span className="text-accent">{importFeedback}</span>}
          </div>
          {importedServices.length > 0 && (
            <div className="rounded border border-border bg-surface p-3 space-y-1">
              <p className="font-semibold text-foreground">
                Stored Authorized Services ({importedServices.length})
              </p>
              {importedServices.slice(0, 12).map((s) => (
                <p key={s.id} className="font-mono text-muted-foreground">
                  {s.hostIp}:{s.port}/{s.protocol} [{s.state}] — {s.serviceName}{' '}
                  {s.product ? `(${s.product} ${s.version ?? ''})` : ''} • {s.scanLabel}
                </p>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export function AsmAttackPathsPanel({ paths }: { paths: AttackPath[] }) {
  return (
    <div className="space-y-6 text-xs">
      <Card>
        <CardHeader>
          <CardTitle>Attack Path Visualization &amp; Prioritization</CardTitle>
          <CardDescription>
            Potential exposure chains ranked by exposure surface, criticality, finding severity, and
            confidence. Unverified chains are never claimed as proven exploits.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {paths.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No multi-hop exposure paths identified from current evidence.
            </p>
          ) : (
            <>
              <AttackPathsGraph paths={paths} />
              <div className="space-y-3">
                {paths.map((p) => (
                  <div
                    key={p.id}
                    className="rounded-lg border border-border bg-surface p-3.5 space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-foreground text-sm">{p.title}</span>
                      <div className="flex items-center gap-1.5">
                        <Badge variant={severityBadgeVariant(p.severity)}>{p.severity}</Badge>
                        <Badge variant="accent">Priority: {p.priorityScore}/100</Badge>
                        <Badge>Confidence: {p.confidence}</Badge>
                      </div>
                    </div>
                    <p className="font-mono text-accent">
                      {p.steps.map((s) => s.label).join('  →  ')}
                    </p>
                    <p className="text-muted-foreground">{p.evidence}</p>
                    <p className="text-[11px] text-warning">{p.disclaimer}</p>
                  </div>
                ))}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export function AsmFindingsPanel({
  findings,
  onUpdateFinding,
  onExportReport,
}: {
  findings: AsmFinding[];
  onUpdateFinding: (finding: AsmFinding) => void;
  onExportReport: () => void;
}) {
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  const filtered = findings.filter((f) => {
    if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
    if (statusFilter !== 'all' && f.status !== statusFilter) return false;
    return true;
  });

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>Security Findings &amp; Remediation Triage ({filtered.length})</CardTitle>
            <CardDescription>
              Evidence-backed findings persisted in IndexedDB. Triage status, priority, and analyst
              notes are preserved across subsequent discovery runs.
            </CardDescription>
          </div>
          <Button type="button" size="sm" variant="outline" onClick={onExportReport}>
            <Download className="h-3.5 w-3.5" /> Export CSV
          </Button>
        </div>
        <div className="flex flex-wrap gap-2 pt-2 text-xs">
          <select
            aria-label="Filter findings by severity"
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="rounded border border-border bg-background px-2.5 py-1.5 text-foreground"
          >
            <option value="all">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Informational">Informational</option>
          </select>
          <select
            aria-label="Filter findings by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded border border-border bg-background px-2.5 py-1.5 text-foreground"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>
        </div>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        {filtered.length === 0 ? (
          <p className="text-muted-foreground">No findings match the selected filters.</p>
        ) : (
          filtered.map((f) => (
            <div key={f.id} className="rounded-lg border border-border bg-surface p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-sm text-foreground">{f.title}</span>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant={severityBadgeVariant(f.severity)}>{f.severity}</Badge>
                  <Badge>{f.priority}</Badge>
                  <Badge>Confidence: {f.confidence}</Badge>
                </div>
              </div>
              <p className="text-muted-foreground">
                <strong className="text-foreground">Asset:</strong>{' '}
                <span className="font-mono">{f.affectedAsset}</span> •{' '}
                <strong className="text-foreground">Method:</strong> {f.detectionMethod} •{' '}
                <strong className="text-foreground">Provider:</strong> {f.sourceProvider}
              </p>
              <p className="text-muted-foreground">
                <strong className="text-foreground">Evidence:</strong> {f.evidence}
              </p>
              <p className="text-muted-foreground">
                <strong className="text-foreground">Remediation:</strong> {f.remediation}
              </p>
              <div className="flex flex-col gap-2 pt-1 sm:flex-row sm:items-center">
                <select
                  aria-label={`Status for ${f.title}`}
                  value={f.status}
                  onChange={(e) =>
                    onUpdateFinding({ ...f, status: e.target.value as FindingWorkflowStatus })
                  }
                  className="rounded border border-border bg-background px-2.5 py-1 text-foreground"
                >
                  <option value="open">Open</option>
                  <option value="in_progress">In Progress</option>
                  <option value="resolved">Resolved</option>
                  <option value="false_positive">False Positive</option>
                </select>
                <select
                  aria-label={`Priority for ${f.title}`}
                  value={f.priority}
                  onChange={(e) =>
                    onUpdateFinding({ ...f, priority: e.target.value as 'P1' | 'P2' | 'P3' | 'P4' })
                  }
                  className="rounded border border-border bg-background px-2.5 py-1 text-foreground"
                >
                  <option value="P1">P1 (Urgent)</option>
                  <option value="P2">P2 (High)</option>
                  <option value="P3">P3 (Medium)</option>
                  <option value="P4">P4 (Low)</option>
                </select>
                <Input
                  value={f.notes}
                  onChange={(e) => onUpdateFinding({ ...f, notes: e.target.value })}
                  placeholder="Add remediation / triage notes..."
                  className="h-8 flex-1 text-xs"
                />
              </div>
            </div>
          ))
        )}
      </CardContent>
    </Card>
  );
}

export function AsmDiffPanel({
  snapshots,
  selectedBaseId,
  selectedCurrId,
  diff,
  onSelectSnapshots,
}: {
  snapshots: AsmSnapshot[];
  selectedBaseId: string;
  selectedCurrId: string;
  diff: AsmDiffResult | null;
  onSelectSnapshots: (baseId: string, currId: string) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Attack Surface Diff Engine &amp; Timeline</CardTitle>
        <CardDescription>
          Compare any two historical discovery snapshots stored in IndexedDB to detect asset drift,
          new exposures, and posture score changes.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        {snapshots.length < 2 ? (
          <p className="text-muted-foreground">
            {snapshots.length} snapshot stored so far. Run another scan on this target to compare
            historical attack surface sessions.
          </p>
        ) : (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="text-muted-foreground block mb-1">Baseline Snapshot</label>
                <select
                  value={selectedBaseId}
                  onChange={(e) => onSelectSnapshots(e.target.value, selectedCurrId)}
                  className="w-full rounded border border-border bg-background px-3 py-2 text-foreground"
                >
                  {snapshots.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.capturedAt.slice(0, 19).replace('T', ' ')} (Assets:{' '}
                      {s.summaryCounts.totalAssets}, Score: {s.postureScore})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="text-muted-foreground block mb-1">Comparison Snapshot</label>
                <select
                  value={selectedCurrId}
                  onChange={(e) => onSelectSnapshots(selectedBaseId, e.target.value)}
                  className="w-full rounded border border-border bg-background px-3 py-2 text-foreground"
                >
                  {snapshots.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.capturedAt.slice(0, 19).replace('T', ' ')} (Assets:{' '}
                      {s.summaryCounts.totalAssets}, Score: {s.postureScore})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {diff && (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="rounded-lg border border-border bg-surface p-3 space-y-1">
                  <p className="font-semibold text-foreground">Subdomain &amp; IP Changes</p>
                  <p className="text-success">
                    + New Subdomains ({diff.newSubdomains.length}):{' '}
                    {diff.newSubdomains.slice(0, 8).join(', ') || 'None'}
                  </p>
                  <p className="text-warning">
                    - Removed Subdomains ({diff.removedSubdomains.length}):{' '}
                    {diff.removedSubdomains.slice(0, 8).join(', ') || 'None'}
                  </p>
                  <p className="text-success">
                    + New IPs ({diff.newIps.length}): {diff.newIps.join(', ') || 'None'}
                  </p>
                  <p className="text-warning">
                    - Removed IPs ({diff.removedIps.length}): {diff.removedIps.join(', ') || 'None'}
                  </p>
                </div>

                <div className="rounded-lg border border-border bg-surface p-3 space-y-1">
                  <p className="font-semibold text-foreground">
                    DNS, Tech, Endpoints &amp; Posture Delta
                  </p>
                  <p>
                    DNS Records Changed: +{diff.changedDnsRecords.added.length} / -
                    {diff.changedDnsRecords.removed.length}
                  </p>
                  <p>
                    Technologies: +{diff.newTechnologies.length} / -
                    {diff.removedTechnologies.length}
                  </p>
                  <p>
                    Exposed Endpoints: +{diff.newlyExposedEndpoints.length} / -
                    {diff.removedExposedEndpoints.length}
                  </p>
                  <p>
                    Certificates: +{diff.newCertificates.length} new •{' '}
                    {diff.expiredCertificates.length} newly expired
                  </p>
                  <p className="font-semibold text-foreground">
                    Posture Delta:{' '}
                    {diff.postureScoreDelta >= 0
                      ? `+${diff.postureScoreDelta}`
                      : diff.postureScoreDelta}{' '}
                    pts
                  </p>
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

export function AsmMonitoringPanel({
  targetRoot,
  lastScanAt,
  preferences,
  alerts,
  onUpdatePreferences,
  onTriggerScanNow,
}: {
  targetRoot: string;
  lastScanAt: string;
  preferences: AsmPreferences;
  alerts: MonitoringAlert[];
  onUpdatePreferences: (next: AsmPreferences) => void;
  onTriggerScanNow: () => void;
}) {
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>Continuous Active-Tab Monitoring</CardTitle>
            <CardDescription>
              Schedules periodic DNS, certificate, and asset diff checks while this browser session
              remains open. Monitoring pauses automatically when the browser is closed.
            </CardDescription>
          </div>
          <Badge variant={preferences.monitoringEnabled ? 'clean' : 'default'}>
            {preferences.monitoringEnabled ? 'Scheduler Active' : 'Paused'}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="button"
            size="sm"
            variant={preferences.monitoringEnabled ? 'outline' : 'default'}
            onClick={() =>
              onUpdatePreferences({
                ...preferences,
                monitoringEnabled: !preferences.monitoringEnabled,
              })
            }
          >
            {preferences.monitoringEnabled ? (
              <>
                <Pause className="h-3.5 w-3.5" /> Pause Monitoring
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5" /> Start Active-Tab Monitoring
              </>
            )}
          </Button>
          <select
            aria-label="Monitoring interval"
            value={preferences.monitoringIntervalMinutes}
            onChange={(e) =>
              onUpdatePreferences({
                ...preferences,
                monitoringIntervalMinutes: Number.parseInt(e.target.value, 10) || 15,
              })
            }
            className="rounded border border-border bg-background px-3 py-1.5 text-foreground"
          >
            <option value={5}>Every 5 minutes</option>
            <option value={15}>Every 15 minutes</option>
            <option value={30}>Every 30 minutes</option>
            <option value={60}>Every 60 minutes</option>
          </select>
          <Button type="button" size="sm" variant="outline" onClick={onTriggerScanNow}>
            <Bell className="h-3.5 w-3.5" /> Run Check Now
          </Button>
        </div>
        <p className="text-muted-foreground">
          Target: <span className="font-mono text-foreground">{targetRoot}</span> • Last Scan
          Timestamp: <span className="font-mono text-foreground">{lastScanAt}</span>
        </p>
        <div className="space-y-2">
          <p className="font-semibold text-foreground">Monitoring Alert Feed ({alerts.length})</p>
          {alerts.length === 0 ? (
            <p className="text-muted-foreground">No drift or expiration alerts triggered yet.</p>
          ) : (
            alerts.slice(0, 15).map((al) => (
              <div
                key={al.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-surface p-2.5"
              >
                <span className="text-foreground">{al.message}</span>
                <div className="flex items-center gap-2">
                  <Badge variant={severityBadgeVariant(al.severity)}>{al.severity}</Badge>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {al.timestamp.slice(0, 19)}
                  </span>
                </div>
              </div>
            ))
          )}
        </div>
      </CardContent>
    </Card>
  );
}

export function AsmReportsPanel({ reportInput }: { reportInput: AsmExecutiveReportInput }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>ASM Executive &amp; Technical Reporting Engine</CardTitle>
        <CardDescription>
          Generates multi-format reports containing all 10 required sections from real discovered
          IndexedDB data: Executive Summary, Scope, Assets, Subdomains, Infrastructure,
          Technologies, Exposure, Risk Assessment, Diff Changes, and Remediation.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap gap-3">
        <Button type="button" onClick={() => downloadAsmHtmlReport(reportInput)}>
          <FileCode className="h-4 w-4" /> Export HTML Report
        </Button>
        <Button type="button" variant="outline" onClick={() => printAsmPdfReport(reportInput)}>
          <Printer className="h-4 w-4" /> Print / Save as PDF
        </Button>
        <Button type="button" variant="outline" onClick={() => downloadAsmJsonReport(reportInput)}>
          <FileText className="h-4 w-4" /> Export JSON (SHA3-512)
        </Button>
        <Button type="button" variant="outline" onClick={() => downloadAsmCsvReport(reportInput)}>
          <FileSpreadsheet className="h-4 w-4" /> Export CSV Inventory &amp; Findings
        </Button>
      </CardContent>
    </Card>
  );
}

export function AsmSettingsPanel({
  scope,
  preferences,
  analysis,
  onSaveScope,
  onToggleTheme,
  onExportBackup,
  onImportBackup,
  onDeleteTargetHistory,
  onClearAllDb,
}: {
  scope: ScopeRuleConfig;
  preferences: AsmPreferences;
  analysis: DomainScopeAnalysis;
  onSaveScope: (next: ScopeRuleConfig) => void;
  onToggleTheme: (theme: 'dark' | 'light') => void;
  onExportBackup: () => void;
  onImportBackup: (rawJson: string) => Promise<void>;
  onDeleteTargetHistory: () => void;
  onClearAllDb: () => void;
}) {
  const [authDomainInput, setAuthDomainInput] = useState(scope.authorizedDomains.join(', '));
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [backupMsg, setBackupMsg] = useState<string | null>(null);

  const handleDnsVerify = async () => {
    const res = await verifyDomainOwnershipViaDnsTxt(scope.targetRoot, scope.ownershipToken);
    setVerifyMsg(`${res.status}: ${res.evidence}`);
    if (res.verified) {
      onSaveScope({
        ...scope,
        ownershipVerified: true,
        ownershipMethod: 'dns-txt',
        lastVerifiedAt: new Date().toISOString(),
      });
    }
  };

  const handleHttpVerify = async () => {
    const res = await verifyDomainOwnershipViaHttpFile(scope.targetRoot, scope.ownershipToken);
    setVerifyMsg(`${res.status}: ${res.evidence}`);
    if (res.verified) {
      onSaveScope({
        ...scope,
        ownershipVerified: true,
        ownershipMethod: 'http-well-known',
        lastVerifiedAt: new Date().toISOString(),
      });
    }
  };

  const handleBackupUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    await onImportBackup(text);
    setBackupMsg(`Restored backup from ${file.name}.`);
  };

  return (
    <div className="space-y-6 text-xs">
      {/* Theme & Preferences */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Appearance &amp; Theme</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-3">
          <Button
            type="button"
            size="sm"
            variant={preferences.theme === 'dark' ? 'default' : 'outline'}
            onClick={() => onToggleTheme('dark')}
          >
            <Moon className="h-3.5 w-3.5" /> Dark Theme (Default)
          </Button>
          <Button
            type="button"
            size="sm"
            variant={preferences.theme === 'light' ? 'default' : 'outline'}
            onClick={() => onToggleTheme('light')}
          >
            <Sun className="h-3.5 w-3.5" /> Light Theme
          </Button>
        </CardContent>
      </Card>

      {/* Scope Boundary Protection & Asset Ownership Verification */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="text-base">
              Scope Boundary Protection &amp; Ownership Verification
            </CardTitle>
            <Badge variant={scope.ownershipVerified ? 'clean' : 'warning'}>
              {scope.ownershipVerified ? 'Ownership Verified' : 'Passive Only (Unverified)'}
            </Badge>
          </div>
          <CardDescription className="text-xs">
            Restricts authorized scope expansion and verifies domain ownership via DNS TXT or HTTP
            well-known proof.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-col gap-2 sm:flex-row">
            <Input
              value={authDomainInput}
              onChange={(e) => setAuthDomainInput(e.target.value)}
              placeholder="Authorized domains (comma-separated)"
              className="h-9 flex-1 text-xs font-mono"
            />
            <Button
              type="button"
              size="sm"
              onClick={() =>
                onSaveScope({
                  ...scope,
                  authorizedDomains: authDomainInput
                    .split(',')
                    .map((x) => x.trim().toLowerCase())
                    .filter(Boolean),
                })
              }
            >
              Save Scope Rules
            </Button>
          </div>
          <label className="flex items-center gap-2 text-foreground">
            <input
              type="checkbox"
              checked={scope.strictScopeOnly}
              onChange={(e) => onSaveScope({ ...scope, strictScopeOnly: e.target.checked })}
            />
            Strict Scope Boundary Enforcement (flag out-of-scope discoveries separately)
          </label>
          <div className="rounded border border-border bg-surface p-3 space-y-2">
            <p className="font-semibold text-foreground">Ownership Challenge Token:</p>
            <p className="font-mono text-accent break-all">{scope.ownershipToken}</p>
            <p className="text-muted-foreground">
              Add a DNS TXT record on <span className="font-mono">{scope.targetRoot}</span> or
              publish at <span className="font-mono">/.well-known/domainscope.txt</span>.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void handleDnsVerify()}
              >
                <ShieldCheck className="h-3.5 w-3.5" /> Verify via DNS TXT
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void handleHttpVerify()}
              >
                <CheckCircle2 className="h-3.5 w-3.5" /> Verify via HTTP File
              </Button>
            </div>
            {verifyMsg && <p className="text-accent">{verifyMsg}</p>}
          </div>
        </CardContent>
      </Card>

      {/* Centralized API Provider Manager */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Centralized API Provider Manager</CardTitle>
          <CardDescription className="text-xs">
            Keyless public CORS providers, active fallbacks, rate-limit policies, and disclosed
            server/API limitations.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {DISCLOSED_PUBLIC_PROVIDERS.map((p) => (
              <div key={p.id} className="rounded border border-border bg-surface p-2.5 space-y-0.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-foreground">{p.name}</span>
                  <Badge variant="clean">Keyless CORS</Badge>
                </div>
                <p className="text-muted-foreground">
                  {p.category} — {p.rateLimitNote}
                </p>
              </div>
            ))}
          </div>
          <div className="rounded border border-border bg-background p-3 space-y-1">
            <p className="font-semibold text-foreground flex items-center gap-1.5">
              <AlertTriangle className="h-3.5 w-3.5 text-warning" /> Unavailable Providers
              (Serverless Constraint)
            </p>
            {UNAVAILABLE_PROVIDER_DISCLOSURES.map((u) => (
              <p key={u.provider} className="text-muted-foreground">
                • <strong>{u.provider}:</strong> {u.message}
              </p>
            ))}
            <p className="text-[11px] text-muted-foreground pt-1">
              Last session run queried {analysis.sourcesUsed.length} primary telemetry source(s).
            </p>
          </div>
        </CardContent>
      </Card>

      {/* IndexedDB Backup, Restore & Deletion */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Database className="h-4 w-4 text-accent" />
            <CardTitle className="text-base">Local IndexedDB Data Management</CardTitle>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" variant="outline" onClick={onExportBackup}>
              <Download className="h-3.5 w-3.5" /> Export Full Database Backup
            </Button>
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-border bg-surface px-3 py-1.5 text-xs text-foreground hover:bg-muted">
              <Upload className="h-3.5 w-3.5" />
              Import Backup JSON
              <input
                type="file"
                accept=".json,application/json"
                onChange={(e) => void handleBackupUpload(e)}
                className="sr-only"
              />
            </label>
            <Button type="button" size="sm" variant="outline" onClick={onDeleteTargetHistory}>
              <Trash2 className="h-3.5 w-3.5 text-warning" /> Delete Target History
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={onClearAllDb}>
              <Trash2 className="h-3.5 w-3.5 text-critical" /> Clear Entire IndexedDB
            </Button>
          </div>
          {backupMsg && <p className="text-success">{backupMsg}</p>}
        </CardContent>
      </Card>
    </div>
  );
}
