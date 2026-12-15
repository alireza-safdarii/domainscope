import cytoscape from 'cytoscape';
import { Download, Search } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import type { AsmAsset, AsmFinding, AsmSnapshot, AttackPath, RiskSeverity } from '@/types/asm';
import type { GraphEdgeData, GraphNodeData } from '@/types/intelligence';

export function RiskDistributionChart({ findings }: { findings: AsmFinding[] }) {
  const severities: RiskSeverity[] = ['Critical', 'High', 'Medium', 'Low', 'Informational'];
  const active = findings.filter((f) => f.status !== 'resolved' && f.status !== 'false_positive');
  const counts = severities.map((sev) => ({
    sev,
    count: active.filter((f) => f.severity === sev).length,
  }));
  const maxVal = Math.max(1, ...counts.map((c) => c.count));
  const colorMap: Record<RiskSeverity, string> = {
    Critical: '#EF4444',
    High: '#F97316',
    Medium: '#F59E0B',
    Low: '#3B82F6',
    Informational: '#64748B',
  };

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">Risk Distribution (Active Findings)</CardTitle>
        <CardDescription className="text-xs">
          Calculated directly from stored IndexedDB findings ({active.length} active)
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2 text-xs">
        {counts.map((item) => (
          <div key={item.sev} className="space-y-1">
            <div className="flex justify-between">
              <span className="text-foreground font-medium">{item.sev}</span>
              <span className="font-mono text-muted-foreground">{item.count}</span>
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-surface">
              <div
                className="h-full rounded-full transition-all"
                style={{
                  width: `${Math.round((item.count / maxVal) * 100)}%`,
                  backgroundColor: colorMap[item.sev],
                  minWidth: item.count > 0 ? '8px' : '0px',
                }}
              />
            </div>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

export function AssetGrowthChart({ snapshots }: { snapshots: AsmSnapshot[] }) {
  const ordered = [...snapshots]
    .sort((a, b) => Date.parse(a.capturedAt) - Date.parse(b.capturedAt))
    .slice(-10);

  if (ordered.length === 0) {
    return (
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Asset Growth &amp; Posture Timeline</CardTitle>
          <CardDescription className="text-xs">No snapshots captured yet.</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  const maxAssets = Math.max(1, ...ordered.map((s) => s.summaryCounts.totalAssets));

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">Asset Growth &amp; Posture Timeline</CardTitle>
        <CardDescription className="text-xs">
          Last {ordered.length} IndexedDB discovery snapshot(s)
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="flex items-end gap-2 h-32 pt-4">
          {ordered.map((snap) => {
            const pct = Math.max(
              12,
              Math.round((snap.summaryCounts.totalAssets / maxAssets) * 100),
            );
            return (
              <div key={snap.id} className="flex flex-1 flex-col items-center gap-1 min-w-0">
                <span className="text-[10px] font-mono text-muted-foreground">
                  {snap.summaryCounts.totalAssets}
                </span>
                <div
                  title={`${snap.capturedAt.slice(0, 16)} • Assets: ${snap.summaryCounts.totalAssets} • Posture: ${snap.postureScore}`}
                  className="w-full max-w-[36px] rounded-t bg-accent/80 hover:bg-accent transition-colors"
                  style={{ height: `${pct}%` }}
                />
                <span className="text-[10px] font-mono text-muted-foreground truncate w-full text-center">
                  {snap.capturedAt.slice(5, 10)}
                </span>
              </div>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}

export function RiskAwareSurfaceMap({
  targetName,
  nodes,
  edges,
  assets,
  findings,
}: {
  targetName: string;
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  assets: AsmAsset[];
  findings: AsmFinding[];
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [selectedNode, setSelectedNode] = useState<GraphNodeData | null>(null);

  const riskColorMap = useMemo(() => {
    const map = new Map<string, string>();
    const rankColor = (sev: RiskSeverity) =>
      sev === 'Critical'
        ? '#EF4444'
        : sev === 'High'
          ? '#F97316'
          : sev === 'Medium'
            ? '#F59E0B'
            : '#3B82F6';
    for (const f of findings) {
      if (f.status === 'resolved' || f.status === 'false_positive') continue;
      if (!map.has(f.affectedAsset)) {
        map.set(f.affectedAsset, rankColor(f.severity));
      }
    }
    for (const a of assets) {
      if (!map.has(a.name) && a.isPotentialShadowIt) {
        map.set(a.name, '#F59E0B');
      }
    }
    return map;
  }, [assets, findings]);

  const filteredNodes = useMemo(
    () =>
      nodes.filter((n) => {
        if (typeFilter !== 'all' && n.type !== typeFilter) return false;
        if (searchTerm.trim() && !n.label.toLowerCase().includes(searchTerm.toLowerCase())) {
          return false;
        }
        return true;
      }),
    [nodes, typeFilter, searchTerm],
  );

  const filteredEdges = useMemo(() => {
    const ids = new Set(filteredNodes.map((n) => n.id));
    return edges.filter((e) => ids.has(e.source) && ids.has(e.target));
  }, [edges, filteredNodes]);

  useEffect(() => {
    if (!containerRef.current) return;
    const cy = cytoscape({
      container: containerRef.current,
      elements: [
        ...filteredNodes.map((n) => ({
          data: {
            ...n,
            riskColor: riskColorMap.get(n.label) ?? (n.type === 'domain' ? '#3B82F6' : '#22C55E'),
          },
        })),
        ...filteredEdges.map((e) => ({ data: e })),
      ],
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            'background-color': 'data(riskColor)',
            color: '#F8FAFC',
            'font-size': '10px',
            'text-valign': 'bottom',
            'text-margin-y': 5,
            width: 26,
            height: 26,
            'border-width': 2,
            'border-color': '#1E293B',
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': '#334155',
            'target-arrow-color': '#475569',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
          },
        },
      ],
      layout: {
        name: 'cose',
        animate: false,
        nodeRepulsion: () => 26000,
        idealEdgeLength: () => 130,
        padding: 40,
      },
    });
    cy.on('tap', 'node', (evt) => {
      const target = evt.target as cytoscape.NodeSingular;
      setSelectedNode(target.data() as GraphNodeData);
    });
    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [filteredNodes, filteredEdges, riskColorMap]);

  const exportPng = () => {
    if (!cyRef.current) return;
    const a = document.createElement('a');
    a.href = cyRef.current.png({ bg: '#0B0F19', full: true });
    a.download = `domainscope-asm-map-${targetName}.png`;
    a.click();
  };

  const exportJson = () => {
    const blob = new Blob(
      [JSON.stringify({ target: targetName, nodes: filteredNodes, edges: filteredEdges }, null, 2)],
      { type: 'application/json' },
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domainscope-asm-map-${targetName}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle>Risk-Colored Attack Surface Map</CardTitle>
            <CardDescription>
              Visualizing {filteredNodes.length} discovered assets &amp; {filteredEdges.length}{' '}
              verified relationships. Red = Critical, Orange = High, Amber = Medium/Shadow IT,
              Green/Blue = Low/Clean.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" variant="outline" onClick={exportPng}>
              <Download className="h-3.5 w-3.5" /> PNG
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={exportJson}>
              <Download className="h-3.5 w-3.5" /> JSON
            </Button>
          </div>
        </div>
        <div className="flex flex-col gap-2 pt-2 sm:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search and highlight asset..."
              className="h-9 pl-8 text-xs"
            />
          </div>
          <select
            aria-label="Filter graph node types"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="rounded-md border border-border bg-background px-3 py-1.5 text-xs text-foreground"
          >
            <option value="all">All Asset Types</option>
            <option value="domain">Domains</option>
            <option value="subdomain">Subdomains</option>
            <option value="ip">IP Addresses</option>
            <option value="asn">ASNs</option>
            <option value="certificate">Certificates</option>
            <option value="technology">Technologies</option>
            <option value="threat">Threats / Findings</option>
          </select>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <div
          ref={containerRef}
          className="h-[480px] w-full rounded-lg border border-border bg-[#0B0F19]"
        />
        {selectedNode && (
          <div className="rounded-lg border border-border bg-surface p-3 text-xs space-y-1">
            <div className="flex items-center justify-between">
              <span className="font-mono font-semibold text-foreground">{selectedNode.label}</span>
              <Badge>{selectedNode.type}</Badge>
            </div>
            <p className="text-muted-foreground">
              Source: {selectedNode.source} • Confidence: {selectedNode.confidence}
            </p>
            {selectedNode.evidence.map((ev) => (
              <p key={ev} className="text-muted-foreground">
                • {ev}
              </p>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function AttackPathsGraph({ paths }: { paths: AttackPath[] }) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!containerRef.current || paths.length === 0) return;
    const nodes = new Map<string, { id: string; label: string; color: string }>();
    const edges = new Map<string, { id: string; source: string; target: string }>();

    const colorFor = (type: string) =>
      type === 'threat' || type === 'endpoint'
        ? '#EF4444'
        : type === 'ip'
          ? '#F97316'
          : type === 'domain'
            ? '#3B82F6'
            : '#F59E0B';

    for (const p of paths.slice(0, 8)) {
      p.steps.forEach((step, idx) => {
        if (!nodes.has(step.nodeId)) {
          nodes.set(step.nodeId, {
            id: step.nodeId,
            label: step.label,
            color: colorFor(step.type),
          });
        }
        const prev = p.steps[idx - 1];
        if (prev) {
          const eid = `${prev.nodeId}->${step.nodeId}`;
          if (!edges.has(eid)) {
            edges.set(eid, { id: eid, source: prev.nodeId, target: step.nodeId });
          }
        }
      });
    }

    const cy = cytoscape({
      container: containerRef.current,
      elements: [
        ...Array.from(nodes.values()).map((n) => ({ data: n })),
        ...Array.from(edges.values()).map((e) => ({ data: e })),
      ],
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            'background-color': 'data(color)',
            color: '#F8FAFC',
            'font-size': '10px',
            'text-valign': 'bottom',
            'text-margin-y': 5,
            width: 24,
            height: 24,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 2,
            'line-color': '#F59E0B',
            'target-arrow-color': '#F59E0B',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
          },
        },
      ],
      layout: { name: 'breadthfirst', directed: true, spacingFactor: 1.4, padding: 30 },
    });

    return () => cy.destroy();
  }, [paths]);

  if (paths.length === 0) return null;

  return (
    <div
      ref={containerRef}
      className="h-[340px] w-full rounded-lg border border-border bg-[#0B0F19]"
    />
  );
}
