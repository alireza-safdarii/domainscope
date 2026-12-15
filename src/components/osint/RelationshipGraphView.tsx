import cytoscape, {
  type Core,
  type EdgeSingular,
  type EventObject,
  type NodeSingular,
} from 'cytoscape';
import { Download, Maximize2, Search, ZoomIn, ZoomOut } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import type { GraphEdgeData, GraphNodeData } from '@/types/intelligence';

interface RelationshipGraphViewProps {
  targetName: string;
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
}

const NODE_COLORS: Record<GraphNodeData['type'], string> = {
  domain: '#3B82F6',
  subdomain: '#60A5FA',
  dns_record: '#818CF8',
  ip: '#22C55E',
  asn: '#14B8A6',
  provider: '#A855F7',
  certificate: '#F59E0B',
  email: '#06B6D4',
  technology: '#EC4899',
  threat: '#EF4444',
};

const NODE_LABELS: Record<GraphNodeData['type'], string> = {
  domain: 'Domain',
  subdomain: 'Subdomain',
  dns_record: 'DNS Record',
  ip: 'IP Address',
  asn: 'ASN',
  provider: 'Provider',
  certificate: 'Certificate',
  email: 'Email MX',
  technology: 'Technology',
  threat: 'Threat',
};

type SelectedItem =
  { kind: 'node'; data: GraphNodeData } | { kind: 'edge'; data: GraphEdgeData } | null;

export function RelationshipGraphView({ targetName, nodes, edges }: RelationshipGraphViewProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [enabledTypes, setEnabledTypes] = useState<Set<GraphNodeData['type']>>(
    () => new Set(Object.keys(NODE_LABELS) as GraphNodeData['type'][]),
  );
  const [selected, setSelected] = useState<SelectedItem>(null);
  const [layoutName, setLayoutName] = useState<'cose' | 'concentric' | 'breadthfirst'>('cose');
  const [showEdgeLabels, setShowEdgeLabels] = useState(false);

  const filteredNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return nodes.filter((n) => {
      if (!enabledTypes.has(n.type)) return false;
      if (!q) return true;
      return (
        n.label.toLowerCase().includes(q) || n.type.toLowerCase().includes(q) || n.id.includes(q)
      );
    });
  }, [nodes, enabledTypes, searchQuery]);

  const filteredNodeIds = useMemo(() => new Set(filteredNodes.map((n) => n.id)), [filteredNodes]);

  const filteredEdges = useMemo(
    () => edges.filter((e) => filteredNodeIds.has(e.source) && filteredNodeIds.has(e.target)),
    [edges, filteredNodeIds],
  );

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const cy = cytoscape({
      container,
      elements: [
        ...filteredNodes.map((n) => ({
          data: {
            id: n.id,
            label: n.label,
            nodeType: n.type,
            color: NODE_COLORS[n.type],
            meta: n,
          },
        })),
        ...filteredEdges.map((e) => ({
          data: {
            id: e.id,
            source: e.source,
            target: e.target,
            label: e.relationship,
            meta: e,
          },
        })),
      ],
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            label: 'data(label)',
            color: '#F8FAFC',
            'font-size': '11px',
            'font-weight': 'normal',
            'text-valign': 'bottom',
            'text-margin-y': 8,
            'text-wrap': 'ellipsis',
            'text-max-width': '150px',
            'text-background-color': '#0B0F19',
            'text-background-opacity': 0.9,
            'text-background-padding': '3px',
            'text-background-shape': 'roundrectangle',
            width: 26,
            height: 26,
            'border-width': 2,
            'border-color': '#0B0F19',
          },
        },
        {
          selector: 'node[nodeType = "domain"]',
          style: {
            width: 40,
            height: 40,
            'font-size': '13px',
            'font-weight': 'bold',
            'border-color': '#F8FAFC',
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': '#263247',
            'target-arrow-color': '#475569',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: showEdgeLabels ? 'data(label)' : '',
            'font-size': '9px',
            color: '#94A3B8',
            'text-background-color': '#0B0F19',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
            'text-rotation': 'autorotate',
          },
        },
        {
          selector: 'edge:selected',
          style: {
            label: 'data(label)',
            width: 2.5,
            'line-color': '#3B82F6',
            'target-arrow-color': '#3B82F6',
            color: '#F8FAFC',
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-color': '#F8FAFC',
            'border-width': 3,
          },
        },
      ],
      layout:
        layoutName === 'cose'
          ? {
              name: 'cose',
              animate: false,
              fit: true,
              padding: 50,
              nodeRepulsion: () => 26000,
              idealEdgeLength: () => 185,
              edgeElasticity: () => 80,
              nodeOverlap: 65,
              gravity: 0.16,
              numIter: 1200,
            }
          : layoutName === 'concentric'
            ? {
                name: 'concentric',
                animate: false,
                fit: true,
                padding: 50,
                minNodeSpacing: 75,
                avoidOverlap: true,
                concentric: (node) => (node.data('nodeType') === 'domain' ? 10 : 1),
                levelWidth: () => 2,
              }
            : {
                name: 'breadthfirst',
                animate: false,
                fit: true,
                padding: 50,
                spacingFactor: 1.85,
                avoidOverlap: true,
              },
      wheelSensitivity: 0.2,
    });

    cy.on('tap', 'node', (evt: EventObject) => {
      const node = evt.target as NodeSingular;
      const meta = node.data('meta') as GraphNodeData | undefined;
      if (meta) setSelected({ kind: 'node', data: meta });
    });

    cy.on('tap', 'edge', (evt: EventObject) => {
      const edge = evt.target as EdgeSingular;
      const meta = edge.data('meta') as GraphEdgeData | undefined;
      if (meta) setSelected({ kind: 'edge', data: meta });
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [filteredNodes, filteredEdges, layoutName, showEdgeLabels]);

  const toggleType = (type: GraphNodeData['type']) => {
    setEnabledTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) {
        next.delete(type);
      } else {
        next.add(type);
      }
      return next;
    });
  };

  const handleExportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const dataUrl = cy.png({ bg: '#0B0F19', full: true, scale: 2 });
    const a = document.createElement('a');
    a.href = dataUrl;
    a.download = `domainscope-graph-${targetName.replace(/[^a-z0-9.-]/gi, '_')}.png`;
    a.click();
  };

  const handleExportGraphJson = () => {
    const payload = JSON.stringify(
      { target: targetName, nodes: filteredNodes, edges: filteredEdges },
      null,
      2,
    );
    const blob = new Blob([payload], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domainscope-graph-${targetName.replace(/[^a-z0-9.-]/gi, '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <CardTitle>Infrastructure &amp; Threat Relationship Graph</CardTitle>
              <CardDescription>
                Interactive Cytoscape.js graph ({filteredNodes.length} nodes, {filteredEdges.length}{' '}
                verified edges). Every relationship is backed by collected evidence.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => {
                  const cy = cyRef.current;
                  if (cy) cy.zoom(cy.zoom() * 1.25);
                }}
                aria-label="Zoom in graph"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => {
                  const cy = cyRef.current;
                  if (cy) cy.zoom(cy.zoom() * 0.8);
                }}
                aria-label="Zoom out graph"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => cyRef.current?.fit(undefined, 30)}
                aria-label="Fit graph to view"
              >
                <Maximize2 className="h-3.5 w-3.5" />
                Fit
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() =>
                  setLayoutName((l) =>
                    l === 'cose' ? 'concentric' : l === 'concentric' ? 'breadthfirst' : 'cose',
                  )
                }
              >
                Layout:{' '}
                {layoutName === 'cose'
                  ? 'Spacious Force'
                  : layoutName === 'concentric'
                    ? 'Concentric'
                    : 'Hierarchy'}
              </Button>
              <Button
                type="button"
                size="sm"
                variant={showEdgeLabels ? 'secondary' : 'outline'}
                onClick={() => setShowEdgeLabels((v) => !v)}
              >
                Edge Labels: {showEdgeLabels ? 'On' : 'Off'}
              </Button>
              <Button type="button" size="sm" variant="secondary" onClick={handleExportPng}>
                <Download className="h-3.5 w-3.5" />
                PNG
              </Button>
              <Button type="button" size="sm" variant="secondary" onClick={handleExportGraphJson}>
                <Download className="h-3.5 w-3.5" />
                Graph JSON
              </Button>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <div className="relative w-full md:w-72">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter nodes by label or type..."
                aria-label="Filter graph nodes"
                className="h-9 pl-8 text-xs"
              />
            </div>

            <div className="flex flex-wrap gap-1.5">
              {(Object.keys(NODE_LABELS) as GraphNodeData['type'][]).map((type) => {
                const active = enabledTypes.has(type);
                return (
                  <button
                    key={type}
                    type="button"
                    onClick={() => toggleType(type)}
                    className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium transition-colors ${
                      active
                        ? 'border-border bg-surface text-foreground'
                        : 'border-border/50 bg-background text-muted-foreground opacity-50'
                    }`}
                  >
                    <span
                      className="h-2 w-2 rounded-full"
                      style={{ backgroundColor: NODE_COLORS[type] }}
                    />
                    {NODE_LABELS[type]}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
            <div className="lg:col-span-3">
              {filteredNodes.length === 0 ? (
                <div className="flex h-[620px] items-center justify-center rounded-lg border border-border bg-background text-sm text-muted-foreground">
                  No graph entities match the current filter.
                </div>
              ) : (
                <div
                  ref={containerRef}
                  aria-label="Entity relationship graph canvas"
                  className="h-[620px] w-full rounded-lg border border-border bg-background"
                />
              )}
            </div>

            <div className="rounded-lg border border-border bg-surface p-4 space-y-3">
              <h3 className="text-sm font-semibold text-foreground">Entity &amp; Edge Inspector</h3>
              {!selected ? (
                <p className="text-xs text-muted-foreground leading-relaxed">
                  Click any node or edge in the graph to inspect supporting evidence, confidence
                  level, and source attribution.
                </p>
              ) : selected.kind === 'node' ? (
                <div className="space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <Badge variant="accent">{NODE_LABELS[selected.data.type]}</Badge>
                    <Badge variant="default">Confidence: {selected.data.confidence}</Badge>
                  </div>
                  <p className="font-mono text-sm text-foreground break-all">
                    {selected.data.label}
                  </p>
                  <p className="text-muted-foreground">Source: {selected.data.source}</p>
                  <div className="space-y-1 border-t border-border pt-2">
                    <p className="font-semibold text-foreground">Evidence</p>
                    <ul className="space-y-1 text-muted-foreground">
                      {selected.data.evidence.map((ev) => (
                        <li key={ev} className="break-words">
                          • {ev}
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              ) : (
                <div className="space-y-2.5 text-xs">
                  <Badge variant="accent">{selected.data.relationship}</Badge>
                  <p className="text-muted-foreground break-all">
                    {selected.data.source} → {selected.data.target}
                  </p>
                  <p className="text-foreground">{selected.data.evidence}</p>
                  <p className="text-muted-foreground">
                    Confidence: {selected.data.confidence} • Source: {selected.data.providerSource}
                  </p>
                </div>
              )}
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
