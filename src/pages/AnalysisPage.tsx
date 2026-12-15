import {
  Activity,
  AlertCircle,
  ArrowLeft,
  CopyCheck,
  Database,
  Download,
  FileText,
  Globe,
  History,
  Info,
  KeyRound,
  Layers,
  Lock,
  Mail,
  Network,
  Printer,
  RefreshCw,
  Server,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { Footer } from '@/components/common/Footer';
import { Header } from '@/components/common/Header';
import { TargetSearchForm } from '@/components/common/TargetSearchForm';
import { DomainHealthView } from '@/components/health/DomainHealthView';
import {
  CertificatesSection,
  DnsSection,
  EmailSection,
  ExposureSection,
  ExternalRelationshipsSection,
  HistoricalSection,
  IpAndAsnSection,
  PqcReadinessSection,
  RegistrationSection,
  SubdomainsSection,
  TechnologiesSection,
  ThreatIntelSection,
  TyposquattingSection,
} from '@/components/osint/OsintModulesView';
import { OverviewCards } from '@/components/osint/OverviewCards';
import { RelationshipGraphView } from '@/components/osint/RelationshipGraphView';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useDomainAnalysis } from '@/hooks/useDomainAnalysis';
import { exportAnalysisAsJson, exportAnalysisAsMarkdown } from '@/utils/export-report';
import { recordScanHistory } from '@/utils/storage';
import { validateTarget } from '@/utils/validation';

type SectionId =
  | 'overview'
  | 'health'
  | 'registration'
  | 'dns'
  | 'subdomains'
  | 'typosquats'
  | 'ip'
  | 'asn'
  | 'certificates'
  | 'email'
  | 'technologies'
  | 'relationships'
  | 'threats'
  | 'exposure'
  | 'historical'
  | 'pqc'
  | 'graph';

const NAV_SECTIONS: Array<{
  id: SectionId;
  label: string;
  icon: typeof Activity;
  group: 'summary' | 'osint';
}> = [
  { id: 'overview', label: 'Overview', icon: Activity, group: 'summary' },
  { id: 'health', label: 'Domain Health', icon: ShieldCheck, group: 'summary' },
  { id: 'registration', label: 'Domain Registration', icon: FileText, group: 'osint' },
  { id: 'dns', label: 'DNS Intelligence', icon: Globe, group: 'osint' },
  { id: 'subdomains', label: 'Subdomains', icon: Layers, group: 'osint' },
  { id: 'typosquats', label: 'Lookalike Domains', icon: CopyCheck, group: 'osint' },
  { id: 'ip', label: 'IP Intelligence', icon: Server, group: 'osint' },
  { id: 'asn', label: 'ASN Intelligence', icon: Network, group: 'osint' },
  { id: 'certificates', label: 'Certificates', icon: Lock, group: 'osint' },
  { id: 'email', label: 'Email Infrastructure', icon: Mail, group: 'osint' },
  { id: 'technologies', label: 'Technologies', icon: Database, group: 'osint' },
  { id: 'relationships', label: 'External Relationships', icon: Share2, group: 'osint' },
  { id: 'threats', label: 'Threat Intelligence', icon: ShieldAlert, group: 'osint' },
  { id: 'exposure', label: 'Exposure Intelligence', icon: Shield, group: 'osint' },
  { id: 'historical', label: 'Historical Intelligence', icon: History, group: 'osint' },
  { id: 'pqc', label: 'PQC Readiness', icon: KeyRound, group: 'osint' },
  { id: 'graph', label: 'Relationship Graph', icon: Network, group: 'osint' },
];

export function AnalysisPage() {
  const { target: rawTargetParam = '' } = useParams<{ target: string }>();
  const [searchParams] = useSearchParams();
  const requestedMode = searchParams.get('mode') === 'osint' ? 'osint' : 'health';

  const decodedTarget = useMemo(() => {
    try {
      return decodeURIComponent(rawTargetParam);
    } catch {
      return rawTargetParam;
    }
  }, [rawTargetParam]);

  const validation = useMemo(() => validateTarget(decodedTarget), [decodedTarget]);
  const validTarget = validation.ok && validation.target ? validation.target : null;

  const [experienceMode, setExperienceMode] = useState<'health' | 'osint'>(requestedMode);
  const [activeSection, setActiveSection] = useState<SectionId>(
    requestedMode === 'osint' ? 'overview' : 'health',
  );
  const [showSourcesPanel, setShowSourcesPanel] = useState(false);

  useEffect(() => {
    setExperienceMode(requestedMode);
    setActiveSection(requestedMode === 'osint' ? 'overview' : 'health');
  }, [requestedMode, rawTargetParam]);

  const { data, isLoading, isFetching, isError, error, refetch } = useDomainAnalysis(validTarget);

  useEffect(() => {
    if (validTarget && data) {
      recordScanHistory({
        target: validTarget.normalized,
        kind: validTarget.kind,
        analyzedAt: data.analysis.analyzedAt,
      });
    }
  }, [validTarget, data]);

  const handleModeSwitch = (mode: 'health' | 'osint') => {
    setExperienceMode(mode);
    if (mode === 'health') {
      setActiveSection('health');
    } else if (activeSection === 'health') {
      setActiveSection('overview');
    }
  };

  if (!validTarget) {
    return (
      <div className="min-h-screen flex flex-col bg-background text-foreground">
        <Header />
        <main className="flex-1 mx-auto w-full max-w-3xl px-4 py-16">
          <Card className="border-critical/40">
            <CardHeader>
              <div className="flex items-center gap-2 text-critical">
                <AlertCircle className="h-5 w-5" aria-hidden="true" />
                <CardTitle>Invalid or Disallowed Target</CardTitle>
              </div>
              <CardDescription>
                {validation.error ?? 'The requested target could not be validated.'}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <TargetSearchForm />
              <Button asChild variant="outline" size="sm">
                <Link to="/">
                  <ArrowLeft className="h-4 w-4" />
                  Back to Home
                </Link>
              </Button>
            </CardContent>
          </Card>
        </main>
        <Footer />
      </div>
    );
  }

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground">
      <Header />

      {/* Dashboard Top Bar */}
      <div className="border-b border-border bg-surface/60">
        <div className="mx-auto max-w-7xl px-4 py-4 sm:px-6 lg:px-8 space-y-4">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="font-mono text-xl font-bold text-foreground sm:text-2xl break-all">
                  {validTarget.normalized}
                </h1>
                <Badge variant="accent">{validTarget.kind.toUpperCase()}</Badge>
                {validTarget.isSubdomain && validTarget.apexDomain && (
                  <Badge>Apex: {validTarget.apexDomain}</Badge>
                )}
              </div>
              <p className="text-xs text-muted-foreground">
                Analysis timestamp:{' '}
                <span className="font-mono text-foreground">
                  {data ? data.analysis.analyzedAt : 'Collecting public telemetry...'}
                </span>
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex rounded-lg border border-border bg-background p-0.5">
                <button
                  type="button"
                  onClick={() => handleModeSwitch('health')}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                    experienceMode === 'health'
                      ? 'bg-accent text-accent-foreground'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  Domain Health
                </button>
                <button
                  type="button"
                  onClick={() => handleModeSwitch('osint')}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                    experienceMode === 'osint'
                      ? 'bg-accent text-accent-foreground'
                      : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  Domain OSINT
                </button>
              </div>

              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void refetch()}
                disabled={isFetching}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? 'animate-spin' : ''}`} />
                Refresh
              </Button>

              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => data && exportAnalysisAsJson(data.analysis, false)}
                disabled={!data}
              >
                <Download className="h-3.5 w-3.5" />
                Export JSON
              </Button>

              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => data && exportAnalysisAsJson(data.analysis, true)}
                disabled={!data}
              >
                <KeyRound className="h-3.5 w-3.5" />
                PQC Signed
              </Button>

              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => data && exportAnalysisAsMarkdown(data.analysis)}
                disabled={!data}
              >
                <FileText className="h-3.5 w-3.5" />
                Export MD
              </Button>

              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => window.print()}
                disabled={!data}
                className="hidden sm:inline-flex"
              >
                <Printer className="h-3.5 w-3.5" />
                Print
              </Button>

              <Button
                type="button"
                variant={showSourcesPanel ? 'secondary' : 'ghost'}
                size="sm"
                onClick={() => setShowSourcesPanel((s) => !s)}
              >
                <Info className="h-3.5 w-3.5" />
                Data Sources
              </Button>
            </div>
          </div>

          <div className="max-w-xl">
            <TargetSearchForm initialValue={validTarget.normalized} compact mode={experienceMode} />
          </div>

          {showSourcesPanel && data && (
            <div className="rounded-xl border border-border bg-card p-4 text-xs space-y-3">
              <div className="flex items-center justify-between">
                <p className="font-semibold text-foreground">
                  Data Source Telemetry &amp; Unavailable Provider Disclosures
                </p>
                <button
                  type="button"
                  onClick={() => setShowSourcesPanel(false)}
                  className="text-muted-foreground hover:text-foreground"
                >
                  Close
                </button>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {data.analysis.sourcesUsed.map((s) => (
                  <div key={s.name} className="rounded-lg border border-border bg-surface p-2.5">
                    <p className="font-medium text-foreground">{s.name}</p>
                    <p className="text-muted-foreground">Status: {s.status}</p>
                  </div>
                ))}
              </div>
              <div className="border-t border-border pt-2.5 space-y-1.5">
                <p className="font-semibold text-foreground">Unavailable in Serverless Mode:</p>
                {data.analysis.unavailableProviders.map((u) => (
                  <p key={u.provider} className="text-muted-foreground">
                    • <strong>{u.provider}:</strong> {u.message}
                  </p>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Main Content */}
      <div className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
        {isLoading ? (
          <div className="space-y-4">
            <Card>
              <CardContent className="p-8 text-center space-y-3">
                <RefreshCw className="mx-auto h-7 w-7 animate-spin text-accent" />
                <p className="text-sm font-medium text-foreground">
                  Collecting public intelligence for{' '}
                  <span className="font-mono">{validTarget.normalized}</span>...
                </p>
                <p className="text-xs text-muted-foreground">
                  Querying DoH, RDAP, Certificate Transparency, RIPEstat, MDN Observatory, OTX, and
                  Shodan InternetDB directly from your browser.
                </p>
              </CardContent>
            </Card>
          </div>
        ) : isError || !data ? (
          <Card className="border-critical/40">
            <CardHeader>
              <CardTitle className="text-critical">Analysis Failed</CardTitle>
              <CardDescription>
                {error instanceof Error ? error.message : 'An unexpected error occurred.'}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Button type="button" onClick={() => void refetch()}>
                Retry Analysis
              </Button>
            </CardContent>
          </Card>
        ) : experienceMode === 'health' ? (
          <div className="space-y-4">
            <DomainHealthView indicators={data.analysis.healthIndicators} />
            <div className="flex justify-end">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => handleModeSwitch('osint')}
              >
                Switch to Domain OSINT &amp; Relationship Graph
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-6 lg:flex-row">
            {/* Mobile Section Selector */}
            <div className="lg:hidden">
              <label htmlFor="osint-section-select" className="sr-only">
                Select analysis module
              </label>
              <select
                id="osint-section-select"
                value={activeSection}
                onChange={(e) => setActiveSection(e.target.value as SectionId)}
                className="w-full rounded-lg border border-border bg-card px-3 py-2.5 text-sm text-foreground"
              >
                {NAV_SECTIONS.map((sec) => (
                  <option key={sec.id} value={sec.id}>
                    {sec.label}
                  </option>
                ))}
              </select>
            </div>

            {/* Desktop Sidebar Navigation */}
            <aside className="hidden lg:block w-60 shrink-0" aria-label="Analysis Navigation">
              <nav className="sticky top-20 space-y-1 rounded-xl border border-border bg-card p-2.5">
                {NAV_SECTIONS.map((sec) => {
                  const Icon = sec.icon;
                  const active = activeSection === sec.id;
                  return (
                    <button
                      key={sec.id}
                      type="button"
                      onClick={() => setActiveSection(sec.id)}
                      className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium transition-colors ${
                        active
                          ? 'bg-accent/15 text-accent border border-accent/30'
                          : 'text-muted-foreground hover:bg-surface hover:text-foreground'
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span className="truncate">{sec.label}</span>
                    </button>
                  );
                })}
              </nav>
            </aside>

            {/* Section Workspace */}
            <main className="min-w-0 flex-1 space-y-6">
              {activeSection === 'overview' && (
                <>
                  <OverviewCards
                    analysis={data.analysis}
                    email={data.email}
                    onNavigateSection={(sec) => setActiveSection(sec as SectionId)}
                  />
                  <DomainHealthView indicators={data.analysis.healthIndicators} />
                  <RelationshipGraphView
                    targetName={validTarget.normalized}
                    nodes={data.analysis.graph.nodes}
                    edges={data.analysis.graph.edges}
                  />
                </>
              )}
              {activeSection === 'health' && (
                <DomainHealthView indicators={data.analysis.healthIndicators} />
              )}
              {activeSection === 'registration' && <RegistrationSection analysis={data.analysis} />}
              {activeSection === 'dns' && <DnsSection analysis={data.analysis} />}
              {activeSection === 'subdomains' && (
                <SubdomainsSection
                  analysis={data.analysis}
                  wildcardDetected={data.wildcardDetected}
                />
              )}
              {activeSection === 'typosquats' && <TyposquattingSection analysis={data.analysis} />}
              {activeSection === 'ip' && <IpAndAsnSection analysis={data.analysis} mode="ip" />}
              {activeSection === 'asn' && <IpAndAsnSection analysis={data.analysis} mode="asn" />}
              {activeSection === 'certificates' && <CertificatesSection analysis={data.analysis} />}
              {activeSection === 'email' && <EmailSection email={data.email} />}
              {activeSection === 'technologies' && <TechnologiesSection analysis={data.analysis} />}
              {activeSection === 'relationships' && (
                <ExternalRelationshipsSection analysis={data.analysis} />
              )}
              {activeSection === 'threats' && <ThreatIntelSection analysis={data.analysis} />}
              {activeSection === 'exposure' && <ExposureSection analysis={data.analysis} />}
              {activeSection === 'historical' && <HistoricalSection analysis={data.analysis} />}
              {activeSection === 'pqc' && <PqcReadinessSection analysis={data.analysis} />}
              {activeSection === 'graph' && (
                <RelationshipGraphView
                  targetName={validTarget.normalized}
                  nodes={data.analysis.graph.nodes}
                  edges={data.analysis.graph.edges}
                />
              )}
            </main>
          </div>
        )}
      </div>

      <Footer />
    </div>
  );
}
