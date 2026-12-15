import {
  Activity,
  Clock,
  Cpu,
  Database,
  EyeOff,
  Globe,
  Layers,
  Lock,
  Network,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Footer } from '@/components/common/Footer';
import { Header } from '@/components/common/Header';
import { TargetSearchForm } from '@/components/common/TargetSearchForm';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DISCLOSED_PUBLIC_PROVIDERS, UNAVAILABLE_PROVIDER_DISCLOSURES } from '@/config/providers';
import {
  clearScanHistory,
  getScanHistory,
  removeScanHistoryItem,
  type ScanHistoryItem,
} from '@/utils/storage';

const SAMPLE_TARGETS = ['iana.org', 'cloudflare.com', '8.8.8.8'];

export function LandingPage() {
  const [history, setHistory] = useState<ScanHistoryItem[]>(() => getScanHistory());
  const [selectedMode, setSelectedMode] = useState<'health' | 'osint'>('health');
  const location = useLocation();

  useEffect(() => {
    if (location.hash) {
      const targetId = location.hash.slice(1);
      const el = document.getElementById(targetId);
      if (el) {
        el.scrollIntoView({ behavior: 'smooth' });
      }
    }
  }, [location.hash]);

  const handleRemoveHistory = (target: string) => {
    setHistory(removeScanHistoryItem(target));
  };

  const handleClearHistory = () => {
    clearScanHistory();
    setHistory([]);
  };

  const scrollToSection = (id: string, mode: 'health' | 'osint') => {
    setSelectedMode(mode);
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <div id="top" className="min-h-screen flex flex-col bg-background text-foreground">
      <Header />

      <main className="flex-1">
        {/* Hero Section */}
        <section className="border-b border-border bg-surface/40">
          <div className="mx-auto max-w-5xl px-4 py-16 sm:px-6 sm:py-24 lg:px-8 text-center">
            <div className="inline-flex items-center gap-2 rounded-full border border-border bg-card px-3.5 py-1 text-xs font-medium text-muted-foreground mb-6">
              <ShieldCheck className="h-3.5 w-3.5 text-success" aria-hidden="true" />
              <span>100% Serverless • Browser-Executed • Zero Private API Keys</span>
            </div>

            <h1 className="text-3xl font-bold tracking-tight text-foreground sm:text-5xl">
              Understand Your Domain. Discover Your Exposure.
            </h1>

            <p className="mx-auto mt-5 max-w-2xl text-base text-muted-foreground sm:text-lg leading-relaxed">
              Explore domain health, infrastructure, reputation, and publicly available security
              intelligence through one unified platform.
            </p>

            {/* Two Primary Experience Buttons on Homepage */}
            <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
              <Button
                type="button"
                variant={selectedMode === 'health' ? 'default' : 'outline'}
                onClick={() => scrollToSection('domain-health', 'health')}
              >
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                Domain Health
              </Button>
              <Button
                type="button"
                variant={selectedMode === 'osint' ? 'default' : 'outline'}
                onClick={() => scrollToSection('domain-osint', 'osint')}
              >
                <Network className="h-4 w-4" aria-hidden="true" />
                Domain OSINT
              </Button>
            </div>

            <div className="mx-auto mt-6 max-w-2xl">
              <TargetSearchForm
                mode={selectedMode}
                onAnalyzed={() => setHistory(getScanHistory())}
              />
              <div className="mt-3 flex flex-wrap items-center justify-center gap-2 text-xs text-muted-foreground">
                <span>
                  Try a public target (
                  {selectedMode === 'health' ? 'Domain Health' : 'Domain OSINT'}):
                </span>
                {SAMPLE_TARGETS.map((sample) => (
                  <Link
                    key={sample}
                    to={`/analyze/${encodeURIComponent(sample)}?mode=${selectedMode}`}
                    className="rounded-md border border-border bg-card px-2 py-0.5 font-mono text-foreground hover:border-accent/60 transition-colors"
                  >
                    {sample}
                  </Link>
                ))}
              </div>
            </div>

            {history.length > 0 && (
              <div className="mx-auto mt-8 max-w-2xl rounded-xl border border-border bg-card/80 p-4 text-left">
                <div className="flex items-center justify-between mb-2.5">
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                    <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                    Recent Local Lookups
                  </span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={handleClearHistory}
                    className="h-7 px-2 text-xs text-muted-foreground hover:text-critical"
                  >
                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                    Clear History
                  </Button>
                </div>
                <div className="flex flex-wrap gap-2">
                  {history.map((item) => (
                    <div
                      key={item.target}
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-surface px-2.5 py-1 text-xs"
                    >
                      <Link
                        to={`/analyze/${encodeURIComponent(item.target)}`}
                        className="font-mono text-foreground hover:text-accent"
                      >
                        {item.target}
                      </Link>
                      <button
                        type="button"
                        onClick={() => handleRemoveHistory(item.target)}
                        aria-label={`Remove ${item.target} from history`}
                        className="text-muted-foreground hover:text-critical ml-1"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>

        {/* Two Separate Experiences */}
        <section className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card id="domain-health" className="scroll-mt-20">
              <CardHeader>
                <Badge variant="clean" className="w-fit mb-2">
                  For Website Owners &amp; General Users
                </Badge>
                <CardTitle className="text-xl">Domain Health</CardTitle>
                <CardDescription>
                  A clear, plain-language checkup of the four signals that matter most for everyday
                  trust and reliability.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-sm">
                  <div className="rounded-lg border border-border bg-surface p-3.5">
                    <p className="font-medium text-foreground">Domain Reputation</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Checks public phishing, malware, and abuse feeds without arbitrary scoring.
                    </p>
                  </div>
                  <div className="rounded-lg border border-border bg-surface p-3.5">
                    <p className="font-medium text-foreground">SSL Certificate</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Verifies public CT issuances, expiration windows, and HTTPS posture.
                    </p>
                  </div>
                  <div className="rounded-lg border border-border bg-surface p-3.5">
                    <p className="font-medium text-foreground">IP Reputation</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Separates hosting IP reputation from domain and email sending reputation.
                    </p>
                  </div>
                  <div className="rounded-lg border border-border bg-surface p-3.5">
                    <p className="font-medium text-foreground">Email Reputation</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Evaluates MX, SPF, DMARC, MTA-STS, BIMI, and common DKIM selectors clearly.
                    </p>
                  </div>
                </div>
                <Button asChild size="sm" variant="secondary">
                  <Link to="/analyze/iana.org?mode=health">Run Sample Domain Health Check</Link>
                </Button>
              </CardContent>
            </Card>

            <Card id="domain-osint" className="scroll-mt-20">
              <CardHeader>
                <Badge variant="accent" className="w-fit mb-2">
                  For SOC Analysts, Threat Hunters &amp; Network Engineers
                </Badge>
                <CardTitle className="text-xl">Domain OSINT</CardTitle>
                <CardDescription>
                  Structured intelligence modules paired with an interactive Cytoscape.js
                  infrastructure relationship graph.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-sm">
                  <div className="rounded-lg border border-border bg-surface p-3.5">
                    <p className="font-medium text-foreground">DNS Audit &amp; Subdomains</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      DNSSEC algorithms, CAA, NS diversity, CT subdomains, and dangling DNS checks.
                    </p>
                  </div>
                  <div className="rounded-lg border border-border bg-surface p-3.5">
                    <p className="font-medium text-foreground">Lookalikes &amp; Origin Exposure</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Resolving typosquatting permutations and passive CDN origin clues.
                    </p>
                  </div>
                  <div className="rounded-lg border border-border bg-surface p-3.5">
                    <p className="font-medium text-foreground">Threat, PQC &amp; Historical</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Confirmed vs. indicator separation, historical timelines, and ML-DSA signing.
                    </p>
                  </div>
                  <div className="rounded-lg border border-border bg-surface p-3.5">
                    <p className="font-medium text-foreground">Relationship Graph &amp; Pivot</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Evidence-backed entity graph with IOC pivoting and target comparison.
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button asChild size="sm" variant="secondary">
                    <Link to="/analyze/iana.org?mode=osint">Open Sample OSINT Workbench</Link>
                  </Button>
                  <Button asChild size="sm" variant="outline">
                    <Link to="/compare">Compare Two Targets</Link>
                  </Button>
                  <Button asChild size="sm" variant="outline">
                    <Link to="/api">Browser API &amp; SDK</Link>
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </section>

        {/* Key Features */}
        <section className="border-t border-border bg-surface/30">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8">
            <h2 className="text-2xl font-semibold tracking-tight text-foreground">Key Features</h2>
            <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {[
                {
                  icon: Network,
                  title: 'Evidence-Backed Graph',
                  body: 'Visualize domains, subdomains, IPs, ASNs, certificates, and dependencies with source attribution.',
                },
                {
                  icon: Activity,
                  title: 'Non-Fabricated Statuses',
                  body: 'Strict Clean, Warning, Problem, and Unknown statuses with zero synthetic scores or fake findings.',
                },
                {
                  icon: Cpu,
                  title: 'Browser-Only Execution',
                  body: 'Independent TypeScript providers run concurrently in your browser via Promise.allSettled.',
                },
                {
                  icon: Globe,
                  title: 'Lookalike & Origin Checks',
                  body: 'Bounded resolving typosquatting discovery, SPF 10-lookup counting, MTA-STS, and passive origin clues.',
                },
                {
                  icon: Layers,
                  title: 'PQC-Signed Exportable Reports',
                  body: 'Download JSON (SHA3-512 + optional ML-DSA-65 signature), Markdown, or printable reports.',
                },
                {
                  icon: Lock,
                  title: 'Strict Target Validation',
                  body: 'Rejects URL schemes, embedded credentials, ports, and private/non-routable IP ranges.',
                },
              ].map((feat) => {
                const Icon = feat.icon;
                return (
                  <Card key={feat.title}>
                    <CardHeader className="pb-2">
                      <Icon className="h-5 w-5 text-accent mb-2" aria-hidden="true" />
                      <CardTitle className="text-base">{feat.title}</CardTitle>
                    </CardHeader>
                    <CardContent>
                      <p className="text-sm text-muted-foreground">{feat.body}</p>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          </div>
        </section>

        {/* How It Works */}
        <section className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8">
          <h2 className="text-2xl font-semibold tracking-tight text-foreground">How It Works</h2>
          <div className="mt-6 grid grid-cols-1 gap-4 md:grid-cols-3">
            {[
              {
                step: '01',
                title: 'Validate Input Locally',
                body: 'Your browser validates domain syntax, IPv4, or IPv6 format and blocks malformed or private targets before any request is sent.',
              },
              {
                step: '02',
                title: 'Query Public CORS APIs',
                body: 'Independent providers query DoH, RDAP, RIPEstat, Cert Spotter, crt.sh, MDN Observatory, OTX, and InternetDB in parallel.',
              },
              {
                step: '03',
                title: 'Correlate & Visualize',
                body: 'Results populate the default Domain Health checkup as well as the 12+ module OSINT workbench and Relationship Graph.',
              },
            ].map((item) => (
              <div key={item.step} className="rounded-xl border border-border bg-card p-5">
                <span className="font-mono text-xs font-semibold text-accent">
                  STEP {item.step}
                </span>
                <h3 className="mt-2 text-base font-semibold text-foreground">{item.title}</h3>
                <p className="mt-1.5 text-sm text-muted-foreground">{item.body}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Data Sources */}
        <section id="data-sources" className="border-t border-border bg-surface/30 scroll-mt-20">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8 space-y-6">
            <div>
              <h2 className="text-2xl font-semibold tracking-tight text-foreground">
                Transparent Data Sources
              </h2>
              <p className="mt-2 text-sm text-muted-foreground max-w-3xl">
                DomainScope only connects to keyless, CORS-enabled HTTPS public providers and
                explicitly discloses services that are unavailable without a backend or private API
                key.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {DISCLOSED_PUBLIC_PROVIDERS.map((provider) => (
                <div
                  key={provider.id}
                  className="rounded-xl border border-border bg-card p-4 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-foreground text-sm">{provider.name}</span>
                    <Database className="h-3.5 w-3.5 text-accent shrink-0" aria-hidden="true" />
                  </div>
                  <p className="mt-1 text-muted-foreground">{provider.purpose}</p>
                  <p className="mt-2 font-mono text-[11px] text-accent/90 truncate">
                    {provider.endpoint}
                  </p>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-border bg-card p-4">
              <h3 className="text-sm font-semibold text-foreground mb-2">
                Providers Marked Unavailable in Serverless Mode
              </h3>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2 text-xs text-muted-foreground">
                {UNAVAILABLE_PROVIDER_DISCLOSURES.map((item) => (
                  <div
                    key={item.provider}
                    className="rounded-lg border border-border bg-surface p-3"
                  >
                    <p className="font-medium text-foreground">{item.provider}</p>
                    <p className="mt-1">{item.message}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Privacy and Security */}
        <section
          id="privacy-security"
          className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8 scroll-mt-20"
        >
          <div className="rounded-xl border border-border bg-card p-6 sm:p-8">
            <div className="flex items-start gap-3">
              <EyeOff className="h-6 w-6 text-accent shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-3">
                <h2 className="text-2xl font-semibold tracking-tight text-foreground">
                  Privacy &amp; Security Architecture
                </h2>
                <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-sm text-muted-foreground">
                  <div>
                    <p className="font-semibold text-foreground">No Backend Collection</p>
                    <p className="mt-1 text-xs">
                      Queries leave your browser directly to the public intelligence endpoints
                      listed above. DomainScope operates no tracking backend or remote database.
                    </p>
                  </div>
                  <div>
                    <p className="font-semibold text-foreground">Zero Secret Exposure</p>
                    <p className="mt-1 text-xs">
                      No private API keys exist in source code, bundles, environment variables, or
                      browser storage.
                    </p>
                  </div>
                  <div>
                    <p className="font-semibold text-foreground">Controllable Local History</p>
                    <p className="mt-1 text-xs">
                      Recent lookup names are stored only locally in your browser and can be deleted
                      individually or cleared in one click.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      <Footer />
    </div>
  );
}
