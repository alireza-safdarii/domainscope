import { Check, Code2, Copy, Play, Terminal } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Footer } from '@/components/common/Footer';
import { Header } from '@/components/common/Header';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { createDomainScopeApi } from '@/sdk/domainscope-api';

export function ApiDocsPage() {
  const [target, setTarget] = useState('iana.org');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [jsonOutput, setJsonOutput] = useState<string>('');
  const [copied, setCopied] = useState(false);

  const origin =
    typeof window !== 'undefined' ? window.location.origin : 'https://your-domainscope-url';

  const runLiveApiQuery = async (e: SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const api = createDomainScopeApi();
      const result = await api.analyze(target);
      setJsonOutput(JSON.stringify(result.analysis, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API query failed.');
      setJsonOutput('');
    } finally {
      setLoading(false);
    }
  };

  const sdkSnippet = `// 1. Browser Console / In-Page JS SDK (window.DomainScope)
const result = await window.DomainScope.analyze("${target || 'iana.org'}");
console.log(result.analysis.healthIndicators);

// 2. Cross-Window postMessage API (for embedding or external web apps)
const win = window.open("${origin}/analyze/${encodeURIComponent(target || 'iana.org')}", "_blank");
window.addEventListener("message", (event) => {
  if (event.data?.type === "DOMAINSCOPE_ANALYZE_RESULT") {
    console.log("DomainScope JSON:", event.data.data);
  }
});
win.postMessage({ type: "DOMAINSCOPE_ANALYZE_REQUEST", requestId: "req-1", target: "${target || 'iana.org'}" }, "${origin}");`;

  const copySnippet = () => {
    void navigator.clipboard.writeText(sdkSnippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground">
      <Header />
      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-10 sm:px-6 lg:px-8 space-y-6">
        <div className="space-y-2">
          <Badge variant="accent">100% Serverless Browser API &amp; SDK</Badge>
          <h1 className="text-2xl font-bold tracking-tight sm:text-3xl">
            DomainScope Client-Side API &amp; Integration Playground
          </h1>
          <p className="text-sm text-muted-foreground max-w-3xl">
            DomainScope runs completely serverless as static assets with no custom backend server.
            Instead of a server-side <code>curl</code> REST endpoint (which requires a backend
            server or serverless function), DomainScope provides a zero-backend{' '}
            <strong>
              Browser SDK (<code>window.DomainScope</code>)
            </strong>
            , a{' '}
            <strong>
              Cross-Window <code>postMessage</code> API
            </strong>
            , and <strong>URL Deep-Links</strong>.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">1. Browser JS SDK</CardTitle>
            </CardHeader>
            <CardContent className="text-muted-foreground">
              Available globally on any DomainScope page as{' '}
              <code className="text-foreground">window.DomainScope.analyze(target)</code> returning
              full typed JSON.
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">2. Cross-Origin postMessage API</CardTitle>
            </CardHeader>
            <CardContent className="text-muted-foreground">
              External web apps can send{' '}
              <code className="text-foreground">DOMAINSCOPE_ANALYZE_REQUEST</code> and receive
              structured JSON without a backend proxy.
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">3. URL Deep-Link API</CardTitle>
            </CardHeader>
            <CardContent className="text-muted-foreground">
              Link directly to{' '}
              <code className="text-foreground">/analyze/&lt;target&gt;?mode=health</code> or{' '}
              <code className="text-foreground">?mode=osint</code>.
            </CardContent>
          </Card>
        </div>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-4 w-4 text-accent" />
                  Live Serverless API Playground
                </CardTitle>
                <CardDescription>
                  Execute <code>window.DomainScope.analyze()</code> directly in your browser and
                  inspect the raw JSON payload.
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <form
              onSubmit={(e) => void runLiveApiQuery(e)}
              className="flex flex-col gap-2 sm:flex-row"
            >
              <Input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="Enter a domain or IP address..."
                aria-label="API target"
              />
              <Button type="submit" disabled={loading} className="shrink-0">
                <Play className="h-3.5 w-3.5" />
                {loading ? 'Executing...' : 'Run API Call'}
              </Button>
            </form>

            {error && (
              <p role="alert" className="text-xs text-critical">
                {error}
              </p>
            )}

            {jsonOutput && (
              <pre className="max-h-96 overflow-auto rounded-lg border border-border bg-background p-4 font-mono text-xs text-foreground">
                {jsonOutput}
              </pre>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2">
                <Code2 className="h-4 w-4 text-accent" />
                Integration Code Examples
              </CardTitle>
              <Button type="button" size="sm" variant="outline" onClick={copySnippet}>
                {copied ? (
                  <Check className="h-3.5 w-3.5 text-success" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copied ? 'Copied' : 'Copy'}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            <pre className="overflow-auto rounded-lg border border-border bg-background p-4 font-mono text-xs text-muted-foreground">
              {sdkSnippet}
            </pre>
          </CardContent>
        </Card>
      </main>
      <Footer />
    </div>
  );
}
