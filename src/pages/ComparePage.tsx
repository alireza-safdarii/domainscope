import { AlertCircle, GitCompareArrows, RefreshCw } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Link } from 'react-router-dom';
import { Footer } from '@/components/common/Footer';
import { Header } from '@/components/common/Header';
import { StatusBadge } from '@/components/common/StatusBadge';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { useDomainAnalysis } from '@/hooks/useDomainAnalysis';
import type { ValidatedTarget } from '@/types/intelligence';
import { validateTarget } from '@/utils/validation';

export function ComparePage() {
  const [inputA, setInputA] = useState('iana.org');
  const [inputB, setInputB] = useState('icann.org');
  const [error, setError] = useState<string | null>(null);
  const [targets, setTargets] = useState<{ a: ValidatedTarget | null; b: ValidatedTarget | null }>({
    a: null,
    b: null,
  });

  const queryA = useDomainAnalysis(targets.a);
  const queryB = useDomainAnalysis(targets.b);

  const handleCompare = (e: SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    const resA = validateTarget(inputA);
    const resB = validateTarget(inputB);
    if (!resA.ok || !resA.target) {
      setError(`Target A: ${resA.error ?? 'Invalid input.'}`);
      return;
    }
    if (!resB.ok || !resB.target) {
      setError(`Target B: ${resB.error ?? 'Invalid input.'}`);
      return;
    }
    setError(null);
    setTargets({ a: resA.target, b: resB.target });
  };

  const dataA = queryA.data?.analysis;
  const dataB = queryB.data?.analysis;

  const shared = (() => {
    if (!dataA || !dataB) return null;
    const ipsA = new Set((dataA.ips.value ?? []).map((i) => i.ip));
    const ipsB = new Set((dataB.ips.value ?? []).map((i) => i.ip));
    const sharedIps = Array.from(ipsA).filter((ip) => ipsB.has(ip));

    const asnsA = new Set((dataA.ips.value ?? []).map((i) => i.asn).filter(Boolean));
    const asnsB = new Set((dataB.ips.value ?? []).map((i) => i.asn).filter(Boolean));
    const sharedAsns = Array.from(asnsA).filter((asn) => asnsB.has(asn));

    const nsA = new Set((dataA.dns.value?.records.NS ?? []).map((n) => n.data.toLowerCase()));
    const nsB = new Set((dataB.dns.value?.records.NS ?? []).map((n) => n.data.toLowerCase()));
    const sharedNs = Array.from(nsA).filter((ns) => nsB.has(ns));

    const caA = new Set((dataA.certificates.value ?? []).map((c) => c.issuerName));
    const caB = new Set((dataB.certificates.value ?? []).map((c) => c.issuerName));
    const sharedCas = Array.from(caA).filter((ca) => caB.has(ca));

    return { sharedIps, sharedAsns, sharedNs, sharedCas };
  })();

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground">
      <Header />
      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-10 sm:px-6 lg:px-8 space-y-6">
        <div className="space-y-2">
          <div className="inline-flex items-center gap-2 text-accent text-xs font-semibold uppercase">
            <GitCompareArrows className="h-4 w-4" aria-hidden="true" />
            Infrastructure Correlation
          </div>
          <h1 className="text-2xl font-bold tracking-tight sm:text-3xl">
            Compare Two Domains or IP Addresses
          </h1>
          <p className="text-sm text-muted-foreground max-w-2xl">
            Run side-by-side serverless analysis in your browser to compare Domain Health posture
            and uncover shared IP addresses, ASNs, nameservers, or Certificate Authorities.
          </p>
        </div>

        <Card>
          <CardContent className="pt-6">
            <form onSubmit={handleCompare} className="grid grid-cols-1 gap-3 md:grid-cols-5">
              <div className="md:col-span-2">
                <Input
                  value={inputA}
                  onChange={(e) => setInputA(e.target.value)}
                  placeholder="First domain or IP..."
                  aria-label="First target"
                />
              </div>
              <div className="md:col-span-2">
                <Input
                  value={inputB}
                  onChange={(e) => setInputB(e.target.value)}
                  placeholder="Second domain or IP..."
                  aria-label="Second target"
                />
              </div>
              <Button type="submit" disabled={queryA.isFetching || queryB.isFetching}>
                {queryA.isFetching || queryB.isFetching ? (
                  <>
                    <RefreshCw className="h-4 w-4 animate-spin" />
                    Comparing...
                  </>
                ) : (
                  'Compare'
                )}
              </Button>
            </form>
            {error && (
              <p role="alert" className="mt-3 flex items-center gap-1.5 text-xs text-critical">
                <AlertCircle className="h-3.5 w-3.5" />
                {error}
              </p>
            )}
          </CardContent>
        </Card>

        {shared && dataA && dataB && (
          <>
            <Card>
              <CardHeader>
                <CardTitle>Shared Infrastructure Summary</CardTitle>
                <CardDescription>
                  Comparing{' '}
                  <Link
                    to={`/analyze/${encodeURIComponent(dataA.target.normalized)}`}
                    className="font-mono text-accent hover:underline"
                  >
                    {dataA.target.normalized}
                  </Link>{' '}
                  and{' '}
                  <Link
                    to={`/analyze/${encodeURIComponent(dataB.target.normalized)}`}
                    className="font-mono text-accent hover:underline"
                  >
                    {dataB.target.normalized}
                  </Link>
                </CardDescription>
              </CardHeader>
              <CardContent className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
                <div className="rounded-lg border border-border bg-surface p-3.5">
                  <p className="text-muted-foreground">Shared IPs</p>
                  <p className="mt-1 font-mono text-foreground">
                    {shared.sharedIps.length > 0 ? shared.sharedIps.join(', ') : 'None'}
                  </p>
                </div>
                <div className="rounded-lg border border-border bg-surface p-3.5">
                  <p className="text-muted-foreground">Shared ASNs</p>
                  <p className="mt-1 font-mono text-foreground">
                    {shared.sharedAsns.length > 0
                      ? shared.sharedAsns.map((a) => `AS${a}`).join(', ')
                      : 'None'}
                  </p>
                </div>
                <div className="rounded-lg border border-border bg-surface p-3.5">
                  <p className="text-muted-foreground">Shared Nameservers</p>
                  <p className="mt-1 font-mono text-foreground">
                    {shared.sharedNs.length > 0 ? shared.sharedNs.join(', ') : 'None'}
                  </p>
                </div>
                <div className="rounded-lg border border-border bg-surface p-3.5">
                  <p className="text-muted-foreground">Shared Certificate Authorities</p>
                  <p className="mt-1 text-foreground">
                    {shared.sharedCas.length > 0 ? shared.sharedCas.join(', ') : 'None'}
                  </p>
                </div>
              </CardContent>
            </Card>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {[dataA, dataB].map((item) => (
                <Card key={item.target.normalized}>
                  <CardHeader>
                    <div className="flex items-center justify-between gap-2">
                      <CardTitle className="font-mono">{item.target.normalized}</CardTitle>
                      <Badge variant="accent">{item.target.kind.toUpperCase()}</Badge>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-2.5 text-xs">
                    {item.healthIndicators.map((h) => (
                      <div
                        key={h.id}
                        className="flex items-center justify-between rounded-lg border border-border bg-surface px-3 py-2"
                      >
                        <span className="font-medium text-foreground">{h.title}</span>
                        <StatusBadge status={h.status} />
                      </div>
                    ))}
                    <p className="text-muted-foreground pt-1">
                      IPs: {(item.ips.value ?? []).map((i) => i.ip).join(', ') || 'Unknown'} •
                      Subdomains: {item.subdomains.value?.length ?? 0} • Lookalikes:{' '}
                      {item.typosquats.length}
                    </p>
                  </CardContent>
                </Card>
              ))}
            </div>
          </>
        )}
      </main>
      <Footer />
    </div>
  );
}
