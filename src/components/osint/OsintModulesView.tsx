import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  Download,
  ExternalLink,
  FlaskConical,
  Globe,
  Info,
  KeyRound,
  Layers,
  Loader2,
  MapPin,
  Play,
  Search,
  ShieldAlert,
  Square,
  Terminal,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type { EmailAnalysisResult, SpfTreeNode } from '@/modules/osint/email-analysis';
import { checkHibpPwnedHashRange } from '@/providers/enrichment';
import {
  buildInitialHostTechMatrix,
  queryNvdOrCirclProductCves,
  runDistributedNetworkCheck,
  scanHostTechLanguageAndCves,
} from '@/providers/live-recon';
import {
  FAKE_TEST_HTTP_HEADERS,
  parseHttpHeadersForTechnologies,
  type ParsedHeaderTechFinding,
} from '@/providers/technology';
import type {
  DistributedCheckReport,
  DomainScopeAnalysis,
  HostTechCveEntry,
  ScanDiffSummary,
} from '@/types/intelligence';
import { escapeCsvCell, sanitizeExternalUrl } from '@/utils/security';

export function SectionLoadingSkeleton({ title }: { title: string }) {
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <Loader2 className="h-4 w-4 animate-spin text-accent" aria-hidden="true" />
          <CardTitle>{title}</CardTitle>
        </div>
        <CardDescription>Collecting live serverless telemetry in your browser...</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="h-4 w-3/4 animate-pulse rounded bg-surface" />
        <div className="h-4 w-1/2 animate-pulse rounded bg-surface" />
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 pt-2">
          <div className="h-20 animate-pulse rounded-lg border border-border bg-surface/60" />
          <div className="h-20 animate-pulse rounded-lg border border-border bg-surface/60" />
        </div>
      </CardContent>
    </Card>
  );
}

export function ScanDiffCard({ diff }: { diff: ScanDiffSummary }) {
  const hasChanges =
    diff.addedIps.length > 0 ||
    diff.removedIps.length > 0 ||
    diff.addedSubdomains.length > 0 ||
    diff.removedSubdomains.length > 0 ||
    diff.addedCerts > 0 ||
    diff.mxChanged;

  return (
    <Card className={hasChanges ? 'border-accent/40' : undefined}>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-sm">Local Baseline Diff vs. Previous Scan</CardTitle>
          <Badge variant={hasChanges ? 'warning' : 'clean'}>
            {hasChanges ? 'Changes Detected' : 'No Infrastructure Drift'}
          </Badge>
        </div>
        <CardDescription className="text-xs">
          Compared locally against snapshot from{' '}
          {diff.previousAnalyzedAt.slice(0, 19).replace('T', ' ')} UTC
        </CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-1 gap-2 sm:grid-cols-3 text-xs">
        <div className="rounded-md border border-border bg-surface p-2.5">
          <p className="text-muted-foreground">IP Drift</p>
          <p className="mt-1 font-mono text-foreground">
            +{diff.addedIps.length} added / -{diff.removedIps.length} removed
          </p>
        </div>
        <div className="rounded-md border border-border bg-surface p-2.5">
          <p className="text-muted-foreground">Subdomain &amp; CT Drift</p>
          <p className="mt-1 font-mono text-foreground">
            +{diff.addedSubdomains.length} subs / +{diff.addedCerts} certs
          </p>
        </div>
        <div className="rounded-md border border-border bg-surface p-2.5">
          <p className="text-muted-foreground">Mail Routing (MX)</p>
          <p className="mt-1 font-mono text-foreground">
            {diff.mxChanged ? 'MX changed since last scan' : 'Unchanged'}
          </p>
        </div>
      </CardContent>
    </Card>
  );
}

function UnavailableNotice({ source, error }: { source: string; error?: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface p-4 text-sm text-muted-foreground">
      <p className="font-medium text-foreground">Data Unavailable ({source})</p>
      <p className="mt-1 text-xs">{error ?? 'No public data returned for this target.'}</p>
    </div>
  );
}

function IocPivotLink({ target, className = '' }: { target: string; className?: string }) {
  return (
    <Link
      to={`/analyze/${encodeURIComponent(target)}`}
      title={`Pivot to ${target}`}
      className={`inline-flex items-center gap-0.5 font-mono text-accent hover:underline ${className}`}
    >
      <span>{target}</span>
      <ArrowUpRight className="h-3 w-3 shrink-0" aria-hidden="true" />
    </Link>
  );
}

export function RegistrationSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const rdap = analysis.rdap.value;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Domain Registration Intelligence (RDAP)</CardTitle>
        <CardDescription>Source: {analysis.rdap.source}</CardDescription>
      </CardHeader>
      <CardContent>
        {!rdap ? (
          <UnavailableNotice source={analysis.rdap.source} error={analysis.rdap.error} />
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-sm">
            <div className="space-y-2 rounded-lg border border-border bg-surface p-4">
              <p>
                <span className="text-muted-foreground">Domain Name:</span>{' '}
                <span className="font-mono">{rdap.ldhName ?? 'Unknown'}</span>
              </p>
              <p>
                <span className="text-muted-foreground">Registrar:</span>{' '}
                {rdap.registrar ?? 'Unknown'}
                {rdap.registrarIanaId ? ` (IANA #${rdap.registrarIanaId})` : ''}
              </p>
              <p>
                <span className="text-muted-foreground">Registered:</span>{' '}
                {rdap.registrationDate ? rdap.registrationDate.slice(0, 10) : 'Unknown'}
              </p>
              <p>
                <span className="text-muted-foreground">Expires:</span>{' '}
                {rdap.expirationDate ? rdap.expirationDate.slice(0, 10) : 'Unknown'}
              </p>
              <p>
                <span className="text-muted-foreground">Last Updated:</span>{' '}
                {rdap.updatedDate ? rdap.updatedDate.slice(0, 10) : 'Unknown'}
              </p>
              <p>
                <span className="text-muted-foreground">DNSSEC Delegation:</span>{' '}
                {rdap.dnssecSigned === true
                  ? 'Signed'
                  : rdap.dnssecSigned === false
                    ? 'Unsigned'
                    : 'Unknown'}
              </p>
              {analysis.trancoRank && (
                <p>
                  <span className="text-muted-foreground">Tranco Research Rank:</span> #
                  {analysis.trancoRank.latestRank.toLocaleString()} (
                  {analysis.trancoRank.latestDate})
                </p>
              )}
            </div>
            <div className="space-y-3 rounded-lg border border-border bg-surface p-4">
              <div>
                <p className="text-xs font-semibold uppercase text-muted-foreground mb-1.5">
                  Domain Statuses
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {rdap.statuses.length > 0 ? (
                    rdap.statuses.map((s) => <Badge key={s}>{s}</Badge>)
                  ) : (
                    <span className="text-xs text-muted-foreground">Unknown</span>
                  )}
                </div>
              </div>
              <div>
                <p className="text-xs font-semibold uppercase text-muted-foreground mb-1.5">
                  Nameservers
                </p>
                <ul className="space-y-1 font-mono text-xs text-foreground">
                  {rdap.nameservers.length > 0 ? (
                    rdap.nameservers.map((ns) => (
                      <li key={ns}>
                        <IocPivotLink target={ns} />
                      </li>
                    ))
                  ) : (
                    <li className="text-muted-foreground">Unknown</li>
                  )}
                </ul>
              </div>
              {rdap.publicContacts.length > 0 && (
                <div>
                  <p className="text-xs font-semibold uppercase text-muted-foreground mb-1">
                    Public Registrant / Contacts
                  </p>
                  <ul className="space-y-1 text-xs text-muted-foreground">
                    {rdap.publicContacts.map((c, i) => (
                      <li key={`${c.role}-${i}`}>
                        {c.role}: {c.organization ?? c.name ?? 'Redacted'}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function DnsSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const dns = analysis.dns.value;
  const audit = analysis.dnsAudit;
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>DNS Intelligence</CardTitle>
              <CardDescription>
                Resolvers: {dns?.resolversUsed.join(', ') || analysis.dns.source}
              </CardDescription>
            </div>
            {dns && (
              <Badge variant={dns.dnssecValidated ? 'clean' : 'unknown'}>
                DNSSEC AD:{' '}
                {dns.dnssecValidated === true
                  ? 'Validated'
                  : dns.dnssecValidated === false
                    ? 'Not Validated'
                    : 'Unknown'}
              </Badge>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {!dns ? (
            <UnavailableNotice source={analysis.dns.source} error={analysis.dns.error} />
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {Object.entries(dns.records).map(([typeName, entries]) => (
                <div key={typeName} className="rounded-lg border border-border bg-surface p-3.5">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-mono text-xs font-semibold text-accent">{typeName}</span>
                    <span className="text-[11px] text-muted-foreground">
                      {entries.length} record(s)
                    </span>
                  </div>
                  {entries.length === 0 ? (
                    <p className="text-xs text-muted-foreground">No {typeName} records found.</p>
                  ) : (
                    <ul className="space-y-1.5 font-mono text-xs text-foreground">
                      {entries.map((entry, idx) => (
                        <li
                          key={`${entry.data}-${idx}`}
                          className="break-all border-b border-border/50 pb-1 last:border-none"
                        >
                          {typeName === 'A' || typeName === 'AAAA' ? (
                            <IocPivotLink target={entry.data} />
                          ) : (
                            <span>{entry.data}</span>
                          )}
                          <span className="ml-2 text-[10px] text-muted-foreground">
                            TTL {entry.ttl}s
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {audit && (
        <Card>
          <CardHeader>
            <CardTitle>DNS Security &amp; Resilience Audit</CardTitle>
            <CardDescription>
              Nameserver ASN diversity, CAA policy enforcement, and DNSSEC cryptographic algorithms.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
            <div className="rounded-lg border border-border bg-surface p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-foreground">NS ASN Diversity</span>
                {audit.nsDiversity.singlePointOfFailure === true ? (
                  <Badge variant="warning">Single ASN</Badge>
                ) : audit.nsDiversity.singlePointOfFailure === false ? (
                  <Badge variant="clean">{audit.nsDiversity.distinctAsnCount} ASNs</Badge>
                ) : (
                  <Badge variant="unknown">Unknown</Badge>
                )}
              </div>
              <ul className="space-y-1 text-muted-foreground font-mono">
                {audit.nsDiversity.nameservers.map((ns) => (
                  <li key={ns.host} className="break-all">
                    <IocPivotLink target={ns.host} />
                    {ns.asn ? ` (AS${ns.asn})` : ''}
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-lg border border-border bg-surface p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-foreground">CAA Policy</span>
                <Badge variant={audit.caaPolicies.length > 0 ? 'clean' : 'warning'}>
                  {audit.caaPolicies.length > 0 ? 'Configured' : 'Missing'}
                </Badge>
              </div>
              {audit.caaPolicies.length === 0 ? (
                <p className="text-muted-foreground">
                  No CAA records restrict which Certificate Authorities may issue certificates.
                </p>
              ) : (
                <ul className="space-y-1 font-mono text-foreground">
                  {audit.caaPolicies.map((c, idx) => (
                    <li key={`${c.tag}-${idx}`} className="break-all">
                      {c.tag}: {c.value}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-lg border border-border bg-surface p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-foreground">DNSSEC Keys &amp; DS</span>
                <Badge variant={audit.dnssecDsCount > 0 ? 'clean' : 'unknown'}>
                  {audit.dnssecDsCount} DS
                </Badge>
              </div>
              {audit.dnssecAlgorithms.length === 0 ? (
                <p className="text-muted-foreground">No DNSKEY algorithms observed.</p>
              ) : (
                <ul className="space-y-1">
                  {audit.dnssecAlgorithms.map((alg) => (
                    <li key={alg.algorithmId} className="flex items-center justify-between gap-2">
                      <span className="text-foreground">{alg.name}</span>
                      <Badge variant={alg.strength === 'strong' ? 'clean' : 'warning'}>
                        {alg.strength}
                      </Badge>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

export function SubdomainsSection({
  analysis,
  wildcardDetected,
}: {
  analysis: DomainScopeAnalysis;
  wildcardDetected: boolean | null;
}) {
  const subs = analysis.subdomains.value ?? [];
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>Passive Subdomain Intelligence</CardTitle>
            <CardDescription>
              Collected passively via Certificate Transparency &amp; AlienVault OTX (no brute-force
              scanning). Click any hostname or IP to pivot.
            </CardDescription>
          </div>
          <Badge variant={wildcardDetected ? 'warning' : 'default'}>
            Wildcard DNS:{' '}
            {wildcardDetected === true
              ? 'Detected'
              : wildcardDetected === false
                ? 'Not Detected'
                : 'Unknown'}
          </Badge>
        </div>
      </CardHeader>
      <CardContent>
        {analysis.subdomains.status === 'unavailable' ? (
          <UnavailableNotice
            source={analysis.subdomains.source}
            error={analysis.subdomains.error}
          />
        ) : subs.length === 0 ? (
          <p className="text-sm text-muted-foreground">No passive subdomains discovered.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border text-muted-foreground">
                <tr>
                  <th className="py-2 pr-3">Hostname</th>
                  <th className="py-2 pr-3">DNS Resolution</th>
                  <th className="py-2 pr-3">First Seen</th>
                  <th className="py-2 pr-3">Last Seen</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2">Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {subs.slice(0, 60).map((s) => (
                  <tr key={s.hostname}>
                    <td className="py-2 pr-3">
                      <IocPivotLink target={s.hostname} />
                    </td>
                    <td className="py-2 pr-3">
                      {s.resolves === true ? (
                        <div className="flex flex-wrap gap-1.5">
                          {s.resolvedIps.map((ip) => (
                            <IocPivotLink key={ip} target={ip} className="text-success" />
                          ))}
                        </div>
                      ) : s.resolves === false ? (
                        <span className="text-muted-foreground">Unresolved</span>
                      ) : (
                        <span className="text-muted-foreground">Not checked</span>
                      )}
                    </td>
                    <td className="py-2 pr-3 text-muted-foreground">
                      {s.firstSeen?.slice(0, 10) ?? 'Unknown'}
                    </td>
                    <td className="py-2 pr-3 text-muted-foreground">
                      {s.lastSeen?.slice(0, 10) ?? 'Unknown'}
                    </td>
                    <td className="py-2 pr-3 text-muted-foreground">{s.source}</td>
                    <td className="py-2">
                      {s.danglingIndicator ? (
                        <span className="text-warning">{s.danglingIndicator}</span>
                      ) : s.cnameTarget ? (
                        <span className="font-mono text-muted-foreground">
                          CNAME {s.cnameTarget}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function TyposquattingSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Lookalike &amp; Typosquatting Detection</CardTitle>
        <CardDescription>
          Checks a bounded set of high-probability domain permutations via DNS-over-HTTPS for
          actively resolving impersonation or phishing lookalikes.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {analysis.target.kind !== 'domain' ? (
          <p className="text-sm text-muted-foreground">
            Lookalike permutation detection applies to domain targets.
          </p>
        ) : analysis.dns.status === 'error' ? (
          <UnavailableNotice
            source="Public DoH / NetworkCalc DNS"
            error="Lookalike domain checks could not run because all public DNS resolvers were unreachable from this browser."
          />
        ) : analysis.typosquats.length === 0 ? (
          <div className="rounded-lg border border-success/30 bg-success/5 p-4 text-sm text-foreground">
            None of the checked bounded lookalike permutations currently resolve in public DNS.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border text-muted-foreground">
                <tr>
                  <th className="py-2 pr-3">Resolving Lookalike</th>
                  <th className="py-2 pr-3">Mutation</th>
                  <th className="py-2 pr-3">Resolved IPs</th>
                  <th className="py-2">MX Active</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {analysis.typosquats.map((item) => (
                  <tr key={item.candidate}>
                    <td className="py-2 pr-3">
                      <IocPivotLink target={item.candidate} />
                    </td>
                    <td className="py-2 pr-3">
                      <Badge variant="warning">{item.mutationType}</Badge>
                    </td>
                    <td className="py-2 pr-3 font-mono text-muted-foreground">
                      {item.ips.join(', ')}
                    </td>
                    <td className="py-2">
                      <Badge variant={item.hasMx ? 'problem' : 'default'}>
                        {item.hasMx ? 'MX Configured' : 'No MX'}
                      </Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function IpAndAsnSection({
  analysis,
  mode,
}: {
  analysis: DomainScopeAnalysis;
  mode: 'ip' | 'asn';
}) {
  const ips = analysis.ips.value ?? [];
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          {mode === 'ip'
            ? `IP Intelligence (${ips.length} unique IP${ips.length === 1 ? '' : 's'})`
            : `ASN & BGP Network Intelligence (${ips.length} unique IP${ips.length === 1 ? '' : 's'})`}
        </CardTitle>
        <CardDescription>Source: {analysis.ips.source}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {ips.length === 0 ? (
          <UnavailableNotice source={analysis.ips.source} error={analysis.ips.error} />
        ) : (
          ips.map((ip) => (
            <div
              key={ip.ip}
              className="rounded-lg border border-border bg-surface p-4 space-y-2 text-sm"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <IocPivotLink target={ip.ip} className="text-base font-semibold" />
                <div className="flex flex-wrap gap-1.5">
                  <Badge>IPv{ip.version}</Badge>
                  {ip.asn && <Badge variant="accent">AS{ip.asn}</Badge>}
                  {ip.rpkiStatus && (
                    <Badge
                      variant={
                        ip.rpkiStatus === 'valid'
                          ? 'clean'
                          : ip.rpkiStatus === 'invalid'
                            ? 'problem'
                            : 'unknown'
                      }
                    >
                      RPKI: {ip.rpkiStatus}
                    </Badge>
                  )}
                  {ip.torRelay?.running && (
                    <Badge variant={ip.torRelay.isExit ? 'warning' : 'accent'}>
                      Tor {ip.torRelay.isExit ? 'Exit Node' : 'Relay'}
                    </Badge>
                  )}
                </div>
              </div>
              {ip.discoveredVia && ip.discoveredVia.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                  <span className="font-medium text-foreground">Resolved For:</span>
                  {ip.discoveredVia.slice(0, 6).map((host) => (
                    <span
                      key={host}
                      className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-foreground"
                    >
                      {host}
                    </span>
                  ))}
                  {ip.discoveredVia.length > 6 && <span>+{ip.discoveredVia.length - 6} more</span>}
                </div>
              )}

              {mode === 'ip' ? (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-xs text-muted-foreground">
                  <div className="sm:col-span-2 rounded-md border border-border bg-background/70 p-3 space-y-1">
                    <p className="flex items-center gap-1.5 font-semibold text-foreground">
                      <MapPin className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                      Hosting Provider Location &amp; Geolocation
                    </p>
                    <p>
                      <strong className="text-foreground">Country / City / Region:</strong>{' '}
                      {[ip.city, ip.region, ip.country, ip.countryCode ? `(${ip.countryCode})` : '']
                        .filter(Boolean)
                        .join(', ') || 'Unknown'}
                      {ip.latitude !== undefined && ip.longitude !== undefined
                        ? ` • Coords: ${ip.latitude.toFixed(3)}, ${ip.longitude.toFixed(3)}`
                        : ''}
                    </p>
                    {ip.rirWhois && (
                      <p>
                        <strong className="text-foreground">RIR WHOIS Block:</strong>{' '}
                        <span className="font-mono">
                          {ip.rirWhois.netname ?? ip.rirWhois.inetnum ?? 'Unknown'}
                        </span>
                        {ip.rirWhois.country ? ` (${ip.rirWhois.country})` : ''}
                        {ip.rirWhois.descr ? ` — ${ip.rirWhois.descr}` : ''}
                      </p>
                    )}
                  </div>
                  <p>
                    <strong className="text-foreground">Organization / ISP:</strong>{' '}
                    {ip.organization ?? ip.isp ?? 'Unknown'}
                  </p>
                  <p>
                    <strong className="text-foreground">Reverse DNS (PTR):</strong>{' '}
                    {ip.reverseDns.length > 0 ? ip.reverseDns.join(', ') : 'None'}
                  </p>
                  <p>
                    <strong className="text-foreground">Passive Ports (Shodan InternetDB):</strong>{' '}
                    {ip.openPorts.length > 0 ? ip.openPorts.join(', ') : 'None indexed'}
                  </p>
                  <p>
                    <strong className="text-foreground">Tor Onionoo Status:</strong>{' '}
                    {ip.torRelay
                      ? `${ip.torRelay.running ? 'Active' : 'Inactive'} (${ip.torRelay.flags.join(', ') || 'Relay'})`
                      : 'Not listed as Tor relay'}
                  </p>
                  <div className="sm:col-span-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background/40 px-3 py-2">
                    <span>
                      <strong className="text-foreground">Shodan Tags / CPEs:</strong>{' '}
                      {ip.tags.length > 0 || ip.cpes.length > 0
                        ? [...ip.tags, ...ip.cpes.slice(0, 3)].join(', ')
                        : 'None indexed'}
                    </span>
                    <a
                      href={`https://www.shodan.io/host/${encodeURIComponent(ip.ip)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-accent hover:underline"
                    >
                      Open in Shodan <ExternalLink className="h-3 w-3" />
                    </a>
                  </div>
                  <div className="sm:col-span-2 rounded-md border border-border bg-background/60 p-3 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <strong className="text-foreground">
                        Co-Hosted Domains on {ip.ip} ({ip.coHostedDomains.length})
                      </strong>
                      {ip.reverseIpStatus === 'rate_limited' && (
                        <span className="text-[11px] text-warning">
                          HackerTarget free daily quota reached; showing Shodan/PTR hostnames
                        </span>
                      )}
                    </div>
                    {ip.coHostedDomains.length === 0 ? (
                      <p className="text-muted-foreground">
                        No co-hosted domains returned for this IP in queried public datasets.
                      </p>
                    ) : (
                      <div className="flex flex-wrap gap-2">
                        {ip.coHostedDomains.map((item) => (
                          <span
                            key={`${item.domain}-${item.source}`}
                            className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-0.5"
                            title={`Source: ${item.source}`}
                          >
                            <IocPivotLink target={item.domain} />
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-xs text-muted-foreground">
                  <p>
                    <strong className="text-foreground">ASN Holder:</strong>{' '}
                    {ip.asnName ?? 'Unknown'}
                  </p>
                  <p>
                    <strong className="text-foreground">BGP Prefix:</strong>{' '}
                    <span className="font-mono">{ip.prefix ?? 'Unknown'}</span>
                  </p>
                  <p>
                    <strong className="text-foreground">BGP Announced:</strong>{' '}
                    {ip.bgpAnnounced === true
                      ? 'Yes'
                      : ip.bgpAnnounced === false
                        ? 'No'
                        : 'Unknown'}
                  </p>
                  <p>
                    <strong className="text-foreground">Abuse Contacts:</strong>{' '}
                    {ip.abuseContacts.length > 0 ? ip.abuseContacts.join(', ') : 'Unknown'}
                  </p>
                  {ip.announcedPrefixCount !== undefined && (
                    <p>
                      <strong className="text-foreground">Announced Prefixes (RIPEstat):</strong>{' '}
                      {ip.announcedPrefixCount}
                      {ip.announcedPrefixesSample && ip.announcedPrefixesSample.length > 0
                        ? ` (${ip.announcedPrefixesSample.slice(0, 3).join(', ')})`
                        : ''}
                    </p>
                  )}
                  {ip.routingConsistencyOk !== null && ip.routingConsistencyOk !== undefined && (
                    <p>
                      <strong className="text-foreground">IRR / BGP Consistency:</strong>{' '}
                      {ip.routingConsistencyOk ? 'Consistent' : 'Mismatch observed'}
                    </p>
                  )}
                  {ip.peeringDb && (
                    <p className="sm:col-span-2">
                      <strong className="text-foreground">PeeringDB:</strong>{' '}
                      {[ip.peeringDb.infoType, ip.peeringDb.infoTraffic, ip.peeringDb.policyGeneral]
                        .filter(Boolean)
                        .join(' • ') || ip.peeringDb.name}
                    </p>
                  )}
                  {ip.asnNeighbours && (
                    <div className="sm:col-span-2 rounded-md border border-border bg-background/60 p-3 space-y-1.5">
                      <strong className="text-foreground">
                        BGP ASN Neighbours (RIPEstat Topology)
                      </strong>
                      <p>
                        <span className="text-foreground">Upstream Transits:</span>{' '}
                        {ip.asnNeighbours.left.length > 0
                          ? ip.asnNeighbours.left.map((a) => `AS${a}`).join(', ')
                          : 'None reported'}
                      </p>
                      <p>
                        <span className="text-foreground">
                          Peers / Downstream ({ip.asnNeighbours.right.length}+):
                        </span>{' '}
                        {ip.asnNeighbours.right.length > 0
                          ? ip.asnNeighbours.right
                              .slice(0, 8)
                              .map((a) => `AS${a}`)
                              .join(', ')
                          : 'None reported'}
                      </p>
                    </div>
                  )}
                </div>
              )}
            </div>
          ))
        )}
      </CardContent>
    </Card>
  );
}

export function CertificatesSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const certs = analysis.certificates.value ?? [];
  return (
    <Card>
      <CardHeader>
        <CardTitle>Certificate Intelligence (Certificate Transparency)</CardTitle>
        <CardDescription>Source: {analysis.certificates.source}</CardDescription>
      </CardHeader>
      <CardContent>
        {certs.length === 0 ? (
          <UnavailableNotice
            source={analysis.certificates.source}
            error={analysis.certificates.error}
          />
        ) : (
          <div className="space-y-3">
            {certs.slice(0, 25).map((cert) => (
              <div
                key={cert.id}
                className="rounded-lg border border-border bg-surface p-3.5 text-xs space-y-1.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-foreground">{cert.issuerName}</span>
                  <div className="flex items-center gap-1.5">
                    {cert.isWildcard && <Badge variant="accent">Wildcard</Badge>}
                    <Badge>{cert.source}</Badge>
                  </div>
                </div>
                <p className="font-mono text-muted-foreground break-all">
                  SANs: {cert.dnsNames.slice(0, 8).join(', ')}
                  {cert.dnsNames.length > 8 ? ` (+${cert.dnsNames.length - 8} more)` : ''}
                </p>
                <p className="text-muted-foreground">
                  Valid: {cert.notBefore?.slice(0, 10) ?? 'Unknown'} →{' '}
                  {cert.notAfter?.slice(0, 10) ?? 'Unknown'}
                  {cert.serialNumber ? ` • Serial: ${cert.serialNumber}` : ''}
                  {cert.sha256Fingerprint
                    ? ` • SHA-256: ${cert.sha256Fingerprint.slice(0, 20)}...`
                    : ''}
                </p>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function EmailSection({ email }: { email: EmailAnalysisResult | null }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Email Infrastructure &amp; Transport Security</CardTitle>
        <CardDescription>
          Passive DNS analysis for MX, SPF (including RFC 7208 10-lookup check), DKIM, DMARC,
          MTA-STS, TLS-RPT, BIMI, and DANE TLSA.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!email ? (
          <UnavailableNotice
            source="DoH Email DNS"
            error="Email DNS records apply to domain targets."
          />
        ) : (
          <>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
              <div className="rounded-lg border border-border bg-surface p-3.5 space-y-2">
                <p className="font-semibold text-foreground">
                  Authentication &amp; SPF Lookup Budget
                </p>
                <p>
                  <span className="text-muted-foreground">Provider Inference:</span>{' '}
                  {email.emailProviderGuess ?? 'Unknown / Custom'}
                </p>
                <p className="break-all">
                  <span className="text-muted-foreground">SPF ({email.spfQualifier}):</span>{' '}
                  <span className="font-mono">{email.spfRecord ?? 'Missing'}</span>
                </p>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-muted-foreground">SPF DNS Lookups (RFC 7208):</span>
                  <Badge
                    variant={
                      email.spfExceedsLimit
                        ? 'problem'
                        : email.spfLookupCount >= 8
                          ? 'warning'
                          : 'clean'
                    }
                  >
                    {email.spfLookupCount} / 10
                  </Badge>
                </div>
                {email.spfIncludedDomains.length > 0 && (
                  <p className="text-muted-foreground break-all">
                    SPF Includes: {email.spfIncludedDomains.join(', ')}
                  </p>
                )}
                {email.spfTree && email.spfTree.children.length > 0 && (
                  <div className="rounded border border-border bg-background/60 p-2 space-y-1">
                    <p className="text-[11px] font-semibold text-foreground">
                      Recursive SPF Lookup Tree
                    </p>
                    <SpfTreeBranch node={email.spfTree} depth={0} />
                  </div>
                )}
                {email.isNullMx && (
                  <Badge variant="warning">Null-MX (RFC 7505 — Does Not Accept Email)</Badge>
                )}
                <p className="break-all">
                  <span className="text-muted-foreground">DMARC (p={email.dmarcPolicy}):</span>{' '}
                  <span className="font-mono">{email.dmarcRecord ?? 'Missing'}</span>
                </p>
                <p>
                  <span className="text-muted-foreground">DKIM Common Selectors:</span>{' '}
                  {email.dkimSelectorsFound.length > 0
                    ? email.dkimSelectorsFound.map((d) => d.selector).join(', ')
                    : `None matched (${email.dkimCheckedSelectors.join(', ')})`}
                </p>
              </div>

              <div className="rounded-lg border border-border bg-surface p-3.5 space-y-2">
                <p className="font-semibold text-foreground">
                  MX, PTR &amp; Modern Transport Extensions
                </p>
                {email.mxRecords.length === 0 ? (
                  <p className="text-muted-foreground">No MX records found.</p>
                ) : (
                  <ul className="space-y-1.5 font-mono">
                    {email.mxRecords.map((mx) => (
                      <li key={`${mx.priority}-${mx.exchange}`} className="break-all">
                        [{mx.priority}] <IocPivotLink target={mx.exchange} />
                        {mx.ips.length > 0 && ` → ${mx.ips.join(', ')}`}
                        {mx.ptrs.length > 0 && ` (PTR: ${mx.ptrs.join(', ')})`}
                      </li>
                    ))}
                  </ul>
                )}

                <div className="border-t border-border pt-2 space-y-1">
                  <p>
                    <span className="text-muted-foreground">MTA-STS (_mta-sts):</span>{' '}
                    <span className="font-mono">{email.mtaStsRecord ?? 'Not configured'}</span>
                  </p>
                  <p>
                    <span className="text-muted-foreground">TLS-RPT (_smtp._tls):</span>{' '}
                    <span className="font-mono">{email.tlsRptRecord ?? 'Not configured'}</span>
                  </p>
                  <p>
                    <span className="text-muted-foreground">BIMI (default._bimi):</span>{' '}
                    <span className="font-mono">{email.bimiRecord ?? 'Not configured'}</span>
                  </p>
                  <p>
                    <span className="text-muted-foreground">DANE TLSA (_25._tcp):</span>{' '}
                    {email.daneTlsaRecords.length > 0
                      ? `${email.daneTlsaRecords.length} record(s) found`
                      : 'Not configured'}
                  </p>
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-border bg-background/70 p-3 text-xs text-muted-foreground space-y-1">
              {email.notes.map((n) => (
                <p key={n}>• {n}</p>
              ))}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function SpfTreeBranch({ node, depth }: { node: SpfTreeNode; depth: number }) {
  return (
    <div
      style={{ paddingLeft: `${Math.min(depth, 4) * 12}px` }}
      className="space-y-0.5 text-[11px]"
    >
      <p className="font-mono text-foreground break-all">
        {depth > 0 ? '↳ ' : ''}
        {node.domain} <span className="text-muted-foreground">({node.lookupsAdded} lookups)</span>
      </p>
      {node.children.map((child) => (
        <SpfTreeBranch key={`${depth}-${child.domain}`} node={child} depth={depth + 1} />
      ))}
    </div>
  );
}

export function TechnologiesSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const liveHeaders = analysis.liveHttpHeaders;
  const [rawHeaders, setRawHeaders] = useState(liveHeaders?.rawHeaders ?? '');
  const [headerMatches, setHeaderMatches] = useState<
    Array<
      ParsedHeaderTechFinding & {
        cves?: Array<{ cve: string; cvss?: number; summary?: string }>;
      }
    >
  >([]);
  const [missingHeaders, setMissingHeaders] = useState<string[]>(
    liveHeaders?.missingSecurityHeaders ?? [],
  );
  const [scanningHeaders, setScanningHeaders] = useState(false);

  // Multi-Target Subdomain & Related-Domain Tech / Language / CVE Matrix state
  const [matrixRows, setMatrixRows] = useState<HostTechCveEntry[]>(
    () => analysis.hostTechMatrix ?? buildInitialHostTechMatrix(analysis),
  );
  const [matrixFilter, setMatrixFilter] = useState<'all' | 'subdomains' | 'related' | 'with_cves'>(
    'all',
  );
  const [matrixQuery, setMatrixQuery] = useState('');
  const [batchScanning, setBatchScanning] = useState(false);
  const [batchProgress, setBatchProgress] = useState<{ done: number; total: number }>({
    done: 0,
    total: 0,
  });
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setMatrixRows(analysis.hostTechMatrix ?? buildInitialHostTechMatrix(analysis));
  }, [analysis]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (liveHeaders?.rawHeaders) {
      setRawHeaders((prev) => prev || liveHeaders.rawHeaders);
      setMissingHeaders(liveHeaders.missingSecurityHeaders);
    }
  }, [liveHeaders?.rawHeaders, liveHeaders?.missingSecurityHeaders]);

  const filteredMatrixRows = useMemo(() => {
    const q = matrixQuery.trim().toLowerCase();
    return matrixRows.filter((row) => {
      if (matrixFilter === 'subdomains' && row.relation !== 'Subdomain') return false;
      if (
        matrixFilter === 'related' &&
        row.relation !== 'Related SAN Domain' &&
        row.relation !== 'Co-Hosted Domain'
      ) {
        return false;
      }
      if (matrixFilter === 'with_cves' && row.cves.length === 0) return false;
      if (!q) return true;
      return (
        row.host.toLowerCase().includes(q) ||
        row.resolvedIps.some((ip) => ip.includes(q)) ||
        row.languages.some((l) => l.toLowerCase().includes(q)) ||
        row.technologies.some((t) => t.name.toLowerCase().includes(q)) ||
        row.cves.some((c) => c.cve.toLowerCase().includes(q))
      );
    });
  }, [matrixRows, matrixFilter, matrixQuery]);

  const handleScanSingleHost = async (hostName: string) => {
    const ipCache = new Map(
      (analysis.ips.value ?? []).map((i) => [i.ip, { cpes: i.cpes, cves: i.cves }]),
    );
    const cveCache = new Map<string, Array<{ cve: string; cvss?: number; summary?: string }>>();
    const targetRow = matrixRows.find((r) => r.host === hostName);
    if (!targetRow) return;
    setMatrixRows((prev) =>
      prev.map((r) => (r.host === hostName ? { ...r, status: 'scanning' } : r)),
    );
    const updated = await scanHostTechLanguageAndCves(targetRow, ipCache, cveCache);
    setMatrixRows((prev) => prev.map((r) => (r.host === hostName ? updated : r)));
  };

  const handleBatchScanMatrix = async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const candidates = filteredMatrixRows.filter(
      (r) => !r.headerSource || r.status === 'idle' || r.status === 'error',
    );
    const toScan =
      candidates.length > 0 ? candidates.slice(0, 25) : filteredMatrixRows.slice(0, 15);
    if (toScan.length === 0) return;

    const ipCache = new Map(
      (analysis.ips.value ?? []).map((i) => [i.ip, { cpes: i.cpes, cves: i.cves }]),
    );
    const cveCache = new Map<string, Array<{ cve: string; cvss?: number; summary?: string }>>();

    setBatchScanning(true);
    setBatchProgress({ done: 0, total: toScan.length });

    let completed = 0;
    const concurrency = 2;
    let cursor = 0;

    const worker = async () => {
      while (cursor < toScan.length && !controller.signal.aborted) {
        const idx = cursor;
        cursor += 1;
        const row = toScan[idx];
        if (!row) continue;
        setMatrixRows((prev) =>
          prev.map((r) => (r.host === row.host ? { ...r, status: 'scanning' } : r)),
        );
        const updated = await scanHostTechLanguageAndCves(
          row,
          ipCache,
          cveCache,
          controller.signal,
        );
        completed += 1;
        setMatrixRows((prev) => prev.map((r) => (r.host === row.host ? updated : r)));
        setBatchProgress({ done: completed, total: toScan.length });
      }
    };

    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    setBatchScanning(false);
  };

  const handleExportMatrixCsv = () => {
    const header = [
      'host',
      'relation',
      'resolved_ips',
      'languages',
      'technologies',
      'cves',
      'header_source',
      'missing_security_headers',
    ];
    const lines = [
      header,
      ...matrixRows.map((r) => [
        r.host,
        r.relation,
        r.resolvedIps.join('; '),
        r.languages.join('; '),
        r.technologies.map((t) => `${t.name}${t.version ? ` ${t.version}` : ''}`).join('; '),
        r.cves.map((c) => `${c.cve}${c.cvss !== undefined ? ` (CVSS ${c.cvss})` : ''}`).join('; '),
        r.headerSource ?? '',
        r.missingSecurityHeaders.join('; '),
      ]),
    ]
      .map((cols) => cols.map((c) => escapeCsvCell(c)).join(','))
      .join('\n');

    const blob = new Blob([lines], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domainscope-tech-cve-matrix-${analysis.target.normalized.replace(/[^a-z0-9.-]/gi, '_')}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const runHeaderCveScan = async (inputText: string) => {
    setScanningHeaders(true);
    const { findings, missingSecurityHeaders } = parseHttpHeadersForTechnologies(inputText);
    const enriched = await Promise.all(
      findings.map(async (f) => {
        const cves = await queryNvdOrCirclProductCves(f.vendor, f.product, f.version).catch(
          () => [],
        );
        return { ...f, cves };
      }),
    );
    setHeaderMatches(enriched);
    setMissingHeaders(missingSecurityHeaders);
    setScanningHeaders(false);
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Technology Intelligence &amp; Correlated CVEs</CardTitle>
          <CardDescription>
            Derived passively from DNS records, ASN/cloud ownership, CT logs, Shodan InternetDB
            CPEs, CIRCL CVE Search, and MDN HTTP Observatory. Technology detection alone is not
            proof of an active exploit.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {analysis.technologies.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No technology signatures observed passively.
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {analysis.technologies.map((tech) => (
                <div
                  key={`${tech.category}-${tech.name}-${tech.version ?? ''}`}
                  className="rounded-lg border border-border bg-surface p-3.5 text-xs space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-foreground text-sm">
                      {tech.name}
                      {tech.version ? ` v${tech.version}` : ''}
                    </span>
                    <Badge variant="accent">{tech.category}</Badge>
                  </div>
                  <p className="text-muted-foreground break-all">{tech.evidence}</p>
                  {tech.associatedCves && tech.associatedCves.length > 0 && (
                    <div className="rounded border border-warning/30 bg-warning/5 p-2 space-y-1">
                      <p className="font-semibold text-warning">
                        Correlated Public CVEs ({tech.associatedCves.length})
                      </p>
                      {tech.associatedCves.map((c) => (
                        <div key={c.cve} className="space-y-0.5">
                          <a
                            href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.cve)}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="font-mono text-accent hover:underline"
                          >
                            {c.cve}
                          </a>
                          {c.cvss !== undefined && ` (CVSS ${c.cvss})`}
                          {c.epssScore !== undefined &&
                            ` • EPSS ${(c.epssScore * 100).toFixed(1)}%`}
                          {c.summary && (
                            <p className="text-[11px] text-muted-foreground">{c.summary}</p>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  <p className="text-[11px] text-muted-foreground">
                    Confidence: {tech.confidence} • Source: {tech.source}
                  </p>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Subdomain & Related-Domain Tech, Programming Language & CVE Matrix */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-accent" aria-hidden="true" />
              <CardTitle className="text-base">
                Subdomains &amp; Related Domains: Tech, Language &amp; CVE Matrix (
                {matrixRows.length})
              </CardTitle>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {batchScanning ? (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => abortRef.current?.abort()}
                >
                  <Square className="h-3.5 w-3.5 text-critical" />
                  Stop Scan ({batchProgress.done}/{batchProgress.total})
                </Button>
              ) : (
                <Button
                  type="button"
                  size="sm"
                  disabled={filteredMatrixRows.length === 0}
                  onClick={() => void handleBatchScanMatrix()}
                >
                  <Play className="h-3.5 w-3.5" />
                  Scan All Subdomains &amp; Related Hosts
                </Button>
              )}
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={matrixRows.length === 0}
                onClick={handleExportMatrixCsv}
              >
                <Download className="h-3.5 w-3.5" />
                Export CSV
              </Button>
            </div>
          </div>
          <CardDescription className="text-xs">
            Inspects every discovered subdomain, SAN sibling domain, and co-hosted domain for
            backend programming languages (PHP, ASP.NET, Node.js, Java, Python, Ruby), web
            servers/frameworks, and correlated CVEs via live HTTP headers, Shodan InternetDB CPEs,
            and NIST NVD / CIRCL.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
            <div className="flex flex-wrap gap-1.5">
              {(
                [
                  { id: 'all', label: `All Hosts (${matrixRows.length})` },
                  {
                    id: 'subdomains',
                    label: `Subdomains (${matrixRows.filter((r) => r.relation === 'Subdomain').length})`,
                  },
                  {
                    id: 'related',
                    label: `Related / Co-Hosted (${matrixRows.filter((r) => r.relation === 'Related SAN Domain' || r.relation === 'Co-Hosted Domain').length})`,
                  },
                  {
                    id: 'with_cves',
                    label: `With CVEs (${matrixRows.filter((r) => r.cves.length > 0).length})`,
                  },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setMatrixFilter(tab.id)}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                    matrixFilter === tab.id
                      ? 'border-accent bg-accent/15 text-accent'
                      : 'border-border bg-surface text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
            <input
              type="text"
              value={matrixQuery}
              onChange={(e) => setMatrixQuery(e.target.value)}
              placeholder="Filter host, IP, language, tech, CVE..."
              aria-label="Filter host technology and CVE matrix"
              className="w-full md:w-72 rounded-md border border-border bg-background px-3 py-1.5 text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            />
          </div>

          {filteredMatrixRows.length === 0 ? (
            <p className="text-muted-foreground">
              No matching subdomains or related domains found.
            </p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full text-left border-collapse">
                <thead className="bg-surface text-muted-foreground">
                  <tr>
                    <th className="p-2.5 font-medium">Host &amp; Relation</th>
                    <th className="p-2.5 font-medium">Language / Runtime</th>
                    <th className="p-2.5 font-medium">Technologies &amp; Stack</th>
                    <th className="p-2.5 font-medium">Correlated CVEs</th>
                    <th className="p-2.5 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border bg-background/50 align-top">
                  {filteredMatrixRows.map((row) => (
                    <tr key={row.host}>
                      <td className="p-2.5 space-y-1 min-w-[180px]">
                        <div className="font-mono font-semibold text-foreground break-all">
                          {row.host}
                        </div>
                        <div className="flex flex-wrap gap-1">
                          <Badge>{row.relation}</Badge>
                          {row.resolvedIps.slice(0, 2).map((ip) => (
                            <span
                              key={ip}
                              className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                            >
                              {ip}
                            </span>
                          ))}
                        </div>
                        {row.statusLine && (
                          <p className="text-[10px] text-muted-foreground">{row.statusLine}</p>
                        )}
                      </td>
                      <td className="p-2.5 min-w-[130px]">
                        {row.languages.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {row.languages.map((lang) => (
                              <Badge key={lang} variant="accent">
                                {lang}
                              </Badge>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">
                            {row.headerSource ? 'Not exposed' : '—'}
                          </span>
                        )}
                      </td>
                      <td className="p-2.5 min-w-[190px]">
                        {row.technologies.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {row.technologies.slice(0, 6).map((t) => (
                              <span
                                key={`${t.name}-${t.version ?? ''}`}
                                className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[11px] text-foreground"
                                title={`${t.source}: ${t.evidence}`}
                              >
                                {t.name}
                                {t.version ? ` ${t.version}` : ''}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">
                            {row.status === 'scanned'
                              ? 'None detected'
                              : 'Awaiting live header scan'}
                          </span>
                        )}
                      </td>
                      <td className="p-2.5 min-w-[200px]">
                        {row.cves.length > 0 ? (
                          <div className="space-y-1">
                            {row.cves.slice(0, 5).map((c) => (
                              <div key={c.cve} className="text-[11px]">
                                <a
                                  href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.cve)}`}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="font-mono font-semibold text-warning hover:underline"
                                >
                                  {c.cve}
                                </a>
                                {c.cvss !== undefined && (
                                  <span className="text-muted-foreground"> (CVSS {c.cvss})</span>
                                )}
                                {c.product && (
                                  <span className="text-muted-foreground"> • {c.product}</span>
                                )}
                              </div>
                            ))}
                            {row.cves.length > 5 && (
                              <span className="text-[10px] text-muted-foreground">
                                +{row.cves.length - 5} more CVEs
                              </span>
                            )}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">None indexed</span>
                        )}
                      </td>
                      <td className="p-2.5 space-y-1.5 min-w-[125px]">
                        <div>
                          <Badge
                            variant={
                              row.status === 'scanned'
                                ? 'clean'
                                : row.status === 'scanning'
                                  ? 'warning'
                                  : row.status === 'error'
                                    ? 'problem'
                                    : 'unknown'
                            }
                          >
                            {row.headerSource
                              ? row.headerSource
                                  .replace(' HTTP Headers', '')
                                  .replace(' HTTP Probe', '')
                              : row.status === 'scanned'
                                ? 'IP Enriched'
                                : row.status === 'scanning'
                                  ? 'Scanning...'
                                  : row.status === 'error'
                                    ? 'Unavailable'
                                    : 'Pending'}
                          </Badge>
                        </div>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          className="h-7 px-2 text-[11px]"
                          disabled={row.status === 'scanning' || batchScanning}
                          onClick={() => void handleScanSingleHost(row.host)}
                        >
                          {row.status === 'scanning' ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Play className="h-3 w-3" />
                          )}
                          Scan Host
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Interactive Live & Lab Header & CVE Scanner */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-accent" aria-hidden="true" />
              <CardTitle className="text-base">
                HTTP Header Fingerprint &amp; CVE Lookup Lab
              </CardTitle>
            </div>
            {liveHeaders?.rawHeaders ? (
              <Badge variant="clean">Auto-Fetched ({liveHeaders.source})</Badge>
            ) : (
              <Badge variant="warning">Manual Paste / Test Fixture Ready</Badge>
            )}
          </div>
          <CardDescription className="text-xs">
            {liveHeaders?.rawHeaders
              ? `Live response headers were retrieved automatically via ${liveHeaders.source} (${liveHeaders.statusLine ?? 'HTTP Response'}) and correlated with NIST NVD & CIRCL CVEs. You can also paste custom headers or run test fixtures below.`
              : 'Live remote header collection unavailable for this host; paste captured headers from DevTools or load the built-in test headers for local NIST NVD & CIRCL CVE matching.'}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          {liveHeaders?.missingSecurityHeaders && liveHeaders.missingSecurityHeaders.length > 0 && (
            <div className="rounded-md border border-warning/40 bg-warning/5 px-3 py-2 text-warning">
              <strong>Live Header Audit ({liveHeaders.source}):</strong> Missing recommended headers
              — {liveHeaders.missingSecurityHeaders.join(', ')}
            </div>
          )}
          <textarea
            value={rawHeaders}
            onChange={(e) => setRawHeaders(e.target.value)}
            rows={5}
            placeholder="Paste HTTP response headers here (e.g. Server: nginx/1.18.0)..."
            aria-label="HTTP response headers input for technology fingerprinting"
            className="w-full rounded-lg border border-border bg-background p-3 font-mono text-xs text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          />
          <div className="flex flex-wrap gap-2">
            {liveHeaders?.rawHeaders && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => {
                  setRawHeaders(liveHeaders.rawHeaders);
                  void runHeaderCveScan(liveHeaders.rawHeaders);
                }}
              >
                Scan Live Server Headers
              </Button>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                setRawHeaders(FAKE_TEST_HTTP_HEADERS);
                void runHeaderCveScan(FAKE_TEST_HTTP_HEADERS);
              }}
            >
              Load Fake Test Headers &amp; Scan
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={!rawHeaders.trim() || scanningHeaders}
              onClick={() => void runHeaderCveScan(rawHeaders)}
            >
              {scanningHeaders ? 'Querying NVD / CIRCL CVE...' : 'Detect Tech & Match CVEs'}
            </Button>
          </div>

          {headerMatches.length > 0 && (
            <div className="space-y-2 pt-2">
              {missingHeaders.length > 0 && (
                <p className="text-warning">
                  Missing recommended security headers in input: {missingHeaders.join(', ')}
                </p>
              )}
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {headerMatches.map((m) => (
                  <div
                    key={`${m.name}-${m.version ?? ''}`}
                    className="rounded-lg border border-border bg-surface p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-foreground">
                        {m.name}
                        {m.version ? ` ${m.version}` : ''}
                      </span>
                      <Badge>{m.category}</Badge>
                    </div>
                    <p className="font-mono text-[11px] text-muted-foreground">
                      {m.headerEvidence}
                    </p>
                    {m.cves && m.cves.length > 0 && (
                      <div className="space-y-1 border-t border-border pt-1.5">
                        <p className="font-semibold text-warning">
                          Latest Product CVEs (NIST NVD / CIRCL):
                        </p>
                        {m.cves.map((c) => (
                          <p key={c.cve} className="text-[11px] text-muted-foreground">
                            <span className="font-mono text-accent">{c.cve}</span>
                            {c.cvss !== undefined ? ` (CVSS ${c.cvss})` : ''} —{' '}
                            {c.summary ?? 'Refer to NVD advisory.'}
                          </p>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export function ExternalRelationshipsSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>External Technical Relationships</CardTitle>
        <CardDescription>
          Observed technical infrastructure dependencies (DNS, cloud, CDN, CAs, email, SaaS
          verification). Technical dependencies do not represent confirmed commercial partnerships.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {analysis.externalRelationships.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No external technical dependencies identified.
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {analysis.externalRelationships.map((rel) => (
              <div
                key={`${rel.role}-${rel.entity}`}
                className="rounded-lg border border-border bg-surface p-3.5 text-xs space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-foreground text-sm">{rel.entity}</span>
                  <Badge>{rel.role}</Badge>
                </div>
                <p className="text-muted-foreground">{rel.evidence}</p>
                <p className="text-[11px] text-muted-foreground">
                  Confidence: {rel.confidence} • Source: {rel.source}
                </p>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function ThreatIntelSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const threats = analysis.threats.value ?? [];
  const confirmed = threats.filter((t) => t.classification === 'confirmed');
  const indicators = threats.filter((t) => t.classification === 'indicator');

  return (
    <Card>
      <CardHeader>
        <CardTitle>Threat Intelligence</CardTitle>
        <CardDescription>
          Strictly separates confirmed findings from unconfirmed community indicators. Source:{' '}
          {analysis.threats.source}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {analysis.threats.status === 'error' ? (
          <UnavailableNotice source={analysis.threats.source} error={analysis.threats.error} />
        ) : threats.length === 0 ? (
          <div className="rounded-lg border border-success/30 bg-success/5 p-4 text-sm text-foreground">
            No phishing, malware, or abuse reports returned by queried keyless public sources.
          </div>
        ) : (
          <div className="space-y-4">
            {confirmed.length > 0 && (
              <div className="space-y-2">
                <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase text-critical">
                  <ShieldAlert className="h-4 w-4" /> Confirmed Findings ({confirmed.length})
                </h4>
                {confirmed.map((item) => (
                  <div
                    key={item.id}
                    className="rounded-lg border border-critical/40 bg-critical/5 p-3.5 text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-foreground">{item.title}</span>
                      <Badge variant="problem">Confirmed • {item.category}</Badge>
                    </div>
                    <p className="text-muted-foreground">{item.description}</p>
                    <p className="text-[11px] text-muted-foreground">Source: {item.source}</p>
                  </div>
                ))}
              </div>
            )}

            {indicators.length > 0 && (
              <div className="space-y-2">
                <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase text-warning">
                  <AlertTriangle className="h-4 w-4" /> Potential / Community Indicators (
                  {indicators.length})
                </h4>
                {indicators.map((item) => (
                  <div
                    key={item.id}
                    className="rounded-lg border border-warning/40 bg-surface p-3.5 text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-foreground">{item.title}</span>
                      <Badge variant="warning">Indicator • {item.category}</Badge>
                    </div>
                    <p className="text-muted-foreground">{item.description}</p>
                    <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                      <span>Source: {item.source}</span>
                      {item.referenceUrl && (
                        <a
                          href={item.referenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-accent hover:underline"
                        >
                          Reference <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function ExposureSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const {
    openServices,
    danglingSubdomains,
    securityPostureWarnings,
    unavailableChecks,
    originExposureClues,
  } = analysis.exposure;

  const behindCdn = analysis.technologies.some((t) => t.category === 'CDN' || t.category === 'WAF');
  const shodanSslPivotUrl = sanitizeExternalUrl(
    `https://www.shodan.io/search?query=${encodeURIComponent(`ssl:"${analysis.target.normalized}" -org:"Cloudflare"`)}`,
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle>Passive Exposure &amp; Origin Intelligence</CardTitle>
        <CardDescription>
          Passive datasets only (CDN/Cloudflare origin leaks, Shodan InternetDB, MDN Observatory,
          dangling CNAME checks). Zero active port scanning or intrusive probing.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        <div
          className={`rounded-lg border p-3.5 space-y-2 ${
            originExposureClues.length > 0
              ? 'border-warning/40 bg-warning/5'
              : 'border-border bg-surface'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p
              className={`font-semibold ${
                originExposureClues.length > 0 ? 'text-warning' : 'text-foreground'
              }`}
            >
              CDN / Cloudflare Origin IP Exposure Check ({originExposureClues.length} candidate
              {originExposureClues.length === 1 ? '' : 's'})
            </p>
            <div className="flex items-center gap-2">
              <Badge variant={behindCdn ? 'accent' : 'unknown'}>
                {behindCdn ? 'Behind CDN / WAF' : 'Direct / Non-CDN Primary IP'}
              </Badge>
              {shodanSslPivotUrl && (
                <a
                  href={shodanSslPivotUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-accent hover:underline"
                >
                  Shodan SSL Pivot <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </div>
          </div>

          {originExposureClues.length > 0 ? (
            <div className="space-y-2">
              {originExposureClues.map((clue) => (
                <div
                  key={`${clue.indicator}-${clue.ip}`}
                  className="rounded border border-border bg-background/70 p-2.5 space-y-0.5"
                >
                  <p className="text-foreground">
                    <strong>{clue.indicator}</strong> → <IocPivotLink target={clue.ip} />
                  </p>
                  <p className="text-muted-foreground">{clue.evidence}</p>
                </div>
              ))}
            </div>
          ) : behindCdn ? (
            <p className="text-muted-foreground">
              Target is fronted by a CDN/WAF, and no unproxied origin IP leaks were observed across
              resolved subdomains, MX records, SPF <code>ip4:</code> records, or OTX historical
              passive DNS. Origin servers cannot be enumerated passively when all DNS records are
              cleanly proxied without paid historical/cert-hash scanners (e.g. Shodan/Censys SSL
              search).
            </p>
          ) : (
            <p className="text-muted-foreground">
              Primary IP is not fronted by a detected CDN/WAF proxy — the direct hosting IPs are
              already visible in IP Intelligence and Overview.
            </p>
          )}
        </div>

        {danglingSubdomains.length > 0 && (
          <div className="rounded-lg border border-warning/40 bg-warning/5 p-3.5 space-y-1.5">
            <p className="font-semibold text-warning">Potential Dangling DNS Indicators</p>
            {danglingSubdomains.map((d) => (
              <p key={d.hostname} className="text-foreground">
                <span className="font-mono">{d.hostname}</span>: {d.danglingIndicator}
              </p>
            ))}
          </div>
        )}

        {securityPostureWarnings.length > 0 && (
          <div className="rounded-lg border border-border bg-surface p-3.5 space-y-1.5">
            <p className="font-semibold text-foreground">Observed Security Posture Signals</p>
            {securityPostureWarnings.map((w) => (
              <p key={w} className="text-muted-foreground">
                • {w}
              </p>
            ))}
          </div>
        )}

        <div className="rounded-lg border border-border bg-surface p-3.5 space-y-2">
          <p className="font-semibold text-foreground">
            Passively Indexed Open Ports &amp; CPEs (Shodan InternetDB)
          </p>
          {openServices.length === 0 ? (
            <p className="text-muted-foreground">No passively indexed open ports found.</p>
          ) : (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {openServices.map((svc) => (
                <div
                  key={`${svc.ip}:${svc.port}`}
                  className="rounded border border-border bg-background p-2.5"
                >
                  <p className="font-mono text-foreground font-semibold">
                    {svc.ip}:{svc.port}
                  </p>
                  {svc.cves.length > 0 && (
                    <div className="mt-1 space-y-0.5 text-warning">
                      {svc.cves.slice(0, 6).map((cve) => {
                        const enr = analysis.cveEnrichments[cve];
                        return (
                          <p key={cve}>
                            {cve}
                            {enr?.epssScore !== undefined
                              ? ` (EPSS ${(enr.epssScore * 100).toFixed(2)}%)`
                              : ''}
                          </p>
                        );
                      })}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-border bg-background p-3 text-muted-foreground space-y-1">
          <p className="font-semibold text-foreground flex items-center gap-1.5">
            <Info className="h-3.5 w-3.5 text-accent" /> Browser Passive Boundaries
          </p>
          {unavailableChecks.map((u) => (
            <p key={u}>• {u}</p>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

export function HistoricalSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const events = analysis.historical.value ?? [];
  return (
    <Card>
      <CardHeader>
        <CardTitle>Historical Intelligence Timeline</CardTitle>
        <CardDescription>
          Historical observations (CT logs, OTX Passive DNS, RIPEstat BGP routing history) are
          strictly separated from current state and must not be interpreted as currently active.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {events.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No historical events retrieved from public feeds.
          </p>
        ) : (
          <div className="space-y-2.5">
            {events.slice(0, 40).map((ev, idx) => (
              <div
                key={`${ev.category}-${ev.timestamp}-${idx}`}
                className="rounded-lg border border-border bg-surface p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Badge>{ev.category} (Historical)</Badge>
                  <span className="font-mono text-muted-foreground">
                    {ev.timestamp.slice(0, 10)}
                  </span>
                </div>
                <p className="mt-1.5 text-foreground font-medium">{ev.summary}</p>
                {ev.details && (
                  <p className="mt-0.5 text-muted-foreground break-all">{ev.details}</p>
                )}
                <div className="mt-1 flex items-center justify-between text-[11px] text-muted-foreground">
                  <span>Source: {ev.source}</span>
                  {ev.referenceUrl && (
                    <a
                      href={ev.referenceUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-accent hover:underline"
                    >
                      Snapshot <ExternalLink className="h-3 w-3" />
                    </a>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function PqcReadinessSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const pqc = analysis.pqcReadiness;
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <KeyRound className="h-5 w-5 text-accent" aria-hidden="true" />
          <CardTitle>Post-Quantum Cryptography (PQC) Readiness</CardTitle>
        </div>
        <CardDescription>
          Evaluates observable PQC signals and provides client-side FIPS 204 (ML-DSA-65) report
          integrity signing via @noble/post-quantum.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="rounded-lg border border-border bg-surface p-3.5">
            <p className="text-muted-foreground">InternetDB PQC Tag</p>
            <div className="mt-1.5">
              <Badge variant={pqc.shodanPqcTagged ? 'clean' : 'unknown'}>
                {pqc.shodanPqcTagged ? 'Observed' : 'Not Tagged'}
              </Badge>
            </div>
          </div>
          <div className="rounded-lg border border-border bg-surface p-3.5">
            <p className="text-muted-foreground">DNSSEC Algorithm Posture</p>
            <div className="mt-1.5">
              <Badge
                variant={
                  pqc.dnssecModernCrypto === true
                    ? 'clean'
                    : pqc.dnssecModernCrypto === false
                      ? 'warning'
                      : 'unknown'
                }
              >
                {pqc.dnssecModernCrypto === true
                  ? 'Modern ECDSA/SHA-256+'
                  : pqc.dnssecModernCrypto === false
                    ? 'Legacy SHA-1'
                    : 'Unknown'}
              </Badge>
            </div>
          </div>
          <div className="rounded-lg border border-border bg-surface p-3.5">
            <p className="text-muted-foreground">Client Report Signing</p>
            <div className="mt-1.5">
              <Badge variant="accent">{pqc.clientReportSigning}</Badge>
            </div>
          </div>
        </div>

        <div className="rounded-lg border border-border bg-background/70 p-3 text-muted-foreground space-y-1">
          {pqc.notes.map((n) => (
            <p key={n}>• {n}</p>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

export function BreachHistorySection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const breaches = analysis.breaches.value ?? [];
  const emailExposures = analysis.emailExposures ?? [];
  const compromisedIps = (analysis.ips.value ?? []).filter((ip) =>
    ip.tags.some((t) => /compromised|malware|botnet|scanner/i.test(t)),
  );

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-5 w-5 text-warning" aria-hidden="true" />
          <CardTitle>Historical Breach &amp; Compromise Check</CardTitle>
        </div>
        <CardDescription>
          Automatically queries Have I Been Pwned public breach incidents, XposedOrNot role/SOA
          email breach records, AlienVault OTX indicators, and Shodan InternetDB infrastructure
          tags.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        {analysis.target.kind !== 'domain' ? (
          <p className="text-sm text-muted-foreground">
            Public domain breach catalog matching applies to domain targets.
          </p>
        ) : analysis.breaches.status === 'error' ? (
          <UnavailableNotice source={analysis.breaches.source} error={analysis.breaches.error} />
        ) : breaches.length === 0 ? (
          <div className="rounded-lg border border-success/30 bg-success/5 p-4 text-sm text-foreground">
            No public data breach recorded for <strong>{analysis.target.apexDomain}</strong> in the
            Have I Been Pwned public breaches catalog.
          </div>
        ) : (
          <div className="space-y-3">
            {breaches.map((b) => (
              <div
                key={b.name}
                className="rounded-lg border border-critical/40 bg-critical/5 p-4 space-y-1.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-foreground">{b.title}</span>
                  <div className="flex items-center gap-1.5">
                    <Badge variant="problem">Breach Date: {b.breachDate}</Badge>
                    {b.pwnCount !== undefined && (
                      <Badge>{b.pwnCount.toLocaleString()} accounts</Badge>
                    )}
                  </div>
                </div>
                {b.description && <p className="text-muted-foreground">{b.description}</p>}
                {b.dataClasses.length > 0 && (
                  <p className="text-foreground">
                    <strong>Exposed Data Classes:</strong> {b.dataClasses.join(', ')}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}

        {compromisedIps.length > 0 && (
          <div className="rounded-lg border border-warning/40 bg-warning/5 p-3 space-y-1">
            <p className="font-semibold text-warning">
              Shodan InternetDB Compromise Tags Observed ({compromisedIps.length})
            </p>
            {compromisedIps.map((ip) => (
              <p key={ip.ip} className="font-mono text-foreground">
                {ip.ip} — Tags: {ip.tags.join(', ')}
              </p>
            ))}
          </div>
        )}

        {emailExposures.length > 0 && (
          <div className="rounded-lg border border-border bg-surface p-3.5 space-y-2">
            <p className="font-semibold text-foreground">
              Automated Email Exposure Check (XposedOrNot Public API)
            </p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {emailExposures.map((item) => (
                <div
                  key={item.email}
                  className="rounded border border-border bg-background p-2.5 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-foreground break-all">{item.email}</span>
                    <Badge variant={item.exposed ? 'problem' : item.error ? 'unknown' : 'clean'}>
                      {item.exposed ? 'Exposed' : item.error ? 'Unavailable' : 'Clean'}
                    </Badge>
                  </div>
                  {item.exposed && item.breaches.length > 0 && (
                    <p className="text-[11px] text-warning">
                      Breaches: {item.breaches.slice(0, 6).join(', ')}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="rounded-lg border border-border bg-surface p-3 text-muted-foreground space-y-1">
          <p className="font-semibold text-foreground">Serverless Breach Check Limitations</p>
          <p>
            • Automated email checks cover discovered SOA/DNS and common role addresses via
            XposedOrNot; full organization-wide mailbox dumps (HIBP Enterprise Domain Search,
            DeHashed, IntelX) require private API keys and are excluded in browser-only mode.
          </p>
          <p>
            • Web defacement archives (Zone-H) do not expose a CORS-enabled public API for browser
            clients.
          </p>
        </div>
      </CardContent>
    </Card>
  );
}

/*
 * Automated Distributed Checks, GitHub Code Search, XposedOrNot & OSINT Framework Pivots
 * Inspired by:
 * - https://github.com/jsdelivr/globalping (jsDelivr Globalping)
 * - https://github.com/XposedOrNot/XposedOrNot-API (MIT)
 * - https://github.com/lockfale/OSINT-Framework (MIT)
 * - https://github.com/opsdisk/pagodo (GPL-3.0, concept-only dork templates rewritten from scratch)
 * Uses CORS-enabled APIs automatically and never bypasses CAPTCHAs.
 */
export function ReconToolsSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  const target = analysis.target.normalized;
  const isDomain = analysis.target.kind === 'domain';
  const [copiedQuery, setCopiedQuery] = useState<string | null>(null);
  const [secretInput, setSecretInput] = useState('');
  const [distReport, setDistReport] = useState<DistributedCheckReport | null>(
    analysis.distributedChecks ?? null,
  );
  const [runningDistType, setRunningDistType] = useState<string | null>(null);
  const [hibpRes, setHibpRes] = useState<{
    checked: boolean;
    count: number;
    prefix: string;
    error?: string;
  } | null>(null);

  useEffect(() => {
    if (analysis.distributedChecks) {
      setDistReport((prev) => prev ?? analysis.distributedChecks ?? null);
    }
  }, [analysis.distributedChecks]);

  const handleRunDistributedProbe = async (checkType: 'http' | 'ping' | 'dns' | 'tcp') => {
    setRunningDistType(checkType);
    try {
      const report = await runDistributedNetworkCheck(target, checkType);
      setDistReport(report);
    } finally {
      setRunningDistType(null);
    }
  };

  const dorks = isDomain
    ? [
        {
          category: 'Exposed Documents',
          query: `site:${target} filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv`,
        },
        {
          category: 'Sensitive Config & Backups',
          query: `site:${target} ext:env OR ext:yml OR ext:sql OR ext:bak OR ext:log`,
        },
        {
          category: 'Admin & Login Portals',
          query: `site:${target} inurl:admin OR inurl:login OR inurl:portal OR inurl:dashboard`,
        },
        {
          category: 'Directory Listings',
          query: `site:${target} intitle:"index of" OR "Parent Directory"`,
        },
        {
          category: 'Code & Secret Leaks (GitHub)',
          query: `"${target}" (password OR secret OR api_key OR token) site:github.com`,
        },
      ]
    : [
        {
          category: 'Reverse References',
          query: `"${target}" -site:shodan.io`,
        },
      ];

  const osintTree = [
    {
      branch: 'Auto-Collected In-App (Live CORS APIs)',
      links: [
        {
          label: `Certificate Transparency (${(analysis.certificates.value ?? []).length} certs)`,
          url: `https://crt.sh/?q=${encodeURIComponent(target)}`,
          autoBadge: 'Auto',
        },
        {
          label: `IP / ASN / BGP Routing (${(analysis.ips.value ?? []).length} IPs)`,
          url: `https://stat.ripe.net/app/launchpad/${encodeURIComponent(target)}`,
          autoBadge: 'Auto',
        },
        {
          label: `Shodan InternetDB Tags & Ports`,
          url: `https://www.shodan.io/search?query=${encodeURIComponent(target)}`,
          autoBadge: 'Auto',
        },
        {
          label: `AlienVault OTX Threat Pulses (${(analysis.threats.value ?? []).length})`,
          url: `https://otx.alienvault.com/indicator/${isDomain ? 'domain' : 'ip'}/${encodeURIComponent(target)}`,
          autoBadge: 'Auto',
        },
      ],
    },
    {
      branch: 'External Portals (No Browser CORS)',
      links: [
        {
          label: 'ViewDNS Reverse / Info',
          url: `https://viewdns.info/reverseip/?host=${encodeURIComponent(target)}&t=1`,
          autoBadge: 'External',
        },
        {
          label: 'Robtex / DNS Dump',
          url: `https://www.robtex.com/dns-lookup/${encodeURIComponent(target)}`,
          autoBadge: 'External',
        },
        {
          label: 'BGP.he.net Routing',
          url: `https://bgp.he.net/dns/${encodeURIComponent(target)}`,
          autoBadge: 'External',
        },
        {
          label: 'URLScan.io Public Search',
          url: `https://urlscan.io/search/#${encodeURIComponent(target)}`,
          autoBadge: 'External',
        },
      ],
    },
  ];

  const handleCopy = (q: string) => {
    if (typeof navigator !== 'undefined' && 'clipboard' in navigator) {
      void navigator.clipboard.writeText(q);
    }
    setCopiedQuery(q);
    setTimeout(() => setCopiedQuery(null), 1500);
  };

  const handleHibpCheck = async () => {
    if (!secretInput) return;
    const out = await checkHibpPwnedHashRange(secretInput);
    setHibpRes({ checked: true, count: out.count, prefix: out.prefix, error: out.error });
  };

  const publicMentions = analysis.publicMentions ?? [];
  const emailExposures = analysis.emailExposures ?? [];

  return (
    <div className="space-y-6 text-xs">
      {/* Live Global Distributed Checks (Check-Host JSON + Globalping) */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-accent" aria-hidden="true" />
              <CardTitle className="text-base">
                Global Distributed Checks (Check-Host.net &amp; Globalping Live)
              </CardTitle>
            </div>
            {distReport && <Badge variant="clean">{distReport.provider}</Badge>}
          </div>
          <CardDescription className="text-xs">
            Automatically executes live multi-region checks directly from your browser via{' '}
            <code>Check-Host.net JSON API</code> with <code>jsDelivr Globalping API</code> fallback.
            Switch probe types below anytime without leaving DomainScope.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-2">
            {(['http', 'ping', 'dns', 'tcp'] as const).map((probeType) => (
              <Button
                key={probeType}
                type="button"
                size="sm"
                variant={distReport?.checkType === probeType ? 'default' : 'outline'}
                disabled={runningDistType !== null}
                onClick={() => void handleRunDistributedProbe(probeType)}
              >
                {runningDistType === probeType ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Globe className="h-3.5 w-3.5" />
                )}
                Run Live {probeType.toUpperCase()}
              </Button>
            ))}
            {distReport?.reportUrl && sanitizeExternalUrl(distReport.reportUrl) && (
              <Button asChild size="sm" variant="ghost">
                <a
                  href={sanitizeExternalUrl(distReport.reportUrl) ?? undefined}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Check-Host Full Report <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </Button>
            )}
          </div>

          {!distReport ? (
            <p className="text-muted-foreground">
              Click any live probe above or wait for the initial distributed telemetry check.
            </p>
          ) : distReport.nodes.length === 0 ? (
            <p className="text-warning">
              {distReport.error ?? 'No distributed probe telemetry returned for this target.'}
            </p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full text-left border-collapse">
                <thead className="bg-surface text-muted-foreground">
                  <tr>
                    <th className="p-2.5 font-medium">Node</th>
                    <th className="p-2.5 font-medium">Location</th>
                    <th className="p-2.5 font-medium">Result</th>
                    <th className="p-2.5 font-medium">Latency</th>
                    <th className="p-2.5 font-medium">Resolved IP</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border bg-background/50">
                  {distReport.nodes.map((node) => (
                    <tr key={node.node}>
                      <td className="p-2.5 font-mono text-foreground">{node.node}</td>
                      <td className="p-2.5 text-muted-foreground">
                        {[node.city, node.country].filter(Boolean).join(', ') || 'Global Node'}
                      </td>
                      <td className="p-2.5">
                        <Badge
                          variant={
                            node.ok === true ? 'clean' : node.ok === false ? 'problem' : 'unknown'
                          }
                        >
                          {node.statusLabel}
                        </Badge>
                      </td>
                      <td className="p-2.5 font-mono text-foreground">
                        {node.latencyMs !== undefined ? `${node.latencyMs} ms` : '—'}
                      </td>
                      <td className="p-2.5 font-mono text-muted-foreground">
                        {node.resolvedAddress ?? '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Automated GitHub Public Search + Google Dorks Templates */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Search className="h-4 w-4 text-accent" aria-hidden="true" />
              <CardTitle className="text-base">
                Public Code Mentions (Auto) &amp; Google Dork Intelligence Templates
              </CardTitle>
            </div>
            <Badge variant="clean">{publicMentions.length} GitHub Repo Match(es)</Badge>
          </div>
          <CardDescription className="text-xs">
            Automatically searches GitHub public repositories referencing <code>{target}</code>{' '}
            without an API key. Google Search blocks automated browser scraping via CORS/CAPTCHA, so
            Google Dorks are also provided for one-click manual review.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="rounded-lg border border-border bg-surface p-3 space-y-2">
            <p className="font-semibold text-foreground">
              Automated GitHub Public Repository Mentions ({publicMentions.length})
            </p>
            {publicMentions.length === 0 ? (
              <p className="text-muted-foreground">
                No public GitHub repositories matched "{target}" in repo name/description search.
              </p>
            ) : (
              <div className="space-y-2">
                {publicMentions.map((repo) => {
                  const safeRepoUrl = sanitizeExternalUrl(repo.htmlUrl);
                  return (
                    <div
                      key={repo.fullName}
                      className="rounded border border-border bg-background p-2.5 flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <p className="font-mono font-semibold text-foreground">{repo.fullName}</p>
                        {repo.description && (
                          <p className="text-[11px] text-muted-foreground">{repo.description}</p>
                        )}
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <Badge>★ {repo.stars}</Badge>
                        {safeRepoUrl && (
                          <a
                            href={safeRepoUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-accent hover:underline"
                          >
                            View <ExternalLink className="h-3 w-3" />
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="space-y-2">
            {dorks.map((d) => {
              const searchUrl = sanitizeExternalUrl(
                `https://www.google.com/search?q=${encodeURIComponent(d.query)}`,
              );
              return (
                <div
                  key={d.category}
                  className="flex flex-col gap-2 rounded-lg border border-border bg-surface p-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="space-y-1 min-w-0">
                    <p className="font-semibold text-foreground">{d.category}</p>
                    <p className="font-mono text-muted-foreground break-all">{d.query}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      onClick={() => handleCopy(d.query)}
                    >
                      {copiedQuery === d.query ? (
                        <Check className="h-3.5 w-3.5 text-success" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      Copy
                    </Button>
                    {searchUrl && (
                      <Button asChild size="sm" variant="outline">
                        <a href={searchUrl} target="_blank" rel="noopener noreferrer">
                          Open Google <ExternalLink className="h-3 w-3" />
                        </a>
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* OSINT Framework Recon Tree */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-accent" aria-hidden="true" />
            <CardTitle className="text-base">
              OSINT Framework Pivots (Categorized Recon Tree)
            </CardTitle>
          </div>
          <CardDescription className="text-xs">
            Shows which OSINT Framework data sources DomainScope already fetches automatically
            versus CORS-restricted portals that open directly in your browser.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {osintTree.map((group) => (
            <div
              key={group.branch}
              className="rounded-lg border border-border bg-surface p-3.5 space-y-2"
            >
              <p className="font-semibold text-foreground">{group.branch}</p>
              <div className="flex flex-col gap-1.5">
                {group.links.map((l) => {
                  const safeHref = sanitizeExternalUrl(l.url);
                  if (!safeHref) return null;
                  return (
                    <a
                      key={l.label}
                      href={safeHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center justify-between gap-2 rounded border border-border bg-background px-2.5 py-1.5 text-accent hover:border-accent/50"
                    >
                      <span>{l.label}</span>
                      <span className="inline-flex items-center gap-1.5 shrink-0">
                        <Badge variant={l.autoBadge === 'Auto' ? 'clean' : 'unknown'}>
                          {l.autoBadge}
                        </Badge>
                        <ExternalLink className="h-3 w-3" />
                      </span>
                    </a>
                  );
                })}
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      {/* Automated Email Exposure (XposedOrNot) + HIBP k-Anonymity Password Range Check */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">HIBP k-Anonymity Credential Exposure Check</CardTitle>
          <CardDescription className="text-xs">
            Domain role emails are checked automatically via XposedOrNot below. For any specific
            password or API secret, only the first 5 characters of its SHA-1 hash leave your browser
            to query HIBP Pwned Passwords.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {emailExposures.length > 0 && (
            <div className="rounded-lg border border-border bg-surface p-3 space-y-2">
              <p className="font-semibold text-foreground">
                Automated Role &amp; SOA Email Checks (XposedOrNot)
              </p>
              <div className="flex flex-wrap gap-2">
                {emailExposures.map((item) => (
                  <span
                    key={item.email}
                    className="inline-flex items-center gap-1.5 rounded border border-border bg-background px-2 py-1 font-mono text-[11px]"
                  >
                    {item.email}
                    <Badge variant={item.exposed ? 'problem' : item.error ? 'unknown' : 'clean'}>
                      {item.exposed
                        ? `${item.breaches.length} Breach(es)`
                        : item.error
                          ? 'Err'
                          : 'Clean'}
                    </Badge>
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="password"
              value={secretInput}
              onChange={(e) => setSecretInput(e.target.value)}
              placeholder="Enter password/secret to check locally via k-Anonymity..."
              aria-label="Password or token to verify via HIBP k-Anonymity"
              className="flex-1 rounded-md border border-border bg-background px-3 py-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            />
            <Button type="button" size="sm" onClick={() => void handleHibpCheck()}>
              Check Hash Range
            </Button>
          </div>
          {hibpRes && (
            <div className="rounded-md border border-border bg-surface p-3">
              {hibpRes.error ? (
                <p className="text-warning">{hibpRes.error}</p>
              ) : hibpRes.count > 0 ? (
                <p className="text-critical">
                  Exposed: matched prefix {hibpRes.prefix} — seen{' '}
                  <strong>{hibpRes.count.toLocaleString()}</strong> times in breached corpora.
                </p>
              ) : (
                <p className="text-success">
                  Clean: prefix {hibpRes.prefix} returned 0 exact matches in HIBP Pwned Passwords.
                </p>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
