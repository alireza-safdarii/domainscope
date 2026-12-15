import {
  AlertTriangle,
  ArrowUpRight,
  ExternalLink,
  Info,
  KeyRound,
  ShieldAlert,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type { EmailAnalysisResult } from '@/modules/osint/email-analysis';
import type { DomainScopeAnalysis } from '@/types/intelligence';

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
          {mode === 'ip' ? 'IP Intelligence' : 'ASN & BGP Network Intelligence'}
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

              {mode === 'ip' ? (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-xs text-muted-foreground">
                  <p>
                    <strong className="text-foreground">Location:</strong>{' '}
                    {[ip.city, ip.region, ip.country].filter(Boolean).join(', ') || 'Unknown'}
                  </p>
                  <p>
                    <strong className="text-foreground">Organization / ISP:</strong>{' '}
                    {ip.organization ?? ip.isp ?? 'Unknown'}
                  </p>
                  <p>
                    <strong className="text-foreground">Reverse DNS (PTR):</strong>{' '}
                    {ip.reverseDns.length > 0 ? ip.reverseDns.join(', ') : 'None'}
                  </p>
                  <p>
                    <strong className="text-foreground">Passive Ports (InternetDB):</strong>{' '}
                    {ip.openPorts.length > 0 ? ip.openPorts.join(', ') : 'None indexed'}
                  </p>
                  <p>
                    <strong className="text-foreground">Tor Onionoo Status:</strong>{' '}
                    {ip.torRelay
                      ? `${ip.torRelay.running ? 'Active' : 'Inactive'} (${ip.torRelay.flags.join(', ') || 'Relay'})`
                      : 'Not listed as Tor relay'}
                  </p>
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

export function TechnologiesSection({ analysis }: { analysis: DomainScopeAnalysis }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Technology Intelligence (Passive Observations)</CardTitle>
        <CardDescription>
          Derived from DNS records, ASN/cloud ownership, CT logs, Shodan InternetDB CPEs, and MDN
          HTTP Observatory. Technology detection is not proof of a vulnerability.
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
                key={`${tech.category}-${tech.name}`}
                className="rounded-lg border border-border bg-surface p-3.5 text-xs space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-foreground text-sm">{tech.name}</span>
                  <Badge variant="accent">{tech.category}</Badge>
                </div>
                <p className="text-muted-foreground">{tech.evidence}</p>
                <p className="text-[11px] text-muted-foreground">
                  Confidence: {tech.confidence} • Source: {tech.source}
                </p>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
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

  return (
    <Card>
      <CardHeader>
        <CardTitle>Passive Exposure &amp; Origin Intelligence</CardTitle>
        <CardDescription>
          Passive datasets only (Shodan InternetDB, MDN Observatory, dangling CNAME checks, passive
          origin IP clues). Zero active port scanning or intrusive probing.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-xs">
        {originExposureClues.length > 0 && (
          <div className="rounded-lg border border-warning/40 bg-warning/5 p-3.5 space-y-2">
            <p className="font-semibold text-warning">
              Passive CDN Origin Exposure Clues ({originExposureClues.length})
            </p>
            {originExposureClues.map((clue) => (
              <div key={`${clue.indicator}-${clue.ip}`} className="space-y-0.5">
                <p className="text-foreground">
                  <strong>{clue.indicator}</strong> → <IocPivotLink target={clue.ip} />
                </p>
                <p className="text-muted-foreground">{clue.evidence}</p>
              </div>
            ))}
          </div>
        )}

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
