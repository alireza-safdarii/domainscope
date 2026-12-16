import { getDomain } from 'tldts';
import { queryCirclVendorProductCves } from '@/providers/enrichment';
import type {
  DistributedCheckNodeResult,
  DistributedCheckReport,
  DomainScopeAnalysis,
  EmailBreachExposure,
  GitHubRepoMention,
  HostTechCveEntry,
  IpIntelligenceData,
  LiveHttpHeaderSnapshot,
} from '@/types/intelligence';
import { parseHttpHeadersForTechnologies } from '@/providers/technology';
import { fetchJsonWithGuard, fetchTextWithGuard } from '@/utils/http';

/*
 * Browser-Native Automated OSINT Providers
 * Open-source inspiration & integrations:
 * - jsDelivr Globalping API: https://github.com/jsdelivr/globalping (MIT / Apache)
 * - XposedOrNot Public API: https://github.com/XposedOrNot/XposedOrNot-API (MIT)
 * - Web-Check header/fingerprint model: https://github.com/Lissy93/web-check (MIT)
 * All calls run strictly over CORS-enabled HTTPS APIs without private API keys or backend proxies.
 */

function cancellableDelay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    const tid = setTimeout(resolve, ms);
    signal?.addEventListener(
      'abort',
      () => {
        clearTimeout(tid);
        reject(new DOMException('Aborted', 'AbortError'));
      },
      { once: true },
    );
  });
}

interface CheckHostInitResponse {
  ok?: number;
  request_id?: string;
  permanent_link?: string;
  nodes?: Record<string, [string, string, string, string?, string?]>;
}

interface GlobalpingCreateResponse {
  id?: string;
}

interface GlobalpingMeasurementResponse {
  status?: string;
  results?: Array<{
    probe?: {
      continent?: string;
      country?: string;
      city?: string;
      asn?: number;
      network?: string;
    };
    result?: {
      status?: string;
      statusCode?: number;
      statusCodeName?: string;
      rawHeaders?: string;
      resolvedAddress?: string;
      timings?: { total?: number; dns?: number; tls?: number };
      stats?: { avg?: number; rcv?: number; total?: number };
      answers?: Array<{ name?: string; type?: string; value?: string }>;
    };
  }>;
}

async function runViaGlobalping(
  target: string,
  checkType: 'http' | 'ping' | 'dns' | 'tcp',
  signal?: AbortSignal,
): Promise<DistributedCheckReport> {
  const checkedAt = new Date().toISOString();
  const gpType = checkType === 'tcp' ? 'http' : checkType;
  const payload =
    gpType === 'http'
      ? {
          type: 'http',
          target,
          limit: 3,
          measurementOptions: {
            request: { method: 'HEAD', path: '/' },
          },
        }
      : gpType === 'dns'
        ? {
            type: 'dns',
            target,
            limit: 3,
            measurementOptions: { query: { type: 'A' } },
          }
        : {
            type: 'ping',
            target,
            limit: 3,
          };

  const created = await fetchJsonWithGuard<GlobalpingCreateResponse>(
    'https://api.globalping.io/v1/measurements',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload),
      timeoutMs: 6000,
      maxRetries: 0,
      signal,
    },
  );

  if (!created.ok || !created.data?.id) {
    return {
      checkType,
      target,
      provider: 'Globalping API',
      checkedAt,
      nodes: [],
      error: created.error ?? 'Globalping measurement creation failed.',
    };
  }

  let latest: GlobalpingMeasurementResponse | null = null;
  for (let i = 0; i < 3; i += 1) {
    await cancellableDelay(1200, signal).catch(() => undefined);
    if (signal?.aborted) break;
    const poll = await fetchJsonWithGuard<GlobalpingMeasurementResponse>(
      `https://api.globalping.io/v1/measurements/${encodeURIComponent(created.data.id)}`,
      { timeoutMs: 5500, maxRetries: 0, signal },
    );
    if (poll.ok && poll.data) {
      latest = poll.data;
      if (poll.data.status === 'finished') break;
    }
  }

  const nodes: DistributedCheckNodeResult[] = (latest?.results ?? []).map((item, idx) => {
    const r = item.result;
    const ok =
      r?.status === 'finished' && (gpType === 'http' ? typeof r.statusCode === 'number' : true);
    let statusLabel = r?.status ?? 'pending';
    let latencyMs: number | undefined;
    if (gpType === 'http' && typeof r?.statusCode === 'number') {
      statusLabel = `HTTP ${r.statusCode} ${r.statusCodeName ?? ''}`.trim();
      latencyMs = r.timings?.total;
    } else if (gpType === 'ping' && r?.stats) {
      statusLabel = `${r.stats.rcv ?? 0}/${r.stats.total ?? 3} packets`;
      latencyMs = typeof r.stats.avg === 'number' ? Math.round(r.stats.avg) : undefined;
    } else if (gpType === 'dns' && Array.isArray(r?.answers)) {
      statusLabel =
        r.answers
          .map((a) => a.value)
          .filter(Boolean)
          .slice(0, 2)
          .join(', ') || 'No answers';
    }

    return {
      node: item.probe?.network ?? `gp-node-${idx + 1}`,
      country: item.probe?.country,
      city: item.probe?.city,
      ok,
      statusLabel,
      latencyMs,
      resolvedAddress: r?.resolvedAddress,
    };
  });

  return {
    checkType,
    target,
    provider: 'Globalping API',
    checkedAt,
    nodes,
    error: nodes.length === 0 ? 'No Globalping probe telemetry returned in time.' : undefined,
  };
}

export async function runDistributedNetworkCheck(
  target: string,
  checkType: 'http' | 'ping' | 'dns' | 'tcp',
  signal?: AbortSignal,
): Promise<DistributedCheckReport> {
  const checkedAt = new Date().toISOString();
  const hostParam =
    checkType === 'http' ? `https://${target}` : checkType === 'tcp' ? `${target}:443` : target;

  const init = await fetchJsonWithGuard<CheckHostInitResponse>(
    `https://check-host.net/check-${checkType}?host=${encodeURIComponent(hostParam)}&max_nodes=4`,
    {
      headers: { Accept: 'application/json' },
      timeoutMs: 6500,
      maxRetries: 0,
      signal,
    },
  );

  if (init.ok && init.data?.ok === 1 && init.data.request_id) {
    const reqId = init.data.request_id;
    const nodeMeta = init.data.nodes ?? {};
    let resultMap: Record<string, unknown> = {};

    for (let i = 0; i < 2; i += 1) {
      await cancellableDelay(1600, signal).catch(() => undefined);
      if (signal?.aborted) break;
      const poll = await fetchJsonWithGuard<Record<string, unknown>>(
        `https://check-host.net/check-result/${encodeURIComponent(reqId)}`,
        { headers: { Accept: 'application/json' }, timeoutMs: 6000, maxRetries: 0, signal },
      );
      if (poll.ok && poll.data) {
        resultMap = poll.data;
        const doneCount = Object.values(resultMap).filter((v) => v !== null).length;
        if (doneCount >= Math.max(1, Object.keys(nodeMeta).length - 1)) break;
      }
    }

    const parsedNodes: DistributedCheckNodeResult[] = [];
    for (const [nodeId, rawVal] of Object.entries(resultMap)) {
      if (rawVal === null || !Array.isArray(rawVal) || rawVal.length === 0) continue;
      const meta = nodeMeta[nodeId];
      const country = meta?.[1];
      const city = meta?.[2];
      const entry = rawVal[0] as unknown;

      if (checkType === 'http' && Array.isArray(entry)) {
        const flag = Number(entry[0]);
        const secs = Number(entry[1]);
        const msg = String(entry[2] ?? '');
        const code = String(entry[3] ?? '');
        const ip = typeof entry[4] === 'string' ? entry[4] : undefined;
        parsedNodes.push({
          node: nodeId,
          country,
          city,
          ok: flag === 1,
          statusLabel: code ? `HTTP ${code} ${msg}`.trim() : msg || (flag === 1 ? 'OK' : 'Failed'),
          latencyMs: Number.isFinite(secs) ? Math.round(secs * 1000) : undefined,
          resolvedAddress: ip,
        });
      } else if (checkType === 'ping' && Array.isArray(entry)) {
        const samples = entry as Array<unknown[]>;
        const okSamples = samples.filter((s) => Array.isArray(s) && s[0] === 'OK');
        const avgMs =
          okSamples.length > 0
            ? Math.round(
                (okSamples.reduce((sum, s) => sum + Number(s[1] ?? 0), 0) / okSamples.length) *
                  1000,
              )
            : undefined;
        const ip =
          Array.isArray(samples[0]) && typeof samples[0][2] === 'string'
            ? samples[0][2]
            : undefined;
        parsedNodes.push({
          node: nodeId,
          country,
          city,
          ok: okSamples.length > 0,
          statusLabel: `${okSamples.length}/${samples.length} OK`,
          latencyMs: avgMs,
          resolvedAddress: ip,
        });
      } else if (checkType === 'tcp' && entry && typeof entry === 'object') {
        const tcp = entry as { time?: number; address?: string; error?: string };
        parsedNodes.push({
          node: nodeId,
          country,
          city,
          ok: !tcp.error,
          statusLabel: tcp.error ? `Closed/Filtered (${tcp.error})` : 'TCP 443 Open',
          latencyMs: typeof tcp.time === 'number' ? Math.round(tcp.time * 1000) : undefined,
          resolvedAddress: tcp.address,
        });
      } else if (checkType === 'dns' && entry && typeof entry === 'object') {
        const dnsRec = entry as { A?: string[]; AAAA?: string[] };
        const ips = [...(dnsRec.A ?? []), ...(dnsRec.AAAA ?? [])].slice(0, 3);
        parsedNodes.push({
          node: nodeId,
          country,
          city,
          ok: ips.length > 0,
          statusLabel: ips.length > 0 ? ips.join(', ') : 'No A/AAAA record',
          resolvedAddress: ips[0],
        });
      }
    }

    if (parsedNodes.length > 0) {
      return {
        checkType,
        target,
        provider: 'Check-Host.net JSON API',
        checkedAt,
        reportUrl: init.data.permanent_link ?? `https://check-host.net/check-report/${reqId}`,
        nodes: parsedNodes,
      };
    }
  }

  return runViaGlobalping(target, checkType, signal);
}

export async function fetchLiveHttpHeaders(
  targetDomainOrIp: string,
  signal?: AbortSignal,
  preferGlobalping = false,
): Promise<LiveHttpHeaderSnapshot> {
  const fetchedAt = new Date().toISOString();

  const tryHackerTarget = async (): Promise<LiveHttpHeaderSnapshot | null> => {
    const htRes = await fetchTextWithGuard(
      `https://api.hackertarget.com/httpheaders/?q=${encodeURIComponent(`https://${targetDomainOrIp}`)}`,
      { timeoutMs: 6500, maxRetries: 0, signal },
    );
    if (
      htRes.ok &&
      htRes.data &&
      !/^error\b/i.test(htRes.data.trim()) &&
      !/API count exceeded/i.test(htRes.data) &&
      htRes.data.includes(':')
    ) {
      const rawHeaders = htRes.data.trim().slice(0, 4000);
      const parsed = parseHttpHeadersForTechnologies(rawHeaders);
      const statusLine = rawHeaders.split(/\r?\n/)[0]?.trim();
      return {
        rawHeaders,
        source: 'HackerTarget HTTP Headers',
        fetchedAt,
        statusLine,
        missingSecurityHeaders: parsed.missingSecurityHeaders,
      };
    }
    return null;
  };

  const tryGlobalping = async (): Promise<LiveHttpHeaderSnapshot | null> => {
    const gpCreate = await fetchJsonWithGuard<GlobalpingCreateResponse>(
      'https://api.globalping.io/v1/measurements',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          type: 'http',
          target: targetDomainOrIp,
          limit: 1,
          measurementOptions: { request: { method: 'HEAD', path: '/' } },
        }),
        timeoutMs: 6000,
        maxRetries: 0,
        signal,
      },
    );
    if (gpCreate.ok && gpCreate.data?.id) {
      for (let i = 0; i < 2; i += 1) {
        await cancellableDelay(1100, signal).catch(() => undefined);
        if (signal?.aborted) break;
        const gpPoll = await fetchJsonWithGuard<GlobalpingMeasurementResponse>(
          `https://api.globalping.io/v1/measurements/${encodeURIComponent(gpCreate.data.id)}`,
          { timeoutMs: 5500, maxRetries: 0, signal },
        );
        const first = gpPoll.data?.results?.[0]?.result;
        if (gpPoll.ok && gpPoll.data?.status === 'finished' && first?.rawHeaders) {
          const parsed = parseHttpHeadersForTechnologies(first.rawHeaders);
          return {
            rawHeaders: first.rawHeaders.slice(0, 4000),
            source: 'Globalping HTTP Probe',
            fetchedAt,
            statusLine:
              typeof first.statusCode === 'number'
                ? `HTTP ${first.statusCode} ${first.statusCodeName ?? ''}`.trim()
                : undefined,
            missingSecurityHeaders: parsed.missingSecurityHeaders,
          };
        }
      }
    }
    return null;
  };

  if (preferGlobalping) {
    const gp = await tryGlobalping();
    if (gp) return gp;
    const ht = await tryHackerTarget();
    if (ht) return ht;
  } else {
    const ht = await tryHackerTarget();
    if (ht) return ht;
    const gp = await tryGlobalping();
    if (gp) return gp;
  }

  return {
    rawHeaders: '',
    source: 'HackerTarget / Globalping',
    fetchedAt,
    missingSecurityHeaders: [],
    error: 'Could not fetch live HTTP headers for this target.',
  };
}

interface NvdApiV2Response {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      metrics?: {
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
        cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
        cvssMetricV2?: Array<{ cvssData?: { baseScore?: number } }>;
      };
    };
  }>;
}

function cpe22To23(cpe22: string): string | null {
  if (!cpe22.startsWith('cpe:/')) return null;
  const parts = cpe22.slice(5).split(':');
  const part = parts[0] || 'a';
  const vendor = parts[1] || '*';
  const product = parts[2] || '*';
  const version = parts[3] || '*';
  return `cpe:2.3:${part}:${vendor}:${product}:${version}:*:*:*:*:*:*:*`;
}

function mapNvdItems(
  data: NvdApiV2Response | null,
): Array<{ cve: string; cvss?: number; summary?: string }> {
  if (!data || !Array.isArray(data.vulnerabilities)) return [];
  return data.vulnerabilities
    .map((v) => {
      const cve = v.cve?.id ?? '';
      const score =
        v.cve?.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
        v.cve?.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
        v.cve?.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore;
      const desc =
        v.cve?.descriptions?.find((d) => d.lang === 'en')?.value ?? v.cve?.descriptions?.[0]?.value;
      return {
        cve,
        cvss: typeof score === 'number' ? score : undefined,
        summary: desc?.slice(0, 180),
      };
    })
    .filter((x) => /^CVE-\d{4}-\d+$/i.test(x.cve));
}

export async function queryNvdOrCirclProductCves(
  vendor: string,
  product: string,
  version?: string,
  signal?: AbortSignal,
  cpe22?: string,
): Promise<Array<{ cve: string; cvss?: number; summary?: string }>> {
  const cpe23 = cpe22 ? cpe22To23(cpe22) : null;
  if (cpe23) {
    const cpeRes = await fetchJsonWithGuard<NvdApiV2Response>(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encodeURIComponent(cpe23)}&resultsPerPage=5`,
      { timeoutMs: 7000, maxRetries: 0, signal },
    );
    const mappedCpe = mapNvdItems(cpeRes.data);
    if (mappedCpe.length > 0) return mappedCpe.slice(0, 5);
  }

  const cleanVendor = vendor.replace(/_/g, ' ').trim();
  const cleanProduct = product.replace(/_/g, ' ').trim();
  const keywordParts = [
    cleanVendor && cleanVendor !== 'f5' && cleanVendor.toLowerCase() !== cleanProduct.toLowerCase()
      ? cleanVendor
      : '',
    cleanProduct,
    version ?? '',
  ].filter(Boolean);
  const keyword = keywordParts.join(' ').trim();

  if (keyword) {
    const nvdRes = await fetchJsonWithGuard<NvdApiV2Response>(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=5`,
      { timeoutMs: 7000, maxRetries: 0, signal },
    );
    const mapped = mapNvdItems(nvdRes.data).filter(
      (item) =>
        !item.summary ||
        item.summary.toLowerCase().includes(cleanProduct.toLowerCase()) ||
        (cleanVendor.length > 2 && item.summary.toLowerCase().includes(cleanVendor.toLowerCase())),
    );
    if (mapped.length > 0) return mapped.slice(0, 5);
  }

  return queryCirclVendorProductCves(vendor, product, signal).catch(() => []);
}

interface XposedOrNotCheckResponse {
  breaches?: string[][];
  Error?: string;
}

export async function queryXposedOrNotEmails(
  apexDomain: string,
  discoveredEmails: string[],
  signal?: AbortSignal,
): Promise<EmailBreachExposure[]> {
  const cleanDomain = apexDomain.trim().toLowerCase();
  const defaults = [`security@${cleanDomain}`, `admin@${cleanDomain}`, `info@${cleanDomain}`];
  const candidates = Array.from(
    new Set([
      ...discoveredEmails.map((e) => e.trim().toLowerCase()).filter((e) => e.includes('@')),
      ...defaults,
    ]),
  ).slice(0, 4);

  const results: EmailBreachExposure[] = [];
  for (let i = 0; i < candidates.length; i += 1) {
    if (signal?.aborted) break;
    if (i > 0) {
      await cancellableDelay(450, signal).catch(() => undefined);
      if (signal?.aborted) break;
    }
    const email = candidates[i];
    if (!email) continue;
    const res = await fetchJsonWithGuard<XposedOrNotCheckResponse>(
      `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`,
      { timeoutMs: 5500, maxRetries: 0, signal },
    );
    if (!res.ok || !res.data) {
      results.push({
        email,
        exposed: false,
        breaches: [],
        source: 'XposedOrNot Public API',
        error: res.error ?? 'Check unavailable',
      });
      continue;
    }
    const breachesFlat = Array.isArray(res.data.breaches)
      ? res.data.breaches.flat().filter((b): b is string => typeof b === 'string' && b.length > 0)
      : [];
    results.push({
      email,
      exposed: breachesFlat.length > 0,
      breaches: Array.from(new Set(breachesFlat)),
      source: 'XposedOrNot Public API',
    });
  }
  return results;
}

interface GitHubRepoSearchResponse {
  items?: Array<{
    full_name?: string;
    html_url?: string;
    description?: string | null;
    stargazers_count?: number;
    updated_at?: string;
  }>;
}

export async function queryGitHubPublicMentions(
  target: string,
  signal?: AbortSignal,
): Promise<GitHubRepoMention[]> {
  const res = await fetchJsonWithGuard<GitHubRepoSearchResponse>(
    `https://api.github.com/search/repositories?q=${encodeURIComponent(`"${target}"`)}&sort=updated&per_page=5`,
    {
      headers: { Accept: 'application/vnd.github+json' },
      timeoutMs: 6000,
      maxRetries: 0,
      signal,
    },
  );
  if (!res.ok || !Array.isArray(res.data?.items)) return [];

  return res.data.items
    .filter((i) => typeof i.full_name === 'string' && typeof i.html_url === 'string')
    .map((i) => ({
      fullName: i.full_name ?? '',
      htmlUrl: i.html_url ?? '',
      description: i.description ? i.description.slice(0, 180) : undefined,
      stars: typeof i.stargazers_count === 'number' ? i.stargazers_count : 0,
      updatedAt: i.updated_at ?? '',
    }));
}

interface InternetDbQuickResponse {
  cpes?: string[];
  vulns?: string[];
}

function hydrateEntryFromIpIntel(
  entry: HostTechCveEntry,
  ipDataList: Array<{ ip: string; cpes: string[]; cves: string[] }>,
  cveEnrichments: DomainScopeAnalysis['cveEnrichments'],
): HostTechCveEntry {
  const techs = [...entry.technologies];
  const cves = [...entry.cves];
  const seenTech = new Set(techs.map((t) => `${t.name}:${t.version ?? ''}`.toLowerCase()));
  const seenCve = new Set(cves.map((c) => c.cve));

  for (const ipInfo of ipDataList) {
    for (const cpe of ipInfo.cpes) {
      const parts = cpe.split(':');
      const vendor = parts[3];
      const product = parts[4];
      const version = parts[5] && parts[5] !== '*' ? parts[5] : undefined;
      if (!product) continue;
      const label = vendor && vendor !== product ? `${vendor} ${product}` : product;
      const k = `${label}:${version ?? ''}`.toLowerCase();
      if (!seenTech.has(k)) {
        seenTech.add(k);
        techs.push({
          name: label,
          version,
          category: 'Software / CPE',
          evidence: `Passive CPE on ${ipInfo.ip}: ${cpe}`,
          source: 'Shodan InternetDB',
          vendor,
          product,
        });
      }
    }
    for (const cve of ipInfo.cves) {
      if (!seenCve.has(cve)) {
        seenCve.add(cve);
        const enr = cveEnrichments[cve];
        cves.push({
          cve,
          cvss: enr?.cvss,
          summary: enr?.summary,
          product: `Host IP ${ipInfo.ip}`,
          source: 'Shodan InternetDB',
        });
      }
    }
  }

  return {
    ...entry,
    technologies: techs,
    cves,
  };
}

/**
 * Builds the unified matrix of Root Domain + ALL Subdomains + Related SAN & Co-Hosted Domains
 * so every related asset can be inspected for technologies, programming languages, and CVEs.
 */
export function buildInitialHostTechMatrix(analysis: DomainScopeAnalysis): HostTechCveEntry[] {
  const root = analysis.target.normalized.toLowerCase();
  const apex = (analysis.target.apexDomain ?? root).toLowerCase();
  const ipItems = analysis.ips.value ?? [];
  const ipMap = new Map<string, IpIntelligenceData>(ipItems.map((i) => [i.ip, i]));
  const rows = new Map<string, HostTechCveEntry>();

  const upsertHost = (host: string, relation: HostTechCveEntry['relation'], ips: string[]) => {
    const cleanHost = host.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    if (!cleanHost || rows.has(cleanHost)) return;
    const matchedIpObjs = ips
      .map((ip) => ipMap.get(ip))
      .filter((x): x is IpIntelligenceData => Boolean(x))
      .map((x) => ({ ip: x.ip, cpes: x.cpes, cves: x.cves }));

    let base: HostTechCveEntry = {
      host: cleanHost,
      relation,
      resolvedIps: Array.from(new Set(ips)),
      status: matchedIpObjs.length > 0 ? 'scanned' : 'idle',
      languages: [],
      technologies: [],
      cves: [],
      missingSecurityHeaders: [],
    };
    if (matchedIpObjs.length > 0) {
      base = hydrateEntryFromIpIntel(base, matchedIpObjs, analysis.cveEnrichments);
    }
    rows.set(cleanHost, base);
  };

  // 1. Root target (hydrate with liveHttpHeaders + initial technologies when present)
  upsertHost(
    root,
    'Root Target',
    ipItems.map((i) => i.ip),
  );
  const rootRow = rows.get(root);
  if (rootRow) {
    if (analysis.liveHttpHeaders?.rawHeaders) {
      rootRow.headerSource = analysis.liveHttpHeaders.source;
      rootRow.statusLine = analysis.liveHttpHeaders.statusLine;
      rootRow.missingSecurityHeaders = analysis.liveHttpHeaders.missingSecurityHeaders;
      rootRow.status = 'scanned';
    }
    const langs = analysis.technologies
      .filter((t) => t.category === 'Programming Language')
      .map((t) => (t.version ? `${t.name} ${t.version}` : t.name));
    rootRow.languages = Array.from(new Set([...rootRow.languages, ...langs]));
    for (const t of analysis.technologies) {
      if (
        !rootRow.technologies.some(
          (x) =>
            x.name.toLowerCase() === t.name.toLowerCase() &&
            (x.version ?? '') === (t.version ?? ''),
        )
      ) {
        rootRow.technologies.push({
          name: t.name,
          version: t.version,
          category: t.category,
          evidence: t.evidence,
          source: t.source,
        });
      }
      for (const c of t.associatedCves ?? []) {
        if (!rootRow.cves.some((x) => x.cve === c.cve)) {
          rootRow.cves.push({
            cve: c.cve,
            cvss: c.cvss,
            summary: c.summary,
            product: t.name,
            source: 'NVD / CIRCL / Shodan',
          });
        }
      }
    }
  }

  // 2. All discovered subdomains (resolving first)
  const sortedSubs = [...(analysis.subdomains.value ?? [])].sort((a, b) => {
    const ar = a.resolves === true ? 0 : 1;
    const br = b.resolves === true ? 0 : 1;
    return ar - br;
  });
  for (const sub of sortedSubs) {
    upsertHost(sub.hostname, 'Subdomain', sub.resolvedIps);
  }

  // 3. Related apex domains observed as SAN entries in certificates
  for (const cert of analysis.certificates.value ?? []) {
    for (const san of cert.dnsNames) {
      const cleanSan = san.replace(/^\*\./, '').toLowerCase();
      const sanApex = getDomain(cleanSan)?.toLowerCase() ?? cleanSan;
      if (sanApex && sanApex !== apex && !rows.has(sanApex)) {
        upsertHost(sanApex, 'Related SAN Domain', []);
      }
    }
  }

  // 4. Related co-hosted domains observed on target IPs
  for (const ip of ipItems) {
    for (const co of ip.coHostedDomains.slice(0, 15)) {
      const coDom = co.domain.trim().toLowerCase();
      if (coDom !== root && coDom !== apex) {
        upsertHost(coDom, 'Co-Hosted Domain', [ip.ip]);
      }
    }
  }

  return Array.from(rows.values());
}

export async function scanHostTechLanguageAndCves(
  entry: HostTechCveEntry,
  ipIntelCache: Map<string, { cpes: string[]; cves: string[] }>,
  productCveCache: Map<string, Array<{ cve: string; cvss?: number; summary?: string }>>,
  signal?: AbortSignal,
): Promise<HostTechCveEntry> {
  let updated: HostTechCveEntry = {
    ...entry,
    status: 'scanning',
    error: undefined,
  };

  // Step 1: Ensure every resolved IP on this host has Shodan InternetDB CPE/CVE enrichment
  const ipPayloads: Array<{ ip: string; cpes: string[]; cves: string[] }> = [];
  for (const ip of entry.resolvedIps.slice(0, 2)) {
    let cached = ipIntelCache.get(ip);
    if (!cached) {
      const idb = await fetchJsonWithGuard<InternetDbQuickResponse>(
        `https://internetdb.shodan.io/${encodeURIComponent(ip)}`,
        { timeoutMs: 5000, maxRetries: 0, signal },
      );
      if (idb.ok && idb.data) {
        cached = {
          cpes: Array.isArray(idb.data.cpes) ? idb.data.cpes : [],
          cves: Array.isArray(idb.data.vulns) ? idb.data.vulns : [],
        };
        ipIntelCache.set(ip, cached);
      }
    }
    if (cached) {
      ipPayloads.push({ ip, cpes: cached.cpes, cves: cached.cves });
    }
  }
  if (ipPayloads.length > 0) {
    updated = hydrateEntryFromIpIntel(updated, ipPayloads, {});
  }

  // Step 2: Fetch live HTTP headers (Globalping first for high-quota batch scanning -> HackerTarget fallback)
  const headers = await fetchLiveHttpHeaders(entry.host, signal, true);
  if (headers.rawHeaders) {
    updated.headerSource = headers.source;
    updated.statusLine = headers.statusLine;
    updated.missingSecurityHeaders = headers.missingSecurityHeaders;

    const parsed = parseHttpHeadersForTechnologies(headers.rawHeaders);
    const techs = [...updated.technologies];
    const langs = new Set(updated.languages);
    const cves = [...updated.cves];

    for (const f of parsed.findings) {
      if (f.category === 'Programming Language') {
        langs.add(f.version ? `${f.name} ${f.version}` : f.name);
      }
      if (
        !techs.some(
          (t) =>
            t.name.toLowerCase() === f.name.toLowerCase() &&
            (t.version ?? '') === (f.version ?? ''),
        )
      ) {
        techs.push({
          name: f.name,
          version: f.version,
          category: f.category,
          evidence: f.headerEvidence,
          source: headers.source,
          vendor: f.vendor,
          product: f.product,
        });
      }
    }

    // Step 3: Deduplicated NVD / CIRCL CVE correlation for detected stack on this host (max 2 unique products per host)
    const cveLookups = parsed.findings.filter((f) => Boolean(f.product)).slice(0, 2);

    for (const prod of cveLookups) {
      if (signal?.aborted) break;
      const cacheKey = `${prod.vendor}:${prod.product}:${prod.version ?? ''}`.toLowerCase();
      let matchedCves = productCveCache.get(cacheKey);
      if (!matchedCves) {
        matchedCves = await queryNvdOrCirclProductCves(
          prod.vendor,
          prod.product,
          prod.version,
          signal,
        ).catch(() => []);
        productCveCache.set(cacheKey, matchedCves);
      }
      for (const c of matchedCves) {
        if (!cves.some((x) => x.cve === c.cve)) {
          cves.push({
            cve: c.cve,
            cvss: c.cvss,
            summary: c.summary,
            product: prod.version ? `${prod.name} ${prod.version}` : prod.name,
            source: 'NIST NVD / CIRCL',
          });
        }
      }
    }

    updated.languages = Array.from(langs);
    updated.technologies = techs;
    updated.cves = cves;
    updated.status = 'scanned';
  } else {
    updated.status =
      updated.technologies.length > 0 || updated.cves.length > 0 ? 'scanned' : 'error';
    updated.error = headers.error;
  }

  return updated;
}
