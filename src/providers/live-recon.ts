import { queryCirclVendorProductCves } from '@/providers/enrichment';
import type {
  DistributedCheckNodeResult,
  DistributedCheckReport,
  EmailBreachExposure,
  GitHubRepoMention,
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
): Promise<LiveHttpHeaderSnapshot> {
  const fetchedAt = new Date().toISOString();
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

  // Fallback to jsDelivr Globalping HTTP HEAD probe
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
      await cancellableDelay(1200, signal).catch(() => undefined);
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

  return {
    rawHeaders: '',
    source: 'HackerTarget / Globalping',
    fetchedAt,
    missingSecurityHeaders: [],
    error: htRes.error ?? 'Could not fetch live HTTP headers for this target.',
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

export async function queryNvdOrCirclProductCves(
  vendor: string,
  product: string,
  version?: string,
  signal?: AbortSignal,
): Promise<Array<{ cve: string; cvss?: number; summary?: string }>> {
  const cleanProduct = product.replace(/_/g, ' ').trim();
  const keyword = [cleanProduct, version].filter(Boolean).join(' ').trim();
  if (keyword) {
    const nvdRes = await fetchJsonWithGuard<NvdApiV2Response>(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=5`,
      { timeoutMs: 7000, maxRetries: 0, signal },
    );
    if (nvdRes.ok && Array.isArray(nvdRes.data?.vulnerabilities)) {
      const mapped = nvdRes.data.vulnerabilities
        .map((v) => {
          const cve = v.cve?.id ?? '';
          const score =
            v.cve?.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
            v.cve?.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
            v.cve?.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore;
          const desc =
            v.cve?.descriptions?.find((d) => d.lang === 'en')?.value ??
            v.cve?.descriptions?.[0]?.value;
          return {
            cve,
            cvss: typeof score === 'number' ? score : undefined,
            summary: desc?.slice(0, 180),
          };
        })
        .filter((x) => /^CVE-\d{4}-\d+$/i.test(x.cve));
      if (mapped.length > 0) return mapped.slice(0, 5);
    }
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

  const settled = await Promise.allSettled(
    candidates.map(async (email): Promise<EmailBreachExposure> => {
      const res = await fetchJsonWithGuard<XposedOrNotCheckResponse>(
        `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`,
        { timeoutMs: 5500, maxRetries: 0, signal },
      );
      if (!res.ok || !res.data) {
        return {
          email,
          exposed: false,
          breaches: [],
          source: 'XposedOrNot Public API',
          error: res.error ?? 'Check unavailable',
        };
      }
      const breachesFlat = Array.isArray(res.data.breaches)
        ? res.data.breaches.flat().filter((b): b is string => typeof b === 'string' && b.length > 0)
        : [];
      return {
        email,
        exposed: breachesFlat.length > 0,
        breaches: Array.from(new Set(breachesFlat)),
        source: 'XposedOrNot Public API',
      };
    }),
  );

  return settled
    .filter((s): s is PromiseFulfilledResult<EmailBreachExposure> => s.status === 'fulfilled')
    .map((s) => s.value);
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
