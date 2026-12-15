import type { NormalizedImportedService } from '@/types/asm';
import { parseIpv4Bytes, parseIpv6Groups } from '@/utils/validation';

const PORT_SERVICE_DEFAULTS: Record<number, string> = {
  21: 'ftp',
  22: 'ssh',
  25: 'smtp',
  53: 'domain',
  80: 'http',
  110: 'pop3',
  143: 'imap',
  443: 'https',
  465: 'smtps',
  587: 'submission',
  993: 'imaps',
  995: 'pop3s',
  3306: 'mysql',
  5432: 'postgresql',
  6379: 'redis',
  8080: 'http-proxy',
  8443: 'https-alt',
};

function sanitizeText(val: string | null | undefined, maxLen = 120): string | undefined {
  if (!val) return undefined;
  return (
    val
      .replace(/[\r\n<>]/g, ' ')
      .trim()
      .slice(0, maxLen) || undefined
  );
}

function normalizePortState(raw: string | undefined): NormalizedImportedService['state'] {
  const lower = (raw ?? '').toLowerCase();
  if (lower === 'open' || lower === 'filtered' || lower === 'closed') return lower;
  return 'unknown';
}

function isValidIp(ip: string): boolean {
  return parseIpv4Bytes(ip) !== null || parseIpv6Groups(ip) !== null;
}

export function parseNmapXmlScan(
  xmlText: string,
  targetRoot: string,
  scanLabel = 'Imported Nmap XML',
): NormalizedImportedService[] {
  if (typeof DOMParser === 'undefined') {
    throw new Error('XML parser unavailable in this environment.');
  }
  const doc = new DOMParser().parseFromString(xmlText, 'application/xml');
  const parserError = doc.querySelector('parsererror');
  if (parserError) {
    throw new Error('Invalid Nmap XML format.');
  }

  const importedAt = new Date().toISOString();
  const out: NormalizedImportedService[] = [];
  const hostNodes = Array.from(doc.querySelectorAll('nmaprun > host'));

  for (const hostNode of hostNodes) {
    const addrEl =
      hostNode.querySelector('address[addrtype="ipv4"]') ??
      hostNode.querySelector('address[addrtype="ipv6"]') ??
      hostNode.querySelector('address');
    const hostIp = sanitizeText(addrEl?.getAttribute('addr'), 64) ?? '';
    if (!hostIp || !isValidIp(hostIp)) continue;

    const hostnameEl = hostNode.querySelector('hostnames > hostname');
    const hostname = sanitizeText(hostnameEl?.getAttribute('name'), 253)?.toLowerCase();

    const portNodes = Array.from(hostNode.querySelectorAll('ports > port'));
    for (const pNode of portNodes) {
      const portId = Number.parseInt(pNode.getAttribute('portid') ?? '', 10);
      if (Number.isNaN(portId) || portId < 1 || portId > 65535) continue;

      const protoRaw = pNode.getAttribute('protocol')?.toLowerCase();
      const protocol: 'tcp' | 'udp' = protoRaw === 'udp' ? 'udp' : 'tcp';
      const stateEl = pNode.querySelector('state');
      const state = normalizePortState(stateEl?.getAttribute('state') ?? undefined);
      const serviceEl = pNode.querySelector('service');
      const serviceName =
        sanitizeText(serviceEl?.getAttribute('name'), 64) ??
        PORT_SERVICE_DEFAULTS[portId] ??
        'unknown';
      const product = sanitizeText(serviceEl?.getAttribute('product'), 80);
      const version = sanitizeText(serviceEl?.getAttribute('version'), 40);

      out.push({
        id: `imp:${targetRoot}:${hostIp}:${protocol}:${portId}`,
        targetRoot,
        hostIp,
        hostname,
        port: portId,
        protocol,
        state,
        serviceName,
        product,
        version,
        sourceFormat: 'nmap-xml',
        importedAt,
        scanLabel,
      });
    }
  }

  return out;
}

export function parseNmapJsonScan(
  jsonText: string,
  targetRoot: string,
  scanLabel = 'Imported JSON Scan',
): NormalizedImportedService[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error('Invalid JSON scan file.');
  }

  const importedAt = new Date().toISOString();
  const rows: Array<Record<string, unknown>> = [];

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (typeof item === 'object' && item !== null) {
        rows.push(item as Record<string, unknown>);
      }
    }
  } else if (typeof parsed === 'object' && parsed !== null) {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.services)) {
      for (const s of obj.services) {
        if (typeof s === 'object' && s !== null) rows.push(s as Record<string, unknown>);
      }
    } else if (Array.isArray(obj.ports)) {
      const host =
        typeof obj.ip === 'string' ? obj.ip : typeof obj.host === 'string' ? obj.host : '';
      for (const p of obj.ports) {
        if (typeof p === 'object' && p !== null) {
          rows.push({ ...(p as Record<string, unknown>), ip: host });
        }
      }
    }
  }

  const out: NormalizedImportedService[] = [];
  for (const row of rows) {
    const rawIp =
      typeof row.hostIp === 'string'
        ? row.hostIp
        : typeof row.ip === 'string'
          ? row.ip
          : typeof row.host === 'string'
            ? row.host
            : '';
    const hostIp = rawIp.trim();
    if (!hostIp || !isValidIp(hostIp)) continue;

    const portVal =
      typeof row.port === 'number'
        ? row.port
        : typeof row.port === 'string'
          ? Number.parseInt(row.port, 10)
          : NaN;
    if (Number.isNaN(portVal) || portVal < 1 || portVal > 65535) continue;

    const protocol: 'tcp' | 'udp' = row.protocol === 'udp' ? 'udp' : 'tcp';
    const state = normalizePortState(typeof row.state === 'string' ? row.state : 'open');
    const hostname =
      typeof row.hostname === 'string' ? sanitizeText(row.hostname, 253)?.toLowerCase() : undefined;
    const serviceName =
      (typeof row.serviceName === 'string'
        ? sanitizeText(row.serviceName, 64)
        : typeof row.service === 'string'
          ? sanitizeText(row.service, 64)
          : undefined) ??
      PORT_SERVICE_DEFAULTS[portVal] ??
      'unknown';
    const product = typeof row.product === 'string' ? sanitizeText(row.product, 80) : undefined;
    const version = typeof row.version === 'string' ? sanitizeText(row.version, 40) : undefined;

    out.push({
      id: `imp:${targetRoot}:${hostIp}:${protocol}:${portVal}`,
      targetRoot,
      hostIp,
      hostname,
      port: portVal,
      protocol,
      state,
      serviceName,
      product,
      version,
      sourceFormat: 'nmap-json',
      importedAt,
      scanLabel,
    });
  }

  return out;
}

export function importAuthorizedScanContent(
  rawContent: string,
  targetRoot: string,
  scanLabel?: string,
): NormalizedImportedService[] {
  const trimmed = rawContent.trim();
  if (!trimmed) {
    throw new Error('Scan file content is empty.');
  }
  if (trimmed.startsWith('<')) {
    return parseNmapXmlScan(trimmed, targetRoot, scanLabel);
  }
  return parseNmapJsonScan(trimmed, targetRoot, scanLabel);
}
