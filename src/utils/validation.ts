import { parse as parseDomain } from 'tldts';
import type { ValidatedTarget } from '@/types/intelligence';

export interface ValidationOutcome {
  ok: boolean;
  target?: ValidatedTarget;
  error?: string;
}

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

const RESERVED_DOMAINS = new Set([
  'localhost',
  'localhost.localdomain',
  'local',
  'internal',
  'intranet',
  'home.arpa',
  'invalid',
  'test',
]);

export function parseIpv4Bytes(ip: string): [number, number, number, number] | null {
  if (!IPV4_REGEX.test(ip)) return null;
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0, parts[3] ?? 0];
}

export function isNonRoutableIpv4(ip: string): boolean {
  const bytes = parseIpv4Bytes(ip);
  if (!bytes) return true;
  const [a, b, c] = bytes;

  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
  return false;
}

export function parseIpv6Groups(raw: string): number[] | null {
  const input = raw.trim().toLowerCase();
  if (!input || !input.includes(':')) return null;
  if (input.includes('%')) return null; // Reject zone IDs

  // Handle IPv4-embedded suffix (e.g., ::ffff:192.0.2.1)
  let working = input;
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    const ipv4 = parseIpv4Bytes(tail);
    if (!ipv4) return null;
    const high = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const low = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
      out.push(Number.parseInt(token, 16));
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSide(doubleColonParts[0] ?? '');
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(doubleColonParts[0] ?? '');
  const right = parseSide(doubleColonParts[1] ?? '');
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...Array<number>(missing).fill(0), ...right];
}

export function isNonRoutableIpv6(raw: string): boolean {
  const groups = parseIpv6Groups(raw);
  if (!groups) return true;

  const g0 = groups[0] ?? 0;
  const g1 = groups[1] ?? 0;
  const isAllZeroPrefix =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0;

  // ::/128 unspecified or ::1/128 loopback
  if (isAllZeroPrefix && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
    return true;
  }
  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const g6 = groups[6] ?? 0;
    const g7 = groups[7] ?? 0;
    const mapped = `${(g6 >> 8) & 0xff}.${g6 & 0xff}.${(g7 >> 8) & 0xff}.${g7 & 0xff}`;
    return isNonRoutableIpv4(mapped);
  }
  // fc00::/7 Unique Local Address
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // fe80::/10 Link-Local
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // ff00::/8 Multicast
  if ((g0 & 0xff00) === 0xff00) return true;
  // 2001:db8::/32 Documentation
  if (g0 === 0x2001 && g1 === 0x0db8) return true;

  return false;
}

export function normalizeIpv6(groups: number[]): string {
  return groups.map((g) => g.toString(16)).join(':');
}

export function validateTarget(rawInput: string): ValidationOutcome {
  const trimmed = rawInput.trim();

  if (!trimmed) {
    return { ok: false, error: 'Enter a domain name, IPv4 address, or IPv6 address.' };
  }

  if (trimmed.length > 253) {
    return {
      ok: false,
      error: 'Input exceeds the maximum allowed target length (253 characters).',
    };
  }

  // Reject embedded credentials, URL schemes, paths, queries, fragments, whitespace, or control chars
  const hasWhitespaceOrControl = Array.from(trimmed).some((ch) => {
    const code = ch.charCodeAt(0);
    return code <= 0x1f || code === 0x7f || /\s/.test(ch);
  });
  if (hasWhitespaceOrControl) {
    return { ok: false, error: 'Target must not contain spaces or control characters.' };
  }
  if (trimmed.includes('://') || /^[a-z][a-z0-9+.-]*:/i.test(trimmed)) {
    // Allow raw IPv6 addresses (which contain colons, e.g., 2001:4860::8888),
    // while rejecting URL schemes such as http:, https:, javascript:, data:, file:, ftp:.
    const looksLikeIpv6 = parseIpv6Groups(trimmed) !== null;
    if (!looksLikeIpv6) {
      return {
        ok: false,
        error:
          'URL schemes and ports are not accepted. Enter only a bare domain name or IP address.',
      };
    }
  }
  if (trimmed.includes('@')) {
    return { ok: false, error: 'Embedded credentials (@) are not permitted.' };
  }
  if (/[/?#\\[\]]/.test(trimmed)) {
    return {
      ok: false,
      error:
        'Paths, query strings, brackets, or fragments are not accepted. Enter a bare domain or IP.',
    };
  }

  // Check IPv4
  if (parseIpv4Bytes(trimmed)) {
    if (isNonRoutableIpv4(trimmed)) {
      return {
        ok: false,
        error:
          'Private, loopback, link-local, multicast, or reserved IPv4 addresses cannot be queried publicly.',
      };
    }
    return {
      ok: true,
      target: {
        raw: rawInput,
        normalized: trimmed,
        kind: 'ipv4',
      },
    };
  }

  // Check IPv6
  const ipv6Groups = parseIpv6Groups(trimmed);
  if (ipv6Groups) {
    if (isNonRoutableIpv6(trimmed)) {
      return {
        ok: false,
        error:
          'Private, loopback, link-local, multicast, or documentation IPv6 addresses cannot be queried publicly.',
      };
    }
    return {
      ok: true,
      target: {
        raw: rawInput,
        normalized: trimmed.toLowerCase(),
        kind: 'ipv6',
      },
    };
  }

  // Reject anything with colons that wasn't a valid IPv6 (e.g., domain:8080)
  if (trimmed.includes(':')) {
    return {
      ok: false,
      error: 'Ports are not permitted, and the value is not a valid IPv6 address.',
    };
  }

  // Validate Domain Name
  const normalizedDomain = trimmed.replace(/\.+$/, '').toLowerCase();
  if (!normalizedDomain || normalizedDomain.length > 253) {
    return { ok: false, error: 'Invalid domain name length.' };
  }

  if (
    RESERVED_DOMAINS.has(normalizedDomain) ||
    normalizedDomain.endsWith('.local') ||
    normalizedDomain.endsWith('.internal') ||
    normalizedDomain.endsWith('.localhost') ||
    normalizedDomain.endsWith('.arpa')
  ) {
    return {
      ok: false,
      error:
        'Local, internal, or reserved domains cannot be analyzed via public intelligence providers.',
    };
  }

  const labels = normalizedDomain.split('.');
  if (labels.length < 2) {
    return {
      ok: false,
      error: 'Enter a fully qualified domain name (e.g., example.com) or valid IP.',
    };
  }

  for (const label of labels) {
    if (!DOMAIN_LABEL_REGEX.test(label)) {
      return {
        ok: false,
        error: 'Domain labels may only contain letters, digits, and internal hyphens.',
      };
    }
  }

  // Reject all-numeric TLDs
  const tld = labels[labels.length - 1] ?? '';
  if (/^\d+$/.test(tld)) {
    return { ok: false, error: 'Invalid top-level domain or malformed IPv4 address.' };
  }

  const parsed = parseDomain(normalizedDomain, { allowPrivateDomains: true });
  if (!parsed.isIcann && !parsed.isPrivate) {
    return {
      ok: false,
      error: 'Domain does not have a recognized public suffix.',
    };
  }

  const apexDomain = parsed.domain ?? normalizedDomain;
  const subdomain = parsed.subdomain || undefined;

  return {
    ok: true,
    target: {
      raw: rawInput,
      normalized: normalizedDomain,
      kind: 'domain',
      apexDomain,
      subdomain,
      isSubdomain: Boolean(subdomain),
    },
  };
}
