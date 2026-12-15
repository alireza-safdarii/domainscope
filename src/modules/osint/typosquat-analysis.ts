import { queryDohRecord, resolveHostBasic } from '@/providers/google-dns';
import type { TyposquatFinding } from '@/types/intelligence';

const ADJACENT_KEYS: Record<string, string[]> = {
  a: ['s', 'q'],
  e: ['r', 'w'],
  i: ['o', 'u'],
  o: ['i', 'p'],
  n: ['m', 'b'],
  m: ['n'],
  s: ['a', 'd'],
  l: ['k'],
  c: ['v', 'x'],
};

const ALT_TLDS = ['net', 'org', 'co', 'io', 'info'];

export function generateBoundedPermutations(
  apexDomain: string,
): Array<{ candidate: string; mutationType: string }> {
  const dotIdx = apexDomain.indexOf('.');
  if (dotIdx <= 1) return [];

  const sld = apexDomain.slice(0, dotIdx);
  const tld = apexDomain.slice(dotIdx + 1);
  const out = new Map<string, string>();

  const add = (candidate: string, mutationType: string) => {
    const clean = candidate.toLowerCase();
    if (clean !== apexDomain && !out.has(clean)) {
      out.set(clean, mutationType);
    }
  };

  for (let i = 0; i < sld.length && out.size < 4; i += 1) {
    if (sld.length > 3) {
      add(`${sld.slice(0, i)}${sld.slice(i + 1)}.${tld}`, 'Omission');
    }
  }

  for (let i = 0; i < sld.length - 1 && out.size < 7; i += 1) {
    if (sld[i] !== sld[i + 1]) {
      const swapped = `${sld.slice(0, i)}${sld[i + 1]}${sld[i]}${sld.slice(i + 2)}`;
      add(`${swapped}.${tld}`, 'Transposition');
    }
  }

  for (let i = 0; i < sld.length && out.size < 9; i += 1) {
    const ch = sld[i] ?? '';
    const alts = ADJACENT_KEYS[ch];
    if (alts?.[0]) {
      add(`${sld.slice(0, i)}${alts[0]}${sld.slice(i + 1)}.${tld}`, 'Keyboard Proximity');
    }
  }

  for (const alt of ALT_TLDS) {
    if (alt !== tld && out.size < 13) {
      add(`${sld}.${alt}`, 'TLD Swap');
    }
  }

  if (!sld.includes('-')) {
    add(`${sld}-login.${tld}`, 'Brand Impersonation');
  }

  return Array.from(out.entries())
    .slice(0, 12)
    .map(([candidate, mutationType]) => ({ candidate, mutationType }));
}

export async function analyzeTyposquats(
  apexDomain: string,
  signal?: AbortSignal,
): Promise<TyposquatFinding[]> {
  const candidates = generateBoundedPermutations(apexDomain);
  if (candidates.length === 0) return [];

  const results: TyposquatFinding[] = [];
  const settled = await Promise.allSettled(
    candidates.map(async (item) => {
      const dns = await resolveHostBasic(item.candidate, signal);
      if (!dns.resolves) return null;
      const mxRes = await queryDohRecord(item.candidate, 'MX', signal);
      return {
        candidate: item.candidate,
        mutationType: item.mutationType,
        resolves: true,
        ips: dns.ips,
        hasMx: mxRes.entries.length > 0,
        source: mxRes.resolver || 'Public DoH',
      } satisfies TyposquatFinding;
    }),
  );

  for (const outcome of settled) {
    if (outcome.status === 'fulfilled' && outcome.value) {
      results.push(outcome.value);
    }
  }

  return results;
}
