import { resolveHostBasic } from '@/providers/google-dns';
import type { TyposquatFinding } from '@/types/intelligence';
import { fetchJsonWithGuard } from '@/utils/http';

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

  // Omission
  for (let i = 0; i < sld.length && out.size < 8; i += 1) {
    if (sld.length > 3) {
      add(`${sld.slice(0, i)}${sld.slice(i + 1)}.${tld}`, 'Omission');
    }
  }

  // Transposition
  for (let i = 0; i < sld.length - 1 && out.size < 14; i += 1) {
    if (sld[i] !== sld[i + 1]) {
      const swapped = `${sld.slice(0, i)}${sld[i + 1]}${sld[i]}${sld.slice(i + 2)}`;
      add(`${swapped}.${tld}`, 'Transposition');
    }
  }

  // Character repetition
  for (let i = 0; i < Math.min(sld.length, 4) && out.size < 17; i += 1) {
    add(`${sld.slice(0, i + 1)}${sld.slice(i)}.${tld}`, 'Repetition');
  }

  // Adjacent keyboard typo
  for (let i = 0; i < sld.length && out.size < 20; i += 1) {
    const ch = sld[i] ?? '';
    const alts = ADJACENT_KEYS[ch];
    if (alts?.[0]) {
      add(`${sld.slice(0, i)}${alts[0]}${sld.slice(i + 1)}.${tld}`, 'Keyboard Proximity');
    }
  }

  // Common TLD swaps
  for (const alt of ALT_TLDS) {
    if (alt !== tld) {
      add(`${sld}.${alt}`, 'TLD Swap');
    }
  }

  // Common security/brand prefix-suffix hyphens
  if (!sld.includes('-')) {
    add(`${sld}-login.${tld}`, 'Brand Impersonation');
    add(`${sld}-security.${tld}`, 'Brand Impersonation');
  }

  return Array.from(out.entries())
    .slice(0, 22)
    .map(([candidate, mutationType]) => ({ candidate, mutationType }));
}

async function hasMxRecord(hostname: string, signal?: AbortSignal): Promise<boolean> {
  const res = await fetchJsonWithGuard<{ Answer?: Array<{ type: number }> }>(
    `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=MX`,
    { timeoutMs: 4500, maxRetries: 0, signal },
  );
  return Boolean(res.ok && res.data?.Answer?.some((a) => a.type === 15));
}

export async function analyzeTyposquats(
  apexDomain: string,
  signal?: AbortSignal,
): Promise<TyposquatFinding[]> {
  const candidates = generateBoundedPermutations(apexDomain);
  if (candidates.length === 0) return [];

  const results: TyposquatFinding[] = [];
  const batchSize = 6;

  for (let i = 0; i < candidates.length; i += batchSize) {
    if (signal?.aborted) break;
    const batch = candidates.slice(i, i + batchSize);
    const settled = await Promise.allSettled(
      batch.map(async (item) => {
        const dns = await resolveHostBasic(item.candidate, signal);
        if (!dns.resolves) return null;
        const mx = await hasMxRecord(item.candidate, signal).catch(() => false);
        return {
          candidate: item.candidate,
          mutationType: item.mutationType,
          resolves: true,
          ips: dns.ips,
          hasMx: mx,
          source: 'Google DoH',
        } satisfies TyposquatFinding;
      }),
    );

    for (const outcome of settled) {
      if (outcome.status === 'fulfilled' && outcome.value) {
        results.push(outcome.value);
      }
    }
  }

  return results;
}
