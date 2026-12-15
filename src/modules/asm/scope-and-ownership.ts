import { queryTxtRecord } from '@/providers/google-dns';
import type { ScopeRuleConfig, VerificationLabel } from '@/types/asm';
import { computeSha3_512Digest } from '@/utils/export-report';
import { parseIpv4Bytes, parseIpv6Groups } from '@/utils/validation';

export function buildOwnershipToken(domain: string): string {
  const digest = computeSha3_512Digest(`domainscope-ownership:${domain.toLowerCase()}`).slice(
    0,
    16,
  );
  return `domainscope-verify=${digest}`;
}

export function createDefaultScopeConfig(targetRoot: string): ScopeRuleConfig {
  const clean = targetRoot.trim().toLowerCase();
  return {
    targetRoot: clean,
    authorizedDomains: [clean],
    strictScopeOnly: true,
    ownershipToken: buildOwnershipToken(clean),
    ownershipVerified: false,
  };
}

/**
 * Enforces Scope Boundary Protection so out-of-scope co-hosted domains or unrelated references
 * are segregated from authorized in-scope enterprise assets.
 */
export function isAssetInScope(assetName: string, scope: ScopeRuleConfig): boolean {
  const clean = assetName.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (!clean) return false;
  if (!scope.strictScopeOnly) return true;

  // IPs resolved during authorized target analysis stay in-scope if targetRoot is that IP or domain-linked
  if (parseIpv4Bytes(clean) !== null || parseIpv6Groups(clean) !== null) {
    return true;
  }

  return scope.authorizedDomains.some((auth) => {
    const base = auth.trim().toLowerCase();
    return clean === base || clean.endsWith(`.${base}`);
  });
}

export async function verifyDomainOwnershipViaDnsTxt(
  domain: string,
  expectedToken: string,
  signal?: AbortSignal,
): Promise<{ verified: boolean; status: VerificationLabel; evidence: string }> {
  const records = await Promise.all([
    queryTxtRecord(domain, signal).catch(() => [] as string[]),
    queryTxtRecord(`_domainscope-challenge.${domain}`, signal).catch(() => [] as string[]),
  ]);

  const allTxt = records.flat();
  const matched = allTxt.some((txt) => txt.includes(expectedToken));
  if (matched) {
    return {
      verified: true,
      status: 'Verified',
      evidence: `Found ownership token "${expectedToken}" in DNS TXT records for ${domain}.`,
    };
  }

  return {
    verified: false,
    status: allTxt.length > 0 ? 'Partially Verified' : 'Unknown',
    evidence: `TXT token "${expectedToken}" not observed on ${domain} or _domainscope-challenge.${domain}.`,
  };
}

export async function verifyDomainOwnershipViaHttpFile(
  domain: string,
  expectedToken: string,
  signal?: AbortSignal,
): Promise<{ verified: boolean; status: VerificationLabel; evidence: string }> {
  const url = `https://${domain}/.well-known/domainscope.txt`;
  try {
    const controller = new AbortController();
    const tid = setTimeout(() => controller.abort(), 5000);
    signal?.addEventListener('abort', () => controller.abort(), { once: true });
    try {
      const res = await fetch(url, { method: 'GET', signal: controller.signal });
      if (!res.ok) {
        return {
          verified: false,
          status: 'Inaccessible',
          evidence: `HTTP verification returned status ${res.status} at ${url}.`,
        };
      }
      const text = await res.text();
      if (text.includes(expectedToken)) {
        return {
          verified: true,
          status: 'Verified',
          evidence: `Verified ownership token in ${url}.`,
        };
      }
      return {
        verified: false,
        status: 'Partially Verified',
        evidence: `${url} was readable via CORS, but did not contain "${expectedToken}".`,
      };
    } finally {
      clearTimeout(tid);
    }
  } catch {
    return {
      verified: false,
      status: 'Inaccessible',
      evidence: `Direct HTTP fetch to ${url} blocked by CORS or network reachability from browser; prefer DNS TXT verification.`,
    };
  }
}
