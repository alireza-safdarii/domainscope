import { isAssetInScope } from '@/modules/asm/scope-and-ownership';
import { detectPotentialShadowIt } from '@/modules/asm/shadow-it';
import type {
  AsmAsset,
  AssetEnvironment,
  BusinessCriticality,
  NormalizedImportedService,
  ScopeRuleConfig,
  VerificationLabel,
} from '@/types/asm';
import type { DomainScopeAnalysis } from '@/types/intelligence';

function inferEnvironment(name: string, shadowHint?: AssetEnvironment): AssetEnvironment {
  if (shadowHint) return shadowHint;
  if (/(^|\.)(staging|stage|uat|qa)\./i.test(name)) return 'Staging';
  if (/(^|\.)(dev|test|sandbox|beta)\./i.test(name)) return 'Development';
  return 'Production';
}

function inferDefaultCriticality(
  type: AsmAsset['type'],
  isRoot: boolean,
  hasCves: boolean,
): BusinessCriticality {
  if (isRoot || hasCves) return 'High';
  if (type === 'ip' || type === 'imported_service' || type === 'endpoint') return 'High';
  if (type === 'subdomain' || type === 'asn') return 'Medium';
  return 'Low';
}

export function buildNormalizedAsmAssets(params: {
  analysis: DomainScopeAnalysis;
  scope: ScopeRuleConfig;
  existingAssets: AsmAsset[];
  importedServices: NormalizedImportedService[];
}): AsmAsset[] {
  const { analysis, scope, existingAssets, importedServices } = params;
  const targetRoot = scope.targetRoot;
  const now = analysis.analyzedAt;
  const existingMap = new Map(existingAssets.map((a) => [a.id, a]));
  const shadowSignals = detectPotentialShadowIt(analysis, analysis.subdomains.value ?? []);
  const assets = new Map<string, AsmAsset>();

  const upsert = (draft: {
    id: string;
    name: string;
    type: AsmAsset['type'];
    verification: VerificationLabel;
    sources: string[];
    defaultCriticality: BusinessCriticality;
    defaultEnv?: AssetEnvironment;
    shadowReason?: string;
    metadata?: Record<string, string | number | boolean>;
  }) => {
    const prev = existingMap.get(draft.id);
    const inScope = isAssetInScope(draft.name, scope);
    assets.set(draft.id, {
      id: draft.id,
      targetRoot,
      name: draft.name,
      type: draft.type,
      inScope,
      verification: draft.verification,
      criticality: prev?.criticality ?? draft.defaultCriticality,
      environment: prev?.environment ?? draft.defaultEnv ?? inferEnvironment(draft.name),
      owner: prev?.owner ?? '',
      businessDescription: prev?.businessDescription ?? '',
      tags: prev?.tags ?? (inScope ? [] : ['out-of-scope']),
      sources: Array.from(new Set([...(prev?.sources ?? []), ...draft.sources])),
      firstSeen: prev?.firstSeen ?? now,
      lastSeen: now,
      isPotentialShadowIt: Boolean(draft.shadowReason),
      shadowItReason: draft.shadowReason,
      metadata: draft.metadata ?? {},
    });
  };

  // Root target asset
  upsert({
    id: `asset:${targetRoot}:root:${analysis.target.normalized}`,
    name: analysis.target.normalized,
    type: analysis.target.kind === 'domain' ? 'root_domain' : 'ip',
    verification: scope.ownershipVerified
      ? 'Verified'
      : analysis.dns.status === 'ok'
        ? 'Partially Verified'
        : 'Unknown',
    sources: ['Target Scope'],
    defaultCriticality: 'Critical',
    defaultEnv: 'Production',
    metadata: { kind: analysis.target.kind },
  });

  // Subdomains
  for (const sub of analysis.subdomains.value ?? []) {
    const shadow = shadowSignals.get(sub.hostname);
    const verification: VerificationLabel =
      sub.resolves === true ? 'Verified' : sub.resolves === false ? 'Inaccessible' : 'Unknown';
    upsert({
      id: `asset:${targetRoot}:sub:${sub.hostname}`,
      name: sub.hostname,
      type: 'subdomain',
      verification,
      sources: [sub.source],
      defaultCriticality: inferDefaultCriticality(
        'subdomain',
        false,
        Boolean(sub.danglingIndicator),
      ),
      defaultEnv: shadow?.environmentHint,
      shadowReason: shadow?.reason,
      metadata: {
        resolves: sub.resolves ?? 'unknown',
        resolvedIps: sub.resolvedIps.join(', '),
        ...(sub.cnameTarget ? { cnameTarget: sub.cnameTarget } : {}),
      },
    });
  }

  // IPs & Co-hosted (flagged out-of-scope when strictScopeOnly is enabled)
  for (const ip of analysis.ips.value ?? []) {
    upsert({
      id: `asset:${targetRoot}:ip:${ip.ip}`,
      name: ip.ip,
      type: 'ip',
      verification: 'Verified',
      sources: ip.sources.length > 0 ? ip.sources : ['RIPEstat / DoH'],
      defaultCriticality: inferDefaultCriticality('ip', false, ip.cves.length > 0),
      defaultEnv: 'Production',
      metadata: {
        version: ip.version,
        ...(ip.asn ? { asn: ip.asn } : {}),
        ...(ip.country ? { country: ip.country } : {}),
        ...(ip.city ? { city: ip.city } : {}),
        openPortCount: ip.openPorts.length,
        cveCount: ip.cves.length,
      },
    });

    if (ip.asn) {
      upsert({
        id: `asset:${targetRoot}:asn:${ip.asn}`,
        name: `AS${ip.asn}${ip.asnName ? ` (${ip.asnName})` : ''}`,
        type: 'asn',
        verification: 'Verified',
        sources: ['RIPEstat'],
        defaultCriticality: 'Medium',
        defaultEnv: 'Production',
        metadata: {
          asn: ip.asn,
          prefix: ip.prefix ?? 'Unknown',
          rpkiStatus: ip.rpkiStatus ?? 'unknown',
        },
      });
    }

    for (const co of ip.coHostedDomains.slice(0, 15)) {
      if (co.domain === analysis.target.normalized) continue;
      upsert({
        id: `asset:${targetRoot}:co:${co.domain}`,
        name: co.domain,
        type: 'subdomain',
        verification: 'Partially Verified',
        sources: [co.source],
        defaultCriticality: 'Low',
        defaultEnv: 'Unknown',
        metadata: { coHostedOn: ip.ip },
      });
    }
  }

  // Technologies
  for (const tech of analysis.technologies) {
    upsert({
      id: `asset:${targetRoot}:tech:${tech.category}:${tech.name}`,
      name: `${tech.name}${tech.version ? ` ${tech.version}` : ''}`,
      type: 'technology',
      verification: tech.confidence === 'high' ? 'Verified' : 'Partially Verified',
      sources: [tech.source],
      defaultCriticality: (tech.associatedCves?.length ?? 0) > 0 ? 'High' : 'Medium',
      defaultEnv: 'Production',
      metadata: {
        category: tech.category,
        associatedCveCount: tech.associatedCves?.length ?? 0,
      },
    });
  }

  // Imported Nmap / JSON open services
  for (const svc of importedServices) {
    upsert({
      id: `asset:${targetRoot}:svc:${svc.hostIp}:${svc.protocol}:${svc.port}`,
      name: `${svc.hostIp}:${svc.port}/${svc.protocol} (${svc.serviceName})`,
      type: 'imported_service',
      verification: svc.state === 'open' ? 'Verified' : 'Partially Verified',
      sources: [svc.scanLabel],
      defaultCriticality: svc.state === 'open' ? 'High' : 'Low',
      defaultEnv: 'Production',
      metadata: {
        ip: svc.hostIp,
        port: svc.port,
        protocol: svc.protocol,
        state: svc.state,
        product: svc.product ?? '',
      },
    });
  }

  return Array.from(assets.values());
}
