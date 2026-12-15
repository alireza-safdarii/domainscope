import type {
  CertTransparencyEntry,
  DnsQueryBundle,
  ExternalRelationship,
  GraphEdgeData,
  GraphNodeData,
  IpIntelligenceData,
  SubdomainFinding,
  TechnologyFinding,
  ThreatFinding,
  ValidatedTarget,
} from '@/types/intelligence';
import type { EmailAnalysisResult } from '@/modules/osint/email-analysis';

export function buildRelationshipGraph(params: {
  target: ValidatedTarget;
  dns: DnsQueryBundle | null;
  subdomains: SubdomainFinding[];
  ips: IpIntelligenceData[];
  certificates: CertTransparencyEntry[];
  email: EmailAnalysisResult | null;
  technologies: TechnologyFinding[];
  relationships: ExternalRelationship[];
  threats: ThreatFinding[];
}): { nodes: GraphNodeData[]; edges: GraphEdgeData[] } {
  const {
    target,
    dns,
    subdomains,
    ips,
    certificates,
    email,
    technologies,
    relationships,
    threats,
  } = params;

  const nodes = new Map<string, GraphNodeData>();
  const edges = new Map<string, GraphEdgeData>();

  const addNode = (node: GraphNodeData) => {
    if (!nodes.has(node.id)) {
      nodes.set(node.id, node);
    }
  };

  const addEdge = (edge: GraphEdgeData) => {
    if (!edges.has(edge.id) && nodes.has(edge.source) && nodes.has(edge.target)) {
      edges.set(edge.id, edge);
    }
  };

  const rootId =
    target.kind === 'domain' ? `domain:${target.normalized}` : `ip:${target.normalized}`;
  addNode({
    id: rootId,
    label: target.normalized,
    type: target.kind === 'domain' ? 'domain' : 'ip',
    source: 'User Target',
    confidence: 'high',
    evidence: [`Primary analysis target (${target.kind.toUpperCase()})`],
  });

  // Subdomains (limit to 16 clearest nodes to keep graph readable)
  for (const sub of subdomains.slice(0, 16)) {
    const subId = `sub:${sub.hostname}`;
    addNode({
      id: subId,
      label: sub.hostname,
      type: 'subdomain',
      source: sub.source,
      confidence: sub.resolves ? 'high' : 'medium',
      evidence: [
        `Discovered via ${sub.source}`,
        sub.resolves === true
          ? `Resolves to ${sub.resolvedIps.join(', ')}`
          : sub.resolves === false
            ? 'Does not currently resolve (A record)'
            : 'Resolution not checked',
      ],
    });
    addEdge({
      id: `e:${rootId}->${subId}`,
      source: rootId,
      target: subId,
      relationship: 'HAS_SUBDOMAIN',
      evidence: `Observed under ${target.apexDomain ?? target.normalized} in ${sub.source}`,
      confidence: 'high',
      providerSource: sub.source,
    });
  }

  // Nameservers & DNS Records
  for (const ns of (dns?.records.NS ?? []).slice(0, 6)) {
    const nsHost = ns.data.replace(/\.$/, '').toLowerCase();
    const nsId = `dns:ns:${nsHost}`;
    addNode({
      id: nsId,
      label: `NS: ${nsHost}`,
      type: 'dns_record',
      source: ns.resolver,
      confidence: 'high',
      evidence: [`Authoritative NS record (TTL ${ns.ttl}s)`],
    });
    addEdge({
      id: `e:${rootId}->${nsId}`,
      source: rootId,
      target: nsId,
      relationship: 'USES_NAMESERVER',
      evidence: `DNS NS query returned ${nsHost}`,
      confidence: 'high',
      providerSource: ns.resolver,
    });
  }

  // IPs, ASNs, Hosting/Cloud Providers
  for (const ip of ips) {
    const ipId = `ip:${ip.ip}`;
    addNode({
      id: ipId,
      label: ip.ip,
      type: 'ip',
      source: ip.sources.join(', ') || 'DNS / RIPEstat',
      confidence: 'high',
      evidence: [
        `IPv${ip.version}${ip.country ? ` • ${ip.city ? `${ip.city}, ` : ''}${ip.country}` : ''}`,
        ...(ip.openPorts.length > 0 ? [`Passive open ports: ${ip.openPorts.join(', ')}`] : []),
      ],
    });

    if (target.kind === 'domain') {
      addEdge({
        id: `e:${rootId}->${ipId}`,
        source: rootId,
        target: ipId,
        relationship: 'RESOLVES_TO',
        evidence: `DNS A/AAAA resolution for ${target.normalized}`,
        confidence: 'high',
        providerSource: dns?.resolversUsed.join(', ') || 'DoH',
      });
    }

    // Co-hosted domains discovered via Reverse IP / InternetDB (limit 8 per IP for readability)
    for (const co of ip.coHostedDomains
      .filter((item) => item.domain !== target.normalized)
      .slice(0, 8)) {
      const coId = `domain:${co.domain}`;
      addNode({
        id: coId,
        label: co.domain,
        type: 'domain',
        source: co.source,
        confidence: 'medium',
        evidence: [`Co-hosted / associated with IP ${ip.ip} via ${co.source}`],
      });
      addEdge({
        id: `e:${ipId}->${coId}`,
        source: ipId,
        target: coId,
        relationship: 'HOSTS_DOMAIN',
        evidence: `${co.source} observed ${co.domain} on ${ip.ip}`,
        confidence: 'medium',
        providerSource: co.source,
      });
    }

    if (ip.asn) {
      const asnId = `asn:${ip.asn}`;
      addNode({
        id: asnId,
        label: `AS${ip.asn}${ip.asnName ? ` (${ip.asnName})` : ''}`,
        type: 'asn',
        source: 'RIPEstat',
        confidence: 'high',
        evidence: [
          ip.prefix ? `Prefix: ${ip.prefix}` : 'BGP prefix',
          ip.rpkiStatus ? `RPKI: ${ip.rpkiStatus}` : 'RPKI checked',
        ],
      });
      addEdge({
        id: `e:${ipId}->${asnId}`,
        source: ipId,
        target: asnId,
        relationship: 'ANNOUNCED_BY',
        evidence: `RIPEstat network-info mapped ${ip.ip} to AS${ip.asn}`,
        confidence: 'high',
        providerSource: 'RIPEstat',
      });

      const providerLabel = ip.organization ?? ip.isp ?? ip.asnName;
      if (providerLabel) {
        const provId = `prov:${providerLabel.toLowerCase()}`;
        addNode({
          id: provId,
          label: providerLabel,
          type: 'provider',
          source: ip.sources.join(', ') || 'RIPEstat',
          confidence: 'medium',
          evidence: [`Operates or holds AS${ip.asn} / ${ip.ip}`],
        });
        addEdge({
          id: `e:${asnId}->${provId}`,
          source: asnId,
          target: provId,
          relationship: 'OPERATED_BY',
          evidence: `AS${ip.asn} holder / GeoIP organization`,
          confidence: 'medium',
          providerSource: 'RIPEstat / GeoIP',
        });
      }

      // Upstream BGP Transit ASNs from RIPEstat ASN Neighbours (cap 3 for graph readability)
      for (const upstreamAsn of (ip.asnNeighbours?.left ?? []).slice(0, 3)) {
        const upId = `asn:${upstreamAsn}`;
        addNode({
          id: upId,
          label: `AS${upstreamAsn} (Upstream)`,
          type: 'asn',
          source: 'RIPEstat ASN Neighbours',
          confidence: 'medium',
          evidence: [`Observed as BGP upstream transit (left neighbour) for AS${ip.asn}`],
        });
        addEdge({
          id: `e:${upId}->${asnId}`,
          source: upId,
          target: asnId,
          relationship: 'UPSTREAM_TRANSIT',
          evidence: `RIPEstat asn-neighbours reported AS${upstreamAsn} as upstream for AS${ip.asn}`,
          confidence: 'medium',
          providerSource: 'RIPEstat ASN Neighbours',
        });
      }
    }
  }

  // Certificates (top 5 distinct issuers/certs)
  for (const cert of certificates.slice(0, 5)) {
    const certId = `cert:${cert.id}`;
    addNode({
      id: certId,
      label: cert.commonName ? `Cert: ${cert.commonName}` : `Cert: ${cert.issuerName}`,
      type: 'certificate',
      source: cert.source,
      confidence: 'high',
      evidence: [
        `Issuer: ${cert.issuerName}`,
        cert.notAfter ? `Expires: ${cert.notAfter.slice(0, 10)}` : 'CT record',
      ],
    });
    addEdge({
      id: `e:${rootId}->${certId}`,
      source: rootId,
      target: certId,
      relationship: 'COVERED_BY_CERT',
      evidence: `Certificate Transparency entry referencing ${target.normalized}`,
      confidence: 'high',
      providerSource: cert.source,
    });
  }

  // Email MX infrastructure
  if (email) {
    for (const mx of email.mxRecords.slice(0, 4)) {
      const mxId = `email:mx:${mx.exchange}`;
      addNode({
        id: mxId,
        label: `MX: ${mx.exchange}`,
        type: 'email',
        source: 'DoH MX',
        confidence: 'high',
        evidence: [`MX priority ${mx.priority}`],
      });
      addEdge({
        id: `e:${rootId}->${mxId}`,
        source: rootId,
        target: mxId,
        relationship: 'MAIL_ROUTED_VIA',
        evidence: `MX record priority ${mx.priority} → ${mx.exchange}`,
        confidence: 'high',
        providerSource: 'DoH',
      });
    }
  }

  // Technologies
  for (const tech of technologies.slice(0, 8)) {
    const techId = `tech:${tech.name}`;
    addNode({
      id: techId,
      label: tech.name,
      type: 'technology',
      source: tech.source,
      confidence: tech.confidence,
      evidence: [tech.evidence],
    });
    addEdge({
      id: `e:${rootId}->${techId}`,
      source: rootId,
      target: techId,
      relationship: 'OBSERVED_TECH',
      evidence: tech.evidence,
      confidence: tech.confidence,
      providerSource: tech.source,
    });
  }

  // External Relationships
  for (const rel of relationships.slice(0, 8)) {
    const relId = `prov:${rel.entity.toLowerCase()}`;
    addNode({
      id: relId,
      label: rel.entity,
      type: 'provider',
      source: rel.source,
      confidence: rel.confidence,
      evidence: [`Role: ${rel.role}`, rel.evidence],
    });
    addEdge({
      id: `e:${rootId}->${relId}:${rel.role}`,
      source: rootId,
      target: relId,
      relationship: 'DEPENDS_ON',
      evidence: rel.evidence,
      confidence: rel.confidence,
      providerSource: rel.source,
    });
  }

  // Threats (top 4)
  for (const threat of threats.slice(0, 4)) {
    const tId = `threat:${threat.id}`;
    addNode({
      id: tId,
      label: threat.title.slice(0, 40),
      type: 'threat',
      source: threat.source,
      confidence: threat.classification === 'confirmed' ? 'high' : 'medium',
      evidence: [`${threat.classification.toUpperCase()}: ${threat.description}`],
    });
    addEdge({
      id: `e:${rootId}->${tId}`,
      source: rootId,
      target: tId,
      relationship: threat.classification === 'confirmed' ? 'THREAT_CONFIRMED' : 'THREAT_INDICATOR',
      evidence: `${threat.source}: ${threat.title}`,
      confidence: threat.classification === 'confirmed' ? 'high' : 'medium',
      providerSource: threat.source,
    });
  }

  return {
    nodes: Array.from(nodes.values()),
    edges: Array.from(edges.values()),
  };
}
