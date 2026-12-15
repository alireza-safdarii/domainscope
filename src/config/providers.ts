import type { ProviderUnavailableEntry } from '@/types/intelligence';

export interface DisclosedProvider {
  id: string;
  name: string;
  category: string;
  endpoint: string;
  authRequired: false;
  corsVerified: true;
  rateLimitNote: string;
  purpose: string;
}

export const DISCLOSED_PUBLIC_PROVIDERS: DisclosedProvider[] = [
  {
    id: 'google-doh',
    name: 'Google Public DNS-over-HTTPS',
    category: 'DNS & Email DNS',
    endpoint: 'https://dns.google/resolve',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public free usage limits; client throttles concurrent lookups.',
    purpose: 'Resolves A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, PTR, and DNSSEC AD state.',
  },
  {
    id: 'cloudflare-doh',
    name: 'Cloudflare DNS-over-HTTPS',
    category: 'DNS Fallback',
    endpoint: 'https://cloudflare-dns.com/dns-query',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public free usage limits; used for cross-verification and fallback.',
    purpose: 'Redundant DNS-over-HTTPS resolution.',
  },
  {
    id: 'rdap-org',
    name: 'RDAP.org & Regional RIR RDAP',
    category: 'Domain & IP Registration',
    endpoint: 'https://rdap.org/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Registry-dependent public RDAP limits.',
    purpose:
      'Domain registration dates, registrar, nameservers, status codes, and IP allocation records.',
  },
  {
    id: 'ripestat',
    name: 'RIPEstat Data API',
    category: 'ASN, BGP, RPKI & Routing History',
    endpoint: 'https://stat.ripe.net/data/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public RIPE NCC fair-use rate limits.',
    purpose:
      'Network prefix, ASN, RPKI validation, BGP routing status, abuse contacts, and routing history.',
  },
  {
    id: 'certspotter',
    name: 'SSLMate Cert Spotter',
    category: 'Certificate Transparency',
    endpoint: 'https://api.certspotter.com/v1/issuances',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Unauthenticated free tier rate limits; may time out on ultra-large domains.',
    purpose: 'Certificate Transparency log entries, SANs, issuer info, and passive subdomains.',
  },
  {
    id: 'crt-sh',
    name: 'crt.sh Certificate Search',
    category: 'Certificate Transparency',
    endpoint: 'https://crt.sh/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public service subject to occasional 502 load throttling.',
    purpose: 'Secondary Certificate Transparency history and wildcard certificate discovery.',
  },
  {
    id: 'shodan-internetdb',
    name: 'Shodan InternetDB',
    category: 'Passive Exposure & Vulnerabilities',
    endpoint: 'https://internetdb.shodan.io/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Free public passive IP dataset.',
    purpose: 'Passively observed open ports, CPEs, hostnames, tags, and CVE identifiers.',
  },
  {
    id: 'mdn-observatory',
    name: 'Mozilla MDN HTTP Observatory v2',
    category: 'HTTPS & Security Posture',
    endpoint: 'https://observatory-api.mdn.mozilla.net/api/v2/scan',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public scan endpoint with cached results.',
    purpose: 'Server-observed HTTPS availability, HSTS, CSP, redirects, and HTTP security headers.',
  },
  {
    id: 'alienvault-otx',
    name: 'AlienVault OTX Public API',
    category: 'Threat & Historical Passive DNS',
    endpoint: 'https://otx.alienvault.com/api/v1/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public unauthenticated rate limits.',
    purpose: 'Threat pulses, malware associations, URL indicators, and historical passive DNS.',
  },
  {
    id: 'stopforumspam',
    name: 'StopForumSpam Public API',
    category: 'IP Abuse Indicators',
    endpoint: 'https://api.stopforumspam.org/api',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public fair-use limits.',
    purpose: 'Public IP abuse frequency indicators.',
  },
  {
    id: 'geoip-public',
    name: 'GeoJS & ipwho.is',
    category: 'IP Geolocation',
    endpoint: 'https://get.geojs.io/ & https://ipwho.is/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public free-tier limits.',
    purpose: 'Approximate IP geolocation, ISP, and organization metadata.',
  },
  {
    id: 'openphish-feed',
    name: 'OpenPhish Public Feed',
    category: 'Phishing Threat Feed',
    endpoint: 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'GitHub Raw CDN cached public phishing feed.',
    purpose: 'Checks targets against live confirmed phishing URLs.',
  },
  {
    id: 'tranco-rank',
    name: 'Tranco Research Rank API',
    category: 'Domain Popularity & Legitimacy',
    endpoint: 'https://tranco-list.eu/api/ranks/domain/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public academic research API.',
    purpose: '30-day top-domain popularity rank history for impersonation/legitimacy context.',
  },
  {
    id: 'tor-onionoo',
    name: 'Tor Project Onionoo API',
    category: 'Anonymization & Exit Nodes',
    endpoint: 'https://onionoo.torproject.org/details',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public Tor Project status API.',
    purpose: 'Identifies active or historical Tor relay and exit node IP addresses.',
  },
  {
    id: 'peeringdb',
    name: 'PeeringDB Public API',
    category: 'ASN & IXP Network Metadata',
    endpoint: 'https://www.peeringdb.com/api/net',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public unauthenticated fair-use limits.',
    purpose: 'Network type, traffic profile, looking glass URL, and peering policy for ASNs.',
  },
  {
    id: 'first-epss-circl',
    name: 'FIRST EPSS & CIRCL CVE Search',
    category: 'Vulnerability Exploitation Scoring',
    endpoint: 'https://api.first.org/data/v1/epss & https://cve.circl.lu/api/cve/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public research APIs.',
    purpose: 'Enriches passive CVE IDs with EPSS exploitation probability and CVE summaries.',
  },
  {
    id: 'wayback-available',
    name: 'Internet Archive Wayback Availability',
    category: 'Historical Web Snapshots',
    endpoint: 'https://archive.org/wayback/available',
    authRequired: false,
    corsVerified: true,
    rateLimitNote: 'Public archive availability API.',
    purpose: 'Latest archived web snapshot timestamp and URL for historical context.',
  },
  {
    id: 'hackertarget-reverseip',
    name: 'HackerTarget Reverse IP Lookup',
    category: 'Co-Hosted Domains',
    endpoint: 'https://api.hackertarget.com/reverseiplookup/',
    authRequired: false,
    corsVerified: true,
    rateLimitNote:
      'Strict free daily quota (~20 requests/day per IP); falls back to Shodan InternetDB hostnames.',
    purpose: 'Discovers other domains and virtual hosts sharing the same IP address.',
  },
];

export const UNAVAILABLE_PROVIDER_DISCLOSURES: ProviderUnavailableEntry[] = [
  {
    provider: 'VirusTotal / AbuseIPDB / SecurityTrails / Shodan Full API / WhoisXML',
    category: 'Threat & Historical Intelligence',
    reason: 'Private API Key Required',
    message: 'Provider Unavailable – Private API credentials or server-side processing required.',
  },
  {
    provider: 'abuse.ch URLhaus & ThreatFox APIs',
    category: 'Malware & Threat Feeds',
    reason: 'Auth-Key Required (HTTP 401)',
    message: 'Provider Unavailable – Private API credentials or server-side processing required.',
  },
  {
    provider: 'urlscan.io Search / Wayback CDX / Subdomain Center / BGP.Tools',
    category: 'Historical & Subdomain Datasets',
    reason: 'Browser CORS Policy Restriction',
    message:
      'Provider Unavailable – Direct browser requests are blocked by missing CORS headers without a server-side proxy.',
  },
  {
    provider: 'Spamhaus DNSBL (zen.spamhaus.org / dbl.spamhaus.org)',
    category: 'DNS Blacklists',
    reason: 'Open Resolver Policy Block',
    message:
      'Provider Unavailable – DNSBL providers reject queries originating from public DoH resolvers (8.8.8.8 / 1.1.1.1).',
  },
  {
    provider: 'Raw TLS Socket Handshake / WHOIS Port 43 / Direct SMTP Verification',
    category: 'Protocol & Network Inspection',
    reason: 'Browser Sandbox Restriction',
    message:
      'Provider Unavailable – Browser JavaScript cannot open raw TCP/UDP sockets; DomainScope uses CT logs, RDAP, DoH, and MDN Observatory instead.',
  },
];
