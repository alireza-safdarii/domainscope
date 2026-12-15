# DomainScope Architecture Specification

## 1. Overview

DomainScope is a completely serverless, browser-executed Domain Health and OSINT Intelligence platform built with React, TypeScript (strict mode), Vite, Tailwind CSS, TanStack Query, React Router, and Cytoscape.js.

No dedicated backend server, VPS, database, Redis, Celery, or secret store is used. All intelligence collection, normalization, correlation, and graph construction execute inside the user's browser against CORS-enabled, keyless public data providers.

## 2. Dual-Experience Design

1. **Domain Health (Consumer & Small Business Experience)**
   - Presents **exactly four** primary indicators:
     1. Domain Reputation
     2. SSL Certificate
     3. IP Reputation
     4. Email Reputation
   - Uses a strict four-state status model: `Clean`, `Warning`, `Problem`, `Unknown` (no arbitrary 0–100 score).
   - Explicitly differentiates Domain Reputation, IP Reputation, Email Sending IP Reputation, and Email Deliverability.

2. **Domain OSINT (Security & Infrastructure Analyst Experience)**
   - 12 structured intelligence modules: Registration, Subdomains, DNS, IP, ASN & Network, Certificates, Technologies, Email Infrastructure, External Relationships, Threat Intelligence, Exposure Intelligence, and Historical Intelligence.
   - Interactive **Cytoscape.js Relationship Graph** linking Domains, Subdomains, DNS Records, IP Addresses, ASNs, Hosting/Cloud Providers, Certificates, Email Infrastructure, Technologies, and External Services — strictly grounded in verifiable evidence with confidence levels and source attribution.

## 3. Intelligence Engine & Provider Matrix

Every provider implements an independent adapter returning:
`{ value, status, source, timestamp, confidence, availability, error, evidence }`.

Orchestration uses `Promise.allSettled`, `AbortController` request timeouts, bounded retries, client-side rate limiting, and TanStack Query caching.

### Verified CORS-Enabled, Keyless Public Providers

| Provider | Endpoint | Capability | Notes |
|---|---|---|---|
| Google DoH | `https://dns.google/resolve` | A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, PTR, DNSSEC (`AD`) | Primary DoH resolver (`ACAO: *`) |
| Cloudflare DoH | `https://cloudflare-dns.com/dns-query` | Redundant DoH verification | `Accept: application/dns-json` (`ACAO: *`) |
| RDAP.org & RIR RDAP | `https://rdap.org/domain/{domain}`, `rdap.db.ripe.net`, `rdap.apnic.net` | Registration, registrar, events, nameservers, status | IP RDAP falls back to RIPEstat when an RIR lacks CORS |
| RIPEstat | `https://stat.ripe.net/data/...` | ASN, prefix, BGP routing status, RPKI validity, abuse contact, routing history | `ACAO: *` |
| SSLMate Cert Spotter | `https://api.certspotter.com/v1/issuances` | CT logs, SANs, issuer, validity, passive subdomains | Free tier rate-limited (`ACAO: *`) |
| crt.sh | `https://crt.sh/?q=...&output=json` | Secondary CT log history | Short timeout due to occasional 502s (`ACAO: *`) |
| Shodan InternetDB | `https://internetdb.shodan.io/{ip}` | Passive ports, CPEs, hostnames, tags, CVEs | Zero-auth passive IP dataset (`ACAO: *`) |
| Mozilla MDN HTTP Observatory v2 | `https://observatory-api.mdn.mozilla.net/api/v2/scan` | Security headers, HSTS, CSP, HTTPS/TLS posture | Server-observed HTTP posture (`ACAO: *`) |
| AlienVault OTX | `https://otx.alienvault.com/api/v1/indicators/...` | Threat pulses, passive DNS history, malware/URLs | Echoes `ACAO` |
| StopForumSpam | `https://api.stopforumspam.org/api` | Public IP abuse frequency | `ACAO: *` |
| GeoJS / ipwho.is / FreeIPAPI | HTTPS GeoIP APIs | Approximate IP geolocation, org/ISP fallback | All `ACAO: *` over HTTPS |

### Explicitly Unavailable Providers (No Backend / No Private Keys)

- **abuse.ch URLhaus & ThreatFox APIs**: Require an `Auth-Key` header (`401 Unauthorized` without key).
- **VirusTotal, AbuseIPDB, SecurityTrails, WhoisXML, Shodan Full API**: Require private API keys.
- **urlscan.io Search, Wayback CDX, Subdomain Center, BGP.Tools**: Lack `Access-Control-Allow-Origin` headers for direct browser `fetch()`.
- **Spamhaus DNSBL (`zen.spamhaus.org`, `dbl.spamhaus.org`) via DoH**: Blocked on open public resolvers (`need.to.know.only`).
- **Raw TCP/UDP Port Scans, WHOIS Port 43, Direct SMTP Banner Probes, Raw Peer TLS Handshakes**: Not supported by browser JavaScript sandboxes.

All unavailable sources display:
`"Provider Unavailable – Private API credentials or server-side processing required."` (or the corresponding browser-CORS/protocol limitation).

## 4. Browser Security & Privacy

- Strict input validation for domains, IPv4, and IPv6; rejects URL schemes, credentials, ports, malformed inputs, and loopback/private/reserved IPs for public lookups.
- Local scan history (optional convenience cache in `localStorage`) stores only target names and timestamps, never credentials, and includes one-click deletion.
- Exported reports include an optional client-side **SHA3-512** integrity digest computed via audited `@noble/hashes`.
