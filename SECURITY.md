# Security Policy

## Architecture Security Model

DomainScope is a **completely serverless, browser-only** Domain Health and OSINT Intelligence platform.
There is no custom backend server, no database, and no server-side secret store.

### Secret & API Key Policy

- **Zero Private API Keys in Frontend**: DomainScope never embeds private API keys, bearer tokens, or credentials in source code, `VITE_` environment variables, build artifacts, `localStorage`, or `sessionStorage`.
- **Client-Side Obfuscation Is Not Security**: Base64 encoding, hashing, or client-side encryption is never used to hide API credentials.
- **Key-Gated Providers**: Providers that require private API credentials or server-side execution (such as VirusTotal, AbuseIPDB, SecurityTrails, abuse.ch URLhaus/ThreatFox Auth-Key APIs, and raw SMTP/TCP checks) are intentionally excluded from the serverless frontend and clearly labeled as unavailable.

### Input Validation & Target Safety

- All user-supplied targets are validated strictly against domain name, IPv4, and IPv6 grammars.
- Arbitrary URL schemes (`javascript:`, `data:`, `file:`, etc.), embedded credentials (`user:pass@`), unexpected ports, and malformed labels are rejected before routing or querying.
- Loopback, private (RFC 1918 / RFC 4193), link-local, multicast, and reserved/non-routable IP targets are blocked from public OSINT lookups.
- Note: Client-side validation is a UX and browser-safety control; external providers enforce their own server-side boundaries.

### Browser Sandbox Limitations & ASM Guardrails

- Browser `fetch()` enforces Cross-Origin Resource Sharing (CORS) and Mixed Content rules.
- Browser JavaScript cannot open raw TCP/UDP sockets, perform port scans, inspect arbitrary peer TLS leaf certificates directly over raw TLS sockets, or execute WHOIS port 43 / SMTP banner queries.
- DomainScope uses only HTTPS public interfaces with verified CORS support (e.g., DNS-over-HTTPS, RDAP, RIPEstat, Certificate Transparency logs, Shodan InternetDB, Mozilla MDN HTTP Observatory v2, AlienVault OTX, StopForumSpam, and GeoJS/ipwho.is) and never uses unauthorized third-party CORS proxies.
- **ASM Scope & Ownership Verification**: The ASM Console enforces configured scope rules (apex domain match, subdomain boundaries, wildcard patterns) to separate in-scope vs. out-of-scope assets, and blocks active DNS/HTTP ownership checks or active header probes unless explicitly within scope.
- **Content Security Policy & Web Worker**: Static HTML enforces `default-src 'self'; script-src 'self'; worker-src 'self' blob:` so correlation and snapshot diffing run cleanly in a dedicated Web Worker (`src/workers/asm-worker.ts`) without eval or unsafe inline scripts.

### Reporting a Vulnerability

Because this repository is maintained privately, please report security issues directly to the repository owner via a private issue or direct security contact. Do not disclose sensitive findings publicly.
