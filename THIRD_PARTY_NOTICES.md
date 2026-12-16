# Third-Party Notices and Attributions

DomainScope uses the following open-source libraries and references. All original copyright notices and license terms are preserved.

## Direct Runtime Dependencies

| Component | Repository / Source | License | Usage in DomainScope | Modifications |
|---|---|---|---|---|
| React & React DOM | https://github.com/facebook/react | MIT | UI rendering engine | Used via npm package unmodified |
| React Router | https://github.com/remix-run/react-router | MIT | Client-side routing (`/`, `/analyze/:target`) | Used via npm package unmodified |
| TanStack Query | https://github.com/TanStack/query | MIT | Async provider caching, retries, cancellation | Used via npm package unmodified |
| Cytoscape.js | https://github.com/cytoscape/cytoscape.js | MIT | Interactive Relationship Graph visualization | Used via npm package unmodified |
| Lucide React | https://github.com/lucide-icons/lucide | ISC | UI and cybersecurity status iconography | Used via npm package unmodified |
| Radix UI Primitives | https://github.com/radix-ui/primitives | MIT | Accessible Tooltip, Tabs, and Dialog primitives | Wrapped with DomainScope dark theme styles |
| tldts | https://github.com/remusao/tldts | MIT | Public Suffix List (PSL) domain/subdomain parsing | Used via npm package unmodified |
| @noble/hashes | https://github.com/paulmillr/noble-hashes | MIT | Audited SHA3-512 cryptographic digest for exported reports | Used via npm package unmodified |
| @noble/post-quantum | https://github.com/paulmillr/noble-post-quantum | MIT | Audited FIPS 204 ML-DSA-65 report signing & verification | Used via npm package unmodified |
| class-variance-authority | https://github.com/joe-bell/cva | Apache-2.0 | Component variant styling | Used via npm package unmodified |
| clsx | https://github.com/lukeed/clsx | MIT | Conditional className utility | Used via npm package unmodified |
| tailwind-merge | https://github.com/dcastil/tailwind-merge | MIT | Tailwind CSS class conflict resolution | Used via npm package unmodified |

## Architectural & Rule References (Permissive Licenses Reviewed)

- **lissy93/web-check** (`https://github.com/lissy93/web-check`, MIT License): Reviewed modular OSINT architecture concepts and HTTP header fingerprinting rules (`src/providers/technology.ts`). DomainScope implements an independent browser-only TypeScript engine without Node.js server handlers.
- **jsdelivr/globalping** (`https://github.com/jsdelivr/globalping`): Public open-source multi-region measurement API (`https://api.globalping.io/v1/measurements`) consumed as a distributed HTTP/Ping/DNS fallback alongside Check-Host JSON API (`src/providers/live-recon.ts`).
- **XposedOrNot/XposedOrNot-API** (`https://github.com/XposedOrNot/XposedOrNot-API`, MIT License): Public email breach lookup REST endpoint consumed in browser (`src/providers/live-recon.ts`).
- **projectdiscovery/subfinder** (`https://github.com/projectdiscovery/subfinder`, MIT License) & **musana/CF-Hero** (`https://github.com/musana/CF-Hero`, MIT badge): Inspired passive subdomain + IP correlation and origin exposure detection (`src/providers/enrichment.ts`, `src/modules/osint/origin-exposure.ts`).
- **globalcyberalliance/domain-security-scanner** (`https://github.com/globalcyberalliance/domain-security-scanner`, Apache-2.0 License) & **marmot7775/dns-audit** (`https://github.com/marmot7775/dns-audit`, MIT License): Inspired recursive SPF lookup tree, Null-MX, MTA-STS, TLS-RPT, BIMI, and DANE TLSA checks (`src/modules/osint/email-analysis.ts`).
- **lockfale/OSINT-Framework** (`https://github.com/lockfale/OSINT-Framework`, MIT License): Inspired categorized reconnaissance pivot directory in `ReconToolsSection` (`src/components/osint/OsintModulesView.tsx`).
- **OpenCTI-Platform/opencti** (`https://github.com/OpenCTI-Platform/opencti`, Apache-2.0): Referenced STIX 2.1 bundle schema conventions for client-side IOC export (`src/utils/export-report.ts`).
- **0x727/FingerprintHub** (`https://github.com/0x727/FingerprintHub`, MIT License) & **projectdiscovery/wappalyzergo** (`https://github.com/projectdiscovery/wappalyzergo`, MIT License): Reviewed permissive-license fingerprint patterns; DomainScope uses clean-room passive DNS/TXT/MX/NS/CNAME and HTTP Observatory header rules.
- **publicsuffix/list** (`https://github.com/publicsuffix/list`, MPL-2.0): Underlying Public Suffix List data consumed via `tldts`.
- **paulmillr/noble-post-quantum** (`https://github.com/paulmillr/noble-post-quantum`, MIT License): Audited FIPS 204 ML-DSA-65 report signing & verification paired with `@noble/hashes` SHA3-512.

*Note: GPL-3.0 repositories discovered during research (such as `enthec/webappanalyzer`, `lissy93/wapalyzer`, and `dochne/wappalyzer`) were explicitly excluded to prevent copyleft license incompatibility.*
