# DomainScope

**Serverless Domain Health & OSINT Intelligence Platform**

DomainScope is a completely serverless, browser-executed cybersecurity platform that delivers tailored experiences in one unified interface:

- **Domain Health (`/analyze/:target`)**: A clear, non-technical assessment of Domain Reputation, SSL Certificate posture, IP Reputation, and Email Reputation using a strict `Clean` / `Warning` / `Problem` / `Unknown` status model (never an arbitrary numeric score).
- **Domain OSINT (`/analyze/:target?mode=osint`)**: A multi-module intelligence workbench and interactive **Cytoscape.js Relationship Graph** for SOC analysts, threat hunters, and network engineers.
- **Attack Surface Management Console (`/asm/:target`)**: A 12-section browser-native ASM workspace backed by **IndexedDB** (`domainscope_asm_v1`) and a **Web Worker**, offering Asset Inventory, Risk-Aware Attack Surface Map, Attack Paths, Exposure Intelligence, Explainable Posture Scoring, Snapshot-vs-Snapshot Asset Diff, Scope & Ownership Verification, Shadow IT Detection, Authorized Nmap XML/JSON Scan Import, Active-Tab Continuous Monitoring, and HTML/PDF/JSON/CSV Reporting + Full Local Backup/Restore.

## Core Principles

- **100% Serverless**: Zero dedicated backend servers, VPS, databases, Redis, or Celery workers.
- **Zero Private API Keys**: Never embeds private keys in source code, bundles, `VITE_*` env vars, or browser storage.
- **Zero Fabricated Findings**: Displays real, verifiable intelligence from CORS-enabled public sources or `Unknown` / explicit unavailability notices.
- **Privacy-First**: All queries run directly from your browser to disclosed public providers (`dns.google`, `cloudflare-dns.com`, `rdap.org`, `stat.ripe.net`, `api.certspotter.com`, `crt.sh`, `internetdb.shodan.io`, `observatory-api.mdn.mozilla.net`, `otx.alienvault.com`, `api.stopforumspam.org`, `ipwho.is`, `get.geojs.io`).

## Technology Stack

- **Frontend**: React, TypeScript (strict mode), Vite, Tailwind CSS, shadcn/ui primitives, Lucide Icons, React Router, TanStack Query, Cytoscape.js
- **Testing & QA**: Vitest, React Testing Library, Playwright, ESLint, Prettier
- **Deployment**: GitHub Actions + GitHub Pages (subject to repository plan compatibility)

## Getting Started

```bash
npm install
npm run dev
```

## Quality & Security Scripts

```bash
npm run lint
npm run typecheck
npm run test
npm run security:secrets
npm run build
npm run test:e2e
```

## Documentation

- [Architecture Specification](docs/ARCHITECTURE.md)
- [ASM Platform Architecture & Feature Gap Analysis](docs/ASM_ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)

## Troubleshooting & Browser Limitations

- **CORS & HTTP Header Inspection**: If a target server does not send `Access-Control-Allow-Origin` headers, direct browser `fetch()` cannot read its HTTP status, headers, or body; DomainScope marks those targets `Inaccessible` instead of fabricating results.
- **Port & Service Discovery**: Browsers cannot open raw TCP/UDP sockets. DomainScope relies strictly on passive datasets (Shodan InternetDB) and user-imported authorized Nmap XML (`-oX`) or JSON files.
- **Continuous Monitoring**: Scheduled ASM monitoring uses IndexedDB + browser Notification API only while an active browser tab remains open; no background server daemon runs when the browser is closed.
