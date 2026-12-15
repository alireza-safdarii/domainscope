# DomainScope

**Serverless Domain Health & OSINT Intelligence Platform**

DomainScope is a completely serverless, browser-executed cybersecurity platform that delivers two tailored experiences in one unified interface:

- **Domain Health**: A clear, non-technical assessment of Domain Reputation, SSL Certificate posture, IP Reputation, and Email Reputation using a strict `Clean` / `Warning` / `Problem` / `Unknown` status model.
- **Domain OSINT**: A 12-module intelligence workbench and interactive **Cytoscape.js Relationship Graph** for SOC analysts, threat hunters, and network engineers.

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
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
