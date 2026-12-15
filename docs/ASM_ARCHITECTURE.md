# DomainScope — Advanced Attack Surface Management (ASM) Architecture

## 1. Feature Gap Analysis (Baseline OSINT → Enterprise Browser ASM)

| Capability Area | Previous Baseline (`DomainScope OSINT`) | Upgraded ASM Platform (`/asm`) |
|---|---|---|
| Local Storage | `localStorage` scan history & compact baseline | **IndexedDB (`domainscope_asm_v1`)** with indexed `targets`, `assets`, `snapshots`, `findings`, `imported_scans`, `preferences`, plus full JSON Backup/Restore |
| Asset Inventory | Flat subdomain/IP display per view | Unified typed inventory with **Criticality**, **Environment**, **Owner**, **Tags**, **Verification Status**, and **Scope Status** |
| Port & Service Intel | Shodan InternetDB passive ports only | Shodan InternetDB + **Nmap XML (`-oX`) / JSON Importer** correlated cleanly to discovered assets (never fabricating active scans) |
| Attack Surface Diff | Previous-vs-current delta only | **Arbitrary Snapshot-vs-Snapshot Diff Engine** comparing Subdomains, IPs, DNS, Tech, Hosting, Certs, Security Headers, Endpoints, & Risk Delta |
| Attack Paths | Entity relationship graph only | **Attack Path Discovery Engine** computing prioritized multi-hop exposure chains + interactive Cytoscape Attack Path Graph |
| Risk & Triage | Non-scored 4-indicator Health only | **Explainable ASM Risk Scoring Engine** (`Critical`/`High`/`Medium`/`Low`/`Informational`) + **Posture Score (0–100)** + Finding Triage (Status, Priority, Notes, False Positive) |
| Scope & Ownership | Target input validation only | **Authorized Scope Boundary Guard** + DNS TXT / `.well-known/domainscope.txt` Ownership Verification |
| Shadow IT | Basic admin/staging string warning | Structured **Potential Shadow IT Detector** across CT logs, DNS, dangling CNAMEs, and expiring certificates |
| Monitoring | Manual scan + completion notification | **Active-Tab Continuous Monitoring** scheduler + Web Worker diffing + alert log (explicitly scoped to active browser sessions) |
| Reporting & Themes | JSON, PQC, STIX, CSV, MD; Dark-only | Full **HTML, PDF (Print), JSON, CSV** ASM Executive Reports + **Dark & Light Themes** (Dark default) |

## 2. Serverless Browser Constraints & Design Boundaries

- **Zero Backend / Zero Private Keys**: Runs 100% inside browser JS/Web Workers/IndexedDB; deploys statically to GitHub Pages.
- **CORS Transparency**: Third-party HTTP responses without `Access-Control-Allow-Origin: *` are marked `Inaccessible` rather than guessed; passive headers come from Mozilla MDN HTTP Observatory or authorized imports.
- **No Raw TCP Scanning**: Arbitrary port scans are impossible in browsers; ports come strictly from passive Shodan InternetDB or user-imported Nmap XML/JSON scan files.
- **Monitoring Scope**: Scheduled refreshes execute reliably while the browser tab/app remains open; background execution after browser termination is not promised.

## 3. Implementation Roadmap (Phases 6–12)

1. **Storage & Worker Core**: `src/types/asm.ts`, `src/utils/asm-db.ts` (IndexedDB), `src/workers/asm-worker.ts` (off-thread diff/path/risk computation).
2. **ASM Engines**: `src/modules/asm/scope-and-ownership.ts`, `nmap-importer.ts`, `asset-inventory.ts`, `shadow-it.ts`, `risk-engine.ts`, `diff-engine.ts`, `attack-paths.ts`.
3. **ASM Console UI & Themes**: `src/utils/theme.ts`, `src/pages/AsmDashboardPage.tsx`, modular views for all 12 ASM sections + SVG analytics charts + Cytoscape Attack Surface & Attack Path graphs.
4. **Reporting & Backup**: `src/utils/asm-reports.ts` (HTML, JSON, CSV, printable PDF + full IndexedDB backup/restore).
5. **QA & GitHub Pages Verification**: Vitest ASM unit/integration tests, Playwright E2E desktop + mobile verification, ESLint, `tsc`, secret check, static `vite build`.
