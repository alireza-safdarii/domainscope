<div align="center">

# 🛡️ DomainScope — پلتفرم هوش تهدید، سلامت دامنه و مدیریت سطح حمله

**Zero-Backend Serverless Domain Health, OSINT Intelligence & Attack Surface Management (ASM) Platform**

[![Live Platform](https://img.shields.io/badge/Live_Platform-scan.alirezasafdari.ir-0d9488?style=for-the-badge&logo=googlechrome&logoColor=white)](https://scan.alirezasafdari.ir/)
[![ASM Console](https://img.shields.io/badge/ASM_Console-%2Fasm%2Fiana.org-10b981?style=for-the-badge&logo=radar&logoColor=white)](https://scan.alirezasafdari.ir/asm/iana.org)
[![OSINT Mode](https://img.shields.io/badge/OSINT_Workbench-%2Fanalyze-3b82f6?style=for-the-badge&logo=gnubash&logoColor=white)](https://scan.alirezasafdari.ir/analyze/iana.org?mode=osint)
[![Zero Backend](https://img.shields.io/badge/Architecture-100%25_Client--Side-64748b?style=for-the-badge)](#)
[![PQC Signed](https://img.shields.io/badge/PQC_Integrity-ML--DSA--65_%2B_SHA3--512-6366f1?style=for-the-badge)](#)
[![License](https://img.shields.io/badge/License-Non--Commercial-f59e0b?style=for-the-badge)](./LICENSE)

**[🇮🇷 نسخه فارسی (Persian)](#persian-docs)** &nbsp;|&nbsp; **[🇬🇧 English Documentation](#english-docs)**

</div>

---

<a id="persian-docs"></a>

<div dir="rtl">

## 🛡️ دامین‌اسکوپ — پلتفرم تحلیل سلامت دامنه، OSINT و ASM (مستندات فارسی)

**DomainScope** یک پلتفرم امنیت سایبری، جمع‌آوری اطلاعات باز (**OSINT**) و مدیریت سطح حمله (**Attack Surface Management**) **۱۰۰٪ سمت کاربر (100% Serverless / Client-Side)** است که برای صاحبان وب‌سایت، تحلیلگران SOC، شکارچیان تهدید (**Threat Hunters**)، مهندسان شبکه و پژوهشگران امنیت ساخته شده است. تمام کوئری‌های DNS، RDAP، شفافیت گواهینامه (CT)، IP/ASN، تکنولوژی و تاریخچه مستقیماً از مرورگر شما به سرویس‌های عمومی دارای CORS و بدون نیاز به بک‌اند، VPS یا کلید API محرمانه انجام می‌شوند.

> 🚀 **نسخه آنلاین بدون نیاز به نصب یا سرور:**
> هم‌اکنون از طریق **[https://scan.alirezasafdari.ir/](https://scan.alirezasafdari.ir/)** وارد شوید یا مستقیم دامنه/IP خود را در **[کنسول OSINT](https://scan.alirezasafdari.ir/analyze/iana.org?mode=osint)** و **[کنسول ASM](https://scan.alirezasafdari.ir/asm/iana.org)** تحلیل کنید.

---

### 🧩 دیاگرام معماری بدون سرور (Serverless Browser Architecture)

```mermaid
flowchart LR
    A["ورودی هدف (Domain / IPv4 / IPv6)"] -->|"اعتبارسنجی سخت‌گیرانه در مرورگر"| B["موتور تحلیل موازی (Promise.allSettled)"]
    B -->|"DoH / RDAP / CT / RIPEstat / InternetDB"| C["Domain Health (4 شاخص بدون امتیاز عددی)"]
    B -->|"NVD / EPSS / Check-Host / Globalping / XposedOrNot"| D["Domain OSINT (۱۹ بخش + گراف Cytoscape)"]
    D -->|"Web Worker + همبستگی"| E["کنسول ASM (IndexedDB Local Database)"]
    E -->|"مقایسه اسنپ‌شات و مسیر حمله"| F["خروجی گزارش (HTML / PDF / STIX 2.1 / CSV / ML-DSA-65 JSON)"]
```

---

### ✨ ویژگی‌ها و امکانات کلیدی

* **🛡️ دو تجربه‌ی مجزا + کنسول ASM:** تفکیک کامل محیط ساده **Domain Health** (با وضعیت شفاف `Clean` / `Warning` / `Problem` / `Unknown` بدون امتیاز عددی دلخواه) از میزکار تخصصی **Domain OSINT** و کنسول ۱۲بخشی **Attack Surface Management Console**.
* **🌐 تجمیع کامل ساب‌دامین‌ها و تمام IPهای مرتبط:** استخراج غیرتهاجمی ساب‌دامین‌ها از Cert Spotter / crt.sh / AlienVault OTX / HackerTarget HostSearch، تشخیص Wildcard DNS و Dangling CNAME، و **غنی‌سازی خودکار تمام IPهای یکتای به‌دست‌آمده از ساب‌دامین‌ها** در بخش‌های IP، ASN، BGP/RPKI، موقعیت مکانی و Shodan InternetDB.
* **🔬 ماتریس تکنولوژی، زبان برنامه‌نویسی و CVE برای کل ساب‌دامین‌ها:** تشخیص خودکار سرورها، فریم‌ورک‌ها و زبان‌های برنامه‌نویسی (PHP، ASP.NET / C#، Java، Node.js، Python، Ruby) از روی هدرها و کوکی‌ها (HackerTarget HTTP Headers و Globalping) به همراه تطبیق خودکار با **NIST NVD v2**، **CIRCL CVE** و **FIRST EPSS**.
* **☁️ بررسی نشت IP اصلی پشت کلادفلر و CDN:** بررسی خودکار زیربخش‌های پروکسی‌نشده، رکوردهای `MX`، رکوردهای `SPF (ip4:)` و تاریخچه Passive DNS در بخش `Exposure Intelligence` با تفکیک واضح از IPهای Edge خود CDN.
* **📡 تست‌های زنده‌ی توزیع‌شده جهانی و نشت اعتبار:** اجرای خودکار بررسی‌های چندمنطقه‌ای از طریق **Check-Host.net JSON API** و **jsDelivr Globalping API**، بررسی نشت ایمیل‌های SOA/مدیریتی در **XposedOrNot** در کنار کاتالوگ **HIBP** و جستجوی کد در مخازن عمومی **GitHub**.
* **🕸️ گراف تعاملی روابط و مسیرهای حمله (Cytoscape.js):** رسم مبتنی بر شواهد (بدون یال ساختگی) بین دامنه، ساب‌دامین‌ها، رکوردهای DNS، IPها، ASN، ارائه‌دهندگان هاست/CDN، گواهینامه‌ها، تکنولوژی‌ها و یافته‌های تهدید همراه با خروجی PNG و JSON.
* **🗄️ پایگاه‌داده محلی IndexedDB + Web Worker در کنسول ASM:** نگهداری تاریخچه اسنپ‌شات‌ها، مقایسه دو اسنپ‌شات (**Asset Diff**)، تشخیص احتمالی **Shadow IT**، مدیریت اهمیت دارایی‌ها، ورود نتایج مجاز **Nmap XML/JSON**، محدودسازی اسکوپ و تایید مالکیت (`DNS TXT` / `.well-known`)، پایش دوره‌ای Active-Tab و Backup/Restore کامل.
* **🔐 صفر کلید محرمانه + امضای گزارش پساکوانتومی:** هیچ کلید محرمانه‌ای در کد، باندل یا `VITE_*` قرار نمی‌گیرد و گزارش‌های خروجی JSON با الگوریتم استاندارد **ML-DSA-65 (FIPS 204)** و **SHA3-512** در مرورگر امضا می‌شوند.

---

### 🧭 مقایسه بخش‌های اصلی پلتفرم

| ویژگی / بخش | Domain Health (`/analyze/:target`) | Domain OSINT (`/analyze/:target?mode=osint`) | ASM Console (`/asm/:target`) |
| :--- | :--- | :--- | :--- |
| **مخاطب هدف** | صاحبان سایت، کسب‌وکارها و کاربران عمومی | تحلیلگران SOC، مهندسان شبکه و Threat Hunters | تیم‌های امنیت و مدیریت سطح حمله مداوم |
| **مدل ارزیابی** | دقیقاً ۴ شاخص (`Clean` / `Warning` / `Problem` / `Unknown`) | ۱۹ ماژول اطلاعاتی + ابزارهای Recon زنده | امتیاز وضعیت قابل‌توضیح (۰–۱۰۰) + مدیریت Triage یافته‌ها |
| **تصویرسازی گراف** | — | گراف کامل روابط زیرساختی (`Cytoscape.js`) | نقشه ریسک‌محور دارایی‌ها + گراف مسیرهای حمله |
| **ذخیره‌سازی و مقایسه** | تاریخچه مرورگر و مقایسه دو دامنه (`/compare`) | اسنپ‌شات قبلی، STIX 2.1، Markdown و CSV | دیتابیس محلی IndexedDB + Asset Diff + گزارش Executive HTML/PDF |

---

### 📊 منابع داده عمومی و حدود امنیتی مرورگر

* **DNS-over-HTTPS (DoH):** Cloudflare DNS، Google Public DNS، Mozilla DoH، AliDNS، Quad9 (RFC 8484 Wire) و فالبک NetworkCalc
* **ثبت دامنه و گواهینامه:** RDAP.org، رجیستری مستقیم TLDها (مانند Verisign)، SSLMate Cert Spotter و crt.sh
* **IP، ASN و شبکه‌های توزیع‌شده:** RIPEstat (BGP، RPKI، Prefix، Neighbours، WHOIS)، GeoJS، ipwho.is، PeeringDB، Tor Onionoo، Check-Host.net JSON API و jsDelivr Globalping API
* **آسیب‌پذیری، نشت و تهدید:** Shodan InternetDB، NIST NVD v2، CIRCL CVE Search، FIRST EPSS، Mozilla MDN HTTP Observatory v2، AlienVault OTX، OpenPhish، StopForumSpam، Have I Been Pwned Public Catalog & k-Anonymity Range، XposedOrNot، Tranco، Wayback Machine و GitHub Public Search

> ⚠️ **محدودیت‌های ذاتی مرورگر:** مرورگرها قادر به اسکن خام پورت TCP/UDP، بررسی مستقیم هندشیک TLS سوکت یا عبور از سایت‌های فاقد هدر `Access-Control-Allow-Origin` نیستند. دامین‌اسکوپ هرگز داده‌ی جعلی یا خطای پنهان تولید نمی‌کند و سرویس‌های نیازمند کلید پولی یا فاقد CORS را به‌وضوح `Unavailable` اعلام می‌نماید.

---

### 🛠️ راه‌اندازی محلی، تست و امنیت

```bash
# ۱. دریافت مخزن از گیت‌هاب
git clone https://github.com/alireza-safdarii/domainscope.git
cd domainscope

# ۲. نصب وابستگی‌ها و اجرای سرور توسعه
npm install
npm run dev
```

```bash
# اجرای کامل بررسی‌های کیفیت، امنیت و تست‌ها
npm run lint
npm run typecheck
npm run test
npm run security:secrets
npm run build
npm run test:e2e
```

---

### ❓ سوالات متداول (FAQ)

**آیا DomainScope نیاز به سرور اختصاصی، دیتابیس خارجی یا تنظیم کلید API دارد؟**
خیر؛ تمام کدها به صورت استاتیک روی GitHub Pages (`scan.alirezasafdari.ir`) میزبانی می‌شوند و همه‌ی بررسی‌ها مستقیماً از مرورگر کاربر با APIهای عمومی دارای CORS و ذخیره‌سازی محلی در IndexedDB اجرا می‌گردند.

**چرا گاهی بخش Certificates تیک زرد نشان می‌دهد؟**
بخش گواهینامه‌ها هم‌زمان از `SSLMate Cert Spotter` و `crt.sh` استعلام می‌گیرد؛ زمانی که `crt.sh` دچار تایم‌اوت یا خطای `502` شود اما `Cert Spotter` با موفقیت پاسخ دهد، وضعیت با شفافیت به صورت `partial` (تیک زرد) ثبت می‌شود.

**آیا اگر تمام رکوردهای دامنه پشت کلادفلر پروکسی شده باشد باز هم IP اصلی پیدا می‌شود؟**
کشف IP پشت کلادفلر به‌صورت تماماً غیرتهاجمی از روی ساب‌دامین‌های پروکسی‌نشده، رکوردهای `MX`، آدرس‌های `SPF (ip4:)` و تاریخچه Passive DNS انجام می‌شود. اگر تمام رکوردها به‌درستی پشت کلادفلر مخفی شده باشند، `0 candidates` نمایش داده شده و لینک جستجوی SSL در Shodan برای بررسی تکمیلی ارائه می‌گردد.

---

### 🤝 مشارکت، مستندات و لایسنس

* 📘 **مستندات تکمیلی:** [معماری پلتفرم](docs/ARCHITECTURE.md) · [معماری ASM و تحلیل شکاف](docs/ASM_ARCHITECTURE.md) · [سیاست امنیت](SECURITY.md) · [راهنمای مشارکت](CONTRIBUTING.md) · [اطلاعیه کتابخانه‌های شخص ثالث](THIRD_PARTY_NOTICES.md)
* اگر این پروژه برای شما مفید بود، با دادن **ستاره (⭐ Star)** از آن حمایت کنید.

📄 این پروژه تحت مجوز **[Non-Commercial License](./LICENSE)** منتشر شده است (استفاده، کپی و ویرایش برای اهداف شخصی، آموزشی و غیرتجاری آزاد است؛ برای استفاده تجاری با صاحب اثر تماس بگیرید).

</div>

---

<a id="english-docs"></a>

<div dir="ltr">

## 🌍 DomainScope — Serverless Domain Health, OSINT & ASM Platform (English Documentation)

**DomainScope** is an open-source (**Non-Commercial License**), **zero-backend, 100% browser-executed cybersecurity platform** combining a simplified **Domain Health** assessment, a multi-module **Domain OSINT Workbench**, and a 12-section **Attack Surface Management (ASM) Console**. All DNS, RDAP, Certificate Transparency, IP/ASN/BGP, CVE, breach, and distributed probe workflows run straight from your browser against CORS-enabled public providers with zero private API keys, zero VPS dependencies, and zero fabricated findings.

> 🚀 **Live Web App (Zero Backend, Client-Side Only):**
> Launch directly at **[https://scan.alirezasafdari.ir/](https://scan.alirezasafdari.ir/)**, inspect a target in **[OSINT Mode](https://scan.alirezasafdari.ir/analyze/iana.org?mode=osint)**, or manage assets inside the **[ASM Console](https://scan.alirezasafdari.ir/asm/iana.org)**. *(Source repository: [github.com/alireza-safdarii/domainscope](https://github.com/alireza-safdarii/domainscope)).*

---

### 🧩 Serverless Browser Execution Flow

```mermaid
flowchart LR
    A["Validated Target (Domain / IPv4 / IPv6)"] -->|"Strict Client Input Validation"| B["Parallel Intelligence Pipeline"]
    B -->|"DoH / RDAP / CT / RIPEstat / InternetDB"| C["Domain Health (4 Non-Scored Indicators)"]
    B -->|"NVD / EPSS / Check-Host / Globalping / XposedOrNot"| D["Domain OSINT (19 Modules + Cytoscape Graph)"]
    D -->|"Web Worker Correlation & Diff"| E["ASM Console (IndexedDB Local Database)"]
    E -->|"Snapshot Diff & Attack Paths"| F["Signed Exports (HTML / PDF / STIX 2.1 / CSV / ML-DSA-65)"]
```

---

### ✨ Key Features

* **🛡️ Distinct Domain Health, OSINT & ASM Workflows:** Keeps **Domain Health** concise with strictly `Clean`, `Warning`, `Problem`, and `Unknown` indicators (no arbitrary 0–100 health score), while providing deep infrastructure correlation in **Domain OSINT** and continuous posture tracking inside **ASM Console**.
* **🌐 Full Subdomain IP Enrichment Pipeline:** Discovers subdomains passively via Cert Spotter, crt.sh, AlienVault OTX, and HackerTarget HostSearch, checks wildcard DNS & dangling CNAMEs, and automatically merges **every unique subdomain IP** back into IP Intelligence, ASN/BGP/RPKI, Geolocation, Threats, Exposure, Technologies, Relationship Graph, and ASM Assets.
* **🔬 Subdomain & Related-Domain Tech, Language & CVE Matrix:** Extracts web servers, frameworks, and backend programming languages (`PHP`, `ASP.NET / C#`, `Java`, `Node.js`, `Python`, `Ruby`) from live HTTP headers/cookies (HackerTarget & Globalping) and correlates CVEs via **NIST NVD API v2**, **CIRCL CVE Search**, and **FIRST EPSS** across root, subdomain, SAN sibling, and co-hosted targets.
* **☁️ Passive CDN / Cloudflare Origin IP Discovery:** Inspects unproxied subdomains, `MX` host IPs, `SPF ip4:` records, and OTX passive DNS history inside `Exposure Intelligence`, filtering out CDN Anycast ASNs so false CDN duplicates are never reported as origin leaks.
* **📡 Automated Global Probes, Breach & Leak Checks:** Executes multi-node network probes directly in-browser via **Check-Host.net JSON API** and **jsDelivr Globalping API**, checks SOA/role email exposures via **XposedOrNot** alongside HIBP Public Breaches & k-Anonymity hash-range verification, and searches public repository mentions via **GitHub Search API**.
* **🕸️ Interactive Relationship Graph & Attack Paths (`Cytoscape.js`):** Evidence-backed topology graph with node filtering, search, confidence ratings, source attribution, and PNG/JSON export.
* **🗄️ IndexedDB + Web Worker ASM Console:** Local asset criticality/owner/tag management, Shadow IT classification, authorized **Nmap XML/JSON scan import**, scope boundary & DNS/HTTP ownership verification, snapshot-vs-snapshot **Asset Diff**, active-tab monitoring, and full IndexedDB JSON backup/restore.
* **🔐 Zero Secret Exposure + Post-Quantum Integrity:** Enforces CI secret scanning (`npm run security:secrets`), strict browser CSP (`worker-src 'self' blob:`), and **ML-DSA-65 (FIPS 204) + SHA3-512** report signing via `@noble/post-quantum`.

---

### 📊 Technology Stack & Data Sources

| Layer | Technologies & Public CORS Providers |
| :--- | :--- |
| **Frontend & Visualization** | React 19, TypeScript (strict), Vite 7, Tailwind CSS, shadcn/ui / Radix, Lucide Icons, React Router, TanStack Query, Cytoscape.js |
| **Browser Storage & Workers** | IndexedDB (`domainscope_asm_v1`), Web Worker (`src/workers/asm-worker.ts`), Service Worker PWA (`public/sw.js`) |
| **Cryptography** | `@noble/post-quantum` (ML-DSA-65 FIPS 204) + `@noble/hashes` (SHA3-512) + Web Crypto SHA-1 (HIBP k-Anonymity) |
| **Public DNS & Registration** | Cloudflare DoH, Google DoH, Mozilla DoH, AliDNS, Quad9 binary DoH, NetworkCalc DNS fallback, RDAP.org, Registry RDAP |
| **Infrastructure & Recon** | RIPEstat, GeoJS, ipwho.is, PeeringDB, Tor Onionoo, Shodan InternetDB, Check-Host.net JSON API, jsDelivr Globalping API |
| **CT, Threats, CVEs & Leaks** | SSLMate Cert Spotter, crt.sh, MDN HTTP Observatory v2, NIST NVD v2, CIRCL CVE, FIRST EPSS, AlienVault OTX, OpenPhish, StopForumSpam, HIBP, XposedOrNot, HackerTarget, Tranco, Wayback, GitHub Search |

---

### 🛠️ Local Development, Testing & Verification

```bash
# 1. Clone the repository
git clone https://github.com/alireza-safdarii/domainscope.git
cd domainscope

# 2. Install dependencies and start local dev server
npm install
npm run dev
```

```bash
# Run full QA, security & browser test suite
npm run lint
npm run typecheck
npm run test
npm run security:secrets
npm run build
npm run test:e2e
```

---

### ❓ Frequently Asked Questions (FAQ)

**Does DomainScope require a backend server or private API keys?**
No. The entire platform compiles to static assets hosted on GitHub Pages (`scan.alirezasafdari.ir`) and executes strictly in the browser using CORS-enabled public APIs and IndexedDB storage.

**Why can some features show `Unavailable` or `Unknown`?**
Browser JavaScript cannot open raw TCP sockets (port scans / raw TLS handshakes), bypass missing CORS headers, or query paid credential-gated APIs safely. DomainScope reports those boundaries transparently rather than fabricating data.

**What does Cloudflare Origin IP Exposure Check detect?**
It checks passive DNS/CT/email misconfigurations (unproxied subdomains, MX servers, `SPF ip4:` ranges, and historical passive DNS) while filtering CDN ASNs. If all records are cleanly proxied, it reports `0 candidates` and offers a Shodan SSL pivot link.

---

### 🤝 Documentation, Contributing & License

* 📘 **Additional Docs:** [Architecture Spec](docs/ARCHITECTURE.md) · [ASM Architecture & Gap Analysis](docs/ASM_ARCHITECTURE.md) · [Security Policy](SECURITY.md) · [Contributing Guide](CONTRIBUTING.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md)
* Contributions, bug reports, and pull requests are welcome. If you find this project helpful, please support it with a **Star ⭐**.

📄 Licensed under the **[Non-Commercial License](./LICENSE)** (free for personal, educational, and non-commercial use; commercial use requires prior written permission).

</div>
