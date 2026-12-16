import type {
  CertTransparencyEntry,
  DnsQueryBundle,
  ExternalRelationship,
  IpIntelligenceData,
  ObservatoryData,
  TechnologyFinding,
} from '@/types/intelligence';

interface SignatureRule {
  pattern: RegExp;
  name: string;
  category: TechnologyFinding['category'];
  role: ExternalRelationship['role'];
}

const NS_PROVIDERS: SignatureRule[] = [
  {
    pattern: /cloudflare\.com$/i,
    name: 'Cloudflare DNS',
    category: 'DNS Provider',
    role: 'DNS Provider',
  },
  { pattern: /awsdns-/i, name: 'Amazon Route 53', category: 'DNS Provider', role: 'DNS Provider' },
  {
    pattern: /googledomains\.com$|google\.com$/i,
    name: 'Google Cloud DNS',
    category: 'DNS Provider',
    role: 'DNS Provider',
  },
  {
    pattern: /azure-dns\./i,
    name: 'Microsoft Azure DNS',
    category: 'DNS Provider',
    role: 'DNS Provider',
  },
  { pattern: /nsone\.net$/i, name: 'NS1 (IBM)', category: 'DNS Provider', role: 'DNS Provider' },
  {
    pattern: /ultradns\./i,
    name: 'Vercara UltraDNS',
    category: 'DNS Provider',
    role: 'DNS Provider',
  },
  {
    pattern: /akam\.net$|akamaiedge\.net$/i,
    name: 'Akamai Edge DNS',
    category: 'DNS Provider',
    role: 'DNS Provider',
  },
  { pattern: /dnsimple\.com$/i, name: 'DNSimple', category: 'DNS Provider', role: 'DNS Provider' },
  {
    pattern: /digitalocean\.com$/i,
    name: 'DigitalOcean DNS',
    category: 'DNS Provider',
    role: 'DNS Provider',
  },
  {
    pattern: /vercel-dns\.com$/i,
    name: 'Vercel DNS',
    category: 'DNS Provider',
    role: 'DNS Provider',
  },
  {
    pattern: /netlify\.com$/i,
    name: 'Netlify DNS',
    category: 'DNS Provider',
    role: 'DNS Provider',
  },
];

const MX_PROVIDERS: SignatureRule[] = [
  {
    pattern: /google\.com$|googlemail\.com$/i,
    name: 'Google Workspace Mail',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /protection\.outlook\.com$|mail\.eo\.outlook\.com$/i,
    name: 'Microsoft 365 Exchange Online',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /pphosted\.com$/i,
    name: 'Proofpoint Email Security',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /mimecast\.com$/i,
    name: 'Mimecast',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /protonmail\.ch$|proton\.ch$/i,
    name: 'Proton Mail',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /zoho\.com$|zoho\.eu$/i,
    name: 'Zoho Mail',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /fastmail\.com$|messagingengine\.com$/i,
    name: 'Fastmail',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /amazonses\.com$/i,
    name: 'Amazon SES',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /sendgrid\.net$/i,
    name: 'Twilio SendGrid',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /mailgun\.org$/i,
    name: 'Mailgun',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /cloudflare\.net$/i,
    name: 'Cloudflare Email Routing',
    category: 'Email Provider',
    role: 'Email Provider',
  },
];

const TXT_SAAS_PATTERNS: SignatureRule[] = [
  {
    pattern: /google-site-verification=/i,
    name: 'Google Search Console / Workspace',
    category: 'Analytics / Verification',
    role: 'Third-Party SaaS / Verification',
  },
  {
    pattern: /MS=ms/i,
    name: 'Microsoft 365 Domain Verification',
    category: 'Analytics / Verification',
    role: 'Third-Party SaaS / Verification',
  },
  {
    pattern: /apple-domain-verification=/i,
    name: 'Apple Business / Services',
    category: 'Analytics / Verification',
    role: 'Third-Party SaaS / Verification',
  },
  {
    pattern: /facebook-domain-verification=/i,
    name: 'Meta Domain Verification',
    category: 'Analytics / Verification',
    role: 'Third-Party SaaS / Verification',
  },
  {
    pattern: /atlassian-domain-verification=/i,
    name: 'Atlassian Cloud',
    category: 'Analytics / Verification',
    role: 'Third-Party SaaS / Verification',
  },
  {
    pattern: /docusign=/i,
    name: 'DocuSign',
    category: 'Analytics / Verification',
    role: 'Third-Party SaaS / Verification',
  },
  {
    pattern: /stripe-verification=/i,
    name: 'Stripe Payment Verification',
    category: 'Payment / SaaS',
    role: 'Payment Infrastructure',
  },
  {
    pattern: /slack-domain-verification=/i,
    name: 'Slack Workspace',
    category: 'Analytics / Verification',
    role: 'Third-Party SaaS / Verification',
  },
  {
    pattern: /hubspot-developer-verification=/i,
    name: 'HubSpot',
    category: 'Analytics / Verification',
    role: 'Third-Party SaaS / Verification',
  },
  {
    pattern: /include:_spf\.google\.com/i,
    name: 'Google Workspace (SPF)',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /include:spf\.protection\.outlook\.com/i,
    name: 'Microsoft 365 (SPF)',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /include:sendgrid\.net/i,
    name: 'SendGrid (SPF)',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /include:servers\.mcsv\.net/i,
    name: 'Mailchimp (SPF)',
    category: 'Email Provider',
    role: 'Email Provider',
  },
  {
    pattern: /include:amazonses\.com/i,
    name: 'Amazon SES (SPF)',
    category: 'Email Provider',
    role: 'Email Provider',
  },
];

const ASN_CLOUD_CDN_PATTERNS: SignatureRule[] = [
  { pattern: /cloudflare/i, name: 'Cloudflare CDN / WAF', category: 'CDN', role: 'CDN / WAF' },
  { pattern: /akamai/i, name: 'Akamai CDN', category: 'CDN', role: 'CDN / WAF' },
  { pattern: /fastly/i, name: 'Fastly CDN', category: 'CDN', role: 'CDN / WAF' },
  {
    pattern: /amazon|aws/i,
    name: 'Amazon Web Services (AWS)',
    category: 'Cloud / Hosting',
    role: 'Cloud / Hosting Provider',
  },
  {
    pattern: /google/i,
    name: 'Google Cloud Platform',
    category: 'Cloud / Hosting',
    role: 'Cloud / Hosting Provider',
  },
  {
    pattern: /microsoft/i,
    name: 'Microsoft Azure',
    category: 'Cloud / Hosting',
    role: 'Cloud / Hosting Provider',
  },
  {
    pattern: /digitalocean/i,
    name: 'DigitalOcean',
    category: 'Cloud / Hosting',
    role: 'Cloud / Hosting Provider',
  },
  {
    pattern: /hetzner/i,
    name: 'Hetzner Online',
    category: 'Cloud / Hosting',
    role: 'Cloud / Hosting Provider',
  },
  {
    pattern: /ovh/i,
    name: 'OVHcloud',
    category: 'Cloud / Hosting',
    role: 'Cloud / Hosting Provider',
  },
  {
    pattern: /linode|akamai connected cloud/i,
    name: 'Akamai / Linode',
    category: 'Cloud / Hosting',
    role: 'Cloud / Hosting Provider',
  },
];

export function detectTechnologiesAndRelationships(params: {
  dns: DnsQueryBundle | null;
  ips: IpIntelligenceData[];
  certificates: CertTransparencyEntry[];
  observatory: ObservatoryData | null;
}): {
  technologies: TechnologyFinding[];
  relationships: ExternalRelationship[];
} {
  const { dns, ips, certificates, observatory } = params;
  const technologies: TechnologyFinding[] = [];
  const relationships: ExternalRelationship[] = [];
  const seenTech = new Set<string>();
  const seenRel = new Set<string>();

  const addBoth = (
    name: string,
    category: TechnologyFinding['category'],
    role: ExternalRelationship['role'],
    evidence: string,
    source: string,
    confidence: TechnologyFinding['confidence'] = 'high',
  ) => {
    const techKey = `${category}:${name}`;
    if (!seenTech.has(techKey)) {
      seenTech.add(techKey);
      technologies.push({ name, category, confidence, evidence, source });
    }
    const relKey = `${role}:${name}`;
    if (!seenRel.has(relKey)) {
      seenRel.add(relKey);
      relationships.push({ entity: name, role, evidence, confidence, source });
    }
  };

  if (dns) {
    for (const ns of dns.records.NS ?? []) {
      const host = ns.data.replace(/\.$/, '');
      for (const rule of NS_PROVIDERS) {
        if (rule.pattern.test(host)) {
          addBoth(rule.name, rule.category, rule.role, `NS record: ${host}`, ns.resolver);
        }
      }
    }

    for (const mx of dns.records.MX ?? []) {
      const mxHost = mx.data.split(/\s+/).pop()?.replace(/\.$/, '') ?? mx.data;
      for (const rule of MX_PROVIDERS) {
        if (rule.pattern.test(mxHost)) {
          addBoth(rule.name, rule.category, rule.role, `MX record: ${mxHost}`, mx.resolver);
        }
      }
    }

    for (const txt of dns.records.TXT ?? []) {
      for (const rule of TXT_SAAS_PATTERNS) {
        if (rule.pattern.test(txt.data)) {
          addBoth(
            rule.name,
            rule.category,
            rule.role,
            `TXT record match (${txt.data.slice(0, 64)})`,
            txt.resolver,
          );
        }
      }
    }
  }

  for (const ip of ips) {
    const ownerText = `${ip.asnName ?? ''} ${ip.organization ?? ''} ${ip.isp ?? ''}`.trim();
    if (!ownerText) continue;

    let matchedRule = false;
    for (const rule of ASN_CLOUD_CDN_PATTERNS) {
      if (rule.pattern.test(ownerText)) {
        matchedRule = true;
        addBoth(
          rule.name,
          rule.category,
          rule.role,
          `IP ${ip.ip} routed via AS${ip.asn ?? '?'} (${ownerText})`,
          ip.sources.join(', ') || 'RIPEstat',
        );
      }
    }

    if (!matchedRule && ip.asnName) {
      const relKey = `Cloud / Hosting Provider:${ip.asnName}`;
      if (!seenRel.has(relKey)) {
        seenRel.add(relKey);
        relationships.push({
          entity: ip.asnName,
          role: 'Cloud / Hosting Provider',
          evidence: `IP ${ip.ip} belongs to AS${ip.asn ?? '?'}`,
          confidence: 'medium',
          source: ip.sources.join(', ') || 'RIPEstat',
        });
      }
    }

    for (const cpe of ip.cpes) {
      const cpeParts = cpe.split(':');
      const vendor = cpeParts[3];
      const product = cpeParts[4];
      const version = cpeParts[5] && cpeParts[5] !== '*' ? cpeParts[5] : undefined;
      if (product) {
        const label = vendor && vendor !== product ? `${vendor} ${product}` : product;
        const techKey = `Web Server:${label}:${version ?? ''}`;
        if (!seenTech.has(techKey)) {
          seenTech.add(techKey);
          technologies.push({
            name: label,
            version,
            cpe,
            category: 'Web Server',
            confidence: 'medium',
            evidence: `Passive CPE observed on ${ip.ip}: ${cpe}`,
            source: 'Shodan InternetDB',
          });
        }
      }
    }
  }

  for (const cert of certificates.slice(0, 20)) {
    const relKey = `Certificate Authority:${cert.issuerName}`;
    if (!seenRel.has(relKey)) {
      seenRel.add(relKey);
      relationships.push({
        entity: cert.issuerName,
        role: 'Certificate Authority',
        evidence: `CT certificate issued (${cert.commonName ?? cert.dnsNames[0] ?? 'SAN'})`,
        confidence: 'high',
        source: cert.source,
      });
    }
  }

  if (observatory?.grade) {
    const techKey = `Security:HTTP Security Posture (${observatory.grade})`;
    if (!seenTech.has(techKey)) {
      seenTech.add(techKey);
      technologies.push({
        name: `HTTPS Security Headers (Observatory Grade ${observatory.grade})`,
        category: 'Security',
        confidence: 'high',
        evidence: `MDN HTTP Observatory v2 passed ${observatory.testsPassed ?? 0}/${observatory.testsQuantity ?? 0} checks`,
        source: 'Mozilla MDN HTTP Observatory v2',
      });
    }
  }

  return { technologies, relationships };
}

/*
 * HTTP Response Header Fingerprinting & CPE/CVE Correlation Lab
 * Pattern approach inspired by: https://github.com/Lissy93/web-check (MIT)
 * Runs purely in-browser on user-supplied or simulated test headers without CORS violations.
 */
export const FAKE_TEST_HTTP_HEADERS = [
  'HTTP/1.1 200 OK',
  'Server: nginx/1.18.0 (Ubuntu)',
  'X-Powered-By: PHP/7.4.33',
  'X-Generator: WordPress 5.8.2',
  'CF-RAY: 8f1a2b3c4d5e6f70-FRA',
  'Strict-Transport-Security: max-age=31536000; includeSubDomains',
  'X-Content-Type-Options: nosniff',
].join('\n');

export interface ParsedHeaderTechFinding {
  name: string;
  vendor: string;
  product: string;
  version?: string;
  category: TechnologyFinding['category'];
  headerEvidence: string;
}

export function parseHttpHeadersForTechnologies(rawHeaders: string): {
  findings: ParsedHeaderTechFinding[];
  missingSecurityHeaders: string[];
} {
  const lines = rawHeaders
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const headerMap = new Map<string, string[]>();
  for (const line of lines) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    const arr = headerMap.get(key) ?? [];
    arr.push(val);
    headerMap.set(key, arr);
  }

  const findings: ParsedHeaderTechFinding[] = [];
  const seenKeys = new Set<string>();
  const addFinding = (item: ParsedHeaderTechFinding) => {
    const key = `${item.category}:${item.name}:${item.version ?? ''}`.toLowerCase();
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push(item);
  };

  const serverVals = (headerMap.get('server') ?? []).join(' ');
  const poweredVals = (headerMap.get('x-powered-by') ?? []).join(' ');
  const generatorVals = (headerMap.get('x-generator') ?? []).join(' ');
  const cookieVals = (headerMap.get('set-cookie') ?? []).join(' ');
  const linkVals = (headerMap.get('link') ?? []).join(' ');
  const turboVals = (headerMap.get('x-turbo-charged-by') ?? []).join(' ');

  const matchProduct = (
    sourceText: string,
    regex: RegExp,
    name: string,
    vendor: string,
    product: string,
    category: TechnologyFinding['category'],
    headerName: string,
  ) => {
    const m = sourceText.match(regex);
    if (m) {
      addFinding({
        name,
        vendor,
        product,
        version: m[1] || undefined,
        category,
        headerEvidence: `${headerName}: ${sourceText.slice(0, 120)}`,
      });
    }
  };

  // Web servers & edge proxies
  matchProduct(
    serverVals,
    /\bnginx(?:\/([\d.]+))?/i,
    'Nginx',
    'f5',
    'nginx',
    'Web Server',
    'Server',
  );
  matchProduct(
    serverVals,
    /\bopenresty(?:\/([\d.]+))?/i,
    'OpenResty',
    'openresty',
    'openresty',
    'Web Server',
    'Server',
  );
  matchProduct(
    serverVals,
    /\bapache(?:\/([\d.]+))?/i,
    'Apache HTTP Server',
    'apache',
    'http_server',
    'Web Server',
    'Server',
  );
  matchProduct(
    `${serverVals} ${turboVals}`,
    /\blitespeed(?:\/([\d.]+))?/i,
    'LiteSpeed',
    'litespeedtech',
    'openlitespeed',
    'Web Server',
    turboVals ? 'X-Turbo-Charged-By' : 'Server',
  );
  matchProduct(
    serverVals,
    /\bmicrosoft-iis(?:\/([\d.]+))?/i,
    'Microsoft IIS',
    'microsoft',
    'internet_information_services',
    'Web Server',
    'Server',
  );
  matchProduct(serverVals, /\bcaddy\b/i, 'Caddy', 'caddyserver', 'caddy', 'Web Server', 'Server');
  matchProduct(
    serverVals,
    /\bgunicorn(?:\/([\d.]+))?/i,
    'Gunicorn',
    'gunicorn',
    'gunicorn',
    'Web Server',
    'Server',
  );
  matchProduct(serverVals, /\buvicorn\b/i, 'Uvicorn', 'encode', 'uvicorn', 'Web Server', 'Server');
  matchProduct(
    serverVals,
    /\bcloudflare\b/i,
    'Cloudflare Edge',
    'cloudflare',
    'cloudflare',
    'CDN',
    'Server',
  );
  matchProduct(
    serverVals,
    /\barvancloud\b/i,
    'ArvanCloud Edge',
    'arvancloud',
    'arvancloud',
    'CDN',
    'Server',
  );

  // Programming languages & frameworks from X-Powered-By, Set-Cookie, and specialized headers
  matchProduct(
    poweredVals,
    /\bphp(?:\/([\d.]+))?/i,
    'PHP',
    'php',
    'php',
    'Programming Language',
    'X-Powered-By',
  );
  if (/\bPHPSESSID\b/i.test(cookieVals) || /\blaravel_session\b/i.test(cookieVals)) {
    addFinding({
      name: 'PHP',
      vendor: 'php',
      product: 'php',
      category: 'Programming Language',
      headerEvidence: `Set-Cookie: ${/\blaravel_session\b/i.test(cookieVals) ? 'laravel_session' : 'PHPSESSID'}`,
    });
  }
  if (/\blaravel_session\b/i.test(cookieVals)) {
    addFinding({
      name: 'Laravel',
      vendor: 'laravel',
      product: 'laravel',
      category: 'CMS / Framework',
      headerEvidence: 'Set-Cookie: laravel_session',
    });
  }

  if (
    /\basp\.net\b/i.test(poweredVals) ||
    headerMap.has('x-aspnet-version') ||
    headerMap.has('x-aspnetmvc-version') ||
    /\bASP\.NET_SessionId\b/i.test(cookieVals) ||
    /\.ASPXAUTH/i.test(cookieVals)
  ) {
    const aspVer = headerMap.get('x-aspnet-version')?.[0];
    addFinding({
      name: 'ASP.NET (.NET / C#)',
      vendor: 'microsoft',
      product: 'asp.net',
      version: aspVer,
      category: 'Programming Language',
      headerEvidence: aspVer
        ? `X-AspNet-Version: ${aspVer}`
        : headerMap.has('x-aspnetmvc-version')
          ? `X-AspNetMvc-Version: ${headerMap.get('x-aspnetmvc-version')?.[0] ?? ''}`
          : /\basp\.net\b/i.test(poweredVals)
            ? `X-Powered-By: ${poweredVals}`
            : 'Set-Cookie: ASP.NET_SessionId',
    });
  }

  if (/\bJSESSIONID\b/i.test(cookieVals) || /\bservlet\b|\bjsp\b/i.test(poweredVals)) {
    addFinding({
      name: 'Java (Servlet / JVM)',
      vendor: 'oracle',
      product: 'jdk',
      category: 'Programming Language',
      headerEvidence: /\bJSESSIONID\b/i.test(cookieVals)
        ? 'Set-Cookie: JSESSIONID'
        : `X-Powered-By: ${poweredVals}`,
    });
  }

  if (/\bexpress\b|\bnext\.?js\b/i.test(poweredVals) || /\bconnect\.sid\b/i.test(cookieVals)) {
    addFinding({
      name: 'Node.js',
      vendor: 'nodejs',
      product: 'node.js',
      category: 'Programming Language',
      headerEvidence: /\bconnect\.sid\b/i.test(cookieVals)
        ? 'Set-Cookie: connect.sid'
        : `X-Powered-By: ${poweredVals}`,
    });
  }

  if (
    /\bgunicorn\b|\buvicorn\b|\bwerkzeug\b|\bwaitress\b/i.test(serverVals) ||
    /\bcsrftoken\b/i.test(cookieVals)
  ) {
    addFinding({
      name: 'Python',
      vendor: 'python',
      product: 'python',
      category: 'Programming Language',
      headerEvidence: /\bcsrftoken\b/i.test(cookieVals)
        ? 'Set-Cookie: csrftoken'
        : `Server: ${serverVals}`,
    });
  }

  if (/\bphusion passenger\b/i.test(poweredVals) || /\b_rails_session\b/i.test(cookieVals)) {
    addFinding({
      name: 'Ruby',
      vendor: 'ruby-lang',
      product: 'ruby',
      category: 'Programming Language',
      headerEvidence: /\b_rails_session\b/i.test(cookieVals)
        ? 'Set-Cookie: _rails_session'
        : `X-Powered-By: ${poweredVals}`,
    });
  }

  matchProduct(
    poweredVals,
    /\bexpress\b/i,
    'Express.js',
    'expressjs',
    'express',
    'CMS / Framework',
    'X-Powered-By',
  );
  matchProduct(
    poweredVals,
    /\bnext\.?js\b/i,
    'Next.js',
    'vercel',
    'next.js',
    'CMS / Framework',
    'X-Powered-By',
  );
  matchProduct(
    `${generatorVals} ${linkVals}`,
    /\bwordpress(?:\s+([\d.]+))?/i,
    'WordPress',
    'wordpress',
    'wordpress',
    'CMS / Framework',
    generatorVals ? 'X-Generator' : 'Link',
  );
  if (/wp-json/i.test(linkVals) || headerMap.has('x-pingback')) {
    addFinding({
      name: 'WordPress',
      vendor: 'wordpress',
      product: 'wordpress',
      category: 'CMS / Framework',
      headerEvidence: headerMap.has('x-pingback')
        ? `X-Pingback: ${headerMap.get('x-pingback')?.[0] ?? ''}`
        : 'Link: wp-json API',
    });
  }
  matchProduct(
    generatorVals,
    /\bdrupal(?:\s+([\d.]+))?/i,
    'Drupal',
    'drupal',
    'drupal',
    'CMS / Framework',
    'X-Generator',
  );

  if (headerMap.has('cf-ray') && !findings.some((f) => f.vendor === 'cloudflare')) {
    addFinding({
      name: 'Cloudflare Proxy / WAF',
      vendor: 'cloudflare',
      product: 'cloudflare',
      category: 'CDN',
      headerEvidence: `CF-RAY: ${headerMap.get('cf-ray')?.[0] ?? ''}`,
    });
  }
  if (headerMap.has('x-vercel-id')) {
    addFinding({
      name: 'Vercel Edge Network',
      vendor: 'vercel',
      product: 'vercel',
      category: 'CDN',
      headerEvidence: `X-Vercel-Id: ${headerMap.get('x-vercel-id')?.[0] ?? ''}`,
    });
  }
  if (headerMap.has('x-nf-request-id')) {
    addFinding({
      name: 'Netlify Edge',
      vendor: 'netlify',
      product: 'netlify',
      category: 'CDN',
      headerEvidence: `X-NF-Request-ID: ${headerMap.get('x-nf-request-id')?.[0] ?? ''}`,
    });
  }

  const requiredSecurityHeaders = [
    'strict-transport-security',
    'content-security-policy',
    'x-frame-options',
    'x-content-type-options',
  ];
  const missingSecurityHeaders = requiredSecurityHeaders.filter((h) => !headerMap.has(h));

  return { findings, missingSecurityHeaders };
}
