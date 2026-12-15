import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const SCAN_DIRS = ['src', 'public', 'tests', '.github'];
const IGNORE_FILES = new Set(['package-lock.json']);

const SECRET_PATTERNS = [
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'GitHub PAT', regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g },
  { name: 'GitHub Fine-grained PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { name: 'Private Key Block', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { name: 'Generic API Key Env', regex: /VITE_[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD|PASS|AUTH)\b/g },
  { name: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { name: 'Stripe Secret Key', regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g },
];

const findings = [];

function walk(dir) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (!IGNORE_FILES.has(entry.name)) {
      const ext = path.extname(entry.name).toLowerCase();
      if (['.ts', '.tsx', '.js', '.mjs', '.json', '.yml', '.yaml', '.html', '.md', '.env'].includes(ext)) {
        const content = fs.readFileSync(full, 'utf8');
        for (const pattern of SECRET_PATTERNS) {
          const matches = content.match(pattern.regex);
          if (matches) {
            findings.push({
              file: path.relative(ROOT, full),
              rule: pattern.name,
              count: matches.length,
            });
          }
        }
      }
    }
  }
}

for (const dir of SCAN_DIRS) {
  walk(path.join(ROOT, dir));
}

if (fs.existsSync(path.join(ROOT, '.env'))) {
  findings.push({
    file: '.env',
    rule: 'Forbidden local .env file present in repository',
    count: 1,
  });
}

if (findings.length > 0) {
  console.error('Secret scan failed with potential exposures:');
  for (const f of findings) {
    console.error(` - ${f.file}: ${f.rule} (${f.count} match(es))`);
  }
  process.exit(1);
}

console.log('Secret scan passed: zero exposed private credentials or forbidden VITE_* secret variables detected.');
