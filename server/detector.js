export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];
const rank = (s) => (s ? SEVERITIES.length - SEVERITIES.indexOf(s) : 0);
const WINDOW = 5 * 60 * 1000;

const SIGNATURES = [
  ['SQL Injection', /(\bunion\b[\s\S]{0,40}\bselect\b)|(['"`]\s*(or|and)\s+['"`]?\w+['"`]?\s*=)|\b(sleep|benchmark|pg_sleep)\s*\(|information_schema|;\s*drop\s+table/i],
  ['XSS', /<\s*script|javascript:|\bon(error|load|mouseover)\s*=|<\s*(svg|img|iframe)[^>]*\bon\w+=/i],
  ['Path Traversal', /(\.\.[\/\\]){2,}|\/etc\/(passwd|shadow)|boot\.ini/i],
  ['Command Injection', /[;|&`]\s*(cat|wget|curl|bash|sh|nc|whoami|id)\b|\$\((cat|wget|curl|whoami|id)\b/i],
];
const SCANNERS = /sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei|hydra/i;
const PROBES = /\/(\.env|\.git\/|wp-admin|wp-login|phpmyadmin|server-status|\.aws\/)/i;

function decode(value) {
  let out = value;
  for (let i = 0; i < 2; i++) {
    out = out.replace(/\+/g, ' ').replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }
  return out.replace(/\/\*[\s\S]*?\*\//g, ' ');
}

const failed = (e) => /fail|invalid_credentials/i.test(e.action || '') ||
  ([401, 403].includes(e.status) && /login|signin|auth|ssh/i.test(e.url || ''));
const succeeded = (e) => /success|accepted/i.test(e.action || '') ||
  (e.status >= 200 && e.status < 400 && e.method === 'POST' && /login|signin|auth/i.test(e.url || ''));
const denied = (e) => /deny|drop|block|reject/i.test(e.action || '');

export function detect(events, blocklist = [], rules = []) {
  const found = new Map();
  events.forEach((e) => { e.attacks = new Set(); e.severity = null; });

  const flag = (e, type, severity) => {
    e.attacks.add(type);
    if (rank(severity) > rank(e.severity)) e.severity = severity;
    const key = `${e.ip}|${type}`;
    const inc = found.get(key) || { ip: e.ip, type, severity, hits: 0, first: null, last: null, evidence: e.raw };
    inc.hits++;
    if (rank(severity) > rank(inc.severity)) { inc.severity = severity; inc.evidence = e.raw; }
    if (e.ts && (!inc.first || e.ts < inc.first)) inc.first = e.ts;
    if (e.ts && (!inc.last || e.ts > inc.last)) inc.last = e.ts;
    found.set(key, inc);
  };

  const byIp = new Map();
  for (const e of events) {
    if (!byIp.has(e.ip)) byIp.set(e.ip, []);
    byIp.get(e.ip).push(e);

    const text = decode(e.url || '');
    const ok = e.status >= 200 && e.status < 300;
    for (const [type, re] of SIGNATURES) {
      if (!re.test(text)) continue;
      const base = type === 'XSS' ? 'Medium' : 'High';
      flag(e, type, ok && type !== 'XSS' ? 'Critical' : base);
    }
    const haystack = `${text} ${e.agent || ''}`.toLowerCase();
    for (const r of rules) if (haystack.includes(r.pattern.toLowerCase())) flag(e, r.name, r.severity);
    if (SCANNERS.test(e.agent || '')) flag(e, 'Scanner', 'Medium');
    if (PROBES.test(text)) flag(e, 'Sensitive Path Probe', ok ? 'High' : 'Low');
    if (blocklist.some((b) => (b.endsWith('.') ? e.ip.startsWith(b) : e.ip === b))) flag(e, 'Blocklisted IP', 'High');
  }

  for (const list of byIp.values()) {
    const timed = list.filter((e) => e.ts).sort((a, b) => a.ts - b.ts);

    // Brute force: 5 kegagalan atau lebih dalam 5 menit; berhasil sesudahnya berarti akun kemungkinan jebol
    const fails = timed.filter(failed);
    const burst = new Set();
    for (let start = 0, end = 0; end < fails.length; end++) {
      while (fails[end].ts - fails[start].ts > WINDOW) start++;
      if (end - start >= 4) for (let i = start; i <= end; i++) burst.add(fails[i]);
    }
    if (burst.size) {
      burst.forEach((e) => flag(e, 'Brute Force', 'High'));
      const lastFail = Math.max(...[...burst].map((e) => e.ts));
      const win = timed.find((e) => succeeded(e) && e.ts >= lastFail && e.ts - lastFail <= WINDOW);
      if (win) flag(win, 'Brute Force', 'Critical');
    }

    // Port scan: 10 port berbeda atau lebih ditolak dalam 1 menit
    const drops = timed.filter((e) => denied(e) && e.port !== null);
    const scan = new Set();
    const ports = new Map();
    for (let start = 0, end = 0; end < drops.length; end++) {
      ports.set(drops[end].port, (ports.get(drops[end].port) || 0) + 1);
      while (drops[end].ts - drops[start].ts > 60000) {
        const p = drops[start++].port;
        if (ports.get(p) === 1) ports.delete(p); else ports.set(p, ports.get(p) - 1);
      }
      if (ports.size >= 10) for (let i = start; i <= end; i++) scan.add(drops[i]);
    }
    scan.forEach((e) => flag(e, 'Port Scan', 'Medium'));

    const burstOf = (items, n, ms) => {
      const out = new Set();
      for (let s = 0, e = 0, done = 0; e < items.length; e++) {
        while (items[e].ts - items[s].ts > ms) s++;
        if (e - s + 1 >= n) { for (let i = Math.max(s, done); i <= e; i++) out.add(items[i]); done = e + 1; }
      }
      return out;
    };
    burstOf(timed, 100, 60000).forEach((e) => flag(e, 'Rate Spike', 'Medium'));
    burstOf(timed.filter((e) => [401, 403, 404, 500].includes(e.status)), 20, WINDOW).forEach((e) => flag(e, 'HTTP Status Anomaly', 'Medium'));
    timed.filter((e) => (failed(e) || succeeded(e)) && (e.ts.getUTCHours() + 7) % 24 < 5).forEach((e) => flag(e, 'Off-hours Login', 'Low'));
  }

  for (const list of byIp.values()) {
    if (new Set(list.flatMap((e) => [...e.attacks])).size >= 3) list.filter((e) => e.attacks.size).forEach((e) => flag(e, 'Multi-vector', 'Critical'));
  }

  return [...found.values()];
}
