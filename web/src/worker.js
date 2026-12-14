import { parseLog } from '../../server/parser.js';
import { detect } from '../../server/detector.js';
const PII = {
  NIK: /\b\d{6}(?:[04][1-9]|[1256]\d|[37][01])(?:0[1-9]|1[0-2])\d{6}\b/g,
  'Nomor HP': /(?:\+62|\b62|\b0)8\d{8,11}\b/g,
  Email: /[\w.+-]+@[\w-]+\.[a-z]{2,}/gi,
};
onmessage = async ({ data }) => {
  const { file = data, rules, blocklist, team } = data;
  try {
    const text = await file.text();
    const { events, skipped } = parseLog(file.name, text);
    if (!events.length) throw new Error('Tidak ada baris berisi alamat IP. Periksa format file.');
    const pii = Object.entries(PII).map(([k, re]) => [k, new Set(text.match(re)).size]).filter(([, n]) => n);
    const incidents = detect(events, blocklist, rules);
    const bad = events.filter((e) => e.attacks.size);
    const count = (list) => Object.entries(list.reduce((a, k) => { if (k) a[k] = (a[k] || 0) + 1; return a; }, {}));
    const top = (list) => count(list).sort((a, b) => b[1] - a[1]).slice(0, 10);
    const stats = [
      ['Serangan per jam (WIB)', 'Attacks per hour (WIB)', count(bad.map((e) => e.ts && `${String((e.ts.getUTCHours() + 7) % 24).padStart(2, '0')}.00`)).sort()],
      ['Tingkat keparahan', 'Severity', count(incidents.map((i) => i.severity))],
      ['10 IP penyerang teratas', 'Top 10 attacker IPs', top(bad.map((e) => e.ip))],
      ['Endpoint paling disasar', 'Top targeted endpoints', top(bad.map((e) => e.url?.split('?')[0].slice(0, 60)))],
    ];
    const extra = team && {
      sha256: Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', await file.arrayBuffer())), (b) => b.toString(16).padStart(2, '0')).join(''),
      incidents: incidents.slice(0, 1000).map((i) => ({ ...i, evidence: i.evidence.slice(0, 500) })),
      flagged: bad.slice(0, 2500).map((e) => ({ ts: e.ts, ip: e.ip, method: e.method, url: e.url?.slice(0, 300), status: e.status, action: e.action, port: e.port, attacks: [...e.attacks], severity: e.severity, raw: e.raw.slice(0, 500) })),
    };
    postMessage({ name: file.name, lines: events.length, skipped, pii, incidents, stats, ...extra });
  } catch (e) { postMessage({ error: e.message }); }
};
