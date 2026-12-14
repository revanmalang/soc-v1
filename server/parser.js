const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const ACCESS = /^(\S+) \S+ (\S+) \[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{2})(\d{2})\] "(\S+) (.*?)(?: HTTP\/[\d.]+)?" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/;
const SSH = /^(\w{3})\s+(\d+) (\d{2}:\d{2}:\d{2}) .*?sshd\S*: (Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+)/;

const pick = (o, ...keys) => {
  for (const k of keys) if (o[k] !== undefined && o[k] !== null && o[k] !== '') return o[k];
  return null;
};
const int = (v) => (Number.isInteger(Number(v)) && v !== null && Math.abs(Number(v)) < 1e6 ? Number(v) : null);
const str = (v, max = 500) => (v === null || v === undefined ? null : String(v).replace(/\0/g, '').slice(0, max));
const date = (v) => {
  if (v === null || v === undefined) return null;
  const d = new Date(typeof v === 'number' && v < 1e12 ? v * 1000 : v);
  return Number.isNaN(d.getTime()) ? null : d;
};

function normalize(input, raw) {
  const o = Object.fromEntries(Object.entries(input).map(([k, v]) => [k.trim().toLowerCase(), v]));
  return {
    ts: date(pick(o, 'timestamp', 'time', 'ts', 'datetime', 'date', '@timestamp')),
    ip: str(pick(o, 'ip', 'src_ip', 'srcip', 'source_ip', 'client_ip', 'remote_addr', 'src'), 64),
    method: str(pick(o, 'method'), 16),
    url: str(pick(o, 'url', 'path', 'request', 'uri', 'payload', 'message'), 1000),
    status: int(pick(o, 'status', 'status_code', 'code')),
    action: str(pick(o, 'action', 'event', 'result'), 40),
    port: int(pick(o, 'dst_port', 'dstport', 'dport', 'port', 'dpt')),
    user: str(pick(o, 'user', 'username'), 80),
    agent: str(pick(o, 'user_agent', 'useragent', 'agent'), 300),
    raw: str(raw, 2000),
  };
}

function stamp(line) {
  const m = /\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d+) (\d\d:\d\d:\d\d)/.exec(line);
  if (!m) return /\d{4}-\d\d-\d\d[T ][\d:.]+(Z|[+-]\d\d:?\d\d)?/.exec(line)?.[0];
  const at = (y) => `${y}-${String(MONTHS[m[1]] + 1).padStart(2, '0')}-${m[2].padStart(2, '0')}T${m[3]}+07:00`;
  const year = new Date().getFullYear();
  return new Date(at(year)) - Date.now() > 864e5 ? at(year - 1) : at(year);
}

function iis(lines) {
  let head = [];
  return lines.flatMap((l) => {
    if (l.startsWith('#')) { if (l.startsWith('#Fields:')) head = l.slice(8).trim().split(' '); return []; }
    const o = Object.fromEntries(l.split(' ').map((v, i) => [head[i], v === '-' ? null : v]));
    const q = o['cs-uri-query'];
    return [normalize({ timestamp: `${o.date}T${o.time}Z`, ip: o['c-ip'], method: o['cs-method'], url: `${o['cs-uri-stem']}${q ? `?${q}` : ''}`, status: o['sc-status'], user_agent: o['cs(User-Agent)'] }, l)];
  });
}

function parseLine(line) {
  if (line.includes('filterlog')) {
    const f = line.slice(line.indexOf('filterlog')).replace(/^[^:]*:\s*/, '').split(',');
    const v6 = f[8] === '6';
    return normalize({ timestamp: stamp(line), action: f[6], ip: f[v6 ? 15 : 18], dst_port: f[v6 ? 18 : 21], url: 'firewall' }, line);
  }
  const fw = /((?:\d{1,3}\.){3}\d{1,3}):\d+->(?:\d{1,3}\.){3}\d{1,3}:(\d+)/.exec(line);
  if (fw) return normalize({ timestamp: stamp(line), ip: fw[1], dst_port: fw[2], action: /\b(drop|reject|deny|block)/i.exec(line)?.[1], url: 'firewall' }, line);
  let m = ACCESS.exec(line);
  if (m) {
    const ts = `${m[5]}-${String(MONTHS[m[4]] + 1).padStart(2, '0')}-${m[3]}T${m[6]}${m[7]}:${m[8]}`;
    return normalize({ ip: m[1], user: m[2] === '-' ? null : m[2], timestamp: ts, method: m[9], url: m[10], status: m[11], user_agent: m[12] }, line);
  }
  m = SSH.exec(line);
  if (m) {
    return normalize({ ip: m[6], user: m[5], timestamp: stamp(line), action: m[4] === 'Failed' ? 'login_failed' : 'login_success', url: 'ssh' }, line);
  }
  const kv = Object.fromEntries([...line.matchAll(/(\w+)=("[^"]*"|\S*)/g)].map((x) => [x[1].toLowerCase(), x[2].replace(/^"|"$/g, '')]));
  if (kv.src || kv.src_ip || kv.srcip || kv.ip) {
    const iso = /\d{4}-\d{2}-\d{2}[T ][\d:.]+(Z|[+-]\d{2}:?\d{2})?/.exec(line);
    const action = kv.action || /\b(BLOCK|DENY|DROP|ALLOW|ACCEPT)\b/i.exec(line)?.[1];
    return normalize({ timestamp: kv.date && kv.time ? `${kv.date}T${kv.time}+07:00` : iso?.[0], ...kv, action }, line);
  }
  const ip = /\b(?:\d{1,3}\.){3}\d{1,3}\b/.exec(line)?.[0];
  return ip ? normalize({ ip, timestamp: stamp(line), url: line }, line) : null;
}

function csvRows(text) {
  const rows = [];
  let row = [], cell = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"' && cell === '') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; }
    else if (c !== '\r') cell += c;
  }
  if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
  return rows.filter((r) => r.some((v) => v.trim()));
}

export function parseLog(filename, content) {
  const ext = filename.toLowerCase().split('.').pop();
  let items;
  if (ext === 'csv') {
    const [head, ...body] = csvRows(content);
    items = body.map((r) => normalize(Object.fromEntries((head || []).map((h, i) => [h, r[i]])), r.join(',')));
  } else if (ext === 'json') {
    let data;
    try {
      data = JSON.parse(content);
    } catch {
      data = content.split('\n').filter((l) => l.trim()).map((l) => { try { return JSON.parse(l); } catch { return null; } });
    }
    const list = Array.isArray(data) ? data : data?.logs || data?.events || [data];
    items = list.map((o) => (o && typeof o === 'object' ? normalize(o, JSON.stringify(o)) : null));
  } else {
    const lines = content.split(/\r?\n/).filter((l) => l.trim());
    items = lines.some((l) => l.startsWith('#Fields:')) ? iis(lines) : lines.map(parseLine);
  }
  const events = items.filter((e) => e && e.ip);
  return { events, skipped: items.length - events.length };
}
