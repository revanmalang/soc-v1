import crypto from 'node:crypto';
import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { getDb } from './db.js';
import { parseLog } from './parser.js';
import { detect, SEVERITIES } from './detector.js';
import rateLimit from 'express-rate-limit';
import { reputation, geo } from './intel.js';

const prod = process.env.NODE_ENV === 'production' || Boolean(process.env.VERCEL);
const secret = process.env.JWT_SECRET || (prod ? null : crypto.randomBytes(32).toString('hex'));
const STATUSES = ['Open', 'Investigating', 'Resolved'];
const MAX_LINES = 20000;
const DUMMY_HASH = bcrypt.hashSync('timing-equalizer', 12);

const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(cookieParser());
app.use('/api', rateLimit({ windowMs: 15 * 60e3, limit: 300, standardHeaders: true, legacyHeaders: false, message: { error: 'Terlalu banyak permintaan. Coba lagi nanti.' } }));
app.use('/api', (req, res, next) => (req.get('sec-fetch-site') === 'cross-site' ? res.status(403).json({ error: 'Asal permintaan ditolak' }) : next()));
app.use('/api', (req, res, next) => {
  res.set('X-Watermark', 'watchers id revan');
  const json = res.json.bind(res);
  res.json = (body) => json(body && typeof body === 'object' && !Array.isArray(body) ? { ...body, meta: 'watchers id revan' } : body);
  next();
});
app.use('/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
app.use('/api', (req, res, next) => {
  if (['GET', 'HEAD'].includes(req.method) || req.is('application/json') || req.method === 'DELETE') return next();
  res.status(415).json({ error: 'Gunakan application/json' });
});
app.use(express.json({ limit: '4400kb' }));

const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
const fail = (res, code, error) => res.status(code).json({ error });
const intId = (v) => (/^\d{1,9}$/.test(v) ? Number(v) : 0);

app.post('/api/public/geo', rateLimit({ windowMs: 15 * 60e3, limit: 10 }), wrap(async (req, res) => {
  const ips = Array.isArray(req.body?.ips) ? req.body.ips.slice(0, 10) : [];
  res.json({ configured: Boolean(process.env.IPINFO_TOKEN), results: await Promise.all(ips.map((ip) => geo(String(ip)))) });
}));

app.use('/api', wrap(async (req, res, next) => {
  if (!secret || secret.length < 32) return fail(res, 500, 'JWT_SECRET belum diatur (minimal 32 karakter)');
  req.q = await getDb();
  next();
}));


const ingestLimit = rateLimit({ windowMs: 60e3, limit: 120, standardHeaders: true, legacyHeaders: false, message: { error: 'Terlalu banyak kiriman. Coba lagi sebentar.' } });
app.post('/api/ingest', ingestLimit, wrap(async (req, res) => {
  const token = process.env.INGEST_TOKEN || '';
  if (token.length < 24) return fail(res, 503, 'INGEST_TOKEN belum diatur (minimal 24 karakter)');
  const sent = Buffer.from(String(req.get('x-ingest-token') || ''));
  const want = Buffer.from(token);
  if (sent.length !== want.length || !crypto.timingSafeEqual(sent, want)) return fail(res, 401, 'Token tidak valid');
  const { filename = 'live.log', content } = req.body || {};
  if (typeof filename !== 'string' || typeof content !== 'string' || !/\.(log|csv|json)$/i.test(filename)) return fail(res, 400, 'Kirim filename (.log/.csv/.json) dan content');
  const { events, skipped } = parseLog(filename, content);
  if (!events.length) return fail(res, 422, 'Tidak ada baris yang bisa dibaca');
  if (events.length > MAX_LINES) return fail(res, 413, `Maksimal ${MAX_LINES} baris per kiriman`);
  const sha256 = crypto.createHash('sha256').update(`${Date.now()}|${crypto.randomBytes(8).toString('hex')}|${content}`).digest('hex');
  req.user = { username: 'ingest' };
  await store(req, res, { filename, sha256, lines: events.length, skipped }, events, detect(events, blocklist(), await allRules(req.q)));
}));

app.get('/api/public/status', rateLimit({ windowMs: 60e3, limit: 30, standardHeaders: true, legacyHeaders: false }), wrap(async (req, res) => {
  const counts = await req.q("SELECT severity, (count(*) FILTER (WHERE status <> 'Resolved'))::int AS active FROM incidents GROUP BY severity");
  const last = await req.q('SELECT max(at) AS at, count(*)::int AS uploads FROM uploads');
  res.json({
    counts: SEVERITIES.map((s) => ({ severity: s, active: counts.rows.find((r) => r.severity === s)?.active || 0 })),
    lastAt: last.rows[0].at,
    uploads: last.rows[0].uploads,
  });
}));

app.post('/api/login', wrap(async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || !username || username.length > 40 || password.length > 72) {
    return fail(res, 400, 'Isi username dan password');
  }
  const key = `${req.ip}|${username.toLowerCase()}`;
  await req.q("DELETE FROM login_attempts WHERE at < now() - interval '15 minutes'");
  const tries = await req.q('SELECT count(*)::int AS n FROM login_attempts WHERE key=$1', [key]);
  if (tries.rows[0].n >= 5) return fail(res, 429, 'Terlalu banyak percobaan. Coba lagi dalam 15 menit');

  const { rows: [user] } = await req.q('SELECT * FROM users WHERE username=$1', [username.toLowerCase()]);
  const valid = await bcrypt.compare(password, user?.password_hash || DUMMY_HASH);
  if (!user || !valid) {
    await req.q('INSERT INTO login_attempts (key) VALUES ($1)', [key]);
    return fail(res, 401, 'Username atau password salah');
  }
  await req.q('DELETE FROM login_attempts WHERE key=$1', [key]);
  const csrf = crypto.randomBytes(24).toString('base64url');
  const token = jwt.sign({ uid: user.id, csrf }, secret, { expiresIn: '8h' });
  res.cookie('sid', token, { httpOnly: true, secure: prod, sameSite: 'strict', maxAge: 8 * 3600e3, path: '/api' });
  res.json({ user: { id: user.id, username: user.username, role: user.role }, csrf });
}));

app.use('/api', wrap(async (req, res, next) => {
  let claim;
  try { claim = jwt.verify(req.cookies.sid || '', secret, { algorithms: ['HS256'] }); }
  catch { return fail(res, 401, 'Sesi berakhir, silakan masuk lagi'); }
  const { rows: [user] } = await req.q('SELECT id, username, role FROM users WHERE id=$1', [claim.uid]);
  if (!user) return fail(res, 401, 'Akun tidak ditemukan');
  if (!['GET', 'HEAD'].includes(req.method) && req.get('x-csrf-token') !== claim.csrf) return fail(res, 403, 'Token CSRF tidak valid');
  req.user = user;
  req.csrf = claim.csrf;
  next();
}));

const admin = (req, res, next) => (req.user.role === 'admin' ? next() : fail(res, 403, 'Khusus admin'));

app.get('/api/me', (req, res) => res.json({ user: req.user, csrf: req.csrf }));
app.post('/api/logout', (req, res) => res.clearCookie('sid', { path: '/api' }).json({ ok: true }));

async function insertMany(q, table, columns, rows) {
  for (let i = 0; i < rows.length; i += 500) {
    const params = [];
    const values = rows.slice(i, i + 500).map((row) => `(${row.map((v) => `$${params.push(v)}`).join(',')})`);
    await q(`INSERT INTO ${table} (${columns}) VALUES ${values.join(',')}`, params);
  }
}

const blocklist = () => (process.env.BLOCKLIST_IPS || '').split(',').map((x) => x.trim()).filter(Boolean);
const allRules = async (q) => (await q('SELECT id,name,pattern,severity FROM rules ORDER BY id')).rows;

async function store(req, res, meta, events, incidents) {
  const { rows: [upload] } = await req.q(
    'INSERT INTO uploads (filename,sha256,lines,skipped,uploaded_by) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (sha256) DO NOTHING RETURNING id',
    [meta.filename.replace(/[^\w.\- ]/g, '_').slice(-120), meta.sha256, meta.lines, meta.skipped, req.user.username]);
  if (!upload) return fail(res, 409, 'File ini sudah pernah diunggah');
  try {
    await insertMany(req.q, 'logs', 'upload_id,ts,ip,method,url,status,action,port,attacks,severity,raw',
      events.map((e) => [upload.id, e.ts, e.ip, e.method, e.url, e.status, e.action, e.port, [...e.attacks].join('|'), e.severity, e.raw]));
    await insertMany(req.q, 'incidents', 'upload_id,ip,type,severity,hits,first_seen,last_seen,evidence',
      incidents.map((i) => [upload.id, i.ip, i.type, i.severity, i.hits, i.first, i.last, i.evidence]));
  } catch (e) {
    await req.q('DELETE FROM uploads WHERE id=$1', [upload.id]);
    throw e;
  }
  res.status(201).json({ lines: meta.lines, skipped: meta.skipped, incidents: incidents.length });
}

app.post('/api/uploads', wrap(async (req, res) => {
  const { filename, content } = req.body || {};
  if (typeof filename !== 'string' || typeof content !== 'string' || !/\.(log|csv|json)$/i.test(filename)) {
    return fail(res, 400, 'Unggah file .log, .csv, atau .json');
  }
  const { events, skipped } = parseLog(filename, content);
  if (!events.length) return fail(res, 422, 'Tidak ada baris yang bisa dibaca. Pastikan tiap baris memuat alamat IP');
  if (events.length > MAX_LINES) return fail(res, 413, `Maksimal ${MAX_LINES} baris per file`);

  const sha256 = crypto.createHash('sha256').update(content).digest('hex');
  const incidents = detect(events, blocklist(), await allRules(req.q));
  await store(req, res, { filename, sha256, lines: events.length, skipped }, events, incidents);
}));

app.post('/api/uploads/parsed', wrap(async (req, res) => {
  const { filename, sha256, lines, skipped, incidents, events } = req.body || {};
  const num = (v) => (Number.isInteger(v) && v >= 0 && v < 1e9 ? v : null);
  if (!/\.(log|csv|json)$/i.test(filename || '') || !/^[0-9a-f]{64}$/.test(sha256 || '') || num(lines) === null || num(skipped) === null
    || !Array.isArray(incidents) || !Array.isArray(events) || incidents.length > 1000 || events.length > 2500) return fail(res, 400, 'Ringkasan tidak valid');
  const s = (v, n = 500) => (v == null ? null : String(v).replace(/\0/g, '').slice(0, n));
  const d = (v) => (v && !Number.isNaN(Date.parse(v)) ? new Date(v) : null);
  const sev = (v) => (SEVERITIES.includes(v) ? v : 'Low');
  await store(req, res, { filename, sha256, lines, skipped },
    events.map((e) => ({ ts: d(e?.ts), ip: s(e?.ip, 64), method: s(e?.method, 16), url: s(e?.url, 300), status: num(e?.status), action: s(e?.action, 40), port: num(e?.port), attacks: Array.isArray(e?.attacks) ? e.attacks.slice(0, 20).map((x) => s(x, 60)) : [], severity: sev(e?.severity), raw: s(e?.raw) || '' })),
    incidents.map((x) => ({ ip: s(x?.ip, 64) || '?', type: s(x?.type, 60) || '?', severity: sev(x?.severity), hits: num(x?.hits) || 1, first: d(x?.first), last: d(x?.last), evidence: s(x?.evidence) || '' })));
}));

app.get('/api/rules', wrap(async (req, res) => {
  res.json({ rules: await allRules(req.q), blocklist: blocklist() });
}));
app.post('/api/rules', admin, wrap(async (req, res) => {
  const { name, pattern, severity } = req.body || {};
  if (typeof name !== 'string' || name.trim().length < 3 || name.length > 60 || typeof pattern !== 'string' || pattern.trim().length < 3 || pattern.length > 100 || !SEVERITIES.includes(severity)) {
    return fail(res, 400, 'Isi nama, kata kunci (3-100 karakter), dan keparahan');
  }
  if ((await allRules(req.q)).length >= 100) return fail(res, 400, 'Maksimal 100 aturan');
  await req.q('INSERT INTO rules (name,pattern,severity) VALUES ($1,$2,$3)', [name.trim().replace(/\|/g, '/'), pattern.trim(), severity]);
  res.status(201).json({ ok: true });
}));
app.delete('/api/rules/:id', admin, wrap(async (req, res) => {
  await req.q('DELETE FROM rules WHERE id=$1', [intId(req.params.id)]);
  res.json({ ok: true });
}));

app.get('/api/uploads', wrap(async (req, res) => {
  res.json((await req.q('SELECT id,filename,lines,skipped,uploaded_by,at FROM uploads ORDER BY id DESC LIMIT 50')).rows);
}));

app.delete('/api/uploads/:id', admin, wrap(async (req, res) => {
  await req.q('DELETE FROM uploads WHERE id=$1', [intId(req.params.id)]);
  res.json({ ok: true });
}));

app.get('/api/summary', wrap(async (req, res) => {
  const counts = await req.q("SELECT severity, count(*)::int AS total, (count(*) FILTER (WHERE status <> 'Resolved'))::int AS active FROM incidents GROUP BY severity");
  const trend = await req.q(`SELECT date_trunc('hour', ts) AS hour, severity, count(*)::int AS n FROM logs
    WHERE severity IS NOT NULL AND ts IS NOT NULL GROUP BY 1,2 ORDER BY 1 DESC LIMIT 400`);
  res.json({
    counts: SEVERITIES.map((s) => counts.rows.find((r) => r.severity === s) || { severity: s, total: 0, active: 0 }),
    trend: trend.rows.reverse(),
  });
}));

app.get('/api/logs', wrap(async (req, res) => {
  const where = [], params = [];
  const add = (sql, value) => where.push(sql.replaceAll('?', `$${params.push(value)}`));
  const text = (v) => (typeof v === 'string' ? v.slice(0, 100) : '');
  const like = (v) => `%${v.replace(/[\\%_]/g, '\\$&')}%`;
  if (text(req.query.ip)) add('ip ILIKE ?', like(text(req.query.ip)));
  if (/^\d{3}$/.test(text(req.query.status))) add('status = ?', Number(req.query.status));
  if (text(req.query.attack) === 'any') where.push("attacks <> ''");
  else if (text(req.query.attack)) add('attacks LIKE ?', like(text(req.query.attack)));
  if (text(req.query.search)) add('raw ILIKE ?', like(text(req.query.search)));
  const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const page = Math.max(1, intId(req.query.page) || 1);
  const total = await req.q(`SELECT count(*)::int AS n FROM logs ${clause}`, params);
  const rows = await req.q(`SELECT id,ts,ip,method,url,status,action,attacks,severity,raw FROM logs ${clause}
    ORDER BY ts DESC NULLS LAST, id DESC LIMIT 50 OFFSET ${(page - 1) * 50}`, params);
  res.json({ rows: rows.rows, total: total.rows[0].n, page });
}));

app.get('/api/incidents', wrap(async (req, res) => {
  const status = STATUSES.includes(req.query.status) ? req.query.status : null;
  const { rows } = await req.q(`SELECT * FROM incidents WHERE ($1::text IS NULL OR status=$1)
    ORDER BY array_position(ARRAY['Critical','High','Medium','Low'], severity), last_seen DESC NULLS LAST LIMIT 500`, [status]);
  res.json(rows);
}));

app.get('/api/incidents/:id/notes', wrap(async (req, res) => {
  res.json((await req.q('SELECT id,author,body,at FROM notes WHERE incident_id=$1 ORDER BY id', [intId(req.params.id)])).rows);
}));

app.patch('/api/incidents/:id', wrap(async (req, res) => {
  const id = intId(req.params.id);
  const { status, note } = req.body || {};
  if (status !== undefined && !STATUSES.includes(status)) return fail(res, 400, 'Status tidak dikenal');
  if (note !== undefined && (typeof note !== 'string' || note.length > 2000)) return fail(res, 400, 'Catatan maksimal 2000 karakter');
  const { rows: [current] } = await req.q('SELECT status FROM incidents WHERE id=$1', [id]);
  if (!current) return fail(res, 404, 'Tiket tidak ditemukan');
  const addNote = (body) => req.q('INSERT INTO notes (incident_id,author,body) VALUES ($1,$2,$3)', [id, req.user.username, body]);
  if (status && status !== current.status) {
    await req.q('UPDATE incidents SET status=$1 WHERE id=$2', [status, id]);
    await addNote(`Status diubah: ${current.status} ke ${status}`);
  }
  if (note?.trim()) await addNote(note.trim());
  res.json({ ok: true });
}));

app.get('/api/reputation/:ip', wrap(async (req, res) => {
  const result = await reputation(req.params.ip);
  if (result.error) return fail(res, 400, result.error);
  res.json(result);
}));

app.get('/api/users', admin, wrap(async (req, res) => {
  res.json((await req.q('SELECT id,username,role FROM users ORDER BY id')).rows);
}));

app.post('/api/users', admin, wrap(async (req, res) => {
  const { username, password, role } = req.body || {};
  if (!/^[a-z0-9_.-]{3,32}$/.test(username || '')) return fail(res, 400, 'Username 3-32 karakter: huruf kecil, angka, titik, garis');
  if (typeof password !== 'string' || password.length < 12 || password.length > 72) return fail(res, 400, 'Password 12-72 karakter');
  if (!['admin', 'analyst'].includes(role)) return fail(res, 400, 'Peran tidak dikenal');
  const { rows } = await req.q('INSERT INTO users (username,password_hash,role) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING RETURNING id',
    [username, await bcrypt.hash(password, 12), role]);
  if (!rows.length) return fail(res, 409, 'Username sudah dipakai');
  res.status(201).json({ ok: true });
}));

app.delete('/api/users/:id', admin, wrap(async (req, res) => {
  const id = intId(req.params.id);
  if (id === req.user.id) return fail(res, 400, 'Tidak bisa menghapus akun sendiri');
  await req.q('DELETE FROM users WHERE id=$1', [id]);
  res.json({ ok: true });
}));

app.use('/api', (req, res) => fail(res, 404, 'Endpoint tidak ditemukan'));
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') return fail(res, 413, 'File terlalu besar (maksimal sekitar 3 MB)');
  if (err.type === 'entity.parse.failed') return fail(res, 400, 'JSON tidak valid');
  console.error(err);
  fail(res, 500, 'Terjadi kesalahan di server');
});

export default app;
