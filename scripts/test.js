import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.PGLITE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'soc-'));
process.env.JWT_SECRET = 'x'.repeat(48);
process.env.ADMIN_PASSWORD = 'admin-password-123';
process.env.ANALYST_PASSWORD = 'analyst-password-123';
process.env.INGEST_TOKEN = 'token-ingest-uji-24-karakter-lebih';

const { parseLog } = await import('../server/parser.js');
const { detect } = await import('../server/detector.js');
const { default: app } = await import('../server/app.js');

const read = (f) => fs.readFileSync(`samples/${f}`, 'utf8');
const types = (f) => detect(parseLog(f, read(f)).events).map((i) => i.type);

assert.ok(types('access.log').includes('SQL Injection'), 'SQL Injection');
assert.ok(types('access.log').includes('Brute Force'), 'Brute Force');
assert.ok(types('access.log').includes('Scanner'), 'Scanner');
assert.ok(types('firewall.csv').includes('Port Scan'), 'Port Scan');
assert.ok(types('auth.json').includes('Off-hours Login'), 'Off-hours Login');

const server = app.listen(0);
const base = `http://localhost:${server.address().port}/api`;
let cookie = '', csrf = '';
const call = async (p, method = 'GET', body) => {
  const res = await fetch(base + p, { method, headers: { 'content-type': 'application/json', cookie, 'x-csrf-token': csrf }, body: body && JSON.stringify(body) });
  const set = res.headers.get('set-cookie');
  if (set) cookie = set.split(';')[0];
  return { status: res.status, data: await res.json(), res };
};

try {
  assert.equal((await call('/me')).status, 401);
  assert.equal((await call('/login', 'POST', { username: 'admin', password: 'salah' })).status, 401);
  const login = await call('/login', 'POST', { username: 'admin', password: 'admin-password-123' });
  assert.equal(login.status, 200);
  assert.equal(login.res.headers.get('x-watermark'), 'watchers id revan');
  csrf = login.data.csrf;

  const up = await call('/uploads', 'POST', { filename: 'access.log', content: read('access.log') });
  assert.equal(up.status, 201);
  assert.equal((await call('/uploads', 'POST', { filename: 'access.log', content: read('access.log') })).status, 409);
  const sum = await call('/summary');
  assert.ok(sum.data.counts.some((c) => c.total > 0));
  const logs = await call('/logs?attack=any');
  assert.ok(logs.data.total > 0);
  const inc = (await call('/incidents')).data;
  assert.equal((await call(`/incidents/${inc[0].id}`, 'PATCH', { status: 'Resolved', note: 'uji' })).status, 200);
  assert.equal((await call(`/incidents/${inc[0].id}/notes`)).data.length, 2);
  assert.equal((await call('/rules', 'POST', { name: 'Uji', pattern: 'abc', severity: 'Low' })).status, 201);
  assert.equal((await call('/public/geo', 'POST', { ips: [] })).status, 200);
  const hit = (token) => fetch(base + '/ingest', { method: 'POST', headers: { 'content-type': 'application/json', 'x-ingest-token': token }, body: JSON.stringify({ filename: 'live.log', content: read('access.log') }) });
  assert.equal((await hit('salah')).status, 401);
  assert.equal((await hit('token-ingest-uji-24-karakter-lebih')).status, 201);
  const st = await (await fetch(base + '/public/status')).json();
  assert.ok(st.counts.length === 4 && !JSON.stringify(st).includes('203.0.113'));
  console.log('Semua uji lulus');
} finally { server.close(); }
process.exit(0);
