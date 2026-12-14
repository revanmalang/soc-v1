import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS rules (id SERIAL PRIMARY KEY, name TEXT NOT NULL, pattern TEXT NOT NULL, severity TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin','analyst')))`,
  `CREATE TABLE IF NOT EXISTS login_attempts (key TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS uploads (id SERIAL PRIMARY KEY, filename TEXT NOT NULL, sha256 TEXT UNIQUE NOT NULL,
    lines INT NOT NULL, skipped INT NOT NULL, uploaded_by TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS logs (id SERIAL PRIMARY KEY, upload_id INT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    ts TIMESTAMPTZ, ip TEXT, method TEXT, url TEXT, status INT, action TEXT, port INT, attacks TEXT NOT NULL DEFAULT '',
    severity TEXT, raw TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS logs_ip ON logs (ip)`,
  `CREATE TABLE IF NOT EXISTS incidents (id SERIAL PRIMARY KEY, upload_id INT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    ip TEXT NOT NULL, type TEXT NOT NULL, severity TEXT NOT NULL, hits INT NOT NULL, first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ, evidence TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open')`,
  `CREATE TABLE IF NOT EXISTS notes (id SERIAL PRIMARY KEY, incident_id INT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author TEXT NOT NULL, body TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now())`,
];

let ready;

async function connect() {
  if (process.env.DATABASE_URL) {
    const { default: pg } = await import('pg');
    const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
    return (text, params) => pool.query(text, params);
  }
  if (process.env.VERCEL) throw new Error('DATABASE_URL wajib diisi di Vercel');
  const { PGlite } = await import('@electric-sql/pglite');
  const db = new PGlite(process.env.PGLITE_DIR || './.data');
  return (text, params) => db.query(text, params);
}

async function seed(q) {
  const { rows } = await q('SELECT count(*)::int AS n FROM users');
  if (rows[0].n) return;
  for (const [username, role, env] of [['admin', 'admin', 'ADMIN_PASSWORD'], ['analyst', 'analyst', 'ANALYST_PASSWORD']]) {
    let password = process.env[env];
    if (password && password.length < 12) throw new Error(`${env} minimal 12 karakter`);
    if (!password) {
      if (process.env.NODE_ENV === 'production' || process.env.VERCEL) throw new Error(`${env} wajib diisi`);
      password = crypto.randomBytes(12).toString('base64url');
      console.log(`Akun awal -> ${username} / ${password} (simpan sekarang)`);
    }
    await q('INSERT INTO users (username,password_hash,role) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',
      [username, await bcrypt.hash(password, 12), role]);
  }
}

export function getDb() {
  ready ??= (async () => {
    const q = await connect();
    for (const sql of SCHEMA) await q(sql);
    await seed(q);
    return q;
  })().catch((e) => { ready = undefined; throw e; });
  return ready;
}
