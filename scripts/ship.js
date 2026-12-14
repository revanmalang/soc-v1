// Kirim baris log baru ke /api/ingest tiap beberapa detik.
// Pakai: node scripts/ship.js <file.log> <https://situs-anda> <INGEST_TOKEN> [detik]
import fs from 'node:fs';
import path from 'node:path';

const [file, site, token, every = '5'] = process.argv.slice(2);
if (!file || !site || !token) { console.error('Pakai: node scripts/ship.js <file.log> <url> <token> [detik]'); process.exit(1); }
let offset = fs.statSync(file).size;
console.log(`Memantau ${file}, mengirim baris baru tiap ${every} detik`);

async function tick() {
  const size = fs.statSync(file).size;
  if (size < offset) offset = 0;
  if (size === offset) return;
  const fd = fs.openSync(file, 'r');
  const buf = Buffer.alloc(Math.min(size - offset, 3e6));
  fs.readSync(fd, buf, 0, buf.length, offset);
  fs.closeSync(fd);
  const text = buf.toString('utf8');
  const end = text.lastIndexOf('\n');
  if (end < 0) return;
  const content = text.slice(0, end + 1);
  const base = /\.(csv|json)$/i.test(file) ? path.basename(file) : 'live.log';
  try {
    const res = await fetch(`${site.replace(/\/$/, '')}/api/ingest`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-ingest-token': token }, body: JSON.stringify({ filename: base, content }) });
    if (res.ok || res.status === 422) offset += Buffer.byteLength(content);
    console.log(`${new Date().toISOString()} ${res.status}`);
  } catch (e) { console.log(`Gagal kirim: ${e.message}`); }
}
setInterval(tick, Number(every) * 1000);
