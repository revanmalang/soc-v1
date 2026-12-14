import { useEffect, useRef, useState } from 'react';
import { Severity, useData, when } from '../ui.jsx';
import { MORE, EN, CAT, BSSN, Extra, Exports, save } from '../extra.jsx';
import { listRuns, saveRun, clearRuns } from '../history.js';
import { lang as stored, keepLang } from '../i18n.js';

const WEB = 'Validasi input di server, pakai query berparameter, pasang WAF.';
const INFO = {
  'SQL Injection': ['T1190', 'Isi database bisa dibaca atau diubah.', WEB],
  XSS: ['T1190', 'Sesi pengguna bisa dicuri.', 'Encode output, pasang Content-Security-Policy.'],
  'Path Traversal': ['T1190', 'File server bisa terbaca.', 'Tolak "../", batasi akses direktori.'],
  'Command Injection': ['T1059', 'Penyerang bisa menjalankan perintah di server.', 'Jangan teruskan input ke shell. Periksa proses server.'],
  Scanner: ['T1595', 'Server sedang dipetakan.', 'Blokir IP, batasi laju permintaan.'],
  'Sensitive Path Probe': ['T1595', 'Kredensial atau panel admin bisa terekspos.', 'Tutup akses /.env, /.git, panel admin.'],
  'Brute Force': ['T1110', 'Akun bisa diambil alih.', 'Aktifkan MFA, kunci akun, reset password yang tembus.'],
  'Port Scan': ['T1046', 'Layanan terbuka sedang dicari.', 'Tutup port yang tidak dipakai.'],
};
Object.assign(INFO, MORE);
const ZONES = { WIB: 'Asia/Jakarta', WITA: 'Asia/Makassar', WIT: 'Asia/Jayapura' };
const PDP = 'UU 27/2022 (PDP): Pasal 39 mewajibkan pencegahan akses tidak sah. Jika data pribadi bocor, Pasal 46 mewajibkan pemberitahuan tertulis paling lambat 3 x 24 jam kepada subjek data dan lembaga.';
const publicIp = (ip) => /^((\d{1,3}\.){3}\d{1,3}|[0-9a-f]*:[0-9a-f:]+)$/i.test(ip) && !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|f[cd]|fe80)/i.test(ip);

function Live({ t }) {
  const live = useData('/public/status', 10);
  if (!live.data) return null;
  return (
    <section aria-label={t('Status langsung', 'Live status')} className="panel space-y-2 p-3 text-sm">
      <h2 className="font-semibold">{t('Status langsung (diperbarui tiap 10 detik)', 'Live status (updates every 10 seconds)')}</h2>
      <ul className="flex flex-wrap gap-4">{live.data.counts.map((c) => <li key={c.severity}><Severity value={c.severity} />: {c.active}</li>)}</ul>
      <p className="text-muted">{t('Log terakhir masuk', 'Last log received')}: {live.data.lastAt ? when(live.data.lastAt) : '-'}. {t('Hanya angka ringkas, tanpa IP atau isi log.', 'Totals only, no IPs or log content.')}</p>
    </section>
  );
}

export default function Public() {
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [zone, setZone] = useState('WIB');
  const [lang, setLang] = useState(stored);
  const [runs, setRuns] = useState([]);
  useEffect(() => { listRuns().then(setRuns); }, []);
  const t = (id, en) => (lang === 'id' ? id : en);
  const worker = useRef();

  function analyze(file) {
    if (!file) return;
    if (!/\.(log|csv|json)$/i.test(file.name) || file.size > 20e6) return setResult({ error: 'Pilih file .log, .csv, atau .json maksimal 20 MB.' });
    setBusy(true); setResult(null);
    worker.current?.terminate();
    worker.current = new Worker(new URL('../worker.js', import.meta.url), { type: 'module' });
    worker.current.onmessage = (e) => { setResult(e.data); setBusy(false); if (!e.data.error) saveRun(e.data).then(listRuns).then(setRuns); };
    worker.current.onerror = () => { setResult({ error: 'Analisis gagal. Coba file yang lebih kecil.' }); setBusy(false); };
    worker.current.postMessage(file);
  }

  const time = (d) => (d ? `${new Date(d).toLocaleString('id-ID', { timeZone: ZONES[zone] })} ${zone}` : 'tanpa waktu');
  const found = result?.incidents;
  const ips = found ? [...new Set(found.map((i) => i.ip).filter(publicIp))] : [];
  const rules = ips.map((ip) => `iptables: ${ip.includes(':') ? 'ip6tables' : 'iptables'} -A INPUT -s ${ip} -j DROP\nnginx: deny ${ip};\nMikroTik: /ip${ip.includes(':') ? 'v6' : ''} firewall address-list add list=blokir address=${ip}`).join('\n\n');

  function download() {
    const body = found.map((i) => `## ${i.severity}: ${i.type} dari ${i.ip.replace(/[^\w.:]/g, '')}\n${INFO[i.type]?.[0] || ''}, ${i.hits} kejadian, ${time(i.first)}\nDampak: ${INFO[i.type]?.[1] || '-'}\nMitigasi: ${INFO[i.type]?.[2] || '-'}\n\`\`\`\n${i.evidence.replace(/`/g, "'")}\n\`\`\``).join('\n\n');
    const md = `watchers id revan\n# Laporan insiden\n${result.lines} baris, ${found.length} temuan\n\n## Ringkasan eksekutif\n${['Critical', 'High', 'Medium', 'Low'].map((s) => `${s}: ${found.filter((i) => i.severity === s).length}`).join(', ')}\n\n## Kronologi\n${[...found].sort((a, b) => (a.first || 0) - (b.first || 0)).map((i) => `- ${time(i.first)} ${i.type} ${i.ip.replace(/[^\w.:]/g, '')}`).join('\n')}\n\n## IoC (IP publik)\n${ips.join('\n')}\n\n${body}\n\n## Aturan blokir (periksa dulu)\n\`\`\`\n${rules}\n\`\`\`\n\n${PDP}\n\n${BSSN}\n\nwatchers id revan\n`;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([md], { type: 'text/markdown' }));
    a.download = 'laporan-insiden-watchers-id-revan.md';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  return (
    <main className="mx-auto max-w-4xl space-y-4 px-4 py-6">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">{t('Analisis log tanpa akun', 'Analyze logs without an account')}</h1>
        <button className="btn ml-auto" onClick={() => { keepLang(t('en', 'id')); setLang(t('en', 'id')); }}>{t('English', 'Indonesia')}</button>
        <a className="btn" href="#masuk">{t('Masuk tim SOC', 'SOC team login')}</a>
      </header>
      <Live t={t} />
      <p className="text-sm text-muted">{t('File diproses di browser Anda dan tidak diunggah.', 'Your file is processed in this browser and never uploaded.')}</p>
      <label className="block text-sm">File log (.log, .csv, .json)<input type="file" className="field mt-1 py-2" accept=".log,.csv,.json" onChange={(e) => analyze(e.target.files[0])} /></label>
      {runs.length > 0 && <details className="panel p-3 text-sm">
        <summary>{t('Riwayat di browser ini', 'History in this browser')} ({runs.length})</summary>
        <div className="flex flex-wrap gap-2 pt-2">
          {runs.map((r) => <button key={r.at} className="btn" onClick={() => setResult(r)}>{r.name}, {new Date(r.at).toLocaleString('id-ID')}</button>)}
          <button className="btn" onClick={() => clearRuns().then(() => setRuns([]))}>{t('Hapus riwayat', 'Clear history')}</button>
        </div>
      </details>}
      {busy && <p role="status">Menganalisis...</p>}
      {result?.error && <p role="alert">{result.error}</p>}
      {found && <>
        <div className="flex flex-wrap items-center gap-2">
          <p className="mr-auto">{found.length} temuan dari {result.lines} baris, {result.skipped} dilewati</p>
          <select aria-label="Zona waktu" className="field !w-auto" value={zone} onChange={(e) => setZone(e.target.value)}>{Object.keys(ZONES).map((z) => <option key={z}>{z}</option>)}</select>
          <button className="btn-main" onClick={download}>{t('Unduh laporan', 'Download report')}</button>
          <button className="btn" onClick={() => window.print()}>PDF</button>
          <Exports found={found} />
        </div>
        {result.pii.length > 0 && <p role="alert" className="panel p-3 text-sm">Kemungkinan data pribadi di log: {result.pii.map(([k, n]) => `${n} ${k}`).join(', ')}. Samarkan sebelum dibagikan.</p>}
        {!found.length && <p>Tidak ada pola serangan yang cocok. Ini belum menjamin sistem aman.</p>}
        <ul className="space-y-2">{found.map((i) => (
          <li key={i.ip + i.type} className="panel space-y-1 p-3 text-sm">
            <p className="flex flex-wrap gap-3"><Severity value={i.severity} /><strong>{i.type}</strong><span className="break-all">{i.ip}</span></p>
            <p className="text-muted">{INFO[i.type]?.[0]} · {CAT[INFO[i.type]?.[0]]} · {i.hits} kejadian · {time(i.first)}</p>
            <p>{t(`${INFO[i.type]?.[1]} ${INFO[i.type]?.[2]}`, EN[i.type])}</p>
          </li>))}</ul>
        {rules && <details className="panel p-3 text-sm"><summary>Aturan blokir firewall (periksa sebelum dipakai)</summary><pre className="overflow-x-auto pt-2">{rules}</pre></details>}
        <Extra key={result.name + result.lines} stats={result.stats} ips={ips} t={t} />
        <p className="text-sm text-muted">{PDP}</p>
        <p className="text-sm text-muted">{BSSN}</p>
      </>}
    </main>
  );
}
