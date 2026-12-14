import { useState } from 'react';

export const MORE = {
  'Rate Spike': ['T1498', 'Layanan bisa melambat atau mati.', 'Batasi laju permintaan, pasang CDN atau WAF.'],
  'HTTP Status Anomaly': ['T1595', 'Banyak 401/403/404/500: ada percobaan paksa atau aplikasi rusak.', 'Periksa log aplikasi, blokir sumbernya.'],
  'Off-hours Login': ['T1078', 'Akun dipakai pukul 00.00-05.00 WIB.', 'Konfirmasi ke pemilik akun, aktifkan MFA.'],
  'Multi-vector': ['TA0001', 'Satu IP memakai tiga teknik atau lebih.', 'Blokir IP dan selidiki semua aktivitasnya.'],
};
export const EN = {
  'SQL Injection': 'Database may be read or altered. Use parameterized queries and a WAF.',
  XSS: 'Sessions may be stolen. Encode output and set a CSP.',
  'Path Traversal': 'Server files may be exposed. Reject "../".',
  'Command Injection': 'Commands may run on the server. Never pass input to a shell.',
  Scanner: 'The server is being mapped. Block the IP and rate limit.',
  'Sensitive Path Probe': 'Secrets or admin panels may be exposed. Close those paths.',
  'Brute Force': 'Accounts may be taken over. Enable MFA and reset passwords.',
  'Port Scan': 'Open services are being searched. Close unused ports.',
  'Rate Spike': 'Service may slow down. Rate limit and use a CDN or WAF.',
  'HTTP Status Anomaly': 'Many error responses. Check application logs.',
  'Off-hours Login': 'Login between 00:00 and 05:00 WIB. Confirm with the owner.',
  'Multi-vector': 'One IP used three or more techniques. Block and investigate.',
};
export const CAT = { T1190: 'Eksploitasi aplikasi web', T1059: 'Eksekusi perintah', T1595: 'Pengintaian', T1046: 'Pengintaian', T1110: 'Akses tidak sah', T1078: 'Akses tidak sah', T1498: 'Anomali trafik', TA0001: 'Serangan gabungan' };
export const BSSN = 'Peraturan BSSN 1/2024 (Pengelolaan Insiden Siber): catat, tangani, dan laporkan insiden ke TTIS/CSIRT. Kategori di atas adalah pemetaan aplikasi, cocokkan dengan klasifikasi Id-SIRTII/CC.';

export function save(name, text) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text]));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const cell = (v) => { const s = String(v ?? ''); return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`; };

export function Exports({ found }) {
  const keys = ['severity', 'type', 'ip', 'hits', 'first', 'last', 'evidence'];
  const csv = () => ['watchers id revan', keys.join(','), ...found.map((i) => keys.map((k) => cell(i[k] instanceof Date ? i[k].toISOString() : i[k])).join(',')), 'watchers id revan'].join('\r\n');
  return <>
    <button className="btn" onClick={() => save('insiden-watchers-id-revan.csv', csv())}>CSV</button>
    <button className="btn" onClick={() => save('insiden-watchers-id-revan.json', JSON.stringify({ header: 'watchers id revan', incidents: found, footer: 'watchers id revan' }, null, 2))}>JSON</button>
  </>;
}

function Bars({ title, data }) {
  const max = Math.max(1, ...data.map(([, n]) => n));
  return (
    <section className="panel p-3 text-sm">
      <h2 className="mb-2 font-semibold">{title}</h2>
      {data.length ? data.map(([k, n]) => (
        <div key={k} className="mb-1">
          <p className="flex justify-between gap-2"><span className="break-all">{k}</span><span>{n}</span></p>
          <div className="h-1 bg-accent" style={{ width: `${(n / max) * 100}%` }} />
        </div>)) : <p className="text-muted">Belum ada data.</p>}
    </section>
  );
}

export function Extra({ stats, ips, t }) {
  const [geo, setGeo] = useState(null);
  async function check() {
    setGeo({ busy: true });
    try {
      const res = await fetch('/api/public/geo', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ips: ips.slice(0, 10) }) });
      if (!res.ok) throw new Error();
      setGeo(await res.json());
    } catch { setGeo({ error: true }); }
  }
  const countries = {};
  geo?.results?.forEach((r) => { if (r.country) countries[r.country] = (countries[r.country] || 0) + 1; });
  return <>
    <div className="grid gap-2 md:grid-cols-2">{stats.map(([title, en, data]) => <Bars key={title} title={t(title, en)} data={data} />)}</div>
    {ips.length > 0 && <button className="btn" disabled={geo?.busy} onClick={check}>{t('Cek negara dan ISP (mengirim maks. 10 IP ke server)', 'Look up country and ISP (sends up to 10 IPs)')}</button>}
    {geo?.error && <p role="alert">{t('GeoIP gagal. Coba lagi nanti.', 'GeoIP failed. Try later.')}</p>}
    {geo?.results && (geo.configured
      ? <><Bars title={t('Negara asal', 'Source countries')} data={Object.entries(countries)} /><ul className="text-sm">{geo.results.map((r) => <li key={r.ip}>{r.ip}: {r.isp || '-'} {r.asn}</li>)}</ul></>
      : <p>{t('GeoIP belum aktif. Pemilik perlu mengisi IPINFO_TOKEN.', 'GeoIP is off. The owner must set IPINFO_TOKEN.')}</p>)}
  </>;
}
