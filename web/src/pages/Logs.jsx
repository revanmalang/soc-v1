import { useState } from 'react';
import { Severity, State, useData, when } from '../ui.jsx';

const ATTACKS = ['SQL Injection', 'XSS', 'Path Traversal', 'Command Injection', 'Scanner', 'Sensitive Path Probe', 'Brute Force', 'Port Scan', 'Rate Spike', 'HTTP Status Anomaly', 'Off-hours Login', 'Multi-vector', 'Blocklisted IP'];
const EMPTY = { ip: '', status: '', attack: '', search: '' };

export default function Logs() {
  const [draft, setDraft] = useState(EMPTY);
  const [filter, setFilter] = useState(EMPTY);
  const [page, setPage] = useState(1);
  const query = new URLSearchParams({ ...Object.fromEntries(Object.entries(filter).filter(([, v]) => v)), page }).toString();
  const logs = useData(`/logs?${query}`, 10);
  const set = (k) => (e) => setDraft({ ...draft, [k]: e.target.value });
  const pages = Math.max(1, Math.ceil((logs.data?.total || 0) / 50));

  return (
    <>
      <h1 className="mb-4 text-xl font-semibold">Log</h1>
      <form className="panel mb-4 grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-5" onSubmit={(e) => { e.preventDefault(); setPage(1); setFilter(draft); }}>
        <label className="text-sm">IP<input className="field mt-1" maxLength={100} value={draft.ip} onChange={set('ip')} /></label>
        <label className="text-sm">Status HTTP<input className="field mt-1" inputMode="numeric" pattern="\d{3}" maxLength={3} value={draft.status} onChange={set('status')} /></label>
        <label className="text-sm">Jenis serangan
          <select className="field mt-1" value={draft.attack} onChange={set('attack')}>
            <option value="">Semua baris</option>
            <option value="any">Semua serangan</option>
            {ATTACKS.map((a) => <option key={a}>{a}</option>)}
          </select>
        </label>
        <label className="text-sm">Cari teks<input className="field mt-1" maxLength={100} value={draft.search} onChange={set('search')} /></label>
        <div className="flex items-end gap-2">
          <button className="btn-main flex-1">Terapkan</button>
          <button type="button" className="btn" onClick={() => { setDraft(EMPTY); setFilter(EMPTY); setPage(1); }}>Reset</button>
        </div>
      </form>
      <State {...logs} retry={logs.reload} empty={!logs.data?.rows.length} emptyText="Tidak ada baris yang cocok. Ubah filter atau unggah log.">
        <p className="mb-2 text-sm text-muted">{logs.data?.total} baris, halaman {page} / {pages}</p>
        <div className="panel overflow-x-auto" tabIndex={0} role="region" aria-label="Tabel log">
          <table className="w-full min-w-[40rem] text-left text-sm">
            <thead className="border-b border-line text-muted">
              <tr><th className="p-2 font-semibold">Waktu</th><th className="p-2 font-semibold">IP</th><th className="p-2 font-semibold">Permintaan / aksi</th><th className="p-2 font-semibold">Serangan</th></tr>
            </thead>
            <tbody>
              {logs.data?.rows.map((r) => (
                <tr key={r.id} className="border-b border-line align-top last:border-0">
                  <td className="whitespace-nowrap p-2">{when(r.ts)}</td>
                  <td className="p-2">{r.ip}</td>
                  <td className="break-all p-2">{[r.method, r.url, r.status, r.action].filter(Boolean).join(' ')}</td>
                  <td className="p-2">{r.severity ? <><Severity value={r.severity} /> <span className="break-words text-muted">{r.attacks.split('|').join(', ')}</span></> : '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="mt-3 flex gap-2">
          <button className="btn" disabled={page <= 1} onClick={() => setPage(page - 1)}>Sebelumnya</button>
          <button className="btn" disabled={page >= pages} onClick={() => setPage(page + 1)}>Berikutnya</button>
        </div>
      </State>
    </>
  );
}
