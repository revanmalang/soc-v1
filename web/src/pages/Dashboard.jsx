import { useRef, useState } from 'react';
import { Trash2, Upload } from 'lucide-react';
import { api } from '../api.js';
import { preparse } from '../preparse.js';
import { COLORS, Severity, State, useData, when } from '../ui.jsx';

const ORDER = ['Critical', 'High', 'Medium', 'Low'];

function Trend({ rows }) {
  const hours = new Map();
  for (const r of rows) {
    const key = new Date(r.hour).getTime();
    hours.set(key, { ...hours.get(key), [r.severity]: r.n });
  }
  const keys = [...hours.keys()].sort((a, b) => a - b);
  const end = keys.at(-1);
  const start = Math.max(keys[0], end - 47 * 3600e3);
  const slots = Array.from({ length: Math.round((end - start) / 3600e3) + 1 }, (_, i) => start + i * 3600e3);
  const max = Math.max(...slots.map((s) => ORDER.reduce((n, k) => n + (hours.get(s)?.[k] || 0), 0)), 1);
  return (
    <div className="panel p-4">
      <p className="mb-3 text-sm text-muted">Puncak {max} event per jam, rentang {when(start)} sampai {when(end)}</p>
      <div className="flex h-48 items-end gap-1 overflow-x-auto" tabIndex={0} role="region" aria-label="Grafik tren serangan per jam">
        {slots.map((s) => {
          const h = hours.get(s) || {};
          const detail = `${when(s)}: ${ORDER.map((k) => `${k} ${h[k] || 0}`).join(', ')}`;
          return (
            <div key={s} className="flex h-full min-w-3 max-w-10 flex-1 flex-col-reverse" title={detail} role="img" aria-label={detail}>
              {ORDER.map((k) => h[k] && <div key={k} style={{ height: `${(h[k] / max) * 100}%`, background: COLORS[k] }} />)}
            </div>
          );
        })}
      </div>
      <ul className="mt-3 flex flex-wrap gap-4 text-sm">{ORDER.map((s) => <li key={s}><Severity value={s} /></li>)}</ul>
    </div>
  );
}

export default function Dashboard({ user }) {
  const summary = useData('/summary', 10);
  const uploads = useData('/uploads', 10);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [confirm, setConfirm] = useState(null);
  const input = useRef(null);
  const refresh = () => { summary.reload(); uploads.reload(); };

  async function upload(e) {
    const file = e.target.files[0];
    if (!file) return;
    setMessage('');
    if (file.size > 20e6) { setMessage('File terlalu besar. Maksimal 20 MB'); input.current.value = ''; return; }
    setBusy(true);
    try {
      const r = file.size > 2e6
        ? await api('/uploads/parsed', { method: 'POST', body: await preparse(file) })
        : await api('/uploads', { method: 'POST', body: { filename: file.name, content: await file.text() } });
      setMessage(`${r.lines} baris dianalisis, ${r.incidents} temuan, ${r.skipped} baris dilewati`);
      refresh();
    } catch (err) { setMessage(err.message); }
    setBusy(false);
    input.current.value = '';
  }

  async function remove(id) {
    try { await api(`/uploads/${id}`, { method: 'DELETE' }); refresh(); }
    catch (err) { setMessage(err.message); }
    setConfirm(null);
  }

  const [critical, ...rest] = summary.data?.counts || [];
  return (
    <>
      <h1 className="text-xl font-semibold">Ringkasan insiden</h1>
      <p className="mb-4 text-sm text-muted">Diperbarui otomatis tiap 10 detik. Log langsung masuk lewat /api/ingest.</p>
      <State {...summary} retry={summary.reload}>
        {critical && (
          <dl className="mb-6 grid grid-cols-3 gap-3 lg:grid-cols-5">
            <div className="panel col-span-3 p-5 lg:col-span-2" style={{ borderColor: critical.active ? COLORS.Critical : undefined }}>
              <dt><Severity value="Critical" /></dt>
              <dd className="text-5xl font-semibold tabular-nums">{critical.active}</dd>
              <dd className="text-sm text-muted">belum selesai dari {critical.total} tiket</dd>
            </div>
            {rest.map((c) => (
              <div key={c.severity} className="panel p-3 sm:p-5">
                <dt className="text-sm"><Severity value={c.severity} /></dt>
                <dd className="text-3xl font-semibold tabular-nums">{c.active}</dd>
                <dd className="text-sm text-muted">dari {c.total}</dd>
              </div>
            ))}
          </dl>
        )}
      </State>

      <h2 className="mb-2 font-semibold">Serangan per jam</h2>
      <State {...summary} retry={summary.reload} empty={!summary.data?.trend.length} emptyText="Belum ada serangan berwaktu. Unggah log untuk melihat tren.">
        {summary.data?.trend.length > 0 && <Trend rows={summary.data.trend} />}
      </State>

      <h2 className="mb-2 mt-8 font-semibold">Unggah log</h2>
      <div className="panel p-4">
        <label htmlFor="logfile" className="mb-2 flex items-center gap-2 text-sm"><Upload size={16} aria-hidden="true" />File .log, .csv, .json maks. 20 MB. Di atas 2 MB hanya baris mencurigakan yang disimpan.</label>
        <input ref={input} id="logfile" type="file" accept=".log,.csv,.json" disabled={busy} onChange={upload}
          className="block min-h-11 w-full text-sm file:mr-3 file:min-h-11 file:cursor-pointer file:rounded-md file:border-0 file:bg-accent file:px-4 file:font-semibold file:text-canvas hover:file:brightness-110" />
        <p role="status" className="mt-2 text-sm">{busy ? 'Menganalisis file...' : message}</p>
      </div>

      <h2 className="mb-2 mt-6 font-semibold">Riwayat unggahan</h2>
      <State {...uploads} retry={uploads.reload} empty={!uploads.data?.length} emptyText="Belum ada file yang diunggah.">
        <ul className="panel divide-y divide-line">
          {uploads.data?.map((u) => (
            <li key={u.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-sm">
              <div className="min-w-0">
                <p className="break-all font-semibold">{u.filename}</p>
                <p className="text-muted">{u.lines} baris, oleh {u.uploaded_by}, {when(u.at)}</p>
              </div>
              {user.role === 'admin' && (confirm === u.id ? (
                <div className="flex gap-2">
                  <button className="btn" onClick={() => remove(u.id)}>Ya, hapus beserta tiketnya</button>
                  <button className="btn" onClick={() => setConfirm(null)}>Batal</button>
                </div>
              ) : (
                <button className="btn" onClick={() => setConfirm(u.id)}><Trash2 size={16} aria-hidden="true" />Hapus</button>
              ))}
            </li>
          ))}
        </ul>
      </State>
    </>
  );
}
