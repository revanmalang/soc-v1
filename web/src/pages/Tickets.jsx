import { useEffect, useRef, useState } from 'react';
import { api } from '../api.js';
import { Severity, State, useData, when } from '../ui.jsx';

const STATUSES = ['Open', 'Investigating', 'Resolved'];

function Detail({ item, onClose, onSaved }) {
  const dialog = useRef(null);
  const notes = useData(`/incidents/${item.id}/notes`);
  const [status, setStatus] = useState(item.status);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [rep, setRep] = useState(null);
  useEffect(() => { dialog.current?.showModal(); }, []);

  async function save(e) {
    e.preventDefault();
    setBusy(true); setMessage('');
    try {
      await api(`/incidents/${item.id}`, { method: 'PATCH', body: { status, note } });
      setNote(''); notes.reload(); onSaved();
    } catch (err) { setMessage(err.message); }
    setBusy(false);
  }
  async function check() {
    setRep({ busy: true });
    try { setRep(await api(`/reputation/${encodeURIComponent(item.ip)}`)); }
    catch (err) { setRep({ error: err.message }); }
  }

  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="tiket-judul" className="panel m-auto w-[calc(100%-2rem)] max-w-2xl p-4 text-ink">
      <h2 id="tiket-judul" className="mb-1 flex flex-wrap gap-3 font-semibold"><Severity value={item.severity} />{item.type}<span className="break-all">{item.ip}</span></h2>
      <p className="mb-3 text-sm text-muted">{item.hits} event, terakhir {when(item.last_seen)}</p>
      <h3 className="mb-1 text-sm font-semibold">Bukti log</h3>
      <pre className="mb-3 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-canvas p-2 text-xs">{item.evidence}</pre>
      <button className="btn mb-3" onClick={check} disabled={rep?.busy}>Reputasi</button>
      {rep?.error && <p role="alert" className="mb-3 text-sm">{rep.error}</p>}
      {rep?.private && <p className="mb-3 text-sm">IP privat, tidak diperiksa ke layanan luar.</p>}
      {rep?.providers?.map((p) => <p key={p.name} className="mb-1 text-sm"><a className="underline" href={p.link} target="_blank" rel="noreferrer">{p.name}</a>: {p.summary}</p>)}
      <h3 className="mb-1 mt-3 text-sm font-semibold">Catatan investigasi</h3>
      <State {...notes} retry={notes.reload} empty={!notes.data?.length} emptyText="Belum ada catatan investigasi.">
        <ul className="mb-3 max-h-40 space-y-2 overflow-auto text-sm">{notes.data?.map((n) => <li key={n.id}><span className="text-muted">{n.author}, {when(n.at)}</span><br />{n.body}</li>)}</ul>
      </State>
      <form onSubmit={save} className="space-y-3">
        <label className="block text-sm">Status
          <select className="field mt-1" value={status} onChange={(e) => setStatus(e.target.value)}>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select>
        </label>
        <label className="block text-sm">Catatan
          <textarea className="field mt-1 py-2" rows={3} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
        </label>
        <p role="status" className="text-sm">{message}</p>
        <div className="flex gap-2">
          <button className="btn-main" disabled={busy}>{busy ? 'Menyimpan...' : 'Simpan tiket'}</button>
          <button type="button" className="btn" onClick={() => dialog.current.close()}>Tutup detail</button>
        </div>
      </form>
    </dialog>
  );
}

export default function Tickets() {
  const [status, setStatus] = useState('');
  const list = useData(`/incidents${status ? `?status=${status}` : ''}`, 10);
  const [open, setOpen] = useState(null);

  return (
    <>
      <h1 className="mb-4 text-xl font-semibold">Tiket insiden</h1>
      <label className="mb-4 block max-w-xs text-sm">Tampilkan status
        <select className="field mt-1" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">Semua status</option>
          {STATUSES.map((s) => <option key={s}>{s}</option>)}
        </select>
      </label>
      <State {...list} retry={list.reload} empty={!list.data?.length} emptyText="Tidak ada tiket. Temuan muncul setelah log diunggah.">
        <ul className="panel divide-y divide-line">
          {list.data?.map((i) => (
            <li key={i.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 text-sm">
              <Severity value={i.severity} />
              <strong>{i.type}</strong>
              <span className="break-all">{i.ip}</span>
              <span className="text-muted">{i.hits}x, {when(i.last_seen)}, {i.status}</span>
              <button className="btn ml-auto" onClick={() => setOpen(i)}>Tangani</button>
            </li>
          ))}
        </ul>
      </State>
      {open && <Detail key={open.id} item={open} onClose={() => setOpen(null)} onSaved={list.reload} />}
    </>
  );
}
