import { useState } from 'react';
import { api } from '../api.js';
import { Severity, State, useData } from '../ui.jsx';

const EMPTY = { name: '', pattern: '', severity: 'Medium' };

export default function Rules() {
  const data = useData('/rules');
  const [form, setForm] = useState(EMPTY);
  const [message, setMessage] = useState('');
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  async function send(path, options) {
    try { await api(path, options); setMessage(''); data.reload(); return true; }
    catch (e) { setMessage(e.message); return false; }
  }
  return (
    <>
      <h1 className="mb-4 text-xl font-semibold">Aturan</h1>
      <form className="panel mb-4 grid gap-3 p-4 sm:grid-cols-4" onSubmit={async (e) => { e.preventDefault(); if (await send('/rules', { method: 'POST', body: form })) setForm(EMPTY); }}>
        <label className="text-sm">Nama aturan<input className="field mt-1" required minLength={3} maxLength={60} value={form.name} onChange={set('name')} /></label>
        <label className="text-sm">Kata kunci (minimal 3 karakter)<input className="field mt-1" required minLength={3} maxLength={100} value={form.pattern} onChange={set('pattern')} /></label>
        <label className="text-sm">Keparahan<select className="field mt-1" value={form.severity} onChange={set('severity')}>{['Critical', 'High', 'Medium', 'Low'].map((s) => <option key={s}>{s}</option>)}</select></label>
        <div className="flex items-end"><button className="btn-main w-full">Tambah aturan</button></div>
      </form>
      <p role="status" className="mb-3 text-sm">{message}</p>
      <State {...data} retry={data.reload} empty={!data.data?.rules.length} emptyText="Belum ada aturan tambahan.">
        <ul className="panel divide-y divide-line">{data.data?.rules.map((r) => (
          <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-sm">
            <Severity value={r.severity} /><strong>{r.name}</strong><code className="mr-auto break-all">{r.pattern}</code>
            <button className="btn" onClick={() => window.confirm(`Hapus aturan ${r.name}?`) && send(`/rules/${r.id}`, { method: 'DELETE' })}>Hapus</button>
          </li>))}</ul>
      </State>
    </>
  );
}
