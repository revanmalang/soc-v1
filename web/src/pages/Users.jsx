import { useState } from 'react';
import { api } from '../api.js';
import { State, useData } from '../ui.jsx';

const EMPTY = { username: '', password: '', role: 'analyst' };

export default function Users({ me }) {
  const users = useData('/users');
  const [form, setForm] = useState(EMPTY);
  const [message, setMessage] = useState('');
  const [confirm, setConfirm] = useState(null);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  async function send(path, options) {
    try { await api(path, options); setMessage(''); users.reload(); return true; }
    catch (e) { setMessage(e.message); return false; }
  }

  return (
    <>
      <h1 className="mb-4 text-xl font-semibold">Pengguna</h1>
      <form className="panel mb-4 grid gap-3 p-4 sm:grid-cols-4" onSubmit={async (e) => { e.preventDefault(); if (await send('/users', { method: 'POST', body: form })) setForm(EMPTY); }}>
        <label className="text-sm">Username<input className="field mt-1" required minLength={3} maxLength={32} autoComplete="off" value={form.username} onChange={set('username')} /></label>
        <label className="text-sm">Password (minimal 12)<input className="field mt-1" type="password" required minLength={12} maxLength={72} autoComplete="new-password" value={form.password} onChange={set('password')} /></label>
        <label className="text-sm">Peran<select className="field mt-1" value={form.role} onChange={set('role')}><option>analyst</option><option>admin</option></select></label>
        <div className="flex items-end"><button className="btn-main w-full">Tambah pengguna</button></div>
      </form>
      <p role="status" className="mb-3 text-sm">{message}</p>
      <State {...users} retry={users.reload} empty={!users.data?.length} emptyText="Belum ada pengguna.">
        <ul className="panel divide-y divide-line">
          {users.data?.map((u) => (
            <li key={u.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-sm">
              <span><strong>{u.username}</strong> ({u.role})</span>
              {u.id !== me.id && (confirm === u.id
                ? <span className="flex gap-2"><button className="btn" onClick={() => { send(`/users/${u.id}`, { method: 'DELETE' }); setConfirm(null); }}>Ya, hapus</button><button className="btn" onClick={() => setConfirm(null)}>Batal</button></span>
                : <button className="btn" onClick={() => setConfirm(u.id)}>Hapus</button>)}
            </li>
          ))}
        </ul>
      </State>
    </>
  );
}
