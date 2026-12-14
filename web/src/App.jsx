import { useEffect, useState } from 'react';
import { LayoutDashboard, List, LogOut, Shield, Ticket, Users as UsersIcon } from 'lucide-react';
import { api, onSessionExpired, setCsrf } from './api.js';
import Dashboard from './pages/Dashboard.jsx';
import Logs from './pages/Logs.jsx';
import Tickets from './pages/Tickets.jsx';
import Public from './pages/Public.jsx';
import Rules from './pages/Rules.jsx';
import { lang, switchLang } from './i18n.js';
import Users from './pages/Users.jsx';

const PAGES = [
  ['ringkasan', 'Ringkasan', LayoutDashboard],
  ['log', 'Log', List],
  ['tiket', 'Tiket', Ticket],
  ['aturan', 'Aturan', Shield, 'admin'],
  ['pengguna', 'Pengguna', UsersIcon, 'admin'],
];

function Login({ onLogin }) {
  const [form, setForm] = useState({ username: '', password: '' });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try { onLogin(await api('/login', { method: 'POST', body: form })); }
    catch (err) { setError(err.message); setBusy(false); }
  }
  return (
    <main className="flex min-h-screen items-center justify-center p-4">
      <form onSubmit={submit} className="panel w-full max-w-sm space-y-4 p-6">
        <h1 className="text-xl font-semibold">Log &amp; Threat Analyzer</h1>
        <p className="text-sm text-muted">Khusus tim SOC. Masuk dengan akun yang diberikan admin.</p>
        <label className="block text-sm">Username<input className="field mt-1" required autoComplete="username" maxLength={40} value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} /></label>
        <label className="block text-sm">Password<input className="field mt-1" type="password" required autoComplete="current-password" maxLength={72} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></label>
        {error && <p role="alert" className="text-sm">{error}</p>}
        <button type="button" className="btn" onClick={switchLang}>{lang() === 'en' ? 'Bahasa Indonesia' : 'English'}</button>
        <button className="btn-main w-full" disabled={busy}>{busy ? 'Memeriksa...' : 'Masuk'}</button>
      </form>
    </main>
  );
}

const current = () => window.location.hash.slice(1) || 'ringkasan';

export default function App() {
  const [user, setUser] = useState(undefined);
  const [page, setPage] = useState(current);
  const [error, setError] = useState('');

  const enter = (session) => { setCsrf(session.csrf); setUser(session.user); };

  useEffect(() => {
    onSessionExpired(() => setUser(null));
    api('/me').then(enter).catch((e) => { setUser(null); if (!/Sesi|Akun/.test(e.message)) setError(e.message); });
    const change = () => setPage(current());
    window.addEventListener('hashchange', change);
    return () => window.removeEventListener('hashchange', change);
  }, []);

  if (user === undefined) return <p role="status" className="p-6 text-muted">Memuat...</p>;
  if (!user && page !== 'masuk') return <Public />;
  if (!user) return <>{error && <p role="alert" className="p-4 text-center text-sm">{error}</p>}<Login onLogin={(s) => { setError(''); enter(s); }} /></>;

  const allowed = PAGES.filter(([, , , role]) => !role || role === user.role);
  const active = allowed.some(([id]) => id === page) ? page : 'ringkasan';

  async function logout() {
    try { await api('/logout', { method: 'POST', body: {} }); setUser(null); }
    catch (e) { setError(e.message); }
  }

  return (
    <>
      <header className="border-b border-line bg-panel">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-2">
          <p className="font-semibold">Log &amp; Threat Analyzer</p>
          <nav aria-label="Menu utama" className="order-3 flex w-full flex-wrap gap-1 md:order-none md:w-auto">
            {allowed.map(([id, label, Icon]) => (
              <a key={id} href={`#${id}`} aria-current={active === id ? 'page' : undefined}
                className={`flex min-h-11 items-center gap-2 border-b-2 px-3 text-sm hover:text-ink active:bg-line ${active === id ? 'border-accent text-ink' : 'border-transparent text-muted'}`}>
                <Icon size={16} aria-hidden="true" />{label}
              </a>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-3 text-sm">
            <span className="text-muted">{user.username} ({user.role})</span>
            <button type="button" className="btn" onClick={switchLang}>{lang() === 'en' ? 'Bahasa Indonesia' : 'English'}</button>
            <button className="btn" onClick={logout}><LogOut size={16} aria-hidden="true" />Keluar</button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-6">
        {error && <p role="alert" className="mb-3 text-sm">{error}</p>}
        {active === 'ringkasan' && <Dashboard user={user} />}
        {active === 'log' && <Logs />}
        {active === 'tiket' && <Tickets />}
        {active === 'aturan' && <Rules />}
        {active === 'pengguna' && <Users me={user} />}
      </main>
    </>
  );
}
