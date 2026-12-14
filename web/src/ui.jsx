import { useCallback, useEffect, useState } from 'react';
import { api } from './api.js';

export const COLORS = { Critical: '#ff6b6b', High: '#ffa94d', Medium: '#f2d14b', Low: '#74b9ff' };

export function Severity({ value }) {
  return (
    <span className="inline-flex items-center gap-2">
      <span aria-hidden="true" className="inline-block h-2.5 w-2.5" style={{ background: COLORS[value] || '#a3b3c4' }} />
      {value}
    </span>
  );
}

export const when = (v) => (v ? `${new Date(v).toLocaleString('id-ID', { timeZone: 'Asia/Jakarta', dateStyle: 'medium', timeStyle: 'short' })} WIB` : '-');

export function useData(path, every = 0) {
  const [state, setState] = useState({ data: undefined, error: '', loading: true });
  const reload = useCallback((quiet) => {
    if (quiet !== true) setState((s) => ({ ...s, error: '', loading: true }));
    api(path).then((data) => setState({ data, error: '', loading: false }), (e) => { if (quiet !== true) setState({ data: undefined, error: e.message, loading: false }); });
  }, [path]);
  useEffect(() => { reload(); }, [reload]);
  useEffect(() => {
    if (!every) return undefined;
    const id = setInterval(() => { if (!document.hidden) reload(true); }, every * 1000);
    return () => clearInterval(id);
  }, [every, reload]);
  return { ...state, reload };
}

export function State({ data, loading, error, retry, empty, emptyText, children }) {
  if (error) return <div role="alert" className="panel flex flex-wrap items-center gap-3 p-4 text-sm"><span>{error}</span>{retry && <button className="btn" onClick={retry}>Coba lagi</button>}</div>;
  if (loading && data === undefined) return <p role="status" className="p-4 text-sm text-muted">Memuat data...</p>;
  if (empty) return <p className="panel p-4 text-sm text-muted">{emptyText}</p>;
  return children;
}
