import { api } from './api.js';

export async function preparse(file) {
  const { rules, blocklist } = await api('/rules');
  const worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
  try {
    const r = await new Promise((ok, no) => {
      worker.onmessage = (e) => (e.data.error ? no(new Error(e.data.error)) : ok(e.data));
      worker.onerror = () => no(new Error('Analisis gagal. Coba file yang lebih kecil'));
      worker.postMessage({ file, rules, blocklist, team: true });
    });
    return { filename: file.name, sha256: r.sha256, lines: r.lines, skipped: r.skipped, incidents: r.incidents, events: r.flagged };
  } finally { worker.terminate(); }
}
