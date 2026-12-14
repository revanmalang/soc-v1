const open = () => new Promise((ok, no) => {
  const r = indexedDB.open('wid', 1);
  r.onupgradeneeded = () => r.result.createObjectStore('runs', { keyPath: 'at' });
  r.onsuccess = () => ok(r.result);
  r.onerror = () => no(r.error);
});
const run = async (mode, fn) => {
  const db = await open();
  return new Promise((ok, no) => {
    const tx = db.transaction('runs', mode);
    const req = fn(tx.objectStore('runs'));
    tx.oncomplete = () => { db.close(); ok(req.result); };
    tx.onerror = () => no(tx.error);
  });
};
export const listRuns = () => run('readonly', (s) => s.getAll()).then((r) => r.reverse()).catch(() => []);
export const clearRuns = () => run('readwrite', (s) => s.clear()).catch(() => {});
export async function saveRun(result) {
  try {
    await run('readwrite', (s) => s.put({ ...result, at: Date.now(), incidents: result.incidents.slice(0, 500) }));
    for (const old of (await listRuns()).slice(10)) await run('readwrite', (s) => s.delete(old.at));
  } catch { /* penyimpanan browser diblokir: riwayat dilewati */ }
}
