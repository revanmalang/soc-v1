let csrf = '';
let expired = () => {};
export const setCsrf = (v) => { csrf = v; };
export const onSessionExpired = (fn) => { expired = fn; };

export async function api(path, { method = 'GET', body } = {}) {
  let res;
  try {
    res = await fetch(`/api${path}`, {
      method,
      credentials: 'same-origin',
      headers: { ...(body !== undefined && { 'content-type': 'application/json' }), 'x-csrf-token': csrf },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch { throw new Error('Tidak bisa terhubung ke server'); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && path !== '/login' && path !== '/me') expired();
    throw new Error(data.error || `Permintaan gagal (${res.status})`);
  }
  return data;
}
