import net from 'node:net';

const isPrivate = (ip) =>
  /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) || /^(::1$|f[cd]|fe80)/i.test(ip);

async function call(url, headers) {
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function abuse(ip, key) {
  const { data } = await call(`https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=${encodeURIComponent(ip)}`,
    { Key: key, Accept: 'application/json' });
  return `Skor penyalahgunaan ${data.abuseConfidenceScore}/100, ${data.totalReports} laporan, negara ${data.countryCode || 'tidak diketahui'}`;
}

async function virustotal(ip, key) {
  const { data } = await call(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`, { 'x-apikey': key });
  const s = data.attributes.last_analysis_stats;
  return `${s.malicious} mesin menandai berbahaya, ${s.suspicious} mencurigakan`;
}

export async function geo(ip) {
  const token = process.env.IPINFO_TOKEN;
  if (!token || !net.isIP(ip) || isPrivate(ip)) return { ip };
  try {
    const d = await call(`https://api.ipinfo.io/lite/${encodeURIComponent(ip)}?token=${encodeURIComponent(token)}`);
    return { ip, country: d.country, isp: d.as_name, asn: d.asn };
  } catch { return { ip }; }
}

export async function reputation(ip) {
  if (!net.isIP(ip)) return { error: 'Alamat IP tidak valid' };
  if (isPrivate(ip)) return { private: true, providers: [] };
  const providers = await Promise.all([
    ['AbuseIPDB', process.env.ABUSEIPDB_API_KEY, abuse, `https://www.abuseipdb.com/check/${ip}`],
    ['VirusTotal', process.env.VIRUSTOTAL_API_KEY, virustotal, `https://www.virustotal.com/gui/ip-address/${ip}`],
  ].map(async ([name, key, fn, link]) => {
    if (!key) return { name, link, summary: 'API key belum diisi di server' };
    try { return { name, link, summary: await fn(ip, key) }; }
    catch (e) { return { name, link, summary: `Gagal memeriksa (${e.message})` }; }
  }));
  return { providers };
}
