# Internal Log & Threat Analyzer

React + Tailwind (Vite), Express, PostgreSQL (lokal otomatis memakai Postgres tertanam PGlite, tanpa instalasi).

## Struktur
```
api/index.js          entry serverless Vercel
server/app.js         route, autentikasi, CSRF, peran
server/db.js          skema dan akun awal
server/parser.js      parser .log / .csv / .json
server/detector.js    aturan deteksi
server/intel.js       AbuseIPDB dan VirusTotal
web/src/              App, api, ui, pages/
samples/              access.log, firewall.csv, auth.json
scripts/              samples.js, test.js
```

## Jalankan lokal (Node 20.12+)
```
npm install
cp .env.example .env
npm run dev
```
Buka http://localhost:5173. Jika ADMIN_PASSWORD / ANALYST_PASSWORD kosong, password acak dicetak sekali di terminal.
Uji otomatis: `npm test`.

## Deploy ke Vercel
1. Push ke GitHub (repo privat), lalu Import di Vercel.
2. Storage > tambah Neon Postgres (mengisi DATABASE_URL).
3. Environment Variables: JWT_SECRET (`openssl rand -base64 48`), ADMIN_PASSWORD, ANALYST_PASSWORD (min. 12 karakter); opsional ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY, BLOCKLIST_IPS.
4. Deploy (atau Redeploy setelah variabel diisi). Aktifkan Deployment Protection bila tersedia.

Catatan: log perusahaan bisa berisi data sensitif. Untuk uji di Vercel, pakai file dummy sampai ada persetujuan internal.

## Hak akses
| Aksi | Analyst | Admin |
|---|---|---|
| Unggah, lihat, kelola tiket, cek IP | ya | ya |
| Hapus unggahan, kelola pengguna | tidak | ya |

## Aturan deteksi
| Jenis | Pemicu | Keparahan |
|---|---|---|
| Brute Force | 5+ gagal login per IP dalam 5 menit | High; Critical bila lalu berhasil |
| SQL / Command Injection, Path Traversal | pola pada URL atau payload | High; Critical bila status 2xx |
| XSS | pola skrip pada URL | Medium |
| Port Scan | 10+ port ditolak per IP dalam 1 menit | Medium |
| Scanner | user agent alat pemindai | Medium |
| Sensitive Path Probe | /.env, /.git, /wp-admin, dll. | Low; High bila 2xx |
| Blocklisted IP | cocok BLOCKLIST_IPS | High |

Deteksi berbasis aturan: bisa ada false positive/negative. Satu tiket per IP per jenis per file.

## Batas
- File maks. 3 MB dan 20.000 baris (batas body Vercel 4,5 MB).
- CSV/JSON: kolom `timestamp, ip|src_ip, method, url, status, action, dst_port, user_agent`.
- Timestamp tanpa zona waktu dibaca memakai zona server; syslog SSH dianggap UTC tahun berjalan.

## Mode publik
Buka situs tanpa login, pilih file log (maks. 20 MB). Format: web server (Nginx, Apache, IIS), MikroTik, FortiGate, pfSense, syslog, CSV, JSON. Waktu syslog tanpa zona dianggap WIB. GeoIP butuh `IPINFO_TOKEN`.

## Realtime (log langsung)
1. Isi `INGEST_TOKEN` (minimal 24 karakter acak) di Vercel, lalu Redeploy.
2. Dari server yang menghasilkan log: `node scripts/ship.js /var/log/nginx/access.log https://situs-anda.vercel.app TOKEN 5`
   atau kirim manual: `curl -X POST https://situs-anda.vercel.app/api/ingest -H "x-ingest-token: TOKEN" -H "content-type: application/json" -d '{"filename":"live.log","content":"baris log..."}'`
3. Dasbor tim, Log, dan Tiket diperbarui otomatis tiap 10 detik. Halaman publik menampilkan angka ringkas (tanpa IP atau isi log).
Catatan: ini near-realtime (polling 10 detik), bukan WebSocket. Tiap kiriman disimpan sebagai satu entri riwayat unggahan.
