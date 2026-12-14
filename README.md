# Internal Log & Threat Analyzer

Aplikasi analisis log keamanan berbasis React + Tailwind (Vite), Express, dan PostgreSQL. Untuk penggunaan lokal, database otomatis menggunakan Postgres tertanam (**PGlite**) tanpa perlu instalasi terpisah.

## Prasyarat
- **Node.js** versi `20.12` atau lebih baru.

## Cara Instalasi & Menjalankan (Lokal)

1. **Instal semua dependensi**
   ```bash
   npm install
   ```

2. **Siapkan file konfigurasi**
   Salin template `.env.example` menjadi `.env`:
   ```bash
   cp .env.example .env
   ```
   *(Opsional)* Buka file `.env` jika ingin mengisi token API (`IPINFO_TOKEN`, `ABUSEIPDB_API_KEY`, dll.) atau mengatur password kustom.

3. **Jalankan server pengembangan**
   ```bash
   npm run dev
   ```

4. **Akses aplikasi**
   - Buka browser dan kunjungi: `http://localhost:5173`
   - **Login Admin/Analyst:** Jika `ADMIN_PASSWORD` atau `ANALYST_PASSWORD` di file `.env` dibiarkan kosong, password acak akan dicetak sekali di terminal saat server pertama kali berjalan.
   - **Mode Publik:** Anda juga bisa langsung menganalisis file log tanpa login dari halaman utama.

## Pengujian Otomatis
Untuk memastikan semua fitur berjalan dengan baik, jalankan perintah:
```bash
npm test
```
