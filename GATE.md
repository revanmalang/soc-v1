# Delivery Gate antislop (full)

## Hard Gate
- R-02, R-17, R-18, R-28, R-36, R-38 PASS: tanpa em dash, testimoni, FAQ, statistik atau klaim buatan; angka berasal dari database.
- R-03 PASS: lebar 375 px, overflow 0 di Ringkasan, Log, Tiket, Pengguna.
- R-23 PASS: tanpa logo atau avatar buatan; nama produk berupa teks.
- R-24, R-26 PASS: semua menu dan tombol diklik (lihat R-35).
- R-25 PASS (inspeksi nilai warna): teks utama dan muted terang di atas latar gelap, teks gelap di tombol teal.
- R-27 PASS: kosong, memuat, galat (dengan Coba lagi).
- R-32, R-39 PASS (inspeksi kode): elemen native, label, focus-visible, dialog ditutup Escape (diuji), reduced-motion.
- R-33 PASS: tidak ada skrip penambal. R-34 N/A: satu tema (gelap, diminta pemilik).
- R-35 PASS: build sukses; klik di Chromium: login salah -> pesan; login benar; unggah 3 file; filter 401 -> 8 baris; Reset -> 43; cek IP -> dialog, Escape menutup; ubah tiket + catatan tersimpan; filter Resolved -> kosong; tambah/hapus pengguna; hapus unggahan; Keluar. Konsol hanya 401 yang memang diharapkan.
- R-37 PASS: DESIGN.md. R-40 PASS: tanpa media atau skrip pihak ketiga; skor performa tidak diukur.

## Purpose-Gate
R-01, 06, 07, 08, 09, 10, 12, 13, 14, 19, 22 PASS: tanpa gradien, glow, blur, badge, panah, animasi, ilustrasi. R-04: Lucide atas permintaan pemilik.

## Liveliness dan Craftsmanship
Dial, fokus, aksen, motif, jarak: ya (DESIGN.md). C-1..C-5, R-05, 11, 15, 16, 20, 21, 29, 30, 31: tidak ada pelanggaran.

## Belum diuji
Deploy Vercel/Neon sungguhan dan panggilan API AbuseIPDB/VirusTotal dengan key asli.

## 2026-12-14: mode publik
- Lulus: build, npm test, npm audit (0), parser pfSense/MikroTik/FortiGate/IIS, /api/public/geo (403 lintas situs), uji browser 375 px (CSV/JSON/MD memuat watermark, toggle EN, watermark kembali setelah dihapus).
- Belum diuji: Vercel/Neon, token GeoIP asli, cetak PDF, kontras dan keyboard menyeluruh.
- Batasan: rate limit tersimpan di memori per instance serverless; pemegang kode sumber bisa menghapus watermark.
- Ditambahkan sesudahnya: kelola aturan (kata kunci), riwayat tamu IndexedDB, pre-parsing file tim di atas 2 MB, EN di halaman tim (pesan server tetap Indonesia).
- File di atas 2 MB: maks. 2500 baris mencurigakan disimpan; hasil deteksi dipercaya dari browser akun yang login.
