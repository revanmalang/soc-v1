const PAIRS = `Ringkasan=Summary|Log=Logs|Tiket=Tickets|Pengguna=Users|Aturan=Rules|Keluar=Sign out|Masuk=Sign in|Memeriksa...=Checking...|Khusus tim SOC. Masuk dengan akun yang diberikan admin.=SOC team only. Use the account your admin gave you.|Ringkasan insiden=Incident summary|belum selesai dari=open out of|tiket=tickets|dari=of|Serangan per jam=Attacks per hour|Unggah log=Upload log|Riwayat unggahan=Upload history|Menganalisis file...=Analyzing file...|Hapus=Delete|Batal=Cancel|Ya, hapus beserta tiketnya=Yes, delete with its tickets|Ya, hapus=Yes, delete|baris, oleh=lines, by|Jenis serangan=Attack type|Semua baris=All lines|Semua serangan=All attacks|Cari teks=Search text|Terapkan=Apply|Waktu=Time|Permintaan / aksi=Request / action|Serangan=Attack|Keparahan=Severity|baris, halaman=lines, page|Sebelumnya=Previous|Berikutnya=Next|Tiket insiden=Incident tickets|Tampilkan status=Show status|Semua status=All statuses|Tangani=Handle|Tutup detail=Close detail|event, terakhir=events, last|Bukti log=Log evidence|Catatan investigasi=Investigation notes|Simpan tiket=Save ticket|Menyimpan...=Saving...|Password (minimal 12)=Password (min. 12)|Peran=Role|Tambah pengguna=Add user|Memuat data...=Loading data...|Memuat...=Loading...|Coba lagi=Try again|Tutup=Close|Reputasi=Reputation|Puncak=Peak|event per jam, rentang=events per hour, range|sampai=to|Belum ada catatan investigasi.=No investigation notes yet.|Belum ada serangan berwaktu. Unggah log untuk melihat tren.=No timed attacks yet. Upload a log to see the trend.|Belum ada file yang diunggah.=No files uploaded yet.|Tidak ada baris yang cocok. Ubah filter atau unggah log.=No matching lines. Change the filter or upload a log.|Tidak ada tiket. Temuan muncul setelah log diunggah.=No tickets. Findings appear after a log upload.|Belum ada pengguna.=No users yet.|Nama aturan=Rule name|Kata kunci (minimal 3 karakter)=Keyword (min. 3 characters)|Tambah aturan=Add rule|Belum ada aturan tambahan.=No custom rules yet.|File .log, .csv, .json maks. 20 MB. Di atas 2 MB hanya baris mencurigakan yang disimpan.=.log, .csv, .json up to 20 MB. Above 2 MB only suspicious lines are stored.`;
const D = new Map(PAIRS.split('|').map((p) => p.split('=')));

export const lang = () => { try { return localStorage.getItem('lang') || 'id'; } catch { return 'id'; } };
export const keepLang = (v) => { try { localStorage.setItem('lang', v); } catch { /* tanpa penyimpanan */ } };
export const switchLang = () => { keepLang(lang() === 'en' ? 'id' : 'en'); location.reload(); };

export function translate() {
  const run = () => {
    if (lang() !== 'en') return;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const key = n.nodeValue.trim();
      if (D.has(key) && !n.parentElement.closest('pre')) n.nodeValue = n.nodeValue.replace(key, D.get(key));
    }
  };
  run();
  new MutationObserver(run).observe(document.body, { childList: true, subtree: true, characterData: true });
}
