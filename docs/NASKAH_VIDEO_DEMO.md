# Naskah Video Demo (maks. 5 menit)

| Waktu | Adegan | Yang ditampilkan | Ucapan (ringkas) |
|---|---|---|---|
| 0:00–0:20 | Pembuka | Halaman utama, nama, NIM | Perkenalkan proyek dan tujuan: tanda tangan digital dengan SHA-256 dan ECDSA P-256. |
| 0:20–1:00 | Kunci | Menu Kunci: buat pasangan kunci, lihat sidik jari | Kunci privat tetap di browser. Yang dibagikan hanya kunci publik. |
| 1:00–1:50 | Tandatangani | Unggah `kontrak.txt`, tekan Tandatangani, unduh `.sig.json` | Hash SHA-256 dihitung di browser, lalu ditandatangani. |
| 1:50–2:30 | Skenario 1 | Verifikasi `kontrak.txt` dengan `.sig.json`: VALID | Dokumen asli dan utuh. |
| 2:30–3:20 | Skenario 2 | Verifikasi `kontrak-dimodifikasi-1-karakter.txt`: TIDAK VALID, bit berbeda disorot | Satu karakter berubah, hash berubah sekitar separuh bit. |
| 3:20–3:50 | Skenario 2b | Verifikasi `kontrak-dimodifikasi-1-spasi.txt` | Satu spasi juga cukup untuk membuat verifikasi gagal. |
| 3:50–4:30 | Skenario 3 | Kunci publik salah, lalu tanda tangan `memo` dipakai untuk `kontrak` | Keduanya TIDAK VALID. |
| 4:30–4:50 | Inspeksi | Nilai e, r, s, Q dan jejak v = r | Setiap langkah dapat dicek dengan tangan. |
| 4:50–5:00 | Penutup | Tautan repositori dan aplikasi | Terima kasih. |
