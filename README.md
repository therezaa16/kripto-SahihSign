# SahihSign

Aplikasi web tanda tangan digital dokumen memakai **SHA-256** dan **ECDSA P-256**.
Tugas mata kuliah Kriptografi.

Semua operasi kriptografi berjalan di browser. Kunci privat tidak pernah meninggalkan browser.

## Tautan deliverable

| Deliverable | Tautan |
|---|---|
| Repositori kode sumber | [isi setelah push] |
| Aplikasi web (deployed) | [isi setelah deploy di Render] |
| Demo video (YouTube, unlisted, maks. 5 menit) | [isi setelah diunggah] |
| Laporan teknis (maks. 5 halaman) | [`docs/Laporan_Teknis_SahihSign.docx`](docs/Laporan_Teknis_SahihSign.docx) |

## Fitur

| Menu | Fungsi |
|---|---|
| Kunci | Buat pasangan kunci P-256, unduh kunci privat (PEM atau terenkripsi) dan kunci publik, muat kembali, terbitkan ke direktori |
| Tandatangani | Unggah dokumen dan kunci privat, hitung SHA-256, lalu tanda tangani. Hasil berupa `.sig.json` atau `.sig` (DER) |
| Verifikasi | Periksa dokumen, berkas tanda tangan, dan kunci publik. Hasil VALID atau TIDAK VALID |
| Inspeksi | Nilai e, r, s, Q dalam hex dan Base64, jejak v = r langkah demi langkah, dan efek longsor |
| Direktori | Daftar kunci publik yang sudah diterbitkan |

## Menjalankan

Butuh Node.js 22 atau lebih baru. Aplikasi tidak memakai dependensi runtime.

```bash
git clone <url-repositori>
cd sahihsign
npm start
```

Buka `http://localhost:3000`. Port dapat diubah dengan `PORT`, dan lokasi data direktori dengan `DATA_FILE`.

### Langkah uji manual (tiga skenario wajib)

1. Menu **Kunci**: isi nama, tekan *Buat kunci P-256*, lalu *Unduh terenkripsi* dengan kata sandi.
2. Menu **Tandatangani**: isi kata sandi lebih dulu, lalu seret kunci terenkripsi tadi. Seret `samples/kontrak.txt`, tekan *Tandatangani dokumen*, lalu unduh `.sig.json`.
3. Menu **Verifikasi**: seret `samples/kontrak.txt` dan berkas `.sig.json`. Hasil: VALID.
4. Ganti dokumen dengan `samples/kontrak-dimodifikasi-1-karakter.txt` atau `samples/kontrak-dimodifikasi-1-spasi.txt`. Hasil: TIDAK VALID.
5. Pilih kunci lain (berkas PEM dari sistem Anda), atau gunakan `.sig.json` milik `samples/memo.txt`. Hasil: TIDAK VALID.

## Pengujian otomatis

```bash
npm test                 # 26 tes unit dan API, tanpa dependensi tambahan
```

Uji browser (14 pemeriksaan, termasuk tiga skenario) membutuhkan Playwright dan Chrome:

```bash
npm install -D playwright
npx playwright install chromium
npm run e2e              # menyimpan tangkapan layar ke docs/screenshots/
```

Jika Chrome sudah terpasang di sistem, isi `CHROME_PATH` dengan lokasinya.

## Struktur

```
src/server/      server HTTP, validasi bukti kepemilikan, penyimpanan direktori
src/web/         antarmuka (HTML, CSS, modul ES tanpa framework)
  js/crypto/     hash, ECDSA, berkas kunci, berkas tanda tangan, encoding
  js/math/       verifikasi ECDSA langkah demi langkah dengan BigInt (edukatif)
  js/views/      lima tampilan: keys, sign, verify, inspect, directory
test/            tes unit (kriptografi, validasi) dan API
e2e/             skenario wajib di browser, menghasilkan tangkapan layar
samples/         dokumen uji untuk tiga skenario
docs/            laporan teknis, naskah video demo, tangkapan layar
```

## Keamanan

- Nonce `k` dibangkitkan oleh CSPRNG di dalam Web Crypto. JavaScript tidak melihat nilainya.
- Kunci privat hanya ada di memori tab. Unduhan terenkripsi memakai PBKDF2-SHA256 (600.000 iterasi) dan AES-256-GCM.
- Penerbitan kunci wajib membuktikan kepemilikan kunci privat: pesan ditandatangani di browser, lalu diverifikasi server dengan jendela waktu 5 menit.
- Server membatasi 20 permintaan POST per menit per IP dan ukuran body 16 KB.
- Header keamanan: CSP `script-src 'self'`, `X-Frame-Options: DENY`, `nosniff`.

Analisis lengkap ada di laporan teknis, bagian 5.

## Batasan

- Pada paket gratis Render, sistem berkas bersifat sementara. Direktori kunci hilang saat layanan dimulai ulang. Kunci publik yang sudah diunduh tetap dapat dipakai untuk verifikasi.
- Verifikasi dokumen besar dilakukan penuh di browser. Tidak ada batas ukuran selain memori perangkat.

## Deploy

Hubungkan repositori ke Render. `render.yaml` sudah disiapkan (build `npm install`, start `npm start`, health check `/api/health`). Atau jalankan dengan Docker:

```bash
docker build -t sahihsign . && docker run -p 3000:3000 sahihsign
```

## Lisensi

MIT
