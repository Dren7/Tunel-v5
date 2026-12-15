# tunel-kompres

Terowongan proxy terkompresi dalam satu file Python (tanpa dependensi wajib), dengan
pemblokir iklan berbasis daftar domain. HP mengompres data sebelum dikirim lewat jaringan,
server mendekompres lalu meneruskannya ke tujuan. Arah baliknya sama.

```
Aplikasi/Chrome ──► proxy lokal (HP) ══[ satu sesi terkompresi ]══► server tunel (VPS) ──► internet
                    127.0.0.1:8118      ▲ iklan ditolak di sini      port 9000
                                        ▲ dan di server juga
```

## Fitur (v5)

- **Satu sesi untuk semua sambungan** (multiplex) dengan konteks kompresi bersama.
- **Mode simpan adaptif**: data yang tidak bisa dikompres (HTTPS, video, zip) dikirim apa adanya.
- **Kodek gabungan**: zstd, zlib, dan keluarga LZ4 (`lz4`, `lz4hc`, `lz4ans` = LZ4HC + tahap entropi rANS) dalam satu pustaka C kecil (`kodek.c`) yang dibangun otomatis saat pertama dijalankan. Algoritma dinegosiasikan otomatis, atau dipilih dengan `--kompresi`. Kamus header HTTP bawaan dan **kamus yang bisa dilatih**.
- **Pemblokir iklan/pelacak**: membaca daftar format AdGuard (`||domain^`, `@@` pengecualian, wildcard), hosts, dan domain polos. Semua `aturan/*.txt` dimuat otomatis. Berlaku di HP dan di server, **termasuk situs HTTPS** (nama domain terlihat pada permintaan CONNECT).
- **Keamanan**: ban IP sementara setelah gagal login berulang, batas ukuran jabat tangan dan header, validasi tujuan, batas sesi per IP, TLS minimal 1.2, batas waktu idle per stream.
- Cache DNS, fallback IPv4/IPv6, sambung ulang otomatis, TCP keepalive, statistik langsung.
- Satu file Python, hanya butuh Python 3.8+. Berjalan di HP 32-bit maupun 64-bit.

## Batasan (baca dulu)

- **Situs HTTPS tidak bisa dikecilkan.** Datanya sudah terenkripsi oleh aplikasinya sebelum masuk ke terowongan (hemat ~0%). Program ini tidak membuka enkripsi HTTPS. Yang bisa dilakukan untuk HTTPS hanyalah memblokir permintaan ke domain iklan.
- Pemblokiran bekerja per nama domain. Iklan yang disajikan dari domain yang sama dengan konten (misalnya iklan video di dalam aplikasi yang sama) tidak terblokir. Daftar yang dipakai menentukan cakupannya, dan daftar iklan kadang memblokir domain yang juga dipakai fitur normal (lihat `--izinkan`).
- Penghematan nyata terjadi pada HTTP biasa, teks/JSON/log, dan permintaan iklan yang ditolak.
- Jika server dan klien berada di perangkat yang sama (mode uji), data di internet tidak mengecil.
- Semua sambungan berbagi satu koneksi TCP: jika jaringan putus, semua halaman berhenti sampai sambung ulang otomatis. Belum ada kontrol aliran per stream.
- Proxy Wi-Fi Android dipatuhi Chrome dan sebagian aplikasi, tidak semua. Hanya berlaku di Wi-Fi, bukan data seluler.
- **Klien dan server harus sama-sama v5.**
- Perangkat tanpa kompiler C tetap jalan (zstd/zlib), hanya tanpa keluarga LZ4.

## Hasil uji (lokal, data sintetis)

| Skenario | Hasil |
|---|---|
| Halaman HTTP 4 MB | ±434 KB di kabel (hemat ±89%), isi identik |
| 100 respons JSON kecil, sambungan baru tiap permintaan | v2: 38.874 B → v3/v4: 14.041 B (−64%) |
| HTTPS / data acak 3 MB | tambahan ukuran 0,03% (mode simpan), isi identik |
| 60 sambungan paralel | semua utuh |
| Aturan AWAvenue (984 baris) | semua dimuat; domain, subdomain, wildcard, dan CONNECT HTTPS ditolak dengan 403 |
| Stream aktif melewati batas idle | tidak diputus; stream diam diputus tepat waktu |
| Kodek C (3.000 uji pulang-pergi + 58.000 data rusak, ASAN/UBSAN) | semua cocok, tanpa crash |
| Build 32-bit (x86-32 sebagai pengganti ARM 32-bit) saling baca dengan build 64-bit | 400/400 di kedua arah |
| Tiap algoritma lewat terowongan (4 MB HTTP, 60 paralel, 3 MB HTTPS) | semua utuh |

Penghematan kuota dari pemblokiran iklan belum saya ukur pada aplikasi sungguhan; hasilnya bergantung pada aplikasi dan daftar yang dipakai.

## Instal di Termux (HP / klien)

```bash
pkg update && pkg upgrade -y
pkg install -y python git
git clone https://github.com/USERNAME/tunel-kompres.git
cd tunel-kompres

# opsional: kompresi zstd (jika gagal dipasang, lewati saja; otomatis memakai zlib)
pip install zstandard

# opsional: kompiler agar keluarga LZ4 (kodek C) bisa dibangun otomatis
pkg install -y clang
```

Ganti `USERNAME` dengan nama akun GitHub Anda.

## Instal di VPS (server)

```bash
sudo apt update && sudo apt install -y python3 python3-pip git
git clone https://github.com/USERNAME/tunel-kompres.git
cd tunel-kompres
pip install zstandard          # opsional
sudo ufw allow 9000/tcp        # buka port server (sesuaikan dengan firewall/panel VPS Anda)
```

## Pilihan kompresi (zstd, zlib, LZ4)

Bawaannya `--kompresi otomatis`: memilih yang **terkecil** yang tersedia di kedua sisi (zstd, lalu zlib, lalu LZ4).
Keluarga LZ4 lebih besar ukurannya tetapi jauh lebih cepat dan ringan di CPU; pilih bila HP atau server lambat:

```bash
python3 tunel.py klien ... --kompresi lz4ans,zlib      # daftar berurutan prioritas; pilihan: zstd, zlib, lz4ans, lz4hc, lz4
python3 tunel.py server ... --kompresi lz4ans,zlib
```

Bandingkan pada **berkas Anda sendiri** (ukuran, kecepatan, dan keutuhan diperiksa):

```bash
python3 tunel.py ukur contoh.json contoh.html
```

Hasil pada data uji (komputer x86; kelompok 16 KB; kecepatan hanya perbandingan relatif):

| Data | zstd | zlib | lz4ans | lz4hc | lz4 |
|---|---|---|---|---|---|
| HTML 439 KB | 10,4% | 11,6% | 12,3% | 12,6% | 18,5% |
| JSON 78 KB | 7,0% | 6,8% | 8,9% | 9,3% | 13,9% |
| Kecepatan kompres | ±4-8 MB/dtk | ±27-43 | ±53-70 | ±56-87 | ±430-660 |

Tahap rANS menyempitkan selisih LZ4HC sebesar 2-13%, tetapi LZ4 tetap tidak mengalahkan zstd/zlib dalam hal ukuran:
nilai LZ4 ada di kecepatan, bukan di data yang lebih kecil.

Pustaka C dibangun otomatis dengan kompiler yang ada (`cc`/`clang`/`gcc`); manual: `python3 tunel.py bangun`.
LZ4 dan rANS tidak punya pemeriksa integritas sendiri; keutuhan dijaga TCP (dan TLS bila diaktifkan).

## Daftar iklan

Taruh daftar aturan (misalnya AWAvenue Ads Rule) di folder `aturan/` pada **server dan HP**.
Petunjuk format, sumber daftar, dan catatan lisensi ada di `aturan/README.md`.

```bash
# Termux, jika berkas daftar ada di Download:
termux-setup-storage
cp ~/storage/downloads/AWAvenue-Ads-Rule.txt aturan/
```

Saat dijalankan, layar menampilkan `[aturan] ...: N aturan dimuat`.

## Menjalankan

**Server (VPS):**

```bash
python3 tunel.py server --port 9000 --token GANTI_DENGAN_KATA_SANDI_PANJANG
```

Agar tetap jalan setelah sesi ditutup: `nohup python3 tunel.py server --port 9000 --token ... > tunel.log 2>&1 &` atau jalankan di `tmux`.

**Klien (Termux):**

```bash
python3 tunel.py klien --server IP_VPS:9000 --token GANTI_DENGAN_KATA_SANDI_PANJANG --listen 8118
```

`--token` harus sama di keduanya.

**Mencoba tanpa VPS** (hanya untuk mengecek program berjalan): jalankan server dan klien di dua sesi Termux, dengan `--server 127.0.0.1:9000`.

## Jalan otomatis dan hidup terus (Termux:Boot)

`skrip/tunelctl.sh` mengurus semuanya: menyimpan pengaturan, menjalankan di latar belakang, **menghidupkan lagi proses yang mati** (jeda 5 detik), dan menyalakan terowongan sendiri setelah HP menyala.

```bash
# sekali saja (di folder tunel-kompres)
sh skrip/tunelctl.sh pasang --token KATA_SANDI_ANDA --server IP_VPS:9000 --listen 8118
sh skrip/tunelctl.sh mulai
```

- Tanpa `--server`, yang dipakai `127.0.0.1:9000` dan server ikut dijalankan di HP (mode uji). Dengan IP VPS, hanya klien yang dijalankan.
- Agar menyala sendiri setelah HP hidup: pasang aplikasi **Termux:Boot** dari sumber yang sama dengan Termux (jangan campur F-Droid dan Play Store), lalu **buka sekali**. Atur baterai Termux dan Termux:Boot ke "Tidak dibatasi"; sebagian HP juga punya izin "Mulai otomatis" yang perlu dinyalakan.
- Perintah lain: `status` (cek jalan atau mati), `log` (40 baris terakhir), `berhenti`, `copot` (hapus pengaturan dan skrip boot).
- Pengaturan tersimpan di `~/.tunel.conf` (izin 600) dan log di `~/tunel.log` (diputar otomatis di atas 1 MB). Token tidak boleh memuat tanda petik tunggal.
- Opsi tambahan diteruskan lewat `--ekstra-klien "--kompresi lz4ans,zlib"` atau `--ekstra-server "..."` saat `pasang`.

## Mengatur proxy di Android

Setelan > Wi-Fi > ketuk roda gigi pada jaringan yang **sedang terhubung** > Proxy: **Manual** > host `127.0.0.1`, port `8118` > Simpan.
Proxy tersimpan per jaringan Wi-Fi. Jika klien dihentikan, kembalikan Proxy ke **Tidak ada**.

Uji cepat dari Termux:

```bash
curl -x http://127.0.0.1:8118 http://example.com
curl -x http://127.0.0.1:8118 https://example.com
```

## Opsi

| Perintah | Opsi | Keterangan |
|---|---|---|
| `server` | `--port` | Port server (bawaan 9000) |
| `server` | `--token` | Kata sandi bersama (wajib) |
| `server` | `--cert`, `--key` | Aktifkan TLS (`--key` wajib bila memakai `--cert`) |
| `server`, `klien` | `--blok BERKAS` | Berkas aturan tambahan (boleh diulang) |
| `server`, `klien` | `--izinkan DOMAIN` | Kecualikan domain dari pemblokiran (boleh diulang) |
| `server`, `klien` | `--tanpa-blokir` | Matikan pemblokir iklan |
| `server`, `klien` | `--senyap` | Cetak statistik tiap 10 menit saja (untuk berkas log) |
| `server`, `klien` | `--kamus kamus.bin` | Pakai kamus hasil `latih` |
| `server`, `klien` | `--kompresi DAFTAR` | `otomatis` atau daftar algoritma berurutan prioritas |
| `klien` | `--server IP:PORT` | Alamat server tunel, mendukung `[IPv6]:port` (wajib) |
| `klien` | `--token` | Kata sandi bersama (wajib) |
| `klien` | `--listen` | Port proxy lokal (bawaan 8118) |
| `klien` | `--tls`, `--cafile` | Pakai TLS ke server; `--cafile` untuk sertifikat self-signed |
| `latih` | `--contoh`, `--ukuran`, `--keluar` | Latih kamus dari folder/berkas contoh |
| `ukur` | `berkas...`, `--potong` | Bandingkan semua algoritma pada berkas Anda |
| `bangun` | (tanpa opsi) | Bangun pustaka kodek C secara manual |

## Melatih kamus dari data Anda sendiri

Berguna bila Anda mengirim banyak respons kecil yang mirip (misalnya API JSON buatan sendiri) lewat proxy HTTP. Kamus bawaan sudah cukup untuk lalu lintas umum.

```bash
pip install zstandard
python3 tunel.py latih --contoh folder_contoh --keluar kamus.bin
```

Salin `kamus.bin` ke server dan HP, lalu jalankan **keduanya** dengan `--kamus kamus.bin`. Kamus yang berbeda antara klien dan server ditolak dengan pesan galat yang jelas.

## Mengamankan jalur klien ↔ server (TLS)

Tanpa TLS, token dan lalu lintas HP→server tidak terenkripsi. Untuk internet publik, aktifkan TLS:

```bash
# di VPS (ganti IP_VPS dengan IP publik server)
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 \
  -subj "/CN=tunel" -addext "subjectAltName=IP:IP_VPS"

python3 tunel.py server --port 9000 --token ... --cert cert.pem --key key.pem
```

Salin `cert.pem` (bukan `key.pem`) ke HP, lalu:

```bash
python3 tunel.py klien --server IP_VPS:9000 --token ... --listen 8118 --tls --cafile cert.pem
```

## Pemecahan masalah

| Gejala | Penyebab umum |
|---|---|
| `curl` memberi `502` | Server belum jalan, token berbeda, kamus berbeda, atau port diblokir firewall. Lihat baris `[GALAT]` (klien) dan `[GALAT server]` (server). |
| `403 Forbidden` pada situs yang seharusnya terbuka | Domainnya ada di daftar iklan. Tambahkan `--izinkan domain` di klien dan server. |
| `ERR terlalu banyak percobaan gagal` | Alamat IP diban 60 detik setelah 10 kali token salah. Perbaiki token, tunggu semenit. |
| `server menolak: versi program berbeda` | Klien dan server tidak sama-sama v4. Perbarui keduanya. |
| `400 Bad Request` dari proxy | Aplikasi mengirim permintaan non-proxy atau bukan `http://`/`CONNECT`; atau header lebih dari 16 KB. |
| Tidak menyala sendiri setelah HP hidup | Termux:Boot belum dibuka sekali, beda sumber instal dengan Termux, atau baterai Termux dibatasi. Cek dengan `sh skrip/tunelctl.sh status` dan `log`. |
| Chrome tidak memuat, statistik diam | Proxy dipasang di Wi-Fi yang berbeda dari yang sedang terhubung, atau Termux dimatikan Android. Ketuk **Acquire wakelock** di notifikasi Termux dan atur baterai Termux ke tidak dibatasi. |
| `[kodek] tidak bisa dibangun` | Kompiler C belum ada. Termux: `pkg install clang`, lalu `python3 tunel.py bangun`. Tanpa itu program tetap jalan dengan zstd/zlib. |
| `__int128 is not supported on this target` saat membangun kodek | Terjadi pada versi lama di HP 32-bit. Sudah diperbaiki; perbarui `vendor/rans/rans64.h` atau unduh paket terbaru. |
| `tidak ada algoritma kompresi yang cocok` | `--kompresi` di kedua sisi tidak punya algoritma yang sama, atau salah satu sisi tidak punya kodek. Samakan daftarnya atau pakai `otomatis`. |
| Hemat 0% | Lalu lintas didominasi HTTPS (lihat Batasan). |
| `pip install zstandard` gagal di Termux | Abaikan; program memakai zlib otomatis. |

## Keamanan

- Gunakan token panjang dan acak (karakter non-ASCII didukung). Server meneruskan permintaan ke tujuan mana pun bagi pemegang token yang benar, jadi jangan bagikan token.
- Gunakan TLS di internet publik.
- Server membatasi: 10 kegagalan login per IP per 60 detik, 16 sesi per IP, 1.024 stream per sesi, jabat tangan maksimum 4 KB, stream tanpa data 5 menit diputus.

## Lisensi

MIT untuk kode di repositori ini (lihat `LICENSE`). `vendor/` berisi LZ4 (BSD 2-Clause) dan rANS (CC0); lihat `NOTICE.md`. Daftar aturan pihak ketiga di `aturan/` memiliki lisensinya sendiri.
