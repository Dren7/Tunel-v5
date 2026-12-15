# Bahan pihak ketiga

Kode `tunel.py` dan `kodek.c` di repositori ini berlisensi MIT (lihat `LICENSE`).
Folder `vendor/` berisi bahan pihak ketiga dengan lisensinya sendiri:

| Bahan | Lokasi | Lisensi | Sumber |
|---|---|---|---|
| LZ4 (hanya folder `lib/`: `lz4.c`, `lz4.h`, `lz4hc.c`, `lz4hc.h`) | `vendor/lz4/` | BSD 2-Clause (`vendor/lz4/LICENSE`) | https://github.com/lz4/lz4, © 2011-2020 Yann Collet |
| rANS 64-bit (`rans64.h`) | `vendor/rans/` | CC0 / domain publik (`vendor/rans/LICENSE`) | ryg_rans oleh Fabian Giesen, https://github.com/rygorous/ryg_rans |

Perubahan pada `vendor/rans/rans64.h`: ditambahkan satu cabang cadangan portabel untuk fungsi `Rans64MulHi`
(perkalian 64x64 bit, ambil 64 bit teratas) agar bisa dikompilasi pada target tanpa tipe `__int128`
(ARM/x86 32-bit). Hasilnya identik dengan cabang asli (diuji pada 50 juta pasangan angka). Perubahan ditandai
dengan komentar "MODIFIKASI tunel-kompres" di dalam berkas.

## Soal CompressAI

Berkas `rans64.h` diambil dari `third_party/ryg_rans` di dalam arsip
[CompressAI](https://github.com/InterDigitalInc/CompressAI) (© InterDigital Communications, Inc.).
Hanya berkas CC0 tersebut yang dipakai. Kode CompressAI sendiri (model neural, PyTorch)
**tidak** disertakan dan tidak dipakai: ia mengompres gambar/video secara lossy dengan jaringan
saraf dan tidak bisa dipasang pada aliran byte TCP/TLS umum. Bagian program LZ4 (`programs/`,
GPLv2) juga tidak disertakan; hanya pustakanya.
