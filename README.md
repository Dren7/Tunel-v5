# Folder aturan iklan

Semua berkas `*.txt` di folder ini dimuat otomatis oleh `tunel.py` (server dan klien)
sebagai daftar domain yang diblokir. Berkas `README.md` ini tidak dimuat.

## Format yang didukung

```
! komentar (juga # pada format hosts)
||iklan.contoh.com^            blokir domain ini dan semua subdomainnya
@@||boleh.iklan.contoh.com^    pengecualian (tidak diblokir, mengalahkan aturan blokir)
*-ad.contoh.cn*                wildcard pada nama domain
0.0.0.0 pelacak.contoh.com     format hosts
domain-polos.contoh.com        satu domain per baris
```

Aturan yang butuh melihat isi permintaan (kosmetik `##`, `$third-party`, jalur URL, dll.)
dilewati, karena terowongan ini hanya memblokir per nama domain.

## Contoh daftar: AWAvenue Ads Rule

Daftar domain iklan/pelacak aplikasi Android dan layanan populer
(https://github.com/TG-Twilight/AWAvenue-Ads-Rule). Daftar ini **tidak disertakan**
di repositori ini karena lisensinya sendiri (menurut halaman GitHub pihak ketiga: GPL-3.0;
periksa berkas LICENSE aslinya). Unduh dari repositori aslinya, lalu taruh di folder ini:

```bash
# Termux, jika berkasnya ada di Download:
cp ~/storage/downloads/AWAvenue-Ads-Rule.txt aturan/
```

`.gitignore` mengecualikan `aturan/*.txt` agar tidak ikut terunggah ke GitHub tanpa sengaja.
Hapus baris itu hanya jika Anda memang berniat menyertakannya dan sudah memenuhi syarat lisensinya.

## Bila situs atau aplikasi rusak

Daftar iklan kadang memblokir domain yang juga dipakai fitur normal. Kecualikan tanpa
mengubah berkas:

```bash
python3 tunel.py klien ... --izinkan domain.rusak.com --izinkan lain.com
python3 tunel.py server ... --izinkan domain.rusak.com
```

Respons yang diblokir muncul sebagai `403`. Jumlahnya terlihat di baris `[statistik]`.
