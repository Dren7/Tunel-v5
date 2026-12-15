#!/usr/bin/env python3
"""
tunel.py v5 - terowongan terkompresi: HP --(dikompres)--> server --> internet.

  Aplikasi di HP -> proxy lokal (HP) -> [satu sesi terkompresi] -> server tunel -> situs tujuan

Yang baru di v5:
  - Kodek gabungan dalam satu pustaka C (kodek.c): LZ4/LZ4HC + tahap entropi rANS
    (rANS diambil dari ryg_rans di dalam CompressAI). Dibangun otomatis saat pertama
    dijalankan bila ada kompiler C (Termux: pkg install clang); tanpa itu tetap jalan
    dengan zstd/zlib. Algoritma: zstd, lz4ans, lz4hc, lz4, zlib (--kompresi untuk memilih).
  - Perintah "ukur" untuk membandingkan semua algoritma pada berkas Anda sendiri.

Yang sudah ada di v4:
  - Pemblokir iklan membaca daftar aturan format AdGuard (||domain^, @@pengecualian,
    wildcard *), format hosts, dan daftar domain polos. Semua berkas aturan/*.txt
    di samping tunel.py dimuat otomatis (mis. AWAvenue-Ads-Rule.txt).
  - Pemblokiran juga berlaku di HP (klien), jadi permintaan iklan langsung ditolak
    tanpa bolak-balik ke server. Pemblokiran berlaku juga untuk situs HTTPS
    (nama domainnya terlihat pada CONNECT).
  - --izinkan domain: pengecualian bila suatu situs/aplikasi rusak oleh daftar.
  - Keamanan: batas ban IP setelah gagal login berulang, batas ukuran jabat tangan
    dan header, validasi tujuan, batas sesi per IP, TLS minimal 1.2, batas waktu
    idle per stream (bukan batas total).
  - Tetap ada: satu sesi multiplex, konteks kompresi bersama, mode simpan adaptif,
    kamus latih, zstd/zlib otomatis, cache DNS, sambung ulang otomatis.

SERVER (VPS, IP publik):
  python3 tunel.py server --port 9000 --token RAHASIA
  Opsi: --cert c.pem --key k.pem | --blok daftar.txt (boleh berulang)
        | --izinkan domain (boleh berulang) | --tanpa-blokir | --kamus kamus.bin

HP (Termux):
  python3 tunel.py klien --server IP_VPS:9000 --token RAHASIA --listen 8118
  Opsi: --tls [--cafile cert.pem] | --blok ... | --izinkan ... | --tanpa-blokir
        | --kamus kamus.bin
  Lalu: Setelan Wi-Fi > ubah jaringan > Proxy manual > 127.0.0.1 port 8118

LATIH KAMUS (butuh: pip install zstandard):
  python3 tunel.py latih --contoh folder_contoh --keluar kamus.bin

CATATAN: situs HTTPS sudah terenkripsi, jadi isinya tidak bisa dikompres.
Penghematan nyata: HTTP biasa, teks/JSON, dan iklan/pelacak yang diblokir.
"""
import argparse, asyncio, ctypes, fnmatch, glob, hashlib, hmac, ipaddress, json, os, re, shutil
import socket, ssl, struct, subprocess, sys, time, zlib
from urllib.parse import urlsplit

try:
    if os.environ.get("TUNEL_TANPA_ZSTD"):
        raise ImportError
    import zstandard as ZSTD
except ImportError:
    ZSTD = None

TOTAL = {"asli": 0, "kabel": 0, "blok": 0, "dns": 0, "stream": 0}
DNS = {}
RST = object()
VERSI = 5
T_OPEN, T_OK, T_ERR, T_DATA, T_FIN, T_RST, T_PING = range(1, 8)
BATAS_FRAME = 4 << 20
BIT_SIMPAN = 0x80000000
MAKS_STREAM = 1024

MAKS_HEADER = 16384        # header permintaan proxy dari aplikasi
MAKS_JABAT = 4096          # jabat tangan klien -> server
WAKTU_JABAT = 10.0
WAKTU_SAMBUNG = 25.0
IDLE_STREAM = 300.0        # stream dihentikan bila tidak ada data 5 menit (bukan batas total)
MAKS_GAGAL_AUTH = 10
BAN_DETIK = 60.0
MAKS_SESI_IP = 16

# Kamus bawaan (HARUS sama di klien dan server): potongan HTTP yang sering muncul.
KAMUS_ASLI = (
    b"Accept-Language: id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7\r\n"
    b"Accept-Encoding: gzip, deflate, br\r\nConnection: keep-alive\r\n"
    b"Cache-Control: max-age=3600\r\nCache-Control: no-cache\r\n"
    b"Content-Type: application/javascript\r\nContent-Type: text/css\r\n"
    b"Content-Type: image/jpeg\r\nContent-Type: application/json\r\n"
    b"Set-Cookie: \r\nLast-Modified: \r\nETag: \r\nVary: Accept-Encoding\r\n"
    b"Content-Encoding: gzip\r\nX-Content-Type-Options: nosniff\r\n"
    b"Strict-Transport-Security: max-age=31536000\r\nTransfer-Encoding: chunked\r\n"
    b"Server: nginx\r\nDate: \r\nContent-Length: \r\nReferer: https://\r\nCookie: \r\n"
    b"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
    b"image/webp,*/*;q=0.8\r\n"
    b"User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like "
    b"Gecko) Chrome/120.0.0.0 Mobile Safari/537.36\r\n"
    b"GET / HTTP/1.1\r\nHost: \r\n\r\n"
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n"
    b"<!DOCTYPE html><html lang=\"id\"><head><meta charset=\"utf-8\"><title></title>"
    b"<link rel=\"stylesheet\" href=\"\"><script src=\"\"></script></head><body>"
    b"<div class=\"\"></div><p></p><a href=\"\"></a></body></html>"
)
KAMUS = KAMUS_ASLI

# Pemblokir iklan/pelacak bawaan kecil. Daftar lengkap: taruh berkas .txt di folder aturan/.
IKLAN = {
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "adservice.google.com", "google-analytics.com", "adnxs.com", "taboola.com",
    "outbrain.com", "criteo.com", "criteo.net", "scorecardresearch.com",
    "quantserve.com", "moatads.com", "adsrvr.org", "rubiconproject.com",
    "pubmatic.com", "openx.net", "amazon-adsystem.com", "facebook.net",
    "ads-twitter.com", "hotjar.com", "mixpanel.com", "adcolony.com",
    "unityads.unity3d.com", "applovin.com", "ads.tiktok.com", "popads.net",
    "propellerads.com", "mgid.com", "revcontent.com",
}


def muat_kamus(path):
    global KAMUS
    if path:
        with open(path, "rb") as f:
            KAMUS = f.read()
        if not KAMUS:
            raise SystemExit("file kamus kosong")


def sidik_kamus():
    return hashlib.sha256(KAMUS).hexdigest()[:16]


def kamus_zstd():
    jenis = ZSTD.DICT_TYPE_RAWCONTENT if KAMUS is KAMUS_ASLI else ZSTD.DICT_TYPE_AUTO
    return ZSTD.ZstdCompressionDict(KAMUS, dict_type=jenis)


# ---------------- KODEK GABUNGAN (LZ4 + rANS, pustaka C) ----------------
FOLDER = os.path.dirname(os.path.abspath(__file__))
SUMBER_KODEK = ["kodek.c", "vendor/lz4/lz4.c", "vendor/lz4/lz4hc.c"]
ALGO_LZ4 = {"lz4": (0, 0), "lz4hc": (9, 0), "lz4ans": (9, 1)}  # nama -> (level, pakai rANS)
URUTAN_OTOMATIS = ["zstd", "zlib", "lz4ans", "lz4hc", "lz4"]  # terkecil dulu; lz4* = pilihan cepat
RIWAYAT = 65536
KODEK = None


def nama_pustaka():
    if os.name == "nt":
        return "kodek.dll"
    return "libkodek.dylib" if sys.platform == "darwin" else "libkodek.so"


def bangun_kodek():
    """Kompilasi pustaka kodek dari sumber di samping tunel.py. Kembalikan (berhasil, pesan)."""
    src = [os.path.join(FOLDER, p) for p in SUMBER_KODEK]
    if not all(os.path.exists(p) for p in src):
        return False, "sumber kodek (kodek.c dan folder vendor/) tidak ditemukan"
    cc = next((c for c in (os.environ.get("CC"), "cc", "clang", "gcc") if c and shutil.which(c)), None)
    if not cc:
        return False, "kompiler C tidak ada (Termux: pkg install clang)"
    cmd = [cc, "-O2", "-shared", "-fPIC", "-o", os.path.join(FOLDER, nama_pustaka())] + src + [
        "-I" + os.path.join(FOLDER, "vendor", "lz4"), "-I" + os.path.join(FOLDER, "vendor", "rans")]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"{type(e).__name__} {e}"
    return r.returncode == 0, (r.stderr or "").strip()[-400:]


class Kodek:
    def __init__(self, lib):
        self.lib = lib
        c_int, c_p = ctypes.c_int, ctypes.c_char_p
        lib.kodek_versi.restype = c_int
        lib.kodek_batas_keluar.argtypes = [c_int]
        lib.kodek_batas_keluar.restype = c_int
        lib.kodek_kompres.argtypes = [c_p, c_int, c_p, c_int, ctypes.c_void_p, c_int, c_int, c_int]
        lib.kodek_kompres.restype = c_int
        lib.kodek_dekompres.argtypes = [c_p, c_int, c_p, c_int, ctypes.c_void_p, c_int]
        lib.kodek_dekompres.restype = c_int
        self.maks = 1 << 19
        self.out = ctypes.create_string_buffer(lib.kodek_batas_keluar(self.maks))
        self.dec = ctypes.create_string_buffer(self.maks)

    def kompres(self, hist, d, level, ans):
        n = self.lib.kodek_kompres(hist, len(hist), d, len(d), self.out, len(self.out), level, ans)
        if n < 0:
            raise ValueError("kompresi lz4 gagal")
        return ctypes.string_at(self.out, n)

    def dekompres(self, hist, c):
        n = self.lib.kodek_dekompres(hist, len(hist), c, len(c), self.dec, self.maks)
        if n < 0:
            raise ValueError("dekompresi lz4 gagal (data rusak)")
        return ctypes.string_at(self.dec, n)


def muat_kodek(boleh_bangun=True):
    """Muat libkodek; bila belum ada dan ada kompiler, bangun otomatis. None bila tidak tersedia."""
    global KODEK
    KODEK = None
    if os.environ.get("TUNEL_TANPA_KODEK"):
        return None
    path = os.path.join(FOLDER, nama_pustaka())
    for percobaan in (0, 1):
        if os.path.exists(path):
            try:
                lib = ctypes.CDLL(path)
                if lib.kodek_versi() == 1:
                    KODEK = Kodek(lib)
                    return KODEK
            except (OSError, AttributeError):
                pass
        if percobaan or not boleh_bangun or not os.path.exists(os.path.join(FOLDER, "kodek.c")):
            break
        print("[kodek] membangun pustaka kodek (sekali saja)...", flush=True)
        ok, pesan = bangun_kodek()
        if not ok:
            print(f"[kodek] tidak bisa dibangun: {pesan or 'galat tidak diketahui'}. "
                  f"Lanjut tanpa lz4 (zstd/zlib tetap ada).", flush=True)
            break
    return None


def algo_tersedia():
    ada = {"zlib"}
    if ZSTD:
        ada.add("zstd")
    if KODEK:
        ada |= set(ALGO_LZ4)
    return [a for a in URUTAN_OTOMATIS if a in ada]


def pilih_algo(arg):
    tersedia = algo_tersedia()
    if not arg or arg == "otomatis":
        return tersedia
    diminta = [a.strip() for a in arg.split(",") if a.strip()]
    asing = [a for a in diminta if a not in URUTAN_OTOMATIS]
    if asing:
        raise SystemExit(f"algoritma tidak dikenal: {', '.join(asing)} (pilihan: {', '.join(URUTAN_OTOMATIS)})")
    ok = [a for a in diminta if a in tersedia]
    if not ok:
        raise SystemExit(f"algoritma {arg} tidak tersedia di perangkat ini (tersedia: {', '.join(tersedia)}). "
                         f"lz4* butuh pustaka kodek: jalankan 'python3 tunel.py bangun'")
    return ok


# ---------------- PEMBLOKIR IKLAN ----------------
_RE_DOMAIN = re.compile(r"^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?\.[a-z0-9_-]+$")
_HOSTS_IP = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def _ip_literal(h):
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


class Blokir:
    """Daftar domain terblokir: sufiks domain (termasuk subdomain), pola wildcard, pengecualian."""

    def __init__(self):
        self.sufiks, self.izin = set(), set()
        self.pola, self.izin_pola = [], []
        self.cache = {}

    def jumlah(self):
        return len(self.sufiks) + len(self.pola)

    def tambah(self, nama, izin=False):
        nama = nama.strip().lower().rstrip(".")
        if "*" in nama:
            (self.izin_pola if izin else self.pola).append(nama)
        elif _RE_DOMAIN.match(nama):
            (self.izin if izin else self.sufiks).add(nama)
        else:
            return False
        self.cache.clear()
        return True

    def tambah_baris(self, baris):
        """Terima format AdGuard/uBlock (||d^, @@||d^, *pola*), hosts, atau domain polos."""
        b = baris.strip()
        if not b or b[0] in "![#":
            return False
        if any(x in b for x in ("##", "#@#", "#?#", "#$#")):
            return False  # aturan kosmetik: bukan tingkat domain
        izin = b.startswith("@@")
        if izin:
            b = b[2:]
        if b.startswith("||"):
            b = b[2:]
            if "$" in b:
                b, _, opsi = b.partition("$")
                if not set(opsi.split(",")) <= {"important", "all", "document"}:
                    return False  # aturan khusus jenis permintaan: terlalu luas bila diblokir per domain
            b = b.rstrip("^")
            if "/" in b or "^" in b or ":" in b:
                return False
            return self.tambah(b, izin)
        if b.startswith("*"):
            return self.tambah(b.strip("^|"), izin)
        b = b.split("#")[0].strip()
        parts = b.split()
        if len(parts) == 2 and parts[0] in _HOSTS_IP:
            return self.tambah(parts[1], izin)
        if len(parts) == 1:
            return self.tambah(parts[0], izin)
        return False

    def muat_berkas(self, path):
        n = 0
        with open(path, encoding="utf-8", errors="replace") as f:
            for baris in f:
                n += bool(self.tambah_baris(baris))
        return n

    def cocok(self, host):
        h = host.lower().rstrip(".")
        r = self.cache.get(h)
        if r is None:
            r = self._hitung(h)
            if len(self.cache) > 8192:
                self.cache.clear()
            self.cache[h] = r
        return r

    def _hitung(self, h):
        if not h or _ip_literal(h):
            return False
        bagian = h.split(".")
        sufiks = [".".join(bagian[i:]) for i in range(len(bagian))]
        if any(s in self.izin for s in sufiks):
            return False
        if any(fnmatch.fnmatchcase(h, p) for p in self.izin_pola):
            return False
        if any(s in self.sufiks for s in sufiks):
            return True
        return any(fnmatch.fnmatchcase(h, p) for p in self.pola)


def bangun_blokir(args):
    b = Blokir()
    if args.tanpa_blokir:
        return b
    for d in IKLAN:
        b.tambah(d)
    folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aturan")
    for f in sorted(glob.glob(os.path.join(folder, "*.txt"))) + list(args.blok or []):
        try:
            n = b.muat_berkas(f)
            print(f"[aturan] {os.path.basename(f)}: {n} aturan dimuat", flush=True)
        except OSError as e:
            raise SystemExit(f"tidak bisa membaca berkas aturan {f}: {e}")
    for d in args.izinkan or []:
        b.tambah(d, izin=True)
    return b


# ---------------- KOMPRESI ----------------
def buat_kompresor(algo):
    if algo in ALGO_LZ4:
        level, ans = ALGO_LZ4[algo]
        st = [KAMUS[-RIWAYAT:]]

        def f(d):
            c = KODEK.kompres(st[0], d, level, ans)
            st[0] = (st[0] + d)[-RIWAYAT:]
            return c
        return f
    if algo == "zstd":
        c = ZSTD.ZstdCompressor(level=15, dict_data=kamus_zstd()).compressobj()
        return lambda d: c.compress(d) + c.flush(ZSTD.COMPRESSOBJ_FLUSH_BLOCK)
    co = zlib.compressobj(9, zlib.DEFLATED, 15, 9, zlib.Z_DEFAULT_STRATEGY, KAMUS[-32768:])
    return lambda d: co.compress(d) + co.flush(zlib.Z_SYNC_FLUSH)


def buat_dekompresor(algo):
    if algo in ALGO_LZ4:
        st = [KAMUS[-RIWAYAT:]]

        def f(c):
            d = KODEK.dekompres(st[0], c)
            st[0] = (st[0] + d)[-RIWAYAT:]
            return d
        return f
    if algo == "zstd":
        return ZSTD.ZstdDecompressor(dict_data=kamus_zstd()).decompressobj().decompress
    return zlib.decompressobj(15, KAMUS[-32768:]).decompress


class Pengompres:
    """Kompres per kelompok frame; lewati (mode simpan) bila data tidak bisa dikompres."""

    def __init__(self, algo):
        self.f = buat_kompresor(algo)
        self.buruk = 0
        self.lewati = 0

    def proses(self, d):
        if self.lewati > 0:
            self.lewati -= 1
            return d, True
        c = self.f(d)
        if len(d) >= 2048 and len(c) >= 0.95 * len(d):
            self.buruk += 1
            if self.buruk >= 3:
                self.lewati = 16
        else:
            self.buruk = 0
        return c, False


# ---------------- UTILITAS ----------------
async def jalin(c1, c2, grace=15):
    t1, t2 = asyncio.ensure_future(c1), asyncio.ensure_future(c2)
    try:
        _, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
        if pending:
            await asyncio.wait(pending, timeout=grace)
    finally:
        t1.cancel()
        t2.cancel()


def tutup(*ws):
    for w in ws:
        try:
            if w:
                w.close()
        except Exception:
            pass


def alamat_peer(w):
    peer = w.get_extra_info("peername")
    return str(peer[0]) if isinstance(peer, tuple) and peer else "?"


def atur_keepalive(w):
    s = w.get_extra_info("socket")
    if not s:
        return
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for nama, nilai in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
            if hasattr(socket, nama):
                s.setsockopt(socket.IPPROTO_TCP, getattr(socket, nama), nilai)
    except OSError:
        pass


def pecah_host_port(alamat):
    """'host:port', '1.2.3.4:80', '[::1]:443' -> (host, port)."""
    alamat = alamat.strip()
    if alamat.startswith("["):
        akhir = alamat.find("]")
        if akhir == -1 or not alamat[akhir + 1:].startswith(":"):
            raise ValueError("format alamat IPv6 tidak valid")
        host, port = alamat[1:akhir], int(alamat[akhir + 2:])
    else:
        host, pemisah, port_s = alamat.rpartition(":")
        if not pemisah or not host:
            raise ValueError("format HOST:PORT tidak valid")
        port = int(port_s)
    return validasi_target(host, port)


def validasi_target(host, port):
    if not isinstance(host, str):
        raise ValueError("host harus berupa string")
    host = host.strip().strip("[]")
    if not host or len(host) > 253 or any(ch.isspace() or ch in "/\\?@#" for ch in host):
        raise ValueError("host tidak valid")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("port tidak valid")
    return host, port


async def sambung(host, port):
    """Sambung ke tujuan: cache DNS 5 menit, coba semua alamat (IPv4 dulu)."""
    e = DNS.get(host)
    if e and e[1] > time.time():
        try:
            r = await asyncio.wait_for(asyncio.open_connection(e[0], port), 5)
            TOTAL["dns"] += 1
            return r
        except (OSError, asyncio.TimeoutError):
            DNS.pop(host, None)
    info = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    info.sort(key=lambda a: a[0] != socket.AF_INET)
    galat = None
    for _, _, _, _, sa in info:
        try:
            r = await asyncio.wait_for(asyncio.open_connection(sa[0], port), 5)
            DNS[host] = (sa[0], time.time() + 300)
            return r
        except (OSError, asyncio.TimeoutError) as ex:
            galat = ex
    raise galat or OSError("tidak ada alamat untuk " + host)


# ---------------- SESI MULTIPLEX ----------------
class Strm:
    def __init__(self):
        self.rq = asyncio.Queue()
        self.task = None
        self.fin_in = False
        self.fin_out = False
        self.terakhir = time.monotonic()


class Sesi:
    """Satu sambungan TCP/TLS antara klien dan server, membawa banyak stream."""

    def __init__(self, r, w, algo, server=False, blokir=None, ip="?"):
        self.r, self.w, self.algo = r, w, algo
        self.server, self.blokir, self.ip = server, blokir, ip
        self.antri = asyncio.Queue(maxsize=64)
        self.strm = {}
        self.menunggu = {}
        self.tugas = set()
        self.nomor = 1
        self.mati = False
        self.t_tulis = asyncio.ensure_future(self._tulis())
        self.t_baca = asyncio.ensure_future(self._baca())
        self.t_ping = None if server else asyncio.ensure_future(self._ping())

    async def tunggu(self):
        await asyncio.wait([self.t_tulis, self.t_baca], return_when=asyncio.FIRST_COMPLETED)
        self.tutup_sesi()

    def tutup_sesi(self):
        if self.mati:
            return
        self.mati = True
        for fut in list(self.menunggu.values()):
            if not fut.done():
                fut.set_result((T_ERR, b"sesi putus"))
        for st in list(self.strm.values()):
            st.rq.put_nowait(RST)
            if st.task:
                st.task.cancel()
        for t in list(self.tugas) + [self.t_tulis, self.t_baca, self.t_ping]:
            if t and t is not asyncio.current_task():
                t.cancel()
        tutup(self.w)

    async def kirim(self, tipe, sid, data=b""):
        if self.mati:
            raise ConnectionError("sesi putus")
        if tipe == T_DATA:
            TOTAL["asli"] += len(data)
        await self.antri.put(struct.pack("!BII", tipe, sid, len(data)) + data)

    def kirim_nowait(self, tipe, sid):
        try:
            self.antri.put_nowait(struct.pack("!BII", tipe, sid, 0))
        except asyncio.QueueFull:
            pass

    async def _tulis(self):
        peng = Pengompres(self.algo)
        try:
            while True:
                bagian = [await self.antri.get()]
                n = len(bagian[0])
                while n < 262144 and not self.antri.empty():
                    f = self.antri.get_nowait()
                    bagian.append(f)
                    n += len(f)
                c, simpan = peng.proses(b"".join(bagian))
                self.w.write(struct.pack("!I", len(c) | (BIT_SIMPAN if simpan else 0)) + c)
                await self.w.drain()
                TOTAL["kabel"] += len(c) + 4
        except (ConnectionError, OSError):
            pass

    async def _baca(self):
        dek = buat_dekompresor(self.algo)
        buf = bytearray()
        try:
            while True:
                hdr = struct.unpack("!I", await self.r.readexactly(4))[0]
                n = hdr & 0x7FFFFFFF
                if n == 0 or n > BATAS_FRAME:
                    break
                c = await self.r.readexactly(n)
                TOTAL["kabel"] += n + 4
                buf += c if hdr & BIT_SIMPAN else dek(c)
                while len(buf) >= 9:
                    tipe, sid, ln = struct.unpack_from("!BII", buf)
                    if ln > 65536:
                        raise ValueError("frame terlalu besar")
                    if len(buf) < 9 + ln:
                        break
                    p = bytes(buf[9:9 + ln])
                    del buf[:9 + ln]
                    self._tangani(tipe, sid, p)
        except (ConnectionError, OSError, asyncio.IncompleteReadError, ValueError, zlib.error):
            pass
        except Exception:  # termasuk ZstdError
            pass

    async def _ping(self):
        try:
            while True:
                await asyncio.sleep(25)
                await self.kirim(T_PING, 0)
        except (ConnectionError, OSError):
            pass

    def _spawn(self, coro):
        t = asyncio.ensure_future(coro)
        self.tugas.add(t)
        t.add_done_callback(self._tugas_selesai)

    def _tugas_selesai(self, t):
        self.tugas.discard(t)
        if not t.cancelled():
            t.exception()  # ambil galatnya agar tidak muncul peringatan

    def _tangani(self, tipe, sid, p):
        if tipe == T_DATA:
            TOTAL["asli"] += len(p)
            st = self.strm.get(sid)
            if st:
                st.terakhir = time.monotonic()
                st.rq.put_nowait(p)
        elif tipe == T_FIN:
            st = self.strm.get(sid)
            if st:
                st.fin_in = True
                st.rq.put_nowait(None)
        elif tipe == T_RST:
            st = self.strm.get(sid)
            if st:
                st.fin_in = st.fin_out = True
                st.rq.put_nowait(RST)
        elif tipe == T_OPEN and self.server:
            self._spawn(self._buka_server(sid, p))
        elif tipe in (T_OK, T_ERR) and not self.server:
            fut = self.menunggu.get(sid)
            if fut and not fut.done():
                fut.set_result((tipe, p))

    # --- sisi server: tujuan dibuka atas permintaan klien ---
    async def _buka_server(self, sid, payload):
        try:
            h = json.loads(payload)
            if not isinstance(h, dict):
                raise ValueError("bukan objek")
            host, port = validasi_target(h.get("h"), h.get("p"))
        except Exception:
            return await self.kirim(T_ERR, sid, b"format")
        if len(self.strm) >= MAKS_STREAM:
            return await self.kirim(T_ERR, sid, b"penuh")
        if self.blokir and self.blokir.cocok(host):
            TOTAL["blok"] += 1
            return await self.kirim(T_ERR, sid, b"BLOK")
        try:
            tr, tw = await asyncio.wait_for(sambung(host, port), WAKTU_SAMBUNG)
        except Exception as e:
            print(f"[GALAT server] {self.ip} -> {host}:{port}: {type(e).__name__} {e}", flush=True)
            return await self.kirim(T_ERR, sid, b"gagal")
        self.strm[sid] = Strm()
        await self.kirim(T_OK, sid)
        await self.jalankan_stream(sid, tr, tw)

    # --- sisi klien ---
    async def buka(self, host, port):
        sid = self.nomor
        self.nomor += 1
        self.strm[sid] = Strm()
        fut = asyncio.get_running_loop().create_future()
        self.menunggu[sid] = fut
        try:
            await self.kirim(T_OPEN, sid, json.dumps({"h": host, "p": port}).encode())
            tipe, p = await asyncio.wait_for(fut, WAKTU_SAMBUNG + 10)
        except BaseException:
            self.strm.pop(sid, None)
            raise
        finally:
            self.menunggu.pop(sid, None)
        if tipe != T_OK:
            self.strm.pop(sid, None)
        return sid, tipe, p

    def batal(self, sid):
        if self.strm.pop(sid, None) and not self.mati:
            self.kirim_nowait(T_RST, sid)

    # --- pompa dua arah untuk satu stream ---
    async def jalankan_stream(self, sid, rl, wl):
        st = self.strm[sid]
        st.task = asyncio.current_task()
        TOTAL["stream"] += 1

        async def lokal_ke_mux():
            try:
                while True:
                    d = await rl.read(32768)
                    if not d:
                        break
                    st.terakhir = time.monotonic()
                    await self.kirim(T_DATA, sid, d)
                st.fin_out = True
                await self.kirim(T_FIN, sid)
            except (ConnectionError, OSError):
                pass

        async def mux_ke_lokal():
            try:
                while True:
                    d = await st.rq.get()
                    if d is None:
                        break
                    if d is RST:
                        wl.close()
                        return
                    wl.write(d)
                    await wl.drain()
                if wl.can_write_eof():
                    wl.write_eof()
            except (ConnectionError, OSError):
                pass

        async def penjaga():
            while True:
                await asyncio.sleep(min(30.0, IDLE_STREAM / 2))
                if time.monotonic() - st.terakhir > IDLE_STREAM:
                    return

        async def utama():
            await jalin(lokal_ke_mux(), mux_ke_lokal())

        try:
            await jalin(utama(), penjaga(), grace=0)
        finally:
            TOTAL["stream"] -= 1
            self.strm.pop(sid, None)
            if not (st.fin_in and st.fin_out) and not self.mati:
                self.kirim_nowait(T_RST, sid)
            tutup(wl)


# ---------------- KEAMANAN SERVER ----------------
class Keamanan:
    def __init__(self):
        self.gagal = {}
        self.sesi = {}

    def diban(self, ip):
        now = time.monotonic()
        r = [t for t in self.gagal.get(ip, ()) if now - t < BAN_DETIK]
        if r:
            self.gagal[ip] = r
        else:
            self.gagal.pop(ip, None)
        return len(r) >= MAKS_GAGAL_AUTH

    def catat_gagal(self, ip):
        if len(self.gagal) > 10000:
            for k in list(self.gagal):
                self.diban(k)
        self.gagal.setdefault(ip, []).append(time.monotonic())
        if len(self.gagal[ip]) == MAKS_GAGAL_AUTH:
            print(f"[KEAMANAN] {ip} diblokir {BAN_DETIK:.0f} detik setelah {MAKS_GAGAL_AUTH} percobaan gagal",
                  flush=True)


def token_cocok(h, token):
    t = h.get("t")
    return isinstance(t, str) and hmac.compare_digest(t.encode("utf-8"), token.encode("utf-8"))


async def baca_jabat(reader):
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\n"), WAKTU_JABAT)
    except asyncio.LimitOverrunError:
        raise ValueError("jabat tangan terlalu besar")
    if len(raw) > MAKS_JABAT:
        raise ValueError("jabat tangan terlalu besar")
    h = json.loads(raw.decode("utf-8"))
    if not isinstance(h, dict):
        raise ValueError("jabat tangan bukan objek JSON")
    return h


async def tolak(reader, writer, pesan):
    """Baca (singkat) jabat tangan lebih dulu agar pesan penolakan sampai ke klien, lalu balas."""
    try:
        await asyncio.wait_for(reader.readuntil(b"\n"), 2)
    except Exception:
        pass
    writer.write(f"ERR {pesan}\n".encode())
    await writer.drain()


# ---------------- SERVER ----------------
async def tangani_server(reader, writer, args, blokir, keamanan):
    ip = alamat_peer(writer)
    terdaftar = False
    sesi = None
    try:
        if keamanan.diban(ip):
            return await tolak(reader, writer, "terlalu banyak percobaan gagal, coba lagi nanti")
        if keamanan.sesi.get(ip, 0) >= MAKS_SESI_IP:
            return await tolak(reader, writer, "terlalu banyak sesi dari alamat ini")
        try:
            h = await baca_jabat(reader)
        except Exception as e:
            keamanan.catat_gagal(ip)
            print(f"[GALAT server] {ip}: jabat tangan tidak valid: {type(e).__name__} {e}", flush=True)
            writer.write(b"ERR jabat tangan tidak valid\n")
            await writer.drain()
            return
        if h.get("v") != VERSI:
            writer.write(b"ERR versi program berbeda\n")
        elif not token_cocok(h, args.token):
            keamanan.catat_gagal(ip)
            print(f"[GALAT server] {ip}: token salah", flush=True)
            writer.write(b"ERR token salah\n")
        elif h.get("k") != sidik_kamus():
            writer.write(b"ERR kamus berbeda antara klien dan server\n")
        else:
            z = h.get("z")
            algo = next((a for a in z if isinstance(a, str) and a in args.algo), None) \
                if isinstance(z, list) else None
            if algo is None:
                writer.write(f"ERR tidak ada algoritma kompresi yang cocok (server: {','.join(args.algo)})\n".encode())
                await writer.drain()
                return
            writer.write(f"OK {algo}\n".encode())
            await writer.drain()
            print(f"[sesi] {ip} terhubung, kompresi={algo}", flush=True)
            atur_keepalive(writer)
            keamanan.sesi[ip] = keamanan.sesi.get(ip, 0) + 1
            terdaftar = True
            sesi = Sesi(reader, writer, algo, server=True, blokir=blokir, ip=ip)
            await sesi.tunggu()
            return
        await writer.drain()
    except Exception as e:
        print(f"[GALAT server] {ip}: {type(e).__name__} {e}", flush=True)
    finally:
        if terdaftar:
            keamanan.sesi[ip] = max(0, keamanan.sesi.get(ip, 1) - 1)
        if sesi:
            sesi.tutup_sesi()
        tutup(writer)


# ---------------- KLIEN (proxy lokal di HP) ----------------
class Klien:
    def __init__(self, args, ctx, blokir):
        self.args, self.ctx, self.blokir = args, ctx, blokir
        self.sesi = None
        self.kunci = asyncio.Lock()

    async def dapat(self):
        async with self.kunci:
            if self.sesi and not self.sesi.mati:
                return self.sesi
            a = self.args
            tr, tw = await asyncio.wait_for(asyncio.open_connection(a.host, a.port, ssl=self.ctx), 10)
            try:
                atur_keepalive(tw)
                tawar = list(a.algo)
                tw.write(json.dumps({"v": VERSI, "t": a.token, "z": tawar, "k": sidik_kamus()},
                                    separators=(",", ":")).encode() + b"\n")
                await tw.drain()
                raw = await asyncio.wait_for(tr.readline(), 20)
                resp = raw[:256].decode("utf-8", "replace").split()
                if not resp or resp[0] != "OK" or len(resp) < 2 or resp[1] not in tawar:
                    raise ConnectionError("server menolak: " + (" ".join(resp[1:]) or "tanpa jawaban"))
            except BaseException:
                tutup(tw)
                raise
            print(f"[sesi] terhubung ke server, kompresi={resp[1]}", flush=True)
            self.sesi = Sesi(tr, tw, resp[1])
            asyncio.ensure_future(self.sesi.tunggu())
            return self.sesi


async def balas_http(writer, status):
    try:
        if not writer.is_closing():
            writer.write(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
    except Exception:
        pass


async def tangani_klien(reader, writer, kl):
    sesi = sid = None
    mulai = False
    try:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            if len(head) > MAKS_HEADER:
                raise ValueError("header terlalu besar")
            baris, _, sisa = head.partition(b"\r\n")
            bagian = baris.decode("latin1").split(" ", 2)
            if len(bagian) != 3:
                raise ValueError("baris permintaan tidak valid")
            metode, target, ver = bagian
            connect = metode.upper() == "CONNECT"
            if connect:
                host, port = pecah_host_port(target)
                awal = b""
            else:
                u = urlsplit(target)
                if u.scheme != "http" or not u.hostname:
                    raise ValueError("hanya http:// absolut atau CONNECT yang didukung")
                host, port = validasi_target(u.hostname, u.port or 80)
                path = (u.path or "/") + ("?" + u.query if u.query else "")
                hdr = [l for l in sisa.split(b"\r\n")
                       if l and not l.lower().startswith((b"proxy-connection:", b"connection:"))]
                awal = (f"{metode} {path} {ver}\r\n").encode("latin1") + b"\r\n".join(hdr) \
                    + b"\r\nConnection: close\r\n\r\n"
        except (ValueError, asyncio.LimitOverrunError, UnicodeError):
            await balas_http(writer, "400 Bad Request")
            return

        if kl.blokir.cocok(host):  # tolak langsung di HP, tanpa bolak-balik ke server
            TOTAL["blok"] += 1
            await balas_http(writer, "403 Forbidden")
            return

        try:
            sesi = await kl.dapat()
            sid, tipe, p = await sesi.buka(host, port)
        except Exception as e:
            print(f"[GALAT] tidak bisa lewat server {kl.args.server}: {type(e).__name__} {e}. "
                  f"Cek: server jalan? IP/port benar? token sama? port dibuka di firewall VPS?", flush=True)
            await balas_http(writer, "502 Bad Gateway")
            return
        if tipe != T_OK:
            await balas_http(writer, "403 Forbidden" if p == b"BLOK" else "502 Bad Gateway")
            return
        if connect:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
        for i in range(0, len(awal), 32768):
            await sesi.kirim(T_DATA, sid, awal[i:i + 32768])
        mulai = True
        await sesi.jalankan_stream(sid, reader, writer)
    except Exception:
        pass
    finally:
        if sesi and sid and not mulai:
            sesi.batal(sid)
        tutup(writer)


# ---------------- LATIH KAMUS ----------------
def latih(args):
    if not ZSTD:
        raise SystemExit("perintah latih butuh zstandard: pip install zstandard")
    sampel = []
    for p in args.contoh:
        berkas = glob.glob(os.path.join(p, "**", "*"), recursive=True) if os.path.isdir(p) else [p]
        for f in sorted(berkas):
            if os.path.isfile(f):
                b = open(f, "rb").read()
                if len(b) <= 16384:
                    sampel.append(b)
                else:
                    sampel += [b[i:i + 8192] for i in range(0, min(len(b), 4 << 20), 8192)]
    sampel = [s for s in sampel if s]
    print(f"{len(sampel)} sampel, total {sum(map(len, sampel))} B")
    if len(sampel) < 20:
        raise SystemExit("terlalu sedikit sampel; butuh minimal sekitar 50 contoh respons")
    try:
        kamus = ZSTD.train_dictionary(args.ukuran, sampel)
    except Exception as e:
        raise SystemExit(f"pelatihan gagal: {e} (tambah jumlah/variasi sampel atau kecilkan --ukuran)")
    data = kamus.as_bytes()
    with open(args.keluar, "wb") as f:
        f.write(data)
    print(f"kamus disimpan: {args.keluar} ({len(data)} B). Pakai --kamus {args.keluar} di server DAN klien.")


async def lapor(interval=2):
    last = None
    while True:
        await asyncio.sleep(interval)
        now = dict(TOTAL)
        if now != last:
            last = now
            a, k = now["asli"], now["kabel"]
            print(f"[statistik] asli {a} B -> di kabel {k} B (hemat {100 - k * 100 / max(a, 1):.1f}%)"
                  f" | stream aktif {now['stream']} | iklan diblokir {now['blok']}"
                  f" | cache DNS {now['dns']}x", flush=True)


def konteks_tls_klien(args):
    if not args.tls:
        return None
    ctx = ssl.create_default_context(cafile=args.cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def konteks_tls_server(args):
    if not args.cert:
        return None
    if not args.key:
        raise SystemExit("--key wajib diisi bila memakai --cert")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    return ctx


def tambah_opsi_blokir(p):
    p.add_argument("--blok", action="append", metavar="BERKAS",
                   help="berkas aturan tambahan (AdGuard/hosts/domain polos); boleh diulang")
    p.add_argument("--izinkan", action="append", metavar="DOMAIN",
                   help="domain yang dikecualikan dari pemblokiran; boleh diulang")
    p.add_argument("--tanpa-blokir", action="store_true", help="matikan pemblokir iklan")
    p.add_argument("--senyap", action="store_true", help="cetak statistik tiap 10 menit saja (untuk berkas log)")
    p.add_argument("--kamus", help="kamus hasil perintah latih")
    p.add_argument("--kompresi", default="otomatis", metavar="DAFTAR",
                   help="otomatis, atau daftar algoritma berurutan prioritas, mis. lz4ans,zlib "
                        "(pilihan: " + ", ".join(URUTAN_OTOMATIS) + ")")


def ukur(args):
    """Bandingkan semua algoritma pada berkas Anda: ukuran, kecepatan, dan keutuhan."""
    data = b"".join(open(f, "rb").read() for f in args.berkas)
    if not data:
        raise SystemExit("berkas kosong")
    mb = len(data) / 1e6
    print(f"{len(data)} B dari {len(args.berkas)} berkas; dipotong per {args.potong} B "
          f"(meniru kelompok kiriman terowongan)")
    print(f"{'algoritma':10} {'ukuran':>10} {'rasio':>7} {'kompres':>10} {'dekompres':>11}")
    for a in algo_tersedia():
        k, dek = buat_kompresor(a), buat_dekompresor(a)
        potongan = [data[i:i + args.potong] for i in range(0, len(data), args.potong)]
        t0 = time.perf_counter()
        keluar = [k(p) for p in potongan]
        t1 = time.perf_counter()
        balik = b"".join(dek(c) for c in keluar)
        t2 = time.perf_counter()
        ok = balik == data
        total = sum(len(c) + 4 for c in keluar)
        print(f"{a:10} {total:>10} {100 * total / len(data):>6.1f}% {mb / max(t1 - t0, 1e-9):>7.0f} MB/s "
              f"{mb / max(t2 - t1, 1e-9):>8.0f} MB/s" + ("" if ok else "  <-- DATA TIDAK UTUH"))


async def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    a = s.add_parser("server")
    a.add_argument("--port", type=int, default=9000)
    a.add_argument("--token", required=True)
    a.add_argument("--cert")
    a.add_argument("--key")
    tambah_opsi_blokir(a)
    b = s.add_parser("klien")
    b.add_argument("--server", required=True, help="IP:PORT server tunel")
    b.add_argument("--token", required=True)
    b.add_argument("--listen", type=int, default=8118)
    b.add_argument("--tls", action="store_true")
    b.add_argument("--cafile", help="sertifikat CA/server (untuk sertifikat self-signed)")
    tambah_opsi_blokir(b)
    c = s.add_parser("latih")
    c.add_argument("--contoh", nargs="+", required=True, help="folder/berkas contoh data")
    c.add_argument("--ukuran", type=int, default=32768, help="ukuran kamus (bawaan 32768)")
    c.add_argument("--keluar", default="kamus.bin")
    d = s.add_parser("bangun", help="bangun pustaka kodek C (butuh kompiler: Termux 'pkg install clang')")
    e = s.add_parser("ukur", help="bandingkan algoritma kompresi pada berkas Anda")
    e.add_argument("berkas", nargs="+")
    e.add_argument("--potong", type=int, default=16384, help="ukuran kelompok dalam byte (bawaan 16384)")
    args = p.parse_args()

    if args.cmd == "latih":
        return latih(args)
    if args.cmd == "bangun":
        ok, pesan = bangun_kodek()
        print("kodek berhasil dibangun: " + nama_pustaka() if ok else "GAGAL: " + pesan)
        return 0 if ok else 1
    if args.cmd == "ukur":
        muat_kodek()
        return ukur(args)
    muat_kamus(args.kamus)
    muat_kodek()
    args.algo = pilih_algo(args.kompresi)
    blokir = bangun_blokir(args)
    asyncio.ensure_future(lapor(600 if args.senyap else 2))
    nama_kamus = "kustom" if KAMUS is not KAMUS_ASLI else "bawaan"
    komp = ",".join(args.algo)
    if args.cmd == "server":
        if not (1 <= args.port <= 65535):
            raise SystemExit("port server di luar rentang 1-65535")
        ctx = konteks_tls_server(args)
        keamanan = Keamanan()
        srv = await asyncio.start_server(
            lambda r, w: tangani_server(r, w, args, blokir, keamanan), "0.0.0.0", args.port, ssl=ctx)
        print(f"Server tunel v{VERSI} di port {args.port} | TLS={'ya' if ctx else 'tidak'} | "
              f"kompresi={komp} | kamus={nama_kamus} | aturan iklan={blokir.jumlah()}", flush=True)
    else:
        if not (1 <= args.listen <= 65535):
            raise SystemExit("port listen di luar rentang 1-65535")
        try:
            args.host, args.port = pecah_host_port(args.server)
        except ValueError as e:
            raise SystemExit(f"--server tidak valid: {e}")
        ctx = konteks_tls_klien(args)
        kl = Klien(args, ctx, blokir)
        srv = await asyncio.start_server(lambda r, w: tangani_klien(r, w, kl), "127.0.0.1", args.listen)
        print(f"Proxy lokal 127.0.0.1:{args.listen} -> {args.server} | TLS={'ya' if ctx else 'tidak'} | "
              f"kompresi={komp} | kamus={nama_kamus} | aturan iklan={blokir.jumlah()}", flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()) or 0)
    except KeyboardInterrupt:
        pass
