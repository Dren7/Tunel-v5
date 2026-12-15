/*
 * kodek.c - satu kodek untuk terowongan: LZ4 / LZ4HC + tahap entropi rANS.
 *
 * Bahan yang digabung (lihat NOTICE.md):
 *   - LZ4 (lz4.c, lz4hc.c)       : Yann Collet, BSD 2-Clause
 *   - rANS (rans64.h)            : Fabian Giesen, CC0; diambil dari third_party/ryg_rans
 *                                  di dalam CompressAI (InterDigital)
 *
 * Satu kelompok data dikompres dengan "riwayat" (dict): potongan data sebelumnya (maks 64 KB)
 * yang dimiliki kedua ujung, sehingga pola berulang antar kelompok ikut terkompres.
 *
 * Format keluaran satu kelompok:
 *   byte 0 = mode: 0 = blok LZ4 saja
 *                  1 = blok LZ4 yang dikodekan ulang dengan rANS (model frekuensi statis 12-bit)
 *   mode 1: u32 panjang_blok_lz4 | bitmap 32 B simbol hadir | frekuensi-1 (varint 1-2 B per simbol)
 *           | u32 jumlah_kata | kata-kata rANS 32-bit (little endian)
 *
 * Bangun:  cc -O2 -shared -fPIC -o libkodek.so kodek.c vendor/lz4/lz4.c vendor/lz4/lz4hc.c \
 *             -Ivendor/lz4 -Ivendor/rans
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "lz4.h"
#include "lz4hc.h"
#include "rans64.h"

#if defined(_WIN32)
#define KODEK_API __declspec(dllexport)
#else
#define KODEK_API __attribute__((visibility("default")))
#endif

#define KODEK_VERSI 1
#define SKALA 12
#define TOTAL_FREQ (1u << SKALA)
#define MAKS_MASUK (1 << 19) /* 512 KB per kelompok */
#define MAKS_RIWAYAT 65536

static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* ---------- rANS: model statis orde-0 atas byte ---------- */

/* Kembalikan ukuran keluaran, atau -1 bila tidak muat dalam cap / tidak layak. */
static int ans_enkode(const uint8_t *in, int n, uint8_t *out, int cap) {
    uint32_t cnt[256] = {0}, freq[256] = {0}, start[256];
    int nsym = 0, maxs = 0;
    for (int i = 0; i < n; i++) cnt[in[i]]++;
    for (int s = 0; s < 256; s++) nsym += cnt[s] != 0;
    if (nsym < 2) return -1;

    int32_t sum = 0;
    for (int s = 0; s < 256; s++) {
        if (!cnt[s]) continue;
        uint32_t f = (uint32_t)(((uint64_t)cnt[s] * TOTAL_FREQ) / (uint64_t)n);
        if (f == 0) f = 1;
        freq[s] = f;
        sum += (int32_t)f;
        if (f > freq[maxs]) maxs = s;
    }
    int32_t diff = (int32_t)TOTAL_FREQ - sum;
    if (diff > 0) {
        freq[maxs] += (uint32_t)diff;
    } else {
        while (diff < 0) {
            int ubah = 0;
            for (int s = 0; s < 256 && diff < 0; s++) {
                if (freq[s] > 1) {
                    uint32_t k = freq[s] - 1;
                    if ((int32_t)k > -diff) k = (uint32_t)(-diff);
                    freq[s] -= k;
                    diff += (int32_t)k;
                    ubah = 1;
                }
            }
            if (!ubah) return -1;
        }
    }
    uint32_t acc = 0;
    for (int s = 0; s < 256; s++) { start[s] = acc; acc += freq[s]; }

    /* tajuk: panjang | bitmap | frekuensi */
    uint8_t tajuk[4 + 32 + 512];
    int h = 0;
    wr32(tajuk, (uint32_t)n); h = 4;
    memset(tajuk + h, 0, 32);
    for (int s = 0; s < 256; s++) if (freq[s]) tajuk[h + (s >> 3)] |= (uint8_t)(1u << (s & 7));
    h += 32;
    for (int s = 0; s < 256; s++) {
        if (!freq[s]) continue;
        uint32_t v = freq[s] - 1;
        if (v < 128) tajuk[h++] = (uint8_t)v;
        else { tajuk[h++] = (uint8_t)(0x80 | (v >> 8)); tajuk[h++] = (uint8_t)(v & 255); }
    }

    size_t cap_kata = (size_t)n / 2 + 16;
    uint32_t *wbuf = (uint32_t *)malloc(cap_kata * 4);
    if (!wbuf) return -1;
    Rans64EncSymbol es[256];
    for (int s = 0; s < 256; s++) if (freq[s]) Rans64EncSymbolInit(&es[s], start[s], freq[s], SKALA);
    uint32_t *ptr = wbuf + cap_kata;
    Rans64State r;
    Rans64EncInit(&r);
    for (int i = n - 1; i >= 0; i--) Rans64EncPutSymbol(&r, &ptr, &es[in[i]], SKALA);
    Rans64EncFlush(&r, &ptr);
    size_t nkata = (size_t)((wbuf + cap_kata) - ptr);

    size_t total = (size_t)h + 4 + nkata * 4;
    if (total > (size_t)cap) { free(wbuf); return -1; }
    memcpy(out, tajuk, (size_t)h);
    wr32(out + h, (uint32_t)nkata);
    for (size_t i = 0; i < nkata; i++) wr32(out + h + 4 + i * 4, ptr[i]);
    free(wbuf);
    return (int)total;
}

/* Kembalikan jumlah byte terdekode, atau -1 bila data rusak. Aman terhadap masukan tak tepercaya. */
static int ans_dekode(const uint8_t *in, int inlen, uint8_t *out, int outcap) {
    if (inlen < 4 + 32) return -1;
    uint32_t n = rd32(in);
    if (n == 0 || n > (uint32_t)outcap) return -1;
    int p = 4;
    const uint8_t *bitmap = in + p;
    p += 32;
    uint32_t freq[256] = {0}, start[256];
    uint32_t sum = 0;
    for (int s = 0; s < 256; s++) {
        if (!(bitmap[s >> 3] & (1u << (s & 7)))) continue;
        if (p >= inlen) return -1;
        uint32_t v = in[p++];
        if (v & 0x80) {
            if (p >= inlen) return -1;
            v = ((v & 0x7f) << 8) | in[p++];
        }
        freq[s] = v + 1;
        sum += freq[s];
        if (sum > TOTAL_FREQ) return -1;
    }
    if (sum != TOTAL_FREQ) return -1;
    static uint8_t slot[TOTAL_FREQ];
    uint32_t acc = 0;
    for (int s = 0; s < 256; s++) {
        start[s] = acc;
        for (uint32_t k = 0; k < freq[s]; k++) slot[acc + k] = (uint8_t)s;
        acc += freq[s];
    }
    if (p + 4 > inlen) return -1;
    uint32_t nkata = rd32(in + p);
    p += 4;
    if (nkata < 2 || (uint64_t)nkata * 4 != (uint64_t)(inlen - p)) return -1;
    const uint8_t *w = in + p;
    uint64_t x = (uint64_t)rd32(w) | ((uint64_t)rd32(w + 4) << 32);
    uint32_t wi = 2;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t cum = (uint32_t)(x & (TOTAL_FREQ - 1));
        uint8_t s = slot[cum];
        out[i] = s;
        Rans64DecAdvanceStep(&x, start[s], freq[s], SKALA);
        if (x < RANS64_L) {
            if (wi >= nkata) return -1;
            x = (x << 32) | rd32(w + (size_t)wi * 4);
            wi++;
        }
    }
    if (x != RANS64_L || wi != nkata) return -1;
    return (int)n;
}

/* ---------- API untuk ctypes ---------- */

static LZ4_stream_t *S_LZ4 = NULL;
static LZ4_streamHC_t *S_HC = NULL;

KODEK_API int kodek_versi(void) { return KODEK_VERSI; }

KODEK_API int kodek_batas_keluar(int n) { return LZ4_compressBound(n) + 16; }

/* level <= 0: LZ4 cepat; level > 0: LZ4HC pada level itu. ans != 0: coba tahap rANS. */
KODEK_API int kodek_kompres(const char *dict, int dn, const char *src, int n,
                            char *dst, int cap, int level, int ans) {
    if (n <= 0 || n > MAKS_MASUK || dn < 0) return -1;
    int bound = LZ4_compressBound(n);
    if (cap < bound + 8) return -1;
    if (dn > MAKS_RIWAYAT) { dict += dn - MAKS_RIWAYAT; dn = MAKS_RIWAYAT; }
    if (dn == 0) dict = NULL;

    int lzn;
    if (level <= 0) {
        if (!S_LZ4 && !(S_LZ4 = LZ4_createStream())) return -1;
        LZ4_loadDict(S_LZ4, dict, dn);
        lzn = LZ4_compress_fast_continue(S_LZ4, src, dst + 1, n, cap - 1, 1);
    } else {
        if (!S_HC && !(S_HC = LZ4_createStreamHC())) return -1;
        LZ4_resetStreamHC_fast(S_HC, level);
        LZ4_loadDictHC(S_HC, dict, dn);
        lzn = LZ4_compress_HC_continue(S_HC, src, dst + 1, n, cap - 1);
    }
    if (lzn <= 0) return -1;
    dst[0] = 0;
    if (ans && lzn >= 64) {
        uint8_t *tmp = (uint8_t *)malloc((size_t)lzn);
        if (tmp) {
            int an = ans_enkode((const uint8_t *)(dst + 1), lzn, tmp, lzn - 1);
            if (an > 0 && an < lzn) {
                memcpy(dst + 1, tmp, (size_t)an);
                dst[0] = 1;
                lzn = an;
            }
            free(tmp);
        }
    }
    return lzn + 1;
}

KODEK_API int kodek_dekompres(const char *dict, int dn, const char *src, int n, char *dst, int cap) {
    if (n < 2 || cap <= 0 || cap > MAKS_MASUK || dn < 0) return -1;
    if (dn > MAKS_RIWAYAT) { dict += dn - MAKS_RIWAYAT; dn = MAKS_RIWAYAT; }
    if (dn == 0) dict = NULL;
    int r;
    if (src[0] == 0) {
        r = LZ4_decompress_safe_usingDict(src + 1, dst, n - 1, cap, dict, dn);
    } else if (src[0] == 1) {
        int lzmaks = LZ4_compressBound(cap);
        if (n - 1 < 4) return -1;
        uint32_t lzlen = rd32((const uint8_t *)src + 1);
        if (lzlen == 0 || lzlen > (uint32_t)lzmaks) return -1;
        uint8_t *tmp = (uint8_t *)malloc(lzlen);
        if (!tmp) return -1;
        int a = ans_dekode((const uint8_t *)src + 1, n - 1, tmp, (int)lzlen);
        if (a != (int)lzlen) { free(tmp); return -1; }
        r = LZ4_decompress_safe_usingDict((const char *)tmp, dst, (int)lzlen, cap, dict, dn);
        free(tmp);
    } else {
        return -1;
    }
    return r < 0 ? -1 : r;
}
