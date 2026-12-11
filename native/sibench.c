/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 codexrip (SysInsight Xtreme project)
 * This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
 */
/* sibench — SysInsight native benchmark and verifying stability engine.
 * Build:  gcc -O3 -march=native -pthread -o sibench sibench.c -lm
 * Output: one JSON object per line on stdout ("progress" events, then one "result").
 * Everything here is original code; no external libraries. */
#define _GNU_SOURCE
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define SIBENCH_VERSION "1.0"
static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static double now(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec * 1e-9;
}
static volatile uint64_t g_sink;

/* ------------------------------------------------------------------ SHA-256 */
static const uint32_t K256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void sha_init(uint32_t h[8]) {
    static const uint32_t i[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(h, i, sizeof i);
}
static void sha_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64], a, b, c, d, e, f, g, hh;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i]<<24 | (uint32_t)p[4*i+1]<<16 | (uint32_t)p[4*i+2]<<8 | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15]>>3);
        uint32_t s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=h[0]; b=h[1]; c=h[2]; d=h[3]; e=h[4]; f=h[5]; g=h[6]; hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25), ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22), mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}
static int sha_selftest(void) {   /* SHA-256("abc") */
    uint8_t blk[64] = {0}; blk[0]='a'; blk[1]='b'; blk[2]='c'; blk[3]=0x80; blk[63]=24;
    uint32_t h[8]; sha_init(h); sha_block(h, blk);
    static const uint32_t want[8] = {0xba7816bf,0x8f01cfea,0x414140de,0x5dae2223,0xb00361a3,0x96177a9c,0xb410ff61,0xf20015ad};
    return memcmp(h, want, sizeof want) == 0;
}

/* ------------------------------------------------------------------ kernels */
typedef struct W W;
typedef double (*kernel_fn)(W *);
struct W {
    int id, nthreads;
    double seconds, elapsed, acc;           /* acc = units done (test specific) */
    size_t bytes; uint8_t *buf, *buf2;
    uint64_t seed, sink;
    pthread_barrier_t *bar;
    kernel_fn fn;
    /* stability */
    uint64_t units, e_int, e_fp, e_sha, e_mem; volatile int *halt;
    uint64_t g_int, g_fp, g_sha;
    int inject;
};

static uint64_t int_chain(uint64_t seed, long iters) {
    uint64_t a = seed, b = seed ^ 0x9E3779B97F4A7C15ULL, c = seed + 12345, d = ~seed;
    for (long i = 0; i < iters; i++) {
        a = a * 6364136223846793005ULL + 1442695040888963407ULL;
        b = (b ^ (b >> 29)) * 0xBF58476D1CE4E5B9ULL;
        c = (c << 7 | c >> 57) + a;
        d = (d ^ (d << 13)) ^ (d >> 7);
    }
    return a ^ b ^ c ^ d;
}
static double k_int(W *w) { w->sink += int_chain(w->seed++, 1L << 20); return 4.0 * (1L << 20) / 1e6; }   /* Mops */

static double fp_chain(long iters) {
    double a0=1,a1=2,a2=3,a3=4,a4=5,a5=6,a6=7,a7=8;
    for (long i = 0; i < iters; i++) {
        a0 = a0*1.0000001+0.5; a1 = a1*1.0000001+0.5; a2 = a2*1.0000001+0.5; a3 = a3*1.0000001+0.5;
        a4 = a4*1.0000001+0.5; a5 = a5*1.0000001+0.5; a6 = a6*1.0000001+0.5; a7 = a7*1.0000001+0.5;
    }
    return a0+a1+a2+a3+a4+a5+a6+a7;
}
static double k_fp(W *w) { double r = fp_chain(1L << 19); w->sink += (uint64_t)r; return 16.0 * (1L << 19) / 1e9; }  /* GFLOP */

typedef double v4d __attribute__((vector_size(32)));     /* portable SIMD via GCC/Clang vector types */
static __attribute__((noinline)) double vec_fma(long iters) {
    v4d a0 = {1,2,3,4}, a1 = a0 + 1, a2 = a0 + 2, a3 = a0 + 3, a4 = a0 + 4, a5 = a0 + 5, a6 = a0 + 6, a7 = a0 + 7;
    volatile double hv = 0.5, cv = 1.25;      /* opaque to the optimiser */
    const v4d h = {hv,hv,hv,hv}, c = {cv,cv,cv,cv};
    for (long i = 0; i < iters; i++) {
        a0 = a0*h + c; a1 = a1*h + c; a2 = a2*h + c; a3 = a3*h + c;
        a4 = a4*h + c; a5 = a5*h + c; a6 = a6*h + c; a7 = a7*h + c;
    }
    v4d s = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7;
    return s[0] + s[1] + s[2] + s[3];
}
static double k_vec(W *w) { w->sink += (uint64_t)vec_fma(1L << 18); return 64.0 * (1L << 18) / 1e9; }

#define MN 160
static __attribute__((noinline)) void matmul(const double *a, const double *b, double *c, int n) {
    for (int i = 0; i < n*n; i++) c[i] = 0;
    for (int i = 0; i < n; i++)
        for (int k = 0; k < n; k++) {
            double aik = a[i*n+k];
            for (int j = 0; j < n; j++) c[i*n+j] += aik * b[k*n+j];
        }
}
static double k_mat(W *w) {
    double *a = (double *)w->buf, *b = a + MN*MN, *c = b + MN*MN;
    for (int r = 0; r < 4; r++) matmul(a, b, c, MN);
    w->sink += (uint64_t)c[MN+1];
    return 4 * 2.0 * MN * MN * MN / 1e9;
}

static double k_sha(W *w) {   /* 1 MB of message blocks per chunk */
    uint32_t h[8]; sha_init(h);
    for (int r = 0; r < 16; r++) for (int i = 0; i < 1024; i++) sha_block(h, w->buf + (size_t)i * 64);
    w->sink += h[0];
    return 1.0;   /* MB */
}

/* ------------------------------------------------------------------ thread runner */
static void fill_pattern(uint8_t *p, size_t n, uint64_t seed) {
    uint64_t x = seed * 0x9E3779B97F4A7C15ULL + 1;
    for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i] = (uint8_t)(x >> 24); }
}
static void *worker(void *arg) {
    W *w = arg;
    if (w->bytes) {
        w->buf = aligned_alloc(64, w->bytes);
        if (!w->buf) { pthread_barrier_wait(w->bar); return NULL; }
        fill_pattern(w->buf, w->bytes < (1u<<16) ? w->bytes : (1u<<16), w->seed);
        if (w->bytes > (1u<<16)) memset(w->buf + (1u<<16), 0x5A, w->bytes - (1u<<16));
        if (w->bytes <= 8192 * 16) for (size_t i = 0; i + 8 <= w->bytes; i += 8) ((double *)w->buf)[i/8] = 1.0 + (double)(i % 977) / 977.0;
    }
    pthread_barrier_wait(w->bar);
    double t0 = now(), end = t0 + w->seconds;
    w->acc = 0;
    do { w->acc += w->fn(w); } while (now() < end && !g_stop);
    w->elapsed = now() - t0;
    free(w->buf); w->buf = NULL;
    return NULL;
}
/* Run fn on n threads; returns summed rate (units per second). */
static double run_threads(int n, kernel_fn fn, size_t bytes, double seconds) {
    pthread_t th[256]; W ws[256]; pthread_barrier_t bar;
    if (n > 256) n = 256;
    pthread_barrier_init(&bar, NULL, (unsigned)n);
    for (int i = 0; i < n; i++) {
        memset(&ws[i], 0, sizeof ws[i]);
        ws[i].id = i; ws[i].nthreads = n; ws[i].seconds = seconds; ws[i].bytes = bytes; ws[i].fn = fn;
        ws[i].bar = &bar; ws[i].seed = 1000 + i;
        pthread_create(&th[i], NULL, worker, &ws[i]);
    }
    double rate = 0;
    for (int i = 0; i < n; i++) { pthread_join(th[i], NULL); if (ws[i].elapsed > 0) rate += ws[i].acc / ws[i].elapsed; g_sink += ws[i].sink; }
    pthread_barrier_destroy(&bar);
    return rate;
}

/* ------------------------------------------------------------------ memory bandwidth */
typedef struct { int mode; } MemArg;   /* 0 read, 1 write, 2 copy */
static int g_memmode;
static double k_mem(W *w) {
    size_t n = w->bytes / 8, half = n / 2;
    uint64_t *p = (uint64_t *)w->buf;
    if (g_memmode == 0) {
        uint64_t s0=0,s1=0,s2=0,s3=0;
        for (size_t i = 0; i + 4 <= n; i += 4) { s0 += p[i]; s1 += p[i+1]; s2 += p[i+2]; s3 += p[i+3]; }
        w->sink += s0 + s1 + s2 + s3;
        return (double)n * 8 / 1e9;
    } else if (g_memmode == 1) {
        uint64_t v = w->seed++;
        for (size_t i = 0; i < n; i++) p[i] = v + i;
        w->sink += p[n/2];
        return (double)n * 8 / 1e9;
    }
    memcpy(p + half, p, half * 8);
    w->sink += p[half + 3];
    return (double)half * 8 / 1e9;       /* bytes copied */
}

/* ------------------------------------------------------------------ latency (pointer chase) */
static double chase_ns(size_t bytes, double budget) {
    size_t n = bytes / sizeof(size_t);
    if (n < 16) n = 16;
    size_t *a = aligned_alloc(64, n * sizeof(size_t));
    if (!a) return -1;
    size_t *perm = a;
    for (size_t i = 0; i < n; i++) perm[i] = i;
    uint64_t x = 88172645463325252ULL;
    for (size_t i = n - 1; i > 0; i--) {          /* Sattolo: one single cycle */
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        size_t j = x % i; size_t t = perm[i]; perm[i] = perm[j]; perm[j] = t;
    }
    size_t p = 0;
    for (size_t i = 0; i < n; i++) p = a[p];        /* warm-up */
    long hops = 1L << 18; double t0, dt; long done = 0;
    t0 = now();
    do { for (long i = 0; i < hops; i++) p = a[p]; done += hops; dt = now() - t0; } while (dt < budget && !g_stop);
    g_sink += p; free(a);
    return dt / (double)done * 1e9;
}

/* ------------------------------------------------------------------ environment */
static long mem_available_mb(void) {
    FILE *f = fopen("/proc/meminfo", "r"); char line[256]; long kb = 0;
    if (!f) return 1024;
    while (fgets(line, sizeof line, f)) if (sscanf(line, "MemAvailable: %ld kB", &kb) == 1) break;
    fclose(f); return kb ? kb / 1024 : 1024;
}
static void jprogress(const char *stage, int pct) { printf("{\"event\":\"progress\",\"stage\":\"%s\",\"pct\":%d}\n", stage, pct); fflush(stdout); }

/* ------------------------------------------------------------------ suite */
typedef struct { const char *name, *label, *unit; kernel_fn fn; size_t bytes; } Test;
static Test TESTS[] = {
    {"int_alu", "Integer ALU (4 chains)", "Mops/s", k_int, 0},
    {"fp64", "FP64 chains", "GFLOPS", k_fp, 0},
    {"fp_vector", "FP64 SIMD (4-wide FMA, registers)", "GFLOPS", k_vec, 0},
    {"matmul", "Matrix multiply 160x160 (plain C)", "GFLOPS", k_mat, 3 * MN * MN * sizeof(double)},
    {"sha256", "SHA-256 (software)", "MB/s", k_sha, 1024 * 64},
};
#define NT ((int)(sizeof TESTS / sizeof TESTS[0]))

static int wanted(const char *only, const char *name) { return !only || !*only || strstr(only, name); }

static int run_suite(int threads, double secs, long mem_mb, const char *only) {
    int first = 1; int stage = 0, total = NT + 4;
    char *obuf = NULL; size_t osz = 0; FILE *o = open_memstream(&obuf, &osz);
    if (!o) return 1;
    fprintf(o, "{\"event\":\"result\",\"kind\":\"suite\",\"version\":\"%s\",\"threads\":%d,\"seconds_per_test\":%.2f,\"tests\":[", SIBENCH_VERSION, threads, secs);
    for (int t = 0; t < NT && !g_stop; t++) {
        if (!wanted(only, TESTS[t].name)) continue;
        jprogress(TESTS[t].name, stage++ * 100 / total);
        double s1 = run_threads(1, TESTS[t].fn, TESTS[t].bytes, secs);
        double sn = threads > 1 ? run_threads(threads, TESTS[t].fn, TESTS[t].bytes, secs) : s1;
        fprintf(o, "%s{\"name\":\"%s\",\"label\":\"%s\",\"unit\":\"%s\",\"single\":%.3f,\"multi\":%.3f,\"scaling\":%.2f}",
               first ? "" : ",", TESTS[t].name, TESTS[t].label, TESTS[t].unit, s1, sn, s1 > 0 ? sn / s1 : 0);
        first = 0;
    }
    fprintf(o, "],\"memory\":");
    if (wanted(only, "memory") && !g_stop) {
        size_t total_b = (size_t)mem_mb * 1048576ULL;
        const char *names[3] = {"read", "write", "copy"}; double single[3], multi[3];
        for (int m = 0; m < 3; m++) {
            g_memmode = m;
            jprogress(names[m], stage++ * 100 / total);
            single[m] = run_threads(1, k_mem, total_b, secs);
            multi[m] = threads > 1 ? run_threads(threads, k_mem, total_b / (size_t)threads & ~63ULL, secs) : single[m];
        }
        fprintf(o, "{\"size_mb\":%ld,\"read_single_gbs\":%.2f,\"read_multi_gbs\":%.2f,\"write_single_gbs\":%.2f,\"write_multi_gbs\":%.2f,"
               "\"copy_single_gbs\":%.2f,\"copy_multi_gbs\":%.2f}", mem_mb, single[0], multi[0], single[1], multi[1], single[2], multi[2]);
    } else fprintf(o, "null");
    fprintf(o, ",\"latency\":[");
    if (wanted(only, "latency") && !g_stop) {
        jprogress("latency", stage++ * 100 / total);
        int f2 = 1;
        for (size_t kb = 16; kb <= 262144 && (long)(kb / 1024) <= mem_mb && !g_stop; kb *= 2) {
            double ns = chase_ns(kb * 1024, secs < 0.3 ? 0.08 : 0.2);
            fprintf(o, "%s{\"size_kb\":%zu,\"ns\":%.2f}", f2 ? "" : ",", kb, ns); f2 = 0;
        }
    }
    fprintf(o, "],\"stopped_early\":%s}\n", g_stop ? "true" : "false");
    fclose(o); fputs(obuf, stdout); fflush(stdout); free(obuf);
    return 0;
}

/* ------------------------------------------------------------------ stability */
static void *stab_worker(void *arg) {
    W *w = arg;
    uint8_t *shabuf = aligned_alloc(64, 4096), *mem = aligned_alloc(64, w->bytes);
    if (!shabuf || !mem) { pthread_barrier_wait(w->bar); return NULL; }
    for (int i = 0; i < 4096; i++) shabuf[i] = (uint8_t)(i * 31 + 7);
    pthread_barrier_wait(w->bar);
    uint64_t *m = (uint64_t *)mem; size_t n = w->bytes / 8;
    while (!*w->halt && !g_stop) {
        uint64_t r = int_chain(0xABCDEF, 60000);
        if (w->inject && w->id == 0 && w->units == 5) r ^= 1;
        if (r != w->g_int) w->e_int++;
        double f = fp_chain(30000); uint64_t fb; memcpy(&fb, &f, 8);
        if (fb != w->g_fp) w->e_fp++;
        uint32_t h[8]; sha_init(h); for (int i = 0; i < 64; i++) sha_block(h, shabuf + i * 64);
        if (((uint64_t)h[0] << 32 | h[1]) != w->g_sha) w->e_sha++;
        uint64_t seed = w->units * 0x9E3779B97F4A7C15ULL + (uint64_t)w->id;
        for (size_t i = 0; i < n; i++) m[i] = (i * 0xD6E8FEB86659FD93ULL) ^ seed;
        for (size_t i = 0; i < n; i++) if (m[i] != ((i * 0xD6E8FEB86659FD93ULL) ^ seed)) w->e_mem++;
        w->acc += 1; w->units++;
    }
    free(shabuf); free(mem);
    return NULL;
}
static int run_stability(int threads, double secs, long mem_mb) {
    W golden; memset(&golden, 0, sizeof golden);
    uint64_t gi = int_chain(0xABCDEF, 60000), gi2 = int_chain(0xABCDEF, 60000);
    double gf = fp_chain(30000), gf2 = fp_chain(30000); uint64_t gfb, gfb2; memcpy(&gfb, &gf, 8); memcpy(&gfb2, &gf2, 8);
    uint8_t sb[4096]; for (int i = 0; i < 4096; i++) sb[i] = (uint8_t)(i * 31 + 7);
    uint32_t h[8]; sha_init(h); for (int i = 0; i < 64; i++) sha_block(h, sb + i * 64);
    uint64_t gs = (uint64_t)h[0] << 32 | h[1];
    if (gi != gi2 || gfb != gfb2) { printf("{\"event\":\"result\",\"kind\":\"stability\",\"error\":\"reference computation is not deterministic\"}\n"); return 1; }
    size_t per = ((size_t)mem_mb * 1048576ULL / (size_t)threads) & ~63ULL;
    if (per < 65536) per = 65536;
    pthread_t th[256]; W ws[256]; pthread_barrier_t bar; volatile int halt = 0;
    if (threads > 256) threads = 256;
    pthread_barrier_init(&bar, NULL, (unsigned)threads + 1);
    int inject = getenv("SIBENCH_INJECT_FAULT") != NULL;    /* test hook: proves the detector can fail */
    for (int i = 0; i < threads; i++) {
        memset(&ws[i], 0, sizeof ws[i]);
        ws[i].id = i; ws[i].bar = &bar; ws[i].bytes = per; ws[i].halt = &halt;
        ws[i].g_int = gi; ws[i].g_fp = gfb; ws[i].g_sha = gs; ws[i].inject = inject;
        pthread_create(&th[i], NULL, stab_worker, &ws[i]);
    }
    pthread_barrier_wait(&bar);
    double t0 = now(), last = t0; double prev_units = 0; uint64_t prev_err = 0;
    int cap = (int)secs + 2; double *rate = calloc((size_t)cap, sizeof(double)); int nr = 0;
    while (!g_stop && now() - t0 < secs) {
        struct timespec ts = {0, 250000000}; nanosleep(&ts, NULL);
        double t = now();
        if (t - last >= 1.0) {
            double u = 0; uint64_t e = 0;
            for (int i = 0; i < threads; i++) { u += ws[i].acc; e += ws[i].e_int + ws[i].e_fp + ws[i].e_sha + ws[i].e_mem; }
            double r = (u - prev_units) / (t - last);
            if (nr < cap) rate[nr++] = r;
            printf("{\"event\":\"progress\",\"stage\":\"stability\",\"t\":%.0f,\"units_per_s\":%.2f,\"errors\":%llu,\"new_errors\":%llu}\n",
                   t - t0, r, (unsigned long long)e, (unsigned long long)(e - prev_err));
            fflush(stdout); prev_units = u; prev_err = e; last = t;
        }
    }
    halt = 1;
    for (int i = 0; i < threads; i++) pthread_join(th[i], NULL);
    double el = now() - t0; uint64_t ei=0, ef=0, es=0, em=0; double units = 0;
    for (int i = 0; i < threads; i++) { ei += ws[i].e_int; ef += ws[i].e_fp; es += ws[i].e_sha; em += ws[i].e_mem; units += ws[i].acc; }
    /* compare the start and the end of the run, skipping the first second (thread start-up / page faults) */
    int skip = nr >= 4 ? 1 : 0, usable = nr - skip, k = usable >= 10 ? usable / 10 : 1; double a = 0, b = 0;
    if (usable > 0) {
        for (int i = 0; i < k; i++) { a += rate[skip + i]; b += rate[nr - 1 - i]; }
        a /= k; b /= k;
    }
    printf("{\"event\":\"result\",\"kind\":\"stability\",\"version\":\"%s\",\"threads\":%d,\"seconds\":%.1f,\"mem_mb_per_thread\":%.1f,"
           "\"units\":%.0f,\"errors_total\":%llu,\"errors\":{\"integer\":%llu,\"float\":%llu,\"sha\":%llu,\"memory\":%llu},"
           "\"rate_first\":%.2f,\"rate_last\":%.2f,\"stopped_early\":%s}\n",
           SIBENCH_VERSION, threads, el, (double)per / 1048576.0, units, (unsigned long long)(ei + ef + es + em),
           (unsigned long long)ei, (unsigned long long)ef, (unsigned long long)es, (unsigned long long)em, a, b, g_stop ? "true" : "false");
    fflush(stdout); free(rate);
    return (ei + ef + es + em) ? 2 : 0;
}

/* ------------------------------------------------------------------ main */
static int selftest(void) {
    int ok_sha = sha_selftest();
    double *a = malloc(3 * 32 * 32 * sizeof(double)), *b = a + 1024, *c = b + 1024, maxerr = 0;
    for (int i = 0; i < 1024; i++) { a[i] = (i % 7) + 1; b[i] = (i % 5) - 2; }
    matmul(a, b, c, 32);
    for (int i = 0; i < 32; i++) for (int j = 0; j < 32; j++) {
        double s = 0; for (int k = 0; k < 32; k++) s += a[i*32+k] * b[k*32+j];
        double e = fabs(s - c[i*32+j]); if (e > maxerr) maxerr = e;
    }
    free(a);
    int ok_mat = maxerr < 1e-9, ok_int = int_chain(1, 1000) == int_chain(1, 1000);
    printf("{\"event\":\"result\",\"kind\":\"selftest\",\"sha256\":%s,\"matmul\":%s,\"deterministic\":%s}\n",
           ok_sha ? "true" : "false", ok_mat ? "true" : "false", ok_int ? "true" : "false");
    return ok_sha && ok_mat && ok_int ? 0 : 1;
}

int main(int argc, char **argv) {
    int threads = (int)sysconf(_SC_NPROCESSORS_ONLN); double secs = 1.0, stab = 0; long mem_mb = 0; const char *only = NULL; int self = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--threads") && i + 1 < argc) threads = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) secs = atof(argv[++i]);
        else if (!strcmp(argv[i], "--mem-mb") && i + 1 < argc) mem_mb = atol(argv[++i]);
        else if (!strcmp(argv[i], "--only") && i + 1 < argc) only = argv[++i];
        else if (!strcmp(argv[i], "--stability") && i + 1 < argc) stab = atof(argv[++i]);
        else if (!strcmp(argv[i], "--selftest")) self = 1;
        else if (!strcmp(argv[i], "--version")) { printf("sibench %s\n", SIBENCH_VERSION); return 0; }
        else { fprintf(stderr, "usage: sibench [--selftest] [--stability SEC] [--seconds S] [--threads N] [--mem-mb M] [--only a,b]\n"); return 64; }
    }
    if (threads < 1) threads = 1;
    if (secs < 0.05) secs = 0.05;
    long avail = mem_available_mb();
    if (mem_mb <= 0) mem_mb = avail / 4 > 512 ? 512 : (avail / 4 < 16 ? 16 : avail / 4);
    if (mem_mb > avail / 2) mem_mb = avail / 2 < 16 ? 16 : avail / 2;       /* never starve the system */
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    if (self) return selftest();
    if (!sha_selftest()) { printf("{\"event\":\"result\",\"error\":\"SHA-256 self-test failed; refusing to report numbers\"}\n"); return 3; }
    if (stab > 0) return run_stability(threads, stab, mem_mb < 64 ? 64 : mem_mb > 1024 ? 1024 : mem_mb);
    return run_suite(threads, secs, mem_mb, only);
}
