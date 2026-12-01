#!/usr/bin/env python3
"""Multi-optimization-level (-O0, -O2, -O3, -O2+strip) Ghidra 12.2 recovery,
zero-stub independent build, and behavioral equivalence differential benchmark.

Strictly operates ONLY on freshly-compiled controlled self-contained C fixtures
created by this script inside an isolated temporary directory. Never executes
unauthorized third-party binaries and never makes remote network calls.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
try:
    import self_check_gate  # type: ignore
except Exception:
    self_check_gate = None


@dataclass(frozen=True)
class FixtureSpec:
    name: str
    category: str
    source_c: str
    test_cases: list[list[str]]


FIXTURES: list[FixtureSpec] = [
    FixtureSpec(
        name="crc32_checksum",
        category="checksum_bitwise",
        source_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static uint32_t compute_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static uint32_t compute_adler32(const uint8_t *data, size_t len) {
    uint32_t a = 1u;
    uint32_t b = 0u;
    for (size_t i = 0; i < len; i++) {
        a = (a + data[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

int main(int argc, char **argv) {
    const char *input = (argc > 1) ? argv[1] : "";
    size_t len = strlen(input);
    uint32_t c = compute_crc32((const uint8_t *)input, len);
    uint32_t a = compute_adler32((const uint8_t *)input, len);
    printf("crc32=%08x adler32=%08x len=%zu\n", c, a, len);
    return 0;
}
""",
        test_cases=[
            [""],
            ["a"],
            ["123456789"],
            ["The quick brown fox jumps over the lazy dog"],
            ["unbin-reverse-engineering-2026"],
            ["0000000000000000"],
        ],
    ),
    FixtureSpec(
        name="feistel_cipher",
        category="crypto_feistel",
        source_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

static uint32_t round_fn(uint32_t r, uint32_t k) {
    uint32_t x = r ^ k;
    x = ((x << 7) | (x >> 25)) * 0x9E3779B1u;
    return x ^ (x >> 13);
}

static uint64_t feistel_encrypt(uint64_t block, uint32_t key) {
    uint32_t l = (uint32_t)(block >> 32);
    uint32_t r = (uint32_t)(block & 0xFFFFFFFFu);
    for (int i = 0; i < 6; i++) {
        uint32_t rk = key ^ (uint32_t)(i * 0x45D9F3Bu + 0x1234567u);
        uint32_t next_r = l ^ round_fn(r, rk);
        l = r;
        r = next_r;
    }
    return ((uint64_t)l << 32) | (uint64_t)r;
}

static uint64_t feistel_decrypt(uint64_t block, uint32_t key) {
    uint32_t l = (uint32_t)(block >> 32);
    uint32_t r = (uint32_t)(block & 0xFFFFFFFFu);
    for (int i = 5; i >= 0; i--) {
        uint32_t rk = key ^ (uint32_t)(i * 0x45D9F3Bu + 0x1234567u);
        uint32_t prev_l = r ^ round_fn(l, rk);
        r = l;
        l = prev_l;
    }
    return ((uint64_t)l << 32) | (uint64_t)r;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("usage\n");
        return 2;
    }
    uint64_t plain = strtoull(argv[1], NULL, 16);
    uint32_t key = (uint32_t)strtoul(argv[2], NULL, 16);
    uint64_t enc = feistel_encrypt(plain, key);
    uint64_t dec = feistel_decrypt(enc, key);
    printf("enc=%016llx dec=%016llx ok=%d\n",
           (unsigned long long)enc,
           (unsigned long long)dec,
           dec == plain ? 1 : 0);
    return 0;
}
""",
        test_cases=[
            ["0", "0"],
            ["0123456789abcdef", "deadbeef"],
            ["ffffffffffffffff", "12345678"],
            ["a5a5a5a55a5a5a5a", "cafebabe"],
            ["0000000100000002", "80000001"],
            ["only_one_arg"],
        ],
    ),
    FixtureSpec(
        name="rle_codec",
        category="string_codec",
        source_c=r"""
#include <stdio.h>
#include <string.h>

static int rle_encode(const char *src, char *dst, int dst_cap) {
    int n = (int)strlen(src);
    int out = 0;
    int i = 0;
    while (i < n) {
        char ch = src[i];
        int run = 1;
        while (i + run < n && src[i + run] == ch && run < 9) {
            run++;
        }
        if (out + 2 >= dst_cap) {
            return -1;
        }
        dst[out++] = (char)('0' + run);
        dst[out++] = ch;
        i += run;
    }
    dst[out] = '\0';
    return out;
}

static int rle_decode(const char *src, char *dst, int dst_cap) {
    int n = (int)strlen(src);
    int out = 0;
    for (int i = 0; i + 1 < n; i += 2) {
        int run = src[i] - '0';
        char ch = src[i + 1];
        if (run < 1 || run > 9 || out + run >= dst_cap) {
            return -1;
        }
        for (int k = 0; k < run; k++) {
            dst[out++] = ch;
        }
    }
    dst[out] = '\0';
    return out;
}

int main(int argc, char **argv) {
    const char *input = (argc > 1) ? argv[1] : "";
    char enc[512];
    char dec[512];
    int elen = rle_encode(input, enc, (int)sizeof(enc));
    if (elen < 0) {
        printf("encode_err\n");
        return 1;
    }
    int dlen = rle_decode(enc, dec, (int)sizeof(dec));
    int match = (dlen >= 0 && strcmp(input, dec) == 0) ? 1 : 0;
    printf("enc=%s match=%d elen=%d\n", enc, match, elen);
    return 0;
}
""",
        test_cases=[
            [""],
            ["a"],
            ["aaabbbccccdd"],
            ["aaaaaaaaaaaa"],
            ["abcdef"],
            ["xxxyyyzzz111222"],
        ],
    ),
    FixtureSpec(
        name="expr_eval",
        category="parser_recursive",
        source_c=r"""
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    const char *p;
    int err;
} Parser;

static void skip_ws(Parser *ps) {
    while (*ps->p == ' ' || *ps->p == '\t') {
        ps->p++;
    }
}

static long parse_expr(Parser *ps);

static long parse_factor(Parser *ps) {
    skip_ws(ps);
    if (*ps->p == '-') {
        ps->p++;
        return -parse_factor(ps);
    }
    if (*ps->p == '(') {
        ps->p++;
        long v = parse_expr(ps);
        skip_ws(ps);
        if (*ps->p == ')') {
            ps->p++;
        } else {
            ps->err = 1;
        }
        return v;
    }
    if (*ps->p >= '0' && *ps->p <= '9') {
        long val = 0;
        while (*ps->p >= '0' && *ps->p <= '9') {
            val = val * 10 + (*ps->p - '0');
            ps->p++;
        }
        return val;
    }
    ps->err = 1;
    return 0;
}

static long parse_term(Parser *ps) {
    long left = parse_factor(ps);
    while (!ps->err) {
        skip_ws(ps);
        char op = *ps->p;
        if (op != '*' && op != '/') {
            break;
        }
        ps->p++;
        long right = parse_factor(ps);
        if (op == '*') {
            left *= right;
        } else {
            if (right == 0) {
                ps->err = 2;
                return 0;
            }
            left /= right;
        }
    }
    return left;
}

static long parse_expr(Parser *ps) {
    long left = parse_term(ps);
    while (!ps->err) {
        skip_ws(ps);
        char op = *ps->p;
        if (op != '+' && op != '-') {
            break;
        }
        ps->p++;
        long right = parse_term(ps);
        if (op == '+') {
            left += right;
        } else {
            left -= right;
        }
    }
    return left;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("err=1\n");
        return 1;
    }
    Parser ps;
    ps.p = argv[1];
    ps.err = 0;
    long res = parse_expr(&ps);
    skip_ws(&ps);
    if (*ps.p != '\0' && ps.err == 0) {
        ps.err = 1;
    }
    if (ps.err != 0) {
        printf("err=%d\n", ps.err);
        return ps.err;
    }
    printf("val=%ld\n", res);
    return 0;
}
""",
        test_cases=[
            ["1+2*3"],
            ["(1+2)*3"],
            ["100 - 25 * 3 + 12 / 4"],
            ["-5 * (4 - 9)"],
            ["10 / 0"],
            ["(7 + 3"],
        ],
    ),
    FixtureSpec(
        name="sort_bsearch",
        category="array_algorithm",
        source_c=r"""
#include <stdio.h>
#include <stdlib.h>

static void shell_sort(int *a, int n) {
    for (int gap = n / 2; gap > 0; gap /= 2) {
        for (int i = gap; i < n; i++) {
            int tmp = a[i];
            int j = i;
            while (j >= gap && a[j - gap] > tmp) {
                a[j] = a[j - gap];
                j -= gap;
            }
            a[j] = tmp;
        }
    }
}

static int bsearch_idx(const int *a, int n, int target) {
    int lo = 0;
    int hi = n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (a[mid] == target) {
            return mid;
        }
        if (a[mid] < target) {
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return -1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        printf("empty\n");
        return 1;
    }
    int target = atoi(argv[1]);
    int n = argc - 2;
    if (n > 64) {
        n = 64;
    }
    int arr[64];
    for (int i = 0; i < n; i++) {
        arr[i] = atoi(argv[i + 2]);
    }
    shell_sort(arr, n);
    int idx = bsearch_idx(arr, n, target);
    printf("idx=%d sorted=", idx);
    for (int i = 0; i < n; i++) {
        printf("%s%d", i == 0 ? "" : ",", arr[i]);
    }
    printf("\n");
    return 0;
}
""",
        test_cases=[
            ["5", "9", "1", "5", "3", "7"],
            ["42", "10", "20", "30"],
            ["-3", "0", "-10", "-3", "4", "2"],
            ["1", "1"],
            ["8", "8", "8", "2", "1", "9", "4", "6"],
            ["0"],
        ],
    ),
    FixtureSpec(
        name="dp_knapsack",
        category="dynamic_programming",
        source_c=r"""
#include <stdio.h>
#include <stdlib.h>

static int solve_knapsack(int cap, const int *w, const int *v, int n) {
    int dp[256];
    if (cap < 0) {
        return 0;
    }
    if (cap >= 256) {
        cap = 255;
    }
    for (int c = 0; c <= cap; c++) {
        dp[c] = 0;
    }
    for (int i = 0; i < n; i++) {
        int wi = w[i];
        int vi = v[i];
        if (wi <= 0) {
            continue;
        }
        for (int c = cap; c >= wi; c--) {
            int cand = dp[c - wi] + vi;
            if (cand > dp[c]) {
                dp[c] = cand;
            }
        }
    }
    return dp[cap];
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("cap_err\n");
        return 1;
    }
    int cap = atoi(argv[1]);
    int pairs = (argc - 2) / 2;
    if (pairs > 32) {
        pairs = 32;
    }
    int w[32];
    int v[32];
    for (int i = 0; i < pairs; i++) {
        w[i] = atoi(argv[2 + i * 2]);
        v[i] = atoi(argv[3 + i * 2]);
    }
    int best = solve_knapsack(cap, w, v, pairs);
    printf("cap=%d items=%d best=%d\n", cap, pairs, best);
    return 0;
}
""",
        test_cases=[
            ["10", "2", "6", "2", "10", "3", "12", "5", "18"],
            ["0", "1", "5", "2", "10"],
            ["7", "3", "4", "4", "5", "5", "6"],
            ["15", "6", "30", "3", "14", "4", "16", "2", "9"],
            ["5"],
            ["20", "10", "60", "20", "100", "30", "120"],
        ],
    ),
    FixtureSpec(
        name="fsm_lexer",
        category="state_machine_lexer",
        source_c=r"""
#include <stdio.h>
#include <stdint.h>

enum LexState { ST_START = 0, ST_IDENT = 1, ST_NUM = 2, ST_STR = 3 };

static int is_alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int is_digit(char c) {
    return (c >= '0' && c <= '9');
}

int main(int argc, char **argv) {
    const char *s = (argc > 1) ? argv[1] : "";
    int state = ST_START;
    int idents = 0, nums = 0, strs = 0, ops = 0, errs = 0;
    for (int i = 0; ; i++) {
        char c = s[i];
        if (state == ST_START) {
            if (c == '\0') break;
            if (c == ' ' || c == '\t' || c == '\n') continue;
            if (is_alpha(c)) { state = ST_IDENT; idents++; }
            else if (is_digit(c)) { state = ST_NUM; nums++; }
            else if (c == '"') { state = ST_STR; strs++; }
            else if (c == '+' || c == '-' || c == '*' || c == '/' || c == '=' || c == ';') { ops++; }
            else { errs++; }
        } else if (state == ST_IDENT) {
            if (is_alpha(c) || is_digit(c)) continue;
            state = ST_START;
            if (c == '\0') break;
            i--;
        } else if (state == ST_NUM) {
            if (is_digit(c)) continue;
            state = ST_START;
            if (c == '\0') break;
            i--;
        } else if (state == ST_STR) {
            if (c == '\0') { errs++; break; }
            if (c == '"') { state = ST_START; }
        }
    }
    printf("id=%d num=%d str=%d op=%d err=%d\n", idents, nums, strs, ops, errs);
    return errs > 0 ? 1 : 0;
}
""",
        test_cases=[
            ["x = 42 + y_1 * 7;"],
            ["\"hello world\" + 123"],
            ["foo_bar_99"],
            [""],
            ["\"unterminated"],
            ["a = 1; b = 2; c = a + b - @"],
        ],
    ),
    FixtureSpec(
        name="dijkstra_graph",
        category="graph_shortest_path",
        source_c=r"""
#include <stdio.h>
#include <stdlib.h>

#define MAX_N 16
#define INF 1000000000

static int run_dijkstra(int n, int adj[MAX_N][MAX_N], int src, int dst) {
    int dist[MAX_N];
    int used[MAX_N];
    for (int i = 0; i < n; i++) {
        dist[i] = INF;
        used[i] = 0;
    }
    dist[src] = 0;
    for (int iter = 0; iter < n; iter++) {
        int u = -1;
        for (int i = 0; i < n; i++) {
            if (!used[i] && (u == -1 || dist[i] < dist[u])) {
                u = i;
            }
        }
        if (u == -1 || dist[u] == INF) break;
        used[u] = 1;
        for (int v = 0; v < n; v++) {
            if (adj[u][v] < INF && dist[u] + adj[u][v] < dist[v]) {
                dist[v] = dist[u] + adj[u][v];
            }
        }
    }
    return dist[dst] == INF ? -1 : dist[dst];
}

int main(int argc, char **argv) {
    if (argc < 4) {
        puts("err=args");
        return 1;
    }
    int n = atoi(argv[1]);
    int src = atoi(argv[2]);
    int dst = atoi(argv[3]);
    if (n <= 0 || n > MAX_N || src < 0 || src >= n || dst < 0 || dst >= n) {
        puts("err=range");
        return 1;
    }
    int adj[MAX_N][MAX_N];
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            adj[i][j] = (i == j) ? 0 : INF;
        }
    }
    int triples = (argc - 4) / 3;
    for (int i = 0; i < triples; i++) {
        int u = atoi(argv[4 + i * 3]);
        int v = atoi(argv[5 + i * 3]);
        int w = atoi(argv[6 + i * 3]);
        if (u >= 0 && u < n && v >= 0 && v < n && w >= 0 && w < adj[u][v]) {
            adj[u][v] = w;
        }
    }
    int ans = run_dijkstra(n, adj, src, dst);
    printf("n=%d src=%d dst=%d dist=%d\n", n, src, dst, ans);
    return 0;
}
""",
        test_cases=[
            ["4", "0", "3", "0", "1", "4", "0", "2", "1", "2", "1", "2", "1", "3", "1"],
            ["5", "0", "4", "0", "1", "10", "0", "2", "3", "2", "1", "4", "1", "3", "2", "2", "3", "8", "3", "4", "7"],
            ["3", "0", "2", "0", "1", "5"],
            ["3", "1", "1"],
            ["4", "0", "3", "0", "1", "2", "1", "2", "3", "2", "3", "4", "0", "3", "100"],
            ["20", "0", "1"],
        ],
    ),
    FixtureSpec(
        name="hash_mix64",
        category="hashing_fnv_murmur",
        source_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static uint64_t fmix64(uint64_t k) {
    k ^= k >> 33;
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    k *= 0xc4ceb9fe1a85ec53ULL;
    k ^= k >> 33;
    return k;
}

static uint32_t djb2_32(const uint8_t *data, size_t len) {
    uint32_t h = 5381u;
    for (size_t i = 0; i < len; i++) {
        h = ((h << 5) + h) ^ (uint32_t)data[i];
    }
    return h;
}

int main(int argc, char **argv) {
    const char *s = (argc > 1) ? argv[1] : "";
    size_t n = strlen(s);
    uint64_t f = fnv1a_64((const uint8_t *)s, n);
    uint64_t m = fmix64(f ^ (uint64_t)n);
    uint32_t d = djb2_32((const uint8_t *)s, n);
    printf("fnv=%016llx mix=%016llx djb=%08x\n",
           (unsigned long long)f, (unsigned long long)m, d);
    return 0;
}
""",
        test_cases=[
            [""],
            ["a"],
            ["hello"],
            ["The quick brown fox jumps over the lazy dog"],
            ["unbin-hash-benchmark-2026"],
            ["0123456789abcdef"],
        ],
    ),
    FixtureSpec(
        name="base64_codec",
        category="encoding_base64",
        source_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static const char B64_TAB[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static size_t b64_encode(const uint8_t *in, size_t len, char *out) {
    size_t i = 0, o = 0;
    while (i < len) {
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0;
        uint32_t c = (i < len) ? in[i++] : 0;
        uint32_t triple = (a << 16) | (b << 8) | c;
        out[o++] = B64_TAB[(triple >> 18) & 63u];
        out[o++] = B64_TAB[(triple >> 12) & 63u];
        out[o++] = B64_TAB[(triple >> 6) & 63u];
        out[o++] = B64_TAB[triple & 63u];
    }
    size_t mod = len % 3;
    if (mod == 1) { out[o - 1] = '='; out[o - 2] = '='; }
    else if (mod == 2) { out[o - 1] = '='; }
    out[o] = '\0';
    return o;
}

static int b64_decode(const char *in, size_t len, uint8_t *out, size_t *out_len) {
    if (len % 4 != 0) return -1;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 4) {
        int v0 = b64_val(in[i]);
        int v1 = b64_val(in[i + 1]);
        int v2 = (in[i + 2] == '=') ? 0 : b64_val(in[i + 2]);
        int v3 = (in[i + 3] == '=') ? 0 : b64_val(in[i + 3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return -1;
        uint32_t t = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6) | (uint32_t)v3;
        out[o++] = (uint8_t)((t >> 16) & 0xFFu);
        if (in[i + 2] != '=') out[o++] = (uint8_t)((t >> 8) & 0xFFu);
        if (in[i + 3] != '=') out[o++] = (uint8_t)(t & 0xFFu);
    }
    out[o] = '\0';
    *out_len = o;
    return 0;
}

int main(int argc, char **argv) {
    const char *s = (argc > 1) ? argv[1] : "";
    size_t n = strlen(s);
    if (n > 128) n = 128;
    char enc[256];
    uint8_t dec[256];
    size_t elen = b64_encode((const uint8_t *)s, n, enc);
    size_t dlen = 0;
    int rc = b64_decode(enc, elen, dec, &dlen);
    int match = (rc == 0 && dlen == n && memcmp(s, dec, n) == 0);
    printf("enc=%s dlen=%zu match=%d\n", enc, dlen, match);
    return match ? 0 : 1;
}
""",
        test_cases=[
            [""],
            ["f"],
            ["fo"],
            ["foo"],
            ["foobar"],
            ["Unbin-Base64-Test!"],
        ],
    ),
]


OPT_CONFIGS: list[tuple[str, list[str], bool]] = [
    ("O0", ["-O0"], False),
    ("O2", ["-O2"], False),
    ("O3", ["-O3"], False),
    ("O2_strip", ["-O2"], True),
]


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)
    return [round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)]


def count_external_stubs(recovered_dir: Path) -> int:
    globals_c = recovered_dir / "src" / "globals.c"
    if not globals_c.exists():
        return 0
    text = globals_c.read_text(encoding="utf-8", errors="replace")
    return text.count("UNBIN_EXTERNAL_STUB")


def find_built_executable(recovered_dir: Path, project_name: str) -> Path | None:
    candidates = [
        recovered_dir / "build" / project_name,
        recovered_dir / project_name,
        recovered_dir / "build" / "recovered",
    ]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    build_dir = recovered_dir / "build"
    if build_dir.is_dir():
        for p in sorted(build_dir.iterdir()):
            if p.is_file() and os.access(p, os.X_OK) and not p.name.endswith(".o"):
                return p
    return None


def run_binary_vector(binary: Path, args: list[str], timeout_sec: float = 5.0) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            [str(binary), *args],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return {
            "ok": True,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "returncode": -9,
            "stdout": "",
            "stderr": "timeout",
            "timed_out": True,
        }
    except Exception as exc:
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
        }


def run_benchmark(cli_bin: Path, max_repairs: int) -> dict[str, Any]:
    source_fp = self_check_gate.source_fingerprint() if self_check_gate else "unknown"
    results: list[dict[str, Any]] = []
    started_at = datetime.now(timezone.utc).isoformat()

    with tempfile.TemporaryDirectory(prefix="unbin-multiopt-bench-") as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        for fixture in FIXTURES:
            src_path = tmp_root / f"{fixture.name}.c"
            src_path.write_text(fixture.source_c.lstrip(), encoding="utf-8")

            for opt_label, cflags, do_strip in OPT_CONFIGS:
                target_id = f"{fixture.name}_{opt_label}"
                bin_path = tmp_root / target_id
                compile_cmd = ["clang", "-arch", "arm64", *cflags, str(src_path), "-o", str(bin_path)]
                cproc = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
                if cproc.returncode != 0:
                    raise RuntimeError(f"Failed to compile fixture {target_id}: {cproc.stderr}")
                if do_strip:
                    sproc = subprocess.run(["strip", "-x", str(bin_path)], capture_output=True, text=True, check=False)
                    if sproc.returncode != 0:
                        raise RuntimeError(f"Failed to strip fixture {target_id}: {sproc.stderr}")

                # Ground truth from freshly-compiled controlled fixture
                orig_outputs = [run_binary_vector(bin_path, tc) for tc in fixture.test_cases]

                out_dir = tmp_root / f"out_{target_id}"
                t0 = time.monotonic()
                rec_proc = subprocess.run(
                    [
                        str(cli_bin),
                        "cli",
                        "recover-build",
                        "--binary",
                        str(bin_path),
                        "--output-dir",
                        str(out_dir),
                        "--max-repairs",
                        str(max_repairs),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=180,
                    check=False,
                )
                elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)

                report: dict[str, Any] = {}
                try:
                    report = json.loads(rec_proc.stdout)
                except Exception:
                    report = {"error": f"invalid_json_stdout: {rec_proc.stdout[:200]}"}

                recovered_dir = out_dir / "RecoveredProject"
                stub_count = count_external_stubs(recovered_dir)
                ghidra_ok = bool(report.get("ghidraOK", False))
                build_ok = bool(report.get("buildOK", False))
                zero_stub_build_ok = build_ok and stub_count == 0

                vector_total = len(fixture.test_cases)
                vector_passed = 0
                first_counterexample: dict[str, Any] | None = None
                failure_mode: str | None = None

                if not ghidra_ok:
                    failure_mode = "ghidra_failed"
                elif not build_ok:
                    failure_mode = "build_failed"
                else:
                    rec_bin = find_built_executable(recovered_dir, target_id)
                    if rec_bin is None:
                        failure_mode = "recovered_binary_missing"
                    else:
                        for idx, (tc, orig) in enumerate(zip(fixture.test_cases, orig_outputs)):
                            rec = run_binary_vector(rec_bin, tc)
                            if (
                                rec["ok"]
                                and rec["returncode"] == orig["returncode"]
                                and rec["stdout"] == orig["stdout"]
                            ):
                                vector_passed += 1
                            elif first_counterexample is None:
                                if rec["timed_out"]:
                                    failure_mode = "runtime_timeout"
                                elif rec["returncode"] < 0:
                                    failure_mode = f"runtime_crash_sig_{-rec['returncode']}"
                                elif rec["returncode"] != orig["returncode"]:
                                    failure_mode = "exit_code_mismatch"
                                else:
                                    failure_mode = "stdout_mismatch"
                                first_counterexample = {
                                    "case_index": idx,
                                    "args": tc,
                                    "expected_rc": orig["returncode"],
                                    "actual_rc": rec["returncode"],
                                    "expected_stdout": orig["stdout"],
                                    "actual_stdout": rec["stdout"],
                                }

                behavioral_all_pass = build_ok and (vector_passed == vector_total)
                if behavioral_all_pass and stub_count > 0:
                    failure_mode = "passed_with_external_stubs"

                entry = {
                    "target_id": target_id,
                    "fixture": fixture.name,
                    "category": fixture.category,
                    "opt_config": opt_label,
                    "stripped": do_strip,
                    "ghidra_ok": ghidra_ok,
                    "build_ok": build_ok,
                    "external_stub_count": stub_count,
                    "zero_stub_build_ok": zero_stub_build_ok,
                    "repair_iterations": int(report.get("repairIterations", 0)),
                    "user_function_coverage": float(report.get("userFunctionCoverage", 0.0)),
                    "vector_passed": vector_passed,
                    "vector_total": vector_total,
                    "behavioral_all_pass": behavioral_all_pass,
                    "zero_stub_behavioral_pass": zero_stub_build_ok and behavioral_all_pass,
                    "failure_mode": failure_mode,
                    "first_counterexample": first_counterexample,
                    "build_errors_summary": report.get("buildErrorsSummary"),
                    "elapsed_ms": elapsed_ms,
                }
                results.append(entry)
                status_tag = "PASS" if entry["zero_stub_behavioral_pass"] else (
                    "PASS_STUB" if behavioral_all_pass else f"FAIL({failure_mode})"
                )
                print(
                    f"[{len(results):02d}/{len(FIXTURES)*len(OPT_CONFIGS):02d}] {target_id:24s} "
                    f"build={'OK' if build_ok else 'NO'} stubs={stub_count} "
                    f"tests={vector_passed}/{vector_total} {status_tag} ({elapsed_ms:.0f}ms)",
                    flush=True,
                )

    total_targets = len(results)
    ghidra_passed = sum(1 for r in results if r["ghidra_ok"])
    build_passed = sum(1 for r in results if r["build_ok"])
    zero_stub_build_passed = sum(1 for r in results if r["zero_stub_build_ok"])
    beh_target_passed = sum(1 for r in results if r["behavioral_all_pass"])
    zero_stub_beh_passed = sum(1 for r in results if r["zero_stub_behavioral_pass"])
    total_vectors = sum(r["vector_total"] for r in results)
    passed_vectors = sum(r["vector_passed"] for r in results)

    by_opt: dict[str, Any] = {}
    for opt_label, _, _ in OPT_CONFIGS:
        sub = [r for r in results if r["opt_config"] == opt_label]
        n = len(sub)
        b_ok = sum(1 for r in sub if r["build_ok"])
        zs_ok = sum(1 for r in sub if r["zero_stub_build_ok"])
        beh_ok = sum(1 for r in sub if r["behavioral_all_pass"])
        v_tot = sum(r["vector_total"] for r in sub)
        v_ok = sum(r["vector_passed"] for r in sub)
        by_opt[opt_label] = {
            "targets": n,
            "build_ok": b_ok,
            "zero_stub_build_ok": zs_ok,
            "behavioral_all_pass": beh_ok,
            "behavioral_all_pass_rate": round(beh_ok / n, 4) if n else 0.0,
            "behavioral_all_pass_ci95": wilson_ci(beh_ok, n),
            "vector_passed": v_ok,
            "vector_total": v_tot,
            "vector_pass_rate": round(v_ok / v_tot, 4) if v_tot else 0.0,
            "vector_pass_ci95": wilson_ci(v_ok, v_tot),
        }

    failure_modes: dict[str, int] = {}
    for r in results:
        if r["failure_mode"]:
            failure_modes[r["failure_mode"]] = failure_modes.get(r["failure_mode"], 0) + 1

    return {
        "schema_version": "unbin.multi-opt-behavioral-benchmark.v1",
        "started_at": started_at,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "source_fingerprint": source_fp,
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "scope_disclosure": (
            "Controlled self-contained C fixtures freshly compiled by this script on macOS arm64 "
            "across -O0, -O2, -O3, and -O2+strip. Zero unauthorized third-party binaries executed; "
            "zero remote model calls made."
        ),
        "summary": {
            "total_targets": total_targets,
            "ghidra_ok": ghidra_passed,
            "build_ok": build_passed,
            "build_rate": round(build_passed / total_targets, 4),
            "build_ci95": wilson_ci(build_passed, total_targets),
            "zero_stub_build_ok": zero_stub_build_passed,
            "zero_stub_build_rate": round(zero_stub_build_passed / total_targets, 4),
            "zero_stub_build_ci95": wilson_ci(zero_stub_build_passed, total_targets),
            "behavioral_target_all_pass": beh_target_passed,
            "behavioral_target_all_pass_rate": round(beh_target_passed / total_targets, 4),
            "behavioral_target_all_pass_ci95": wilson_ci(beh_target_passed, total_targets),
            "zero_stub_behavioral_target_pass": zero_stub_beh_passed,
            "zero_stub_behavioral_target_pass_rate": round(zero_stub_beh_passed / total_targets, 4),
            "zero_stub_behavioral_target_pass_ci95": wilson_ci(zero_stub_beh_passed, total_targets),
            "vector_passed": passed_vectors,
            "vector_total": total_vectors,
            "vector_pass_rate": round(passed_vectors / total_vectors, 4),
            "vector_pass_ci95": wilson_ci(passed_vectors, total_vectors),
            "median_elapsed_ms": round(statistics.median(r["elapsed_ms"] for r in results), 2),
            "failure_modes": failure_modes,
        },
        "by_opt_config": by_opt,
        "results": results,
    }


def render_markdown(data: dict[str, Any]) -> str:
    s = data["summary"]
    lines = [
        "# Multi-Optimization-Level Ghidra 12.2 Recovery, Zero-Stub Build & Behavioral Equivalence Benchmark (2026-11-28)",
        "",
        f"- **Source Fingerprint**: `{data['source_fingerprint']}`",
        f"- **Completed At**: `{data['completed_at']}`",
        f"- **Host**: `{data['host']['platform']}` (`{data['host']['machine']}`)",
        f"- **Scope**: {data['scope_disclosure']}",
        "",
        "## Overall Summary",
        "",
        "| Metric | Passed / Total | Rate | Wilson 95% CI |",
        "|---|---:|---:|---|",
        f"| Ghidra 12.2 Decompilation | {s['ghidra_ok']} / {s['total_targets']} | {s['ghidra_ok']/s['total_targets']*100:.1f}% | — |",
        f"| Independent Build (`make`) | {s['build_ok']} / {s['total_targets']} | {s['build_rate']*100:.1f}% | `[{s['build_ci95'][0]*100:.1f}%, {s['build_ci95'][1]*100:.1f}%]` |",
        f"| Zero-Stub Independent Build (`UNBIN_EXTERNAL_STUB=0`) | {s['zero_stub_build_ok']} / {s['total_targets']} | {s['zero_stub_build_rate']*100:.1f}% | `[{s['zero_stub_build_ci95'][0]*100:.1f}%, {s['zero_stub_build_ci95'][1]*100:.1f}%]` |",
        f"| Target Behavioral Equivalence (All Vectors Match) | {s['behavioral_target_all_pass']} / {s['total_targets']} | {s['behavioral_target_all_pass_rate']*100:.1f}% | `[{s['behavioral_target_all_pass_ci95'][0]*100:.1f}%, {s['behavioral_target_all_pass_ci95'][1]*100:.1f}%]` |",
        f"| Zero-Stub + Behavioral Equivalence | {s['zero_stub_behavioral_target_pass']} / {s['total_targets']} | {s['zero_stub_behavioral_target_pass_rate']*100:.1f}% | `[{s['zero_stub_behavioral_target_pass_ci95'][0]*100:.1f}%, {s['zero_stub_behavioral_target_pass_ci95'][1]*100:.1f}%]` |",
        f"| Test Vector Pass Rate (Byte-for-Byte stdout + rc) | {s['vector_passed']} / {s['vector_total']} | {s['vector_pass_rate']*100:.1f}% | `[{s['vector_pass_ci95'][0]*100:.1f}%, {s['vector_pass_ci95'][1]*100:.1f}%]` |",
        "",
        "## Breakdown by Optimization / Strip Level",
        "",
        "| Config | Build OK | Zero-Stub | All-Vectors Pass | Vector Pass Rate | Vector Wilson 95% CI |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for opt, row in data["by_opt_config"].items():
        lines.append(
            f"| `{opt}` | {row['build_ok']}/{row['targets']} | {row['zero_stub_build_ok']}/{row['targets']} | "
            f"{row['behavioral_all_pass']}/{row['targets']} | {row['vector_passed']}/{row['vector_total']} ({row['vector_pass_rate']*100:.1f}%) | "
            f"`[{row['vector_pass_ci95'][0]*100:.1f}%, {row['vector_pass_ci95'][1]*100:.1f}%]` |"
        )

    lines.extend([
        "",
        "## Per-Target Results",
        "",
        "| Target | Opt | Build | Stubs | Vectors | Status | Elapsed (ms) |",
        "|---|---|---|---:|---:|---|---:|",
    ])
    for r in data["results"]:
        st = "PASS" if r["zero_stub_behavioral_pass"] else (r["failure_mode"] or "FAIL")
        lines.append(
            f"| `{r['fixture']}` | `{r['opt_config']}` | {'OK' if r['build_ok'] else 'FAIL'} | "
            f"{r['external_stub_count']} | {r['vector_passed']}/{r['vector_total']} | `{st}` | {r['elapsed_ms']:.1f} |"
        )

    if s["failure_modes"]:
        lines.extend(["", "## Failure Modes", ""])
        for mode, count in sorted(s["failure_modes"].items()):
            lines.append(f"- `{mode}`: {count}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Multi-opt Ghidra recovery + behavioral equivalence benchmark")
    parser.add_argument("--cli-bin", default=str(REPO_ROOT / ".build/debug/RevoReverse"))
    parser.add_argument("--max-repairs", type=int, default=8)
    parser.add_argument("--json-out", default=str(REPO_ROOT / "benchmarks/runs/multi-opt-behavioral-20261128.json"))
    parser.add_argument("--md-out", default=str(REPO_ROOT / "docs/Multi_Opt_Behavioral_Benchmark_20261128.md"))
    args = parser.parse_args()

    cli_bin = Path(args.cli_bin)
    if not cli_bin.is_file():
        print(f"ERROR: CLI binary not found: {cli_bin}", file=sys.stderr)
        return 2

    data = run_benchmark(cli_bin, args.max_repairs)
    json_out = Path(args.json_out)
    json_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md_out = Path(args.md_out)
    md_out.parent.mkdir(parents=True, exist_ok=True)
    md_out.write_text(render_markdown(data), encoding="utf-8")

    print(
        f"\nDONE: targets={data['summary']['total_targets']} "
        f"zero_stub_build={data['summary']['zero_stub_build_ok']}/{data['summary']['total_targets']} "
        f"behavioral_targets={data['summary']['behavioral_target_all_pass']}/{data['summary']['total_targets']} "
        f"vectors={data['summary']['vector_passed']}/{data['summary']['vector_total']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
