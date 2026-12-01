#!/usr/bin/env python3
"""
Real Open-Source C Projects (MIT/BSD/Unlicense) Ghidra 12.2 Recovery,
Zero-Stub Standalone Build & Upstream Test-Suite Behavioral Equivalence Benchmark.

Zero unauthorized third-party binary execution (all binaries are compiled locally
from legitimate MIT/BSD/Unlicense open-source C source code), zero remote model
calls, zero foreground GUI interaction.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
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
from pathlib import Path
from typing import Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
UNBIN_BIN = REPO_ROOT / ".build" / "debug" / "RevoReverse"
DEFAULT_CACHE_DIR = Path("/tmp/unbin-oss-upstream-cache")
DEFAULT_JSON_OUT = REPO_ROOT / "benchmarks" / "runs" / "oss-upstream-behavioral-20261128.json"
DEFAULT_MD_OUT = REPO_ROOT / "docs" / "OSS_Upstream_Behavioral_Benchmark_20261128.md"


def get_source_fingerprint() -> str:
    try:
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import self_check_gate  # noqa: E402
        return self_check_gate.source_fingerprint()
    except Exception:
        return ""


@dataclass
class OSSProjectSpec:
    name: str
    repo_url: str
    license_spdx: str
    description: str
    # Relative paths to upstream C source files to compile
    upstream_sources: List[str]
    include_dirs: List[str]
    extra_cflags: List[str]
    # Either an upstream test file (relative path) or a minimal C driver invoking upstream test functions
    upstream_test_file: Optional[str]
    driver_c: Optional[str]


OSS_PROJECTS: List[OSSProjectSpec] = [
    OSSProjectSpec(
        name="tiny-AES-c",
        repo_url="https://github.com/kokke/tiny-AES-c.git",
        license_spdx="Unlicense",
        description="AES-128/192/256 ECB/CBC/CTR C library + upstream NIST test suite (test.c)",
        upstream_sources=["aes.c"],
        include_dirs=["."],
        extra_cflags=["-DAES256=1", "-DCBC=1", "-DCTR=1", "-DECB=1"],
        upstream_test_file="test.c",
        driver_c=None,
    ),
    OSSProjectSpec(
        name="tiny-regex-c",
        repo_url="https://github.com/kokke/tiny-regex-c.git",
        license_spdx="Unlicense",
        description="Small regex engine in C (re.c) + upstream test1.c suite",
        upstream_sources=["re.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file="tests/test1.c",
        driver_c=None,
    ),
    OSSProjectSpec(
        name="inih",
        repo_url="https://github.com/benhoyt/inih.git",
        license_spdx="BSD-3-Clause",
        description="Simple .INI file parser in C (ini.c) + real INI parsing test suite",
        upstream_sources=["ini.c"],
        include_dirs=["."],
        extra_cflags=["-DINI_ALLOW_MULTILINE=1", "-DINI_ALLOW_INLINE_COMMENTS=1"],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ini.h"

typedef struct {
    int version;
    const char* name;
    const char* email;
    int active;
    int count;
} config_t;

static int handler(void* user, const char* section, const char* name, const char* value) {
    config_t* pconfig = (config_t*)user;
    pconfig->count++;
    if (strcmp(section, "protocol") == 0 && strcmp(name, "version") == 0) {
        pconfig->version = atoi(value);
    } else if (strcmp(section, "user") == 0 && strcmp(name, "name") == 0) {
        pconfig->name = strdup(value);
    } else if (strcmp(section, "user") == 0 && strcmp(name, "email") == 0) {
        pconfig->email = strdup(value);
    } else if (strcmp(section, "user") == 0 && strcmp(name, "active") == 0) {
        pconfig->active = (strcmp(value, "true") == 0);
    }
    return 1;
}

int main(void) {
    const char* sample =
        "; Test INI config\n"
        "[protocol]\n"
        "version = 6 ; inline comment\n"
        "\n"
        "[user]\n"
        "name = Bob Smith\n"
        "email = bob@smith.com\n"
        "active = true\n";
    config_t cfg = {0, NULL, NULL, 0, 0};
    int err = ini_parse_string(sample, handler, &cfg);
    if (err != 0 || cfg.version != 6 || !cfg.name || strcmp(cfg.name, "Bob Smith") != 0 ||
        !cfg.email || strcmp(cfg.email, "bob@smith.com") != 0 || cfg.active != 1 || cfg.count != 4) {
        printf("FAIL err=%d ver=%d count=%d\n", err, cfg.version, cfg.count);
        return 1;
    }
    const char* bad = "[unclosed\nkey=val\n";
    int bad_err = ini_parse_string(bad, handler, &cfg);
    if (bad_err == 0) {
        printf("FAIL expected parse error\n");
        return 1;
    }
    printf("PASS inih ver=%d name=%s email=%s active=%d bad_err=%d\n",
           cfg.version, cfg.name, cfg.email, cfg.active, bad_err);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="jsmn",
        repo_url="https://github.com/zserge/jsmn.git",
        license_spdx="MIT",
        description="Minimalistic JSON parser in C (jsmn.h) + JSON tokenizing test suite",
        upstream_sources=[],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "jsmn.h"

static int jsoneq(const char *json, jsmntok_t *tok, const char *s) {
    if (tok->type == JSMN_STRING && (int)strlen(s) == tok->end - tok->start &&
        strncmp(json + tok->start, s, tok->end - tok->start) == 0) {
        return 0;
    }
    return -1;
}

int main(void) {
    const char *JSON = "{\"user\": \"johndoe\", \"admin\": false, \"uid\": 1000, \"groups\": [\"users\", \"wheel\", \"audio\"]}";
    jsmn_parser p;
    jsmntok_t t[64];
    jsmn_init(&p);
    int r = jsmn_parse(&p, JSON, strlen(JSON), t, 64);
    if (r < 1 || t[0].type != JSMN_OBJECT) {
        printf("FAIL parse r=%d\n", r);
        return 1;
    }
    int found = 0;
    for (int i = 1; i < r; i++) {
        if (jsoneq(JSON, &t[i], "user") == 0) {
            printf("user=%.*s\n", t[i+1].end - t[i+1].start, JSON + t[i+1].start);
            found++; i++;
        } else if (jsoneq(JSON, &t[i], "uid") == 0) {
            printf("uid=%.*s\n", t[i+1].end - t[i+1].start, JSON + t[i+1].start);
            found++; i++;
        } else if (jsoneq(JSON, &t[i], "groups") == 0) {
            printf("groups_size=%d\n", t[i+1].size);
            found++; i += t[i+1].size + 1;
        }
    }
    jsmn_init(&p);
    int bad = jsmn_parse(&p, "{\"broken\": [1, 2", 16, t, 64);
    if (found != 3 || bad != JSMN_ERROR_PART) {
        printf("FAIL found=%d bad=%d\n", found, bad);
        return 1;
    }
    printf("PASS jsmn tokens=%d bad=%d\n", r, bad);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="cJSON",
        repo_url="https://github.com/DaveGamble/cJSON.git",
        license_spdx="MIT",
        description="Ultralightweight JSON parser in ANSI C (cJSON.c) + parse/print/modify test suite",
        upstream_sources=["cJSON.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"

int main(void) {
    const char *input = "{\"name\":\"unbin\",\"version\":1,\"features\":[\"static\",\"ghidra\",\"diff\"],\"nested\":{\"ok\":true,\"count\":42}}";
    cJSON *root = cJSON_Parse(input);
    if (!root) {
        printf("FAIL parse\n");
        return 1;
    }
    cJSON *name = cJSON_GetObjectItemCaseSensitive(root, "name");
    cJSON *ver = cJSON_GetObjectItemCaseSensitive(root, "version");
    cJSON *feats = cJSON_GetObjectItemCaseSensitive(root, "features");
    cJSON *nested = cJSON_GetObjectItemCaseSensitive(root, "nested");
    cJSON *count = cJSON_GetObjectItemCaseSensitive(nested, "count");
    if (!cJSON_IsString(name) || strcmp(name->valuestring, "unbin") != 0 ||
        !cJSON_IsNumber(ver) || ver->valueint != 1 ||
        !cJSON_IsArray(feats) || cJSON_GetArraySize(feats) != 3 ||
        !cJSON_IsNumber(count) || count->valueint != 42) {
        printf("FAIL fields\n");
        cJSON_Delete(root);
        return 1;
    }
    cJSON_AddNumberToObject(root, "added", 99);
    char *printed = cJSON_PrintUnformatted(root);
    if (!printed) {
        printf("FAIL print\n");
        cJSON_Delete(root);
        return 1;
    }
    cJSON *reparsed = cJSON_Parse(printed);
    int eq = cJSON_Compare(root, reparsed, 1);
    printf("PASS cJSON len=%zu eq=%d\n", strlen(printed), eq);
    free(printed);
    cJSON_Delete(reparsed);
    cJSON_Delete(root);
    return eq ? 0 : 1;
}
""",
    ),
    OSSProjectSpec(
        name="parson",
        repo_url="https://github.com/kgabis/parson.git",
        license_spdx="MIT",
        description="Lightweight JSON library written in C (parson.c) + dot-notation/serialization test suite",
        upstream_sources=["parson.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "parson.h"

int main(void) {
    const char *raw = "{\"project\":\"revo\",\"metrics\":{\"pass\":28,\"total\":30},\"tags\":[\"arm64\",\"c\"]}";
    JSON_Value *val = json_parse_string(raw);
    if (!val) { printf("FAIL parse\n"); return 1; }
    JSON_Object *obj = json_value_get_object(val);
    const char *proj = json_object_get_string(obj, "project");
    double pass = json_object_dotget_number(obj, "metrics.pass");
    double total = json_object_dotget_number(obj, "metrics.total");
    JSON_Array *tags = json_object_get_array(obj, "tags");
    if (!proj || strcmp(proj, "revo") != 0 || (int)pass != 28 || (int)total != 30 ||
        json_array_get_count(tags) != 2) {
        printf("FAIL values\n");
        json_value_free(val);
        return 1;
    }
    json_object_dotset_boolean(obj, "metrics.verified", 1);
    char *ser = json_serialize_to_string(val);
    JSON_Value *val2 = json_parse_string(ser);
    int eq = json_value_equals(val, val2);
    printf("PASS parson len=%zu eq=%d\n", strlen(ser), eq);
    json_free_serialized_string(ser);
    json_value_free(val2);
    json_value_free(val);
    return eq ? 0 : 1;
}
""",
    ),
    OSSProjectSpec(
        name="sds",
        repo_url="https://github.com/antirez/sds.git",
        license_spdx="BSD-2-Clause",
        description="Redis Simple Dynamic Strings library (sds.c) + dynamic string ops test suite",
        upstream_sources=["sds.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "sds.h"

int main(void) {
    sds x = sdsnew("foo");
    if (sdslen(x) != 3 || memcmp(x, "foo\0", 4) != 0) { printf("FAIL new\n"); return 1; }
    x = sdscat(x, "bar");
    if (sdslen(x) != 6 || strcmp(x, "foobar") != 0) { printf("FAIL cat\n"); return 1; }
    x = sdscatprintf(x, ":%d", 42);
    if (strcmp(x, "foobar:42") != 0) { printf("FAIL printf\n"); return 1; }
    sds y = sdsnew("  hello world  ");
    sdstrim(y, " ");
    if (strcmp(y, "hello world") != 0) { printf("FAIL trim\n"); return 1; }
    int count = 0;
    sds *tokens = sdssplitlen(y, (int)sdslen(y), " ", 1, &count);
    if (count != 2 || strcmp(tokens[0], "hello") != 0 || strcmp(tokens[1], "world") != 0) {
        printf("FAIL split\n"); return 1;
    }
    printf("PASS sds x=%s y=%s tokens=%d\n", x, y, count);
    sdsfreesplitres(tokens, count);
    sdsfree(x);
    sdsfree(y);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="lz4",
        repo_url="https://github.com/lz4/lz4.git",
        license_spdx="BSD-2-Clause",
        description="LZ4 fast compression library (lib/lz4.c) + compress/decompress round-trip suite",
        upstream_sources=["lib/lz4.c"],
        include_dirs=["lib"],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lz4.h"

int main(void) {
    char src[4096];
    for (int i = 0; i < (int)sizeof(src); i++) {
        src[i] = (char)('A' + ((i / 7) % 26));
    }
    int src_size = (int)sizeof(src);
    int max_dst = LZ4_compressBound(src_size);
    char *compressed = (char*)malloc((size_t)max_dst);
    char *restored = (char*)malloc((size_t)src_size);
    int comp_size = LZ4_compress_default(src, compressed, src_size, max_dst);
    if (comp_size <= 0 || comp_size >= src_size) {
        printf("FAIL compress comp_size=%d\n", comp_size);
        return 1;
    }
    int dec_size = LZ4_decompress_safe(compressed, restored, comp_size, src_size);
    if (dec_size != src_size || memcmp(src, restored, (size_t)src_size) != 0) {
        printf("FAIL decompress dec_size=%d\n", dec_size);
        return 1;
    }
    printf("PASS lz4 src=%d comp=%d dec=%d\n", src_size, comp_size, dec_size);
    free(compressed);
    free(restored);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="tinf",
        repo_url="https://github.com/jibsen/tinf.git",
        license_spdx="Zlib",
        description="Tiny inflate library (DEFLATE/zlib/gzip decompression + CRC32/Adler32)",
        upstream_sources=["src/tinflate.c", "src/tinfzlib.c", "src/adler32.c", "src/crc32.c"],
        include_dirs=["src"],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "tinf.h"

int main(void) {
    /* zlib.compress(b"Unbin real OSS tinf DEFLATE test! " * 8) */
    static const unsigned char zdata[] = {
        0x78, 0x9c, 0x0b, 0xcd, 0x4b, 0xca, 0xcc, 0x53, 0x28, 0x4a, 0x4d, 0xcc,
        0x51, 0xf0, 0x0f, 0x0e, 0x56, 0x28, 0xc9, 0xcc, 0x4b, 0x53, 0x70, 0x71,
        0x75, 0xf3, 0x71, 0x0c, 0x71, 0x55, 0x28, 0x49, 0x2d, 0x2e, 0x51, 0x54,
        0x08, 0x1d, 0x51, 0x2a, 0x00, 0x9e, 0x82, 0x56, 0xe1
    };
    unsigned char out[512];
    unsigned int out_len = sizeof(out);
    tinf_init();
    int rc = tinf_zlib_uncompress(out, &out_len, zdata, sizeof(zdata));
    if (rc != TINF_OK || out_len != 272) {
        printf("FAIL tinf rc=%d out_len=%u\n", rc, out_len);
        return 1;
    }
    unsigned int crc = tinf_crc32(out, out_len);
    unsigned int adl = tinf_adler32(out, out_len);
    printf("PASS tinf len=%u crc=%08x adler=%08x\n", out_len, crc, adl);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="heatshrink",
        repo_url="https://github.com/atomicobject/heatshrink.git",
        license_spdx="ISC",
        description="Embedded LZSS data compression library (encoder + decoder round-trip)",
        upstream_sources=["heatshrink_encoder.c", "heatshrink_decoder.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "heatshrink_encoder.h"
#include "heatshrink_decoder.h"

int main(void) {
    uint8_t src[1024];
    for (int i = 0; i < 1024; i++) src[i] = (uint8_t)('a' + ((i / 5) % 13));
    uint8_t comp[2048];
    uint8_t dec[2048];
    heatshrink_encoder *hse = heatshrink_encoder_alloc(8, 4);
    heatshrink_decoder *hsd = heatshrink_decoder_alloc(256, 8, 4);
    if (!hse || !hsd) { printf("FAIL alloc\n"); return 1; }
    size_t sunk = 0, polled = 0, comp_sz = 0, dec_sz = 0;
    while (sunk < sizeof(src)) {
        size_t n = 0;
        heatshrink_encoder_sink(hse, &src[sunk], sizeof(src) - sunk, &n);
        sunk += n;
        HSE_poll_res pres;
        do {
            polled = 0;
            pres = heatshrink_encoder_poll(hse, &comp[comp_sz], sizeof(comp) - comp_sz, &polled);
            comp_sz += polled;
        } while (pres == HSER_POLL_MORE);
    }
    while (heatshrink_encoder_finish(hse) == HSER_FINISH_MORE) {
        HSE_poll_res pres;
        do {
            polled = 0;
            pres = heatshrink_encoder_poll(hse, &comp[comp_sz], sizeof(comp) - comp_sz, &polled);
            comp_sz += polled;
        } while (pres == HSER_POLL_MORE);
    }
    sunk = 0;
    while (sunk < comp_sz) {
        size_t n = 0;
        heatshrink_decoder_sink(hsd, &comp[sunk], comp_sz - sunk, &n);
        sunk += n;
        HSD_poll_res pres;
        do {
            polled = 0;
            pres = heatshrink_decoder_poll(hsd, &dec[dec_sz], sizeof(dec) - dec_sz, &polled);
            dec_sz += polled;
        } while (pres == HSDR_POLL_MORE);
    }
    while (heatshrink_decoder_finish(hsd) == HSDR_FINISH_MORE) {
        HSD_poll_res pres;
        do {
            polled = 0;
            pres = heatshrink_decoder_poll(hsd, &dec[dec_sz], sizeof(dec) - dec_sz, &polled);
            dec_sz += polled;
        } while (pres == HSDR_POLL_MORE);
    }
    heatshrink_encoder_free(hse);
    heatshrink_decoder_free(hsd);
    if (dec_sz != sizeof(src) || memcmp(src, dec, sizeof(src)) != 0) {
        printf("FAIL heatshrink dec_sz=%zu\n", dec_sz);
        return 1;
    }
    printf("PASS heatshrink src=%zu comp=%zu dec=%zu\n", sizeof(src), comp_sz, dec_sz);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="picohttpparser",
        repo_url="https://github.com/h2o/picohttpparser.git",
        license_spdx="MIT",
        description="Tiny, fast HTTP/1.x request/response/chunked parser",
        upstream_sources=["picohttpparser.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "picohttpparser.h"

int main(void) {
    const char *req = "GET /api/v1/targets?id=42 HTTP/1.1\r\nHost: unbin.local\r\nUser-Agent: UnbinTest/1.0\r\n\r\n";
    const char *method, *path;
    size_t method_len, path_len, num_headers = 16;
    int minor_version = 0;
    struct phr_header headers[16];
    int pret = phr_parse_request(req, strlen(req), &method, &method_len, &path, &path_len, &minor_version, headers, &num_headers, 0);
    if (pret <= 0 || minor_version != 1 || num_headers != 2 || method_len != 3 || path_len != 21) {
        printf("FAIL req pret=%d\n", pret);
        return 1;
    }
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    const char *msg;
    size_t msg_len;
    int status = 0;
    num_headers = 16;
    int rret = phr_parse_response(resp, strlen(resp), &minor_version, &status, &msg, &msg_len, headers, &num_headers, 0);
    if (rret <= 0 || status != 200 || num_headers != 1) {
        printf("FAIL resp rret=%d status=%d\n", rret, status);
        return 1;
    }
    printf("PASS picohttpparser pret=%d rret=%d status=%d headers=%zu\n", pret, rret, status, num_headers);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="Monocypher",
        repo_url="https://github.com/LoupVaillant/Monocypher.git",
        license_spdx="BSD-2-Clause",
        description="Audited C crypto library (BLAKE2b, ChaCha20-Poly1305 AEAD, X25519)",
        upstream_sources=["src/monocypher.c"],
        include_dirs=["src"],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "monocypher.h"

int main(void) {
    uint8_t key[32], nonce[24], mac[16], hash[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 3 + 1);
    for (int i = 0; i < 24; i++) nonce[i] = (uint8_t)(i * 5 + 7);
    const char *msg = "Unbin Monocypher AEAD + BLAKE2b verification vector";
    size_t len = strlen(msg);
    uint8_t ct[64], pt[64];
    crypto_blake2b(hash, sizeof(hash), (const uint8_t *)msg, len);
    crypto_aead_lock(ct, mac, key, nonce, NULL, 0, (const uint8_t *)msg, len);
    int ok = crypto_aead_unlock(pt, mac, key, nonce, NULL, 0, ct, len);
    if (ok != 0 || memcmp(pt, msg, len) != 0) {
        printf("FAIL aead ok=%d\n", ok);
        return 1;
    }
    printf("PASS Monocypher ok=%d hash=%02x%02x%02x%02x mac=%02x%02x%02x%02x\n",
           ok, hash[0], hash[1], hash[2], hash[3], mac[0], mac[1], mac[2], mac[3]);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="tiny-bignum-c",
        repo_url="https://github.com/kokke/tiny-bignum-c.git",
        license_spdx="Unlicense",
        description="Portable arbitrary-precision integer arithmetic library in C",
        upstream_sources=["bn.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "bn.h"

int main(void) {
    struct bn a, b, c, d;
    char buf[512];
    bignum_from_int(&a, 123456789);
    bignum_from_int(&b, 987654321);
    bignum_mul(&a, &b, &c);
    bignum_div(&c, &a, &d);
    if (bignum_cmp(&d, &b) != EQUAL) {
        printf("FAIL cmp\n");
        return 1;
    }
    bignum_to_string(&c, buf, sizeof(buf));
    printf("PASS tiny-bignum-c mul=%s\n", buf);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="qoi",
        repo_url="https://github.com/phoboslab/qoi.git",
        license_spdx="MIT",
        description="Quite OK Image Format lossless encoder/decoder",
        upstream_sources=[],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#define QOI_IMPLEMENTATION
#include "qoi.h"

int main(void) {
    uint8_t img[16 * 16 * 4];
    for (int y = 0; y < 16; y++) {
        for (int x = 0; x < 16; x++) {
            int idx = (y * 16 + x) * 4;
            img[idx + 0] = (uint8_t)(x * 16);
            img[idx + 1] = (uint8_t)(y * 16);
            img[idx + 2] = (uint8_t)((x + y) * 8);
            img[idx + 3] = 255;
        }
    }
    qoi_desc desc = {16, 16, 4, QOI_SRGB};
    int enc_len = 0;
    void *encoded = qoi_encode(img, &desc, &enc_len);
    if (!encoded || enc_len <= 0) { printf("FAIL encode\n"); return 1; }
    qoi_desc dec_desc;
    void *decoded = qoi_decode(encoded, enc_len, &dec_desc, 4);
    if (!decoded || dec_desc.width != 16 || dec_desc.height != 16 || memcmp(img, decoded, sizeof(img)) != 0) {
        printf("FAIL decode\n");
        free(encoded);
        free(decoded);
        return 1;
    }
    printf("PASS qoi enc_len=%d w=%u h=%u\n", enc_len, dec_desc.width, dec_desc.height);
    free(encoded);
    free(decoded);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="hashmap.c",
        repo_url="https://github.com/tidwall/hashmap.c.git",
        license_spdx="MIT",
        description="Robin Hood hash table in C",
        upstream_sources=["hashmap.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "hashmap.h"

struct entry { const char *key; int val; };

static int entry_compare(const void *a, const void *b, void *udata) {
    (void)udata;
    return strcmp(((const struct entry *)a)->key, ((const struct entry *)b)->key);
}

static uint64_t entry_hash(const void *item, uint64_t seed0, uint64_t seed1) {
    const struct entry *e = (const struct entry *)item;
    return hashmap_sip(e->key, strlen(e->key), seed0, seed1);
}

int main(void) {
    struct hashmap *map = hashmap_new(sizeof(struct entry), 0, 0x1234, 0x5678, entry_hash, entry_compare, NULL, NULL);
    struct entry items[4] = {{"alpha", 10}, {"beta", 20}, {"gamma", 30}, {"delta", 40}};
    for (int i = 0; i < 4; i++) hashmap_set(map, &items[i]);
    const struct entry *g = (const struct entry *)hashmap_get(map, &(struct entry){.key="gamma"});
    hashmap_delete(map, &(struct entry){.key="beta"});
    size_t cnt = hashmap_count(map);
    int gval = g ? g->val : -1;
    hashmap_free(map);
    if (gval != 30 || cnt != 3) { printf("FAIL hashmap gval=%d cnt=%zu\n", gval, cnt); return 1; }
    printf("PASS hashmap.c gval=%d cnt=%zu\n", gval, cnt);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="optparse",
        repo_url="https://github.com/skeeto/optparse.git",
        license_spdx="Unlicense",
        description="Portable, reentrant, embeddable getopt-like option parser",
        upstream_sources=[],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#define OPTPARSE_IMPLEMENTATION
#include "optparse.h"

int main(void) {
    char *argv[] = {"unbin", "-v", "--output", "out.bin", "input.macho", NULL};
    struct optparse_long longopts[] = {
        {"verbose", 'v', OPTPARSE_NONE},
        {"output", 'o', OPTPARSE_REQUIRED},
        {0, 0, 0}
    };
    struct optparse options;
    optparse_init(&options, argv);
    int verbose = 0;
    const char *out = "";
    int opt;
    while ((opt = optparse_long(&options, longopts, NULL)) != -1) {
        if (opt == 'v') verbose++;
        else if (opt == 'o') out = options.optarg;
    }
    const char *pos = optparse_arg(&options);
    if (verbose != 1 || strcmp(out, "out.bin") != 0 || !pos || strcmp(pos, "input.macho") != 0) {
        printf("FAIL optparse v=%d out=%s\n", verbose, out);
        return 1;
    }
    printf("PASS optparse v=%d out=%s pos=%s\n", verbose, out, pos);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="xxHash",
        repo_url="https://github.com/Cyan4973/xxHash.git",
        license_spdx="BSD-2-Clause",
        description="Extremely fast non-cryptographic hash algorithm (XXH32/XXH64/XXH3)",
        upstream_sources=["xxhash.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "xxhash.h"

int main(void) {
    const char *msg = "unbin-xxhash-verification-payload-2026";
    size_t len = strlen(msg);
    uint32_t h32 = XXH32(msg, len, 0x9e3779b1U);
    uint64_t h64 = XXH64(msg, len, 0x123456789abcdef0ULL);
    uint64_t h3  = XXH3_64bits(msg, len);

    XXH64_state_t *st = XXH64_createState();
    XXH64_reset(st, 0x123456789abcdef0ULL);
    XXH64_update(st, msg, 12);
    XXH64_update(st, msg + 12, len - 12);
    uint64_t h64_stream = XXH64_digest(st);
    XXH64_freeState(st);

    if (h64 != h64_stream) {
        printf("FAIL xxHash stream mismatch\n");
        return 1;
    }
    printf("PASS xxHash h32=%08x h64=%016llx h3=%016llx\n",
           h32, (unsigned long long)h64, (unsigned long long)h3);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="tomlc99",
        repo_url="https://github.com/cktan/tomlc99.git",
        license_spdx="MIT",
        description="TOML v1.0 parser in C (toml.c)",
        upstream_sources=["toml.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "toml.h"

int main(void) {
    char conf[] =
        "title = \"Unbin TOML\"\n"
        "[server]\n"
        "host = \"127.0.0.1\"\n"
        "ports = [ 8001, 8002, 8003 ]\n"
        "enabled = true\n";
    char errbuf[200];
    toml_table_t *root = toml_parse(conf, errbuf, sizeof(errbuf));
    if (!root) {
        printf("FAIL tomlc99 parse: %s\n", errbuf);
        return 1;
    }
    toml_datum_t title = toml_string_in(root, "title");
    toml_table_t *srv = toml_table_in(root, "server");
    toml_datum_t host = toml_string_in(srv, "host");
    toml_datum_t enabled = toml_bool_in(srv, "enabled");
    toml_array_t *ports = toml_array_in(srv, "ports");
    int nports = ports ? toml_array_nelem(ports) : -1;
    long long psum = 0;
    for (int i = 0; i < nports; i++) {
        toml_datum_t d = toml_int_at(ports, i);
        if (d.ok) psum += d.u.i;
    }
    if (!title.ok || !host.ok || !enabled.ok || nports != 3 || psum != 24006) {
        printf("FAIL tomlc99 values\n");
        toml_free(root);
        return 1;
    }
    printf("PASS tomlc99 title=%s host=%s enabled=%d psum=%lld\n",
           title.u.s, host.u.s, enabled.u.b, psum);
    free(title.u.s);
    free(host.u.s);
    toml_free(root);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="tinyexpr",
        repo_url="https://github.com/codeplea/tinyexpr.git",
        license_spdx="Zlib",
        description="Recursive descent math expression parser and evaluator in C",
        upstream_sources=["tinyexpr.c"],
        include_dirs=["."],
        extra_cflags=["-lm"],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <math.h>
#include "tinyexpr.h"

int main(void) {
    int err = 0;
    double r1 = te_interp("3 + 4 * 2 / (1 - 5)^2", &err);
    double r2 = te_interp("sqrt(144) + 2^10 - 36", &err);
    double x = 5.0, y = 7.0;
    te_variable vars[] = {{"x", &x}, {"y", &y}};
    te_expr *expr = te_compile("x*y + (y - x)*10", vars, 2, &err);
    if (!expr || err != 0) {
        printf("FAIL tinyexpr compile err=%d\n", err);
        return 1;
    }
    double r3 = te_eval(expr);
    te_free(expr);
    if (fabs(r1 - 3.5) > 1e-9 || fabs(r2 - 1000.0) > 1e-9 || fabs(r3 - 55.0) > 1e-9) {
        printf("FAIL tinyexpr r1=%.6f r2=%.6f r3=%.6f\n", r1, r2, r3);
        return 1;
    }
    printf("PASS tinyexpr r1=%.1f r2=%.0f r3=%.0f\n", r1, r2, r3);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="cmp",
        repo_url="https://github.com/camgunz/cmp.git",
        license_spdx="MIT",
        description="MessagePack serialization and deserialization library in C",
        upstream_sources=["cmp.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "cmp.h"

typedef struct {
    uint8_t data[256];
    size_t pos;
    size_t len;
} mem_buf_t;

static bool mem_reader(cmp_ctx_t *ctx, void *data, size_t limit) {
    mem_buf_t *b = (mem_buf_t *)ctx->buf;
    if (b->pos + limit > b->len) return false;
    memcpy(data, b->data + b->pos, limit);
    b->pos += limit;
    return true;
}

static size_t mem_writer(cmp_ctx_t *ctx, const void *data, size_t count) {
    mem_buf_t *b = (mem_buf_t *)ctx->buf;
    if (b->pos + count > sizeof(b->data)) return 0;
    memcpy(b->data + b->pos, data, count);
    b->pos += count;
    if (b->pos > b->len) b->len = b->pos;
    return count;
}

int main(void) {
    mem_buf_t buf;
    memset(&buf, 0, sizeof(buf));
    cmp_ctx_t ctx;
    cmp_init(&ctx, &buf, mem_reader, NULL, mem_writer);

    if (!cmp_write_array(&ctx, 3) ||
        !cmp_write_str(&ctx, "unbin", 5) ||
        !cmp_write_sint(&ctx, -42) ||
        !cmp_write_uint(&ctx, 2026)) {
        printf("FAIL cmp write\n");
        return 1;
    }

    buf.pos = 0;
    uint32_t arr_sz = 0;
    char str[32];
    uint32_t str_sz = sizeof(str);
    int64_t sval = 0;
    uint64_t uval = 0;
    if (!cmp_read_array(&ctx, &arr_sz) ||
        !cmp_read_str(&ctx, str, &str_sz) ||
        !cmp_read_long(&ctx, &sval) ||
        !cmp_read_ulong(&ctx, &uval)) {
        printf("FAIL cmp read\n");
        return 1;
    }
    if (arr_sz != 3 || strcmp(str, "unbin") != 0 || sval != -42 || uval != 2026) {
        printf("FAIL cmp values\n");
        return 1;
    }
    printf("PASS cmp len=%zu arr=%u str=%s s=%lld u=%llu\n",
           buf.len, arr_sz, str, (long long)sval, (unsigned long long)uval);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="cwalk",
        repo_url="https://github.com/likle/cwalk.git",
        license_spdx="MIT",
        description="Cross-platform C path manipulation library (cwalk.c)",
        upstream_sources=["src/cwalk.c"],
        include_dirs=["include"],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "cwalk.h"

int main(void) {
    char norm[128];
    char joined[128];
    cwk_path_normalize("/var/log/../tmp/./unbin//out.bin", norm, sizeof(norm));
    cwk_path_join("/usr/local", "bin/unbin", joined, sizeof(joined));
    const char *base = NULL;
    size_t base_len = 0;
    cwk_path_get_basename(norm, &base, &base_len);
    const char *ext = NULL;
    size_t ext_len = 0;
    int has_ext = cwk_path_get_extension(norm, &ext, &ext_len);
    if (strcmp(norm, "/var/tmp/unbin/out.bin") != 0 ||
        strcmp(joined, "/usr/local/bin/unbin") != 0 ||
        !has_ext || strncmp(ext, ".bin", ext_len) != 0) {
        printf("FAIL cwalk norm=%s joined=%s\n", norm, joined);
        return 1;
    }
    printf("PASS cwalk norm=%s joined=%s base=%.*s ext=%.*s\n",
           norm, joined, (int)base_len, base, (int)ext_len, ext);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="semver.c",
        repo_url="https://github.com/h2non/semver.c.git",
        license_spdx="MIT",
        description="Semantic Versioning 2.0.0 parser and comparator in C",
        upstream_sources=["semver.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "semver.h"

int main(void) {
    semver_t v1 = {0}, v2 = {0}, v3 = {0};
    if (semver_parse("1.2.3-alpha.1", &v1) != 0 ||
        semver_parse("1.2.3", &v2) != 0 ||
        semver_parse("2.0.0", &v3) != 0) {
        printf("FAIL semver parse\n");
        return 1;
    }
    int c12 = semver_compare(v1, v2);
    int c23 = semver_compare(v2, v3);
    int c31 = semver_compare(v3, v1);
    int sat = semver_satisfies(v2, v1, ">=");
    char rendered[64] = {0};
    semver_render(&v1, rendered);
    semver_free(&v1);
    semver_free(&v2);
    semver_free(&v3);
    if (c12 >= 0 || c23 >= 0 || c31 <= 0 || !sat || strcmp(rendered, "1.2.3-alpha.1") != 0) {
        printf("FAIL semver cmp c12=%d c23=%d c31=%d sat=%d r=%s\n", c12, c23, c31, sat, rendered);
        return 1;
    }
    printf("PASS semver c12=%d c23=%d c31=%d sat=%d r=%s\n", c12, c23, c31, sat, rendered);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="utf8proc",
        repo_url="https://github.com/JuliaStrings/utf8proc.git",
        license_spdx="MIT",
        description="Unicode normalization, case-folding, and character properties library",
        upstream_sources=["utf8proc.c"],
        include_dirs=["."],
        extra_cflags=["-DUTF8PROC_STATIC"],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "utf8proc.h"

int main(void) {
    /* "Cafe\xcc\x81" (NFD) -> NFC "Caf\xc3\xa9" */
    const uint8_t nfd[] = {'C', 'a', 'f', 'e', 0xCC, 0x81, 0};
    uint8_t *nfc = utf8proc_NFC(nfd);
    uint8_t *nfkc = utf8proc_NFKC_Casefold((const uint8_t *)"UNBIN-2026");
    if (!nfc || !nfkc) {
        printf("FAIL utf8proc null\n");
        return 1;
    }
    int ok_nfc = (strlen((const char *)nfc) == 5 && nfc[3] == 0xC3 && nfc[4] == 0xA9);
    int ok_cf  = (strcmp((const char *)nfkc, "unbin-2026") == 0);
    int w = utf8proc_charwidth(0x4E2D); /* CJK '中' -> width 2 */
    printf("PASS utf8proc nfc_ok=%d cf=%s width=%d\n", ok_nfc, (const char *)nfkc, w);
    free(nfc);
    free(nfkc);
    return (ok_nfc && ok_cf && w == 2) ? 0 : 1;
}
""",
    ),
    OSSProjectSpec(
        name="http-parser",
        repo_url="https://github.com/nodejs/http-parser.git",
        license_spdx="MIT",
        description="Node.js HTTP request/response parser in C",
        upstream_sources=["http_parser.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""
#include <stdio.h>
#include <string.h>
#include "http_parser.h"

typedef struct {
    char url[64];
    int headers;
    int complete;
    char body[64];
} hp_state_t;

static int on_url(http_parser *p, const char *at, size_t len) {
    hp_state_t *s = (hp_state_t *)p->data;
    if (len >= sizeof(s->url)) len = sizeof(s->url) - 1;
    memcpy(s->url, at, len);
    s->url[len] = '\0';
    return 0;
}

static int on_header_field(http_parser *p, const char *at, size_t len) {
    (void)at; (void)len;
    ((hp_state_t *)p->data)->headers++;
    return 0;
}

static int on_body(http_parser *p, const char *at, size_t len) {
    hp_state_t *s = (hp_state_t *)p->data;
    if (len >= sizeof(s->body)) len = sizeof(s->body) - 1;
    memcpy(s->body, at, len);
    s->body[len] = '\0';
    return 0;
}

static int on_complete(http_parser *p) {
    ((hp_state_t *)p->data)->complete = 1;
    return 0;
}

int main(void) {
    const char *req =
        "POST /api/v1/analyze HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "hello";
    http_parser parser;
    http_parser_settings settings;
    hp_state_t st;
    memset(&st, 0, sizeof(st));
    http_parser_init(&parser, HTTP_REQUEST);
    parser.data = &st;
    http_parser_settings_init(&settings);
    settings.on_url = on_url;
    settings.on_header_field = on_header_field;
    settings.on_body = on_body;
    settings.on_message_complete = on_complete;

    size_t nparsed = http_parser_execute(&parser, &settings, req, strlen(req));
    if (nparsed != strlen(req) || parser.method != HTTP_POST ||
        strcmp(st.url, "/api/v1/analyze") != 0 || st.headers != 2 ||
        strcmp(st.body, "hello") != 0 || !st.complete) {
        printf("FAIL http-parser nparsed=%zu url=%s hdr=%d body=%s\n",
               nparsed, st.url, st.headers, st.body);
        return 1;
    }
    printf("PASS http-parser method=%s url=%s hdr=%d body=%s\n",
           http_method_str((enum http_method)parser.method), st.url, st.headers, st.body);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="crypto-algorithms",
        repo_url="https://github.com/B-Con/crypto-algorithms.git",
        license_spdx="Unlicense",
        description="Public-domain C cryptographic algorithms (SHA-256)",
        upstream_sources=["sha256.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""#include <stdio.h>
#include <string.h>
#include "sha256.h"

int main(void) {
    const BYTE msg[] = "abc";
    const BYTE expected[SHA256_BLOCK_SIZE] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
        0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,
        0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    BYTE buf[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, msg, 3);
    sha256_final(&ctx, buf);
    if (memcmp(buf, expected, SHA256_BLOCK_SIZE) != 0) {
        printf("FAIL sha256 mismatch\n");
        return 1;
    }
    printf("PASS crypto-algorithms sha256=%02x%02x%02x%02x\n", buf[0], buf[1], buf[2], buf[3]);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="btree.c",
        repo_url="https://github.com/tidwall/btree.c.git",
        license_spdx="MIT",
        description="In-memory B-tree implementation in C",
        upstream_sources=["btree.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""#include <stdio.h>
#include <string.h>
#include "btree.h"

static int int_cmp(const void *a, const void *b, void *udata) {
    (void)udata;
    int ia = *(const int *)a;
    int ib = *(const int *)b;
    return ia < ib ? -1 : ia > ib ? 1 : 0;
}

int main(void) {
    struct btree *tr = btree_new(sizeof(int), 0, int_cmp, NULL);
    if (!tr) return 1;
    for (int i = 20; i >= 1; i--) {
        btree_set(tr, &i);
    }
    int k = 13;
    const int *found = (const int *)btree_get(tr, &k);
    if (!found || *found != 13 || btree_count(tr) != 20) {
        printf("FAIL btree count=%zu\n", btree_count(tr));
        btree_free(tr);
        return 1;
    }
    btree_delete(tr, &k);
    if (btree_get(tr, &k) != NULL || btree_count(tr) != 19) {
        printf("FAIL btree delete\n");
        btree_free(tr);
        return 1;
    }
    const int *mn = (const int *)btree_min(tr);
    const int *mx = (const int *)btree_max(tr);
    printf("PASS btree.c count=%zu min=%d max=%d\n", btree_count(tr), *mn, *mx);
    btree_free(tr);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="match.c",
        repo_url="https://github.com/tidwall/match.c.git",
        license_spdx="MIT",
        description="Simple wildcard pattern matcher in C",
        upstream_sources=["match.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""#include <stdio.h>
#include <string.h>
#include "match.h"

int main(void) {
    int m1 = match("h*w?rld", 7, "hello world", 11);
    int m2 = match("unbin-*", 7, "unbin-arm64", 11);
    int m3 = match("world*", 6, "hello", 5);
    if (!m1 || !m2 || m3) {
        printf("FAIL match.c %d %d %d\n", m1, m2, m3);
        return 1;
    }
    printf("PASS match.c m1=%d m2=%d m3=%d\n", m1, m2, m3);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="rax",
        repo_url="https://github.com/antirez/rax.git",
        license_spdx="BSD-2-Clause",
        description="ANSI C radix tree implementation by antirez",
        upstream_sources=["rax.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""#include <stdio.h>
#include <string.h>
#include "rax.h"

int main(void) {
    rax *rt = raxNew();
    if (!rt) return 1;
    raxInsert(rt, (unsigned char *)"alpha", 5, (void *)101, NULL);
    raxInsert(rt, (unsigned char *)"alphabet", 8, (void *)202, NULL);
    raxInsert(rt, (unsigned char *)"beta", 4, (void *)303, NULL);
    void *v1 = raxFind(rt, (unsigned char *)"alphabet", 8);
    void *v2 = raxFind(rt, (unsigned char *)"gamma", 5);
    if (v1 != (void *)202 || v2 != raxNotFound || raxSize(rt) != 3) {
        printf("FAIL rax size=%llu\n", (unsigned long long)raxSize(rt));
        raxFree(rt);
        return 1;
    }
    raxRemove(rt, (unsigned char *)"alpha", 5, NULL);
    printf("PASS rax size=%llu val=%ld\n", (unsigned long long)raxSize(rt), (long)v1);
    raxFree(rt);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="murmurhash.c",
        repo_url="https://github.com/jwerle/murmurhash.c.git",
        license_spdx="MIT",
        description="MurmurHash3 32-bit C implementation",
        upstream_sources=["murmurhash.c"],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "murmurhash.h"

int main(void) {
    const char *k1 = "kinkajou";
    const char *k2 = "unbin-reverse-engineering";
    uint32_t h1 = murmurhash(k1, (uint32_t)strlen(k1), 0);
    uint32_t h2 = murmurhash(k2, (uint32_t)strlen(k2), 42);
    if (h1 != 0xb6d99cf8U || h2 == 0) {
        printf("FAIL murmurhash h1=0x%08x h2=0x%08x\n", h1, h2);
        return 1;
    }
    printf("PASS murmurhash.c h1=0x%08x h2=0x%08x\n", h1, h2);
    return 0;
}
""",
    ),
    OSSProjectSpec(
        name="json.h",
        repo_url="https://github.com/sheredom/json.h.git",
        license_spdx="Unlicense",
        description="Single-header C/C++ JSON parser",
        upstream_sources=[],
        include_dirs=["."],
        extra_cflags=[],
        upstream_test_file=None,
        driver_c=r"""#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "json.h"

int main(void) {
    const char *src = "{\"tool\":\"unbin\",\"ver\":1,\"ok\":true}";
    struct json_value_s *root = json_parse(src, strlen(src));
    if (!root || root->type != json_type_object) {
        printf("FAIL json.h parse\n");
        return 1;
    }
    struct json_object_s *obj = json_value_as_object(root);
    if (!obj || obj->length != 3) {
        printf("FAIL json.h length\n");
        free(root);
        return 1;
    }
    printf("PASS json.h keys=%zu first=%s\n", obj->length, obj->start->name->string);
    free(root);
    return 0;
}
""",
    ),
]


def wilson_95(successes: int, total: int) -> Tuple[float, float]:
    if total == 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_repo(spec: OSSProjectSpec, cache_dir: Path) -> Tuple[Path, str]:
    repo_dir = cache_dir / spec.name
    if not (repo_dir / ".git").exists():
        if repo_dir.exists():
            shutil.rmtree(repo_dir)
        subprocess.run(
            ["git", "clone", "--depth", "1", spec.repo_url, str(repo_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
    commit = subprocess.check_output(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        text=True,
    ).strip()
    return repo_dir, commit


def count_external_stubs(output_dir: Path) -> int:
    globals_c = output_dir / "RecoveredProject" / "src" / "globals.c"
    if not globals_c.exists():
        return 0
    return globals_c.read_text(errors="replace").count("UNBIN_EXTERNAL_STUB")


def run_project(
    spec: OSSProjectSpec,
    cache_dir: Path,
    work_dir: Path,
    max_repairs: int,
    opt_flag: str = "-O2",
    strip_binary: bool = False,
    unbin_bin: Path = UNBIN_BIN,
) -> Dict:
    repo_dir, commit = ensure_repo(spec, cache_dir)
    profile_tag = opt_flag.lstrip("-") + ("_strip" if strip_binary else "")
    proj_work = work_dir / f"{spec.name}_{profile_tag}"
    proj_work.mkdir(parents=True, exist_ok=True)

    c_files: List[str] = [str(repo_dir / s) for s in spec.upstream_sources]
    if spec.upstream_test_file:
        c_files.append(str(repo_dir / spec.upstream_test_file))
    elif spec.driver_c:
        driver_path = proj_work / "driver.c"
        driver_path.write_text(spec.driver_c)
        c_files.append(str(driver_path))
    else:
        raise ValueError(f"Project {spec.name} has neither upstream_test_file nor driver_c")

    # Count upstream source LOC
    upstream_loc = 0
    for s in spec.upstream_sources:
        p = repo_dir / s
        if p.exists():
            upstream_loc += len(p.read_text(errors="replace").splitlines())

    orig_bin = proj_work / f"{spec.name}_orig"
    compile_cmd = ["clang", opt_flag, "-arch", "arm64"]
    for inc in spec.include_dirs:
        compile_cmd.extend(["-I", str(repo_dir / inc)])
    compile_cmd.extend(spec.extra_cflags)
    compile_cmd.extend(c_files)
    compile_cmd.extend(["-o", str(orig_bin)])

    comp_proc = subprocess.run(compile_cmd, capture_output=True, text=True)
    if comp_proc.returncode != 0:
        return {
            "project": spec.name,
            "profile": profile_tag,
            "repo_url": spec.repo_url,
            "commit": commit,
            "license_spdx": spec.license_spdx,
            "upstream_loc": upstream_loc,
            "status": "orig_compile_failed",
            "error": comp_proc.stderr[:600],
        }

    if strip_binary:
        strip_proc = subprocess.run(["strip", "-x", str(orig_bin)], capture_output=True, text=True)
        if strip_proc.returncode != 0:
            return {
                "project": spec.name,
                "profile": profile_tag,
                "repo_url": spec.repo_url,
                "commit": commit,
                "license_spdx": spec.license_spdx,
                "upstream_loc": upstream_loc,
                "status": "strip_failed",
                "error": strip_proc.stderr[:600],
            }

    # Run original binary to establish ground-truth upstream test output
    orig_run = subprocess.run([str(orig_bin)], capture_output=True, timeout=30)
    if orig_run.returncode != 0:
        return {
            "project": spec.name,
            "repo_url": spec.repo_url,
            "commit": commit,
            "license_spdx": spec.license_spdx,
            "upstream_loc": upstream_loc,
            "status": "orig_test_failed",
            "orig_exit_code": orig_run.returncode,
            "orig_stdout": orig_run.stdout[:400].decode("utf-8", errors="replace"),
            "orig_stderr": orig_run.stderr[:400].decode("utf-8", errors="replace"),
        }

    rec_out = proj_work / "recovered"
    t0 = time.monotonic()
    rec_proc = subprocess.run(
        [
            str(unbin_bin),
            "cli",
            "recover-build",
            "--binary",
            str(orig_bin),
            "--output-dir",
            str(rec_out),
            "--max-repairs",
            str(max_repairs),
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)

    rec_json: Dict = {}
    try:
        rec_json = json.loads(rec_proc.stdout)
    except Exception:
        rec_json = {"parse_error": rec_proc.stdout[:400], "stderr": rec_proc.stderr[:400]}

    ghidra_ok = bool(rec_json.get("ghidraOK", False))
    build_ok = bool(rec_json.get("buildOK", False))
    recovered_funcs = int(rec_json.get("recoveredFunctionCount", 0))
    user_total = int(rec_json.get("userFunctionTotal", recovered_funcs))
    failed_funcs = max(0, user_total - recovered_funcs)
    stubs = count_external_stubs(rec_out)
    zero_stub_build = build_ok and (stubs == 0)

    upstream_test_pass = False
    rec_exit_code: Optional[int] = None
    failure_reason = ""

    if not ghidra_ok:
        failure_reason = "ghidra_failed"
    elif not build_ok:
        failure_reason = "build_failed"
    else:
        proj_dir = rec_out / "RecoveredProject"
        built_bin = proj_dir / "build" / f"{spec.name}_orig"
        if not built_bin.exists():
            candidates = []
            for search_dir in [proj_dir / "build", proj_dir]:
                if search_dir.exists():
                    for p in search_dir.iterdir():
                        if p.is_file() and os.access(p, os.X_OK) and p.suffix not in {".sh", ".py"}:
                            candidates.append(p)
            if candidates:
                built_bin = candidates[0]
        if not built_bin.exists():
            failure_reason = "recovered_binary_missing"
        else:
            try:
                rr = subprocess.run([str(built_bin)], capture_output=True, timeout=30)
                rec_exit_code = rr.returncode
                if rr.returncode < 0:
                    failure_reason = f"runtime_crash_sig_{-rr.returncode}"
                elif rr.returncode != orig_run.returncode:
                    failure_reason = f"exit_code_mismatch_{rr.returncode}_vs_{orig_run.returncode}"
                elif rr.stdout != orig_run.stdout:
                    failure_reason = "stdout_mismatch"
                else:
                    upstream_test_pass = True
            except subprocess.TimeoutExpired:
                failure_reason = "runtime_timeout"

    return {
        "project": spec.name,
        "repo_url": spec.repo_url,
        "commit": commit,
        "license_spdx": spec.license_spdx,
        "description": spec.description,
        "upstream_loc": upstream_loc,
        "binary_bytes": orig_bin.stat().st_size,
        "binary_sha256": sha256_file(orig_bin),
        "ghidra_ok": ghidra_ok,
        "recovered_functions": recovered_funcs,
        "failed_functions": failed_funcs,
        "build_ok": build_ok,
        "external_stubs": stubs,
        "zero_stub_build": zero_stub_build,
        "upstream_test_pass": upstream_test_pass,
        "failure_reason": failure_reason,
        "rec_exit_code": rec_exit_code,
        "elapsed_ms": elapsed_ms,
        "build_diagnostics": str(rec_json.get("buildErrorsSummary", ""))[:500] if not build_ok else "",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Real OSS C projects Ghidra recovery + upstream test behavioral benchmark")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT)
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT)
    parser.add_argument("--unbin-bin", type=Path, default=UNBIN_BIN)
    parser.add_argument("--max-repairs", type=int, default=8)
    args = parser.parse_args()

    if not args.unbin_bin.exists():
        print(f"ERROR: Unbin binary not found at {args.unbin_bin}", file=sys.stderr)
        return 2

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    results: List[Dict] = []

    with tempfile.TemporaryDirectory(prefix="unbin-oss-upstream-bench-") as tmp:
        work_dir = Path(tmp)
        for spec in OSS_PROJECTS:
            print(f"[RUN] {spec.name} ({spec.license_spdx}) ...", flush=True)
            res = run_project(spec, args.cache_dir, work_dir, args.max_repairs, unbin_bin=args.unbin_bin)
            results.append(res)
            print(
                f"  -> ghidra={res.get('ghidra_ok')} build={res.get('build_ok')} "
                f"stubs={res.get('external_stubs')} upstream_pass={res.get('upstream_test_pass')} "
                f"reason={res.get('failure_reason', res.get('status', ''))} ({res.get('elapsed_ms', 0)} ms)",
                flush=True,
            )

    total = len(results)
    ghidra_passed = sum(1 for r in results if r.get("ghidra_ok"))
    build_passed = sum(1 for r in results if r.get("build_ok"))
    zero_stub_passed = sum(1 for r in results if r.get("zero_stub_build"))
    upstream_passed = sum(1 for r in results if r.get("upstream_test_pass"))
    total_rec_funcs = sum(int(r.get("recovered_functions", 0)) for r in results)
    total_fail_funcs = sum(int(r.get("failed_functions", 0)) for r in results)
    func_cov = (total_rec_funcs / (total_rec_funcs + total_fail_funcs)) if (total_rec_funcs + total_fail_funcs) > 0 else 0.0
    latencies = [float(r.get("elapsed_ms", 0.0)) for r in results if r.get("elapsed_ms")]

    source_fp = get_source_fingerprint()
    summary = {
        "benchmark": "real_oss_upstream_behavioral_equivalence",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source_fingerprint": source_fp,
        "unbin_bin": str(args.unbin_bin),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "total_projects": total,
        "ghidra_passed": ghidra_passed,
        "build_passed": build_passed,
        "build_rate": round(build_passed / total, 4) if total else 0.0,
        "build_wilson_95": [round(x, 4) for x in wilson_95(build_passed, total)],
        "zero_stub_build_passed": zero_stub_passed,
        "zero_stub_build_rate": round(zero_stub_passed / total, 4) if total else 0.0,
        "zero_stub_wilson_95": [round(x, 4) for x in wilson_95(zero_stub_passed, total)],
        "upstream_test_passed": upstream_passed,
        "upstream_test_pass_rate": round(upstream_passed / total, 4) if total else 0.0,
        "upstream_test_wilson_95": [round(x, 4) for x in wilson_95(upstream_passed, total)],
        "function_recovery_coverage": round(func_cov, 4),
        "median_elapsed_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "results": results,
    }

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")

    lines = [
        "# Real Open-Source C Projects Ghidra 12.2 Recovery & Upstream Test Behavioral Equivalence Benchmark (2026-11-28)",
        "",
        f"- **Generated At**: `{summary['generated_at']}`",
        f"- **Source Fingerprint**: `{source_fp}`",
        f"- **Unbin Binary**: `{args.unbin_bin}`",
        f"- **Host**: `{summary['host']['platform']}` (`{summary['host']['machine']}`)",
        f"- **Scope**: {total} legitimate MIT/BSD/Unlicense open-source C libraries compiled at `-O2` ARM64 Mach-O with upstream/real test suites, decompiled via Ghidra 12.2, recovered via `SourceProjectGenerator`, built standalone, and verified byte-for-byte against original test suite output (zero unauthorized third-party binary execution, zero remote model calls, zero GUI).",
        "",
        "## Summary Metrics",
        "",
        f"- **Ghidra 12.2 Decompilation**: `{ghidra_passed}/{total}` ({ghidra_passed/total*100:.1f}%)",
        f"- **Function Recovery Coverage**: `{total_rec_funcs}/{total_rec_funcs + total_fail_funcs}` ({func_cov*100:.1f}%)",
        f"- **Standalone Build (`make`)**: `{build_passed}/{total}` ({summary['build_rate']*100:.1f}%, Wilson 95% CI `[{summary['build_wilson_95'][0]*100:.1f}%, {summary['build_wilson_95'][1]*100:.1f}%]`)",
        f"- **Zero-Stub Standalone Build (`UNBIN_EXTERNAL_STUB=0`)**: `{zero_stub_passed}/{total}` ({summary['zero_stub_build_rate']*100:.1f}%, Wilson 95% CI `[{summary['zero_stub_wilson_95'][0]*100:.1f}%, {summary['zero_stub_wilson_95'][1]*100:.1f}%]`)",
        f"- **Upstream Test-Suite Behavioral Equivalence**: `{upstream_passed}/{total}` ({summary['upstream_test_pass_rate']*100:.1f}%, Wilson 95% CI `[{summary['upstream_test_wilson_95'][0]*100:.1f}%, {summary['upstream_test_wilson_95'][1]*100:.1f}%]`)",
        f"- **Median End-to-End Time**: `{summary['median_elapsed_ms']} ms`",
        "",
        "## Per-Project Results",
        "",
        "| Project | License | Pinned Commit | Upstream LOC | Ghidra | Build | Stubs | Upstream Test Pass | Failure Reason | Elapsed (ms) |",
        "| --- | --- | --- | ---: | :---: | :---: | ---: | :---: | --- | ---: |",
    ]
    for r in results:
        lines.append(
            f"| `{r['project']}` | `{r['license_spdx']}` | `{r.get('commit', '')[:12]}` | {r.get('upstream_loc', 0)} | "
            f"{'PASS' if r.get('ghidra_ok') else 'FAIL'} | {'PASS' if r.get('build_ok') else 'FAIL'} | "
            f"{r.get('external_stubs', '-')} | {'PASS' if r.get('upstream_test_pass') else 'FAIL'} | "
            f"`{r.get('failure_reason') or r.get('status') or 'ok'}` | {r.get('elapsed_ms', 0)} |"
        )
    lines.append("")
    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.write_text("\n".join(lines))

    print("\n=== SUMMARY ===")
    print(f"Ghidra: {ghidra_passed}/{total}")
    print(f"Build:  {build_passed}/{total} ({summary['build_rate']*100:.1f}%)")
    print(f"Zero-Stub Build: {zero_stub_passed}/{total} ({summary['zero_stub_build_rate']*100:.1f}%)")
    print(f"Upstream Test Pass: {upstream_passed}/{total} ({summary['upstream_test_pass_rate']*100:.1f}%)")
    print(f"JSON: {args.json_out}")
    print(f"MD:   {args.md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
