import Foundation

extension SourceProjectGenerator {
    /// Standard C/Ghidra typedef shims so Ghidra decompiler types compile cleanly under Apple clang.
    static let ghidraTypeShims = """
    #ifndef UNBIN_RECOVERED_H
    #define UNBIN_RECOVERED_H

    #include <stdint.h>
    #include <stdbool.h>
    #include <stddef.h>
    #include <stdarg.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <math.h>
    #include <errno.h>
    #include <assert.h>
    #include <setjmp.h>
    #include <time.h>
    #include <sys/stat.h>
    #include <sys/socket.h>
    #include <sys/un.h>
    #include <netinet/in.h>
    #include <unistd.h>

    typedef struct sockaddr sockaddr;
    typedef struct sockaddr_in sockaddr_in;
    typedef struct sockaddr_un sockaddr_un;
    typedef struct timespec timespec;
    typedef struct timeval timeval;

    /* Ghidra decompiler primitive type shims */
    typedef uint8_t  undefined;
    typedef uint8_t  undefined1;
    typedef uint16_t undefined2;
    typedef uint32_t undefined3;
    typedef uint32_t undefined4;
    typedef uint64_t undefined5;
    typedef uint64_t undefined6;
    typedef uint64_t undefined7;
    typedef uint64_t undefined8;
    typedef float    float4;
    typedef double   float8;
    typedef long double float10;
    typedef uint8_t  byte;
    typedef uint8_t  Bytef;
    typedef uint32_t uInt;
    typedef unsigned long uLong;
    typedef uint16_t ushort;
    typedef uint32_t uint;
    #if defined(__clang__) && __clang_major__ >= 14
    typedef unsigned _BitInt(24) uint3;
    typedef unsigned _BitInt(40) uint5;
    typedef unsigned _BitInt(48) uint6;
    typedef unsigned _BitInt(56) uint7;
    typedef signed _BitInt(24)   int3;
    typedef signed _BitInt(40)   int5;
    typedef signed _BitInt(48)   int6;
    typedef signed _BitInt(56)   int7;
    typedef unsigned _BitInt(72)  unkuint9;
    typedef unsigned _BitInt(80)  unkuint10;
    typedef unsigned _BitInt(88)  unkuint11;
    typedef unsigned _BitInt(96)  unkuint12;
    typedef unsigned _BitInt(104) unkuint13;
    typedef unsigned _BitInt(112) unkuint14;
    typedef unsigned _BitInt(120) unkuint15;
    typedef __uint128_t           unkuint16;
    typedef signed _BitInt(72)    unkint9;
    typedef signed _BitInt(80)    unkint10;
    typedef signed _BitInt(88)    unkint11;
    typedef signed _BitInt(96)    unkint12;
    typedef signed _BitInt(104)   unkint13;
    typedef signed _BitInt(112)   unkint14;
    typedef signed _BitInt(120)   unkint15;
    typedef __int128_t            unkint16;
    #else
    typedef uint32_t uint3;
    typedef uint64_t uint5;
    typedef uint64_t uint6;
    typedef uint64_t uint7;
    typedef int32_t  int3;
    typedef int64_t  int5;
    typedef int64_t  int6;
    typedef int64_t  int7;
    typedef __uint128_t unkuint9;
    typedef __uint128_t unkuint10;
    typedef __uint128_t unkuint11;
    typedef __uint128_t unkuint12;
    typedef __uint128_t unkuint13;
    typedef __uint128_t unkuint14;
    typedef __uint128_t unkuint15;
    typedef __uint128_t unkuint16;
    typedef __int128_t  unkint9;
    typedef __int128_t  unkint10;
    typedef __int128_t  unkint11;
    typedef __int128_t  unkint12;
    typedef __int128_t  unkint13;
    typedef __int128_t  unkint14;
    typedef __int128_t  unkint15;
    typedef __int128_t  unkint16;
    #endif
    typedef unkuint9  uint9;
    typedef unkuint10 uint10;
    typedef unkuint11 uint11;
    typedef unkuint12 uint12;
    typedef unkuint13 uint13;
    typedef unkuint14 uint14;
    typedef unkuint15 uint15;
    typedef unkuint16 uint16;
    typedef unsigned long ulong;
    typedef long long longlong;
    typedef unsigned long long ulonglong;
    typedef uint8_t  uchar;
    typedef int8_t   schar;
    typedef int16_t  sword;
    typedef int32_t  sdword;
    typedef int64_t  sqword;
    typedef uint16_t word;
    typedef uint32_t dword;
    typedef uint64_t qword;
    typedef __uint128_t undefined16;
    typedef int64_t code();
    typedef void _Unwind_Exception;
    typedef FILE __sFILE;

    /* ARM64 NEON 128-bit vector shims for Ghidra `undefined1 auVar[16]` sub-register accesses */
    typedef union {
        __uint128_t u128;
        uint8_t  u8[16];
        uint16_t u16[8];
        uint32_t u32[4];
        int32_t  i32[4];
        uint64_t u64[2];
        int64_t  i64[2];
        float    f32[4];
        double   f64[2];
        struct { int32_t _0_4_, _4_4_, _8_4_, _12_4_; };
        struct { int64_t _0_8_, _8_8_; };
        struct { uint16_t _0_2_, _2_2_, _4_2_, _6_2_, _8_2_, _10_2_, _12_2_, _14_2_; };
        struct { uint8_t _0_1_, _1_1_, _2_1_, _3_1_, _4_1_, _5_1_, _6_1_, _7_1_, _8_1_, _9_1_, _10_1_, _11_1_, _12_1_, _13_1_, _14_1_, _15_1_; };
    } unbin_vec16_t;

    typedef union {
        __uint128_t u128;
        uint8_t  u8[16];
        uint32_t u32[4];
        int32_t  i32[4];
        uint64_t u64[2];
        int64_t  i64[2];
        float    f32[4];
        double   f64[2];
        struct { float _0_4_, _4_4_, _8_4_, _12_4_; };
        struct { double _0_8_, _8_8_; };
    } unbin_fvec16_t;

    static inline unbin_fvec16_t unbin_neon_scvtf_vec(unbin_vec16_t v, int lane_bytes) {
        unbin_fvec16_t out;
        out.u128 = 0;
        if (lane_bytes == 8) {
            out.f64[0] = (double)v.i64[0];
            out.f64[1] = (double)v.i64[1];
        } else {
            for (int i = 0; i < 4; i++) out.f32[i] = (float)v.i32[i];
        }
        return out;
    }

    static inline unbin_fvec16_t unbin_neon_scvtf_fvec(unbin_fvec16_t v, int lane_bytes) {
        (void)lane_bytes;
        return v;
    }

    #ifndef NEON_scvtf
    #define NEON_scvtf(v, lane_bytes) _Generic((v), \
        unbin_fvec16_t: unbin_neon_scvtf_fvec, \
        default: unbin_neon_scvtf_vec)((v), (lane_bytes))
    #endif

    static inline unbin_fvec16_t unbin_neon_ucvtf_vec(unbin_vec16_t v, int lane_bytes) {
        unbin_fvec16_t out;
        out.u128 = 0;
        if (lane_bytes == 8) {
            out.f64[0] = (double)v.u64[0];
            out.f64[1] = (double)v.u64[1];
        } else {
            for (int i = 0; i < 4; i++) out.f32[i] = (float)v.u32[i];
        }
        return out;
    }

    static inline unbin_fvec16_t unbin_neon_ucvtf_fvec(unbin_fvec16_t v, int lane_bytes) {
        (void)lane_bytes;
        return v;
    }

    #ifndef NEON_ucvtf
    #define UNBIN_NEON_UCVTF_1(v) ((double)(v))
    #define UNBIN_NEON_UCVTF_2(v, lane_bytes) _Generic((v), \
        unbin_fvec16_t: unbin_neon_ucvtf_fvec, \
        default: unbin_neon_ucvtf_vec)((v), (lane_bytes))
    #define UNBIN_NEON_UCVTF_GET(_1, _2, NAME, ...) NAME
    #define NEON_ucvtf(...) UNBIN_NEON_UCVTF_GET(__VA_ARGS__, UNBIN_NEON_UCVTF_2, UNBIN_NEON_UCVTF_1)(__VA_ARGS__)
    #endif

    static inline unbin_fvec16_t NEON_fmov(uint64_t bits, int lane_bytes) {
        unbin_fvec16_t out;
        out.u128 = 0;
        if (lane_bytes == 8) {
            out.u64[0] = bits;
            out.u64[1] = bits;
        } else {
            uint32_t b32 = (uint32_t)bits;
            for (int i = 0; i < 4; i++) out.u32[i] = b32;
        }
        return out;
    }

    static inline unbin_vec16_t unbin_vec16_id(unbin_vec16_t v) { return v; }
    static inline unbin_vec16_t unbin_vec16_from_fvec(unbin_fvec16_t v) {
        unbin_vec16_t out;
        out.u128 = v.u128;
        return out;
    }
    static inline unbin_vec16_t unbin_vec16_from_u128(__uint128_t x) {
        unbin_vec16_t v;
        v.u128 = x;
        return v;
    }
    static inline unbin_vec16_t unbin_vec16_from_ptr(const void *p) {
        unbin_vec16_t v;
        memcpy(&v, p, 16);
        return v;
    }
    #define UNBIN_TO_VEC16(x) _Generic((x), \
        unbin_vec16_t: unbin_vec16_id, \
        unbin_fvec16_t: unbin_vec16_from_fvec, \
        __uint128_t: unbin_vec16_from_u128, \
        __int128: unbin_vec16_from_u128, \
        unsigned long long: unbin_vec16_from_u128, \
        long long: unbin_vec16_from_u128, \
        unsigned long: unbin_vec16_from_u128, \
        long: unbin_vec16_from_u128, \
        unsigned int: unbin_vec16_from_u128, \
        int: unbin_vec16_from_u128, \
        default: unbin_vec16_from_ptr)(x)

    static inline unbin_fvec16_t unbin_fvec16_id(unbin_fvec16_t v) { return v; }
    static inline unbin_fvec16_t unbin_fvec16_from_vec(unbin_vec16_t v) {
        unbin_fvec16_t out;
        out.u128 = v.u128;
        return out;
    }
    static inline unbin_fvec16_t unbin_fvec16_from_u128(__uint128_t x) {
        unbin_fvec16_t out;
        out.u128 = x;
        return out;
    }
    static inline double unbin_bits_to_double(uint64_t bits) {
        union { uint64_t u; double d; } v;
        v.u = bits;
        return v.d;
    }
    static inline void unbin_store_subreg(void *dst, size_t off, uint64_t val, size_t sz) {
        memcpy((uint8_t *)dst + off, &val, sz);
    }
    static inline unbin_fvec16_t unbin_fvec16_from_double(double d) {
        unbin_fvec16_t out;
        out.u128 = 0;
        out.f64[0] = d;
        return out;
    }
    #define UNBIN_TO_FVEC16(x) _Generic((x), \
        unbin_fvec16_t: unbin_fvec16_id, \
        unbin_vec16_t: unbin_fvec16_from_vec, \
        __uint128_t: unbin_fvec16_from_u128, \
        double: unbin_fvec16_from_double, \
        float: unbin_fvec16_from_double, \
        default: unbin_fvec16_from_u128)(x)

    static inline unbin_vec16_t unbin_neon_ext_impl(unbin_vec16_t vn, unbin_vec16_t vm, int index, int lane_bytes) {
        unbin_vec16_t out;
        int byte_off = (index * (lane_bytes > 0 ? lane_bytes : 1)) & 15;
        for (int i = 0; i < 16; i++) {
            int pos = byte_off + i;
            out.u8[i] = (pos < 16) ? vn.u8[pos] : vm.u8[pos - 16];
        }
        return out;
    }
    #ifndef NEON_ext
    #define NEON_ext(vn, vm, index, lane_bytes) unbin_neon_ext_impl(UNBIN_TO_VEC16(vn), UNBIN_TO_VEC16(vm), (index), (lane_bytes))
    #endif

    static inline unbin_vec16_t unbin_neon_smax_impl(unbin_vec16_t a, unbin_vec16_t b, int lane_bytes) {
        unbin_vec16_t out;
        out.u128 = 0;
        if (lane_bytes == 1) {
            for (int i = 0; i < 16; i++) { int8_t x = (int8_t)a.u8[i], y = (int8_t)b.u8[i]; out.u8[i] = (uint8_t)(x > y ? x : y); }
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 8; i++) { int16_t x = (int16_t)a.u16[i], y = (int16_t)b.u16[i]; out.u16[i] = (uint16_t)(x > y ? x : y); }
        } else if (lane_bytes == 8) {
            for (int i = 0; i < 2; i++) out.i64[i] = a.i64[i] > b.i64[i] ? a.i64[i] : b.i64[i];
        } else {
            for (int i = 0; i < 4; i++) out.i32[i] = a.i32[i] > b.i32[i] ? a.i32[i] : b.i32[i];
        }
        return out;
    }
    #ifndef NEON_smax
    #define NEON_smax(a, b, lane_bytes) unbin_neon_smax_impl(UNBIN_TO_VEC16(a), UNBIN_TO_VEC16(b), (lane_bytes))
    #endif

    static inline unbin_vec16_t unbin_neon_smin_impl(unbin_vec16_t a, unbin_vec16_t b, int lane_bytes) {
        unbin_vec16_t out;
        out.u128 = 0;
        if (lane_bytes == 1) {
            for (int i = 0; i < 16; i++) { int8_t x = (int8_t)a.u8[i], y = (int8_t)b.u8[i]; out.u8[i] = (uint8_t)(x < y ? x : y); }
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 8; i++) { int16_t x = (int16_t)a.u16[i], y = (int16_t)b.u16[i]; out.u16[i] = (uint16_t)(x < y ? x : y); }
        } else if (lane_bytes == 8) {
            for (int i = 0; i < 2; i++) out.i64[i] = a.i64[i] < b.i64[i] ? a.i64[i] : b.i64[i];
        } else {
            for (int i = 0; i < 4; i++) out.i32[i] = a.i32[i] < b.i32[i] ? a.i32[i] : b.i32[i];
        }
        return out;
    }
    #ifndef NEON_smin
    #define NEON_smin(a, b, lane_bytes) unbin_neon_smin_impl(UNBIN_TO_VEC16(a), UNBIN_TO_VEC16(b), (lane_bytes))
    #endif

    static inline uint64_t unbin_a64_tbl_impl(unbin_vec16_t dest, unbin_vec16_t t0, unbin_vec16_t t1, unbin_vec16_t t2, unbin_vec16_t t3, uint64_t idx) {
        (void)dest;
        const uint8_t *tables[4] = { t0.u8, t1.u8, t2.u8, t3.u8 };
        uint64_t out = 0;
        for (int i = 0; i < 8; i++) {
            uint8_t b = (uint8_t)((idx >> (i * 8)) & 0xFFU);
            uint8_t v = (b < 64) ? tables[b >> 4][b & 0x0F] : 0;
            out |= ((uint64_t)v) << (i * 8);
        }
        return out;
    }
    #ifndef a64_TBL
    #define a64_TBL(dest, t0, t1, t2, t3, idx) unbin_a64_tbl_impl(UNBIN_TO_VEC16(dest), UNBIN_TO_VEC16(t0), UNBIN_TO_VEC16(t1), UNBIN_TO_VEC16(t2), UNBIN_TO_VEC16(t3), (uint64_t)(idx))
    #endif

    static inline uint32_t unbin_lzcount32_impl(uint32_t v) {
        return v == 0 ? 32U : (uint32_t)__builtin_clz(v);
    }
    static inline uint64_t unbin_lzcount64_impl(uint64_t v) {
        return v == 0 ? 64ULL : (uint64_t)__builtin_clzll(v);
    }
    #ifndef LZCOUNT
    #define LZCOUNT(x) _Generic((x), \
        uint32_t: unbin_lzcount32_impl((uint32_t)(x)), \
        int32_t: unbin_lzcount32_impl((uint32_t)(x)), \
        default: unbin_lzcount64_impl((uint64_t)(x)))
    #endif

    static inline unbin_vec16_t unbin_neon_uqsub_impl(unbin_vec16_t a, unbin_vec16_t b, int lane_bytes) {
        unbin_vec16_t out;
        out.u128 = 0;
        if (lane_bytes == 1) {
            for (int i = 0; i < 16; i++) out.u8[i] = a.u8[i] > b.u8[i] ? (uint8_t)(a.u8[i] - b.u8[i]) : 0;
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 8; i++) out.u16[i] = a.u16[i] > b.u16[i] ? (uint16_t)(a.u16[i] - b.u16[i]) : 0;
        } else if (lane_bytes == 8) {
            for (int i = 0; i < 2; i++) out.u64[i] = a.u64[i] > b.u64[i] ? (a.u64[i] - b.u64[i]) : 0;
        } else {
            for (int i = 0; i < 4; i++) out.u32[i] = a.u32[i] > b.u32[i] ? (a.u32[i] - b.u32[i]) : 0;
        }
        return out;
    }
    #ifndef NEON_uqsub
    #define NEON_uqsub(a, b, lane_bytes) unbin_neon_uqsub_impl(UNBIN_TO_VEC16(a), UNBIN_TO_VEC16(b), (lane_bytes))
    #endif

    static inline unbin_vec16_t unbin_neon_umull_impl(unbin_vec16_t a, unbin_vec16_t b, int lane_bytes) {
        unbin_vec16_t out;
        out.u128 = 0;
        if (lane_bytes == 1) {
            for (int i = 0; i < 8; i++) out.u16[i] = (uint16_t)a.u8[i] * (uint16_t)b.u8[i];
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 4; i++) out.u32[i] = (uint32_t)a.u16[i] * (uint32_t)b.u16[i];
        } else {
            for (int i = 0; i < 2; i++) out.u64[i] = (uint64_t)a.u32[i] * (uint64_t)b.u32[i];
        }
        return out;
    }
    #ifndef NEON_umull
    #define NEON_umull(a, b, lane_bytes) unbin_neon_umull_impl(UNBIN_TO_VEC16(a), UNBIN_TO_VEC16(b), (lane_bytes))
    #endif

    static inline unbin_vec16_t unbin_neon_rev64_impl(unbin_vec16_t a, int lane_bytes) {
        unbin_vec16_t out;
        out.u128 = 0;
        if (lane_bytes == 1) {
            for (int h = 0; h < 2; h++) {
                for (int i = 0; i < 8; i++) out.u8[h * 8 + i] = a.u8[h * 8 + (7 - i)];
            }
        } else if (lane_bytes == 2) {
            for (int h = 0; h < 2; h++) {
                for (int i = 0; i < 4; i++) out.u16[h * 4 + i] = a.u16[h * 4 + (3 - i)];
            }
        } else {
            out.u32[0] = a.u32[1]; out.u32[1] = a.u32[0];
            out.u32[2] = a.u32[3]; out.u32[3] = a.u32[2];
        }
        return out;
    }
    #ifndef NEON_rev64
    #define NEON_rev64(a, lane_bytes) unbin_neon_rev64_impl(UNBIN_TO_VEC16(a), (lane_bytes))
    #endif

    static inline unbin_vec16_t unbin_neon_ushl_impl(unbin_vec16_t a, unbin_vec16_t b, int lane_bytes) {
        unbin_vec16_t out;
        out.u128 = 0;
        if (lane_bytes == 1) {
            for (int i = 0; i < 16; i++) {
                int8_t s = (int8_t)b.u8[i];
                if (s >= 8 || s <= -8) out.u8[i] = 0;
                else if (s >= 0) out.u8[i] = (uint8_t)(a.u8[i] << s);
                else out.u8[i] = (uint8_t)(a.u8[i] >> (-s));
            }
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 8; i++) {
                int8_t s = (int8_t)(b.u16[i] & 0xff);
                if (s >= 16 || s <= -16) out.u16[i] = 0;
                else if (s >= 0) out.u16[i] = (uint16_t)(a.u16[i] << s);
                else out.u16[i] = (uint16_t)(a.u16[i] >> (-s));
            }
        } else if (lane_bytes == 8) {
            for (int i = 0; i < 2; i++) {
                int8_t s = (int8_t)(b.u64[i] & 0xff);
                if (s >= 64 || s <= -64) out.u64[i] = 0;
                else if (s >= 0) out.u64[i] = a.u64[i] << s;
                else out.u64[i] = a.u64[i] >> (-s);
            }
        } else {
            for (int i = 0; i < 4; i++) {
                int8_t s = (int8_t)(b.u32[i] & 0xff);
                if (s >= 32 || s <= -32) out.u32[i] = 0;
                else if (s >= 0) out.u32[i] = a.u32[i] << s;
                else out.u32[i] = a.u32[i] >> (-s);
            }
        }
        return out;
    }
    #ifndef NEON_ushl
    #define NEON_ushl(a, b, lane_bytes) unbin_neon_ushl_impl(UNBIN_TO_VEC16(a), UNBIN_TO_VEC16(b), (lane_bytes))
    #endif

    static inline unbin_vec16_t unbin_neon_umax_impl(unbin_vec16_t a, unbin_vec16_t b, int lane_bytes) {
        unbin_vec16_t out;
        out.u128 = 0;
        if (lane_bytes == 1) {
            for (int i = 0; i < 16; i++) out.u8[i] = a.u8[i] > b.u8[i] ? a.u8[i] : b.u8[i];
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 8; i++) out.u16[i] = a.u16[i] > b.u16[i] ? a.u16[i] : b.u16[i];
        } else if (lane_bytes == 8) {
            for (int i = 0; i < 2; i++) out.u64[i] = a.u64[i] > b.u64[i] ? a.u64[i] : b.u64[i];
        } else {
            for (int i = 0; i < 4; i++) out.u32[i] = a.u32[i] > b.u32[i] ? a.u32[i] : b.u32[i];
        }
        return out;
    }
    #ifndef NEON_umax
    #define NEON_umax(a, b, lane_bytes) unbin_neon_umax_impl(UNBIN_TO_VEC16(a), UNBIN_TO_VEC16(b), (lane_bytes))
    #endif

    static inline unbin_vec16_t unbin_neon_umin_impl(unbin_vec16_t a, unbin_vec16_t b, int lane_bytes) {
        unbin_vec16_t out;
        out.u128 = 0;
        if (lane_bytes == 1) {
            for (int i = 0; i < 16; i++) out.u8[i] = a.u8[i] < b.u8[i] ? a.u8[i] : b.u8[i];
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 8; i++) out.u16[i] = a.u16[i] < b.u16[i] ? a.u16[i] : b.u16[i];
        } else if (lane_bytes == 8) {
            for (int i = 0; i < 2; i++) out.u64[i] = a.u64[i] < b.u64[i] ? a.u64[i] : b.u64[i];
        } else {
            for (int i = 0; i < 4; i++) out.u32[i] = a.u32[i] < b.u32[i] ? a.u32[i] : b.u32[i];
        }
        return out;
    }
    #ifndef NEON_umin
    #define NEON_umin(a, b, lane_bytes) unbin_neon_umin_impl(UNBIN_TO_VEC16(a), UNBIN_TO_VEC16(b), (lane_bytes))
    #endif

    static inline uint64_t unbin_neon_umaxv_impl(unbin_vec16_t a, int lane_bytes) {
        uint64_t best = 0;
        if (lane_bytes == 1) {
            for (int i = 0; i < 16; i++) if (a.u8[i] > best) best = a.u8[i];
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 8; i++) if (a.u16[i] > best) best = a.u16[i];
        } else if (lane_bytes == 8) {
            for (int i = 0; i < 2; i++) if (a.u64[i] > best) best = a.u64[i];
        } else {
            for (int i = 0; i < 4; i++) if (a.u32[i] > best) best = a.u32[i];
        }
        return best;
    }
    #ifndef NEON_umaxv
    #define UNBIN_NEON_UMAXV_1(a) unbin_neon_umaxv_impl(UNBIN_TO_VEC16(a), 1)
    #define UNBIN_NEON_UMAXV_2(a, lb) unbin_neon_umaxv_impl(UNBIN_TO_VEC16(a), (lb))
    #define UNBIN_NEON_UMAXV_GET(_1, _2, NAME, ...) NAME
    #define NEON_umaxv(...) UNBIN_NEON_UMAXV_GET(__VA_ARGS__, UNBIN_NEON_UMAXV_2, UNBIN_NEON_UMAXV_1)(__VA_ARGS__)
    #endif

    static inline uint64_t unbin_neon_uminv_impl(unbin_vec16_t a, int lane_bytes) {
        uint64_t best = UINT64_MAX;
        if (lane_bytes == 1) {
            for (int i = 0; i < 16; i++) if (a.u8[i] < best) best = a.u8[i];
        } else if (lane_bytes == 2) {
            for (int i = 0; i < 8; i++) if (a.u16[i] < best) best = a.u16[i];
        } else if (lane_bytes == 8) {
            for (int i = 0; i < 2; i++) if (a.u64[i] < best) best = a.u64[i];
        } else {
            for (int i = 0; i < 4; i++) if (a.u32[i] < best) best = a.u32[i];
        }
        return best;
    }
    #ifndef NEON_uminv
    #define UNBIN_NEON_UMINV_1(a) unbin_neon_uminv_impl(UNBIN_TO_VEC16(a), 1)
    #define UNBIN_NEON_UMINV_2(a, lb) unbin_neon_uminv_impl(UNBIN_TO_VEC16(a), (lb))
    #define UNBIN_NEON_UMINV_GET(_1, _2, NAME, ...) NAME
    #define NEON_uminv(...) UNBIN_NEON_UMINV_GET(__VA_ARGS__, UNBIN_NEON_UMINV_2, UNBIN_NEON_UMINV_1)(__VA_ARGS__)
    #endif

    #ifndef Hint_Prefetch
    #define Hint_Prefetch(...) ((void)0)
    #endif

    /* Common Ghidra intrinsic helpers */
    #ifndef CONCAT11
    #define CONCAT11(hi, lo) ((uint16_t)((((uint16_t)(uint8_t)(hi)) << 8) | ((uint16_t)(uint8_t)(lo))))
    #endif
    #ifndef CONCAT22
    #define CONCAT22(hi, lo) ((uint32_t)((((uint32_t)(uint16_t)(hi)) << 16) | ((uint32_t)(uint16_t)(lo))))
    #endif
    #ifndef CONCAT13
    #define CONCAT13(hi, lo) ((uint32_t)((((uint32_t)(uint8_t)(hi)) << 24) | (((uint32_t)(lo)) & 0xFFFFFFU)))
    #endif
    #ifndef CONCAT31
    #define CONCAT31(hi, lo) ((uint32_t)(((((uint32_t)(hi)) & 0xFFFFFFU) << 8) | ((uint32_t)(uint8_t)(lo))))
    #endif
    #ifndef CONCAT21
    #define CONCAT21(hi, lo) ((uint32_t)(((((uint32_t)(uint16_t)(hi)) & 0xFFFFU) << 8) | ((uint32_t)(uint8_t)(lo))))
    #endif
    #ifndef CONCAT41
    #define CONCAT41(hi, lo) ((uint64_t)((((uint64_t)(uint32_t)(hi)) << 8) | ((uint64_t)(uint8_t)(lo))))
    #endif
    #ifndef CONCAT51
    #define CONCAT51(hi, lo) ((uint64_t)(((((uint64_t)(hi)) & 0x000000FFFFFFFFFFULL) << 8) | ((uint64_t)(uint8_t)(lo))))
    #endif
    #ifndef CONCAT61
    #define CONCAT61(hi, lo) ((uint64_t)(((((uint64_t)(hi)) & 0x0000FFFFFFFFFFFFULL) << 8) | ((uint64_t)(uint8_t)(lo))))
    #endif
    #ifndef CONCAT15
    #define CONCAT15(hi, lo) ((uint64_t)((((uint64_t)(uint8_t)(hi)) << 40) | (((uint64_t)(lo)) & 0x000000FFFFFFFFFFULL)))
    #endif
    #ifndef CONCAT16
    #define CONCAT16(hi, lo) ((uint64_t)((((uint64_t)(uint8_t)(hi)) << 48) | (((uint64_t)(lo)) & 0x0000FFFFFFFFFFFFULL)))
    #endif
    #ifndef CONCAT12
    #define CONCAT12(hi, lo) ((uint32_t)((((uint32_t)(uint8_t)(hi)) << 16) | ((uint32_t)(uint16_t)(lo))))
    #endif
    #ifndef CONCAT14
    #define CONCAT14(hi, lo) ((uint64_t)((((uint64_t)(uint8_t)(hi)) << 32) | ((uint64_t)(uint32_t)(lo))))
    #endif
    #ifndef CONCAT23
    #define CONCAT23(hi, lo) ((uint64_t)((((uint64_t)(uint16_t)(hi)) << 24) | (((uint64_t)(lo)) & 0x00FFFFFFULL)))
    #endif
    #ifndef CONCAT32
    #define CONCAT32(hi, lo) ((uint64_t)(((((uint64_t)(hi)) & 0x00FFFFFFULL) << 16) | ((uint64_t)(uint16_t)(lo))))
    #endif
    #ifndef CONCAT34
    #define CONCAT34(hi, lo) ((uint64_t)(((((uint64_t)(hi)) & 0x00FFFFFFULL) << 32) | ((uint64_t)(uint32_t)(lo))))
    #endif
    #ifndef CONCAT43
    #define CONCAT43(hi, lo) ((uint64_t)((((uint64_t)(uint32_t)(hi)) << 24) | (((uint64_t)(lo)) & 0x00FFFFFFULL)))
    #endif
    #ifndef CONCAT35
    #define CONCAT35(hi, lo) ((uint64_t)(((((uint64_t)(hi)) & 0x00FFFFFFULL) << 40) | (((uint64_t)(lo)) & 0x000000FFFFFFFFFFULL)))
    #endif
    #ifndef CONCAT53
    #define CONCAT53(hi, lo) ((uint64_t)(((((uint64_t)(hi)) & 0x000000FFFFFFFFFFULL) << 24) | (((uint64_t)(lo)) & 0x00FFFFFFULL)))
    #endif
    #ifndef CONCAT24
    #define CONCAT24(hi, lo) ((uint64_t)((((uint64_t)(uint16_t)(hi)) << 32) | ((uint64_t)(uint32_t)(lo))))
    #endif
    #ifndef CONCAT42
    #define CONCAT42(hi, lo) ((uint64_t)((((uint64_t)(uint32_t)(hi)) << 16) | ((uint64_t)(uint16_t)(lo))))
    #endif
    #ifndef CONCAT17
    #define CONCAT17(hi, lo) ((uint64_t)((((uint64_t)(uint8_t)(hi)) << 56) | (((uint64_t)(lo)) & 0x00FFFFFFFFFFFFFFULL)))
    #endif
    #ifndef CONCAT71
    #define CONCAT71(hi, lo) ((uint64_t)(((((uint64_t)(hi)) & 0x00FFFFFFFFFFFFFFULL) << 8) | ((uint64_t)(uint8_t)(lo))))
    #endif
    #ifndef CONCAT26
    #define CONCAT26(hi, lo) ((uint64_t)((((uint64_t)(uint16_t)(hi)) << 48) | (((uint64_t)(lo)) & 0x0000FFFFFFFFFFFFULL)))
    #endif
    #ifndef CONCAT62
    #define CONCAT62(hi, lo) ((uint64_t)(((((uint64_t)(hi)) & 0x0000FFFFFFFFFFFFULL) << 16) | ((uint64_t)(uint16_t)(lo))))
    #endif
    #ifndef CONCAT88
    #define CONCAT88(hi, lo) ((unsigned __int128)((((unsigned __int128)(uint64_t)(hi)) << 64) | ((unsigned __int128)(uint64_t)(lo))))
    #endif
    #ifndef CONCAT81
    #define CONCAT81(hi, lo) ((unsigned __int128)((((unsigned __int128)(uint64_t)(hi)) << 8) | ((unsigned __int128)(uint8_t)(lo))))
    #endif
    #ifndef CONCAT18
    #define CONCAT18(hi, lo) ((unsigned __int128)((((unsigned __int128)(uint8_t)(hi)) << 64) | ((unsigned __int128)(uint64_t)(lo))))
    #endif
    #ifndef CONCAT84
    #define CONCAT84(hi, lo) ((unsigned __int128)((((unsigned __int128)(uint64_t)(hi)) << 32) | ((unsigned __int128)(uint32_t)(lo))))
    #endif
    #ifndef CONCAT48
    #define CONCAT48(hi, lo) ((unsigned __int128)((((unsigned __int128)(uint32_t)(hi)) << 64) | ((unsigned __int128)(uint64_t)(lo))))
    #endif
    #ifndef CONCAT78
    #define CONCAT78(hi, lo) ((unsigned __int128)(((((unsigned __int128)(uint64_t)(hi)) & ((unsigned __int128)0x00FFFFFFFFFFFFFFULL)) << 64) | ((unsigned __int128)(uint64_t)(lo))))
    #endif
    #ifndef CONCAT87
    #define CONCAT87(hi, lo) ((unsigned __int128)((((unsigned __int128)(uint64_t)(hi)) << 56) | (((unsigned __int128)(uint64_t)(lo)) & ((unsigned __int128)0x00FFFFFFFFFFFFFFULL))))
    #endif
    static inline uint32_t unbin_bits32_f32(float v) {
        uint32_t bits;
        memcpy(&bits, &v, sizeof(bits));
        return bits;
    }
    static inline uint32_t unbin_bits32_u32(uint32_t v) { return v; }
    #ifndef UNBIN_BITS32
    #define UNBIN_BITS32(x) _Generic((x), float: unbin_bits32_f32, default: unbin_bits32_u32)(x)
    #endif
    #ifndef CONCAT44
    #define CONCAT44(hi, lo) ((((uint64_t)UNBIN_BITS32(hi)) << 32) | ((uint64_t)UNBIN_BITS32(lo)))
    #endif
    #ifndef SUB21
    #define SUB21(val, off) ((uint8_t)(((uint16_t)(val)) >> ((off) * 8)))
    #endif
    #ifndef SUB41
    #define SUB41(val, off) ((uint8_t)(((uint32_t)(val)) >> ((off) * 8)))
    #endif
    #ifndef SUB42
    #define SUB42(val, off) ((uint16_t)(((uint32_t)(val)) >> ((off) * 8)))
    #endif
    #ifndef SUB81
    #define SUB81(val, off) ((uint8_t)(((uint64_t)(val)) >> ((off) * 8)))
    #endif
    #ifndef SUB82
    #define SUB82(val, off) ((uint16_t)(((uint64_t)(val)) >> ((off) * 8)))
    #endif
    #ifndef SUB84
    #define SUB84(val, off) ((uint32_t)(((uint64_t)(val)) >> ((off) * 8)))
    #endif
    #ifndef SUB164
    #define SUB164(val, off) ((uint32_t)(((__uint128_t)(val)) >> ((off) * 8)))
    #endif
    #ifndef SUB168
    #define SUB168(val, off) ((uint64_t)(((__uint128_t)(val)) >> ((off) * 8)))
    #endif
    #ifndef SEXT14
    #define SEXT14(val) ((int32_t)(int8_t)(val))
    #endif
    #ifndef SEXT24
    #define SEXT24(val) ((int32_t)(int16_t)(val))
    #endif
    #ifndef SEXT18
    #define SEXT18(val) ((int64_t)(int8_t)(val))
    #endif
    #ifndef SEXT28
    #define SEXT28(val) ((int64_t)(int16_t)(val))
    #endif
    #ifndef SEXT48
    #define SEXT48(val) ((int64_t)(int32_t)(val))
    #endif
    #ifndef ZEXT14
    #define ZEXT14(val) ((uint32_t)(uint8_t)(val))
    #endif
    #ifndef ZEXT24
    #define ZEXT24(val) ((uint32_t)(uint16_t)(val))
    #endif
    #ifndef ZEXT18
    #define ZEXT18(val) ((uint64_t)(uint8_t)(val))
    #endif
    #ifndef ZEXT28
    #define ZEXT28(val) ((uint64_t)(uint16_t)(val))
    #endif
    #ifndef ZEXT48
    #define ZEXT48(val) ((uint64_t)(uint32_t)(val))
    #endif
    #ifndef SEXT116
    #define SEXT116(val) ((__int128_t)(int8_t)(val))
    #endif
    #ifndef SEXT216
    #define SEXT216(val) ((__int128_t)(int16_t)(val))
    #endif
    #ifndef SEXT416
    #define SEXT416(val) ((__int128_t)(int32_t)(val))
    #endif
    #ifndef SEXT816
    #define SEXT816(val) ((__int128_t)(int64_t)(val))
    #endif
    #ifndef ZEXT116
    #define ZEXT116(val) ((__uint128_t)(uint8_t)(val))
    #endif
    #ifndef ZEXT216
    #define ZEXT216(val) ((__uint128_t)(uint16_t)(val))
    #endif
    #ifndef ZEXT416
    #define ZEXT416(val) ((__uint128_t)(uint32_t)(val))
    #endif
    #ifndef ZEXT816
    #define ZEXT816(val) ((__uint128_t)(uint64_t)(val))
    #endif
    #ifndef CARRY4
    #define CARRY4(a, b) ((uint32_t)(a) > UINT32_MAX - (uint32_t)(b))
    #endif
    #ifndef CARRY8
    #define CARRY8(a, b) ((uint64_t)(a) > UINT64_MAX - (uint64_t)(b))
    #endif
    #ifndef SCARRY4
    #define SCARRY4(a, b) ((((int32_t)(b) > 0) && ((int32_t)(a) > INT32_MAX - (int32_t)(b))) || (((int32_t)(b) < 0) && ((int32_t)(a) < INT32_MIN - (int32_t)(b))))
    #endif
    #ifndef SCARRY8
    #define SCARRY8(a, b) ((((int64_t)(b) > 0) && ((int64_t)(a) > INT64_MAX - (int64_t)(b))) || (((int64_t)(b) < 0) && ((int64_t)(a) < INT64_MIN - (int64_t)(b))))
    #endif
    #ifndef SBORROW4
    #define SBORROW4(a, b) ((((int32_t)(b) > 0) && ((int32_t)(a) < INT32_MIN + (int32_t)(b))) || (((int32_t)(b) < 0) && ((int32_t)(a) > INT32_MAX + (int32_t)(b))))
    #endif
    #ifndef SBORROW8
    #define SBORROW8(a, b) ((((int64_t)(b) > 0) && ((int64_t)(a) < INT64_MIN + (int64_t)(b))) || (((int64_t)(b) < 0) && ((int64_t)(a) > INT64_MAX + (int64_t)(b))))
    #endif
    #ifndef ROR4
    #define ROR4(val, r) ((((uint32_t)(val)) >> ((unsigned int)(r) & 31U)) | (((uint32_t)(val)) << ((32U - ((unsigned int)(r) & 31U)) & 31U)))
    #endif
    #ifndef ROL4
    #define ROL4(val, r) ((((uint32_t)(val)) << ((unsigned int)(r) & 31U)) | (((uint32_t)(val)) >> ((32U - ((unsigned int)(r) & 31U)) & 31U)))
    #endif
    #ifndef ROR8
    #define ROR8(val, r) ((((uint64_t)(val)) >> ((unsigned int)(r) & 63U)) | (((uint64_t)(val)) << ((64U - ((unsigned int)(r) & 63U)) & 63U)))
    #endif
    #ifndef ROL8
    #define ROL8(val, r) ((((uint64_t)(val)) << ((unsigned int)(r) & 63U)) | (((uint64_t)(val)) >> ((64U - ((unsigned int)(r) & 63U)) & 63U)))
    #endif
    /* Ghidra ARM64 scalar floating-point intrinsic macros */
    #ifndef ABS
    #define ABS(x) fabs((double)(x))
    #endif
    #ifndef SQRT
    #define SQRT(x) sqrt((double)(x))
    #endif
    #ifndef FLOOR
    #define FLOOR(x) floor((double)(x))
    #endif
    #ifndef CEIL
    #define CEIL(x) ceil((double)(x))
    #endif
    #ifndef ROUND
    #define ROUND(x) round((double)(x))
    #endif
    #ifndef TRUNC
    #define TRUNC(x) trunc((double)(x))
    #endif
    #ifdef NAN
    #undef NAN
    #endif
    #define NAN(x) isnan((double)(x))

    /* Stack-canary and macOS fortified-libc (-O2 _FORTIFY_SOURCE) runtime shims */
    static long unbin_stack_chk_guard_slot = 0x5a5a5a5a5a5a5a5aLL;
    #ifndef ___stack_chk_fail
    #define ___stack_chk_fail(...) abort()
    #endif
    #ifndef ___snprintf_chk
    #define ___snprintf_chk __snprintf_chk
    #endif
    #ifndef ___sprintf_chk
    #define ___sprintf_chk __sprintf_chk
    #endif
    #ifndef ___vsnprintf_chk
    #define ___vsnprintf_chk __vsnprintf_chk
    #endif
    #ifndef ___vsprintf_chk
    #define ___vsprintf_chk __vsprintf_chk
    #endif
    #ifndef ___memcpy_chk
    #define ___memcpy_chk __memcpy_chk
    #endif
    #ifndef ___memmove_chk
    #define ___memmove_chk __memmove_chk
    #endif
    #ifndef ___memset_chk
    #define ___memset_chk __memset_chk
    #endif
    #ifndef ___strcpy_chk
    #define ___strcpy_chk __strcpy_chk
    #endif
    #ifndef ___strncpy_chk
    #define ___strncpy_chk __strncpy_chk
    #endif
    #ifndef ___strcat_chk
    #define ___strcat_chk __strcat_chk
    #endif
    #ifndef ___strncat_chk
    #define ___strncat_chk __strncat_chk
    #endif
    #ifndef ___strlcpy_chk
    #define ___strlcpy_chk __strlcpy_chk
    #endif
    #ifndef ___strlcat_chk
    #define ___strlcat_chk __strlcat_chk
    #endif
    #ifndef LOAcquire
    #define LOAcquire() __sync_synchronize()
    #endif
    #ifndef LORelease
    #define LORelease() __sync_synchronize()
    #endif
    #ifndef builtin_memcpy
    #define builtin_memcpy(dst, src, n) memcpy((void *)(dst), (const void *)(src), (size_t)(n))
    #endif
    #ifndef builtin_memmove
    #define builtin_memmove(dst, src, n) memmove((void *)(dst), (const void *)(src), (size_t)(n))
    #endif
    #ifndef builtin_memset
    #define builtin_memset(dst, c, n) memset((void *)(dst), (int)(c), (size_t)(n))
    #endif
    #ifndef builtin_strncpy
    #define builtin_strncpy(dst, src, n) strncpy((char *)(dst), (const char *)(src), (size_t)(n))
    #endif

    """

    /// Classifies discovered functions into recoverable user functions and categorized skip records,
    /// explicitly separating system stubs/thunks from encrypted/unreadable code, decompilation failures,
    /// and fatal decompiler warnings.
    static func classifyFunctions(
        from analysis: GhidraResult,
        encrypted: Bool = false
    ) -> (recoverable: [GhidraFunction], skipped: [GhidraFunction], skippedRecords: [SkippedFunctionRecord], summary: RecoveryCoverageSummary) {
        var recoverable: [GhidraFunction] = []
        var skipped: [GhidraFunction] = []
        var skippedRecords: [SkippedFunctionRecord] = []

        var systemStubCount = 0
        var encryptedCount = 0
        var decompileFailedCount = 0
        var fatalWarningCount = 0
        let filteredOutCount = 0

        for fn in analysis.functions {
            let trimmed = fn.pseudocode.trimmingCharacters(in: .whitespacesAndNewlines)
            let lowerName = fn.name.lowercased()
            let isInternalDecompiledThunk: Bool = {
                guard fn.thunk,
                      fn.decompilationStatus == "decompiled",
                      !trimmed.isEmpty,
                      !lowerName.hasPrefix("___"),
                      !lowerName.hasPrefix("__dyld"),
                      !lowerName.hasPrefix("__stub"),
                      !lowerName.hasPrefix("dyld_stub"),
                      !trimmed.contains("objc_msgSend") else {
                    return false
                }
                let nonEmptyLines = trimmed.components(separatedBy: .newlines)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty }
                let bareName = fn.name.hasPrefix("_") ? String(fn.name.dropFirst()) : fn.name
                let bodyLines: ArraySlice<String> = {
                    if let braceIdx = nonEmptyLines.firstIndex(where: { $0.contains("{") }) {
                        return nonEmptyLines.dropFirst(braceIdx + 1)
                    }
                    return nonEmptyLines.dropFirst()
                }()
                let callsSelf = bodyLines.contains {
                    $0.contains("\(fn.name)(")
                        || $0.contains("\(bareName)(")
                        || $0.contains("PTR_\(fn.name)_")
                        || $0.contains("PTR_\(bareName)_")
                        || $0.contains("PTR__\(bareName)_")
                }
                if callsSelf {
                    return false
                }
                if trimmed.contains("Could not recover jumptable") {
                    // Allow clean user tail-call wrappers (e.g. `heatshrink_decoder_free` -> `b _free`
                    // or `toml_free` -> indirect tail-call through `_ppfree`) that are not switch tables.
                    return (trimmed.contains("(*(code *)PTR_") || trimmed.contains("Treating indirect jump as call"))
                        && !trimmed.contains("switch")
                }
                if nonEmptyLines.count >= 6 {
                    return true
                }
                return nonEmptyLines.count >= 3
            }()
            let isSystemStub = (fn.thunk && !isInternalDecompiledThunk)
                || lowerName.hasPrefix("___")
                || lowerName.hasPrefix("__dyld")
                || lowerName.hasPrefix("__stub")
                || lowerName.hasPrefix("dyld_stub")

            if isSystemStub {
                systemStubCount += 1
                skipped.append(fn)
                skippedRecords.append(SkippedFunctionRecord(
                    name: fn.name,
                    address: fn.entryAddress,
                    reason: .systemThunkOrStub,
                    detail: fn.thunk ? "Ghidra thunk / external trampoline" : "Runtime/dyld stub symbol"
                ))
            } else if encrypted {
                encryptedCount += 1
                skipped.append(fn)
                skippedRecords.append(SkippedFunctionRecord(
                    name: fn.name,
                    address: fn.entryAddress,
                    reason: .encryptedUnreadable,
                    detail: "Mach-O cryptid=1 encrypted code region; static decompilation is unreliable and suppressed."
                ))
            } else if fn.decompilationStatus != "decompiled" || trimmed.isEmpty {
                decompileFailedCount += 1
                skipped.append(fn)
                let statusDesc = fn.decompilationStatus.isEmpty ? "empty_pseudocode" : fn.decompilationStatus
                skippedRecords.append(SkippedFunctionRecord(
                    name: fn.name,
                    address: fn.entryAddress,
                    reason: .decompilationFailed,
                    detail: "Decompilation status '\(statusDesc)' or empty pseudocode."
                ))
            } else if GhidraQualityAssessment.hasFatalDecompilerWarning(fn.pseudocode) {
                fatalWarningCount += 1
                skipped.append(fn)
                skippedRecords.append(SkippedFunctionRecord(
                    name: fn.name,
                    address: fn.entryAddress,
                    reason: .fatalDecompilerWarning,
                    detail: "Ghidra emitted fatal disassembly/decompiler warnings."
                ))
            } else {
                recoverable.append(fn)
            }
        }

        let userTotal = recoverable.count + encryptedCount + decompileFailedCount + fatalWarningCount + filteredOutCount
        let coverage = userTotal > 0 ? Double(recoverable.count) / Double(userTotal) : 0.0
        let completeness: RecoveryArtifactCompleteness
        if encrypted || recoverable.isEmpty {
            completeness = .staticInvestigationOnly
        } else if (decompileFailedCount + fatalWarningCount + filteredOutCount) > 0 {
            completeness = .partialRecovery
        } else {
            completeness = .fullProject
        }

        let summary = RecoveryCoverageSummary(
            totalDiscoveredFunctions: analysis.functions.count,
            recoveredFunctionCount: recoverable.count,
            systemThunkOrStubCount: systemStubCount,
            encryptedUnreadableCount: encryptedCount,
            decompilationFailedCount: decompileFailedCount,
            fatalDecompilerWarningCount: fatalWarningCount,
            filteredOutCount: filteredOutCount,
            userFunctionTotal: userTotal,
            userFunctionCoverage: coverage,
            encryptedTarget: encrypted,
            artifactCompleteness: completeness
        )
        return (recoverable, skipped, skippedRecords, summary)
    }

    /// Selects user-level decompiled functions (excluding thunks, stubs, dyld/runtime helpers).
    static func selectRecoverableFunctions(from analysis: GhidraResult) -> (recoverable: [GhidraFunction], skipped: [GhidraFunction]) {
        let classified = classifyFunctions(from: analysis, encrypted: false)
        return (classified.recoverable, classified.skipped)
    }

    /// Normalizes Ghidra C pseudocode so it compiles cleanly under Apple clang on macOS ARM64:
    /// - Strips Mach-O leading underscore from user function names (e.g. `_main` -> `main`, `_helper` -> `helper`).
    /// - Replaces Ghidra-specific calling-convention annotations (`__cdecl`, `__stdcall`, etc.).
    /// - Fixes `entry(` -> `main(` if needed.
    static func normalizePseudocode(_ code: String, symbolMap: [String: String]) -> String {
        var result = code
        // Remove MSVC/Ghidra calling convention annotations if present
        for token in ["__cdecl ", "__stdcall ", "__fastcall ", "__thiscall "] {
            result = result.replacingOccurrences(of: token, with: "")
        }
        // Deduplicate identical Ghidra label definitions (e.g. `joined_r0x...:` emitted twice at -O3)
        do {
            var seenLabels = Set<String>()
            var dedupLines: [String] = []
            let labelRegex = try? NSRegularExpression(pattern: #"^\s*(joined_r0x[0-9A-Fa-f]+|LAB_[0-9A-Fa-f]+|code_r0x[0-9A-Fa-f]+)\s*:\s*$"#)
            for line in result.components(separatedBy: "\n") {
                if let regex = labelRegex,
                   let m = regex.firstMatch(in: line, range: NSRange(line.startIndex..<line.endIndex, in: line)),
                   let lr = Range(m.range(at: 1), in: line) {
                    let lbl = String(line[lr])
                    if !seenLabels.insert(lbl).inserted {
                        dedupLines.append("/* duplicate label removed: \(lbl) */")
                        continue
                    }
                }
                dedupLines.append(line)
            }
            result = dedupLines.joined(separator: "\n")
        }
        // Replace Mach-O leading underscore identifiers for known recovered symbols
        for (original, normalized) in symbolMap.sorted(by: { $0.key.count > $1.key.count }) where original != normalized {
            let pattern = "\\b\(NSRegularExpression.escapedPattern(for: original))\\b"
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(result.startIndex..<result.endIndex, in: result)
                result = regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: normalized)
            }
        }
        // Normalize illegal C array return types emitted by Ghidra for ARM64 NEON/FP 128-bit `q0`
        // returns (e.g. `undefined1  [16] fp_energy(...)` -> `unbin_fvec16_t fp_energy(...)`).
        let arrayReturnPattern = #"(?m)^(\s*)(?:undefined1?|byte)\s+\[16\](\s+[A-Za-z_][A-Za-z0-9_]*\s*\()"#
        if let regex = try? NSRegularExpression(pattern: arrayReturnPattern) {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: "$1unbin_fvec16_t$2")
        }
        // Normalize Ghidra 128-bit NEON vector local declarations (`undefined1 auVar12 [16];`)
        // into `unbin_fvec16_t` (when assigned from float-producing NEON intrinsics) or `unbin_vec16_t`
        // so sub-register accesses (`auVar12._0_4_`) and whole-vector assignments compile faithfully.
        let vecDeclPattern = #"(?m)^(\s*)(?:undefined1?|byte)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[16\]\s*;"#
        if let vecRegex = try? NSRegularExpression(pattern: vecDeclPattern) {
            let matches = vecRegex.matches(in: result, options: [], range: NSRange(result.startIndex..<result.endIndex, in: result))
            var floatVecNames: [String] = []
            for match in matches.reversed() {
                guard match.numberOfRanges >= 3,
                      let fullRange = Range(match.range, in: result),
                      let indentRange = Range(match.range(at: 1), in: result),
                      let nameRange = Range(match.range(at: 2), in: result) else { continue }
                let indent = String(result[indentRange])
                let varName = String(result[nameRange])
                let escaped = NSRegularExpression.escapedPattern(for: varName)
                let isFloatVec = result.range(
                    of: #"\b"# + escaped + #"\s*=\s*NEON_(?:scvtf|ucvtf|fmov|fadd|fsub|fmul|fdiv|fabs|fsqrt|fmla|fcvt)\b"#,
                    options: .regularExpression
                ) != nil || result.range(
                    of: #"\b"# + escaped + #"\._(?:0|4|8|12)_(?:4|8)_\s*=\s*[^\n;]*(?:\(double\)|\(float\)|\d+\.\d+)"#,
                    options: .regularExpression
                ) != nil
                if isFloatVec { floatVecNames.append(escaped) }
                let vecType = isFloatVec ? "unbin_fvec16_t" : "unbin_vec16_t"
                result.replaceSubrange(fullRange, with: "\(indent)\(vecType) \(varName);")
            }
            // When a `unbin_vec16_t` receives a `float` expression into a 4-byte sub-register
            // (e.g. `auVar15._8_4_ = auVar13._8_4_ * fStack_f8;`), write via `.f32[lane]` so the
            // IEEE-754 float bits are stored intact rather than truncated to `int32_t`.
            let floatRhsTokens = (["fStack_[0-9a-fA-F]+", "fVar\\d+", "\\d+\\.\\d+"] + floatVecNames).joined(separator: "|")
            let laneMap = [("_0_4_", "f32[0]"), ("_4_4_", "f32[1]"), ("_8_4_", "f32[2]"), ("_12_4_", "f32[3]")]
            for (subReg, f32Lane) in laneMap {
                let floatAssignPattern = #"(\b[A-Za-z_][A-Za-z0-9_]*)\."# + subReg + #"(\s*=\s*[^\n;]*(?:\b(?:"# + floatRhsTokens + #")\b)[^\n;]*;)"#
                if let fRegex = try? NSRegularExpression(pattern: floatAssignPattern) {
                    let r = NSRange(result.startIndex..<result.endIndex, in: result)
                    result = fRegex.stringByReplacingMatches(in: result, options: [], range: r, withTemplate: "$1.\(f32Lane)$2")
                }
            }
            // Preserve raw 64-bit bit-patterns when a `unbin_fvec16_t` 8-byte sub-register is
            // written from `CONCAT44(...)` or stored via `*(long *)` / `*(undefined8 *)` / `*(ulong *)`.
            for (subReg, u64Lane) in [("_0_8_", "u64[0]"), ("_8_8_", "u64[1]")] {
                let concatWritePattern = #"(\b[A-Za-z_][A-Za-z0-9_]*)\."# + subReg + #"(\s*=\s*CONCAT44\s*\()"#
                if let cRegex = try? NSRegularExpression(pattern: concatWritePattern) {
                    let r = NSRange(result.startIndex..<result.endIndex, in: result)
                    result = cRegex.stringByReplacingMatches(in: result, options: [], range: r, withTemplate: "$1.\(u64Lane)$2")
                }
                let rawStorePattern = #"(\*\s*\(\s*(?:long|ulong|undefined8|uint64_t|int64_t)\s*\*\s*\)\s*[^\n;=]+=\s*\b[A-Za-z_][A-Za-z0-9_]*)\."# + subReg + #"\b"#
                if let sRegex = try? NSRegularExpression(pattern: rawStorePattern) {
                    let r = NSRange(result.startIndex..<result.endIndex, in: result)
                    result = sRegex.stringByReplacingMatches(in: result, options: [], range: r, withTemplate: "$1.\(u64Lane)")
                }
            }
        }
        // Rewrite Ghidra bare `stat <var>;` declarations (missing `struct` keyword, clashing with `stat()` in `<sys/stat.h>`).
        if let statRegex = try? NSRegularExpression(pattern: #"(?m)^([ \t]*)stat\s+([A-Za-z_][A-Za-z0-9_]*)\s*;"#) {
            let r = NSRange(result.startIndex..<result.endIndex, in: result)
            result = statRegex.stringByReplacingMatches(in: result, options: [], range: r, withTemplate: "$1struct stat $2;")
        }
        // Sanitize C++ namespace scope operators (`ns::Type::method`) to valid C identifiers (`ns__Type__method`)
        // and C++ destructor tildes (`ns__Type__~Type`) to `ns__Type__dtor_Type` so C11 compilation succeeds.
        if let cppScopeRegex = try? NSRegularExpression(pattern: #"(?<=[A-Za-z0-9_])::(?=[A-Za-z_~])"#) {
            let r = NSRange(result.startIndex..<result.endIndex, in: result)
            result = cppScopeRegex.stringByReplacingMatches(in: result, options: [], range: r, withTemplate: "__")
        }
        result = result.replacingOccurrences(of: "__~", with: "__dtor_")
        // Normalize Ghidra ARM64 `-O3` packed 64-bit float-pair loads where Ghidra emits
        // `(float)*(undefined8 *)(ptr)` or `(float)((ulong)*(undefined8 *)(ptr) >> 0x20)`.
        // In C, casting `uint64_t` to `float` performs integer-to-float conversion instead of
        // reinterpreting the packed IEEE-754 float lanes.
        let highFloatPairPattern = #"\(float\)\s*\(\s*\(\s*(?:ulong|uint64_t)\s*\)\s*\*\s*\(\s*undefined8\s*\*\s*\)\s*(\([^)]+\)|[A-Za-z_][A-Za-z0-9_]*)\s*>>\s*(?:0x20|32)\s*\)"#
        if let regex = try? NSRegularExpression(pattern: highFloatPairPattern) {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: "(*((float *)$1 + 1))")
        }
        let lowFloatPairPattern = #"\(float\)\s*\*\s*\(\s*undefined8\s*\*\s*\)\s*(\([^)]+\)|[A-Za-z_][A-Za-z0-9_]*)"#
        if let regex = try? NSRegularExpression(pattern: lowFloatPairPattern) {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: "(*(float *)$1)")
        }
        // Preserve unsigned wraparound for Ghidra `byte` (`bVar*`) range checks:
        // - 8-bit bounds (< 0x100, e.g. `bVar1 - 9 < 2`) -> `(byte)(bVar1 - 9) < 2`
        // - 32-bit bounds (>= 0x100, e.g. `bVar1 - 0x7f < 0xffffffa1`) -> `(uint32_t)(bVar1 - 0x7f) < 0xffffffa1`
        if let byteRangeRegex = try? NSRegularExpression(
            pattern: #"\b(bVar\d+\s*-\s*(?:0x[0-9a-fA-F]+|\d+))\s*(<|<=|>|>=)\s*(0x[0-9a-fA-F]+|\d+)\b"#
        ) {
            let matches = byteRangeRegex.matches(in: result, options: [], range: NSRange(result.startIndex..<result.endIndex, in: result))
            for match in matches.reversed() {
                guard let fullRange = Range(match.range, in: result),
                      let exprRange = Range(match.range(at: 1), in: result),
                      let opRange = Range(match.range(at: 2), in: result),
                      let boundRange = Range(match.range(at: 3), in: result) else {
                    continue
                }
                let expr = String(result[exprRange])
                let op = String(result[opRange])
                let boundText = String(result[boundRange])
                let boundValue: UInt64? = boundText.hasPrefix("0x") || boundText.hasPrefix("0X")
                    ? UInt64(boundText.dropFirst(2), radix: 16)
                    : UInt64(boundText)
                let castType = (boundValue ?? 0) >= 0x100 ? "uint32_t" : "byte"
                result.replaceSubrange(fullRange, with: "(\(castType))(\(expr)) \(op) \(boundText)")
            }
        }
        // Mirror-image unsigned wraparound for Ghidra `byte` (`bVar*`) range checks:
        // e.g. `9 < bVar5 - 0x30` -> `9 < (byte)(bVar5 - 0x30)` (prevents C signed `int` promotion
        // from treating `',' - '0' = -4` as `<= 9`).
        if let revByteRangeRegex = try? NSRegularExpression(
            pattern: #"\b(0x[0-9a-fA-F]+|\d+)\s*(<|<=|>|>=)\s*(bVar\d+\s*-\s*(?:0x[0-9a-fA-F]+|\d+))\b"#
        ) {
            let matches = revByteRangeRegex.matches(in: result, options: [], range: NSRange(result.startIndex..<result.endIndex, in: result))
            for match in matches.reversed() {
                guard let fullRange = Range(match.range, in: result),
                      let boundRange = Range(match.range(at: 1), in: result),
                      let opRange = Range(match.range(at: 2), in: result),
                      let exprRange = Range(match.range(at: 3), in: result) else {
                    continue
                }
                let boundText = String(result[boundRange])
                let op = String(result[opRange])
                let expr = String(result[exprRange])
                let boundValue: UInt64? = boundText.hasPrefix("0x") || boundText.hasPrefix("0X")
                    ? UInt64(boundText.dropFirst(2), radix: 16)
                    : UInt64(boundText)
                let castType = (boundValue ?? 0) >= 0x100 ? "uint32_t" : "byte"
                result.replaceSubrange(fullRange, with: "\(boundText) \(op) (\(castType))(\(expr))")
            }
        }
        // Strip malformed empty C casts `()` emitted by Ghidra for outlined helpers
        // (e.g. `OUTLINED_FUNCTION_53(()param_2 + ...)` -> `OUTLINED_FUNCTION_53(param_2 + ...)`).
        if let emptyCastRegex = try? NSRegularExpression(pattern: #"(?<=[(,=\s])\(\)\s*(?=[A-Za-z0-9_(])"#) {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = emptyCastRegex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: "")
        }
        // Rewrite Ghidra illegal C fixed-size 8-byte array casts (`acStack_68 = (char [8])expr;`,
        // `local_b0 = (uint [2])expr;`) and dereferenced array-pointer stores
        // (`*(char (*) [8])(dst) = acStack_68;`, `*(uint (*) [2])(dst) = local_b0;`) into
        // standard C11 `memcpy` calls so crypto/codec code compiles without array-assign errors.
        if let arr8CastRegex = try? NSRegularExpression(
            pattern: #"(?m)^([ \t]*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(\s*(?:(?:char|uchar|byte|undefined1|uint8_t)\s*\[\s*8\s*\]|(?:uint|int|uint32_t|int32_t|undefined4)\s*\[\s*2\s*\]|(?:ushort|short|uint16_t|int16_t|undefined2)\s*\[\s*4\s*\])\s*\)\s*([^\n;]+);$"#
        ) {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = arr8CastRegex.stringByReplacingMatches(
                in: result,
                options: [],
                range: range,
                withTemplate: "$1{ uint64_t _unbin_arr8 = (uint64_t)($3); memcpy((void *)($2), &_unbin_arr8, 8); }"
            )
        }
        if let arr16CastRegex = try? NSRegularExpression(
            pattern: #"(?m)^([ \t]*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(\s*(?:char|uchar|byte|undefined1|uint8_t)\s*\[\s*16\s*\]\s*\)\s*([^\n;]+);$"#
        ) {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = arr16CastRegex.stringByReplacingMatches(
                in: result,
                options: [],
                range: range,
                withTemplate: "$1$2 = UNBIN_TO_VEC16($3);"
            )
        }
        if let charArrStoreRegex = try? NSRegularExpression(
            pattern: #"(?m)^([ \t]*)\*\(\s*(char|uint|int|uint32_t|int32_t|undefined4|ushort|short|uint16_t|int16_t|undefined2)\s*\(\*\)\s*\[\s*(\d+)\s*\]\s*\)\s*([^\n;=]+?)\s*=\s*([^\n;]+);$"#
        ) {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = charArrStoreRegex.stringByReplacingMatches(
                in: result,
                options: [],
                range: range,
                withTemplate: "$1memcpy((void *)($4), (const void *)($5), sizeof($2) * $3);"
            )
        }
        return packContiguousRegisterClusterVariables(
            in: packContiguousStackFrameVariables(
                in: simplifyScalarDoubleFvecReturn(
                    in: recoverFloatingPointIndirectCalls(
                        in: recoverIndirectTailCallParam1(
                            in: recoverLoopResidualPointerArg(
                                in: recoverAllocatorWrapperReturn(
                                    in: recoverVariadicWrapperFunction(
                                        in: preserveDoubleStoresIntoUndefined8Slots(
                                            in: recoverNonLiteralPrintfVariadicArguments(
                                                in: recoverSprintfChkVariadicArguments(
                                                    in: stripBogusConditionPrefixArg(
                                                        in: recoverOmittedIndirectAllocatorSize(
                                                            in: recoverGuardedIndirectCallArguments(
                                                                in: fixOverArityFortifyChkCalls(
                                                                    in: recoverStackCanaryDroppedReturn(in: result)
                                                                )
                                                            )
                                                        )
                                                    )
                                                )
                                            )
                                        )
                                    )
                                )
                            )
                        )
                    )
                )
            )
        )
    }

    /// In `-O0` decompilations, Ghidra occasionally prepends a live residual `x0` value as a
    /// bogus 1st argument to Darwin fortify functions (`__memcpy_chk`, `__memmove_chk`,
    /// `__memset_chk`, `__strncpy_chk`, `__strncat_chk`, `__strcpy_chk`, `__strcat_chk`),
    /// producing e.g. `__memcpy_chk(lVar2, local_20, param_2, param_3, 0xffffffffffffffff);`.
    /// When the argument count exceeds the canonical arity by 1 and the trailing dstlen argument
    /// is `0xffffffffffffffff` or `-1`, drop the bogus 1st argument so the remaining arguments
    /// align with the true C ABI.
    private static func fixOverArityFortifyChkCalls(in code: String) -> String {
        let canonicalArity: [String: Int] = [
            "__memcpy_chk": 4,
            "__memmove_chk": 4,
            "__memset_chk": 4,
            "__strncpy_chk": 4,
            "__strncat_chk": 4,
            "__strcpy_chk": 3,
            "__strcat_chk": 3,
        ]
        var lines = code.components(separatedBy: "\n")
        for idx in 0..<lines.count {
            let line = lines[idx]
            guard line.contains("_chk(") else { continue }
            for (fnName, expectedCount) in canonicalArity {
                guard let fnRange = line.range(of: "\(fnName)(") else { continue }
                let argsStart = fnRange.upperBound
                var depth = 1
                var cursor = argsStart
                var argsEnd: String.Index? = nil
                while cursor < line.endIndex {
                    let ch = line[cursor]
                    if ch == "(" { depth += 1 }
                    else if ch == ")" {
                        depth -= 1
                        if depth == 0 {
                            argsEnd = cursor
                            break
                        }
                    }
                    cursor = line.index(after: cursor)
                }
                guard let endIdx = argsEnd else { continue }
                let argsStr = String(line[argsStart..<endIdx])
                let parts = splitTopLevelArguments(argsStr)
                if parts.count == expectedCount + 1 {
                    let lastArg = parts.last?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    if lastArg == "0xffffffffffffffff" || lastArg == "-1" || lastArg == "(size_t)-1" || lastArg == "0xffffffffffffffffULL" {
                        let fixedArgs = parts.dropFirst().joined(separator: ",")
                        lines[idx] = String(line[..<argsStart]) + fixedArgs + String(line[endIdx...])
                        break
                    }
                }
            }
        }
        return lines.joined(separator: "\n")
    }

    /// In `-O0` decompilations, Ghidra occasionally misattributes a loop-termination integer
    /// difference (`callee(local_450 - iVar2);`) as the pointer argument to a 1-arg init function
    /// (e.g. `jsmn_init`) when a peer call in the same function passes a stack pointer (`(void *)auStack_444`).
    private static func recoverLoopResidualPointerArg(in code: String) -> String {
        var lines = code.components(separatedBy: "\n")
        guard let scalarDeclRegex = try? NSRegularExpression(
            pattern: #"^\s*(?:int|uint|undefined4|long|ulong|int32_t|uint32_t|int64_t|uint64_t)\s+([A-Za-z_][A-Za-z0-9_]*)\s*;$"#
        ),
        let stackMacroScalarRegex = try? NSRegularExpression(
            pattern: #"^\s*#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+\(\*\((?:int|uint|undefined4|long|ulong|int32_t|uint32_t|int64_t|uint64_t)\s*\*\)"#
        ),
        let peerPtrCallRegex = try? NSRegularExpression(
            pattern: #"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(\(void\s*\*\)\s*[A-Za-z_][A-Za-z0-9_]*|&[A-Za-z_][A-Za-z0-9_]*|a[a-z]*Stack_[0-9A-Fa-f]+)\s*\)\s*;$"#
        ),
        let diffCallRegex = try? NSRegularExpression(
            pattern: #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*-\s*(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*;$"#
        ) else {
            return code
        }
        var scalarInts = Set<String>()
        var peerPtrArgByCallee: [String: String] = [:]
        for line in lines {
            let nsRange = NSRange(line.startIndex..<line.endIndex, in: line)
            if let m = scalarDeclRegex.firstMatch(in: line, options: [], range: nsRange),
               let r1 = Range(m.range(at: 1), in: line) {
                scalarInts.insert(String(line[r1]))
            }
            if let m = stackMacroScalarRegex.firstMatch(in: line, options: [], range: nsRange),
               let r1 = Range(m.range(at: 1), in: line) {
                scalarInts.insert(String(line[r1]))
            }
            if let m = peerPtrCallRegex.firstMatch(in: line, options: [], range: nsRange),
               let rCallee = Range(m.range(at: 1), in: line),
               let rArg = Range(m.range(at: 2), in: line) {
                let callee = String(line[rCallee])
                if peerPtrArgByCallee[callee] == nil {
                    peerPtrArgByCallee[callee] = String(line[rArg])
                }
            }
        }
        guard !scalarInts.isEmpty else {
            return code
        }
        let nextCallFirstPtrRegex = try? NSRegularExpression(
            pattern: #"^\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:\([^)]+\)\s*)?)?[A-Za-z_][A-Za-z0-9_]*\s*\(\s*(\(void\s*\*\)\s*[A-Za-z_][A-Za-z0-9_]*|&local_[0-9A-Fa-f]+|a[a-z]*Stack_[0-9A-Fa-f]+)\s*,"#
        )
        var changed = false
        for i in 0..<lines.count {
            let line = lines[i]
            let nsRange = NSRange(line.startIndex..<line.endIndex, in: line)
            guard let m = diffCallRegex.firstMatch(in: line, options: [], range: nsRange),
                  let rIndent = Range(m.range(at: 1), in: line),
                  let rCallee = Range(m.range(at: 2), in: line),
                  let rA = Range(m.range(at: 3), in: line),
                  let rB = Range(m.range(at: 4), in: line) else {
                continue
            }
            let callee = String(line[rCallee])
            let varA = String(line[rA])
            let varB = String(line[rB])
            guard scalarInts.contains(varA), scalarInts.contains(varB) else {
                continue
            }
            var recoveredPtr = peerPtrArgByCallee[callee]
            if recoveredPtr == nil {
                for j in (i + 1)..<min(lines.count, i + 4) {
                    let cand = lines[j]
                    let cr = NSRange(cand.startIndex..<cand.endIndex, in: cand)
                    if let nm = nextCallFirstPtrRegex?.firstMatch(in: cand, options: [], range: cr),
                       nm.numberOfRanges >= 2,
                       let rPtr = Range(nm.range(at: 1), in: cand) {
                        recoveredPtr = String(cand[rPtr])
                        break
                    }
                }
            }
            if let peerPtr = recoveredPtr {
                lines[i] = "\(line[rIndent])\(callee)(\(peerPtr));"
                changed = true
            }
        }
        return changed ? lines.joined(separator: "\n") : code
    }

    /// Promotes thin `void` allocator wrappers (e.g. `void sds_malloc(size_t param_1) { malloc(param_1); return; }`)
    /// where Ghidra dropped the return value of `malloc`/`calloc`/`realloc`/`strdup`/`strndup`.
    private static func recoverAllocatorWrapperReturn(in code: String) -> String {
        let lines = code.components(separatedBy: "\n")
        guard let sigIdx = lines.firstIndex(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty }),
              lines[sigIdx].hasPrefix("void "),
              let openBraceIdx = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "{" }),
              let closeBraceIdx = lines.lastIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "}" }),
              openBraceIdx < closeBraceIdx
        else {
            return code
        }
        let bodyIndices = ((openBraceIdx + 1)..<closeBraceIdx).filter {
            !lines[$0].trimmingCharacters(in: .whitespaces).isEmpty
        }
        guard bodyIndices.count == 1 || bodyIndices.count == 2 else {
            return code
        }
        let callLine = lines[bodyIndices[0]].trimmingCharacters(in: .whitespaces)
        if bodyIndices.count == 2 {
            guard lines[bodyIndices[1]].trimmingCharacters(in: .whitespaces) == "return;" else {
                return code
            }
        }
        let allocatorPrefixes = ["malloc(", "calloc(", "realloc(", "strdup(", "strndup("]
        guard allocatorPrefixes.contains(where: { callLine.hasPrefix($0) }),
              callLine.hasSuffix(";")
        else {
            return code
        }
        var updated = lines
        updated[sigIdx] = "void *" + updated[sigIdx].dropFirst("void ".count)
        let indent = String(updated[bodyIndices[0]].prefix { $0 == " " || $0 == "\t" })
        updated[bodyIndices[0]] = "\(indent)return \(callLine)"
        if bodyIndices.count == 2 {
            updated.remove(at: bodyIndices[1])
        }
        return updated.joined(separator: "\n")
    }

    /// Converts ARM64 Darwin variadic wrapper functions decompiled by Ghidra with
    /// `undefined1 uStack0000000000000000;` + `&uStack0000000000000000` into standard
    /// C `<stdarg.h>` `va_list` wrappers (`..., va_start, va_end`).
    private static func recoverVariadicWrapperFunction(in code: String) -> String {
        guard code.contains("uStack0000000000000000"),
              code.contains("&uStack0000000000000000")
        else {
            return code
        }
        let lines = code.components(separatedBy: "\n")
        guard let sigIdx = lines.firstIndex(where: { $0.contains("(") && $0.contains(")") && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("/*") }),
              let openParen = lines[sigIdx].firstIndex(of: "("),
              let closeParen = lines[sigIdx].lastIndex(of: ")")
        else {
            return code
        }
        let paramsStr = String(lines[sigIdx][lines[sigIdx].index(after: openParen)..<closeParen]).trimmingCharacters(in: .whitespaces)
        guard !paramsStr.isEmpty, paramsStr != "void", !paramsStr.hasSuffix("...") else {
            return code
        }
        // Extract the last parameter identifier for `va_start(ap, lastParam)`.
        let lastParamChunk = paramsStr.split(separator: ",").last?.trimmingCharacters(in: .whitespaces) ?? ""
        guard let idRegex = try? NSRegularExpression(pattern: #"([A-Za-z_][A-Za-z0-9_]*)\s*$"#),
              let idMatch = idRegex.firstMatch(in: lastParamChunk, options: [], range: NSRange(lastParamChunk.startIndex..<lastParamChunk.endIndex, in: lastParamChunk)),
              let idRange = Range(idMatch.range(at: 1), in: lastParamChunk)
        else {
            return code
        }
        let lastParamName = String(lastParamChunk[idRange])

        var updated = lines
        let sigPrefix = String(lines[sigIdx][..<closeParen])
        let sigSuffix = String(lines[sigIdx][closeParen...])
        updated[sigIdx] = "\(sigPrefix), ...\(sigSuffix)"

        let isVoidReturn = lines[sigIdx].trimmingCharacters(in: .whitespaces).hasPrefix("void ")
        for idx in (sigIdx + 1)..<updated.count {
            let trimmed = updated[idx].trimmingCharacters(in: .whitespaces)
            if trimmed == "undefined1 uStack0000000000000000;" {
                updated[idx] = "  va_list unbin_va_list;\n  va_start(unbin_va_list, \(lastParamName));"
            } else if updated[idx].contains("&uStack0000000000000000") {
                let replaced = updated[idx].replacingOccurrences(of: "&uStack0000000000000000", with: "unbin_va_list")
                let repTrimmed = replaced.trimmingCharacters(in: .whitespaces)
                if !isVoidReturn, repTrimmed.hasPrefix("return "), repTrimmed.hasSuffix(";") {
                    let expr = String(repTrimmed.dropFirst("return ".count).dropLast())
                    updated[idx] = "  int64_t unbin_va_ret = (int64_t)(\(expr));\n  va_end(unbin_va_list);\n  return unbin_va_ret;"
                } else if isVoidReturn, repTrimmed.hasSuffix(";") {
                    // Ghidra often marks tail-calling variadic wrappers as `void` even when callers
                    // use the return value (e.g. `sdscatprintf` -> `sdscatvprintf`). Promote to `int64_t`
                    // so callers receive the real return value and `va_end` is never mistaken for a tail call.
                    let expr = String(repTrimmed.dropLast())
                    updated[sigIdx] = updated[sigIdx].replacingOccurrences(
                        of: "void ",
                        with: "int64_t ",
                        options: [],
                        range: updated[sigIdx].range(of: "void ")
                    )
                    updated[idx] = "  int64_t unbin_va_ret = (int64_t)(\(expr));\n  va_end(unbin_va_list);\n  return unbin_va_ret;"
                } else {
                    updated[idx] = replaced + "\n  va_end(unbin_va_list);"
                }
            }
        }
        return updated.joined(separator: "\n")
    }

    /// Preserves raw IEEE-754 64-bit bit patterns when Ghidra stores a `double` parameter or local
    /// into an untyped `undefined8 *` / `uint64_t *` / `ulong *` slot (e.g. `puVar3[6] = param_1;`),
    /// preventing C from implicitly truncating the `double` to an integer.
    private static func preserveDoubleStoresIntoUndefined8Slots(in code: String) -> String {
        guard code.contains("double ") else { return code }
        guard let doubleVarRegex = try? NSRegularExpression(pattern: #"\bdouble\s+([A-Za-z_][A-Za-z0-9_]*)\b"#),
              let u64PtrRegex = try? NSRegularExpression(pattern: #"\b(?:undefined8|uint64_t|ulong|int64_t|long)\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\b"#),
              let storeRegex = try? NSRegularExpression(pattern: #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]\s*=\s*(\(\s*(?:long|ulong|int64_t|uint64_t|undefined8)\s*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*;$"#),
              let vecLowSlotRegex = try? NSRegularExpression(pattern: #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\._0_8_\s*=\s*([^;]+);$"#),
              let identRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\b"#)
        else {
            return code
        }
        let fullRange = NSRange(code.startIndex..<code.endIndex, in: code)
        var doubleVars = Set<String>()
        for m in doubleVarRegex.matches(in: code, options: [], range: fullRange) {
            if m.numberOfRanges >= 2, let r = Range(m.range(at: 1), in: code) {
                doubleVars.insert(String(code[r]))
            }
        }
        guard !doubleVars.isEmpty else { return code }
        var u64PtrVars = Set<String>()
        for m in u64PtrRegex.matches(in: code, options: [], range: fullRange) {
            if m.numberOfRanges >= 2, let r = Range(m.range(at: 1), in: code) {
                u64PtrVars.insert(String(code[r]))
            }
        }
        var changed = false
        let lines = code.components(separatedBy: .newlines)
        let updatedLines = lines.map { line -> String in
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if !u64PtrVars.isEmpty,
               let m = storeRegex.firstMatch(in: line, options: [], range: r),
               m.numberOfRanges >= 6,
               let indentR = Range(m.range(at: 1), in: line),
               let ptrR = Range(m.range(at: 2), in: line),
               let idxR = Range(m.range(at: 3), in: line),
               let rhsR = Range(m.range(at: 5), in: line) {
                let ptrName = String(line[ptrR])
                let rhsName = String(line[rhsR])
                let hasIntCast = m.range(at: 4).location != NSNotFound
                if u64PtrVars.contains(ptrName) && doubleVars.contains(rhsName) {
                    let idxExpr = String(line[idxR])
                    let slotPrefix = "\(ptrName)[\(idxExpr)] = "
                    // When Ghidra emits an explicit `(long)dVar` cast into a `long *` slot,
                    // only reinterpret as raw IEEE-754 double bits if the same slot is used
                    // as a polymorphic/union slot (e.g. also assigned pointers or 0).
                    let isUnionSlot = !hasIntCast || lines.contains { other in
                        let t = other.trimmingCharacters(in: .whitespaces)
                        return t.hasPrefix(slotPrefix) && other != line
                    }
                    if isUnionSlot {
                        changed = true
                        let indent = String(line[indentR])
                        return "\(indent)*(double *)(\(ptrName) + \(idxExpr)) = \(rhsName);"
                    }
                }
            }
            if let vm = vecLowSlotRegex.firstMatch(in: line, options: [], range: r),
               vm.numberOfRanges >= 4,
               let indentR = Range(vm.range(at: 1), in: line),
               let lhsR = Range(vm.range(at: 2), in: line),
               let rhsR = Range(vm.range(at: 3), in: line) {
                let rhsText = String(line[rhsR]).trimmingCharacters(in: .whitespaces)
                let intCastPrefixes = ["(ulong)", "(uint64_t)", "(long)", "(int64_t)", "(undefined8)", "(int)", "(uint)"]
                if !intCastPrefixes.contains(where: { rhsText.hasPrefix($0) }) {
                    let rhsRange = NSRange(rhsText.startIndex..<rhsText.endIndex, in: rhsText)
                    let usesDoubleVar = identRegex.matches(in: rhsText, options: [], range: rhsRange).contains { im in
                        guard im.numberOfRanges >= 2, let ir = Range(im.range(at: 1), in: rhsText) else { return false }
                        return doubleVars.contains(String(rhsText[ir]))
                    }
                    if usesDoubleVar {
                        changed = true
                        let indent = String(line[indentR])
                        let lhsName = String(line[lhsR])
                        return "\(indent)\(lhsName).f64[0] = \(rhsText);"
                    }
                }
            }
            return line
        }
        return changed ? updatedLines.joined(separator: "\n") : code
    }

    /// Recovers omitted ARM64 Darwin stack-passed variadic integer arguments in
    /// single-argument `printf(pcVar);` calls where `pcVar` was assigned a format string
    /// literal with `%d`/`%u`/`%i`/`%x` specifiers (e.g. `match.c` main).
    private static func recoverNonLiteralPrintfVariadicArguments(in code: String) -> String {
        guard code.contains("printf(") else { return code }
        guard let callRegex = try? NSRegularExpression(
            pattern: #"^(\s*)printf\(([A-Za-z_][A-Za-z0-9_]*)\)\s*;"#
        ),
              let assignCallRegex = try? NSRegularExpression(
            pattern: #"^\s*([iu]Var\d+)\s*=\s*[A-Za-z_][A-Za-z0-9_]*\("#
        ),
              let specRegex = try? NSRegularExpression(
            pattern: #"%(?:[0-9.*+-]*)(?:ll|l|z|h|hh)?([diuxXsScpfeg%])"#
        ) else {
            return code
        }

        var lines = code.components(separatedBy: "\n")
        var changed = false
        for idx in lines.indices {
            let line = lines[idx]
            let ns = line as NSString
            guard let m = callRegex.firstMatch(in: line, range: NSRange(location: 0, length: ns.length)) else {
                continue
            }
            let indent = ns.substring(with: m.range(at: 1))
            let fmtVar = ns.substring(with: m.range(at: 2))
            let fmtAssignPattern = #"\b"# + NSRegularExpression.escapedPattern(for: fmtVar) + #"\s*=\s*"([^"]+)""#
            guard let fmtAssignRegex = try? NSRegularExpression(pattern: fmtAssignPattern) else { continue }

            var foundFormat: String?
            for back in stride(from: idx - 1, through: max(0, idx - 15), by: -1) {
                let prev = lines[back]
                let pns = prev as NSString
                if let fm = fmtAssignRegex.firstMatch(in: prev, range: NSRange(location: 0, length: pns.length)) {
                    foundFormat = pns.substring(with: fm.range(at: 1))
                    break
                }
            }
            guard let fmt = foundFormat else { continue }
            let fns = fmt as NSString
            let specs = specRegex.matches(in: fmt, range: NSRange(location: 0, length: fns.length))
                .map { fns.substring(with: $0.range(at: 1)) }
                .filter { $0 != "%" }
            guard !specs.isEmpty else { continue }

            // Special case: tail-merged non-literal `printf(fmtVar)` with `%.*s` (e.g. token span
            // printing where ARM64 `stp xLen, xPtr, [sp]` was dead-code eliminated by Ghidra).
            if specs == ["s"], fmt.contains("%.*s") {
                if let recovered = recoverPrecisionStringSlicePrintfArgs(
                    lines: lines,
                    callIndex: idx
                ) {
                    lines[idx] = "\(indent)printf(\(fmtVar), \(recovered));"
                    changed = true
                    continue
                }
            }

            let intSpecs = Set(["d", "i", "u", "x", "X"])
            let hasTrailingString = specs.last == "s" && specs.dropLast().allSatisfy { intSpecs.contains($0) }
            guard specs.allSatisfy({ intSpecs.contains($0) }) || hasTrailingString else {
                continue
            }

            let intCount = hasTrailingString ? specs.count - 1 : specs.count
            var callResultVars: [String] = []
            for scan in max(0, idx - 60)..<idx {
                let sl = lines[scan]
                let sns = sl as NSString
                if let am = assignCallRegex.firstMatch(in: sl, range: NSRange(location: 0, length: sns.length)) {
                    let v = sns.substring(with: am.range(at: 1))
                    if !callResultVars.contains(v) {
                        callResultVars.append(v)
                    }
                }
            }
            guard callResultVars.count >= intCount else { continue }
            var chosen = Array(callResultVars.suffix(intCount))
            if hasTrailingString {
                // Find the most recent buffer argument `&local_XX` passed as an output parameter
                // to a formatting/rendering call (e.g. `semver_render(&local_b0, &local_90);`).
                var foundBuf: String?
                if let bufRegex = try? NSRegularExpression(
                    pattern: #"[A-Za-z_][A-Za-z0-9_]*\([^;]*,\s*(&(?:local|acStack|auStack|cStack)_[0-9a-fA-F]+)\s*\)\s*;"#
                ) {
                    for back in stride(from: idx - 1, through: max(0, idx - 25), by: -1) {
                        let prev = lines[back]
                        let pns = prev as NSString
                        if let bm = bufRegex.firstMatch(in: prev, range: NSRange(location: 0, length: pns.length)) {
                            foundBuf = pns.substring(with: bm.range(at: 1))
                            break
                        }
                    }
                }
                guard let bufArg = foundBuf else { continue }
                chosen.append(bufArg)
            }
            lines[idx] = "\(indent)printf(\(fmtVar), \(chosen.joined(separator: ", ")));"
            changed = true
        }
        return changed ? lines.joined(separator: "\n") : code
    }

    private static func recoverPrecisionStringSlicePrintfArgs(
        lines: [String],
        callIndex: Int
    ) -> String? {
        guard let incRegex = try? NSRegularExpression(
            pattern: #"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\1\s*\+\s*1\s*;"#
        ),
              let startRegex = try? NSRegularExpression(
            pattern: #"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\[[A-Za-z_][A-Za-z0-9_]*\s*\*\s*(\d+)\s*\+\s*(\d+)\]\s*;"#
        ),
              let strLitRegex = try? NSRegularExpression(
            pattern: #"("(?:[^"\\]|\\.)*")"#
        ) else {
            return nil
        }

        // 1. Find loop index increment immediately preceding the printf call.
        var idxVar: String?
        for back in stride(from: callIndex - 1, through: max(0, callIndex - 3), by: -1) {
            let line = lines[back]
            let ns = line as NSString
            if let m = incRegex.firstMatch(in: line, range: NSRange(location: 0, length: ns.length)) {
                idxVar = ns.substring(with: m.range(at: 1))
                break
            }
        }
        guard let loopIdx = idxVar else { return nil }

        // 2. Find preceding token/span start+end array access pair.
        var spanInfo: (startVar: String, arr: String, stride: String, off1: String, off2: String, lineIdx: Int)?
        for back in stride(from: callIndex - 2, through: max(0, callIndex - 25), by: -1) {
            let line = lines[back]
            let ns = line as NSString
            guard let sm = startRegex.firstMatch(in: line, range: NSRange(location: 0, length: ns.length)) else {
                continue
            }
            let startVar = ns.substring(with: sm.range(at: 1))
            let arr = ns.substring(with: sm.range(at: 2))
            let strideVal = ns.substring(with: sm.range(at: 3))
            let off1 = ns.substring(with: sm.range(at: 4))
            guard back + 1 < callIndex else { continue }
            let nextLine = lines[back + 1]
            let endPattern = #"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*"#
                + NSRegularExpression.escapedPattern(for: arr)
                + #"\[[A-Za-z_][A-Za-z0-9_]*\s*\*\s*"# + strideVal + #"\s*\+\s*(\d+)\]\s*-\s*"#
                + NSRegularExpression.escapedPattern(for: startVar) + #"\s*;"#
            if let endRegex = try? NSRegularExpression(pattern: endPattern) {
                let nns = nextLine as NSString
                if let em = endRegex.firstMatch(in: nextLine, range: NSRange(location: 0, length: nns.length)) {
                    let off2 = nns.substring(with: em.range(at: 1))
                    spanInfo = (startVar, arr, strideVal, off1, off2, back)
                    break
                }
            }
        }
        guard let span = spanInfo else { return nil }

        // 3. Find the string literal indexed by `span.startVar` between span.lineIdx and callIndex.
        let window = lines[(span.lineIdx + 2)..<callIndex].joined(separator: "\n")
        let wns = window as NSString
        var baseLiteral: String?
        for m in strLitRegex.matches(in: window, range: NSRange(location: 0, length: wns.length)) {
            let lit = wns.substring(with: m.range(at: 1))
            let afterStart = m.range.location + m.range.length
            let afterLen = min(40, wns.length - afterStart)
            if afterLen > 0 {
                let after = wns.substring(with: NSRange(location: afterStart, length: afterLen))
                if after.contains("[\(span.startVar)]") || after.contains("+ \(span.startVar)") {
                    baseLiteral = lit
                    break
                }
            }
        }
        guard let baseStr = baseLiteral else { return nil }
        let startExpr = "\(span.arr)[(long)\(loopIdx) * \(span.stride) + \(span.off1)]"
        let endExpr = "\(span.arr)[(long)\(loopIdx) * \(span.stride) + \(span.off2)]"
        return "(int)(\(endExpr) - \(startExpr)), \(baseStr) + \(startExpr)"
    }

    /// Strips a bogus condition-expression first argument that Ghidra `-O0` occasionally
    /// prepends onto the first call inside `if (<expr> != 0) { callee(<expr>, arg1, ..., 0); }`
    /// (shifting all arguments right by 1 and dropping the trailing `0`, e.g. `tomlc99` `scan_date`).
    private static func stripBogusConditionPrefixArg(in code: String) -> String {
        guard code.contains("!= 0) {"),
              let ifRegex = try? NSRegularExpression(pattern: #"^\s*if\s*\(([^()=;]+?)\s*!=\s*0\)\s*\{\s*$"#),
              let callRegex = try? NSRegularExpression(pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\(([^;\n]+)\)"#)
        else {
            return code
        }
        var lines = code.components(separatedBy: "\n")
        guard lines.count >= 2 else { return code }
        for idx in 0..<(lines.count - 1) {
            let line = lines[idx]
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            guard let m = ifRegex.firstMatch(in: line, options: [], range: r),
                  let exprRange = Range(m.range(at: 1), in: line) else { continue }
            let expr = String(line[exprRange]).trimmingCharacters(in: .whitespaces)
            guard expr.contains("-") || expr.contains("+") else { continue }
            let nextLine = lines[idx + 1]
            guard nextLine.contains(expr) else { continue }
            let nr = NSRange(nextLine.startIndex..<nextLine.endIndex, in: nextLine)
            guard let cm = callRegex.firstMatch(in: nextLine, options: [], range: nr),
                  let fullRange = Range(cm.range(at: 0), in: nextLine),
                  let calleeRange = Range(cm.range(at: 1), in: nextLine),
                  let argsRange = Range(cm.range(at: 2), in: nextLine) else { continue }
            let callee = String(nextLine[calleeRange])
            if ["if", "while", "for", "switch", "return", "sizeof", "printf", "fprintf", "sprintf", "snprintf", "__sprintf_chk", "__snprintf_chk"].contains(callee) {
                continue
            }
            let argsStr = String(nextLine[argsRange])
            let parts = argsStr.split(separator: ",", omittingEmptySubsequences: false).map {
                String($0).trimmingCharacters(in: .whitespaces)
            }
            guard parts.count >= 3,
                  parts[0] == expr,
                  parts.last == "0" else { continue }
            let shifted = (Array(parts.dropFirst()) + ["0"]).joined(separator: ",")
            var updated = nextLine
            updated.replaceSubrange(fullRange, with: "\(callee)(\(shifted))")
            lines[idx + 1] = updated
        }
        return lines.joined(separator: "\n")
    }

    /// Recovers omitted ARM64 Darwin stack-passed variadic `double`/`int` arguments in
    /// 4-argument `__sprintf_chk(buf, flag, slen, fmt)` calls (e.g. `cJSON` `print_number`).
    private static func recoverSprintfChkVariadicArguments(in code: String) -> String {
        guard code.contains("__sprintf_chk(") else { return code }
        guard let callRegex = try? NSRegularExpression(
            pattern: #"__sprintf_chk\(([^,;\n]+),([^,;\n]+),([^,;\n]+),([^,;\n)]+)\)"#
        ),
              let dblDeclRegex = try? NSRegularExpression(pattern: #"\bdouble\s+(dVar\d+|local_[0-9a-fA-F]+)\s*;"#),
              let dblAssignRegex = try? NSRegularExpression(pattern: #"\b(dVar\d+|local_[0-9a-fA-F]+)\s*="#),
              let floatFmtRegex = try? NSRegularExpression(pattern: #"^\"[^\"]*%[0-9.\-+ #]*[gGfFeE][^\"]*\"$"#)
        else {
            return code
        }

        let lines = code.components(separatedBy: "\n")
        var dVarDoubles = Set<String>()
        var localDoubles = Set<String>()
        for line in lines {
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            for m in dblDeclRegex.matches(in: line, options: [], range: r) {
                if let nr = Range(m.range(at: 1), in: line) {
                    let name = String(line[nr])
                    if name.hasPrefix("dVar") {
                        dVarDoubles.insert(name)
                    } else {
                        localDoubles.insert(name)
                    }
                }
            }
        }
        let doubleVars = !dVarDoubles.isEmpty ? dVarDoubles : localDoubles
        guard !doubleVars.isEmpty else { return code }

        var outLines = lines
        var lastAssignedDouble: String?
        for idx in 0..<lines.count {
            let line = lines[idx]
            let r = NSRange(line.startIndex..<line.endIndex, in: line)
            if let m = dblAssignRegex.firstMatch(in: line, options: [], range: r),
               let nr = Range(m.range(at: 1), in: line) {
                let name = String(line[nr])
                if doubleVars.contains(name) {
                    lastAssignedDouble = name
                }
            }
            guard line.contains("__sprintf_chk("), let dblVar = lastAssignedDouble else { continue }
            guard let m = callRegex.firstMatch(in: line, options: [], range: r),
                  let fullRange = Range(m.range(at: 0), in: line),
                  let a1 = Range(m.range(at: 1), in: line),
                  let a2 = Range(m.range(at: 2), in: line),
                  let a3 = Range(m.range(at: 3), in: line),
                  let a4 = Range(m.range(at: 4), in: line) else { continue }
            let buf = String(line[a1]).trimmingCharacters(in: .whitespaces)
            let flag = String(line[a2]).trimmingCharacters(in: .whitespaces)
            let slen = String(line[a3]).trimmingCharacters(in: .whitespaces)
            let fmt = String(line[a4]).trimmingCharacters(in: .whitespaces)

            let fmtRange = NSRange(fmt.startIndex..<fmt.endIndex, in: fmt)
            if floatFmtRegex.firstMatch(in: fmt, options: [], range: fmtRange) != nil {
                var updated = line
                updated.replaceSubrange(fullRange, with: "__sprintf_chk(\(buf),\(flag),\(slen),\(fmt),\(dblVar))")
                outLines[idx] = updated
            } else if (fmt == "\"%d\"" || fmt == "\"%i\"")
                && idx > 0
                && lines[idx - 1].contains("(double)")
                && lines[idx - 1].contains(dblVar) {
                var updated = line
                updated.replaceSubrange(fullRange, with: "__sprintf_chk(\(buf),\(flag),\(slen),\(fmt),(int)\(dblVar))")
                outLines[idx] = updated
            } else if fmt.range(of: #"^[A-Za-z_][A-Za-z0-9_]*$"#, options: .regularExpression) != nil {
                // Dynamic format pointer (e.g. `pcVar11` assigned `"null"`, `"%d"`, or `"%1.17g"`).
                let escapedFmt = NSRegularExpression.escapedPattern(for: fmt)
                let hasDynamicNumFmt = code.range(
                    of: #"\b"# + escapedFmt + #"\s*=\s*\"%(?:d|i|[0-9.]*[gGfFeE])\""#,
                    options: .regularExpression
                ) != nil
                if hasDynamicNumFmt {
                    let replacement = "(strcmp(\(fmt), \"%d\") == 0 ? __sprintf_chk(\(buf),\(flag),\(slen),\"%d\",(int)\(dblVar)) : __sprintf_chk(\(buf),\(flag),\(slen),\(fmt),\(dblVar)))"
                    var updated = line
                    updated.replaceSubrange(fullRange, with: replacement)
                    outLines[idx] = updated
                }
            }
        }
        return outLines.joined(separator: "\n")
    }

    /// Rewrites 64-bit hex IEEE-754 bit patterns passed as the first argument to functions
    /// whose first parameter is `double` (e.g. `cJSON_AddNumberToObject(0x4058c00000000000, ...)`
    /// -> `cJSON_AddNumberToObject(unbin_bits_to_double(0x4058c00000000000ULL), ...)`).
    static func rewriteDoubleHexBitLiterals(in code: String, doubleFirstArgFunctions: Set<String>) -> String {
        guard !doubleFirstArgFunctions.isEmpty, code.contains("0x") else { return code }
        var result = code
        for fnName in doubleFirstArgFunctions.sorted() {
            guard result.contains(fnName) else { continue }
            let escaped = NSRegularExpression.escapedPattern(for: fnName)
            let pattern = #"\b("# + escaped + #"\s*\(\s*)(0x[0-9a-fA-F]{16})\b"#
            guard let regex = try? NSRegularExpression(pattern: pattern) else { continue }
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = regex.stringByReplacingMatches(
                in: result,
                options: [],
                range: range,
                withTemplate: "$1unbin_bits_to_double($2ULL)"
            )
        }
        return result
    }

    /// Recovers omitted first arguments on zero-argument indirect function-pointer calls
    /// immediately guarded by a non-null field/array/global check (e.g.
    /// `if (... && (param_1[4] != 0)) { (*(code *)PTR__free_10000c008)(); }` ->
    /// `(*(code *)PTR__free_10000c008)(param_1[4]);`). Because `code` is an unprototyped
    /// function pointer, Clang does not emit a too-few-arguments error for these calls.
    static func recoverGuardedIndirectCallArguments(in code: String) -> String {
        guard code.contains("(*(code *)") else { return code }
        guard let callRegex = try? NSRegularExpression(
            pattern: #"^(\s*\(\*\(code \*\)\s*([^)]+)\))\(\)(\s*;.*)$"#
        ),
              let guardExprRegex = try? NSRegularExpression(
                  pattern: #"\(\s*((?:\*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*(?:\[(?:0x[0-9a-fA-F]+|\d+)\])+|[A-Za-z_][A-Za-z0-9_]*))\s*!=\s*(?:\([^)]+\)\s*)?0(?:x0)?\s*\)"#
              ),
              let eqRegex = try? NSRegularExpression(
                  pattern: #"^if\s*\(\s*(\*\([^)]+\)\([^)]+\)|\*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*(?:\[(?:0x[0-9a-fA-F]+|\d+)\])+|[A-Za-z_][A-Za-z0-9_]*)\s*==\s*(?:\([^)]+\)\s*)?0(?:x0)?\s*\)\s*\{"#
              ) else {
            return code
        }
        let reservedGuardTokens: Set<String> = ["NULL", "null", "true", "false", "void"]
        var lines = code.components(separatedBy: "\n")
        var changed = false
        for idx in 1..<lines.count {
            let line = lines[idx]
            let lineRange = NSRange(line.startIndex..<line.endIndex, in: line)
            guard let callMatch = callRegex.firstMatch(in: line, range: lineRange),
                  let prefixRange = Range(callMatch.range(at: 1), in: line),
                  let calleeRange = Range(callMatch.range(at: 2), in: line),
                  let suffixRange = Range(callMatch.range(at: 3), in: line) else {
                continue
            }
            let callee = String(line[calleeRange]).trimmingCharacters(in: .whitespaces)
            var prevIdx = idx - 1
            while prevIdx >= 0 {
                let pt = lines[prevIdx].trimmingCharacters(in: .whitespaces)
                if pt.isEmpty || pt.hasPrefix("/*") || pt.hasPrefix("//") {
                    prevIdx -= 1
                    continue
                }
                break
            }
            guard prevIdx >= 0 else { continue }
            let prevTrimmed = lines[prevIdx].trimmingCharacters(in: .whitespaces)
            var guardExpr: String?
            if prevTrimmed.hasPrefix("if"), prevTrimmed.hasSuffix("{") {
                let prevRange = NSRange(prevTrimmed.startIndex..<prevTrimmed.endIndex, in: prevTrimmed)
                let guardMatches = guardExprRegex.matches(in: prevTrimmed, range: prevRange)
                if let lastGuard = guardMatches.last,
                   let exprRange = Range(lastGuard.range(at: 1), in: prevTrimmed) {
                    guardExpr = String(prevTrimmed[exprRange]).trimmingCharacters(in: .whitespaces)
                }
            } else if prevTrimmed == "else {" {
                var depth = 0
                var scan = prevIdx - 1
                while scan >= 0 {
                    let t = lines[scan].trimmingCharacters(in: .whitespaces)
                    if t.hasSuffix("}") || t == "}" { depth += 1 }
                    if t.hasPrefix("if") && t.hasSuffix("{") {
                        if depth == 1 {
                            if let m = eqRegex.firstMatch(in: t, range: NSRange(t.startIndex..<t.endIndex, in: t)),
                               let er = Range(m.range(at: 1), in: t) {
                                guardExpr = String(t[er]).trimmingCharacters(in: .whitespaces)
                            }
                            break
                        }
                        depth -= 1
                    } else if t.hasSuffix("{") {
                        depth -= 1
                    }
                    scan -= 1
                }
            }
            guard let expr = guardExpr,
                  !expr.isEmpty,
                  !reservedGuardTokens.contains(expr),
                  expr != callee,
                  !callee.contains(expr) else {
                continue
            }
            lines[idx] = "\(line[prefixRange])(\(expr))\(line[suffixRange])"
            changed = true
        }
        return changed ? lines.joined(separator: "\n") : code
    }

    /// Recovers omitted size argument on indirect allocator calls (e.g.
    /// `lVar3 = (*(code *)_parson_malloc)();` followed by an 8-byte-strided initialization
    /// loop `*(undefined8 *)(lVar3 + uVar9 * 8) = ...` bounded by `uVar7`) ->
    /// `lVar3 = (*(code *)_parson_malloc)((uVar7) * 8);`.
    static func recoverOmittedIndirectAllocatorSize(in code: String) -> String {
        guard code.contains("(*(code *)"), code.contains("();") else { return code }
        guard let allocCallRegex = try? NSRegularExpression(
            pattern: #"^(\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\([^)]+\)\s*)?\(\*\(code \*\)\s*([^)]+)\))\(\)(\s*;.*)$"#
        ) else {
            return code
        }
        var lines = code.components(separatedBy: "\n")
        var changed = false
        let openBraceIdx = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "{" }) ?? 0

        for idx in 0..<lines.count {
            let line = lines[idx]
            let lr = NSRange(line.startIndex..<line.endIndex, in: line)
            guard let m = allocCallRegex.firstMatch(in: line, range: lr),
                  let prefixRange = Range(m.range(at: 1), in: line),
                  let varRange = Range(m.range(at: 2), in: line),
                  let fnRange = Range(m.range(at: 3), in: line),
                  let suffixRange = Range(m.range(at: 4), in: line) else {
                continue
            }
            let varName = String(line[varRange])
            let allocFn = String(line[fnRange]).trimmingCharacters(in: .whitespaces)
            let lowerFn = allocFn.lowercased()
            let isMultiOrFreeAlloc = lowerFn.contains("calloc") || lowerFn.contains("realloc")
                || lowerFn.contains("dealloc") || lowerFn.contains("free")
            let escapedFn = NSRegularExpression.escapedPattern(for: allocFn)
            let hasSingleArgPeerCall: Bool = {
                guard let rx = try? NSRegularExpression(
                    pattern: #"\(\*\(code \*\)\s*"# + escapedFn + #"\)\(([^;)\n]+)\)"#
                ) else { return false }
                let fullRange = NSRange(code.startIndex..<code.endIndex, in: code)
                return rx.matches(in: code, range: fullRange).contains { m in
                    guard let ar = Range(m.range(at: 1), in: code) else { return false }
                    return splitTopLevelArguments(String(code[ar])).count == 1
                }
            }()
            let isKnownAllocator = !isMultiOrFreeAlloc
                && (lowerFn.contains("malloc") || lowerFn.contains("alloc") || hasSingleArgPeerCall)
            guard isKnownAllocator else { continue }

            let escVar = NSRegularExpression.escapedPattern(for: varName)
            guard let reassignRegex = try? NSRegularExpression(pattern: #"^\s*"# + escVar + #"\s*="#),
                  let strideRegex = try? NSRegularExpression(
                      pattern: #"\*\([^)]*(?:undefined8|long|ulong|int64_t|uint64_t|void\s*\*)\s*\*\)\s*\(\s*"# + escVar + #"\s*\+\s*(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\*\s*8\b"#
                  ),
                  let strideAltRegex = try? NSRegularExpression(
                      pattern: #"\(\s*\([^)]*(?:undefined8|long|ulong|int64_t|uint64_t|void\s*\*)\s*\*\)\s*"# + escVar + #"\s*\)\[\s*(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\]"#
                  ) else {
                continue
            }

            var idxVar: String?
            var strideLineIdx: Int?
            let scanLimit = min(lines.count, idx + 80)
            for j in (idx + 1)..<scanLimit {
                let scanLine = lines[j]
                let sr = NSRange(scanLine.startIndex..<scanLine.endIndex, in: scanLine)
                if reassignRegex.firstMatch(in: scanLine, range: sr) != nil {
                    break
                }
                if let sm = strideRegex.firstMatch(in: scanLine, range: sr),
                   let ir = Range(sm.range(at: 1), in: scanLine) {
                    idxVar = String(scanLine[ir])
                    strideLineIdx = j
                    break
                }
                if let sm = strideAltRegex.firstMatch(in: scanLine, range: sr),
                   let ir = Range(sm.range(at: 1), in: scanLine) {
                    idxVar = String(scanLine[ir])
                    strideLineIdx = j
                    break
                }
            }
            guard let loopCounter = idxVar, let sLineIdx = strideLineIdx else { continue }

            let escIdx = NSRegularExpression.escapedPattern(for: loopCounter)
            guard let boundFwdRegex = try? NSRegularExpression(
                pattern: #"(?:(?:while|if)\s*\(|for\s*\([^;\n]*;)[^;\n]*\b"# + escIdx + #"\s*(?:<|<=|!=|==)\s*(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\b"#
            ),
                  let boundRevRegex = try? NSRegularExpression(
                      pattern: #"(?:(?:while|if)\s*\(|for\s*\([^;\n]*;)[^;\n]*\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:>|>=|!=|==)\s*(?:\([^)]+\)\s*)?"# + escIdx + #"\b"#
                  ) else {
                continue
            }

            var capVar: String?
            let boundLimit = min(lines.count, sLineIdx + 12)
            for k in (idx + 1)..<boundLimit {
                let bLine = lines[k]
                guard bLine.contains("while") || bLine.contains("for") || bLine.contains("if") else { continue }
                let br = NSRange(bLine.startIndex..<bLine.endIndex, in: bLine)
                if let bm = boundFwdRegex.firstMatch(in: bLine, range: br),
                   let cr = Range(bm.range(at: 1), in: bLine) {
                    capVar = String(bLine[cr])
                    break
                }
                if let bm = boundRevRegex.firstMatch(in: bLine, range: br),
                   let cr = Range(bm.range(at: 1), in: bLine) {
                    capVar = String(bLine[cr])
                    break
                }
            }
            let invalidCaps: Set<String> = ["NULL", "nullptr", "true", "false", "void", "sizeof"]
            guard let cap = capVar, cap != loopCounter, cap != varName, !invalidCaps.contains(cap) else { continue }

            let escCap = NSRegularExpression.escapedPattern(for: cap)
            let hasPriorCapAssign = lines[0..<idx].contains {
                $0.range(of: #"\b"# + escCap + #"\s*="#, options: .regularExpression) != nil
            }
            let signatureHeaderText = lines[0...min(openBraceIdx, max(0, lines.count - 1))]
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty && !$0.hasPrefix("/*") && !$0.hasPrefix("*") && !$0.hasPrefix("//") }
                .joined(separator: " ")
            let paramListText: String = {
                guard let openParen = signatureHeaderText.firstIndex(of: "("),
                      let closeParen = signatureHeaderText.lastIndex(of: ")"),
                      openParen < closeParen else { return "" }
                return String(signatureHeaderText[signatureHeaderText.index(after: openParen)..<closeParen])
            }()
            let isParamCap = paramListText.range(
                of: #"\b"# + escCap + #"\b"#,
                options: .regularExpression
            ) != nil
            guard hasPriorCapAssign || isParamCap else { continue }

            lines[idx] = "\(line[prefixRange])((\(cap)) * 8)\(line[suffixRange])"
            changed = true
        }
        return changed ? lines.joined(separator: "\n") : code
    }

    /// Recovers omitted `param_1` on zero-argument indirect tail calls in single-parameter
    /// functions (e.g. `void btree_free(long param_1)` ending with
    /// `/* WARNING: Treating indirect jump as call */` + `(**(code **)(param_1 + 0x10))(); return;`
    /// or `/* WARNING: Unknown calling convention -- yet parameter storage is locked */` +
    /// `(*(code *)_parson_free)(); return;`).
    static func recoverIndirectTailCallParam1(in code: String) -> String {
        guard code.contains("param_1"),
              code.contains("();"),
              code.contains("Treating indirect jump as call")
                || code.contains("Unknown calling convention -- yet parameter storage is locked")
                || code.contains("(*(code *)")
        else {
            return code
        }
        var lines = code.components(separatedBy: "\n")
        guard let sigIdx = lines.firstIndex(where: {
            let t = $0.trimmingCharacters(in: .whitespaces)
            return !t.isEmpty && !t.hasPrefix("/*") && !t.hasPrefix("*") && !t.hasPrefix("//") && t.contains("(") && t.contains(")")
        }) else {
            return code
        }
        let sigLine = lines[sigIdx]
        guard let openP = sigLine.firstIndex(of: "("),
              let closeP = sigLine.lastIndex(of: ")"),
              openP < closeP
        else {
            return code
        }
        let paramText = String(sigLine[sigLine.index(after: openP)..<closeP])
        guard paramText.contains("param_1"), !paramText.contains(",") else {
            return code
        }
        guard let callRegex = try? NSRegularExpression(
            pattern: #"^(\s*\(\*(?:\*\(code \*\*\)|\(code \*\))\s*.+?)\(\)(\s*;.*)$"#
        ) else {
            return code
        }
        let hasStorageLockedWarning = code.contains("Unknown calling convention -- yet parameter storage is locked")
        let openBraceIdx = lines[(sigIdx + 1)...].firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "{" })
        let closeBraceIdx = lines[(sigIdx + 1)...].lastIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "}" })
        let param1UsedInBody = lines[(sigIdx + 1)...].contains { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("/*"), !trimmed.hasPrefix("*"), !trimmed.hasPrefix("//") else {
                return false
            }
            return line.range(of: #"\bparam_1\b"#, options: .regularExpression) != nil
        }
        let isSingleStmtWrapper: Bool
        if let ob = openBraceIdx, let cb = closeBraceIdx, ob < cb {
            let bodyStmts = ((ob + 1)..<cb).map { lines[$0].trimmingCharacters(in: .whitespaces) }.filter {
                !$0.isEmpty && !$0.hasPrefix("/*") && !$0.hasPrefix("*") && !$0.hasPrefix("//")
            }
            isSingleStmtWrapper = (bodyStmts.count == 1) || (bodyStmts.count == 2 && bodyStmts[1] == "return;")
        } else {
            isSingleStmtWrapper = false
        }

        var changed = false
        for idx in (sigIdx + 1)..<lines.count {
            let line = lines[idx]
            let range = NSRange(line.startIndex..<line.endIndex, in: line)
            guard let m = callRegex.firstMatch(in: line, range: range),
                  let prefixRange = Range(m.range(at: 1), in: line),
                  let suffixRange = Range(m.range(at: 2), in: line)
            else {
                continue
            }
            let prevStart = max(sigIdx + 1, idx - 3)
            let hasIndirectJumpWarning = lines[prevStart..<idx].contains {
                $0.contains("Treating indirect jump as call")
            }
            guard hasIndirectJumpWarning || (!param1UsedInBody && (isSingleStmtWrapper || hasStorageLockedWarning)) else {
                continue
            }
            var nextIdx = idx + 1
            while nextIdx < lines.count && lines[nextIdx].trimmingCharacters(in: .whitespaces).isEmpty {
                nextIdx += 1
            }
            guard nextIdx < lines.count else { continue }
            let nextTrimmed = lines[nextIdx].trimmingCharacters(in: .whitespaces)
            guard nextTrimmed == "return;" || nextTrimmed == "}" else { continue }
            lines[idx] = "\(line[prefixRange])(param_1)\(line[suffixRange])"
            changed = true
        }
        return changed ? lines.joined(separator: "\n") : code
    }

    /// Rewrites unprototyped `code *` indirect calls inside `unbin_fvec16_t`-returning
    /// functions (ARM64 `d0`/`q0` floating-point return ABI) to typed `double (*)(...)`
    /// calls so `double` arguments are passed in `d0..d7` and the `double` return value
    /// is read from `d0` instead of integer register `x0`.
    static func recoverFloatingPointIndirectCalls(in code: String) -> String {
        guard code.contains("unbin_fvec16_t"),
              code.contains("Treating indirect jump as call")
        else {
            return code
        }
        var lines = code.components(separatedBy: "\n")
        guard let sigIdx = lines.firstIndex(where: {
            let t = $0.trimmingCharacters(in: .whitespaces)
            return !t.isEmpty && !t.hasPrefix("/*") && !t.hasPrefix("//") && t.contains("(") && t.contains(")")
        }) else {
            return code
        }
        let sigLine = lines[sigIdx].trimmingCharacters(in: .whitespaces)
        guard sigLine.hasPrefix("unbin_fvec16_t ") else {
            return code
        }
        guard let nameMatch = try? NSRegularExpression(pattern: #"^unbin_fvec16_t\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("#)
            .firstMatch(in: sigLine, range: NSRange(sigLine.startIndex..<sigLine.endIndex, in: sigLine)),
              let nameRange = Range(nameMatch.range(at: 1), in: sigLine)
        else {
            return code
        }
        let selfFuncName = String(sigLine[nameRange])
        let escapedSelf = NSRegularExpression.escapedPattern(for: selfFuncName)
        guard let assignRegex = try? NSRegularExpression(
            pattern: #"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+);$"#
        ),
              let selfCallRegex = try? NSRegularExpression(
                  pattern: #"^(\s*)(_?"# + escapedSelf + #"\s*\([^;]+\))\s*;$"#
              ),
              let indirectCallRegex = try? NSRegularExpression(
                  pattern: #"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(\s*\*(\*\(code \*\*\)\s*\([^;]+?\)|[A-Za-z_][A-Za-z0-9_]*)\)\s*\(([^;]*)\)\s*;$"#
              )
        else {
            return code
        }
        var fpBitVars: Set<String> = []
        var changed = false
        for idx in (sigIdx + 1)..<lines.count {
            let line = lines[idx]
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed == "{" || trimmed == "}" || trimmed.hasPrefix("if ") || trimmed.hasPrefix("else") {
                fpBitVars.removeAll()
                continue
            }
            let lr = NSRange(line.startIndex..<line.endIndex, in: line)
            if let im = indirectCallRegex.firstMatch(in: line, range: lr),
               let indentRange = Range(im.range(at: 1), in: line),
               let lhsRange = Range(im.range(at: 2), in: line),
               let fnRange = Range(im.range(at: 3), in: line),
               let argsRange = Range(im.range(at: 4), in: line) {
                let prevStart = max(sigIdx + 1, idx - 3)
                let hasIndirectWarning = lines[prevStart..<idx].contains {
                    $0.contains("Treating indirect jump as call")
                }
                if hasIndirectWarning {
                    let indent = String(line[indentRange])
                    let lhs = String(line[lhsRange])
                    var fnExpr = String(line[fnRange]).trimmingCharacters(in: .whitespaces)
                    if fnExpr.hasPrefix("*(code **)") {
                        fnExpr = "*(\(fnExpr.dropFirst(1)))"
                    }
                    let rawArgs = String(line[argsRange]).trimmingCharacters(in: .whitespaces)
                    if rawArgs.isEmpty {
                        // Check if the immediately preceding non-comment statement is a bare recursive call
                        // whose `d0` return value is passed implicitly to a 1-arg indirect tail call.
                        var prevStmtIdx = idx - 1
                        while prevStmtIdx > sigIdx {
                            let pt = lines[prevStmtIdx].trimmingCharacters(in: .whitespaces)
                            if pt.isEmpty || pt.hasPrefix("/*") || pt.hasPrefix("//") {
                                prevStmtIdx -= 1
                                continue
                            }
                            break
                        }
                        if prevStmtIdx > sigIdx {
                            let prevLine = lines[prevStmtIdx]
                            let pr = NSRange(prevLine.startIndex..<prevLine.endIndex, in: prevLine)
                            if let sm = selfCallRegex.firstMatch(in: prevLine, range: pr),
                               let pIndentRange = Range(sm.range(at: 1), in: prevLine),
                               let pCallRange = Range(sm.range(at: 2), in: prevLine) {
                                let pIndent = String(prevLine[pIndentRange])
                                let pCall = String(prevLine[pCallRange])
                                lines[prevStmtIdx] = "\(pIndent)double unbin_d0_\(idx) = (\(pCall)).f64[0];"
                                lines[idx] = "\(indent)\(lhs) = (unbin_vec16_t){ .f64 = { (*(double (*)(double))(\(fnExpr)))(unbin_d0_\(idx)), 0.0 } };"
                                changed = true
                                continue
                            }
                        }
                        lines[idx] = "\(indent)\(lhs) = (unbin_vec16_t){ .f64 = { (*(double (*)(void))(\(fnExpr)))(), 0.0 } };"
                        changed = true
                        continue
                    } else {
                        let args = rawArgs.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                        var paramTypes: [String] = []
                        var callArgs: [String] = []
                        for arg in args {
                            if fpBitVars.contains(arg) {
                                paramTypes.append("double")
                                callArgs.append("unbin_bits_to_double(\(arg))")
                            } else {
                                paramTypes.append("uint64_t")
                                callArgs.append("(uint64_t)(\(arg))")
                            }
                        }
                        let proto = paramTypes.joined(separator: ", ")
                        let actuals = callArgs.joined(separator: ", ")
                        lines[idx] = "\(indent)\(lhs) = (unbin_vec16_t){ .f64 = { (*(double (*)(\(proto)))(\(fnExpr)))(\(actuals)), 0.0 } };"
                        changed = true
                        continue
                    }
                }
            }
            if let am = assignRegex.firstMatch(in: line, range: lr),
               let vRange = Range(am.range(at: 1), in: line),
               let rhsRange = Range(am.range(at: 2), in: line) {
                let varName = String(line[vRange])
                let rhs = String(line[rhsRange])
                if rhs.contains("\(selfFuncName)(") {
                    fpBitVars.insert(varName)
                } else {
                    fpBitVars.remove(varName)
                }
            }
        }
        return changed ? lines.joined(separator: "\n") : code
    }

    /// Simplifies pure scalar `double`-returning functions that Ghidra decompiled with
    /// `unbin_fvec16_t` return type (due to ARM64 `d0` zero-extending `q0`:
    /// `auVar1.f64[0] = <expr>; auVar1._8_8_ = 0; return auVar1;`) back to `double`
    /// so they follow the ARM64 `d0` floating-point return ABI (matching `libm` functions
    /// when called indirectly through `double (*)(...)` function pointers).
    static func simplifyScalarDoubleFvecReturn(in code: String) -> String {
        guard code.contains("unbin_fvec16_t "),
              code.contains(".f64[0] = "),
              code.contains("._8_8_ = 0;"),
              !code.contains("NEON_")
        else {
            return code
        }
        var lines = code.components(separatedBy: "\n")
        guard let sigIdx = lines.firstIndex(where: {
            let t = $0.trimmingCharacters(in: .whitespaces)
            return !t.isEmpty && !t.hasPrefix("/*") && !t.hasPrefix("//") && t.contains("(") && t.contains(")")
        }) else {
            return code
        }
        let sigTrimmed = lines[sigIdx].trimmingCharacters(in: .whitespaces)
        guard sigTrimmed.hasPrefix("unbin_fvec16_t "),
              let openP = sigTrimmed.firstIndex(of: "("),
              let closeP = sigTrimmed.lastIndex(of: ")"),
              openP < closeP
        else {
            return code
        }
        let params = String(sigTrimmed[sigTrimmed.index(after: openP)..<closeP]).trimmingCharacters(in: .whitespaces)
        guard params.contains("double ") || params.isEmpty || params == "void" else {
            return code
        }
        // Only simplify when all return statements return a single `unbin_vec16_t` variable
        // whose `.f64[0]` was written and whose `._8_8_` was zeroed.
        guard let retRegex = try? NSRegularExpression(
            pattern: #"^(\s*)return\s+([A-Za-z_][A-Za-z0-9_]*)\s*;$"#
        ) else {
            return code
        }
        var returnMatches: [(Int, String, String)] = []
        for idx in (sigIdx + 1)..<lines.count {
            let trimmed = lines[idx].trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("return") {
                let lr = NSRange(lines[idx].startIndex..<lines[idx].endIndex, in: lines[idx])
                guard let m = retRegex.firstMatch(in: lines[idx], range: lr),
                      let indentR = Range(m.range(at: 1), in: lines[idx]),
                      let varR = Range(m.range(at: 2), in: lines[idx])
                else {
                    return code
                }
                let varName = String(lines[idx][varR])
                guard code.contains("\(varName).f64[0] = "),
                      code.contains("\(varName)._8_8_ = 0;")
                else {
                    return code
                }
                returnMatches.append((idx, String(lines[idx][indentR]), varName))
            }
        }
        guard !returnMatches.isEmpty else { return code }
        if let range = lines[sigIdx].range(of: "unbin_fvec16_t ") {
            lines[sigIdx].replaceSubrange(range, with: "double ")
        }
        for (idx, indent, varName) in returnMatches {
            lines[idx] = "\(indent)return \(varName).f64[0];"
        }
        return lines.joined(separator: "\n")
    }

    /// Preserves Ghidra's contiguous stack-frame byte layout when a function has multiple
    /// `local_<hex>` / `*Stack_<hex>` variables and at least one is an array or has its address
    /// taken (`&local_30`), preventing Clang from reordering split stack structs or arrays
    /// (e.g. `aiStack_464 [3]` followed by `aiStack_458 [256]`, or `local_30`/`local_28`).
    static func packContiguousStackFrameVariables(in code: String) -> String {
        struct StackVar {
            let lineIndex: Int
            let baseType: String
            let name: String
            let hexOffset: Int
            let arrayCount: Int?
        }

        var lines = code.components(separatedBy: .newlines)
        guard let openBraceIndex = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "{" }) else {
            return code
        }

        let declPattern = #"^\s+([A-Za-z_][A-Za-z0-9_\s]*?(?:\s*\*+)*)\s*((?:local|[A-Za-z]+Stack)_([0-9a-fA-F]+))(?:\s*\[\s*(\d+)\s*\])?\s*;$"#
        guard let declRegex = try? NSRegularExpression(pattern: declPattern) else {
            return code
        }

        var stackVars: [StackVar] = []
        var scanIndex = openBraceIndex + 1
        while scanIndex < lines.count {
            let line = lines[scanIndex]
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty {
                break
            }
            if trimmed.contains("=") || trimmed.contains("(") {
                break
            }
            let nsRange = NSRange(line.startIndex..<line.endIndex, in: line)
            if let match = declRegex.firstMatch(in: line, options: [], range: nsRange),
               match.numberOfRanges >= 4,
               let typeRange = Range(match.range(at: 1), in: line),
               let nameRange = Range(match.range(at: 2), in: line),
               let hexRange = Range(match.range(at: 3), in: line),
               let hexOffset = Int(line[hexRange], radix: 16) {
                let baseType = String(line[typeRange]).trimmingCharacters(in: .whitespaces)
                let name = String(line[nameRange])
                var arrayCount: Int? = nil
                if match.numberOfRanges >= 5, let countRange = Range(match.range(at: 4), in: line) {
                    arrayCount = Int(line[countRange])
                }
                if !baseType.isEmpty, !baseType.hasPrefix("return"), !baseType.hasPrefix("goto") {
                    stackVars.append(StackVar(
                        lineIndex: scanIndex,
                        baseType: baseType,
                        name: name,
                        hexOffset: hexOffset,
                        arrayCount: arrayCount
                    ))
                }
            }
            scanIndex += 1
        }

        guard stackVars.count >= 2 else { return code }
        let offsets = stackVars.map(\.hexOffset)
        guard Set(offsets).count == offsets.count,
              let maxOff = offsets.max(),
              let minOff = offsets.min(),
              maxOff > minOff,
              (maxOff - minOff) <= 65_536 else {
            return code
        }

        let bodyText = lines[scanIndex...].joined(separator: "\n")
        let hasArrayOrAddressTaken = stackVars.contains { v in
            if v.arrayCount != nil { return true }
            let addrPattern = #"&\s*"# + NSRegularExpression.escapedPattern(for: v.name) + #"\b"#
            return bodyText.range(of: addrPattern, options: .regularExpression) != nil
        }
        guard hasArrayOrAddressTaken else { return code }

        var maxEnd = 0
        for v in stackVars {
            let relOff = maxOff - v.hexOffset
            let elemBytes: Int
            if v.baseType.contains("vec16") || v.baseType.contains("undefined16") {
                elemBytes = 16
            } else if v.baseType.contains("*") || v.baseType.contains("long") || v.baseType.contains("double") || v.baseType.contains("undefined8") || v.baseType.contains("ulong") {
                elemBytes = 8
            } else {
                elemBytes = 8
            }
            let size = (v.arrayCount ?? 1) * elemBytes
            maxEnd = max(maxEnd, relOff + size)
        }
        let frameSize = ((maxEnd + 64 + 15) / 16) * 16
        guard frameSize > 0, frameSize <= 1_048_576 else { return code }

        var defineLines: [String] = ["  _Alignas(16) uint8_t unbin_stack_frame[\(frameSize)] = {0};"]
        var undefLines: [String] = []
        let oddUndefinedWidths: [String: Int] = [
            "undefined3": 3,
            "undefined5": 5,
            "undefined6": 6,
            "undefined7": 7
        ]
        var oddVarsByName: [String: Int] = [:]
        for v in stackVars {
            let relOff = maxOff - v.hexOffset
            let relHex = String(format: "0x%x", relOff)
            if let count = v.arrayCount {
                defineLines.append("#define \(v.name) (*(\(v.baseType) (*)[ \(count) ])(unbin_stack_frame + \(relHex)))")
            } else {
                defineLines.append("#define \(v.name) (*(\(v.baseType) *)(unbin_stack_frame + \(relHex)))")
                if let w = oddUndefinedWidths[v.baseType] {
                    oddVarsByName[v.name] = w
                }
            }
            undefLines.append("#undef \(v.name)")
        }

        let oddAssignRegex: NSRegularExpression? = oddVarsByName.isEmpty
            ? nil
            : (try? NSRegularExpression(pattern: #"^([ \t]*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+)\s*;([ \t]*(?://.*|/\*.*\*/)?)$"#))

        let firstLineIdx = stackVars[0].lineIndex
        let removedIndices = Set(stackVars.dropFirst().map(\.lineIndex))
        var rebuilt: [String] = []
        rebuilt.reserveCapacity(lines.count + defineLines.count + undefLines.count)
        for (idx, line) in lines.enumerated() {
            if idx == firstLineIdx {
                rebuilt.append(contentsOf: defineLines)
            } else if removedIndices.contains(idx) {
                continue
            } else if idx >= scanIndex,
                      let oddAssignRegex,
                      let m = oddAssignRegex.firstMatch(in: line, range: NSRange(line.startIndex..<line.endIndex, in: line)),
                      let indentR = Range(m.range(at: 1), in: line),
                      let lhsR = Range(m.range(at: 2), in: line),
                      let rhsR = Range(m.range(at: 3), in: line),
                      let byteWidth = oddVarsByName[String(line[lhsR])] {
                let indent = String(line[indentR])
                let lhs = String(line[lhsR])
                let rhs = String(line[rhsR]).trimmingCharacters(in: .whitespaces)
                let trail = Range(m.range(at: 4), in: line).map { String(line[$0]) } ?? ""
                rebuilt.append("\(indent){ uint64_t _unbin_sv = (uint64_t)(\(rhs)); memcpy((void *)&(\(lhs)), &_unbin_sv, \(byteWidth)); }\(trail)")
            } else {
                rebuilt.append(line)
            }
        }
        rebuilt.append(contentsOf: undefLines)
        return rebuilt.joined(separator: "\n")
    }

    /// Recovers return values dropped by Ghidra on ARM64 `-O2`/`-O3` stack-canary epilogues where
    /// `x0`/`w0` is live into `___stack_chk_fail(<expr>); } return;` across one or more epilogues
    /// (including integer literals `0`/`1`, casts, and identifiers) and Ghidra mis-infers `void`.
    static func recoverStackCanaryDroppedReturn(in code: String) -> String {
        let epiloguePattern = #"(___?stack_chk_fail\s*\(\s*([^;]+?)\s*\)\s*;\s*\}\s*(?:(?://[^\n]*|/\*.*?\*/)\s*)*)return\s*;"#
        guard let epilogueRegex = try? NSRegularExpression(pattern: epiloguePattern, options: [.dotMatchesLineSeparators]) else {
            return code
        }
        let matches = epilogueRegex.matches(in: code, range: NSRange(code.startIndex..<code.endIndex, in: code))
        guard !matches.isEmpty else {
            return code
        }
        let headerPattern = #"(?m)^(\s*)void(\s+[A-Za-z_][A-Za-z0-9_]*\s*\()"#
        guard let headerRegex = try? NSRegularExpression(pattern: headerPattern),
              let initialHeaderMatch = headerRegex.firstMatch(in: code, range: NSRange(code.startIndex..<code.endIndex, in: code)) else {
            return code
        }
        let headerUpperBoundUTF16 = initialHeaderMatch.range.upperBound
        var updated = code
        var replacedAny = false
        // Replace epilogues in reverse offset order so earlier offsets remain valid.
        for epilogueMatch in matches.reversed() {
            guard epilogueMatch.range.location >= headerUpperBoundUTF16,
                  let fullRange = Range(epilogueMatch.range, in: updated),
                  let retExprRange = Range(epilogueMatch.range(at: 2), in: updated) else {
                continue
            }
            let retExpr = String(updated[retExprRange]).trimmingCharacters(in: .whitespaces)
            guard !retExpr.isEmpty else { continue }
            let replacementEpilogue = "___stack_chk_fail();\n  }\n  return \(retExpr);"
            updated.replaceSubrange(fullRange, with: replacementEpilogue)
            replacedAny = true
        }
        guard replacedAny else { return code }
        guard let updatedHeaderMatch = headerRegex.firstMatch(in: updated, range: NSRange(updated.startIndex..<updated.endIndex, in: updated)),
              let headerRange = Range(updatedHeaderMatch.range, in: updated),
              let indentRange = Range(updatedHeaderMatch.range(at: 1), in: updated),
              let nameRange = Range(updatedHeaderMatch.range(at: 2), in: updated) else {
            return code
        }
        updated.replaceSubrange(headerRange, with: "\(updated[indentRange])int64_t\(updated[nameRange])")
        if let openBraceIdx = updated.firstIndex(of: "{"),
           let bareReturnRegex = try? NSRegularExpression(pattern: #"(?m)^([ \t]*)return\s*;$"#) {
            let bodyNSRange = NSRange(openBraceIdx..<updated.endIndex, in: updated)
            updated = bareReturnRegex.stringByReplacingMatches(in: updated, range: bodyNSRange, withTemplate: "$1return 0;")
        }
        return updated
    }

    /// Extracts a clean C forward declaration from the first function header line of normalized pseudocode.
    static func extractForwardDeclaration(from normalizedPseudocode: String) -> String? {
        let lines = normalizedPseudocode.components(separatedBy: .newlines)
        var headerLines: [String] = []
        for raw in lines {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("//") || trimmed.hasPrefix("/*") || trimmed.hasPrefix("*") {
                continue
            }
            if trimmed.hasPrefix("{") {
                break
            }
            if let braceIdx = trimmed.firstIndex(of: "{") {
                let before = String(trimmed[..<braceIdx]).trimmingCharacters(in: .whitespaces)
                if !before.isEmpty { headerLines.append(before) }
                break
            }
            headerLines.append(trimmed)
            if trimmed.contains(")") {
                break
            }
        }
        let joined = headerLines.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines)
        guard joined.contains("("), joined.contains(")") else { return nil }
        return joined.hasSuffix(";") ? joined : "\(joined);"
    }

    /// Parses the parameter count and void-return status from a C forward declaration.
    static func parseDeclarationSignature(_ declaration: String) -> (arity: Int, returnsVoid: Bool) {
        guard let openIdx = declaration.firstIndex(of: "("),
              let closeIdx = declaration.lastIndex(of: ")"),
              openIdx < closeIdx else {
            return (0, false)
        }
        let prefix = declaration[..<openIdx].trimmingCharacters(in: .whitespacesAndNewlines)
        let returnsVoid = prefix.hasPrefix("void ") && !prefix.contains("void *") && !prefix.contains("void*")

        let paramsBody = declaration[declaration.index(after: openIdx)..<closeIdx]
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if paramsBody.isEmpty || paramsBody == "void" {
            return (0, returnsVoid)
        }
        let args = splitTopLevelArguments(String(paramsBody))
        return (args.count, returnsVoid)
    }

    /// Splits a C argument or parameter list by top-level commas, preserving nested parentheses and string literals.
    static func splitTopLevelArguments(_ text: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var parenDepth = 0
        var inString = false
        var escaped = false

        for ch in text {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if inString {
                current.append(ch)
                if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inString = false
                }
                continue
            }
            if ch == "\"" {
                inString = true
                current.append(ch)
            } else if ch == "(" {
                parenDepth += 1
                current.append(ch)
            } else if ch == ")" {
                parenDepth = max(0, parenDepth - 1)
                current.append(ch)
            } else if ch == "," && parenDepth == 0 {
                parts.append(current.trimmingCharacters(in: .whitespaces))
                current = ""
            } else {
                current.append(ch)
            }
        }
        let tail = current.trimmingCharacters(in: .whitespaces)
        if !tail.isEmpty || !parts.isEmpty {
            parts.append(tail)
        }
        return parts
    }

    /// Widens 32-bit integer parameters (e.g. `uint param_2`, `int param_2`, `undefined4 param_2`)
    /// to `uintptr_t` when the function body passes that parameter directly into a callee parameter
    /// declared as a pointer type (`*`), preventing 64-bit ARM64 pointer truncation.
    static func widenTruncatedPointerParameters(
        declarations: inout [String],
        implementationsByModule: inout [String: [String]]
    ) {
        guard let declRegex = try? NSRegularExpression(
            pattern: #"^\s*[^\(\n;]+?\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)\n]*)\)\s*;\s*$"#
        ),
              let narrowParamRegex = try? NSRegularExpression(
            pattern: #"^\s*(uint|int|undefined4|uint32_t|int32_t|dword)\s+(param_\d+)\s*$"#
        ) else {
            return
        }

        // 1. Collect 0-based pointer parameter indices for every declared function.
        var pointerParamIndices: [String: Set<Int>] = [:]
        for decl in declarations {
            let r = NSRange(decl.startIndex..<decl.endIndex, in: decl)
            guard let m = declRegex.firstMatch(in: decl, options: [], range: r),
                  let nameRange = Range(m.range(at: 1), in: decl),
                  let paramsRange = Range(m.range(at: 2), in: decl) else { continue }
            let calleeName = String(decl[nameRange])
            let paramsStr = String(decl[paramsRange]).trimmingCharacters(in: .whitespaces)
            if paramsStr.isEmpty || paramsStr == "void" { continue }
            let params = splitTopLevelArguments(paramsStr)
            var ptrIndices = Set<Int>()
            for (idx, p) in params.enumerated() where p.contains("*") {
                ptrIndices.insert(idx)
            }
            if !ptrIndices.isEmpty {
                pointerParamIndices[calleeName] = ptrIndices
            }
        }
        guard !pointerParamIndices.isEmpty else { return }

        guard let sigRegex = try? NSRegularExpression(
            pattern: #"^[^\(\n;{}]+?\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)\n]*)\)\s*$"#
        ),
              let callRegex = try? NSRegularExpression(
            pattern: #"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;\n{}]*)\)"#
        ) else {
            return
        }

        var widenedParamsByFunction: [String: Set<String>] = [:]

        // 2. Scan each function implementation and widen any narrow param passed to a pointer param.
        for (modKey, blocks) in implementationsByModule {
            var updatedBlocks = blocks
            var modChanged = false
            for bIdx in 0..<updatedBlocks.count {
                let block = updatedBlocks[bIdx]
                var lines = block.components(separatedBy: "\n")
                var sigLineIdx: Int?
                var funcName: String?
                var paramsStr: String?
                for (lIdx, line) in lines.enumerated() {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    if trimmed.isEmpty || trimmed.hasPrefix("/*") || trimmed.hasPrefix("*") || trimmed.hasPrefix("//") {
                        continue
                    }
                    if trimmed == "{" { break }
                    let r = NSRange(line.startIndex..<line.endIndex, in: line)
                    if let m = sigRegex.firstMatch(in: line, options: [], range: r),
                       let nr = Range(m.range(at: 1), in: line),
                       let pr = Range(m.range(at: 2), in: line) {
                        sigLineIdx = lIdx
                        funcName = String(line[nr])
                        paramsStr = String(line[pr])
                        break
                    }
                }
                guard let sIdx = sigLineIdx, let fName = funcName, let pStr = paramsStr else { continue }
                let params = splitTopLevelArguments(pStr)
                var narrowParams: [String: String] = [:] // paramName -> oldType
                for p in params {
                    let pr = NSRange(p.startIndex..<p.endIndex, in: p)
                    if let m = narrowParamRegex.firstMatch(in: p, options: [], range: pr),
                       let tr = Range(m.range(at: 1), in: p),
                       let nr = Range(m.range(at: 2), in: p) {
                        narrowParams[String(p[nr])] = String(p[tr])
                    }
                }
                guard !narrowParams.isEmpty else { continue }

                var toWiden = Set<String>()
                for lIdx in (sIdx + 1)..<lines.count {
                    let line = lines[lIdx]
                    let r = NSRange(line.startIndex..<line.endIndex, in: line)
                    for m in callRegex.matches(in: line, options: [], range: r) {
                        guard let cr = Range(m.range(at: 1), in: line),
                              let ar = Range(m.range(at: 2), in: line) else { continue }
                        let callee = String(line[cr])
                        guard let ptrIndices = pointerParamIndices[callee] else { continue }
                        let args = splitTopLevelArguments(String(line[ar]))
                        for idx in ptrIndices where idx < args.count {
                            let arg = args[idx].trimmingCharacters(in: .whitespaces)
                            if narrowParams[arg] != nil {
                                toWiden.insert(arg)
                            }
                        }
                    }
                }
                guard !toWiden.isEmpty else { continue }

                var sigLine = lines[sIdx]
                for paramName in toWiden {
                    if let oldType = narrowParams[paramName],
                       let repRegex = try? NSRegularExpression(pattern: #"\b"# + NSRegularExpression.escapedPattern(for: oldType) + #"\s+"# + NSRegularExpression.escapedPattern(for: paramName) + #"\b"#) {
                        let r = NSRange(sigLine.startIndex..<sigLine.endIndex, in: sigLine)
                        sigLine = repRegex.stringByReplacingMatches(in: sigLine, options: [], range: r, withTemplate: "uintptr_t \(paramName)")
                    }
                }
                lines[sIdx] = sigLine
                updatedBlocks[bIdx] = lines.joined(separator: "\n")
                widenedParamsByFunction[fName, default: []].formUnion(toWiden)
                modChanged = true
            }
            if modChanged {
                implementationsByModule[modKey] = updatedBlocks
            }
        }

        guard !widenedParamsByFunction.isEmpty else { return }

        // 3. Synchronize forward declarations in `recovered.h`.
        for dIdx in 0..<declarations.count {
            let decl = declarations[dIdx]
            let r = NSRange(decl.startIndex..<decl.endIndex, in: decl)
            guard let m = declRegex.firstMatch(in: decl, options: [], range: r),
                  let nr = Range(m.range(at: 1), in: decl) else { continue }
            let fName = String(decl[nr])
            guard let widened = widenedParamsByFunction[fName] else { continue }
            var updatedDecl = decl
            for paramName in widened {
                if let repRegex = try? NSRegularExpression(pattern: #"\b(?:uint|int|undefined4|uint32_t|int32_t|dword)\s+"# + NSRegularExpression.escapedPattern(for: paramName) + #"\b"#) {
                    let dr = NSRange(updatedDecl.startIndex..<updatedDecl.endIndex, in: updatedDecl)
                    updatedDecl = repRegex.stringByReplacingMatches(in: updatedDecl, options: [], range: dr, withTemplate: "uintptr_t \(paramName)")
                }
            }
            declarations[dIdx] = updatedDecl
        }
    }


    /// Packs Ghidra 16-byte SIMD physical register clusters (`register0x<7hex><1..f>` paired with
    /// byte-0 variables `bVarN` and whole-register `_bVarN` aliases) into a single `unbin_vec16_t`
    /// union so lane writes, `NEON_ext(_bVarN, ...)`, and sub-register reads (`&bVarN + 3`) alias
    /// the same 16-byte backing storage.
    static func packContiguousRegisterClusterVariables(in code: String) -> String {
        guard code.contains("register0x"),
              let regRegex = try? NSRegularExpression(pattern: #"\bregister0x([0-9a-fA-F]{7})([1-9a-fA-F])\b"#),
              let byteDeclRegex = try? NSRegularExpression(pattern: #"^[ \t]*(?:byte|undefined1|uint8_t)\s+([A-Za-z_][A-Za-z0-9_]*)\s*;$"#) else {
            return code
        }
        let fullRange = NSRange(code.startIndex..<code.endIndex, in: code)
        var lanesByBase: [String: Set<String>] = [:]
        for match in regRegex.matches(in: code, options: [], range: fullRange) {
            guard match.numberOfRanges >= 3,
                  let baseRange = Range(match.range(at: 1), in: code),
                  let laneRange = Range(match.range(at: 2), in: code) else { continue }
            let base = String(code[baseRange]).lowercased()
            let lane = String(code[laneRange]).lowercased()
            lanesByBase[base, default: []].insert(lane)
        }
        let validBases = lanesByBase.filter { $0.value.count >= 2 }.keys.sorted()
        guard !validBases.isEmpty else { return code }

        var lines = code.components(separatedBy: "\n")
        guard let openBraceIdx = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "{" }),
              let closeBraceIdx = lines.lastIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "}" }),
              openBraceIdx < closeBraceIdx else {
            return code
        }

        // Map declared byte variables to the register base they precede (e.g. `bVar64 = ...` right before `register0x000050c1 = ...`).
        var declaredByteVars: [String: Int] = [:]
        for idx in (openBraceIdx + 1)..<closeBraceIdx {
            let line = lines[idx]
            let lr = NSRange(line.startIndex..<line.endIndex, in: line)
            if let m = byteDeclRegex.firstMatch(in: line, options: [], range: lr),
               m.numberOfRanges >= 2,
               let vr = Range(m.range(at: 1), in: line) {
                declaredByteVars[String(line[vr])] = idx
            }
        }

        var aliasVarsByBase: [String: [String]] = [:]
        var declIndicesToRemove: Set<Int> = []
        for base in validBases {
            let lane1Token = "register0x\(base)1"
            var matchedVars: [String] = []
            for idx in (openBraceIdx + 1)..<closeBraceIdx {
                if lines[idx].contains("\(lane1Token) =") || lines[idx].contains("\(lane1Token)=") {
                    // Check up to 2 preceding lines for `<byteVar> = ...;` where `_<byteVar>` is used in the function.
                    let startLookback = max(openBraceIdx + 1, idx - 2)
                    for prevIdx in stride(from: idx - 1, through: startLookback, by: -1) {
                        let prevTrimmed = lines[prevIdx].trimmingCharacters(in: .whitespaces)
                        if let eqIdx = prevTrimmed.firstIndex(of: "=") {
                            let lhs = prevTrimmed[..<eqIdx].trimmingCharacters(in: .whitespaces)
                            if let declIdx = declaredByteVars[lhs],
                               code.contains("_\(lhs)") {
                                if !matchedVars.contains(lhs) {
                                    matchedVars.append(lhs)
                                }
                                declIndicesToRemove.insert(declIdx)
                                break
                            }
                        }
                    }
                }
            }
            aliasVarsByBase[base] = matchedVars
        }

        var headerLines: [String] = []
        var undefLines: [String] = []
        for base in validBases {
            let vecName = "unbin_reg_\(base)"
            headerLines.append("  unbin_vec16_t \(vecName) = {0};")
            for laneInt in 1...15 {
                let hex = String(format: "%x", laneInt)
                let regName = "register0x\(base)\(hex)"
                if lanesByBase[base]?.contains(hex) == true {
                    headerLines.append("#define \(regName) (\(vecName).u8[\(laneInt)])")
                    undefLines.append("#undef \(regName)")
                }
            }
            for varName in aliasVarsByBase[base] ?? [] {
                headerLines.append("#define \(varName) (\(vecName).u8[0])")
                headerLines.append("#define _\(varName) (\(vecName))")
                undefLines.append("#undef \(varName)")
                undefLines.append("#undef _\(varName)")
            }
        }

        var output: [String] = []
        output.reserveCapacity(lines.count + headerLines.count + undefLines.count)
        for (idx, line) in lines.enumerated() {
            if declIndicesToRemove.contains(idx) {
                continue
            }
            if idx == closeBraceIdx {
                output.append(contentsOf: undefLines)
            }
            output.append(line)
            if idx == openBraceIdx {
                output.append(contentsOf: headerLines)
            }
        }
        return output.joined(separator: "\n")
    }

    static func formatObjectiveCMethodDeclaration(selector: String) -> String {
        let trimmed = selector.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return "- (id)unbin_unnamed_selector;"
        }
        guard trimmed.contains(":") else {
            return "- (id)\(trimmed);"
        }
        let rawParts = trimmed.split(separator: ":", omittingEmptySubsequences: false)
        var segments: [String] = []
        let colonCount = rawParts.count - 1
        for idx in 0..<colonCount {
            let keyword = String(rawParts[idx])
            segments.append("\(keyword):(id)arg\(idx)")
        }
        if let trailing = rawParts.last, !trailing.isEmpty {
            segments.append(String(trailing))
        }
        return "- (id)\(segments.joined(separator: " "));"
    }
}
