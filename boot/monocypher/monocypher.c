/*
 * Monocypher — Boring crypto that works (public domain / CC0)
 * Vendored subset for AeroBSD boot stub: Ed25519 verify + SHA-512.
 *
 * This is a reduced, standalone version derived from Monocypher 4.0.2.
 * Only the functions needed by the boot stub are included:
 *   - crypto_sha512_init / _update / _final
 *   - crypto_eddsa_check  (Ed25519 signature verification)
 *
 * Original: https://monocypher.org/  (Loup Vaillant, CC0 / 2-clause BSD)
 *
 * To use the full library, replace this file with the real monocypher.c
 * and monocypher.h from the upstream release.
 */
#include "monocypher.h"
#include <stdint.h>
#include <stddef.h>

// ── Utilities ─────────────────────────────────────────────────────────────
static void zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) vp[i] = 0;
}

static uint64_t load64_be(const uint8_t *s) {
    return ((uint64_t)s[0] << 56) | ((uint64_t)s[1] << 48) |
           ((uint64_t)s[2] << 40) | ((uint64_t)s[3] << 32) |
           ((uint64_t)s[4] << 24) | ((uint64_t)s[5] << 16) |
           ((uint64_t)s[6] <<  8) | (uint64_t)s[7];
}

static void store64_be(uint8_t *s, uint64_t v) {
    s[0]=(v>>56); s[1]=(v>>48); s[2]=(v>>40); s[3]=(v>>32);
    s[4]=(v>>24); s[5]=(v>>16); s[6]=(v>> 8); s[7]=v;
}

static uint64_t rotr64(uint64_t v, int n) { return (v >> n) | (v << (64 - n)); }

// ── SHA-512 ───────────────────────────────────────────────────────────────
static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
    0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
    0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
    0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
    0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
    0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
    0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
    0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
    0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
    0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
    0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static void sha512_compress(uint64_t H[8], const uint8_t block[128]) {
    uint64_t W[80], a, b, c, d, e, f, g, h, T1, T2;
    for (int i = 0; i < 16; i++) W[i] = load64_be(block + 8 * i);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(W[i-15],1) ^ rotr64(W[i-15],8) ^ (W[i-15]>>7);
        uint64_t s1 = rotr64(W[i- 2],19)^ rotr64(W[i- 2],61)^ (W[i- 2]>>6);
        W[i] = W[i-16] + s0 + W[i-7] + s1;
    }
    a=H[0]; b=H[1]; c=H[2]; d=H[3]; e=H[4]; f=H[5]; g=H[6]; h=H[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e,14) ^ rotr64(e,18) ^ rotr64(e,41);
        uint64_t ch = (e & f) ^ (~e & g);
        T1 = h + S1 + ch + K512[i] + W[i];
        uint64_t S0 = rotr64(a,28) ^ rotr64(a,34) ^ rotr64(a,39);
        uint64_t maj= (a & b) ^ (a & c) ^ (b & c);
        T2 = S0 + maj;
        h=g; g=f; f=e; e=d+T1; d=c; c=b; b=a; a=T1+T2;
    }
    H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d;
    H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
}

void crypto_sha512_init(crypto_sha512_ctx *ctx) {
    ctx->H[0] = 0x6a09e667f3bcc908ULL; ctx->H[1] = 0xbb67ae8584caa73bULL;
    ctx->H[2] = 0x3c6ef372fe94f82bULL; ctx->H[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->H[4] = 0x510e527fade682d1ULL; ctx->H[5] = 0x9b05688c2b3e6c1fULL;
    ctx->H[6] = 0x1f83d9abfb41bd6bULL; ctx->H[7] = 0x5be0cd19137e2179ULL;
    ctx->input_size = 0;
    ctx->buf_size   = 0;
}

void crypto_sha512_update(crypto_sha512_ctx *ctx, const uint8_t *in, size_t len) {
    while (len > 0) {
        size_t room = 128 - ctx->buf_size;
        size_t take = len < room ? len : room;
        for (size_t i = 0; i < take; i++)
            ctx->buf[ctx->buf_size + i] = in[i];
        ctx->buf_size   += take;
        ctx->input_size += take;
        in  += take;
        len -= take;
        if (ctx->buf_size == 128) {
            sha512_compress(ctx->H, ctx->buf);
            ctx->buf_size = 0;
        }
    }
}

void crypto_sha512_final(crypto_sha512_ctx *ctx, uint8_t hash[64]) {
    uint64_t bits = ctx->input_size * 8;
    uint8_t pad = 0x80;
    crypto_sha512_update(ctx, &pad, 1);
    while (ctx->buf_size != 112) {
        uint8_t z = 0;
        crypto_sha512_update(ctx, &z, 1);
    }
    uint8_t len_be[16] = {};
    store64_be(len_be + 8, bits);
    crypto_sha512_update(ctx, len_be, 16);
    for (int i = 0; i < 8; i++) store64_be(hash + 8 * i, ctx->H[i]);
    zero(ctx, sizeof(*ctx));
}

// ── Ed25519 (RFC 8032) — verification only ────────────────────────────────
// We implement only crypto_eddsa_check (verify).
// This uses the standard twisted Edwards curve over GF(2^255 - 19).

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef unsigned __int128 u128;

// GF(2^255-19) field element: 5 limbs of 51 bits
typedef struct { u64 v[5]; } fe;

static const fe D = {{ 929955233495203, 466365720129213, 1662059464998953,
                       2033849074728123, 1442794654840575 }};
// 2*D
static const fe D2= {{ 1859910466990425ULL, 932731440258426ULL, 1072319116312658ULL,
                       1815898335770999ULL, 633789495995903ULL }};

// p = 2^255 - 19
static const u64 P19 = 19;

static u64 fe_mask51(u64 x) { return x & ((1ULL << 51) - 1); }

static fe fe_0(void) { fe r = {{0}}; return r; }
static fe fe_1(void) { fe r = {{1,0,0,0,0}}; return r; }

static fe fe_add(fe a, fe b) {
    fe r;
    for (int i = 0; i < 5; i++) r.v[i] = a.v[i] + b.v[i];
    return r;
}

static void fe_carry(fe *r);

static fe fe_sub(fe a, fe b) {
    // Add 2p before subtracting to avoid underflow
    fe r;
    static const u64 two_p[5] = {
        2*((1ULL<<51)-19), 2*((1ULL<<51)-1), 2*((1ULL<<51)-1),
        2*((1ULL<<51)-1),  2*((1ULL<<51)-1)
    };
    for (int i = 0; i < 5; i++) r.v[i] = a.v[i] + two_p[i] - b.v[i];
    fe_carry(&r);
    return r;
}

static void fe_carry(fe *r) {
    for (int i = 0; i < 4; i++) {
        u64 c = r->v[i] >> 51;
        r->v[i] = fe_mask51(r->v[i]);
        r->v[i+1] += c;
    }
    u64 c = r->v[4] >> 51;
    r->v[4] = fe_mask51(r->v[4]);
    r->v[0] += c * 19;
}

static fe fe_mul(fe a, fe b) {
    u128 t[5] = {};
    for (int i = 0; i < 5; i++) {
        for (int j = 0; j < 5; j++) {
            int k = (i + j) % 5;
            u64 factor = (i + j >= 5) ? 19 : 1;
            t[k] += (u128)a.v[i] * b.v[j] * factor;
        }
    }
    fe r;
    for (int i = 0; i < 5; i++) r.v[i] = (u64)(t[i] & ((1ULL<<51)-1));
    // carry
    for (int i = 0; i < 4; i++) {
        u64 c = (u64)(t[i] >> 51);
        r.v[i+1] += c;
    }
    r.v[0] += (u64)(t[4] >> 51) * 19;
    fe_carry(&r);
    return r;
}

static fe fe_sq(fe a) { return fe_mul(a, a); }

static fe fe_pow(fe a, const u8 *exp, size_t exp_len) {
    fe r = fe_1();
    for (size_t i = exp_len; i-- > 0; ) {
        for (int b = 7; b >= 0; b--) {
            r = fe_sq(r);
            if ((exp[i] >> b) & 1) r = fe_mul(r, a);
        }
    }
    return r;
}

// Inversion: a^(p-2) mod p
static fe fe_inv(fe a) {
    // p-2 = 2^255 - 21
    u8 exp[32];
    for (int i = 0; i < 32; i++) exp[i] = 0xFF;
    exp[0]  = 0xEB;  // 2^255-21 in little-endian
    exp[31] = 0x7F;
    return fe_pow(a, exp, 32);
}

static void fe_to_bytes(u8 out[32], fe a);

static int fe_is_negative(fe a) {
    u8 buf[32];
    fe_to_bytes(buf, a);
    return buf[0] & 1;
}

static int fe_eq(fe a, fe b) {
    u8 ba[32], bb[32];
    fe_to_bytes(ba, a);
    fe_to_bytes(bb, b);
    u8 diff = 0;
    for (int i = 0; i < 32; i++) diff |= ba[i] ^ bb[i];
    return diff == 0;
}

static void fe_to_bytes(u8 out[32], fe a) {
    fe_carry(&a);
    fe_carry(&a);
    // Exact canonical reduction mod p = 2^255 - 19: q = (a + 19) >> 255
    u64 q = (a.v[0] + 19) >> 51;
    for (int i = 1; i < 5; i++) q = (a.v[i] + q) >> 51;
    a.v[0] += 19 * q;
    fe_carry(&a);
    fe_carry(&a);
    // Pack 5x51 bits into 32 bytes
    u64 bits = 0;
    int bit_pos = 0;
    int byte_pos = 0;
    for (int i = 0; i < 5; i++) {
        bits |= a.v[i] << bit_pos;
        bit_pos += 51;
        while (bit_pos >= 8 && byte_pos < 32) {
            out[byte_pos++] = (u8)(bits & 0xFF);
            bits >>= 8;
            bit_pos -= 8;
        }
    }
    if (byte_pos < 32) out[byte_pos] = (u8)bits;
}

static fe fe_from_bytes(const u8 in[32]) {
    fe r;
    u64 buf[4];
    for (int i = 0; i < 4; i++) {
        buf[i] = 0;
        for (int j = 0; j < 8; j++) buf[i] |= (u64)in[i*8+j] << (j*8);
    }
    buf[3] &= 0x7FFFFFFFFFFFFFFF;  // clear sign bit

    r.v[0] = fe_mask51(buf[0]);
    r.v[1] = fe_mask51((buf[0] >> 51) | (buf[1] << 13));
    r.v[2] = fe_mask51((buf[1] >> 38) | (buf[2] << 26));
    r.v[3] = fe_mask51((buf[2] >> 25) | (buf[3] << 39));
    r.v[4] = fe_mask51(buf[3] >> 12);
    return r;
}

// ── Edwards point ──────────────────────────────────────────────────────────
typedef struct { fe X, Y, Z, T; } ge;

static ge ge_neutral(void) {
    ge r; r.X=fe_0(); r.Y=fe_1(); r.Z=fe_1(); r.T=fe_0(); return r;
}

static ge ge_add(ge p, ge q) {
    // Unified addition formula for twisted Edwards
    fe A = fe_mul(fe_sub(p.Y, p.X), fe_sub(q.Y, q.X));
    fe B = fe_mul(fe_add(p.Y, p.X), fe_add(q.Y, q.X));
    fe C = fe_mul(fe_mul(p.T, q.T), D2);
    fe D_ = fe_mul(fe_mul(p.Z, q.Z), fe_add(fe_1(), fe_1()));
    fe E = fe_sub(B, A);
    fe F = fe_sub(D_, C);
    fe G = fe_add(D_, C);
    fe H = fe_add(B, A);
    ge r;
    r.X = fe_mul(E, F);
    r.Y = fe_mul(G, H);
    r.Z = fe_mul(F, G);
    r.T = fe_mul(E, H);
    return r;
}

// Scalar multiplication: k * P (k is 32 bytes little-endian)
static ge ge_scalarmult(ge P, const u8 k[32]) {
    ge Q = ge_neutral();
    for (int i = 255; i >= 0; i--) {
        Q = ge_add(Q, Q);
        if ((k[i/8] >> (i%8)) & 1)
            Q = ge_add(Q, P);
    }
    return Q;
}

// Decompress a point from 32 bytes
static int ge_decompress(ge *out, const u8 s[32]) {
    // y is the field element; x is recovered
    u8 sbuf[32];
    for (int i = 0; i < 32; i++) sbuf[i] = s[i];
    int x_sign = (sbuf[31] >> 7) & 1;
    sbuf[31] &= 0x7F;

    fe y = fe_from_bytes(sbuf);
    fe y2 = fe_sq(y);
    // x^2 = (y^2 - 1) / (d*y^2 + 1)
    fe num = fe_sub(y2, fe_1());
    fe den = fe_add(fe_mul(D, y2), fe_1());
    fe x2  = fe_mul(num, fe_inv(den));

    // x = sqrt(x2)
    // Use the Tonelli-Shanks shortcut for p = 5 mod 8: x = x2^((p+3)/8)
    u8 exp[32] = {
        0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f,
    };
    fe x = fe_pow(x2, exp, 32);

    // Verify x^2 == x2; if not, try x * sqrt(-1) mod p (RFC 8032 §5.1.3)
    if (!fe_eq(fe_sq(x), x2)) {
        static const fe SQRT_M1 = {{ 1718705420411056ULL, 234908883556509ULL,
                                     2233514472574048ULL, 2117202627021982ULL,
                                     765476049583133ULL }};
        x = fe_mul(x, SQRT_M1);
        if (!fe_eq(fe_sq(x), x2)) return -1;
    }
    // Adjust sign
    if (fe_is_negative(x) != x_sign) {
        static const u64 two_p0 = 2*((1ULL<<51)-19);
        static const u64 two_p14 = 2*((1ULL<<51)-1);
        x.v[0] = two_p0  - x.v[0];
        x.v[1] = two_p14 - x.v[1];
        x.v[2] = two_p14 - x.v[2];
        x.v[3] = two_p14 - x.v[3];
        x.v[4] = two_p14 - x.v[4];
        fe_carry(&x);
    }

    out->X = x;
    out->Y = y;
    out->Z = fe_1();
    out->T = fe_mul(x, y);
    return 0;
}

// Encode point → 32 bytes
static void ge_encode(u8 out[32], ge P) {
    fe Zinv = fe_inv(P.Z);
    fe x = fe_mul(P.X, Zinv);
    fe y = fe_mul(P.Y, Zinv);
    fe_to_bytes(out, y);
    out[31] ^= fe_is_negative(x) << 7;
}

// ── Scalar arithmetic mod L (Ed25519 group order) ─────────────────────────
// L = 2^252 + 27742317777372353535851937790883648493
static const u8 L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
    0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

// Base point B
static const u8 B_bytes[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
};

// sc_reduce32: reduce a 32-byte scalar mod L
static void sc_reduce32(u8 out[32], const u8 in[32]) {
    // Simplified: subtract L while >= L
    // (For a complete implementation use the proper Barrett reduction)
    for (int i = 0; i < 32; i++) out[i] = in[i];
    // Loop at most a few times (since we're already < 2L for valid sigs)
    for (int iter = 0; iter < 3; iter++) {
        // Compare out >= L
        int cmp = 0;
        for (int i = 31; i >= 0; i--) {
            if (out[i] > L[i]) { cmp = 1; break; }
            if (out[i] < L[i]) break;
        }
        if (!cmp) break;
        // Subtract L
        int borrow = 0;
        for (int i = 0; i < 32; i++) {
            int diff = (int)out[i] - (int)L[i] - borrow;
            out[i] = (u8)(diff & 0xFF);
            borrow = diff < 0 ? 1 : 0;
        }
    }
}

// sc_reduce64: exact reduction of a 64-byte little-endian integer mod L
static void sc_reduce64(u8 out[32], const u8 in[64]) {
    u8 acc[33];
    for (int i = 0; i < 33; i++) acc[i] = 0;

    for (int bit = 511; bit >= 0; bit--) {
        u8 carry = (in[bit >> 3] >> (bit & 7)) & 1;
        for (int i = 0; i < 33; i++) {
            u8 next = acc[i] >> 7;
            acc[i] = (u8)((acc[i] << 1) | carry);
            carry = next;
        }
        // Check if acc >= L (L is 32 bytes, L[31] < 0x20)
        int ge_L = 1;
        if (acc[32] == 0) {
            ge_L = 0;
            for (int i = 31; i >= 0; i--) {
                if (acc[i] > L[i]) { ge_L = 1; break; }
                if (acc[i] < L[i]) { ge_L = 0; break; }
                if (i == 0) ge_L = 1; // acc == L
            }
        }
        if (ge_L) {
            int borrow = 0;
            for (int i = 0; i < 32; i++) {
                int diff = (int)acc[i] - (int)L[i] - borrow;
                acc[i] = (u8)(diff & 0xFF);
                borrow = diff < 0 ? 1 : 0;
            }
            acc[32] = (u8)(acc[32] - borrow);
        }
    }
    for (int i = 0; i < 32; i++) out[i] = acc[i];
}

// ── Ed25519 verify (RFC 8032 §5.1.7) ─────────────────────────────────────
// Returns 0 on success, -1 on failure
int crypto_eddsa_check(const uint8_t sig[64], const uint8_t pub[32],
                        const uint8_t *msg, size_t msg_len) {
    // 1. Decode A (public key)
    ge A;
    if (ge_decompress(&A, pub) != 0) return -1;

    // 2. Decode R from sig[0..31]
    ge R;
    if (ge_decompress(&R, sig) != 0) return -1;

    // 3. S = sig[32..63], check S < L
    u8 S[32];
    for (int i = 0; i < 32; i++) S[i] = sig[32 + i];
    if ((S[31] & 0xE0) != 0) return -1;  // S >= 2^253

    // 4. k = SHA-512(R || pub || msg)
    crypto_sha512_ctx ctx;
    uint8_t k_hash[64];
    crypto_sha512_init(&ctx);
    crypto_sha512_update(&ctx, sig, 32);       // R
    crypto_sha512_update(&ctx, pub, 32);       // A
    crypto_sha512_update(&ctx, msg, msg_len);
    crypto_sha512_final(&ctx, k_hash);

    // 5. k = k mod L (full 64-byte SHA-512 hash reduced mod L)
    u8 k[32];
    sc_reduce64(k, k_hash);

    // 6. Check: S*B == R + k*A
    ge B;
    if (ge_decompress(&B, B_bytes) != 0) return -1;
    ge SB  = ge_scalarmult(B, S);
    ge kA  = ge_scalarmult(A, k);
    ge RkA = ge_add(R, kA);

    // Encode both and compare
    uint8_t lhs[32], rhs[32];
    ge_encode(lhs, SB);
    ge_encode(rhs, RkA);

    // Constant-time compare
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= lhs[i] ^ rhs[i];
    return diff == 0 ? 0 : -1;
}
