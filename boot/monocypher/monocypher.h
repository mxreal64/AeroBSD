// Monocypher API header (vendored subset for AeroBSD boot stub)
#pragma once
#include <stdint.h>
#include <stddef.h>

// ── SHA-512 ───────────────────────────────────────────────────────────────
typedef struct {
    uint64_t H[8];
    uint64_t input_size;   // bytes processed so far
    uint8_t  buf[128];
    size_t   buf_size;
} crypto_sha512_ctx;

void crypto_sha512_init  (crypto_sha512_ctx *ctx);
void crypto_sha512_update(crypto_sha512_ctx *ctx, const uint8_t *in, size_t len);
void crypto_sha512_final (crypto_sha512_ctx *ctx, uint8_t hash[64]);

// ── Ed25519 verify ────────────────────────────────────────────────────────
// Returns 0 on success, -1 on failure.
int crypto_eddsa_check(const uint8_t sig[64], const uint8_t pub[32],
                       const uint8_t *msg, size_t msg_len);
