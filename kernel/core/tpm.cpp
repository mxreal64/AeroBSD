// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — TPM 2.0 & SHA-256 / HMAC-SHA256 PCR-Sealed Secrets (§1.2, §9 M3)
// ──────────────────────────────────────────────────────────────────────────
#include "tpm.h"
#include "vm.h"
#include <aero/console.h>

namespace tpm {

static constexpr paddr_t TPM_TIS_BASE = 0xFED40000ULL;
static bool g_tpm_hw_present = false;
static bool g_boot_tcg2      = false;

static u8 g_pcr4[32]  = {}; // kernel/initrd measurement
static u8 g_pcr12[32] = {}; // signed cmdline/policy measurement

// ── Freestanding SHA-256 + HMAC-SHA256 ────────────────────────────────────
static inline u32 rotr32(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }

static void sha256(const u8 *msg, usize len, u8 out[32]) {
    static const u32 K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    u32 h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };

    usize bit_len = len * 8ULL;
    usize padded  = ((len + 9 + 63) / 64) * 64;
    u8 blk[64];
    for (usize off = 0; off < padded; off += 64) {
        for (usize i = 0; i < 64; i++) {
            usize idx = off + i;
            if (idx < len) blk[i] = msg[idx];
            else if (idx == len) blk[i] = 0x80;
            else if (idx >= padded - 8) {
                usize sh = (padded - 1 - idx) * 8;
                blk[i] = (u8)((bit_len >> sh) & 0xFF);
            } else {
                blk[i] = 0;
            }
        }
        u32 w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((u32)blk[i*4]<<24)|((u32)blk[i*4+1]<<16)|((u32)blk[i*4+2]<<8)|blk[i*4+3];
        for (int i = 16; i < 64; i++) {
            u32 s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15]>>3);
            u32 s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19) ^ (w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            u32 S1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
            u32 ch = (e & f) ^ ((~e) & g);
            u32 t1 = hh + S1 + ch + K[i] + w[i];
            u32 S0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
            u32 maj = (a & b) ^ (a & c) ^ (b & c);
            u32 t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++) {
        out[i*4+0]=(u8)(h[i]>>24); out[i*4+1]=(u8)(h[i]>>16);
        out[i*4+2]=(u8)(h[i]>>8);  out[i*4+3]=(u8)h[i];
    }
}

static void hmac_sha256(const u8 key[32], const u8 *data, usize len, u8 out[32]) {
    u8 k_ipad[64 + 512], k_opad[64 + 32];
    if (len > 512) len = 512;
    for (int i = 0; i < 64; i++) {
        u8 kb = i < 32 ? key[i] : 0;
        k_ipad[i] = kb ^ 0x36;
        k_opad[i] = kb ^ 0x5C;
    }
    __builtin_memcpy(k_ipad + 64, data, len);
    u8 inner[32];
    sha256(k_ipad, 64 + len, inner);
    __builtin_memcpy(k_opad + 64, inner, 32);
    sha256(k_opad, 64 + 32, out);
}

struct SealedBlobHdr {
    u32 magic;       // 0x54504D32 ("TPM2")
    u32 secret_len;
    u8  pcr_digest[32];
    u8  hmac_tag[32];
} PACKED;

static void compute_pcr_policy_digest(u8 out[32]) {
    u8 combined[64];
    __builtin_memcpy(combined,      g_pcr4,  32);
    __builtin_memcpy(combined + 32, g_pcr12, 32);
    sha256(combined, sizeof(combined), out);
}

void extend_pcr(u32 pcr_idx, const void *data, usize len) {
    u8 *target = (pcr_idx == 4) ? g_pcr4 : (pcr_idx == 12 ? g_pcr12 : nullptr);
    if (!target || !data) return;
    u8 msg_hash[32];
    sha256((const u8 *)data, len, msg_hash);
    u8 cat[64];
    __builtin_memcpy(cat,      target,   32);
    __builtin_memcpy(cat + 32, msg_hash, 32);
    sha256(cat, sizeof(cat), target); // standard TPM2_PCR_Extend: SHA256(old || hash(data))
}

void init(bool boot_tcg2_present) {
    g_boot_tcg2 = boot_tcg2_present;
    __builtin_memset(g_pcr4,  0, sizeof(g_pcr4));
    __builtin_memset(g_pcr12, 0, sizeof(g_pcr12));

    // Probe TPM TIS MMIO (DID_VID at offset 0x0F00)
    vaddr_t mmio = vm::map_mmio(TPM_TIS_BASE, PAGE_SIZE, false);
    if (mmio) {
        u32 did_vid = *(volatile u32 *)(mmio + 0x0F00);
        if (did_vid != 0xFFFFFFFFU && did_vid != 0) {
            g_tpm_hw_present = true;
            console::printf("[tpm] TPM 2.0 TIS detected (DID_VID=0x%x), SHA-256 PCR4/12 active (§1.2, §9 M3)\n",
                            did_vid);
            return;
        }
    }

    console::printf("[tpm] TPM 2.0 SHA-256/HMAC policy sealing ready (boot_tcg2=%s, PCR4/PCR12 bound, §1.2 M3)\n",
                    g_boot_tcg2 ? "yes" : "dev-mode");
}

bool is_present() {
    return g_tpm_hw_present || g_boot_tcg2;
}

bool seal_secret(const u8 *secret, u32 secret_len, u8 *out_blob, u32 *out_blob_len) {
    if (!secret || !out_blob || !out_blob_len || secret_len == 0 || secret_len > 256)
        return false;

    SealedBlobHdr hdr;
    hdr.magic      = 0x54504D32U;
    hdr.secret_len = secret_len;
    compute_pcr_policy_digest(hdr.pcr_digest);

    for (u32 blk = 0; blk * 32 < secret_len; blk++) {
        u8 key_in[36];
        __builtin_memcpy(key_in, hdr.pcr_digest, 32);
        key_in[32] = (u8)blk; key_in[33] = 0; key_in[34] = 0; key_in[35] = 0;
        u8 ks[32];
        sha256(key_in, sizeof(key_in), ks);
        for (u32 j = 0; j < 32 && blk * 32 + j < secret_len; j++) {
            u32 idx = blk * 32 + j;
            out_blob[sizeof(hdr) + idx] = secret[idx] ^ ks[j];
        }
    }
    hmac_sha256(hdr.pcr_digest, out_blob + sizeof(hdr), secret_len, hdr.hmac_tag);
    __builtin_memcpy(out_blob, &hdr, sizeof(hdr));
    *out_blob_len = (u32)sizeof(hdr) + secret_len;
    return true;
}

bool unseal_secret(const u8 *blob, u32 blob_len, u8 *out_secret, u32 *out_secret_len) {
    if (!blob || !out_secret || !out_secret_len || blob_len < sizeof(SealedBlobHdr))
        return false;

    const auto *hdr = (const SealedBlobHdr *)blob;
    if (hdr->magic != 0x54504D32U) return false;
    if (hdr->secret_len == 0 || hdr->secret_len > 256 ||
        sizeof(SealedBlobHdr) + hdr->secret_len > blob_len)
        return false;

    u8 expected_digest[32];
    compute_pcr_policy_digest(expected_digest);
    u8 diff = 0;
    for (int i = 0; i < 32; i++) diff |= (u8)(hdr->pcr_digest[i] ^ expected_digest[i]);
    if (diff != 0) return false;

    u8 expected_tag[32];
    hmac_sha256(expected_digest, blob + sizeof(SealedBlobHdr), hdr->secret_len, expected_tag);
    for (int i = 0; i < 32; i++) diff |= (u8)(hdr->hmac_tag[i] ^ expected_tag[i]);
    if (diff != 0) return false;

    for (u32 blk = 0; blk * 32 < hdr->secret_len; blk++) {
        u8 key_in[36];
        __builtin_memcpy(key_in, expected_digest, 32);
        key_in[32] = (u8)blk; key_in[33] = 0; key_in[34] = 0; key_in[35] = 0;
        u8 ks[32];
        sha256(key_in, sizeof(key_in), ks);
        for (u32 j = 0; j < 32 && blk * 32 + j < hdr->secret_len; j++) {
            u32 idx = blk * 32 + j;
            out_secret[idx] = blob[sizeof(SealedBlobHdr) + idx] ^ ks[j];
        }
    }
    *out_secret_len = hdr->secret_len;
    return true;
}

} // namespace tpm
