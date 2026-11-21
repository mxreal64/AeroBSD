// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — manifest_fuzz (§10 Host-side fuzz harness)
// Pure function fuzz target for boot manifest and driver manifest validation.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

// BootManifest (§1.3)
struct BootManifest {
    uint32_t magic;          // 0x4D424541 "AEBM"
    uint16_t version;        // 1
    uint16_t flags;          // 0
    uint64_t sequence;       // anti-rollback counter
    uint8_t  kernel_sha512[64];
    uint8_t  initrd_sha512[64];
    uint32_t cmdline_len;    // 0..1024
};

static bool validate_boot_manifest(const uint8_t *data, size_t size) {
    if (size < sizeof(BootManifest)) return false;
    const BootManifest *bm = (const BootManifest *)data;
    if (bm->magic != 0x4D424541) return false;
    if (bm->version != 1) return false;
    if (bm->cmdline_len > 1024) return false;
    if (size < sizeof(BootManifest) + bm->cmdline_len) return false;
    return true;
}

// DriverManifest (§6.6)
struct DriverManifestHdr {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint32_t total_len;
    uint32_t crc32c;
};

struct ManifestRecord {
    uint16_t type;
    uint16_t len;
};

static bool validate_driver_manifest(const uint8_t *data, size_t size) {
    if (size < sizeof(DriverManifestHdr) || size > 16384) return false;
    const DriverManifestHdr *hdr = (const DriverManifestHdr *)data;
    if (hdr->magic != 0x464D4541) return false;
    if (hdr->version != 1) return false;
    if (hdr->total_len > size || hdr->total_len < sizeof(DriverManifestHdr)) return false;

    const uint8_t *p = data + sizeof(DriverManifestHdr);
    const uint8_t *end = data + hdr->total_len;
    uint32_t count = 0;
    while (p + sizeof(ManifestRecord) <= end && count < 256) {
        const ManifestRecord *rec = (const ManifestRecord *)p;
        if (rec->len < sizeof(ManifestRecord) || p + rec->len > end) return false;
        if ((rec->type & 0x8000) != 0) {
            // Check critical known records
            uint16_t t = rec->type;
            if (t != 0x8010 && t != 0x8011 && t != 0x8020 && t != 0x8021 &&
                t != 0x8022 && t != 0x8023 && t != 0x8030) {
                return false; // unknown critical record
            }
        }
        p += rec->len;
        count++;
    }
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    validate_boot_manifest(data, size);
    validate_driver_manifest(data, size);
    return 0;
}

#ifndef LIBFUZZER_ENTRY
int main() {
    uint8_t buf[256];
    for (int i = 0; i < 10000; i++) {
        for (size_t b = 0; b < sizeof(buf); b++) {
            buf[b] = (uint8_t)(rand() & 0xFF);
        }
        LLVMFuzzerTestOneInput(buf, sizeof(buf));
    }
    return 0;
}
#endif
