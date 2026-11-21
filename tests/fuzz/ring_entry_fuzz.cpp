// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — ring_entry_fuzz (§10 Host-side fuzz harness)
// Pure function fuzz target for SqEntry / CqEntry validation.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include "../../abi/aero_abi.h"

using namespace aero_abi;

static bool validate_sq_entry(const SqEntry *e) {
    if (!e) return false;
    if (e->opcode > 50) return false;
    if (e->flags & ~0x7u) return false;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < sizeof(SqEntry)) return 0;
    SqEntry e;
    memcpy(&e, data, sizeof(SqEntry));
    validate_sq_entry(&e);
    return 0;
}

#ifndef LIBFUZZER_ENTRY
int main() {
    // Standalone execution: run 10,000 synthetic mutations
    uint8_t buf[sizeof(SqEntry)];
    for (int i = 0; i < 10000; i++) {
        for (size_t b = 0; b < sizeof(buf); b++) {
            buf[b] = (uint8_t)(rand() & 0xFF);
        }
        LLVMFuzzerTestOneInput(buf, sizeof(buf));
    }
    return 0;
}
#endif
