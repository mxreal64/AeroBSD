// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — elf_fuzz (§10 Host-side fuzz harness)
// Pure function fuzz target for static ELF64 header & segment validation.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

struct Elf64_Ehdr {
    unsigned char e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64_Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

static constexpr uint32_t PT_LOAD   = 1;
static constexpr uint32_t PT_INTERP = 3;
static constexpr uint32_t PF_X      = 1;
static constexpr uint32_t PF_W      = 2;
static constexpr uint32_t PF_R      = 4;

static bool validate_elf64(const uint8_t *data, size_t size) {
    if (size < sizeof(Elf64_Ehdr)) return false;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)data;
    if (memcmp(eh->e_ident, "\x7f\x45\x4c\x46\x02\x01\x01", 7) != 0) return false;
    if (eh->e_machine != 0x3E) return false; // x86_64
    if (eh->e_phentsize != sizeof(Elf64_Phdr)) return false;
    if (eh->e_phnum == 0 || eh->e_phnum > 16) return false; // max 16 segments (§7.1)
    if (eh->e_phoff > size) return false;
    if (eh->e_phoff + (size_t)eh->e_phnum * sizeof(Elf64_Phdr) > size) return false;

    const Elf64_Phdr *ph = (const Elf64_Phdr *)(data + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        // PT_INTERP is rejected in M1 (§7.1)
        if (ph[i].p_type == PT_INTERP) return false;
        if (ph[i].p_type == PT_LOAD) {
            if (ph[i].p_offset > size) return false;
            if (ph[i].p_offset + ph[i].p_filesz > size) return false;
            if (ph[i].p_filesz > ph[i].p_memsz) return false;
            // W^X enforcement (§7.1)
            bool w = (ph[i].p_flags & PF_W) != 0;
            bool x = (ph[i].p_flags & PF_X) != 0;
            if (w && x) return false;
        }
    }
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    validate_elf64(data, size);
    return 0;
}

#ifndef LIBFUZZER_ENTRY
int main() {
    uint8_t buf[512];
    for (int i = 0; i < 10000; i++) {
        for (size_t b = 0; b < sizeof(buf); b++) {
            buf[b] = (uint8_t)(rand() & 0xFF);
        }
        LLVMFuzzerTestOneInput(buf, sizeof(buf));
    }
    return 0;
}
#endif
