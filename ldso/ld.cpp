// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Minimal Freestanding Dynamic Linker (/lib/ld.so, §7.1, §9 M3)
// Loaded by kernel elf_loader when an ELF64 executable specifies PT_INTERP.
// Relocates ET_DYN/ET_EXEC images (R_X86_64_RELATIVE, GLOB_DAT, JUMP_SLOT)
// and resolves exported dynamic symbols before jumping to AT_ENTRY.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef int64_t  i64;
typedef uint8_t  u8;

static inline u8 inb(u16 port) {
    u8 r; __asm__ volatile("inb %1,%0":"=a"(r):"Nd"(port)); return r;
}
static inline void outb(u16 port, u8 v) {
    __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port));
}
static void dl_puts(const char *s) {
    for (; *s; s++) { while (!(inb(0x3F8 + 5) & 0x20)) {} outb(0x3F8, (u8)*s); }
}
static void dl_hex(u64 v) {
    char b[19] = "0x0000000000000000";
    for (int i = 17; i >= 2; i--) {
        u8 n = (u8)(v & 0xF);
        b[i] = (char)(n < 10 ? '0' + n : 'a' + (n - 10));
        v >>= 4;
    }
    dl_puts(b);
}
static bool dl_streq(const char *a, const char *b) {
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == '\0' && *b == '\0';
}

// Exported dynamic symbol tested by dynamically-linked executables
extern "C" __attribute__((visibility("default"))) u64 aero_dyn_magic() {
    return 0xA320ULL;
}

struct Elf64_Ehdr {
    u8  e_ident[16];
    u16 e_type, e_machine;
    u32 e_version;
    u64 e_entry, e_phoff, e_shoff;
    u32 e_flags;
    u16 e_ehsize, e_phentsize, e_phnum;
    u16 e_shentsize, e_shnum, e_shstrndx;
};
struct Elf64_Phdr {
    u32 p_type, p_flags;
    u64 p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
};
struct Elf64_Dyn {
    i64 d_tag;
    u64 d_val;
};
struct Elf64_Sym {
    u32 st_name;
    u8  st_info, st_other;
    u16 st_shndx;
    u64 st_value, st_size;
};
struct Elf64_Rela {
    u64 r_offset, r_info;
    i64 r_addend;
};

static constexpr u32 PT_DYNAMIC = 2;
static constexpr u32 PT_PHDR    = 6;
static constexpr i64 DT_NULL    = 0;
static constexpr i64 DT_PLTRELSZ= 2;
static constexpr i64 DT_HASH    = 4;
static constexpr i64 DT_STRTAB  = 5;
static constexpr i64 DT_SYMTAB  = 6;
static constexpr i64 DT_RELA    = 7;
static constexpr i64 DT_RELASZ  = 8;
static constexpr i64 DT_JMPREL  = 23;

static constexpr u32 R_X86_64_GLOB_DAT  = 6;
static constexpr u32 R_X86_64_JUMP_SLOT = 7;
static constexpr u32 R_X86_64_RELATIVE  = 8;

static constexpr u64 AT_NULL   = 0;
static constexpr u64 AT_PHDR   = 3;
static constexpr u64 AT_PHENT  = 4;
static constexpr u64 AT_PHNUM  = 5;
static constexpr u64 AT_BASE   = 7;
static constexpr u64 AT_ENTRY  = 9;

struct DynInfo {
    const char       *strtab;
    const Elf64_Sym  *symtab;
    const u32        *hash;
    const Elf64_Rela *rela;
    u64               relasz;
    const Elf64_Rela *jmprel;
    u64               pltrelsz;
};

static void parse_dyn(u64 base, const Elf64_Dyn *dyn, DynInfo *out) {
    out->strtab = nullptr; out->symtab = nullptr; out->hash = nullptr;
    out->rela = nullptr; out->relasz = 0; out->jmprel = nullptr; out->pltrelsz = 0;
    for (; dyn->d_tag != DT_NULL; dyn++) {
        u64 ptr = (dyn->d_val < base) ? (base + dyn->d_val) : dyn->d_val;
        switch (dyn->d_tag) {
        case DT_STRTAB:   out->strtab   = (const char *)ptr; break;
        case DT_SYMTAB:   out->symtab   = (const Elf64_Sym *)ptr; break;
        case DT_HASH:     out->hash     = (const u32 *)ptr; break;
        case DT_RELA:     out->rela     = (const Elf64_Rela *)ptr; break;
        case DT_RELASZ:   out->relasz   = dyn->d_val; break;
        case DT_JMPREL:   out->jmprel   = (const Elf64_Rela *)ptr; break;
        case DT_PLTRELSZ: out->pltrelsz = dyn->d_val; break;
        }
    }
}

static u64 lookup_sym(u64 ld_base, const DynInfo &ld_dyn, const char *name) {
    if (!ld_dyn.symtab || !ld_dyn.strtab || !ld_dyn.hash) return 0;
    u32 nsyms = ld_dyn.hash[1]; // SYSV DT_HASH[1] == nchain == symtab entry count
    for (u32 i = 1; i < nsyms; i++) {
        const Elf64_Sym &s = ld_dyn.symtab[i];
        if (s.st_shndx != 0 && s.st_value != 0 &&
            dl_streq(ld_dyn.strtab + s.st_name, name)) {
            return ld_base + s.st_value;
        }
    }
    return 0;
}

static void apply_relas(u64 obj_base, const DynInfo &obj_dyn,
                        u64 ld_base, const DynInfo &ld_dyn,
                        const Elf64_Rela *relas, u64 bytes) {
    if (!relas || bytes == 0) return;
    u64 count = bytes / sizeof(Elf64_Rela);
    for (u64 i = 0; i < count; i++) {
        u32 type = (u32)(relas[i].r_info & 0xFFFFFFFFU);
        u32 symi = (u32)(relas[i].r_info >> 32);
        u64 *where = (u64 *)(obj_base + relas[i].r_offset);
        if (type == R_X86_64_RELATIVE) {
            *where = obj_base + (u64)relas[i].r_addend;
        } else if (type == R_X86_64_GLOB_DAT || type == R_X86_64_JUMP_SLOT) {
            if (obj_dyn.symtab && obj_dyn.strtab) {
                const char *sname = obj_dyn.strtab + obj_dyn.symtab[symi].st_name;
                u64 val = lookup_sym(ld_base, ld_dyn, sname);
                if (val) *where = val;
            }
        }
    }
}

extern "C" u64 _dl_relocate_main(const u64 *sp) {
    u64 argc = sp[0];
    const u64 *p = sp + 1 + argc + 1;
    while (*p) p++;
    p++;

    u64 at_phdr = 0, at_phent = 56, at_phnum = 0, at_base = 0, at_entry = 0;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_PHDR)  at_phdr  = p[1];
        if (p[0] == AT_PHENT) at_phent = p[1];
        if (p[0] == AT_PHNUM) at_phnum = p[1];
        if (p[0] == AT_BASE)  at_base  = p[1];
        if (p[0] == AT_ENTRY) at_entry = p[1];
    }

    // Parse ld.so dynamic table first
    DynInfo ld_dyn = {};
    if (at_base) {
        const Elf64_Ehdr *leh = (const Elf64_Ehdr *)at_base;
        for (u16 i = 0; i < leh->e_phnum; i++) {
            const Elf64_Phdr *ph = (const Elf64_Phdr *)(at_base + leh->e_phoff + (u64)i * leh->e_phentsize);
            if (ph->p_type == PT_DYNAMIC) {
                parse_dyn(at_base, (const Elf64_Dyn *)(at_base + ph->p_vaddr), &ld_dyn);
                apply_relas(at_base, ld_dyn, at_base, ld_dyn, ld_dyn.rela, ld_dyn.relasz);
                break;
            }
        }
    }

    // Compute main object load base from PT_PHDR and relocate its GOT/PLT
    if (at_phdr && at_phnum) {
        u64 main_base = 0;
        const Elf64_Phdr *dyn_ph = nullptr;
        for (u64 i = 0; i < at_phnum; i++) {
            const Elf64_Phdr *ph = (const Elf64_Phdr *)(at_phdr + i * at_phent);
            if (ph->p_type == PT_PHDR)    main_base = at_phdr - ph->p_vaddr;
            if (ph->p_type == PT_DYNAMIC) dyn_ph = ph;
        }
        if (dyn_ph) {
            DynInfo m_dyn = {};
            parse_dyn(main_base, (const Elf64_Dyn *)(main_base + dyn_ph->p_vaddr), &m_dyn);
            apply_relas(main_base, m_dyn, at_base, ld_dyn, m_dyn.rela, m_dyn.relasz);
            apply_relas(main_base, m_dyn, at_base, ld_dyn, m_dyn.jmprel, m_dyn.pltrelsz);
        }
    }

    dl_puts("[ld.so] dynamic linker ready at AT_BASE=");
    dl_hex(at_base);
    dl_puts(" -> jump AT_ENTRY=");
    dl_hex(at_entry);
    dl_puts("\n");
    return at_entry;
}

__asm__(
    ".text\n"
    ".globl _dl_start\n"
    "_dl_start:\n"
    "    xorl  %ebp, %ebp\n"
    "    movq  %rsp, %rbx\n"         // preserve original SysV stack pointer
    "    movq  %rsp, %rdi\n"
    "    andq  $-16, %rsp\n"
    "    call  _dl_relocate_main\n"  // returns AT_ENTRY in %rax
    "    movq  %rbx, %rsp\n"         // restore exact stack for main binary _start
    "    jmp   *%rax\n"
);
