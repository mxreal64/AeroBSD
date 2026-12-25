// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — ELF64 loader (§7.1)
// Loads static and static-PIE executables.
// Runs in init's PROC_SPAWN service (this version is the kernel's minimal
// init-loader only, used for the init binary itself).
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/pmm.h>
#include <aero/console.h>
#include "elf_loader.h"
#include "vm.h"
#include "process.h"
#include "kmalloc.h"
#include "ring.h"
#include "caps.h"
#include "abi/aero_abi.h"
#include "timepage.h"

// ── ELF types ─────────────────────────────────────────────────────────────
static constexpr u16 ET_EXEC  = 2;
static constexpr u16 ET_DYN   = 3;  // static-PIE
static constexpr u16 EM_X86   = 62;
static constexpr u32 PT_LOAD  = 1;
static constexpr u32 PT_GNU_STACK = 0x6474E551;
static constexpr u32 PT_INTERP   = 3;

static constexpr u32 PF_X = 1, PF_W = 2, PF_R = 4;

struct Elf64Hdr {
    u8   e_ident[16];
    u16  e_type, e_machine;
    u32  e_version;
    u64  e_entry, e_phoff, e_shoff;
    u32  e_flags;
    u16  e_ehsize, e_phentsize, e_phnum;
    u16  e_shentsize, e_shnum, e_shstrndx;
} PACKED;

struct Elf64Phdr {
    u32  p_type, p_flags;
    u64  p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} PACKED;

// ── ASLR entropy ─────────────────────────────────────────────────────────
static u64 g_aslr_seed = 0;

static u64 aslr_rand() {
    // xorshift64
    g_aslr_seed ^= g_aslr_seed << 13;
    g_aslr_seed ^= g_aslr_seed >> 7;
    g_aslr_seed ^= g_aslr_seed << 17;
    return g_aslr_seed;
}

static vaddr_t aslr_base(vaddr_t hint, u32 bits) {
    // Randomize with `bits` bits of entropy, 2 MiB aligned
    u64 rnd = (aslr_rand() >> (64 - bits)) << 21;  // 2 MiB steps
    return (hint + rnd) & 0x00007FFFFFFFFFFFULL;   // user half only (bit 47 clear)
}

void elf_loader_init(u64 seed) {
    g_aslr_seed = seed ? seed : 0xDEADC0FFEEBEEFULL;
}

// ── Load result ───────────────────────────────────────────────────────────
struct LoadResult {
    vaddr_t entry;
    vaddr_t user_stack;
    paddr_t stack_frame_pa;   // physical address of the initial stack frame (== user_stack)
    vaddr_t main_phdr;
    vaddr_t main_entry;
    vaddr_t interp_base;
    u16     main_phent;
    u16     main_phnum;
    bool    ok;
};

static bool load_pt_loads(Process *proc, const u8 *image, u64 image_size,
                          const Elf64Hdr *hdr, vaddr_t slide, vaddr_t *out_phdr) {
    vaddr_t first_load_va = 0;
    u64     first_load_off = 0;
    bool    got_first = false;
    bool    got_pt_phdr = false;

    for (u16 i = 0; i < hdr->e_phnum; i++) {
        const Elf64Phdr *ph = (const Elf64Phdr *)(image + hdr->e_phoff + i * hdr->e_phentsize);
        if (ph->p_type == 6 /* PT_PHDR */ && out_phdr) {
            *out_phdr = slide + ph->p_vaddr;
            got_pt_phdr = true;
        }
        if (ph->p_type != PT_LOAD) continue;

        if ((ph->p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) {
            console::puts("[elf] W+X segment rejected\n");
            return false;
        }
        if (ph->p_filesz > ph->p_memsz) return false;
        if (ph->p_offset + ph->p_filesz > image_size) return false;

        if (!got_first) {
            first_load_va  = slide + ph->p_vaddr;
            first_load_off = ph->p_offset;
            got_first = true;
        }

        vaddr_t va   = slide + ph->p_vaddr;
        u64 va_off   = va & (PAGE_SIZE - 1);
        u64 map_size = (va_off + ph->p_memsz + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1);
        u32 order    = 0;
        u64 pages    = map_size / PAGE_SIZE;
        while ((1ull << order) < pages) order++;

        paddr_t pa = pmm::alloc_pages(order);
        if (!pa) { console::puts("[elf] OOM loading segment\n"); return false; }

        __builtin_memset((void *)phys_to_virt(pa), 0, map_size);
        __builtin_memcpy((u8 *)phys_to_virt(pa) + va_off, image + ph->p_offset, (usize)ph->p_filesz);

        bool writable = (ph->p_flags & PF_W) != 0;
        bool exec     = (ph->p_flags & PF_X) != 0;
        vm::map_user(proc->pml4_pa, va & ~(vaddr_t)(PAGE_SIZE - 1), pa, pages, writable, exec);
    }
    if (!got_pt_phdr && got_first && out_phdr)
        *out_phdr = first_load_va - first_load_off + hdr->e_phoff;
    return got_first;
}

LoadResult elf_load(Process *proc, const u8 *image, u64 image_size) {
    LoadResult res = {};
    if (image_size < sizeof(Elf64Hdr)) return res;

    const Elf64Hdr *hdr = (const Elf64Hdr *)image;

    // Validate ELF magic
    if (hdr->e_ident[0] != 0x7F || hdr->e_ident[1] != 'E' ||
        hdr->e_ident[2] != 'L'  || hdr->e_ident[3] != 'F') return res;

    if (hdr->e_machine != EM_X86) return res;
    if (hdr->e_type != ET_EXEC && hdr->e_type != ET_DYN) return res;
    if (hdr->e_phnum > 16) return res;

    // Check PT_INTERP and PT_GNU_STACK (§7.1, §9 M3 dynamic linker support)
    char interp_path[256] = {};
    bool has_interp = false;
    for (u16 i = 0; i < hdr->e_phnum; i++) {
        const Elf64Phdr *ph = (const Elf64Phdr *)(image + hdr->e_phoff + i * hdr->e_phentsize);
        if (ph->p_type == PT_INTERP) {
            if (ph->p_filesz == 0 || ph->p_filesz >= sizeof(interp_path) ||
                ph->p_offset + ph->p_filesz > image_size) {
                console::puts("[elf] invalid PT_INTERP segment\n");
                return res;
            }
            __builtin_memcpy(interp_path, image + ph->p_offset, (usize)ph->p_filesz);
            interp_path[ph->p_filesz] = '\0';
            has_interp = true;
        }
        if (ph->p_type == PT_GNU_STACK) {
            if (ph->p_flags & PF_X) {
                console::puts("[elf] executable stack rejected\n");
                return res;
            }
        }
    }

    // ASLR: randomize PIE base (>=28 bits entropy)
    vaddr_t pie_slide = 0;
    if (hdr->e_type == ET_DYN)
        pie_slide = aslr_base(0x400000, 28);

    vaddr_t main_phdr = 0;
    if (!load_pt_loads(proc, image, image_size, hdr, pie_slide, &main_phdr))
        return res;

    res.main_phdr  = main_phdr;
    res.main_entry = pie_slide + hdr->e_entry;
    res.main_phent = hdr->e_phentsize;
    res.main_phnum = hdr->e_phnum;
    res.entry      = res.main_entry;

    if (has_interp) {
        const char *ipath = interp_path;
        while (*ipath == '/') ipath++;
        const u8 *idata = nullptr;
        u64       isize = 0;
        if (!initrd_lookup(ipath, &idata, &isize) || !idata || isize < sizeof(Elf64Hdr)) {
            console::printf("[elf] PT_INTERP \"%s\" not found in initrd\n", interp_path);
            return res;
        }
        const Elf64Hdr *ihdr = (const Elf64Hdr *)idata;
        if (ihdr->e_ident[0] != 0x7F || ihdr->e_ident[1] != 'E' ||
            ihdr->e_ident[2] != 'L'  || ihdr->e_ident[3] != 'F' ||
            ihdr->e_machine != EM_X86 || ihdr->e_type != ET_DYN || ihdr->e_phnum > 16) {
            console::printf("[elf] PT_INTERP \"%s\" invalid ELF64 ET_DYN\n", interp_path);
            return res;
        }
        vaddr_t ibase = aslr_base(0x10000000ULL, 16);
        if (!load_pt_loads(proc, idata, isize, ihdr, ibase, nullptr))
            return res;
        res.interp_base = ibase;
        res.entry       = ibase + ihdr->e_entry;
        console::printf("[elf] loaded PT_INTERP \"%s\" at AT_BASE=0x%lx entry=0x%lx\n",
                        interp_path, ibase, res.entry);
    }

    // Allocate user stack: 8 MiB with >=22 bits ASLR
    static constexpr u64 STACK_SIZE = 8 * 1024 * 1024;
    // Place the stack just below the top of the user half and slide it DOWN by
    // 22 bits of 4 KiB steps (16 GiB). The old `hint + (rnd << 21)` could exceed
    // 0x7FFFFFFFFFFF, i.e. land in the kernel half of the process's PML4 and
    // overwrite shared kernel page-table entries.
    vaddr_t stack_base = (0x00007FFFFF000000ULL - STACK_SIZE)
                         - ((aslr_rand() >> (64 - 22)) << 12);
    stack_base &= ~(vaddr_t)(PAGE_SIZE - 1);
    u32 stack_order = 0;
    u64 stack_pages = STACK_SIZE / PAGE_SIZE;
    while ((1ull << stack_order) < stack_pages) stack_order++;

    paddr_t stack_pa = pmm::alloc_pages(stack_order);
    if (!stack_pa) return res;
    __builtin_memset((void *)phys_to_virt(stack_pa), 0, STACK_SIZE);
    vm::map_user(proc->pml4_pa, stack_base, stack_pa, stack_pages, true, false);

    // Initial RSP: 256 bytes below the top (room for argc/argv/envp + full SysV/Aero auxv).
    vaddr_t user_rsp = stack_base + STACK_SIZE - 256;
    res.stack_frame_pa = stack_pa + STACK_SIZE - 256;

    res.user_stack = user_rsp;
    res.ok         = true;

    console::printf("[elf] loaded: entry=0x%lx rsp=0x%lx\n", res.entry, res.user_stack);
    return res;
}

// ── Primary RingPair (§6.1): every process gets one at load time ─────────
static bool setup_primary_ring(Process *p, u64 *handle_out, vaddr_t *base_out) {
    auto rr = ring::create(p, 256, 0);
    if (!rr) return false;
    ring::Ring *r = *rr;

    auto hr = caps::insert(p->handles, CapType::RING_PAIR, r,
                           CAP_READ | CAP_WRITE | CAP_CONTROL | CAP_DUP);
    if (!hr) { ring::destroy(r); return false; }

    // Ring base: 0x7000_0000_0000 plus 20 bits of page-granular ASLR. Well above
    // program images (0x400000+) and far below the stack (>= 0x7FFB_xxxx_xxxx).
    vaddr_t base = 0x0000700000000000ULL + ((aslr_rand() >> (64 - 20)) << 12);
    ring::map_to_user(r, p->pml4_pa, base);

    *handle_out = *hr;
    *base_out   = base;
    return true;
}

// ── Spawn a new process from an image in memory ───────────────────────────
Process *elf_spawn(const u8 *image, u64 image_size, u8 priority, u32 flags) {
    Process *p = process_create();
    LoadResult lr = elf_load(p, image, image_size);
    if (!lr.ok) {
        // Clean up process (simplified)
        kfree(p);
        return nullptr;
    }

    u64     ring_handle = 0;
    vaddr_t ring_base   = 0;
    if (!setup_primary_ring(p, &ring_handle, &ring_base)) {
        console::puts("[elf] failed to create primary ring\n");
        kfree(p);
        return nullptr;
    }

    // Optional spawn capability (init only). A PROC_TOKEN with CAP_CONTROL is
    // required by OP_PROC_SPAWN, so children cannot spawn unless handed one.
    u64 spawn_cap = 0;
    if (flags & ELF_SPAWN_PROC_TOKEN) {
        auto tr = caps::insert(p->handles, CapType::PROC_TOKEN, p, CAP_CONTROL);
        if (!tr) { kfree(p); return nullptr; }
        spawn_cap = *tr;
    }

    console::printf("[elf] pid %u: primary ring handle=0x%lx base=0x%lx\n",
                    p->pid, ring_handle, ring_base);

    // Initial stack frame (SysV): argc=0, argv=NULL, envp=NULL, then auxv.
    u64 *f = (u64 *)phys_to_virt(lr.stack_frame_pa);
    u32  i = 0;
    f[i++] = 0;                                  // argc
    f[i++] = 0;                                  // argv[] terminator
    f[i++] = 0;                                  // envp[] terminator
    f[i++] = aero_abi::AT_PHDR;         f[i++] = lr.main_phdr;
    f[i++] = aero_abi::AT_PHENT;        f[i++] = lr.main_phent;
    f[i++] = aero_abi::AT_PHNUM;        f[i++] = lr.main_phnum;
    f[i++] = aero_abi::AT_PAGESZ;       f[i++] = PAGE_SIZE;
    if (lr.interp_base) { f[i++] = aero_abi::AT_BASE; f[i++] = lr.interp_base; }
    f[i++] = aero_abi::AT_ENTRY;        f[i++] = lr.main_entry;
    f[i++] = aero_abi::AT_AERO_RING;    f[i++] = ring_handle;
    f[i++] = aero_abi::AT_AERO_RINGMEM; f[i++] = ring_base;
    if (spawn_cap) { f[i++] = aero_abi::AT_AERO_SPAWNCAP; f[i++] = spawn_cap; }
    // Map the global timepage read-only into this process (§3.3)
    paddr_t tp_pa = timepage::phys();
    if (tp_pa) {
        // Own region, like the ring. Do NOT use process_map_anon() here: its VA
        // counter starts at 0x400000, which is where ET_EXEC images are loaded
        // (entry=0x400100), so the first process's first code page was being
        // remapped to the timepage (read-only, NX). 20 bits of page-granular
        // ASLR, between the program images and the ring region (0x7000_...).
        vaddr_t tp_va = 0x00006F0000000000ULL + ((aslr_rand() >> (64 - 20)) << 12);
        if (vm::map_user(p->pml4_pa, tp_va, tp_pa, 1, /*writable=*/false, /*exec=*/false)) {
            f[i++] = aero_abi::AT_AERO_TIMEPAGE; f[i++] = tp_va;
        }
    }
    f[i++] = aero_abi::AT_NULL;         f[i++] = 0;

    // Create primary thread
    Thread *t = thread_create(p, lr.entry, lr.user_stack, priority);
    if (!(flags & ELF_SPAWN_DEFER_START)) {
        scheduler_enqueue(t);
    }

    return p;
}
