// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — virtual memory manager (§2.2)
// Builds final page tables, manages MMIO mappings, PAT setup.
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/pmm.h>
#include <aero/console.h>
#include "../../boot/boot_info.h"
#include "vm.h"

// ── PAT setup (§2.1) ─────────────────────────────────────────────────────
// IA32_PAT = 0x0007050100070406
// Index 0: WB, 1: WT, 2: UC-, 3: UC, 4: WC, 5: WP, 6: UC-, 7: UC
static constexpr u64 PAT_VALUE = 0x0007050100070406ULL;
static constexpr u32 MSR_PAT   = 0x277;

// ── PTE flags ────────────────────────────────────────────────────────────
static constexpr u64 PTE_P    = 1ULL << 0;
static constexpr u64 PTE_RW   = 1ULL << 1;
static constexpr u64 PTE_US   = 1ULL << 2;   // user-accessible
static constexpr u64 PTE_PWT  = 1ULL << 3;
static constexpr u64 PTE_PCD  = 1ULL << 4;
static constexpr u64 PTE_A    = 1ULL << 5;
static constexpr u64 PTE_D    = 1ULL << 6;
static constexpr u64 PTE_PS   = 1ULL << 7;   // 2M/1G page
static constexpr u64 PTE_G    = 1ULL << 8;
static constexpr u64 PTE_PAT4K= 1ULL << 7;   // PAT bit for 4K pages (bit 7)
static constexpr u64 PTE_PAT2M= 1ULL << 12;  // PAT bit for 2M/1G pages (bit 12)
static constexpr u64 PTE_COW  = 1ULL << 9;   // OS-reserved bit 9: Copy-On-Write (§7.3, §9 M2)
static constexpr u64 PTE_NX   = 1ULL << 63;

// Cacheability helpers (matches our PAT table)
static constexpr u64 PTE_WB  = 0;                           // PA0: WB
static constexpr u64 PTE_WT  = PTE_PWT;                     // PA1: WT
static constexpr u64 PTE_UCD = PTE_PCD;                     // PA2: UC-
static constexpr u64 PTE_UC  = PTE_PWT | PTE_PCD;           // PA3: UC
static constexpr u64 PTE_WC4K= PTE_PAT4K;                   // PA4: WC (4K)
static constexpr u64 PTE_WC2M= PTE_PAT2M;                   // PA4: WC (2M/1G)

static constexpr u64 PHYS_MASK = 0x000FFFFFFFFFF000ULL;

namespace vm {

// ── Global kernel PML4 ────────────────────────────────────────────────────
static u64 *kernel_pml4 = nullptr;  // virtual address of the PML4
static paddr_t kernel_pml4_phys = 0;

// ── MMIO region allocator ─────────────────────────────────────────────────
static vaddr_t mmio_next = MMIO_BASE;
static IrqSpinlock mmio_lock;

// ── Page table helpers ────────────────────────────────────────────────────
static u64 *pml4_for_cr3(paddr_t cr3) {
    return (u64 *)phys_to_virt(cr3 & PHYS_MASK);
}

static u64 *get_or_alloc_entry(u64 *table, u32 idx, u64 flags) {
    if (!(table[idx] & PTE_P)) {
        paddr_t pa = pmm::alloc_page();
        KASSERT(pa != 0);
        u64 *child = (u64 *)phys_to_virt(pa);
        __builtin_memset(child, 0, PAGE_SIZE);
        table[idx] = pa | PTE_P | flags;
    }
    return (u64 *)phys_to_virt(table[idx] & PHYS_MASK);
}

// Map a single 4 KiB page: va → pa with given PTE flags
static void map_4k(u64 *pml4, vaddr_t va, paddr_t pa, u64 flags) {
    u32 pml4_idx = (va >> 39) & 0x1FF;
    u32 pdpt_idx = (va >> 30) & 0x1FF;
    u32 pd_idx   = (va >> 21) & 0x1FF;
    u32 pt_idx   = (va >> 12) & 0x1FF;

    u64 *pdpt = get_or_alloc_entry(pml4,  pml4_idx, PTE_RW | (flags & PTE_US));
    u64 *pd   = get_or_alloc_entry(pdpt,  pdpt_idx, PTE_RW | (flags & PTE_US));
    u64 *pt   = get_or_alloc_entry(pd,    pd_idx,   PTE_RW | (flags & PTE_US));
    pt[pt_idx] = pa | PTE_P | flags;
}

// Map a 2 MiB page: va and pa must be 2 MiB aligned
static void map_2m(u64 *pml4, vaddr_t va, paddr_t pa, u64 flags) {
    u32 pml4_idx = (va >> 39) & 0x1FF;
    u32 pdpt_idx = (va >> 30) & 0x1FF;
    u32 pd_idx   = (va >> 21) & 0x1FF;

    u64 *pdpt = get_or_alloc_entry(pml4, pml4_idx, PTE_RW | (flags & PTE_US));
    u64 *pd   = get_or_alloc_entry(pdpt, pdpt_idx, PTE_RW | (flags & PTE_US));
    pd[pd_idx] = pa | PTE_P | PTE_PS | flags;
}

// Map a 1 GiB page: va and pa must be 1 GiB aligned
static void map_1g(u64 *pml4, vaddr_t va, paddr_t pa, u64 flags) {
    u32 pml4_idx = (va >> 39) & 0x1FF;
    u32 pdpt_idx = (va >> 30) & 0x1FF;

    u64 *pdpt = get_or_alloc_entry(pml4, pml4_idx, PTE_RW | (flags & PTE_US));
    pdpt[pdpt_idx] = pa | PTE_P | PTE_PS | flags;
}

static bool cpu_has_1g_pages() {
    u32 eax, ebx, ecx, edx;
    __asm__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                    : "a"(0x80000001));
    return (edx >> 26) & 1;
}

// ── vm_init: build final kernel page tables ───────────────────────────────
void init(const BootInfo *bi) {
    // Set up PAT
    wrmsr(MSR_PAT, PAT_VALUE);

    // Allocate and zero PML4
    paddr_t pml4_pa = pmm::alloc_page();
    KASSERT(pml4_pa != 0);
    kernel_pml4_phys = pml4_pa;
    kernel_pml4 = (u64 *)phys_to_virt(pml4_pa);
    __builtin_memset(kernel_pml4, 0, PAGE_SIZE);

    // Direct map: [0, highest_ram) at DIRECT_MAP_BASE
    // Determine highest RAM address
    u64 highest_ram = 0;
    const AeroMemEntry *map = (const AeroMemEntry *)phys_to_virt(bi->memmap_phys);
    for (u32 i = 0; i < bi->memmap_count; i++) {
        if (map[i].type == AERO_MEM_USABLE   ||
            map[i].type == AERO_MEM_BOOT_RECLAIM ||
            map[i].type == AERO_MEM_KERNEL_IMAGE ||
            map[i].type == AERO_MEM_INITRD) {
            u64 end = map[i].phys + map[i].pages * PAGE_SIZE;
            if (end > highest_ram) highest_ram = end;
        }
    }
    // Round up to 1 GiB
    highest_ram = (highest_ram + GIGA_PAGE - 1) & ~(paddr_t)(GIGA_PAGE - 1);

    bool has_1g = cpu_has_1g_pages();
    for (u64 pa = 0; pa < highest_ram; pa += has_1g ? GIGA_PAGE : HUGE_PAGE) {
        vaddr_t va = DIRECT_MAP_BASE + pa;
        u64 flags = PTE_RW | PTE_NX | PTE_G;
        if (has_1g) map_1g(kernel_pml4, va, pa, flags);
        else        map_2m(kernel_pml4, va, pa, flags);
    }

    // Map kernel ELF segments at their vaddr with proper permissions
    // We re-parse the ELF from the direct-map to get per-segment perms
    // (For M1: map the whole kernel RWX, then restrict in a second pass)
    u64 k_pa = bi->kernel_phys;
    u64 k_va = bi->kernel_virt;
    u64 k_sz = (bi->kernel_size + HUGE_PAGE - 1) & ~(u64)(HUGE_PAGE - 1);
    for (u64 off = 0; off < k_sz; off += HUGE_PAGE) {
        // W^X: for M1 just map RW|NX then fix execute sections
        map_2m(kernel_pml4, k_va + off, k_pa + off, PTE_RW | PTE_G);
    }

    // Frame table at FRAMETABLE_BASE — map on demand (leave unmapped for now)

    // Switch to the new PML4
    write_cr3(pml4_pa);

    // Now delete the boot identity map (PML4[0])
    kernel_pml4[0] = 0;
    __asm__ volatile("invlpg (0)" ::: "memory");

    console::printf("[vm] kernel PML4 at 0x%lx, direct map %lu GiB\n",
                    (u64)pml4_pa, highest_ram / GIGA_PAGE);
}

// ── Map MMIO region ───────────────────────────────────────────────────────
vaddr_t map_mmio(paddr_t pa, u64 size, bool write_combining) {
    KASSERT((pa & (PAGE_SIZE - 1)) == 0);
    KASSERT(size > 0);
    size = (size + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1);

    vaddr_t va;
    {
        IrqSpinlockGuard guard(mmio_lock);
        va = mmio_next;
        mmio_next += size + PAGE_SIZE;  // gap page for safety
    }

    u64 cache = write_combining ? PTE_WC4K : PTE_UCD;
    for (u64 off = 0; off < size; off += PAGE_SIZE)
        map_4k(kernel_pml4, va + off, pa + off, PTE_RW | PTE_NX | cache);

    return va;
}

void unmap_mmio(vaddr_t va, u64 size) {
    size = (size + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1);
    // TLB shootdown omitted for M1; MMIO is rarely unmapped
    for (u64 off = 0; off < size; off += PAGE_SIZE) {
        u32 pml4_idx = (va >> 39) & 0x1FF;
        u32 pdpt_idx = (va >> 30) & 0x1FF;
        u32 pd_idx   = (va >> 21) & 0x1FF;
        u32 pt_idx   = (va >> 12) & 0x1FF;
        if (!(kernel_pml4[pml4_idx] & PTE_P)) continue;
        u64 *pdpt = (u64 *)phys_to_virt(kernel_pml4[pml4_idx] & PHYS_MASK);
        if (!(pdpt[pdpt_idx] & PTE_P)) continue;
        u64 *pd = (u64 *)phys_to_virt(pdpt[pdpt_idx] & PHYS_MASK);
        if (!(pd[pd_idx] & PTE_P)) continue;
        u64 *pt = (u64 *)phys_to_virt(pd[pd_idx] & PHYS_MASK);
        pt[pt_idx] = 0;
        __asm__ volatile("invlpg (%0)" :: "r"(va + off) : "memory");
    }
}

paddr_t kernel_pml4_phys_addr() { return kernel_pml4_phys; }

// ── User address space ────────────────────────────────────────────────────
// Each process gets its own PML4 where [256..511] point to the shared
// kernel PDPTs. User mappings go into [0..255].

paddr_t alloc_user_pml4() {
    paddr_t pa = pmm::alloc_page();
    if (!pa) return 0;
    u64 *pml4 = (u64 *)phys_to_virt(pa);
    __builtin_memset(pml4, 0, PAGE_SIZE);
    // Copy kernel upper half
    for (int i = 256; i < 512; i++)
        pml4[i] = kernel_pml4[i];
    return pa;
}

bool map_user(paddr_t pml4_pa, vaddr_t va, paddr_t pa, u64 pages, bool writable, bool exec) {
    u64 *pml4 = (u64 *)phys_to_virt(pml4_pa);
    u64 flags = PTE_US | (writable ? PTE_RW : 0) | (exec ? 0 : PTE_NX);
    for (u64 i = 0; i < pages; i++)
        map_4k(pml4, va + i * PAGE_SIZE, pa + i * PAGE_SIZE, flags);
    return true;
}

bool map_user_wc(paddr_t pml4_pa, vaddr_t va, paddr_t pa, u64 pages) {
    u64 *pml4 = (u64 *)phys_to_virt(pml4_pa);
    u64 flags = PTE_US | PTE_RW | PTE_NX | PTE_WC4K;
    for (u64 i = 0; i < pages; i++)
        map_4k(pml4, va + i * PAGE_SIZE, pa + i * PAGE_SIZE, flags);
    return true;
}

bool map_user_cow(paddr_t pml4_pa, vaddr_t va, paddr_t pa, u64 pages) {
    u64 *pml4 = (u64 *)phys_to_virt(pml4_pa);
    u64 flags = PTE_US | PTE_COW | PTE_NX; // Read-only in HW, marked COW (§7.3, §9 M2)
    for (u64 i = 0; i < pages; i++)
        map_4k(pml4, va + i * PAGE_SIZE, pa + i * PAGE_SIZE, flags);
    return true;
}

bool handle_cow_fault(paddr_t pml4_pa, vaddr_t va, u64 error_code) {
    // Check write fault (bit 1) on present page (bit 0)
    if ((error_code & 3) != 3) return false;

    u64 *pml4 = (u64 *)phys_to_virt(pml4_pa);
    u64 e = pml4[(va >> 39) & 0x1FF];
    if (!(e & PTE_P)) return false;
    u64 *pdpt = (u64 *)phys_to_virt(e & PHYS_MASK);
    e = pdpt[(va >> 30) & 0x1FF];
    if (!(e & PTE_P) || (e & PTE_PS)) return false;
    u64 *pd = (u64 *)phys_to_virt(e & PHYS_MASK);
    e = pd[(va >> 21) & 0x1FF];
    if (!(e & PTE_P) || (e & PTE_PS)) return false;
    u64 *pt = (u64 *)phys_to_virt(e & PHYS_MASK);
    u32 pte_idx = (va >> 12) & 0x1FF;
    e = pt[pte_idx];
    if (!(e & PTE_P) || !(e & PTE_COW)) return false;

    paddr_t new_pa = pmm::alloc_page();
    if (!new_pa) return false;

    paddr_t old_pa = e & PHYS_MASK;
    __builtin_memcpy((void *)phys_to_virt(new_pa), (const void *)phys_to_virt(old_pa), PAGE_SIZE);

    pt[pte_idx] = (new_pa & PHYS_MASK) | (e & ~PTE_COW & ~PHYS_MASK) | PTE_RW;
    __asm__ volatile("invlpg (%0)" :: "r"(va) : "memory");
    return true;
}

// ── PageCache and Demand Paging (§5.4, §9 M2) ───────────────────────────
static constexpr usize PAGECACHE_MAX_ENTRIES = 256;
static PageCacheEntry g_pagecache[PAGECACHE_MAX_ENTRIES];
static IrqSpinlock g_pagecache_lock;

paddr_t pagecache_get(u64 file_id, u64 offset) {
    IrqSpinlockGuard guard(g_pagecache_lock);
    for (usize i = 0; i < PAGECACHE_MAX_ENTRIES; i++) {
        if (g_pagecache[i].present && g_pagecache[i].file_id == file_id && g_pagecache[i].file_offset == offset) {
            return g_pagecache[i].paddr;
        }
    }
    return 0;
}

bool pagecache_put(u64 file_id, u64 offset, paddr_t pa, bool dirty) {
    IrqSpinlockGuard guard(g_pagecache_lock);
    for (usize i = 0; i < PAGECACHE_MAX_ENTRIES; i++) {
        if (g_pagecache[i].present && g_pagecache[i].file_id == file_id && g_pagecache[i].file_offset == offset) {
            g_pagecache[i].paddr = pa;
            g_pagecache[i].dirty = dirty;
            return true;
        }
    }
    for (usize i = 0; i < PAGECACHE_MAX_ENTRIES; i++) {
        if (!g_pagecache[i].present) {
            g_pagecache[i].file_id = file_id;
            g_pagecache[i].file_offset = offset;
            g_pagecache[i].paddr = pa;
            g_pagecache[i].dirty = dirty;
            g_pagecache[i].present = true;
            return true;
        }
    }
    return false;
}

void pagecache_flush(u64 file_id) {
    IrqSpinlockGuard guard(g_pagecache_lock);
    for (usize i = 0; i < PAGECACHE_MAX_ENTRIES; i++) {
        if (g_pagecache[i].present && (file_id == 0 || g_pagecache[i].file_id == file_id)) {
            g_pagecache[i].dirty = false;
        }
    }
}

struct DemandVma {
    paddr_t pml4_pa;
    vaddr_t start;
    vaddr_t end;
    u64     file_id;
    u64     file_size;
    bool    writable;
    bool    used;
};

static constexpr usize MAX_DEMAND_VMAS = 64;
static DemandVma g_demand_vmas[MAX_DEMAND_VMAS];
static IrqSpinlock g_demand_vma_lock;

vaddr_t map_file_demand(paddr_t pml4_pa, u64 file_id, u64 file_size, bool writable) {
    static vaddr_t next_demand_va = 0x40000000ULL;
    u64 aligned_size = (file_size + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1);
    if (!aligned_size) aligned_size = PAGE_SIZE;

    IrqSpinlockGuard guard(g_demand_vma_lock);
    vaddr_t va = next_demand_va;
    next_demand_va += aligned_size + PAGE_SIZE;

    for (usize i = 0; i < MAX_DEMAND_VMAS; i++) {
        if (!g_demand_vmas[i].used) {
            g_demand_vmas[i] = {
                .pml4_pa = pml4_pa,
                .start = va,
                .end = va + aligned_size,
                .file_id = file_id,
                .file_size = file_size,
                .writable = writable,
                .used = true
            };
            return va;
        }
    }
    return 0;
}

bool handle_demand_fault(paddr_t pml4_pa, vaddr_t va, u64 error_code) {
    if (error_code & 1) return false;

    DemandVma *matched = nullptr;
    {
        IrqSpinlockGuard guard(g_demand_vma_lock);
        for (usize i = 0; i < MAX_DEMAND_VMAS; i++) {
            if (g_demand_vmas[i].used && g_demand_vmas[i].pml4_pa == pml4_pa &&
                va >= g_demand_vmas[i].start && va < g_demand_vmas[i].end) {
                matched = &g_demand_vmas[i];
                break;
            }
        }
    }
    if (!matched) return false;

    vaddr_t page_va = va & ~(PAGE_SIZE - 1);
    u64 file_off = page_va - matched->start;

    paddr_t pa = pagecache_get(matched->file_id, file_off);
    if (!pa) {
        pa = pmm::alloc_page();
        if (!pa) return false;
        __builtin_memset((void *)phys_to_virt(pa), 0, PAGE_SIZE);
        pagecache_put(matched->file_id, file_off, pa, false);
    }

    u64 *pml4 = (u64 *)phys_to_virt(pml4_pa);
    u64 flags = PTE_US | (matched->writable ? PTE_RW : 0) | PTE_NX;
    map_4k(pml4, page_va, pa, flags);
    __asm__ volatile("invlpg (%0)" :: "r"(page_va) : "memory");
    return true;
}

// ── Fault-free user memory access ─────────────────────────────────────────
bool user_va_to_pa(paddr_t pml4_pa, vaddr_t va, paddr_t *out) {
    u64 *pml4 = (u64 *)phys_to_virt(pml4_pa);
    u64 e = pml4[(va >> 39) & 0x1FF];
    if (!(e & PTE_P)) return false;
    u64 *pdpt = (u64 *)phys_to_virt(e & PHYS_MASK);
    e = pdpt[(va >> 30) & 0x1FF];
    if (!(e & PTE_P) || (e & PTE_PS)) return false;   // no 1 GiB user mappings
    u64 *pd = (u64 *)phys_to_virt(e & PHYS_MASK);
    e = pd[(va >> 21) & 0x1FF];
    if (!(e & PTE_P) || (e & PTE_PS)) return false;   // no 2 MiB user mappings
    u64 *pt = (u64 *)phys_to_virt(e & PHYS_MASK);
    e = pt[(va >> 12) & 0x1FF];
    if (!(e & PTE_P) || !(e & PTE_US)) return false;
    *out = (e & PHYS_MASK) | (va & (PAGE_SIZE - 1));
    return true;
}

bool copy_from_user(paddr_t pml4_pa, void *dst, vaddr_t src, usize n) {
    constexpr u64 USER_TOP = 0x0000800000000000ULL;
    if (n == 0) return true;
    if (src < PAGE_SIZE || src >= USER_TOP || n > USER_TOP - src) return false;
    u8 *out = (u8 *)dst;
    while (n) {
        paddr_t pa;
        if (!user_va_to_pa(pml4_pa, src, &pa)) return false;
        usize chunk = PAGE_SIZE - (src & (PAGE_SIZE - 1));
        if (chunk > n) chunk = n;
        __builtin_memcpy(out, (const void *)phys_to_virt(pa), chunk);
        out += chunk; src += chunk; n -= chunk;
    }
    return true;
}

bool copy_to_user(paddr_t pml4_pa, vaddr_t dst, const void *src, usize n) {
    constexpr u64 USER_TOP = 0x0000800000000000ULL;
    if (n == 0) return true;
    if (dst < PAGE_SIZE || dst >= USER_TOP || n > USER_TOP - dst) return false;
    const u8 *in = (const u8 *)src;
    while (n) {
        paddr_t pa;
        if (!user_va_to_pa(pml4_pa, dst, &pa)) return false;
        usize chunk = PAGE_SIZE - (dst & (PAGE_SIZE - 1));
        if (chunk > n) chunk = n;
        __builtin_memcpy((void *)phys_to_virt(pa), in, chunk);
        in += chunk; dst += chunk; n -= chunk;
    }
    return true;
}

// ── INVLPG / TLB shootdown ────────────────────────────────────────────────
void flush_tlb_page(vaddr_t va) {
    __asm__ volatile("invlpg (%0)" :: "r"(va) : "memory");
}
void flush_tlb_all() {
    write_cr3(read_cr3());
}

} // namespace vm
