// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — buddy page allocator
// Spec §4.1: buddy allocator, zone per NUMA node (M1: single zone).
// ──────────────────────────────────────────────────────────────────────────
#include <aero/pmm.h>
#include <aero/types.h>
#include <aero/console.h>
#include "../../boot/boot_info.h"

namespace pmm {

static constexpr u32 MAX_ORDER = 11;  // 2^11 = 2048 pages = 8 MiB max block
static constexpr u64 FIRST_MiB = 1 * 1024 * 1024;

// ── Free list node (embedded in the free page itself) ─────────────────────
struct FreeNode {
    FreeNode *next;
    FreeNode *prev;
};

// ── Per-order free list ───────────────────────────────────────────────────
struct FreeList {
    FreeNode *head = nullptr;
    u64 count = 0;

    void push(paddr_t pa) {
        FreeNode *n = (FreeNode *)phys_to_virt(pa);
        n->next = head;
        n->prev = nullptr;
        if (head) head->prev = n;
        head = n;
        count++;
    }

    paddr_t pop() {
        if (!head) return 0;
        FreeNode *n = head;
        head = n->next;
        if (head) head->prev = nullptr;
        count--;
        return virt_to_phys((vaddr_t)n);
    }

    void remove(paddr_t pa) {
        FreeNode *n = (FreeNode *)phys_to_virt(pa);
        if (n->prev) n->prev->next = n->next;
        else         head = n->next;
        if (n->next) n->next->prev = n->prev;
        count--;
    }

    bool contains(paddr_t pa) {
        // O(n) — only used in debug builds
        FreeNode *n = (FreeNode *)phys_to_virt(pa);
        for (FreeNode *c = head; c; c = c->next)
            if (c == n) return true;
        return false;
    }
};

static FreeList free_lists[MAX_ORDER + 1];
static IrqSpinlock zone_lock;

static u64 total_pages = 0;
static u64 free_pages_count = 0;

// Bitmap to track which pages are free (one bit per 4 KiB page)
// We embed this statically for up to 512 GiB of RAM.
// (512 GiB / 4 KiB = 128M pages → 16 MiB bitmap)
static constexpr u64 MAX_PAGES = 128ULL * 1024 * 1024;
static u8 free_bitmap[MAX_PAGES / 8];

static void bitmap_set(u64 pfn)   { free_bitmap[pfn / 8] |=  (1u << (pfn % 8)); }
static void bitmap_clear(u64 pfn) { free_bitmap[pfn / 8] &= ~(1u << (pfn % 8)); }
static bool bitmap_get(u64 pfn)   { return (free_bitmap[pfn / 8] >> (pfn % 8)) & 1; }

static void free_range(paddr_t start, paddr_t end) {
    // Align start up, end down, to page boundaries
    start = (start + PAGE_SIZE - 1) & ~(paddr_t)(PAGE_SIZE - 1);
    end   = end & ~(paddr_t)(PAGE_SIZE - 1);
    if (start >= end) return;
    if (start < FIRST_MiB) start = FIRST_MiB;  // skip first 1 MiB
    if (start >= end) return;

    paddr_t pa = start;
    while (pa < end) {
        // Find largest block we can free at this alignment
        u32 order = MAX_ORDER;
        while (order > 0) {
            u64 block_size = (u64)PAGE_SIZE << order;
            if ((pa & (block_size - 1)) != 0) { order--; continue; }
            if (pa + block_size > end)         { order--; continue; }
            break;
        }
        free_lists[order].push(pa);
        u64 pfn = pa >> 12;
        u64 pages = 1u << order;
        for (u64 i = 0; i < pages; i++) bitmap_set(pfn + i);
        free_pages_count += pages;
        total_pages += pages;
        pa += (u64)PAGE_SIZE << order;
    }
}

void init(const AeroMemEntry *map, u32 count) {
    __builtin_memset(free_bitmap, 0, sizeof(free_bitmap));

    for (u32 i = 0; i < count; i++) {
        if (map[i].type != AERO_MEM_USABLE) continue;
        paddr_t start = map[i].phys;
        paddr_t end   = start + map[i].pages * PAGE_SIZE;
        free_range(start, end);
    }

    console::printf("[pmm] initialized: %lu MiB usable\n",
                    free_pages_count * PAGE_SIZE / (1024 * 1024));
}

paddr_t alloc_pages(u32 order) {
    if (order > MAX_ORDER) return 0;
    IrqSpinlockGuard guard(zone_lock);

    // Find smallest order >= requested order with a free block
    for (u32 o = order; o <= MAX_ORDER; o++) {
        paddr_t pa = free_lists[o].pop();
        if (pa == 0) continue;

        // Mark pages as allocated
        u64 pfn = pa >> 12;
        u64 pages = 1u << o;
        for (u64 i = 0; i < pages; i++) bitmap_clear(pfn + i);
        free_pages_count -= pages;

        // Split down to requested order, freeing upper halves
        while (o > order) {
            o--;
            paddr_t buddy = pa + ((u64)PAGE_SIZE << o);
            free_lists[o].push(buddy);
            u64 bpfn = buddy >> 12;
            u64 bpages = 1u << o;
            for (u64 i = 0; i < bpages; i++) bitmap_set(bpfn + i);
            free_pages_count += bpages;
        }

        return pa;
    }

    return 0;  // out of memory
}

void free_pages(paddr_t pa, u32 order) {
    KASSERT((pa & ((PAGE_SIZE - 1))) == 0);
    KASSERT(order <= MAX_ORDER);

    IrqSpinlockGuard guard(zone_lock);
    u64 check_pages = 1ULL << order;
    for (u64 i = 0; i < check_pages; i++) {
        if (is_poisoned(pa + i * PAGE_SIZE)) {
            return; // Never return a poisoned physical frame to free lists (§2.10 M3)
        }
    }

    // Try to coalesce with buddy
    while (order < MAX_ORDER) {
        u64 block_size = (u64)PAGE_SIZE << order;
        paddr_t buddy  = pa ^ block_size;

        // Check if buddy is free AND actually a block of this exact order
        u64 bpfn = buddy >> 12;
        if (!bitmap_get(bpfn) || !free_lists[order].contains(buddy)) break;

        // Remove buddy from its free list and merge
        free_lists[order].remove(buddy);
        u64 bpages = 1u << order;
        for (u64 i = 0; i < bpages; i++) bitmap_clear(bpfn + i);
        free_pages_count -= bpages;

        pa = (pa < buddy) ? pa : buddy;  // lower of the two
        order++;
    }

    free_lists[order].push(pa);
    u64 pfn = pa >> 12;
    u64 pages = 1u << order;
    for (u64 i = 0; i < pages; i++) bitmap_set(pfn + i);
    free_pages_count += pages;
}

u64 total_bytes() { return total_pages * PAGE_SIZE; }
u64 free_bytes()  { return free_pages_count * PAGE_SIZE; }

static constexpr u64 MAX_POISONED_PAGES = 512;
static paddr_t g_poisoned_pages[MAX_POISONED_PAGES];
static u64     g_poisoned_count = 0;

bool is_poisoned(paddr_t pa) {
    paddr_t aligned = pa & ~0xFFFULL;
    for (u64 i = 0; i < g_poisoned_count; i++) {
        if (g_poisoned_pages[i] == aligned) return true;
    }
    return false;
}

bool poison_page(paddr_t pa) {
    IrqSpinlockGuard g(zone_lock);
    paddr_t aligned = pa & ~0xFFFULL;
    if (is_poisoned(aligned)) return true;
    if (g_poisoned_count < MAX_POISONED_PAGES) {
        g_poisoned_pages[g_poisoned_count++] = aligned;
    }
    // Clear free bitmap bit so it will never be coalesced/allocated
    u64 pfn = aligned >> 12;
    if (pfn < total_pages && bitmap_get(pfn)) {
        bitmap_clear(pfn);
        if (free_pages_count > 0) free_pages_count--;
    }
    return true;
}

u64 poisoned_count() { return g_poisoned_count; }

u32 pmm_pressure() {
    if (!total_pages) return 0;
    u64 used = total_pages > free_pages_count ? (total_pages - free_pages_count) : 0;
    u64 score = (used * 100ULL) / total_pages;
    if (score > 100) score = 100;
    return (u32)score;
}

} // namespace pmm
