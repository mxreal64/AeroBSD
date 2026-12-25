// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — physical page allocator (buddy system, §4.1)
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <aero/types.h>

struct AeroMemEntry;

namespace pmm {

// Initialize with the AeroMemEntry memory map from BootInfo
void init(const AeroMemEntry *map, u32 count);

// Allocate/free contiguous physical pages (order = log2(pages))
// Returns 0 on failure.
paddr_t alloc_pages(u32 order);
void    free_pages(paddr_t pa, u32 order);

inline paddr_t alloc_page()  { return alloc_pages(0); }
inline void    free_page(paddr_t p) { free_pages(p, 0); }

// Statistics
u64 total_bytes();
u64 free_bytes();

// Memory pressure score: 0 = plenty of free RAM, 100 = fully exhausted.
// Computed as: 100 * (total - free) / total, clamped to [0, 100].
// Returns 0 if total_pages is 0 (pre-init). (§4.5, §9 M2)
u32 pmm_pressure();

// Page poisoning for #MC recovery (§2.10, §9 M3)
bool poison_page(paddr_t pa);
bool is_poisoned(paddr_t pa);
u64  poisoned_count();

} // namespace pmm
