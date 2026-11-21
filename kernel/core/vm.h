// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — vm.h  (§2.2)
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <aero/types.h>
#include "../../boot/boot_info.h"

namespace vm {
void    init(const BootInfo *bi);
vaddr_t map_mmio(paddr_t pa, u64 size, bool write_combining);
void    unmap_mmio(vaddr_t va, u64 size);
paddr_t kernel_pml4_phys_addr();
paddr_t alloc_user_pml4();
bool    map_user(paddr_t pml4_pa, vaddr_t va, paddr_t pa, u64 pages, bool writable, bool exec);
bool    map_user_cow(paddr_t pml4_pa, vaddr_t va, paddr_t pa, u64 pages);
bool    handle_cow_fault(paddr_t pml4_pa, vaddr_t va, u64 error_code);
bool    user_va_to_pa(paddr_t pml4_pa, vaddr_t va, paddr_t *out);
// Copy `n` bytes from user VA `src` in address space `pml4_pa`. Walks the page
// tables instead of dereferencing, so an unmapped/kernel/huge-page address fails
// cleanly (returns false) rather than faulting inside the kernel.
bool    copy_from_user(paddr_t pml4_pa, void *dst, vaddr_t src, usize n);
bool    copy_to_user(paddr_t pml4_pa, vaddr_t dst, const void *src, usize n);
void    flush_tlb_page(vaddr_t va);
void    flush_tlb_all();
}
