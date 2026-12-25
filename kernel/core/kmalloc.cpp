// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — kernel heap (slab + kmalloc, §4.2)
// Backed by the buddy allocator. Per-size slab caches.
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/pmm.h>
#include <aero/console.h>
#include "kmalloc.h"

// ── Slab sizes: 8, 16, 32, 64, 128, 256, 512, 1024, 2048 ──────────────────
static constexpr u32 SLAB_SIZES[] = {8,16,32,64,128,256,512,1024,2048};
static constexpr u32 NUM_SLABS = 9;
static constexpr u64 SLAB_MAGIC = 0x534C41424145524FULL;

struct SlabPageHdr {
    u64 magic;
    u32 cache_idx;
    u32 _pad;
};

// Objects per slab page
struct SlabCache {
    u32         obj_size;
    u32         cache_idx;
    void       *free_list;   // linked list of free objects (stored in-object)
    u64         total_alloc;
    u64         total_free;
    IrqSpinlock lock;
};

static SlabCache caches[NUM_SLABS];

static void slab_grow(SlabCache *c) {
    paddr_t pa = pmm::alloc_page();
    if (!pa) return;
    u8 *page = (u8 *)phys_to_virt(pa);
    SlabPageHdr *hdr = (SlabPageHdr *)page;
    hdr->magic     = SLAB_MAGIC;
    hdr->cache_idx = c->cache_idx;
    hdr->_pad      = 0;

    // Start objects after the 16-byte page header, aligned to obj_size
    u32 first_off = (c->obj_size >= sizeof(SlabPageHdr)) ? c->obj_size : (u32)sizeof(SlabPageHdr);
    u32 count = (PAGE_SIZE - first_off) / c->obj_size;
    if (count == 0) { pmm::free_page(pa); return; }
    for (u32 i = 0; i + 1 < count; i++) {
        void **obj = (void **)(page + first_off + i * c->obj_size);
        *obj = (void *)(page + first_off + (i + 1) * c->obj_size);
    }
    void **last = (void **)(page + first_off + (count - 1) * c->obj_size);
    *last = c->free_list;
    c->free_list = (void *)(page + first_off);
}

void kmalloc_init() {
    for (u32 i = 0; i < NUM_SLABS; i++) {
        caches[i].obj_size  = SLAB_SIZES[i];
        caches[i].cache_idx = i;
        caches[i].free_list = nullptr;
        slab_grow(&caches[i]);
    }
    console::puts("[heap] slab caches initialized\n");
}

void *kmalloc(usize size) {
    if (size == 0) return nullptr;
    // Find smallest slab that fits
    for (u32 i = 0; i < NUM_SLABS; i++) {
        if (size <= caches[i].obj_size) {
            SlabCache *c = &caches[i];
            IrqSpinlockGuard guard(c->lock);
            if (!c->free_list) slab_grow(c);
            if (!c->free_list) return nullptr;
            void *obj = c->free_list;
            c->free_list = *(void **)obj;
            c->total_alloc++;
            return obj;
        }
    }
    // Large allocation (>= 2049 bytes): use buddy allocator directly
    u32 order = 0;
    usize s = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    while ((1u << order) < s) order++;
    paddr_t pa = pmm::alloc_pages(order);
    if (!pa) return nullptr;
    return (void *)phys_to_virt(pa);
}

void kfree(void *ptr) {
    if (!ptr) return;
    vaddr_t va = (vaddr_t)ptr;
    if (va < DIRECT_MAP_BASE || va >= KVMALLOC_BASE) return;

    vaddr_t page_va = va & ~(vaddr_t)(PAGE_SIZE - 1);
    const SlabPageHdr *hdr = (const SlabPageHdr *)page_va;
    if ((va - page_va) >= sizeof(SlabPageHdr) &&
        hdr->magic == SLAB_MAGIC && hdr->cache_idx < NUM_SLABS) {
        SlabCache *c = &caches[hdr->cache_idx];
        IrqSpinlockGuard guard(c->lock);
        *(void **)ptr = c->free_list;
        c->free_list = ptr;
        c->total_free++;
        return;
    }
    paddr_t pa = virt_to_phys(va);
    pmm::free_page(pa);
}

// C++ new/delete freestanding stubs
void *operator new(usize s)          { return kmalloc(s); }
void *operator new[](usize s)        { return kmalloc(s); }
void  operator delete(void *p)       noexcept { kfree(p); }
void  operator delete[](void *p)     noexcept { kfree(p); }
void  operator delete(void *p, usize) noexcept { kfree(p); }
void  operator delete[](void *p, usize) noexcept { kfree(p); }

// Freestanding required symbols
extern "C" {
// These MUST NOT be written with __builtin_mem*() or plain loops the compiler can
// pattern-match: GCC/Clang lower both back into calls to memset/memcpy/...,
// which turns the definition into infinite recursion. Use explicit asm / loops
// with loop-idiom recognition disabled.
#define NO_IDIOM __attribute__((noinline, optimize("no-tree-loop-distribute-patterns")))
NO_IDIOM void *memset(void *dst, int val, usize n) {
    void *d = dst;
    __asm__ volatile("rep stosb" : "+D"(d), "+c"(n) : "a"(val) : "memory");
    return dst;
}
NO_IDIOM void *memcpy(void *dst, const void *src, usize n) {
    void *d = dst; const void *s = src;
    __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
    return dst;
}
NO_IDIOM void *memmove(void *dst, const void *src, usize n) {
    u8 *d = (u8 *)dst; const u8 *s = (const u8 *)src;
    if (d == s || n == 0) return dst;
    if (d < s || d >= s + n) {
        __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
    } else {
        while (n--) d[n] = s[n];            // overlapping, copy backwards (DF stays 0)
    }
    return dst;
}
NO_IDIOM int memcmp(const void *a, const void *b, usize n) {
    const u8 *x = (const u8 *)a, *y = (const u8 *)b;
    for (usize i = 0; i < n; i++)
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}
NO_IDIOM usize strlen(const char *s) {
    usize n = 0; while (s[n]) n++;
    return n;
}
// Stack protector
u64 __stack_chk_guard = 0xDEADBEEFCAFEBABEULL;
[[noreturn]] void __stack_chk_fail() {
    KPANIC("stack smashing detected");
}
// __cxa_pure_virtual
[[noreturn]] void __cxa_pure_virtual() {
    KPANIC("pure virtual call");
}
} // extern "C"
