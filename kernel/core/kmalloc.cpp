// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — kernel heap (slab + kmalloc, §4.2)
// Backed by the buddy allocator. Per-size slab caches.
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/pmm.h>
#include <aero/console.h>
#include "kmalloc.h"

// ── Slab sizes: 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096 ──────────
static constexpr u32 SLAB_SIZES[] = {8,16,32,64,128,256,512,1024,2048,4096};
static constexpr u32 NUM_SLABS = 10;

// Objects per slab page
struct SlabCache {
    u32       obj_size;
    void     *free_list;   // linked list of free objects (stored in-object)
    u64       total_alloc;
    u64       total_free;
    Spinlock  lock;
};

static SlabCache caches[NUM_SLABS];

static void slab_grow(SlabCache *c) {
    paddr_t pa = pmm::alloc_page();
    if (!pa) return;
    u8 *page = (u8 *)phys_to_virt(pa);
    // Link objects as free list
    u32 count = PAGE_SIZE / c->obj_size;
    for (u32 i = 0; i + 1 < count; i++) {
        void **obj = (void **)(page + i * c->obj_size);
        *obj = (void *)(page + (i + 1) * c->obj_size);
    }
    // Last object points to old free list
    void **last = (void **)(page + (count - 1) * c->obj_size);
    *last = c->free_list;
    c->free_list = (void *)page;
}

void kmalloc_init() {
    for (u32 i = 0; i < NUM_SLABS; i++) {
        caches[i].obj_size = SLAB_SIZES[i];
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
            c->lock.lock();
            if (!c->free_list) slab_grow(c);
            if (!c->free_list) { c->lock.unlock(); return nullptr; }
            void *obj = c->free_list;
            c->free_list = *(void **)obj;
            c->total_alloc++;
            c->lock.unlock();
            return obj;
        }
    }
    // Large allocation: use buddy allocator directly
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

    paddr_t pa = virt_to_phys(va);

    // Find which slab cache this belongs to (check alignment to page)
    // For now: scan caches for matching page
    // (Full impl would use the frame table to look up order)
    // Heuristic: if the object is within a slab page, it's a slab object
    vaddr_t page_va = va & ~(vaddr_t)(PAGE_SIZE - 1);
    for (u32 i = 0; i < NUM_SLABS; i++) {
        SlabCache *c = &caches[i];
        // Check if alignment matches obj_size
        if ((va - page_va) % c->obj_size == 0 && (va - page_va) + c->obj_size <= PAGE_SIZE) {
            c->lock.lock();
            *(void **)ptr = c->free_list;
            c->free_list = ptr;
            c->total_free++;
            c->lock.unlock();
            return;
        }
    }
    // Large allocation: free as page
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
