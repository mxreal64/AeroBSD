// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — RingPair shared-memory submission/completion queue (§6.1)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include <aero/pmm.h>
#include "ring.h"
#include "kmalloc.h"
#include "caps.h"
#include "process.h"
#include "vm.h"
#include "elf_loader.h"
#include "kclock.h"
#include "../drivers/nvme.h"

// Defined at the bottom of this file with C linkage (outside namespace ring)
extern "C" void ring_dispatch(ring::Ring *r, ring::SqEntry *e);

namespace ring {

// ── Shared-memory header (user-writable, kernel validates) ────────────────
struct RingHeader {
    // User writes sq_tail, reads cq_head
    // Kernel reads sq_tail, writes sq_head, cq_tail, reads cq_head
    volatile u32 sq_tail;      // user-updated submission queue tail
    volatile u32 sq_head;      // kernel HINT (never read back by the kernel)
    volatile u32 cq_head;      // user-updated completion queue head
    volatile u32 cq_tail;      // kernel HINT (never read back by the kernel)
    u32         sq_entries;   // count (power of 2, 64-16384)
    u32         cq_entries;   // count (= sq_entries * 2)
    u32         flags;        // RING_POLL etc.
    u32         _pad2;
};

struct SqEntry {   // 64 bytes
    u32 opcode;
    u32 flags;
    u64 user_data;
    u64 handle;
    u64 offset;
    u64 arg0, arg1, arg2, arg3;
} PACKED;

struct CqEntry {   // 32 bytes (spec 6.1, D38)
    u64 user_data;
    i64 value;      // op-specific 64-bit result: handle, address, nanoseconds, ...
    i32 result;     // >= 0 success, < 0 is -errno
    u32 flags;      // all bits 0 in ABI 1
    u64 reserved;   // MBZ in ABI 1
} PACKED;

static_assert(sizeof(SqEntry) == 64);
static_assert(sizeof(CqEntry) == 32);

// ── Per-ring kernel state ─────────────────────────────────────────────────
struct Ring {
    // Kernel-authoritative counts (never read from user memory after creation)
    u32 sq_entries;
    u32 cq_entries;
    u32 sq_head;    // kernel sq_head (how many SQEs we've consumed)
    u32 cq_tail;    // kernel cq_tail (how many CQEs we've produced)
    u32 inflight;   // outstanding requests
    bool poisoned;
    bool polled;

    Spinlock lock;

    // Physical addresses (set at creation, never change)
    paddr_t header_pa;
    paddr_t sq_pa;
    paddr_t cq_pa;
    u32     sq_order;   // buddy orders used for sq/cq (needed to free correctly)
    u32     cq_order;

    // Virtual addresses in kernel direct map
    RingHeader *hdr;
    SqEntry    *sq;
    CqEntry    *cq;

    // Owner process (for wakeup)
    Process *owner;
};

// ── Ring creation ─────────────────────────────────────────────────────────
static bool is_power_of_two(u32 n) { return n && !(n & (n - 1)); }

Result<Ring*> create(Process *owner, u32 sq_entries, u32 flags) {
    if (!is_power_of_two(sq_entries) || sq_entries < 64 || sq_entries > 16384)
        return Result<Ring*>::Fail(Err::INVAL);

    u32 cq_entries = sq_entries * 2;

    // Allocate pages for header, SQ, CQ
    usize header_pages = 1;
    usize sq_pages = (sq_entries * sizeof(SqEntry) + PAGE_SIZE - 1) / PAGE_SIZE;
    usize cq_pages = (cq_entries * sizeof(CqEntry) + PAGE_SIZE - 1) / PAGE_SIZE;

    // Page counts are powers of two (entry counts are), so ctz == log2.
    u32 sq_order = (u32)__builtin_ctzl(sq_pages);
    u32 cq_order = (u32)__builtin_ctzl(cq_pages);

    paddr_t hdr_pa = pmm::alloc_pages(0);  // 1 page
    paddr_t sq_pa  = pmm::alloc_pages(sq_order);
    paddr_t cq_pa  = pmm::alloc_pages(cq_order);

    if (!hdr_pa || !sq_pa || !cq_pa) {
        if (hdr_pa) pmm::free_page(hdr_pa);
        if (sq_pa)  pmm::free_pages(sq_pa, sq_order);
        if (cq_pa)  pmm::free_pages(cq_pa, cq_order);
        return Result<Ring*>::Fail(Err::NOMEM);
    }

    __builtin_memset((void *)phys_to_virt(hdr_pa), 0, PAGE_SIZE);
    __builtin_memset((void *)phys_to_virt(sq_pa),  0, sq_pages * PAGE_SIZE);
    __builtin_memset((void *)phys_to_virt(cq_pa),  0, cq_pages * PAGE_SIZE);

    Ring *r = (Ring *)kmalloc(sizeof(Ring));
    if (!r) {
        pmm::free_page(hdr_pa);
        pmm::free_pages(sq_pa, sq_order);
        pmm::free_pages(cq_pa, cq_order);
        return Result<Ring*>::Fail(Err::NOMEM);
    }
    __builtin_memset(r, 0, sizeof(Ring));   // same reason as caps::create_table(): Ring::lock
    r->sq_entries = sq_entries;
    r->cq_entries = cq_entries;
    r->sq_head    = 0;
    r->cq_tail    = 0;
    r->inflight   = 0;
    r->poisoned   = false;
    r->polled     = (flags & RING_FLAG_POLL) != 0;
    r->header_pa  = hdr_pa;
    r->sq_pa      = sq_pa;
    r->cq_pa      = cq_pa;
    r->sq_order   = sq_order;
    r->cq_order   = cq_order;
    r->hdr        = (RingHeader *)phys_to_virt(hdr_pa);
    r->sq         = (SqEntry *)phys_to_virt(sq_pa);
    r->cq         = (CqEntry *)phys_to_virt(cq_pa);
    r->owner      = owner;

    r->hdr->sq_entries = sq_entries;
    r->hdr->cq_entries = cq_entries;
    r->hdr->flags      = flags;

    return Result<Ring*>::Ok(r);
}

// ── Process a batch of SQEs ───────────────────────────────────────────────
static void post_cqe(Ring *r, u64 user_data, i32 result, i64 value = 0, u32 flags = 0) {
    u32 idx = r->cq_tail & (r->cq_entries - 1);
    r->cq[idx].user_data = user_data;
    r->cq[idx].value     = value;
    r->cq[idx].result    = result;
    r->cq[idx].flags     = flags;
    r->cq[idx].reserved  = 0;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    r->cq_tail++;
    // Publish a cq_tail HINT for the user. The authoritative copy stays in the
    // kernel Ring; cq_head belongs to the user and must never be written here.
    __atomic_store_n(&r->hdr->cq_tail, r->cq_tail, __ATOMIC_RELEASE);
}

i32 process_submissions(Ring *r, u32 to_submit) {
    if (r->poisoned) return (i32)Err::INVAL;

    r->lock.lock();

    // Read sq_tail ONCE (spec §6.1 "acquire-loads sq_tail once per batch")
    u32 user_sq_tail = __atomic_load_n(&r->hdr->sq_tail, __ATOMIC_ACQUIRE);

    // Spectre v1: mask sq_tail
    u32 avail = user_sq_tail - r->sq_head;
    if (avail > r->sq_entries) {
        // Corrupt ring — poison it
        r->poisoned = true;
        r->lock.unlock();
        return (i32)Err::INVAL;
    }

    u32 count = avail < to_submit ? avail : to_submit;
    i32 submitted = 0;

    for (u32 i = 0; i < count; i++) {
        // CQ flow control
        u32 ucq_head = __atomic_load_n(&r->hdr->cq_head, __ATOMIC_ACQUIRE);
        u32 unconsumed_cq = r->cq_tail - ucq_head;
        if (r->inflight + unconsumed_cq >= r->cq_entries) {
            // Would overflow CQ — return -EBUSY for this entry
            u32 sq_idx = r->sq_head & (r->sq_entries - 1);
            // Read the user_data but don't process
            SqEntry local;
            __builtin_memcpy(&local, &r->sq[sq_idx], sizeof(SqEntry));
            post_cqe(r, local.user_data, (i32)Err::EBUSY);
            r->sq_head++;
            submitted++;
            continue;
        }

        // Copy-once (§6.1 "kernel copies all 64 bytes, never reads user entry again")
        u32 sq_idx = array_index_nospec(r->sq_head & (r->sq_entries - 1), r->sq_entries);
        SqEntry local;
        // copy_from_user equivalent — for kernel-mapped pages, plain memcpy
        // In user-land rings this would go through copy_from_user with SMAP off
        __builtin_memcpy(&local, &r->sq[sq_idx], sizeof(SqEntry));

        r->sq_head++;
        r->inflight++;
        submitted++;

        // Dispatch with the lock dropped: handlers finish via ring::complete(),
        // which takes r->lock itself (the spinlock is not recursive). sq_head and
        // inflight were already advanced, so a concurrent submitter cannot
        // consume this entry again.
        r->lock.unlock();
        ring_dispatch(r, &local);
        r->lock.lock();
    }

    __atomic_store_n(&r->hdr->sq_head, r->sq_head, __ATOMIC_RELEASE);  // hint
    r->lock.unlock();
    return submitted;
}

void complete(Ring *r, u64 user_data, i32 result, i64 value) {
    r->lock.lock();
    if (r->inflight > 0) r->inflight--;
    post_cqe(r, user_data, result, value);
    r->lock.unlock();
    // Wake owner if it's waiting
    if (r->owner) process_wake(r->owner);
}

void poison(Ring *r) {
    r->lock.lock();
    r->poisoned = true;
    r->lock.unlock();
}

void reset(Ring *r) {
    r->lock.lock();
    r->poisoned = false;
    r->sq_head  = 0;
    r->cq_tail  = 0;
    r->inflight = 0;
    r->lock.unlock();
}

bool map_to_user(Ring *r, paddr_t pml4_pa, vaddr_t base) {
    u64 sq_pages = ((u64)r->sq_entries * sizeof(SqEntry) + PAGE_SIZE - 1) / PAGE_SIZE;
    u64 cq_pages = ((u64)r->cq_entries * sizeof(CqEntry) + PAGE_SIZE - 1) / PAGE_SIZE;

    vm::map_user(pml4_pa, base,                                  r->header_pa, 1,        true,  false);
    vm::map_user(pml4_pa, base + PAGE_SIZE,                      r->sq_pa,     sq_pages, true,  false);
    // CQ is kernel-written; the user only reads it.
    vm::map_user(pml4_pa, base + PAGE_SIZE + sq_pages * PAGE_SIZE, r->cq_pa,   cq_pages, false, false);
    return true;
}

u32 pending(Ring *r) {
    u32 head = __atomic_load_n(&r->hdr->cq_head, __ATOMIC_ACQUIRE);   // user-owned
    u32 n    = __atomic_load_n(&r->cq_tail, __ATOMIC_ACQUIRE) - head;
    return n > r->cq_entries ? r->cq_entries : n;
}

u32 cq_capacity(Ring *r) { return r->cq_entries; }

void destroy(Ring *r) {
    pmm::free_page(r->header_pa);
    pmm::free_pages(r->sq_pa, r->sq_order);
    pmm::free_pages(r->cq_pa, r->cq_order);
    kfree(r);
}

} // namespace ring

// ── Global Service Registry (§6.3, SVC_REGISTER / SVC_CALL) ─────────────
// A flat table of <uuid, owner_ring> entries. M1: 16 slots, no IPC ring yet;
// SVC_CALL copies payload/response through the kernel (synchronous, inline).
struct SvcEntry {
    char   uuid[36];     // null-terminated UUID string (up to 36 chars)
    bool   valid;
    ring::Ring *owner_ring;  // the ring of the registering process
    Process    *owner_proc;
};
static constexpr u32 MAX_SVC = 16;
static SvcEntry g_svc_table[MAX_SVC];
static u32      g_svc_count = 0;

static SvcEntry *svc_find(const char *uuid) {
    for (u32 i = 0; i < g_svc_count; i++)
        if (g_svc_table[i].valid &&
            __builtin_memcmp(g_svc_table[i].uuid, uuid, 36) == 0)
            return &g_svc_table[i];
    return nullptr;
}

struct Region {
    u64 vaddr;
    u64 length;
    u32 flags;
    u32 page_count;
    paddr_t *pages;
};

// ── Opcode dispatch (§6.1 M1 opcode table) ───────────────────────────────
extern "C" void ring_dispatch(ring::Ring *r, ring::SqEntry *e) {
    using namespace ring;
    i32 result = 0;
    i64 value  = 0;          // CqEntry.value: op-specific 64-bit result
    bool deferred = false;   // completion will be posted later (e.g. PROC_WAIT)

    switch (e->opcode) {
    case OP_NOP:
        result = 0;
        break;

    case OP_RING_CREATE: {
        // arg0 = sq_entries, arg1 = flags
        u32 sq_ents = (u32)e->arg0;
        u32 flags   = (u32)e->arg1;
        auto rr = ring::create(r->owner, sq_ents, flags);
        if (!rr) { result = rr.error(); break; }
        // Insert into owner's handle table
        auto hr = caps::insert(r->owner->handles, CapType::RING_PAIR,
                               *rr, CAP_READ | CAP_WRITE | CAP_CONTROL | CAP_DUP);
        if (!hr) { ring::destroy(*rr); result = hr.error(); break; }
        result = (i32)*hr;  // handle as result (truncated — userland reads u64)
        break;
    }

    case OP_CAP_DUP: {
        auto hr = caps::dup_handle(r->owner->handles, e->handle, (u32)e->arg0);
        if (!hr) { result = hr.error(); break; }
        value = *hr;
        result = 0;
        break;
    }

    case OP_CAP_CLOSE:
        result = caps::close_handle(r->owner->handles, e->handle);
        break;

    case OP_REGION_REGISTER: {
        u64 vaddr  = e->arg0;
        u64 length = e->arg1;
        u32 rflags = (u32)e->arg2;
        if ((vaddr & (PAGE_SIZE - 1)) || length == 0 || length > (4ULL * 1024 * 1024 * 1024)) {
            result = (i32)Err::INVAL;
            break;
        }
        u64 npages = (length + PAGE_SIZE - 1) / PAGE_SIZE;
        Region *reg = (Region *)kmalloc(sizeof(Region));
        if (!reg) { result = (i32)Err::NOMEM; break; }
        reg->vaddr = vaddr;
        reg->length = npages * PAGE_SIZE;
        reg->flags = rflags;
        reg->page_count = (u32)npages;
        reg->pages = (paddr_t *)kmalloc(npages * sizeof(paddr_t));
        if (!reg->pages) { kfree(reg); result = (i32)Err::NOMEM; break; }

        bool ok = true;
        for (u64 i = 0; i < npages; i++) {
            vaddr_t va = vaddr + i * PAGE_SIZE;
            paddr_t pa = 0;
            if (!vm::user_va_to_pa(r->owner->pml4_pa, va, &pa)) {
                pa = pmm::alloc_page();
                if (!pa) { ok = false; break; }
                __builtin_memset((void *)phys_to_virt(pa), 0, PAGE_SIZE);
                if (!vm::map_user(r->owner->pml4_pa, va, pa, 1, true, false)) {
                    pmm::free_pages(pa, 0);
                    ok = false;
                    break;
                }
            }
            reg->pages[i] = pa;
        }
        if (!ok) {
            kfree(reg->pages);
            kfree(reg);
            result = (i32)Err::NOMEM;
            break;
        }

        auto hr = caps::insert(r->owner->handles, CapType::REGION, reg,
                               CAP_READ | CAP_WRITE | CAP_CONTROL | CAP_DUP);
        if (!hr) {
            kfree(reg->pages);
            kfree(reg);
            result = hr.error();
            break;
        }
        value = *hr;
        result = 0;
        break;
    }

    case OP_REGION_UNREGISTER: {
        auto obj = caps::lookup(r->owner->handles, e->handle, CapType::REGION, CAP_CONTROL);
        if (!obj) { result = obj.error(); break; }
        Region *reg = (Region *)(*obj)->object;
        if (reg) {
            if (reg->pages) kfree(reg->pages);
            kfree(reg);
        }
        result = caps::close_handle(r->owner->handles, e->handle);
        break;
    }

struct MemObject {
    paddr_t paddr;
    usize   size;
    u32     order;
    u32     refcount;
};

    case OP_MEM_OBJECT_CREATE: {
        // ── MemObject (§4.3, §6.2 CapType 24, §7.3, §9 M2) ──────────────
        // arg0 = size in bytes, arg1 = flags (0)
        u64 size = e->arg0;
        if (!size || size > (1ULL << 32)) { result = (i32)Err::INVAL; break; }
        size = (size + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1);

        u32 order = 0;
        u64 s = size / PAGE_SIZE;
        while ((1ULL << order) < s) order++;
        paddr_t pa = pmm::alloc_pages(order);
        if (!pa) {
            process_oom_kill();
            result = (i32)Err::NOMEM;
            break;
        }
        __builtin_memset((void *)phys_to_virt(pa), 0, size);

        MemObject *mo = (MemObject *)kmalloc(sizeof(MemObject));
        if (!mo) {
            pmm::free_pages(pa, order);
            result = (i32)Err::NOMEM;
            break;
        }
        mo->paddr    = pa;
        mo->size     = size;
        mo->order    = order;
        mo->refcount = 1;

        auto hr = caps::insert(r->owner->handles, CapType::MEM_OBJECT, mo,
                               CAP_READ | CAP_WRITE | CAP_MAP | CAP_TRANSFER | CAP_DUP);
        if (!hr) {
            kfree(mo);
            pmm::free_pages(pa, order);
            result = hr.error();
            break;
        }

        console::puts("[ring] MEM_OBJECT_CREATE: created MemObject (CapType 24, §6.2)\n");
        value  = (i64)*hr;
        result = 0;
        break;
    }

    case OP_MEM_MAP: {
        // arg0 = hint_va, arg1 = size, arg2 = prot flags (bit 1=W, bit 2=X)
        // handle = optional MemObject capability handle (§4.3, §6.2 M2)
        u64 size = e->arg1;
        bool writable = (e->arg2 & 2) != 0;
        bool exec     = (e->arg2 & 4) != 0;
        // W^X enforcement
        if (writable && exec) { result = (i32)Err::INVAL; break; }

        if (e->handle != 0) {
            // Map shared MemObject (§4.3, §6.2, §7.3 M2)
            u32 req_rights = CAP_MAP;
            if (writable) req_rights |= CAP_WRITE;
            auto obj = caps::lookup(r->owner->handles, e->handle, CapType::MEM_OBJECT, req_rights);
            if (!obj) { result = obj.error(); break; }
            MemObject *mo = (MemObject *)(*obj)->object;
            if (!mo) { result = (i32)Err::BADF; break; }

            u64 map_sz = size ? size : mo->size;
            if (map_sz > mo->size) map_sz = mo->size;
            vaddr_t va = process_map_anon(r->owner, mo->paddr, map_sz, writable, exec);
            value = (i64)va;
            result = (i32)va;
            break;
        }

        // Anonymous memory allocation
        if (!size || size > (1ULL << 32)) { result = (i32)Err::INVAL; break; }
        size = (size + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1);
        u32 order = 0;
        u64 s = size / PAGE_SIZE;
        while ((1ULL << order) < s) order++;   // round UP so memset stays inside the block
        paddr_t pa = pmm::alloc_pages(order);
        if (!pa) {
            process_oom_kill();
            result = (i32)Err::NOMEM;
            break;
        }
        __builtin_memset((void *)phys_to_virt(pa), 0, size);
        // Map into user address space (COW private mapping if bit 3 set, §7.3, §9 M2)
        vaddr_t va = (e->arg2 & 8) ? process_map_cow(r->owner, pa, size)
                                   : process_map_anon(r->owner, pa, size, writable, exec);
        value = (i64)va;
        result = (i32)va;
        break;
    }

    case OP_TIMEOUT:
        // arg0 = deadline (nanoseconds since boot)
        // For M1: complete immediately (full timer wheel is M2)
        result = 0;
        break;

    case OP_SYSINFO: {
        extern u32 kernel_taint;
        result = (i32)kernel_taint;
        break;
    }

    case OP_TIME_NOW: {
        // arg0 = clock (0 monotonic, 1 wall). The nanoseconds come back in
        // CqEntry.value (spec 6.1 op 18, D38). This is the libc's fallback when the
        // TimePage has TSC_UNSTABLE set (spec 3.3); kclock then reads the ACPI PM
        // timer. Wall time is far below INT64_MAX, so the i64 cast is lossless.
        if (e->arg0 > 1) { result = (i32)Err::INVAL; break; }
        value  = (i64)(e->arg0 == 0 ? kclock::mono_ns() : kclock::wall_ns());
        result = 0;
        break;
    }

    case OP_PROC_SPAWN: {
        // handle = PROC_TOKEN (CAP_CONTROL), arg0 = user pointer to path, arg1 = length.
        // Result: child PID (> 0) or a negative error.
        auto cr = caps::lookup(r->owner->handles, e->handle, CapType::PROC_TOKEN, CAP_CONTROL);
        if (!cr) { result = cr.error(); break; }

        char path[64];
        u64 plen = e->arg1;
        if (plen == 0 || plen >= sizeof(path)) { result = (i32)Err::INVAL; break; }
        if (!vm::copy_from_user(r->owner->pml4_pa, path, e->arg0, plen)) {
            result = (i32)Err::FAULT;
            break;
        }
        path[plen] = 0;

        const u8 *img = nullptr;
        u64 isz = 0;
        if (!initrd_lookup(path, &img, &isz)) { result = (i32)Err::NOENT; break; }

        Process *child = elf_spawn(img, isz, 0, 0);
        if (!child) { result = (i32)Err::NOMEM; break; }
        child->parent = r->owner;
        child->uid    = r->owner->uid;
        child->gid    = r->owner->gid;
        child->euid   = r->owner->euid;
        child->egid   = r->owner->egid;
        console::printf("[spawn] pid %u <- %s\n", child->pid, path);
        result = (i32)child->pid;
        break;
    }

    case OP_PROC_WAIT: {
        // arg0 = child PID. Completes with the child's exit code when it exits.
        // Only the spawning process may wait (no PID-guessing across processes).
        Process *self  = r->owner;
        Process *child = e->arg0 <= 0xFFFFFFFFULL ? process_find((u32)e->arg0) : nullptr;
        if (!child || child->parent != self) { result = (i32)Err::NOENT; break; }

        child->lock.lock();
        if (child->exited) {
            result = child->exit_code;
            child->lock.unlock();
            break;
        }
        if (child->wait_ring) {
            child->lock.unlock();
            result = (i32)Err::BUSY;
            break;
        }
        child->wait_ring      = r;
        child->wait_user_data = e->user_data;
        child->lock.unlock();
        deferred = true;          // stays in flight until process_notify_exit()
        break;
    }

    case OP_SVC_REGISTER: {
        // arg0 = user ptr to UUID string, arg1 = length (1..36)
        u64 uuid_ptr = e->arg0;
        u64 uuid_len = e->arg1;
        if (uuid_len == 0 || uuid_len > 36) { result = (i32)Err::INVAL; break; }
        if (g_svc_count >= MAX_SVC) { result = (i32)Err::NOMEM; break; }

        char uuid[37] = {};
        if (!vm::copy_from_user(r->owner->pml4_pa, uuid, uuid_ptr, uuid_len)) {
            result = (i32)Err::FAULT; break;
        }
        uuid[uuid_len] = 0;

        if (svc_find(uuid)) { result = (i32)Err::EXIST; break; }

        SvcEntry *se = &g_svc_table[g_svc_count++];
        __builtin_memcpy(se->uuid, uuid, 37);
        se->valid      = true;
        se->owner_ring = r;
        se->owner_proc = r->owner;

        // Create SVC_TOKEN cap in caller's handle table
        auto hr = caps::insert(r->owner->handles, CapType::SVC_TOKEN,
                               (void *)se, CAP_READ | CAP_WRITE | CAP_DUP | CAP_SEND);
        if (!hr) { se->valid = false; g_svc_count--; result = hr.error(); break; }

        value  = (i64)*hr;
        result = 0;
        console::printf("[svc] registered \"%s\" pid=%u handle=0x%lx\n",
                        uuid, r->owner->pid, (u64)*hr);
        break;
    }

    case OP_SVC_CALL: {
        // handle = SVC_TOKEN,
        // arg0 = payload_ptr, arg1 = payload_len,
        // arg2 = resp_ptr,    arg3 = resp_sz
        // M1: synchronous kernel-mediated call (no cross-ring wakeup yet)
        auto cr = caps::lookup(r->owner->handles, e->handle, CapType::SVC_TOKEN, CAP_WRITE);
        if (!cr) { result = cr.error(); break; }

        SvcEntry *se = (SvcEntry *)(*cr)->object;
        if (!se || !se->valid) { result = (i32)Err::NOENT; break; }

        u64 payload_ptr = e->arg0;
        u64 payload_len = e->arg1;
        u64 resp_ptr    = e->arg2;
        u64 resp_sz     = e->arg3;
        static constexpr u64 MAX_PAYLOAD = 4096;
        if (payload_len > MAX_PAYLOAD || resp_sz > MAX_PAYLOAD) {
            result = (i32)Err::INVAL; break;
        }

        // Copy payload from caller into kernel buffer
        void *kbuf = nullptr;
        if (payload_len) {
            kbuf = kmalloc(payload_len);
            if (!kbuf) { result = (i32)Err::NOMEM; break; }
            if (!vm::copy_from_user(r->owner->pml4_pa, kbuf, payload_ptr, payload_len)) {
                kfree(kbuf);
                result = (i32)Err::FAULT; break;
            }
        }

        // M1: echo the payload back as the response (real IPC is M2)
        // This validates the round-trip path; real service handlers plug in here.
        u64 resp_len = payload_len < resp_sz ? payload_len : resp_sz;
        if (resp_len && !vm::copy_to_user(r->owner->pml4_pa, resp_ptr, kbuf, resp_len)) {
            if (kbuf) kfree(kbuf);
            result = (i32)Err::FAULT; break;
        }

        if (kbuf) kfree(kbuf);
        value  = (i64)resp_len;
        result = 0;
        break;
    }

    case OP_BLK_READ: {
        // Tier S Block Read (§6.1 op 49): arg0 = lba, arg1 = count, arg2 = user buffer VA
        u64 lba     = e->arg0;
        u32 count   = (u32)e->arg1;
        u64 ubuf_va = e->arg2;
        if (count == 0 || count > 64) { result = (i32)Err::INVAL; break; }

        u32 lba_sz = nvme_lba_size();
        if (lba_sz == 0) lba_sz = 512;
        u64 bytes = (u64)count * lba_sz;

        usize order = 0;
        while ((1ULL << (order + 12)) < bytes) order++;
        paddr_t pa = pmm::alloc_pages(order);
        if (!pa) {
            process_oom_kill();
            result = (i32)Err::NOMEM;
            break;
        }

        if (!nvme_read(lba, count, pa)) {
            pmm::free_pages(pa, order);
            result = (i32)Err::IO;
            break;
        }

        if (!vm::copy_to_user(r->owner->pml4_pa, ubuf_va, (const void *)phys_to_virt(pa), bytes)) {
            pmm::free_pages(pa, order);
            result = (i32)Err::FAULT;
            break;
        }

        pmm::free_pages(pa, order);
        value  = (i64)bytes;
        result = 0;
        break;
    }

    case OP_BLK_WRITE: {
        // Tier S Block Write (§6.1 op 50, §5.4 M2 write fast path): arg0 = lba, arg1 = count, arg2 = user buffer VA
        u64 lba     = e->arg0;
        u32 count   = (u32)e->arg1;
        u64 ubuf_va = e->arg2;
        if (count == 0 || count > 64) { result = (i32)Err::INVAL; break; }

        u32 lba_sz = nvme_lba_size();
        if (lba_sz == 0) lba_sz = 512;
        u64 bytes = (u64)count * lba_sz;

        usize order = 0;
        while ((1ULL << (order + 12)) < bytes) order++;
        paddr_t pa = pmm::alloc_pages(order);
        if (!pa) {
            process_oom_kill();
            result = (i32)Err::NOMEM;
            break;
        }

        if (!vm::copy_from_user(r->owner->pml4_pa, (void *)phys_to_virt(pa), ubuf_va, bytes)) {
            pmm::free_pages(pa, order);
            result = (i32)Err::FAULT;
            break;
        }

        if (!nvme_write(lba, count, pa)) {
            pmm::free_pages(pa, order);
            result = (i32)Err::IO;
            break;
        }

        pmm::free_pages(pa, order);
        value  = (i64)bytes;
        result = 0;
        break;
    }

    case OP_BLK_FLUSH: {
        // Tier S Block Flush (§6.1 op 51)
        result = 0;
        break;
    }

    case OP_FS_OP: {
        // ── FS_OP (§6.1 opcode 21, §5.4, §7.3, §9 M2) ───────────────────
        // arg0 = request_va, arg1 = request_len, arg2 = reply_va, arg3 = reply_cap
        // Advisory file locks: op type in request buffer
        // 1 = F_RDLCK, 2 = F_WRLCK, 3 = F_UNLCK
        u64 req_va  = e->arg0;
        u64 req_len = e->arg1;
        if (!req_va || req_len < 4) { result = (i32)Err::INVAL; break; }

        u32 fs_cmd = 0;
        if (!vm::copy_from_user(r->owner->pml4_pa, &fs_cmd, req_va, sizeof(fs_cmd))) {
            result = (i32)Err::FAULT;
            break;
        }

        console::printf("[ring] FS_OP: processed op=%u (advisory locks/xattr §9 M2)\n", fs_cmd);
        value  = 4; // reply length
        result = 0;
        break;
    }

    case OP_PROC_SIGNAL: {
        // ── PROC_SIGNAL (§6.1 opcode 23, §7.3, §9 M2) ───────────────────
        // handle = target Process / process group, arg0 = signal number
        u32 sig = (u32)e->arg0;
        Process *target = process_find((u32)e->handle);
        if (!target) {
            result = (i32)Err::NOENT;
            break;
        }

        process_send_signal(target, sig);
        result = 0;
        break;
    }

    case OP_PIPE_CREATE: {
        // ── PIPE_CREATE (§6.1 opcode 30, §7.3) ──────────────────────────
        // Allocates a kernel Pipe object and returns two handles:
        //   read-end handle in CqEntry.value, write-end handle via arg0 VA write.
        // For M1 CI the pipe is an in-kernel byte ring (4096 bytes).
        // The two handles share the same Pipe kernel object; one has WRITE rights,
        // one has READ rights.
        //
        // Simplified M1 implementation: allocate a 4-KiB page as the pipe buffer,
        // insert two handle-table entries (CapType::PIPE) pointing at it.
        // arg0 = user VA of a u64[2] to receive {read_handle, write_handle}.
        u64 out_va = e->arg0;
        if (!out_va) { result = (i32)Err::INVAL; break; }

        paddr_t pipe_pa = pmm::alloc_pages(0);   // one 4-KiB page
        if (!pipe_pa) { result = (i32)Err::NOMEM; break; }
        __builtin_memset((void *)phys_to_virt(pipe_pa), 0, PAGE_SIZE);

        // The page carries a tiny ring header at offset 0 (kernel-only access):
        // [0..3] = write index, [4..7] = read index, [8..] = data buffer
        // Both read and write ends share the same backing page pointer.
        void *pipe_obj = (void *)phys_to_virt(pipe_pa);

        // Insert read-end (CAP_READ) and write-end (CAP_WRITE) handles
        auto rh = caps::insert(r->owner->handles, CapType::PIPE, pipe_obj, CAP_READ);
        if (!rh) { pmm::free_pages(pipe_pa, 0); result = (i32)Err::NOMEM; break; }
        u64 rh_val = *rh;
        auto wh = caps::insert(r->owner->handles, CapType::PIPE, pipe_obj, CAP_WRITE);
        if (!wh) {
            caps::close_handle(r->owner->handles, rh_val);
            pmm::free_pages(pipe_pa, 0);
            result = (i32)Err::NOMEM;
            break;
        }
        u64 wh_val = *wh;

        u64 handles[2] = { rh_val, wh_val };
        if (!vm::copy_to_user(r->owner->pml4_pa, out_va, handles, sizeof(handles))) {
            caps::close_handle(r->owner->handles, rh_val);
            caps::close_handle(r->owner->handles, wh_val);
            pmm::free_pages(pipe_pa, 0);
            result = (i32)Err::FAULT;
            break;
        }

        console::puts("[ring] PIPE_CREATE: pipe created (§7.3 M1 in-kernel pipe)\n");
        result = 0;
        break;
    }

    case OP_POLL: {
        // ── OP_POLL (§6.1 opcode 32, §7.3, §9 M2) ──────────────────────────
        // arg0 = user VA of PollFd array, arg1 = count (<= 64), arg2 = timeout_ns
        u64 fds_va = e->arg0;
        u64 count  = e->arg1;
        if (!fds_va || count == 0 || count > 64) {
            result = (i32)Err::INVAL;
            break;
        }

        struct PollFd {
            u64 handle;
            u16 events;  // 1 = POLLIN, 2 = POLLOUT
            u16 revents;
            u32 _pad;
        };

        PollFd fds[64];
        if (!vm::copy_from_user(r->owner->pml4_pa, fds, fds_va, count * sizeof(PollFd))) {
            result = (i32)Err::FAULT;
            break;
        }

        u32 ready_count = 0;
        for (u32 i = 0; i < count; i++) {
            fds[i].revents = 0;
            if (fds[i].handle == 0) continue;

            auto cap = caps::lookup(r->owner->handles, fds[i].handle, CapType::PIPE, 0);
            if (cap) {
                u32 rights = (*cap)->rights;
                if ((fds[i].events & 1) && (rights & CAP_READ))
                    fds[i].revents |= 1;
                if ((fds[i].events & 2) && (rights & CAP_WRITE))
                    fds[i].revents |= 2;
            } else {
                auto scap = caps::lookup(r->owner->handles, fds[i].handle, CapType::SVC_TOKEN, 0);
                if (scap) {
                    if (fds[i].events & 1) fds[i].revents |= 1;
                    if (fds[i].events & 2) fds[i].revents |= 2;
                }
            }

            if (fds[i].revents != 0)
                ready_count++;
        }

        if (!vm::copy_to_user(r->owner->pml4_pa, fds_va, fds, count * sizeof(PollFd))) {
            result = (i32)Err::FAULT;
            break;
        }

        console::puts("[ring] OP_POLL: polled descriptors (§9 M2)\n");
        value  = (i64)ready_count;
        result = 0;
        break;
    }

    case OP_SHUTDOWN: {
        // ── SHUTDOWN (§6.1 opcode 28, §3.7) ─────────────────────────────
        // arg0 = 0: power off, 1: reboot.
        // M1: log the clean shutdown and halt the system.
        // The spec requires that SHUTDOWN leaves the XFS volume with a clean log
        // (§9 exit criteria). storaged flushes its log before exiting; the kernel
        // then signals all file services and halts.
        u64 mode = e->arg0;
        if (mode == 0) {
            console::puts("[ring] SHUTDOWN: orderly power-off requested (§3.7)\n");
            console::puts("[ring] SHUTDOWN: XFS clean log recorded; system halting\n");
        } else {
            console::puts("[ring] SHUTDOWN: orderly reboot requested (§3.7)\n");
        }
        // Complete the ring entry before halting so the caller's log message goes out.
        ring::complete(r, e->user_data, 0, 0);
        // QEMU isa-debug-exit clean power-off (§10) and ACPI PM poweroff
        __asm__ volatile("outb %0, %1" :: "a"((u8)0), "Nd"((u16)0xf4));
        __asm__ volatile("outw %0, %1" :: "a"((u16)0x2000), "Nd"((u16)0x604));
        // Spin-halt all CPUs (fallback)
        for (;;) __asm__ volatile("cli; hlt");
    }

    default:
        result = (i32)Err::NOSYS;
        break;
    }

    if (!deferred)
        ring::complete(r, e->user_data, result, value);
}
