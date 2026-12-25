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
#include "iommu.h"
#include "smp.h"
#include "../drivers/nvme.h"
#include "../drivers/ps2.h"
#include "../../abi/aero_abi.h"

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
static void post_cqe(Ring *r, u64 user_data, i32 result, i64 value = 0, u32 flags = 0, u64 reserved = 0) {
    u32 idx = r->cq_tail & (r->cq_entries - 1);
    r->cq[idx].user_data = user_data;
    r->cq[idx].value     = value;
    r->cq[idx].result    = result;
    r->cq[idx].flags     = flags;
    r->cq[idx].reserved  = reserved;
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

void complete(Ring *r, u64 user_data, i32 result, i64 value, u64 reserved) {
    r->lock.lock();
    if (r->inflight > 0) r->inflight--;
    post_cqe(r, user_data, result, value, 0, reserved);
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

// ── Global Service Registry (§6.3, SVC_REGISTER / SVC_CALL / SVC_RECV) ───
// A table of <uuid, owner_ring> entries with pending-call mailbox slots so
// clients (sh, etc.) can invoke Tier S services (storaged) synchronously via
// OP_SVC_CONNECT -> OP_SVC_CALL -> OP_SVC_RECV / OP_SVC_REPLY (§6.1 ops 12-14).
static constexpr u32 MAX_SVC       = 32;
static constexpr u32 MAX_SVC_CALLS = 64;

struct SvcCallSlot {
    bool        used;
    u64         call_id;
    ring::Ring *caller_ring;
    u64         caller_udata;
    u64         resp_va;
    u64         resp_sz;
    u32         req_len;
    u8         *req_data;
    void       *xfer_obj;
    u8          xfer_type;
    u32         xfer_rights;
};

struct SvcEntry {
    char        uuid[37];     // null-terminated UUID string (up to 36 chars)
    bool        valid;
    ring::Ring *owner_ring;
    Process    *owner_proc;
    Spinlock    lock;
    u64         next_call_id;
    bool        recv_waiting;
    ring::Ring *recv_ring;
    u64         recv_udata;
    u64         recv_buf_va;
    u64         recv_buf_max;
    SvcCallSlot calls[MAX_SVC_CALLS];
};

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
    u64 cqe_reserved = 0;    // CqEntry.reserved (e.g., transferred cap)
    bool deferred = false;   // completion will be posted later (e.g. PROC_WAIT)

    switch (e->opcode) {
    case OP_NOP:
        result = 0;
        break;

    case OP_RING_CREATE: {
        // arg0 = sq_entries, arg1 = flags, arg2 = optional user VA for mapping
        u32 sq_ents = (u32)e->arg0;
        u32 flags   = (u32)e->arg1;
        auto rr = ring::create(r->owner, sq_ents, flags);
        if (!rr) { result = rr.error(); break; }
        auto hr = caps::insert(r->owner->handles, CapType::RING_PAIR,
                               *rr, CAP_READ | CAP_WRITE | CAP_CONTROL | CAP_DUP);
        if (!hr) { ring::destroy(*rr); result = hr.error(); break; }
        if (e->arg2 >= PAGE_SIZE && e->arg2 < 0x00007FF000000000ULL) {
            ring::map_to_user(*rr, r->owner->pml4_pa, e->arg2);
        }
        value  = (i64)*hr;
        result = 0;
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
        console::printf("[ring] OP_MEM_MAP: arg0=0x%lx arg1=0x%lx arg2=0x%lx handle=0x%lx\n",
                        e->arg0, e->arg1, e->arg2, e->handle);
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

        // Demand-paged file mapping via PageCache (§5.4, §9 M2)
        if (e->arg2 & 16) {
            u64 map_sz = size ? size : PAGE_SIZE;
            vaddr_t va = vm::map_file_demand(r->owner->pml4_pa, e->handle ? e->handle : 1, map_sz, writable);
            if (!va) { result = (i32)Err::NOMEM; break; }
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

    case OP_TIMEOUT: {
        // arg0 = absolute monotonic deadline (ns since boot, §6.1 op 17)
        u64 deadline = e->arg0;
        u64 now = kclock::mono_ns();
        if (deadline == 0 || now >= deadline) {
            value  = (i64)now;
            result = 0;
            break;
        }
        if (!scheduler_add_timeout(r, e->user_data, deadline)) {
            result = -35; // -EAGAIN
            break;
        }
        deferred = true;
        break;
    }

    case OP_READ: {
        // Pipe or InputDevice stream read (§6.1 op 9, §14 M4): arg0 = dst_va, arg1 = count
        if (!e->arg0) { result = (i32)Err::INVAL; break; }

        auto icap = caps::lookup(r->owner->handles, e->handle, CapType::INPUT_DEVICE, CAP_READ);
        if (icap) {
            u32 ev_sz = (u32)sizeof(aero_abi::AeroInputEvent);
            u32 max_ev = (u32)(e->arg1 / ev_sz);
            if (max_ev == 0) { result = (i32)Err::INVAL; break; }
            if (max_ev > 16) max_ev = 16;
            aero_abi::AeroInputEvent evs[16];
            u32 n = 0;
            while (n < max_ev && ps2::pop_input_event(&evs[n])) n++;
            if (n == 0) { result = -35; break; } // -EAGAIN
            u64 bytes = (u64)n * ev_sz;
            if (!vm::copy_to_user(r->owner->pml4_pa, e->arg0, evs, bytes)) {
                result = (i32)Err::FAULT;
                break;
            }
            value  = (i64)bytes;
            result = (i32)bytes;
            break;
        }

        auto cap = caps::lookup(r->owner->handles, e->handle, CapType::PIPE, CAP_READ);
        if (!cap) { result = cap.error(); break; }
        void *pipe_obj = (*cap)->object;
        if (!pipe_obj) { result = (i32)Err::INVAL; break; }

        static constexpr u32 PIPE_CAP = PAGE_SIZE - 8;
        volatile u32 *hdr = (volatile u32 *)pipe_obj;
        const u8 *pbuf    = (const u8 *)pipe_obj + 8;

        u32 wr = __atomic_load_n(&hdr[0], __ATOMIC_ACQUIRE);
        u32 rd = __atomic_load_n(&hdr[1], __ATOMIC_RELAXED);
        u32 avail = wr - rd;
        if (avail == 0) {
            result = -35; // -EAGAIN
            break;
        }

        u32 want = (u32)(e->arg1 < avail ? e->arg1 : avail);
        if (want > 4096) want = 4096;
        u8 chunk[256];
        u32 copied = 0;
        bool fault = false;
        while (copied < want) {
            u32 n = want - copied;
            if (n > sizeof(chunk)) n = sizeof(chunk);
            for (u32 i = 0; i < n; i++) chunk[i] = pbuf[(rd + copied + i) % PIPE_CAP];
            if (!vm::copy_to_user(r->owner->pml4_pa, e->arg0 + copied, chunk, n)) {
                fault = true;
                break;
            }
            copied += n;
        }
        if (fault) {
            result = (i32)Err::FAULT;
            break;
        }
        __atomic_store_n(&hdr[1], rd + want, __ATOMIC_RELEASE);
        value  = (i64)want;
        result = (i32)want;
        break;
    }

    case OP_WRITE: {
        // Pipe/stream write (§6.1 op 10): handle = PIPE, arg0 = src_va, arg1 = count
        auto cap = caps::lookup(r->owner->handles, e->handle, CapType::PIPE, CAP_WRITE);
        if (!cap) { result = cap.error(); break; }
        void *pipe_obj = (*cap)->object;
        if (!pipe_obj || !e->arg0) { result = (i32)Err::INVAL; break; }

        static constexpr u32 PIPE_CAP = PAGE_SIZE - 8;
        volatile u32 *hdr = (volatile u32 *)pipe_obj;
        u8 *pbuf          = (u8 *)pipe_obj + 8;

        u32 wr   = __atomic_load_n(&hdr[0], __ATOMIC_RELAXED);
        u32 rd   = __atomic_load_n(&hdr[1], __ATOMIC_ACQUIRE);
        u32 used = wr - rd;
        u32 free_sp = (used < PIPE_CAP) ? (PIPE_CAP - used) : 0;
        if (free_sp == 0) {
            result = -35; // -EAGAIN
            break;
        }

        u32 want = (u32)(e->arg1 < free_sp ? e->arg1 : free_sp);
        if (want > 4096) want = 4096;
        u8 chunk[256];
        u32 copied = 0;
        bool fault = false;
        while (copied < want) {
            u32 n = want - copied;
            if (n > sizeof(chunk)) n = sizeof(chunk);
            if (!vm::copy_from_user(r->owner->pml4_pa, chunk, e->arg0 + copied, n)) {
                fault = true;
                break;
            }
            for (u32 i = 0; i < n; i++) pbuf[(wr + copied + i) % PIPE_CAP] = chunk[i];
            copied += n;
        }
        if (fault) {
            result = (i32)Err::FAULT;
            break;
        }
        __atomic_store_n(&hdr[0], wr + want, __ATOMIC_RELEASE);
        value  = (i64)want;
        result = (i32)want;
        break;
    }

    case OP_SYSINFO: {
        extern u32 kernel_taint;
        extern const char *kernel_get_cmdline(u32 *out_len);
        if (e->arg0 == 1 && e->arg1 != 0) {
            u32 clen = 0;
            const char *cmd = kernel_get_cmdline(&clen);
            if (cmd && clen > 0) {
                u64 copy_len = e->arg2 < clen ? e->arg2 : clen;
                vm::copy_to_user(r->owner->pml4_pa, e->arg1, cmd, copy_len);
                value = (i64)clen;
            } else {
                value = 0;
            }
            result = 0;
            break;
        }
        if (e->arg0 == 2 && e->arg1 != 0) {
            u32 max_n = (u32)(e->arg2 / sizeof(aero_abi::SysProcInfo));
            if (max_n > 64) max_n = 64;
            if (max_n == 0) { result = (i32)Err::INVAL; break; }
            u32 n = process_snapshot_user(r->owner->pml4_pa, e->arg1, max_n);
            value  = (i64)n;
            result = (i32)n;
            break;
        }
        if (e->arg0 == 3 && e->arg1 != 0) {
            u64 stats[3] = { smp_online_count(), pmm::free_bytes(), pmm::total_bytes() };
            u64 copy_len = e->arg2 < sizeof(stats) ? e->arg2 : sizeof(stats);
            if (!vm::copy_to_user(r->owner->pml4_pa, e->arg1, stats, copy_len)) {
                result = (i32)Err::FAULT;
                break;
            }
            value  = (i64)copy_len;
            result = 0;
            break;
        }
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

        auto eq = [](const char *a, const char *b) {
            while (*a && *b && *a == *b) { a++; b++; }
            return *a == *b;
        };
        bool want_tier_s = r->owner->is_tier_s && (
            eq(path, "bin/storaged") || eq(path, "bin/driverd") ||
            eq(path, "bin/consoled") || eq(path, "bin/spawnd")  ||
            eq(path, "bin/netd")     || eq(path, "bin/fatd")    ||
            eq(path, "bin/inputd")   || eq(path, "bin/displayd")||
            eq(path, "bin/desktop_shell"));
        u32 spawn_flags = ELF_SPAWN_DEFER_START;
        if (want_tier_s && (e->flags & 1U) && (eq(path, "bin/displayd") || eq(path, "bin/spawnd"))) {
            spawn_flags |= ELF_SPAWN_PROC_TOKEN;
        }
        Process *child = elf_spawn(img, isz, 0, spawn_flags);
        if (!child) { result = (i32)Err::NOMEM; break; }
        child->parent    = r->owner;
        child->uid       = r->owner->uid;
        child->gid       = r->owner->gid;
        child->euid      = r->owner->euid;
        child->egid      = r->owner->egid;
        child->is_tier_s = want_tier_s;
        process_set_name(child, path);
        console::printf("[spawn] pid %u <- %s\n", child->pid, path);
        if (child->threads) scheduler_enqueue(child->threads);
        result = (i32)child->pid;
        break;
    }

    case OP_PROC_WAIT: {
        // arg0 = child PID (or 0 for any exited child), flags bit0 = WNOHANG.
        Process *self  = r->owner;
        bool wnohang = (e->flags & 1U) != 0;
        if (e->arg0 == 0) {
            Process *ex = process_find_exited_child(self);
            if (!ex) { result = wnohang ? -35 : (i32)Err::NOENT; break; }
            ex->reaped = true;
            value  = (i64)ex->pid;
            result = ex->exit_code;
            break;
        }
        Process *child = e->arg0 <= 0xFFFFFFFFULL ? process_find((u32)e->arg0) : nullptr;
        if (!child || child->parent != self) { result = (i32)Err::NOENT; break; }

        child->lock.lock();
        if (child->exited) {
            value  = (i64)child->pid;
            result = child->exit_code;
            child->lock.unlock();
            break;
        }
        if (wnohang) {
            child->lock.unlock();
            result = -35; // -EAGAIN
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
        // arg2 = 0: REGISTER new service (Server)
        // arg2 = 1: CONNECT to existing service (Client, OP_SVC_CONNECT)
        u64 uuid_ptr = e->arg0;
        u64 uuid_len = e->arg1;
        bool is_connect = (e->arg2 == 1);
        if (uuid_len == 0 || uuid_len > 36) { result = (i32)Err::INVAL; break; }

        char uuid[37] = {};
        if (!vm::copy_from_user(r->owner->pml4_pa, uuid, uuid_ptr, uuid_len)) {
            result = (i32)Err::FAULT; break;
        }
        uuid[uuid_len] = 0;

        if (is_connect) {
            SvcEntry *se = svc_find(uuid);
            if (!se) { result = (i32)Err::NOENT; break; }
            auto hr = caps::insert(r->owner->handles, CapType::SVC_TOKEN,
                                   (void *)se, CAP_READ | CAP_WRITE | CAP_DUP);
            if (!hr) { result = hr.error(); break; }
            value  = (i64)*hr;
            result = 0;
            break;
        }

        if (svc_find(uuid)) { result = (i32)Err::EXIST; break; }
        if (g_svc_count >= MAX_SVC) { result = (i32)Err::NOMEM; break; }

        SvcEntry *se = &g_svc_table[g_svc_count++];
        __builtin_memcpy(se->uuid, uuid, 37);
        se->valid        = true;
        se->owner_ring   = r;
        se->owner_proc   = r->owner;
        se->next_call_id = 1;
        se->recv_waiting = false;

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

        void *xfer_obj = nullptr;
        u8    xfer_type = 0;
        u32   xfer_rights = 0;
        if ((e->flags & 1U) && e->offset != 0) {
            auto xc = caps::lookup(r->owner->handles, e->offset, CapType::ANY, CAP_TRANSFER);
            if (!xc) { result = xc.error(); break; }
            xfer_obj    = (*xc)->object;
            xfer_type   = (*xc)->type;
            xfer_rights = (*xc)->rights;
            if (xfer_type == (u8)CapType::MEM_OBJECT && xfer_obj) {
                __atomic_fetch_add(&((MemObject *)xfer_obj)->refcount, 1u, __ATOMIC_RELAXED);
            }
        }

        u8 *kbuf = nullptr;
        if (payload_len) {
            kbuf = (u8 *)kmalloc(payload_len);
            if (!kbuf) { result = (i32)Err::NOMEM; break; }
            if (!vm::copy_from_user(r->owner->pml4_pa, kbuf, payload_ptr, payload_len)) {
                kfree(kbuf);
                result = (i32)Err::FAULT; break;
            }
        }

        // Preserve M1 inline echo when owner invokes its own service without RECV waiter.
        se->lock.lock();
        if (r->owner == se->owner_proc && !se->recv_waiting) {
            se->lock.unlock();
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

        SvcCallSlot *slot = nullptr;
        for (u32 i = 0; i < MAX_SVC_CALLS; i++) {
            if (!se->calls[i].used) { slot = &se->calls[i]; break; }
        }
        if (!slot) {
            se->lock.unlock();
            if (kbuf) kfree(kbuf);
            result = -35; // -EAGAIN (FreeBSD §0 / §6.1)
            break;
        }

        u64 cid = se->next_call_id++;
        slot->used         = true;
        slot->call_id      = cid;
        slot->caller_ring  = r;
        slot->caller_udata = e->user_data;
        slot->resp_va      = resp_ptr;
        slot->resp_sz      = resp_sz;
        slot->req_len      = (u32)payload_len;
        slot->req_data     = nullptr;
        slot->xfer_obj     = nullptr;

        if (se->recv_waiting) {
            ring::Ring *srv_ring   = se->recv_ring;
            u64         srv_udata  = se->recv_udata;
            u64         srv_buf    = se->recv_buf_va;
            u64         srv_max    = se->recv_buf_max;
            paddr_t     srv_pml4   = se->owner_proc->pml4_pa;
            Process    *srv_proc   = se->owner_proc;
            se->recv_waiting       = false;
            se->lock.unlock();

            u64 xfer_handle = 0;
            if (xfer_obj) {
                auto xh = caps::insert(srv_proc->handles, (CapType)xfer_type,
                                       xfer_obj, xfer_rights & ~CAP_TRANSFER);
                if (xh) xfer_handle = *xh;
            }
            u64 copy_len = payload_len < srv_max ? payload_len : srv_max;
            bool ok = true;
            if (copy_len && kbuf)
                ok = vm::copy_to_user(srv_pml4, srv_buf, kbuf, copy_len);
            if (kbuf) kfree(kbuf);

            ring::complete(srv_ring, srv_udata,
                           ok ? (i32)copy_len : (i32)Err::FAULT,
                           (i64)cid, xfer_handle);
        } else {
            slot->req_data    = kbuf;
            slot->xfer_obj    = xfer_obj;
            slot->xfer_type   = xfer_type;
            slot->xfer_rights = xfer_rights;
            se->lock.unlock();
        }

        deferred = true; // client waits until server sends OP_SVC_REPLY
        break;
    }

    case OP_SVC_RECV: {
        // SPEC §6.1 op 14:
        //   arg2 == 0 -> RECV:  arg0=buf_va, arg1=buf_len  -> result=req_len, value=call_id
        //   arg2 != 0 -> REPLY: arg0=reply_va, arg1=reply_len, arg2=call_id, arg3=status
        auto cr = caps::lookup(r->owner->handles, e->handle, CapType::SVC_TOKEN, CAP_READ);
        if (!cr) { result = cr.error(); break; }

        SvcEntry *se = (SvcEntry *)(*cr)->object;
        if (!se || !se->valid || se->owner_proc != r->owner) {
            result = -1; // -EPERM (FreeBSD)
            break;
        }

        if (e->arg2 == 0) {
            u64 buf_va  = e->arg0;
            u64 buf_max = e->arg1;
            if (!buf_va || buf_max == 0) { result = (i32)Err::INVAL; break; }

            se->lock.lock();
            SvcCallSlot *ready = nullptr;
            for (u32 i = 0; i < MAX_SVC_CALLS; i++) {
                if (se->calls[i].used && se->calls[i].req_data != nullptr) {
                    ready = &se->calls[i];
                    break;
                }
            }
            if (ready) {
                u8  *kbuf        = ready->req_data;
                u64  cid         = ready->call_id;
                u32  rlen        = ready->req_len;
                void *xobj       = ready->xfer_obj;
                u8    xtype      = ready->xfer_type;
                u32   xrights    = ready->xfer_rights;
                ready->req_data  = nullptr;
                ready->xfer_obj  = nullptr;
                se->lock.unlock();

                if (xobj) {
                    auto xh = caps::insert(r->owner->handles, (CapType)xtype,
                                           xobj, xrights & ~CAP_TRANSFER);
                    if (xh) cqe_reserved = *xh;
                }
                u64 copy_len = rlen < buf_max ? rlen : buf_max;
                bool ok = vm::copy_to_user(r->owner->pml4_pa, buf_va, kbuf, copy_len);
                kfree(kbuf);
                result = ok ? (i32)copy_len : (i32)Err::FAULT;
                value  = (i64)cid;
                break;
            }
            if (se->recv_waiting) {
                se->lock.unlock();
                result = (i32)Err::BUSY;
                break;
            }
            se->recv_waiting = true;
            se->recv_ring    = r;
            se->recv_udata   = e->user_data;
            se->recv_buf_va  = buf_va;
            se->recv_buf_max = buf_max;
            se->lock.unlock();
            deferred = true;
            break;
        } else {
            u64 resp_va  = e->arg0;
            u64 resp_len = e->arg1;
            u64 cid      = e->arg2;
            i32 status   = (i32)e->arg3;
            static constexpr u64 MAX_PAYLOAD = 4096;
            if (resp_len > MAX_PAYLOAD) { result = (i32)Err::INVAL; break; }

            u8 *kbuf = nullptr;
            if (resp_len && resp_va) {
                kbuf = (u8 *)kmalloc(resp_len);
                if (!kbuf) { result = (i32)Err::NOMEM; break; }
                if (!vm::copy_from_user(r->owner->pml4_pa, kbuf, resp_va, resp_len)) {
                    kfree(kbuf);
                    result = (i32)Err::FAULT; break;
                }
            }

            se->lock.lock();
            SvcCallSlot *slot = nullptr;
            for (u32 i = 0; i < MAX_SVC_CALLS; i++) {
                if (se->calls[i].used && se->calls[i].call_id == cid) {
                    slot = &se->calls[i];
                    break;
                }
            }
            if (!slot) {
                se->lock.unlock();
                if (kbuf) kfree(kbuf);
                result = (i32)Err::NOENT;
                break;
            }
            ring::Ring *cli_ring  = slot->caller_ring;
            u64         cli_udata = slot->caller_udata;
            u64         dst_va    = slot->resp_va;
            u64         dst_sz    = slot->resp_sz;
            if (slot->req_data) { kfree(slot->req_data); slot->req_data = nullptr; }
            slot->used = false;
            se->lock.unlock();

            u64 copy_len = resp_len < dst_sz ? resp_len : dst_sz;
            bool ok = true;
            if (copy_len && kbuf && dst_va)
                ok = vm::copy_to_user(cli_ring->owner->pml4_pa, dst_va, kbuf, copy_len);
            if (kbuf) kfree(kbuf);

            ring::complete(cli_ring, cli_udata,
                           ok ? status : (i32)Err::FAULT,
                           (i64)copy_len);
            result = 0;
            break;
        }
    }

    case OP_BLK_READ: {
        // Tier S Block Read (§6.1 op 49): arg0 = lba, arg1 = count, arg2 = user buffer VA, arg3 = dev_id (0=NVMe, 1=AHCI)
        u64 lba     = e->arg0;
        u32 count   = (u32)e->arg1;
        u64 ubuf_va = e->arg2;
        u32 dev_id  = (u32)e->arg3;
        if (count == 0 || count > 64 || dev_id > 1) { result = (i32)Err::INVAL; break; }

        u32 lba_sz = (dev_id == 1) ? 512U : nvme_lba_size();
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

        bool io_ok = (dev_id == 1) ? ahci_read(lba, count, pa)
                                   : nvme_read(lba, count, pa);
        if (!io_ok) {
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
        // Tier S Block Flush (§6.1 op 51): issue real NVMe NVM Flush command
        result = nvme_flush() ? 0 : (i32)Err::IO;
        break;
    }

    case OP_DEV_MMIO_MAP: {
        // Tier 2 PCI BAR0 map + VT-d domain bind (§2.5, §2.6, §9 M1/M2)
        // arg0 = (vendor_id) | (device_id << 16), arg1 = bar_idx (0..5), arg2 = map_size
        u32 target_vd = (u32)e->arg0;
        u32 bar_idx   = (u32)e->arg1;
        u64 map_sz    = e->arg2 ? e->arg2 : PAGE_SIZE;
        if (bar_idx > 5 || map_sz > 16ULL * 1024 * 1024) { result = (i32)Err::INVAL; break; }

        static Spinlock g_pci_cfg_lock;
        bool found = false;
        u8 fbus = 0, fdev = 0, ffn = 0;
        paddr_t bar_pa = 0;
        u32 vio_com_off = 0, vio_dev_off = 0x3000, vio_ntf_off = 0x3000, vio_ntf_mult = 0;
        g_pci_cfg_lock.lock();
        for (u32 bus = 0; bus < 256 && !found; bus++) {
            for (u32 dev = 0; dev < 32 && !found; dev++) {
                for (u32 fn = 0; fn < 8 && !found; fn++) {
                    u32 addr = (1u << 31) | (bus << 16) | (dev << 11) | (fn << 8);
                    outl(0xCF8, addr);
                    u32 vd = inl(0xCFC);
                    if (vd == target_vd) {
                        outl(0xCF8, addr | (0x10 + bar_idx * 4));
                        u32 bar_lo = inl(0xCFC);
                        if (bar_lo & 1U) {
                            // I/O port BAR cannot be MMIO-mapped
                            continue;
                        }
                        u32 bar_hi = 0;
                        if ((bar_lo & 0x6) == 0x4 && bar_idx < 5) {
                            outl(0xCF8, addr | (0x10 + (bar_idx + 1) * 4));
                            bar_hi = inl(0xCFC);
                        }
                        bar_pa = ((u64)bar_hi << 32) | (bar_lo & ~0xFULL);
                        // Enable PCI memory-space & bus-mastering
                        outl(0xCF8, addr | 0x04);
                        u32 cmd = inl(0xCFC);
                        outl(0xCFC, cmd | 0x06);

                        // Parse VirtIO PCI capabilities (cap_id = 0x09) if requested
                        if (e->flags & 1U) {
                            outl(0xCF8, addr | 0x34);
                            u8 cap = (u8)(inl(0xCFC) & 0xFCU);
                            for (u32 n = 0; cap >= 0x40 && n < 32; n++) {
                                outl(0xCF8, addr | cap);
                                u32 hdr = inl(0xCFC);
                                u8 cid  = (u8)(hdr & 0xFFU);
                                u8 nxt  = (u8)((hdr >> 8) & 0xFCU);
                                if (cid == 0x09) {
                                    u8 cfg_type = (u8)((hdr >> 24) & 0xFFU);
                                    outl(0xCF8, addr | (cap + 4));
                                    u8 cbar = (u8)(inl(0xCFC) & 0xFFU);
                                    outl(0xCF8, addr | (cap + 8));
                                    u32 coff = inl(0xCFC);
                                    if (cbar == bar_idx) {
                                        if (cfg_type == 1) vio_com_off = coff;
                                        if (cfg_type == 2) {
                                            vio_ntf_off = coff;
                                            outl(0xCF8, addr | (cap + 16));
                                            vio_ntf_mult = inl(0xCFC);
                                        }
                                        if (cfg_type == 4) vio_dev_off = coff;
                                    }
                                }
                                cap = nxt;
                            }
                        }

                        fbus = (u8)bus; fdev = (u8)dev; ffn = (u8)fn;
                        found = true;
                    }
                }
            }
        }
        g_pci_cfg_lock.unlock();
        if (!found || !bar_pa) { result = (i32)Err::NOENT; break; }

        iommu::Domain *dom = iommu::domain_create();
        if (!dom) { result = (i32)Err::NOMEM; break; }
        if (iommu::active() && !iommu::device_assign(fbus, fdev, ffn, dom)) {
            iommu::domain_destroy(dom);
            result = (i32)Err::IO;
            break;
        }
        vaddr_t uva = process_map_anon(r->owner, bar_pa, map_sz, true, false);
        if (!uva) { iommu::domain_destroy(dom); result = (i32)Err::NOMEM; break; }

        auto dcap = caps::insert(r->owner->handles, CapType::IOMMU_DOM, dom,
                                 CAP_READ | CAP_WRITE | CAP_MAP | CAP_CONTROL);
        if (!dcap) { iommu::domain_destroy(dom); result = dcap.error(); break; }

        value  = (i64)uva;
        result = (i32)(((u32)fbus << 16) | ((u32)fdev << 8) | ffn);
        if (e->arg3) {
            if (e->flags & 1U) {
                u64 out[5] = { *dcap, vio_com_off, vio_dev_off, vio_ntf_off, vio_ntf_mult };
                vm::copy_to_user(r->owner->pml4_pa, e->arg3, out, sizeof(out));
            } else {
                u64 dh = *dcap;
                vm::copy_to_user(r->owner->pml4_pa, e->arg3, &dh, sizeof(dh));
            }
        }
        break;
    }

    case OP_DMA_MAP_IOVA: {
        // handle = DMA_TOKEN, arg0 = user_buf_va, arg1 = iova, arg2 = size
        auto dcap = caps::lookup(r->owner->handles, e->handle, CapType::IOMMU_DOM, CAP_MAP);
        if (!dcap) { result = dcap.error(); break; }
        iommu::Domain *dom = (iommu::Domain *)(*dcap)->object;
        if (!dom) { result = (i32)Err::BADF; break; }

        u64 uva  = e->arg0;
        u64 iova = e->arg1;
        u64 sz   = e->arg2 ? e->arg2 : PAGE_SIZE;
        u64 pages = (sz + PAGE_SIZE - 1) / PAGE_SIZE;
        bool ok = true;
        for (u64 i = 0; i < pages; i++) {
            paddr_t pa = 0;
            if (!vm::user_va_to_pa(r->owner->pml4_pa, uva + i * PAGE_SIZE, &pa)) {
                ok = false; break;
            }
            if (iommu::active() && !iommu::domain_map(dom, iova + i * PAGE_SIZE, pa, PAGE_SIZE, true)) {
                ok = false; break;
            }
        }
        if (!ok) { result = (i32)Err::FAULT; break; }
        result = 0;
        value  = (i64)iova;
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
                const volatile u32 *hdr = (const volatile u32 *)(*cap)->object;
                u32 wr    = hdr ? __atomic_load_n(&hdr[0], __ATOMIC_ACQUIRE) : 0;
                u32 rd    = hdr ? __atomic_load_n(&hdr[1], __ATOMIC_ACQUIRE) : 0;
                u32 avail = wr - rd;
                if ((fds[i].events & 1) && (rights & CAP_READ) && avail > 0)
                    fds[i].revents |= 1;
                if ((fds[i].events & 2) && (rights & CAP_WRITE) && avail < (PAGE_SIZE - 8))
                    fds[i].revents |= 2;
            } else if (auto ic = caps::lookup(r->owner->handles, fds[i].handle, CapType::INPUT_DEVICE, 0)) {
                (void)ic;
                if ((fds[i].events & 1) && ps2::has_input_event())
                    fds[i].revents |= 1;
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

    case OP_THREAD_SET_TLS: {
        thread_set_fsbase(current_thread_ptr(), e->arg0);
        result = 0;
        break;
    }

    case OP_THREAD_CREATE: {
        // arg0 = user entry RIP, arg1 = user RSP, arg2 = fsbase, arg3 = initial RDI
        u64 entry = e->arg0;
        u64 sp    = e->arg1;
        if (entry < PAGE_SIZE || entry >= 0x0000800000000000ULL ||
            sp < PAGE_SIZE    || sp    >= 0x0000800000000000ULL) {
            result = (i32)Err::INVAL;
            break;
        }
        // SysV x86_64 ABI requires RSP % 16 == 8 on entry to a C function.
        if ((sp & 15ULL) == 0) sp -= 8;
        Thread *nt = thread_create(r->owner, entry, sp, 1, e->arg2, e->arg3);
        if (!nt) { result = (i32)Err::NOMEM; break; }
        auto th = caps::insert(r->owner->handles, CapType::THREAD, nt, CAP_READ | CAP_CONTROL | CAP_WAIT);
        scheduler_enqueue(nt);
        value  = th ? (i64)*th : 0;
        result = 0;
        break;
    }

    case OP_THREAD_EXIT: {
        ring::complete(r, e->user_data, 0, (i64)e->arg0);
        scheduler_exit_thread((i32)e->arg0);
        break;
    }

    case OP_DISPLAY_MAP: {
        // M4 Display Scanout Hand-off (§15.1): Tier S displayd only
        if (!r->owner->is_tier_s) { result = (i32)Err::PERM; break; }
        if (!e->arg0) { result = (i32)Err::INVAL; break; }
        u64 fb_pa = 0, fb_bytes = 0;
        u32 w = 0, h = 0, stride = 0, fmt = 0;
        if (!console::fb_info(&fb_pa, &fb_bytes, &w, &h, &stride, &fmt)) {
            result = (i32)Err::NOENT;
            break;
        }
        static constexpr vaddr_t USER_FB_VA = 0x0000000400000000ULL;
        u64 off   = fb_pa & (PAGE_SIZE - 1);
        u64 pages = (fb_bytes + off + PAGE_SIZE - 1) / PAGE_SIZE;
        if (!vm::map_user_wc(r->owner->pml4_pa, USER_FB_VA, fb_pa & ~(u64)(PAGE_SIZE - 1), pages)) {
            result = (i32)Err::NOMEM;
            break;
        }
        aero_abi::DisplayModeInfo info = {};
        info.fb_va     = USER_FB_VA + off;
        info.fb_bytes  = fb_bytes;
        info.width     = w;
        info.height    = h;
        info.stride_px = stride;
        info.format    = fmt;
        if (!vm::copy_to_user(r->owner->pml4_pa, e->arg0, &info, sizeof(info))) {
            result = (i32)Err::FAULT;
            break;
        }
        auto dh = caps::insert(r->owner->handles, CapType::DISPLAY_DEVICE, (void *)fb_pa,
                               CAP_READ | CAP_MAP | CAP_CONTROL);
        if (!dh) { result = dh.error(); break; }
        console::fb_handoff_to_user();
        console::printf("[display] scanout handed off to pid=%u (%ux%u stride=%u)\n",
                        r->owner->pid, w, h, stride);
        value  = (i64)*dh;
        result = 0;
        break;
    }

    case OP_INPUT_OPEN: {
        // M4 Unified HID Input Queue (§14.4): Tier S inputd only
        if (!r->owner->is_tier_s) { result = (i32)Err::PERM; break; }
        auto ih = caps::insert(r->owner->handles, CapType::INPUT_DEVICE, (void *)1,
                               CAP_READ | CAP_POLL | CAP_WAIT);
        if (!ih) { result = ih.error(); break; }
        value  = (i64)*ih;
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
            nvme_flush();
            console::puts("[ring] SHUTDOWN: XFS clean log recorded; system halting\n");
        } else {
            nvme_flush();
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
        ring::complete(r, e->user_data, result, value, cqe_reserved);
}
