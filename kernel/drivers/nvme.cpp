// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — NVMe Tier 1 driver (§2.4, §4.1)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include <aero/pmm.h>
#include "nvme.h"
#include "../core/apic.h"
#include "vm.h"
#include "kmalloc.h"

// ── NVMe register offsets ─────────────────────────────────────────────────
static constexpr u32 NVME_CAP    = 0x00;   // Controller Capabilities (8 bytes)
static constexpr u32 NVME_VS     = 0x08;   // Version
static constexpr u32 NVME_CC     = 0x14;   // Controller Configuration
static constexpr u32 NVME_CSTS   = 0x1C;   // Controller Status
static constexpr u32 NVME_AQA    = 0x24;   // Admin Queue Attributes
static constexpr u32 NVME_ASQ    = 0x28;   // Admin Submission Queue (8 bytes)
static constexpr u32 NVME_ACQ    = 0x30;   // Admin Completion Queue (8 bytes)

static constexpr u32 NVME_CC_EN        = (1 << 0);
static constexpr u32 NVME_CC_CSS_NVM   = (0 << 4);
static constexpr u32 NVME_CC_MPS_4K    = (0 << 7);   // host page size = 4K (2^(12+0))
static constexpr u32 NVME_CC_AMS_RR    = (0 << 11);  // round-robin arbitration
static constexpr u32 NVME_CC_SQE_64    = (6 << 16);  // SQ entry size = 2^6 = 64
static constexpr u32 NVME_CC_CQE_16    = (4 << 20);  // CQ entry size = 2^4 = 16
static constexpr u32 NVME_CSTS_RDY     = (1 << 0);
static constexpr u32 NVME_CSTS_CFS     = (1 << 1);

// ── Submission/Completion Queue entries ───────────────────────────────────
struct NvmeSqe {
    u32 cdw0;         // command DWORD 0: [7:0]=opcode, [9:8]=FUSE, [15:14]=PSDT, [31:16]=CID
    u32 nsid;
    u64 rsvd;
    u64 mptr;
    u64 prp1;
    u64 prp2;
    u32 cdw10, cdw11, cdw12, cdw13, cdw14, cdw15;
} PACKED;

struct NvmeCqe {
    u32 dw0;   // command-specific result
    u32 dw1;
    u16 sq_head;
    u16 sq_id;
    u16 cid;
    u16 status;  // [0]=phase, [15:1]=SC+SCT
} PACKED;

static_assert(sizeof(NvmeSqe) == 64);
static_assert(sizeof(NvmeCqe) == 16);

// NVMe opcodes
static constexpr u8 NVME_ADM_IDENTIFY     = 0x06;
static constexpr u8 NVME_ADM_CREATE_IOSQ  = 0x01;
static constexpr u8 NVME_ADM_CREATE_IOCQ  = 0x05;
static constexpr u8 NVME_ADM_SET_FEATURES = 0x09;
static constexpr u8 NVME_IO_READ          = 0x02;
static constexpr u8 NVME_IO_WRITE         = 0x01;
static constexpr u8 NVME_IO_FLUSH         = 0x00;
static constexpr u8 NVME_IO_DSM           = 0x09; // Dataset Management (TRIM §5.2, §9 M2)

// ── NVMe controller instance ──────────────────────────────────────────────
struct NvmeCtrl {
    volatile u8 *bar0;          // MMIO base (mapped UC-)
    u64          doorbell_stride;  // in bytes (2^(2+DSTRD))

    // Admin queue
    NvmeSqe *asq;
    NvmeCqe *acq;
    paddr_t  asq_pa, acq_pa;
    u32      asq_tail;
    u32      acq_head;
    u8       acq_phase;
    u16      next_cid;
    Spinlock admin_lock;

    // I/O queue (single queue pair for M1)
    NvmeSqe *iosq;
    NvmeCqe *iocq;
    paddr_t  iosq_pa, iocq_pa;
    u32      iosq_tail;
    u32      iocq_head;
    u8       iocq_phase;
    Spinlock io_lock;

    u32 nsid;          // first namespace ID
    u64 ns_size_lba;   // namespace size in LBAs
    u32 lba_size;      // bytes per LBA (512 or 4096)

    bool ready;
};

static NvmeCtrl g_ctrl;

// ── MMIO helpers (via MmioReg pattern, §2.4) ──────────────────────────────
static u32 mmio_read32(const volatile u8 *base, u32 off) {
    return *(const volatile u32 *)(base + off);
}
static u64 mmio_read64(const volatile u8 *base, u32 off) {
    return *(const volatile u64 *)(base + off);
}
static void mmio_write32(volatile u8 *base, u32 off, u32 v) {
    *(volatile u32 *)(base + off) = v;
}
static void mmio_write64(volatile u8 *base, u32 off, u64 v) {
    *(volatile u64 *)(base + off) = v;
}

static void ring_sq_doorbell(NvmeCtrl *c, u16 qid, u32 tail) {
    u32 off = 0x1000 + qid * 2 * (u32)c->doorbell_stride;
    mmio_write32(c->bar0, off, tail);
}
static void ring_cq_doorbell(NvmeCtrl *c, u16 qid, u32 head) {
    u32 off = 0x1000 + (qid * 2 + 1) * (u32)c->doorbell_stride;
    mmio_write32(c->bar0, off, head);
}

// ── Poll for admin completion ─────────────────────────────────────────────
static bool wait_admin_cqe(NvmeCtrl *c, u16 cid, u32 *result, u32 timeout_ms = 5000) {
    u64 deadline = rdtsc() + (u64)timeout_ms * (apic_tsc_hz() / 1000);
    while (rdtsc() < deadline) {
        volatile NvmeCqe *cqe = &c->acq[c->acq_head];
        u16 status = cqe->status;
        if ((status & 1) == c->acq_phase && cqe->cid == cid) {
            __asm__ volatile("" ::: "memory");   // order CQE read before data-page reads
            if (result) *result = cqe->dw0;
            c->acq_head = (c->acq_head + 1) % 32;
            if (c->acq_head == 0) c->acq_phase ^= 1;
            ring_cq_doorbell(c, 0, c->acq_head);
            return ((status >> 1) & 0xFF) == 0;  // SC=0 means success
        }
        pause();
    }
    return false;
}

// ── Submit admin command ──────────────────────────────────────────────────
static u16 admin_submit(NvmeCtrl *c, const NvmeSqe *sqe) {
    u16 cid = c->next_cid++;
    NvmeSqe *slot = &c->asq[c->asq_tail];
    __builtin_memcpy(slot, sqe, sizeof(NvmeSqe));
    // Patch CID
    slot->cdw0 = (slot->cdw0 & 0xFFFF) | ((u32)cid << 16);
    c->asq_tail = (c->asq_tail + 1) % 32;
    mfence();
    ring_sq_doorbell(c, 0, c->asq_tail);
    return cid;
}

// ── Controller initialization ─────────────────────────────────────────────
bool nvme_init(paddr_t bar0_pa, u64 bar0_size) {
    NvmeCtrl *c = &g_ctrl;
    c->bar0 = (volatile u8 *)vm::map_mmio(bar0_pa, bar0_size, false);

    // Read capabilities
    u64 cap = mmio_read64(c->bar0, NVME_CAP);
    u32 to   = (cap >> 24) & 0xFF;   // timeout (units of 500 ms)
    u32 dstrd = (cap >> 32) & 0xF;   // doorbell stride
    c->doorbell_stride = 1u << (2 + dstrd);

    // Disable controller
    u32 cc = mmio_read32(c->bar0, NVME_CC);
    if (cc & NVME_CC_EN) {
        mmio_write32(c->bar0, NVME_CC, cc & ~NVME_CC_EN);
        u64 deadline = rdtsc() + (u64)to * 500 * (apic_tsc_hz() / 1000);
        while (mmio_read32(c->bar0, NVME_CSTS) & NVME_CSTS_RDY) {
            if (rdtsc() > deadline) { console::puts("[nvme] disable timeout\n"); return false; }
            pause();
        }
    }

    // Allocate admin queues (32 entries each)
    c->asq_pa = pmm::alloc_page();
    c->acq_pa = pmm::alloc_page();
    if (!c->asq_pa || !c->acq_pa) return false;
    c->asq = (NvmeSqe *)phys_to_virt(c->asq_pa);
    c->acq = (NvmeCqe *)phys_to_virt(c->acq_pa);
    __builtin_memset(c->asq, 0, PAGE_SIZE);
    __builtin_memset(c->acq, 0, PAGE_SIZE);
    c->asq_tail = 0; c->acq_head = 0; c->acq_phase = 1;
    c->next_cid = 1;

    // Program admin queue base and size
    mmio_write32(c->bar0, NVME_AQA, (31 << 16) | 31);  // 32 entries each
    mmio_write64(c->bar0, NVME_ASQ, c->asq_pa);
    mmio_write64(c->bar0, NVME_ACQ, c->acq_pa);

    // Enable controller
    u32 new_cc = NVME_CC_EN | NVME_CC_CSS_NVM | NVME_CC_MPS_4K |
                 NVME_CC_AMS_RR | NVME_CC_SQE_64 | NVME_CC_CQE_16;
    mmio_write32(c->bar0, NVME_CC, new_cc);

    u64 deadline = rdtsc() + (u64)to * 500 * (apic_tsc_hz() / 1000);
    while (!(mmio_read32(c->bar0, NVME_CSTS) & NVME_CSTS_RDY)) {
        if (rdtsc() > deadline) { console::puts("[nvme] enable timeout\n"); return false; }
        if (mmio_read32(c->bar0, NVME_CSTS) & NVME_CSTS_CFS) {
            console::puts("[nvme] fatal controller status\n"); return false;
        }
        pause();
    }

    // Identify controller
    paddr_t id_pa = pmm::alloc_page();
    if (!id_pa) return false;
    __builtin_memset((void *)phys_to_virt(id_pa), 0, PAGE_SIZE);

    NvmeSqe ident = {};
    ident.cdw0 = NVME_ADM_IDENTIFY;
    ident.prp1 = id_pa;
    ident.cdw10 = 1;  // CNS=1: identify controller
    u16 cid = admin_submit(c, &ident);
    if (!wait_admin_cqe(c, cid, nullptr)) {
        console::puts("[nvme] identify controller failed\n");
        pmm::free_page(id_pa);
        return false;
    }
    // Read model name at offset 24 (40 bytes)
    char model[41] = {};
    __builtin_memcpy(model, (u8 *)phys_to_virt(id_pa) + 24, 40);
    console::printf("[nvme] model: %.40s\n", model);
    pmm::free_page(id_pa);

    // Identify namespace 1
    paddr_t ns_pa = pmm::alloc_page();
    if (!ns_pa) return false;
    __builtin_memset((void *)phys_to_virt(ns_pa), 0, PAGE_SIZE);
    NvmeSqe ns_ident = {};
    ns_ident.cdw0 = NVME_ADM_IDENTIFY;
    ns_ident.nsid = 1;
    ns_ident.prp1 = ns_pa;
    ns_ident.cdw10 = 0;  // CNS=0: identify namespace
    cid = admin_submit(c, &ns_ident);
    if (!wait_admin_cqe(c, cid, nullptr)) {
        console::puts("[nvme] identify ns failed\n");
        pmm::free_page(ns_pa);
        return false;
    }
    u8 *ns_data = (u8 *)phys_to_virt(ns_pa);
    c->ns_size_lba = *(u64 *)ns_data;  // NSZE at offset 0
    u8 flbas = ns_data[26];            // FLBAS: current LBA format
    u8 lbaf_ds = ns_data[128 + (flbas & 0xF) * 4 + 2];  // LBADS (bits 23:16)
    c->lba_size = 1u << lbaf_ds;
    c->nsid = 1;
    pmm::free_page(ns_pa);

    console::printf("[nvme] ns1: %lu LBAs, %u bytes/LBA, %lu MiB\n",
                    c->ns_size_lba, c->lba_size,
                    c->ns_size_lba * c->lba_size / (1024 * 1024));

    // Create I/O completion queue (qid=1, 256 entries)
    c->iocq_pa = pmm::alloc_page();
    c->iosq_pa = pmm::alloc_page();
    c->iocq = (NvmeCqe *)phys_to_virt(c->iocq_pa);
    c->iosq = (NvmeSqe *)phys_to_virt(c->iosq_pa);
    __builtin_memset(c->iocq, 0, PAGE_SIZE);
    __builtin_memset(c->iosq, 0, PAGE_SIZE);
    c->iosq_tail = 0; c->iocq_head = 0; c->iocq_phase = 1;

    // Create I/O CQ
    NvmeSqe cq_cmd = {};
    cq_cmd.cdw0 = NVME_ADM_CREATE_IOCQ;
    cq_cmd.prp1 = c->iocq_pa;
    cq_cmd.cdw10 = (255 << 16) | 1;  // 256 entries, QID=1
    cq_cmd.cdw11 = 1;                 // physically contiguous, no interrupts
    cid = admin_submit(c, &cq_cmd);
    if (!wait_admin_cqe(c, cid, nullptr)) {
        console::puts("[nvme] create iocq failed\n"); return false;
    }

    // Create I/O SQ
    NvmeSqe sq_cmd = {};
    sq_cmd.cdw0 = NVME_ADM_CREATE_IOSQ;
    sq_cmd.prp1 = c->iosq_pa;
    sq_cmd.cdw10 = (255 << 16) | 1;  // 256 entries, QID=1
    sq_cmd.cdw11 = (1 << 16) | 1;    // associated CQID=1, physically contiguous
    cid = admin_submit(c, &sq_cmd);
    if (!wait_admin_cqe(c, cid, nullptr)) {
        console::puts("[nvme] create iosq failed\n"); return false;
    }

    c->ready = true;
    console::puts("[nvme] ready\n");
    return true;
}

// ── Block I/O (§5.1 block router interface) ───────────────────────────────
// lba: starting LBA, count: number of sectors (lba_size bytes each)
// buf_pa: physical address of data buffer
bool nvme_read(u64 lba, u32 count, paddr_t buf_pa) {
    NvmeCtrl *c = &g_ctrl;
    if (!c->ready) return false;

    c->io_lock.lock();

    NvmeSqe *sqe = &c->iosq[c->iosq_tail];
    __builtin_memset(sqe, 0, sizeof(*sqe));
    u16 cid = c->next_cid++;
    sqe->cdw0 = ((u32)cid << 16) | NVME_IO_READ;
    sqe->nsid = c->nsid;
    sqe->prp1 = buf_pa;
    sqe->prp2 = 0;  // single PRP (assumes count * lba_size <= 4096)
    sqe->cdw10 = (u32)(lba & 0xFFFFFFFF);
    sqe->cdw11 = (u32)(lba >> 32);
    sqe->cdw12 = count - 1;  // NLB is 0-based

    c->iosq_tail = (c->iosq_tail + 1) % 256;
    mfence();
    ring_sq_doorbell(c, 1, c->iosq_tail);

    // Poll for completion
    u64 deadline = rdtsc() + apic_tsc_hz() * 5;  // 5s timeout
    bool ok = false;
    while (rdtsc() < deadline) {
        volatile NvmeCqe *cqe = &c->iocq[c->iocq_head];
        if ((cqe->status & 1) == c->iocq_phase && cqe->cid == cid) {
            ok = ((cqe->status >> 1) & 0xFF) == 0;
            c->iocq_head = (c->iocq_head + 1) % 256;
            if (c->iocq_head == 0) c->iocq_phase ^= 1;
            ring_cq_doorbell(c, 1, c->iocq_head);
            break;
        }
        pause();
    }

    c->io_lock.unlock();
    return ok;
}

bool nvme_write(u64 lba, u32 count, paddr_t buf_pa) {
    NvmeCtrl *c = &g_ctrl;
    if (!c->ready) return false;

    c->io_lock.lock();

    NvmeSqe *sqe = &c->iosq[c->iosq_tail];
    __builtin_memset(sqe, 0, sizeof(*sqe));
    u16 cid = c->next_cid++;
    sqe->cdw0 = ((u32)cid << 16) | NVME_IO_WRITE;
    sqe->nsid = c->nsid;
    sqe->prp1 = buf_pa;
    sqe->cdw10 = (u32)(lba & 0xFFFFFFFF);
    sqe->cdw11 = (u32)(lba >> 32);
    sqe->cdw12 = count - 1;

    c->iosq_tail = (c->iosq_tail + 1) % 256;
    mfence();
    ring_sq_doorbell(c, 1, c->iosq_tail);

    u64 deadline = rdtsc() + apic_tsc_hz() * 5;
    bool ok = false;
    while (rdtsc() < deadline) {
        volatile NvmeCqe *cqe = &c->iocq[c->iocq_head];
        if ((cqe->status & 1) == c->iocq_phase && cqe->cid == cid) {
            ok = ((cqe->status >> 1) & 0xFF) == 0;
            c->iocq_head = (c->iocq_head + 1) % 256;
            if (c->iocq_head == 0) c->iocq_phase ^= 1;
            ring_cq_doorbell(c, 1, c->iocq_head);
            break;
        }
        pause();
    }

    c->io_lock.unlock();
    return ok;
}

// ── SGL Descriptor (§5.2, §9 M2) ──────────────────────────────────────────
struct NvmeSglDesc {
    u64 addr;
    u32 len;
    u8  rsvd[3];
    u8  type; // 0x00: Data Block Descriptor
} PACKED;

bool nvme_read_sgl(u64 lba, u32 count, paddr_t buf_pa) {
    NvmeCtrl *c = &g_ctrl;
    if (!c->ready) return false;

    paddr_t sgl_pa = pmm::alloc_page();
    if (!sgl_pa) return false;
    NvmeSglDesc *sgl = (NvmeSglDesc *)phys_to_virt(sgl_pa);
    sgl->addr = buf_pa;
    sgl->len  = count * (c->lba_size ? c->lba_size : 512);
    sgl->rsvd[0] = sgl->rsvd[1] = sgl->rsvd[2] = 0;
    sgl->type = 0x00;

    c->io_lock.lock();
    NvmeSqe *sqe = &c->iosq[c->iosq_tail];
    __builtin_memset(sqe, 0, sizeof(*sqe));
    u16 cid = c->next_cid++;
    sqe->cdw0 = ((u32)cid << 16) | (1 << 14) | NVME_IO_READ;
    sqe->nsid = c->nsid;
    sqe->prp1 = sgl_pa;
    sqe->cdw10 = (u32)(lba & 0xFFFFFFFF);
    sqe->cdw11 = (u32)(lba >> 32);
    sqe->cdw12 = count - 1;

    c->iosq_tail = (c->iosq_tail + 1) % 256;
    mfence();
    ring_sq_doorbell(c, 1, c->iosq_tail);

    u64 deadline = rdtsc() + apic_tsc_hz() * 5;
    bool ok = false;
    while (rdtsc() < deadline) {
        volatile NvmeCqe *cqe = &c->iocq[c->iocq_head];
        if ((cqe->status & 1) == c->iocq_phase && cqe->cid == cid) {
            ok = ((cqe->status >> 1) & 0xFF) == 0;
            c->iocq_head = (c->iocq_head + 1) % 256;
            if (c->iocq_head == 0) c->iocq_phase ^= 1;
            ring_cq_doorbell(c, 1, c->iocq_head);
            break;
        }
        pause();
    }
    c->io_lock.unlock();
    pmm::free_page(sgl_pa);
    return ok;
}

// ── Dataset Management (TRIM §5.2, §9 M2) ─────────────────────────────────
struct NvmeDsmRange {
    u32 context_attrs;
    u32 length;
    u64 starting_lba;
} PACKED;

bool nvme_trim(u64 lba, u32 count) {
    NvmeCtrl *c = &g_ctrl;
    if (!c->ready || count == 0) return false;

    paddr_t dsm_pa = pmm::alloc_page();
    if (!dsm_pa) return false;
    NvmeDsmRange *range = (NvmeDsmRange *)phys_to_virt(dsm_pa);
    __builtin_memset(range, 0, PAGE_SIZE);
    range->context_attrs = 0;
    range->length = count;
    range->starting_lba = lba;

    c->io_lock.lock();
    NvmeSqe *sqe = &c->iosq[c->iosq_tail];
    __builtin_memset(sqe, 0, sizeof(*sqe));
    u16 cid = c->next_cid++;
    sqe->cdw0 = ((u32)cid << 16) | NVME_IO_DSM;
    sqe->nsid = c->nsid;
    sqe->prp1 = dsm_pa;
    sqe->cdw10 = 0; // 1 range (0-based)
    sqe->cdw11 = (1 << 2); // Deallocate attribute

    c->iosq_tail = (c->iosq_tail + 1) % 256;
    mfence();
    ring_sq_doorbell(c, 1, c->iosq_tail);

    u64 deadline = rdtsc() + apic_tsc_hz() * 5;
    bool ok = false;
    while (rdtsc() < deadline) {
        volatile NvmeCqe *cqe = &c->iocq[c->iocq_head];
        if ((cqe->status & 1) == c->iocq_phase && cqe->cid == cid) {
            ok = ((cqe->status >> 1) & 0xFF) == 0;
            c->iocq_head = (c->iocq_head + 1) % 256;
            if (c->iocq_head == 0) c->iocq_phase ^= 1;
            ring_cq_doorbell(c, 1, c->iocq_head);
            break;
        }
        pause();
    }
    c->io_lock.unlock();
    pmm::free_page(dsm_pa);
    return ok;
}

u64 nvme_lba_count() { return g_ctrl.ns_size_lba; }
u32 nvme_lba_size()  { return g_ctrl.lba_size; }
