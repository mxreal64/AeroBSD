// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Intel VT-d IOMMU init (§2.6)
//
// M1 scope:
//   • Parse ACPI DMAR table, find all DRHD units
//   • Allocate one global root table + context tables (identity domain for
//     Tier 1 devices — not used for DMA translation in M1, but the hardware
//     structures must exist so interrupt remapping can be enabled)
//   • Enable queued invalidation (IQA register)
//   • Enable interrupt remapping (IRTA, EIME when x2APIC)
//   • Enable DMA translation (GCMD.TE)
//   • Provide domain_create/map/unmap/flush stubs (full Tier 2 DMA is M2)
//
// References: Intel VT-d Specification rev 4.1
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/pmm.h>
#include <aero/console.h>
#include "iommu.h"
#include "vm.h"
#include "kmalloc.h"
#include "acpi.h"

namespace iommu {

// ── VT-d MMIO register offsets ───────────────────────────────────────────
static constexpr u32 VTD_VER       = 0x000;
static constexpr u32 VTD_CAP       = 0x008;
static constexpr u32 VTD_ECAP      = 0x010;
static constexpr u32 VTD_GCMD      = 0x018;
static constexpr u32 VTD_GSTS      = 0x01C;
static constexpr u32 VTD_RTADDR    = 0x020;
static constexpr u32 VTD_CCMD      = 0x028;
static constexpr u32 VTD_FSTS      = 0x034;
static constexpr u32 VTD_FECTL     = 0x038;
static constexpr u32 VTD_IQH       = 0x080;
static constexpr u32 VTD_IQT       = 0x088;
static constexpr u32 VTD_IQA       = 0x090;
static constexpr u32 VTD_ICS       = 0x09C;
static constexpr u32 VTD_IECTL     = 0x0A0;
static constexpr u32 VTD_IEDATA    = 0x0A4;
static constexpr u32 VTD_IEADDR    = 0x0A8;
static constexpr u32 VTD_IEUADDR   = 0x0AC;
static constexpr u32 VTD_IRTA      = 0x0B8;

// GCMD/GSTS bits
static constexpr u32 GCMD_TE       = (1u << 31);  // Translation Enable
static constexpr u32 GCMD_SRTP     = (1u << 30);  // Set Root Table Pointer
static constexpr u32 GCMD_SFL      = (1u << 29);  // Set Fault Log
static constexpr u32 GCMD_EAFL     = (1u << 28);  // Enable Advanced Fault Logging
static constexpr u32 GCMD_WBF      = (1u << 27);  // Write Buffer Flush
static constexpr u32 GCMD_QIE      = (1u << 26);  // Queued Invalidation Enable
static constexpr u32 GCMD_IRE      = (1u << 25);  // Interrupt Remapping Enable
static constexpr u32 GCMD_SIRTP    = (1u << 24);  // Set IR Table Pointer
static constexpr u32 GCMD_CFI      = (1u << 23);  // Compatibility Format Interrupt

static constexpr u32 GSTS_IRES     = (1u << 25);
static constexpr u32 GSTS_QIES     = (1u << 26);
static constexpr u32 GSTS_TES      = (1u << 31);
static constexpr u32 GSTS_WBFS    = (1u << 27);
static constexpr u32 GSTS_RTPS    = (1u << 30);
static constexpr u32 GSTS_IRTPS   = (1u << 24);

// CAP bits
static constexpr u64 CAP_RWBF        = (1ULL << 4);   // Required Write-Buffer Flushing
static constexpr unsigned CAP_SAGAW_SHIFT = 8;        // supported adjusted guest address widths, 5 bits

// ECAP bits
static constexpr u64 ECAP_QI       = (1ULL << 1);   // Queued Invalidation support
static constexpr u64 ECAP_IR       = (1ULL << 3);   // Interrupt Remapping support
static constexpr u64 ECAP_EIM      = (1ULL << 4);   // Extended Interrupt Mode (x2APIC)
static constexpr u64 ECAP_PT       = (1ULL << 6);   // Pass Through

// IRTA bits
static constexpr u64 IRTA_EIME     = (1ULL << 11);  // Extended Interrupt Mode Enable

// Spec 2.6 item 6 wants compatibility-format (non-remappable) interrupts blocked once
// interrupt remapping is on. GCMD.CFI = 1 means "process them as pass-through" (the reset
// value) and 0 means "block". The kernel still programs the I/O APIC in compatibility
// format (PS/2 and every other legacy IRQ), so blocking now would silence those; flip
// this to true when the I/O APIC redirection entries are converted to remappable format.
static constexpr bool kBlockCompatFormat = false;

// ── ACPI DMAR table structures ────────────────────────────────────────────
struct AcpiTableHdr {
    u8  signature[4];
    u32 length;
    u8  revision;
    u8  checksum;
    u8  oem_id[6];
    u8  oem_table_id[8];
    u32 oem_revision;
    u32 creator_id;
    u32 creator_revision;
} __attribute__((packed));

struct DmarHdr {
    AcpiTableHdr acpi;
    u8  host_addr_width;   // host address width - 1
    u8  flags;
    u8  reserved[10];
} __attribute__((packed));

struct DmarRemapHdr {
    u16 type;
    u16 length;
} __attribute__((packed));

static constexpr u16 DMAR_TYPE_DRHD = 0;  // DMA Remapping Hardware Unit Definition
static constexpr u16 DMAR_TYPE_RMRR = 1;  // Reserved Memory Region Reporting
static constexpr u16 DMAR_TYPE_ATSR = 2;  // Root Port ATS Capability Reporting
static constexpr u16 DMAR_TYPE_RHSA = 3;  // Remapping Hardware Status Affinity

struct DmarDrhd {
    DmarRemapHdr hdr;
    u8  flags;      // bit 0 = INCLUDE_PCI_ALL
    u8  reserved;
    u16 segment;
    u64 register_base;  // MMIO base of this DRHD
} __attribute__((packed));

// ── Root/context table (VT-d §9.1, §9.3) ────────────────────────────────
// Root table: 256 entries × 16 bytes = 4 KiB
// Each root entry points to a context table (256 entries × 16 bytes = 4 KiB)
// Context entry: points to a second-level page table (the DMA domain)

struct RootEntry {
    u64 lo;  // bit0 = Present, bits 12..63 = Context Table Pointer >> 12
    u64 hi;
} __attribute__((packed));

struct ContextEntry {
    u64 lo;  // bit0 = Present, bit1 = FPD, bits 2..3 = T, bits 12..63 = SLPTPTR >> 12
    u64 hi;  // bits 0..2 = AW, bits 8..23 = DID
} __attribute__((packed));

static constexpr u64 CTX_PRESENT    = 1ULL;
static constexpr u64 CTX_T_TRANS    = (0ULL << 2);  // DMA translation (second-level)
static constexpr u64 CTX_T_PASSTHRU = (2ULL << 2);  // pass-through (for Tier 1 in M1)
static constexpr u64 CTX_AW_39      = 1ULL;          // 39-bit AGAW (3-level)
static constexpr u64 CTX_AW_48      = 2ULL;          // 48-bit AGAW (4-level)

// ── Invalidation Queue descriptor (§11.4.2.1) ────────────────────────────
struct IqDesc {
    u64 lo;
    u64 hi;
} __attribute__((packed));
static constexpr u64 IQ_CC_INV      = (1ULL);       // Context-Cache Invalidation
static constexpr u64 IQ_IOTLB_INV   = (2ULL);       // IOTLB Invalidation
static constexpr u64 IQ_IEC_INV     = (4ULL);       // Interrupt Entry Cache Invalidation
static constexpr u64 IQ_WAIT        = (5ULL);       // Invalidation Wait

// ── Interrupt Remapping Table Entry (§9.10) ──────────────────────────────
struct IrtEntry {
    u64 lo;
    u64 hi;
} __attribute__((packed));

// ── Per-DRHD unit state ──────────────────────────────────────────────────
struct DrhdUnit {
    u64       reg_base_pa;
    vaddr_t   reg_va;        // MMIO mapped VA
    u64       cap;
    u64       ecap;
    u32       gcmd;          // cached persistent GCMD enable bits (see gcmd_* below)
    paddr_t   root_table_pa;
    paddr_t   default_ctx_pa;// Shared pass-through context table (cloned per-bus on Tier 2 assign)
    u64       aw;            // Context AW field (CTX_AW_39 or CTX_AW_48)
    u32       sl_levels;     // 3 or 4 levels
    paddr_t   iq_pa;         // Invalidation Queue (one page = 256 descriptors)
    u32       iq_tail;
    paddr_t   ir_table_pa;   // Interrupt Remapping Table (one page = 256 entries)
    bool      enabled;
};

static constexpr u32 MAX_DRHD = 8;
static DrhdUnit g_units[MAX_DRHD];
static u32      g_num_units = 0;
static bool     g_active    = false;

// ── MMIO helpers ─────────────────────────────────────────────────────────
static inline u32 mmio_r32(vaddr_t base, u32 off) {
    return *((volatile u32 *)(base + off));
}
static inline u64 mmio_r64(vaddr_t base, u32 off) {
    return *((volatile u64 *)(base + off));
}
static inline void mmio_w32(vaddr_t base, u32 off, u32 val) {
    *((volatile u32 *)(base + off)) = val;
}
static inline void mmio_w64(vaddr_t base, u32 off, u64 val) {
    *((volatile u64 *)(base + off)) = val;
}

// Wait for a GCMD to complete (GSTS bit to be set/cleared)
static bool wait_gsts(vaddr_t base, u32 bit, bool want_set, int tries = 10000) {
    for (int i = 0; i < tries; i++) {
        u32 s = mmio_r32(base, VTD_GSTS);
        if (want_set ? (s & bit) : !(s & bit)) return true;
        for (int j = 0; j < 100; j++) __asm__ volatile("pause");
    }
    return false;
}

// ── GCMD handling ────────────────────────────────────────────────────────
// GCMD is not a bag of independent commands. The persistent enable bits (TE, EAFL, QIE,
// IRE, CFI) must carry the DESIRED state in every write: a 0 in a bit that is currently
// 1 turns that feature off (writing GCMD_SIRTP alone after enabling queued invalidation
// switches QI off again). So each unit caches those bits in `gcmd`, and one-shot commands
// (SRTP, SFL, WBF, SIRTP) are OR'd into a single write and never cached.
static constexpr u32 GCMD_PERSIST = GCMD_TE | GCMD_EAFL | GCMD_QIE | GCMD_IRE | GCMD_CFI;

static bool gcmd_oneshot(DrhdUnit &u, u32 cmd, u32 status_bit) {
    mmio_w32(u.reg_va, VTD_GCMD, u.gcmd | cmd);
    return wait_gsts(u.reg_va, status_bit, true);
}

static bool gcmd_enable(DrhdUnit &u, u32 bit, u32 status_bit) {
    u.gcmd |= bit;
    mmio_w32(u.reg_va, VTD_GCMD, u.gcmd);
    return wait_gsts(u.reg_va, status_bit, true);
}

static bool gcmd_disable(DrhdUnit &u, u32 bit, u32 status_bit) {
    u.gcmd &= ~bit;
    mmio_w32(u.reg_va, VTD_GCMD, u.gcmd);
    return wait_gsts(u.reg_va, status_bit, false);
}

// ── Invalidation Queue operations ────────────────────────────────────────
static void iq_submit(DrhdUnit &u, u64 lo, u64 hi) {
    IqDesc *iq = (IqDesc *)phys_to_virt(u.iq_pa);
    u32 idx = u.iq_tail & 0xFF;   // 256 entries on one page
    iq[idx].lo = lo;
    iq[idx].hi = hi;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    u.iq_tail = (u.iq_tail + 1) & 0xFF;
    mmio_w64(u.reg_va, VTD_IQT, (u64)u.iq_tail << 4);
}

// Global context-cache invalidation
static void iq_inv_context_global(DrhdUnit &u) {
    iq_submit(u, IQ_CC_INV | (1ULL << 4), 0);  // granularity=01 global
}

// Global IOTLB invalidation
static void iq_inv_iotlb_global(DrhdUnit &u) {
    iq_submit(u, IQ_IOTLB_INV | (1ULL << 4), 0);
}

// IEC global invalidation. In the Interrupt Entry Cache descriptor bit 4 is the granularity:
// 0 = global, 1 = index-selective. (Setting it, as the context and IOTLB descriptors need
// for "global", would invalidate only entry 0 here.)
static void iq_inv_iec_global(DrhdUnit &u) {
    iq_submit(u, IQ_IEC_INV, 0);
}

// Wait descriptor — poll completion
static bool iq_wait(DrhdUnit &u) {
    // Status write-back: allocate a page for the status word
    // For M1 simplicity: poll IQH == IQT
    for (int i = 0; i < 100000; i++) {
        u64 iqh = mmio_r64(u.reg_va, VTD_IQH) >> 4;
        if (iqh == u.iq_tail) return true;
        __asm__ volatile("pause");
    }
    return false;
}

// ── DMAR ACPI parse ──────────────────────────────────────────────────────
// Walk the DMAR table and collect the DRHD (remapping hardware) units. kernel_main has
// already called acpi::init(), so the table is located with acpi::find_table(), declared
// in acpi.h.
//
// Do not forward-declare it here: this code is inside namespace iommu, so a
// 'namespace acpi { ... }' block would declare a different function,
// iommu::acpi::find_table, hide the real one, and fail at link time.

static bool parse_dmar(paddr_t dmar_pa) {
    if (!dmar_pa) return false;
    const DmarHdr *dmar = (const DmarHdr *)phys_to_virt(dmar_pa);
    if (__builtin_memcmp(dmar->acpi.signature, "DMAR", 4) != 0) return false;

    u32 total = dmar->acpi.length;
    const u8 *p = (const u8 *)(dmar + 1);
    const u8 *end = (const u8 *)dmar + total;

    while (p + sizeof(DmarRemapHdr) <= end) {
        const DmarRemapHdr *rh = (const DmarRemapHdr *)p;
        if (rh->length == 0) break;
        if (rh->type == DMAR_TYPE_DRHD) {
            if (g_num_units >= MAX_DRHD) break;
            const DmarDrhd *drhd = (const DmarDrhd *)p;
            g_units[g_num_units].reg_base_pa = drhd->register_base;
            g_num_units++;
        }
        p += rh->length;
    }
    return g_num_units > 0;
}

// ── Per-unit init ─────────────────────────────────────────────────────────
static bool init_unit(DrhdUnit &u) {
    // Map MMIO (4 KiB register page)
    u.reg_va = vm::map_mmio(u.reg_base_pa, 0x1000, false);
    if (!u.reg_va) return false;

    u32 ver = mmio_r32(u.reg_va, VTD_VER);
    u.cap   = mmio_r64(u.reg_va, VTD_CAP);
    u.ecap  = mmio_r64(u.reg_va, VTD_ECAP);
    console::printf("[iommu] DRHD base=0x%lx ver=%u.%u cap=0x%lx ecap=0x%lx\n",
                    u.reg_base_pa, (ver >> 4) & 0xF, ver & 0xF, u.cap, u.ecap);

    if (!(u.ecap & ECAP_QI)) {
        console::puts("[iommu] ERROR: queued invalidation not supported\n");
        return false;
    }
    if (!(u.ecap & ECAP_IR)) {
        console::puts("[iommu] ERROR: interrupt remapping not supported\n");
        return false;
    }
    // The context entries below use pass-through translation, which is optional.
    if (!(u.ecap & ECAP_PT)) {
        console::puts("[iommu] ERROR: pass-through translation not supported\n");
        return false;
    }
    // Address width for the context entries, from CAP.SAGAW: bit 2 = 48-bit (4-level),
    // bit 1 = 39-bit (3-level).
    u64 sagaw = (u.cap >> CAP_SAGAW_SHIFT) & 0x1F;
    u64 aw;
    if      (sagaw & 0x4) aw = CTX_AW_48;
    else if (sagaw & 0x2) aw = CTX_AW_39;
    else { console::puts("[iommu] ERROR: no supported address width (CAP.SAGAW)\n"); return false; }

    // Start from the hardware's real state, not from zero. Spec 2.6 item 1: if firmware
    // left VT-d on, turn it all off (in the reverse of the enabling order) and rebuild.
    u.gcmd = mmio_r32(u.reg_va, VTD_GSTS) & GCMD_PERSIST;
    if (u.gcmd & (GCMD_TE | GCMD_IRE | GCMD_QIE)) {
        console::puts("[iommu] firmware left VT-d enabled; disabling it first\n");
        if ((u.gcmd & GCMD_TE)  && !gcmd_disable(u, GCMD_TE,  GSTS_TES))  { console::puts("[iommu] ERROR: cannot disable TE\n");  return false; }
        if ((u.gcmd & GCMD_IRE) && !gcmd_disable(u, GCMD_IRE, GSTS_IRES)) { console::puts("[iommu] ERROR: cannot disable IRE\n"); return false; }
        if ((u.gcmd & GCMD_QIE) && !gcmd_disable(u, GCMD_QIE, GSTS_QIES)) { console::puts("[iommu] ERROR: cannot disable QIE\n"); return false; }
    }

    // ── 1. Root table ─────────────────────────────────────────────────────
    // 256 root entries × 16 B = 4 KiB, each pointing to a 4 KiB context table
    u.root_table_pa = pmm::alloc_pages(0);
    if (!u.root_table_pa) return false;
    __builtin_memset((void *)phys_to_virt(u.root_table_pa), 0, PAGE_SIZE);

    // Allocate one "pass-through" context table shared by all bus:dev:fn
    // in M1 (Tier 1 only; Tier 2 gets its own domain in M2).
    paddr_t ctx_pa = pmm::alloc_pages(0);
    if (!ctx_pa) return false;
    __builtin_memset((void *)phys_to_virt(ctx_pa), 0, PAGE_SIZE);

    // Fill context table: all 256 (dev:fn) entries → pass-through
    ContextEntry *ctx = (ContextEntry *)phys_to_virt(ctx_pa);
    for (u32 i = 0; i < 256; i++) {
        ctx[i].lo = CTX_PRESENT | CTX_T_PASSTHRU;
        ctx[i].hi = aw | (1ULL << 8);  // DID = 1 (global Tier-1 domain)
    }
    u.default_ctx_pa = ctx_pa;
    u.aw             = aw;
    u.sl_levels      = (aw == CTX_AW_48) ? 4 : 3;

    // Fill root table: all 256 bus entries → same context table
    RootEntry *root = (RootEntry *)phys_to_virt(u.root_table_pa);
    for (u32 b = 0; b < 256; b++) {
        root[b].lo = 1ULL | (ctx_pa & ~0xFFFULL);  // Present + context PA
        root[b].hi = 0;
    }

    // ── 2. Set Root Table Pointer ─────────────────────────────────────────
    mmio_w64(u.reg_va, VTD_RTADDR, u.root_table_pa);
    if (!gcmd_oneshot(u, GCMD_SRTP, GSTS_RTPS)) {
        console::puts("[iommu] ERROR: SRTP timeout\n"); return false;
    }

    // ── 3. Enable Queued Invalidation ────────────────────────────────────
    u.iq_pa = pmm::alloc_pages(0);   // 4 KiB = 256 × 16-byte descriptors
    if (!u.iq_pa) return false;
    __builtin_memset((void *)phys_to_virt(u.iq_pa), 0, PAGE_SIZE);
    u.iq_tail = 0;

    // IQA: base PA | size (0 = 256 entries = 4 KiB)
    mmio_w64(u.reg_va, VTD_IQA, u.iq_pa);  // size field = 0 → 256 entries
    mmio_w64(u.reg_va, VTD_IQH, 0);
    mmio_w64(u.reg_va, VTD_IQT, 0);
    if (!gcmd_enable(u, GCMD_QIE, GSTS_QIES)) {
        console::puts("[iommu] ERROR: QIE timeout\n"); return false;
    }

    // Flush context cache and IOTLB after root table setup
    iq_inv_context_global(u);
    iq_inv_iotlb_global(u);
    if (!iq_wait(u)) { console::puts("[iommu] WARN: initial flush timeout\n"); }

    // ── 4. Interrupt Remapping Table ─────────────────────────────────────
    // 256-entry table (2^8): 256 × 16 B = 4 KiB; IRTA size field = 7 (2^(7+1)=256)
    u.ir_table_pa = pmm::alloc_pages(0);
    if (!u.ir_table_pa) return false;
    __builtin_memset((void *)phys_to_virt(u.ir_table_pa), 0, PAGE_SIZE);

    // IRTA: base PA | size=7 | EIME (when x2APIC)
    bool x2apic = (u.ecap & ECAP_EIM) != 0;
    u64 irta = u.ir_table_pa | 7ULL | (x2apic ? IRTA_EIME : 0);
    mmio_w64(u.reg_va, VTD_IRTA, irta);
    if (!gcmd_oneshot(u, GCMD_SIRTP, GSTS_IRTPS)) {
        console::puts("[iommu] ERROR: SIRTP timeout\n"); return false;
    }

    // Invalidate IEC after setting up new IR table
    iq_inv_iec_global(u);
    if (!iq_wait(u)) { console::puts("[iommu] WARN: IEC flush timeout\n"); }

    // Enable Interrupt Remapping. CFI rides along in the same write (see kBlockCompatFormat).
    if (kBlockCompatFormat) u.gcmd &= ~GCMD_CFI;
    else                    u.gcmd |=  GCMD_CFI;
    if (!gcmd_enable(u, GCMD_IRE, GSTS_IRES)) {
        console::puts("[iommu] ERROR: IRE timeout\n"); return false;
    }

    // ── 5. Enable DMA Translation ─────────────────────────────────────────
    // Write-buffer flush first, only on hardware that requires it (CAP.RWBF); done when
    // WBFS clears.
    if (u.cap & CAP_RWBF) {
        mmio_w32(u.reg_va, VTD_GCMD, u.gcmd | GCMD_WBF);
        if (!wait_gsts(u.reg_va, GSTS_WBFS, false))
            console::puts("[iommu] WARN: write-buffer flush timeout\n");
    }
    if (!gcmd_enable(u, GCMD_TE, GSTS_TES)) {
        console::puts("[iommu] ERROR: TE timeout\n"); return false;
    }

    // Do not claim success without checking: all three features must still be on.
    u32 sts = mmio_r32(u.reg_va, VTD_GSTS);
    const u32 want = GSTS_TES | GSTS_QIES | GSTS_IRES;
    if ((sts & want) != want) {
        console::printf("[iommu] ERROR: GSTS=0x%x, expected translation + QI + IR all on\n", sts);
        return false;
    }

    u.enabled = true;
    console::printf("[iommu] unit enabled (passthrough Tier-1, QI + IR on, compat-format IRQs %s)\n",
                    kBlockCompatFormat ? "blocked" : "allowed");
    return true;
}

// ── Public API ───────────────────────────────────────────────────────────

bool init() {
    paddr_t dmar_pa = acpi::find_table("DMAR");
    if (!dmar_pa) {
        console::puts("[iommu] no DMAR table; IOMMU unavailable\n");
        return false;
    }

    if (!parse_dmar(dmar_pa)) {
        console::puts("[iommu] DMAR parse: no DRHD units found\n");
        return false;
    }
    console::printf("[iommu] %u DRHD unit(s) found\n", g_num_units);

    u32 ok = 0;
    for (u32 i = 0; i < g_num_units; i++) {
        if (init_unit(g_units[i])) ok++;
        else console::printf("[iommu] unit %u init failed\n", i);
    }

    g_active = (ok == g_num_units && ok > 0);
    if (g_active)
        console::puts("[iommu] ready: DMA translation + interrupt remapping active\n");
    else
        console::puts("[iommu] WARNING: not all units enabled; Tier-2 binding disabled\n");
    return g_active;
}

bool active() { return g_active; }

// ── Tier-2 Second-Level Page Tables & Domain Management (§2.5, §2.6, M2) ─
static constexpr u64 SL_PTE_R      = (1ULL << 0);
static constexpr u64 SL_PTE_W      = (1ULL << 1);
static constexpr u64 SL_ADDR_MASK  = 0x000FFFFFFFFFF000ULL;

static Spinlock g_iommu_lock;

struct Domain {
    paddr_t sl_pa;  // second-level page table root (3-level or 4-level per DRHD)
    u16     did;    // domain ID
    u32     levels; // 3 (39-bit) or 4 (48-bit)
};

Domain *domain_create() {
    Domain *d = (Domain *)kmalloc(sizeof(Domain));
    if (!d) return nullptr;
    d->sl_pa = pmm::alloc_pages(0);
    if (!d->sl_pa) { kfree(d); return nullptr; }
    __builtin_memset((void *)phys_to_virt(d->sl_pa), 0, PAGE_SIZE);
    g_iommu_lock.lock();
    static u16 next_did = 2;
    d->did    = next_did++;
    g_iommu_lock.unlock();
    d->levels = (g_num_units > 0 && g_units[0].sl_levels) ? g_units[0].sl_levels : 4;
    return d;
}

void domain_destroy(Domain *d) {
    if (!d) return;
    pmm::free_pages(d->sl_pa, 0);
    kfree(d);
}

static bool sl_map_page(Domain *d, u64 iova, paddr_t pa, bool writable) {
    u64 *tbl = (u64 *)phys_to_virt(d->sl_pa);
    for (int lvl = (int)d->levels; lvl >= 2; lvl--) {
        u32 shift = 12 + (u32)(lvl - 1) * 9;
        u32 idx   = (u32)((iova >> shift) & 0x1FF);
        if (!(tbl[idx] & SL_PTE_R)) {
            paddr_t next_pa = pmm::alloc_pages(0);
            if (!next_pa) return false;
            __builtin_memset((void *)phys_to_virt(next_pa), 0, PAGE_SIZE);
            tbl[idx] = (next_pa & SL_ADDR_MASK) | SL_PTE_R | SL_PTE_W;
        }
        tbl = (u64 *)phys_to_virt(tbl[idx] & SL_ADDR_MASK);
    }
    u32 leaf_idx = (u32)((iova >> 12) & 0x1FF);
    tbl[leaf_idx] = (pa & SL_ADDR_MASK) | SL_PTE_R | (writable ? SL_PTE_W : 0);
    return true;
}

static void sl_unmap_page(Domain *d, u64 iova) {
    u64 *tbl = (u64 *)phys_to_virt(d->sl_pa);
    for (int lvl = (int)d->levels; lvl >= 2; lvl--) {
        u32 shift = 12 + (u32)(lvl - 1) * 9;
        u32 idx   = (u32)((iova >> shift) & 0x1FF);
        if (!(tbl[idx] & SL_PTE_R)) return;
        tbl = (u64 *)phys_to_virt(tbl[idx] & SL_ADDR_MASK);
    }
    u32 leaf_idx = (u32)((iova >> 12) & 0x1FF);
    tbl[leaf_idx] = 0;
}

bool domain_map(Domain *d, u64 iova, paddr_t pa, u64 size, bool writable) {
    if (!d || !d->sl_pa || size == 0) return false;
    g_iommu_lock.lock();
    u64 pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    for (u64 i = 0; i < pages; i++) {
        if (!sl_map_page(d, (iova & ~0xFFFULL) + i * PAGE_SIZE,
                         (pa & ~0xFFFULL) + i * PAGE_SIZE, writable)) {
            g_iommu_lock.unlock();
            return false;
        }
    }
    for (u32 i = 0; i < g_num_units; i++) {
        if (!g_units[i].enabled) continue;
        iq_inv_context_global(g_units[i]);
        iq_inv_iotlb_global(g_units[i]);
        iq_wait(g_units[i]);
    }
    g_iommu_lock.unlock();
    return true;
}

void domain_unmap(Domain *d, u64 iova, u64 size) {
    if (!d || !d->sl_pa || size == 0) return;
    g_iommu_lock.lock();
    u64 pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    for (u64 i = 0; i < pages; i++) {
        sl_unmap_page(d, (iova & ~0xFFFULL) + i * PAGE_SIZE);
    }
    for (u32 i = 0; i < g_num_units; i++) {
        if (!g_units[i].enabled) continue;
        iq_inv_context_global(g_units[i]);
        iq_inv_iotlb_global(g_units[i]);
        iq_wait(g_units[i]);
    }
    g_iommu_lock.unlock();
}

void domain_flush_iotlb(Domain * /*d*/) {
    g_iommu_lock.lock();
    for (u32 i = 0; i < g_num_units; i++) {
        if (!g_units[i].enabled) continue;
        iq_inv_context_global(g_units[i]);
        iq_inv_iotlb_global(g_units[i]);
        iq_wait(g_units[i]);
    }
    g_iommu_lock.unlock();
}

bool device_assign(u8 bus, u8 dev, u8 fn, Domain *domain) {
    if (!g_active) return false;
    u32 devfn = ((u32)dev << 3) | (fn & 7);

    g_iommu_lock.lock();
    for (u32 i = 0; i < g_num_units; i++) {
        DrhdUnit &u = g_units[i];
        if (!u.enabled) continue;

        RootEntry *root = (RootEntry *)phys_to_virt(u.root_table_pa);
        paddr_t bus_ctx_pa = root[bus].lo & ~0xFFFULL;
        if (bus_ctx_pa == u.default_ctx_pa || bus_ctx_pa == 0) {
            paddr_t new_ctx = pmm::alloc_pages(0);
            if (!new_ctx) { g_iommu_lock.unlock(); return false; }
            if (bus_ctx_pa)
                __builtin_memcpy((void *)phys_to_virt(new_ctx),
                                 (const void *)phys_to_virt(bus_ctx_pa), PAGE_SIZE);
            else
                __builtin_memset((void *)phys_to_virt(new_ctx), 0, PAGE_SIZE);
            root[bus].lo = 1ULL | (new_ctx & ~0xFFFULL);
            bus_ctx_pa = new_ctx;
        }

        ContextEntry *ctx = (ContextEntry *)phys_to_virt(bus_ctx_pa);
        if (domain) {
            ctx[devfn].lo = CTX_PRESENT | CTX_T_TRANS | (domain->sl_pa & ~0xFFFULL);
            ctx[devfn].hi = u.aw | ((u64)domain->did << 8);
        } else {
            ctx[devfn].lo = 0;
            ctx[devfn].hi = 0;
        }

        iq_inv_context_global(u);
        iq_inv_iotlb_global(u);
        iq_wait(u);
    }
    g_iommu_lock.unlock();
    return true;
}

} // namespace iommu
