// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — ACPI / MADT parser + uACPI integration stub (§3.4)
// Parses RSDP → RSDT/XSDT → MADT for CPU and IOAPIC discovery.
// uACPI is the embedded AML interpreter (MIT licensed).
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include "acpi.h"
#include "vm.h"

namespace acpi {

// ── ACPI table headers ─────────────────────────────────────────────────────
struct RsdpDesc {
    char signature[8];   // "RSD PTR "
    u8   checksum;
    char oem_id[6];
    u8   revision;       // 0 = ACPI 1.0 (RSDT), 2 = ACPI 2.0+ (XSDT)
    u32  rsdt_addr;
    // ACPI 2.0+:
    u32  length;
    u64  xsdt_addr;
    u8   ext_checksum;
    u8   reserved[3];
} PACKED;

struct AcpiHdr {
    char signature[4];
    u32  length;
    u8   revision;
    u8   checksum;
    char oem_id[6];
    char oem_table_id[8];
    u32  oem_revision;
    u32  creator_id;
    u32  creator_revision;
} PACKED;

struct Rsdt {
    AcpiHdr hdr;
    u32 entries[];
} PACKED;

struct Xsdt {
    AcpiHdr hdr;
    u64 entries[];
} PACKED;

// ── MADT ──────────────────────────────────────────────────────────────────
struct Madt {
    AcpiHdr hdr;
    u32 lapic_addr;
    u32 flags;           // bit 0: dual-8259 installed
    u8  entries[];
} PACKED;

struct MadtEntryHdr {
    u8 type;
    u8 length;
} PACKED;

// Type 0: Processor Local APIC
struct MadtLapic {
    MadtEntryHdr hdr;
    u8  acpi_uid;
    u8  apic_id;
    u32 flags;   // bit 0: enabled, bit 1: online-capable
} PACKED;

// Type 1: I/O APIC
struct MadtIoApic {
    MadtEntryHdr hdr;
    u8  id;
    u8  _pad;
    u32 address;
    u32 gsi_base;
} PACKED;

// Type 5: Local x2APIC
struct MadtX2Apic {
    MadtEntryHdr hdr;
    u16 _pad;
    u32 apic_id;
    u32 flags;
    u32 acpi_uid;
} PACKED;

// ── Globals ────────────────────────────────────────────────────────────────
static MadtEntry  g_cpus[MAX_CPUS];
static u32        g_cpu_count = 0;
static IoApicInfo g_ioapics[8];
static u32        g_ioapic_count = 0;

static bool verify_checksum(const u8 *data, u32 len) {
    u8 sum = 0;
    for (u32 i = 0; i < len; i++) sum += data[i];
    return sum == 0;
}

static FadtInfo g_fadt = {};
static void *g_root_table = nullptr;
static bool  g_use_xsdt   = false;

static AcpiHdr *find_table(const char *sig, bool use_xsdt, void *rsdt_or_xsdt) {
    if (use_xsdt) {
        Xsdt *x = (Xsdt *)rsdt_or_xsdt;
        u32 count = (x->hdr.length - sizeof(AcpiHdr)) / 8;
        for (u32 i = 0; i < count; i++) {
            AcpiHdr *h = (AcpiHdr *)phys_to_virt(x->entries[i]);
            if (__builtin_memcmp(h->signature, sig, 4) == 0) return h;
        }
    } else {
        Rsdt *r = (Rsdt *)rsdt_or_xsdt;
        u32 count = (r->hdr.length - sizeof(AcpiHdr)) / 4;
        for (u32 i = 0; i < count; i++) {
            AcpiHdr *h = (AcpiHdr *)phys_to_virt((paddr_t)r->entries[i]);
            if (__builtin_memcmp(h->signature, sig, 4) == 0) return h;
        }
    }
    return nullptr;
}

void init(paddr_t rsdp_pa) {
    RsdpDesc *rsdp = (RsdpDesc *)phys_to_virt(rsdp_pa);

    if (__builtin_memcmp(rsdp->signature, "RSD PTR ", 8) != 0)
        KPANIC("RSDP signature invalid");

    bool use_xsdt = (rsdp->revision >= 2) && (rsdp->xsdt_addr != 0);
    void *root_table;

    if (use_xsdt) {
        root_table = (void *)phys_to_virt(rsdp->xsdt_addr);
        if (!verify_checksum((u8 *)root_table, ((AcpiHdr *)root_table)->length))
            console::puts("[acpi] XSDT checksum bad\n");
    } else {
        root_table = (void *)phys_to_virt((paddr_t)rsdp->rsdt_addr);
        if (!verify_checksum((u8 *)root_table, ((AcpiHdr *)root_table)->length))
            console::puts("[acpi] RSDT checksum bad\n");
    }

    g_root_table = root_table;
    g_use_xsdt   = use_xsdt;

    console::printf("[acpi] %s at 0x%lx\n",
                    use_xsdt ? "XSDT" : "RSDT",
                    use_xsdt ? rsdp->xsdt_addr : (u64)rsdp->rsdt_addr);

    // Parse FADT ("FACP"): PM timer, century register, CMOS RTC presence (spec 3.4).
    // Every field is read only if the table is long enough to contain it. Not
    // fatal if absent: the clock code falls back to the TSC and the CMOS defaults.
    AcpiHdr *fadt_hdr = find_table("FACP", use_xsdt, root_table);
    if (fadt_hdr && verify_checksum((u8 *)fadt_hdr, fadt_hdr->length)) {
        const u8 *f = (const u8 *)fadt_hdr;
        u32 len = fadt_hdr->length;
        auto rd16 = [&](u32 o) { u16 v; __builtin_memcpy(&v, f + o, 2); return v; };
        auto rd32 = [&](u32 o) { u32 v; __builtin_memcpy(&v, f + o, 4); return v; };
        auto rd64 = [&](u32 o) { u64 v; __builtin_memcpy(&v, f + o, 8); return v; };

        if (len >= 92) {                       // PM_TMR_BLK (76), PM_TMR_LEN (91)
            u32 port = rd32(76);
            if (port && port <= 0xFFFF && f[91] == 4) g_fadt.pm_tmr_port = (u16)port;
        }
        // X_PM_TMR_BLK (208) is a Generic Address Structure; use it if it is I/O space.
        if (len >= 220 && f[208] == 1) {
            u64 a = rd64(212);
            if (a && a <= 0xFFFF) g_fadt.pm_tmr_port = (u16)a;
        }
        if (len >= 109) g_fadt.century_reg = f[108];
        if (len >= 111) g_fadt.no_cmos_rtc = (rd16(109) >> 5) & 1;
        if (len >= 116) g_fadt.pm_tmr_32bit = (rd32(112) >> 8) & 1;
        g_fadt.valid = true;
    } else {
        console::puts("[acpi] no usable FADT\n");
    }

    // Parse MADT
    AcpiHdr *madt_hdr = find_table("APIC", use_xsdt, root_table);
    if (!madt_hdr) KPANIC("no MADT in ACPI tables");

    Madt *madt = (Madt *)madt_hdr;
    u8 *entry = madt->entries;
    u8 *end   = (u8 *)madt + madt->hdr.length;

    while (entry < end) {
        MadtEntryHdr *hdr = (MadtEntryHdr *)entry;
        if (hdr->length < 2) break;

        switch (hdr->type) {
        case 0: {  // Local APIC
            MadtLapic *la = (MadtLapic *)entry;
            if ((la->flags & 3) && g_cpu_count < MAX_CPUS) {
                g_cpus[g_cpu_count++] = { 0, la->apic_id };
            }
            break;
        }
        case 1: {  // I/O APIC
            MadtIoApic *ia = (MadtIoApic *)entry;
            if (g_ioapic_count < 8) {
                g_ioapics[g_ioapic_count++] = { ia->id, ia->address, ia->gsi_base };
            }
            break;
        }
        case 5: {  // x2APIC
            MadtX2Apic *xa = (MadtX2Apic *)entry;
            if ((xa->flags & 3) && g_cpu_count < MAX_CPUS) {
                g_cpus[g_cpu_count++] = { 0, xa->apic_id };
            }
            break;
        }
        default: break;
        }

        entry += hdr->length;
    }

    console::printf("[acpi] %u CPU(s), %u I/O APIC(s)\n", g_cpu_count, g_ioapic_count);
}

MadtEntry *cpu_entries()  { return g_cpus; }
u32 cpu_count()            { return g_cpu_count; }
IoApicInfo *ioapic_entries() { return g_ioapics; }
u32 ioapic_count()         { return g_ioapic_count; }

// ── I/O APIC programming ───────────────────────────────────────────────────
// The I/O APIC is MMIO-based; we map it and write IOREDTBL entries.
static volatile u32 *ioapic_base = nullptr;

static u32 ioapic_read(u8 reg) {
    ioapic_base[0] = reg;
    return ioapic_base[4];
}
static void ioapic_write(u8 reg, u32 val) {
    ioapic_base[0] = reg;
    ioapic_base[4] = val;
}

void ioapic_init() {
    if (g_ioapic_count == 0) return;
    // Map first I/O APIC
    vaddr_t va = vm::map_mmio((paddr_t)g_ioapics[0].address, PAGE_SIZE, false);
    ioapic_base = (volatile u32 *)va;

    // Mask all IRQ redirections
    u32 max_irqs = ((ioapic_read(1) >> 16) & 0xFF) + 1;
    for (u32 i = 0; i < max_irqs; i++) {
        u8 reg = 0x10 + i * 2;
        ioapic_write(reg, 0x10000);  // masked
        ioapic_write(reg + 1, 0);
    }
    console::printf("[ioapic] %u IRQ lines\n", max_irqs);
}

void ioapic_set_irq(u32 irq, u8 vector, u32 dest_apic_id, bool level, bool active_low) {
    u64 entry = (u64)vector |
                ((u64)(active_low ? 1 : 0) << 13) |
                ((u64)(level ? 1 : 0) << 15) |
                ((u64)dest_apic_id << 56);
    u8 reg = 0x10 + irq * 2;
    ioapic_write(reg + 1, (u32)(entry >> 32));
    ioapic_write(reg,     (u32)(entry & 0xFFFFFFFF));
}

const FadtInfo &fadt() { return g_fadt; }

// Public table search — used by iommu.cpp to locate DMAR
paddr_t find_table(const char sig[4]) {
    if (!g_root_table) return 0;
    AcpiHdr *h = find_table(sig, g_use_xsdt, g_root_table);
    if (!h) return 0;
    // Convert VA back to PA via direct map offset
    return virt_to_phys((vaddr_t)h);
}

} // namespace acpi
