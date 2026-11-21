#pragma once
#include <aero/types.h>

struct MadtEntry {
    u8  type;
    u32 apic_id;
};

struct IoApicInfo {
    u8  id;
    u32 address;
    u32 gsi_base;
};

// Fields of the FADT ("FACP") the kernel uses. All zero when the table is absent.
struct FadtInfo {
    bool valid;
    u16  pm_tmr_port;      // ACPI PM timer I/O port, 0 = none
    bool pm_tmr_32bit;     // FADT flags TMR_VAL_EXT: 32-bit counter instead of 24-bit
    u8   century_reg;      // CMOS register holding the century, 0 = none
    bool no_cmos_rtc;      // IAPC_BOOT_ARCH bit 5: platform has no CMOS RTC
};

namespace acpi {
    void init(paddr_t rsdp_pa);
    const FadtInfo &fadt();
    // Find an ACPI table by its 4-char signature. Returns physical address or 0.
    paddr_t find_table(const char sig[4]);
    void ioapic_init();
    void ioapic_set_irq(u32 irq, u8 vector, u32 dest_apic_id, bool level, bool active_low);

    MadtEntry  *cpu_entries();
    u32         cpu_count();
    IoApicInfo *ioapic_entries();
    u32         ioapic_count();
}
