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
    u16  pm1a_cnt_port;    // FADT PM1a_CNT_BLK for S3/S4/S5 sleep transitions
    u64  facs_phys;        // FACS physical address (firmware waking vector)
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

    bool enter_s3_sleep();
    void cpufreq_init();
    void pcie_aer_init();

    // Persistent crash records via ACPI ERST/APEI & BERT (§2.10, §3.5, §9 M3)
    struct ErstCrashRecord {
        u32 magic;       // 0x45525354 ("ERST")
        u32 reason;      // 1=panic, 2=MCE_UCR, 3=S4_resume
        u64 rip;
        u64 fault_addr;
        u64 cr2;
        u32 taint;
        u32 seq;
    };
    void erst_init();
    bool erst_write_record(u32 reason, u64 rip, u64 fault_addr, u64 cr2, u32 taint);
    bool erst_read_boot_record(ErstCrashRecord *out);
    void erst_clear_records();
    bool erst_is_hardware_backed();

    // ACPI S4 Hibernation (Suspend-to-Disk, §3.5, §8.1, §9 M3)
    bool enter_s4_hibernation();
}
