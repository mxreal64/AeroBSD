#pragma once
#include <aero/types.h>

namespace apic {
    void pic_disable();   // remap 8259 to 0x20-0x2F and mask every line (BSP, once)
    void init();
    void eoi();
    u32  id();
    void calibrate_tsc();
    u64  tsc_hz();
    void schedule_timer_ns(u64 ns);
    void send_init(u32 dest_apic_id);
    void send_init_deassert(u32 dest_apic_id);
    void send_sipi(u32 dest_apic_id, u8 vec);
    void send_ipi_wake(u32 dest_apic_id);
    void send_ipi_nmi(u32 dest_apic_id);
    void broadcast_ipi_others(u8 vector);   // fixed IPI to every CPU except the sender
    void broadcast_nmi_others();            // NMI to every CPU except the sender
    void setup_watchdog_tick();
}

// Expose tsc_hz as a free function (used by nvme.cpp without namespace)
static inline u64 apic_tsc_hz() { return apic::tsc_hz(); }

// CPU feature setup (also in apic.cpp)
void cpu_setup_syscall();
void cpu_enable_features();
