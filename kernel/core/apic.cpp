// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — LAPIC, IOAPIC, MSR-based CPU features (§2.1, §3.2, §3.3)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include "apic.h"
#include "vm.h"

// MSRs
static constexpr u32 MSR_APIC_BASE    = 0x1B;
static constexpr u32 MSR_EFER        = 0xC0000080;
static constexpr u32 MSR_STAR        = 0xC0000081;
static constexpr u32 MSR_LSTAR       = 0xC0000082;
static constexpr u32 MSR_FMASK       = 0xC0000084;
static constexpr u32 MSR_FS_BASE     = 0xC0000100;
static constexpr u32 MSR_GS_BASE     = 0xC0000101;
static constexpr u32 MSR_KERNEL_GSBASE = 0xC0000102;
static constexpr u32 MSR_TSC_DEADLINE = 0x6E0;

// LAPIC register offsets (memory-mapped)
static constexpr u32 LAPIC_ID       = 0x020;
static constexpr u32 LAPIC_VER     = 0x030;
static constexpr u32 LAPIC_TPR     = 0x080;
static constexpr u32 LAPIC_EOI     = 0x0B0;
static constexpr u32 LAPIC_SVR     = 0x0F0;
static constexpr u32 LAPIC_ICR_LO  = 0x300;
static constexpr u32 LAPIC_ICR_HI  = 0x310;
static constexpr u32 LAPIC_LVT_TIMER = 0x320;
static constexpr u32 LAPIC_LVT_PMI  = 0x340;
static constexpr u32 LAPIC_LVT_LINT0 = 0x350;
static constexpr u32 LAPIC_LVT_LINT1 = 0x360;
static constexpr u32 LAPIC_LVT_ERROR = 0x370;
static constexpr u32 LAPIC_INIT_CNT  = 0x380;
static constexpr u32 LAPIC_CURR_CNT  = 0x390;
static constexpr u32 LAPIC_DCR       = 0x3E0;  // divide configuration

// Timer modes
static constexpr u32 LAPIC_TIMER_PERIODIC  = 0x20000;
static constexpr u32 LAPIC_TIMER_DEADLINE  = 0x40000;
static constexpr u32 LAPIC_TIMER_ONESHOT   = 0x00000;
static constexpr u32 LAPIC_MASKED         = 0x10000;
static constexpr u32 LAPIC_TIMER_VECTOR   = 0xF0;   // spec 3.2
static constexpr u32 LAPIC_ERROR_VECTOR   = 0xFE;   // spec 3.2 (0xFF is the spurious vector)

namespace apic {

static volatile u32 *lapic_base = nullptr;
static bool use_x2apic = false;
static bool use_tsc_deadline = false;

static u32 lapic_read(u32 off) {
    if (use_x2apic) {
        u32 msr = 0x800 + (off >> 4);
        return (u32)rdmsr(msr);
    }
    return lapic_base[off / 4];
}

static void lapic_write(u32 off, u32 val) {
    if (use_x2apic) {
        u32 msr = 0x800 + (off >> 4);
        wrmsr(msr, val);
        return;
    }
    lapic_base[off / 4] = val;
}

static void lapic_write64(u32 off, u64 val) {
    if (use_x2apic) {
        u32 msr = 0x800 + (off >> 4);
        wrmsr(msr, val);
        return;
    }
    // xAPIC: the destination APIC ID lives in bits 31:24 of ICR_HI. send_ipi()
    // builds the x2APIC layout (full 32-bit ID in bits 63:32), so shift it into
    // place here. Without this, ID 1 is read as destination 0 (the BSP) and
    // INIT/SIPI hit the wrong CPU.
    lapic_base[(off + 0x10) / 4] = (u32)(val >> 32) << 24;
    lapic_base[off / 4] = (u32)val;
}

// Spec 3.2: remap the legacy 8259 PICs to 0x20-0x2F and mask every line, so a
// stray PIC interrupt cannot alias a CPU exception vector (IRQ0 at 0x08 is #DF).
// The PIT is only used polled (calibrate_tsc_with_pit reads port 0x61), which
// does not need the PIC. Must run once on the BSP, before the first sti().
void pic_disable() {
    outb(0x20, 0x11); io_wait();     // ICW1: edge, cascade, ICW4 needed
    outb(0xA0, 0x11); io_wait();
    outb(0x21, 0x20); io_wait();     // ICW2: master vector base 0x20
    outb(0xA1, 0x28); io_wait();     //       slave  vector base 0x28
    outb(0x21, 0x04); io_wait();     // ICW3: slave on IRQ2
    outb(0xA1, 0x02); io_wait();     //       slave cascade identity 2
    outb(0x21, 0x01); io_wait();     // ICW4: 8086 mode
    outb(0xA1, 0x01); io_wait();
    outb(0x21, 0xFF);                // OCW1: mask all
    outb(0xA1, 0xFF);
}

void init() {
    // Check x2APIC support
    u32 eax, ebx, ecx, edx;
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(1),"c"(0));
    use_x2apic = (ecx >> 21) & 1;
    use_tsc_deadline = (ecx >> 24) & 1;

    u64 apic_base_msr = rdmsr(MSR_APIC_BASE);
    paddr_t apic_pa = apic_base_msr & 0xFFFFF000ULL;

    if (use_x2apic) {
        // Enable x2APIC mode
        wrmsr(MSR_APIC_BASE, apic_base_msr | (1 << 10) | (1 << 11));
    } else {
        // Map LAPIC MMIO (uncached). It lives at 0xFEE00000, far above RAM, so
        // it is NOT covered by the RAM-only direct map.
        lapic_base = (volatile u32 *)vm::map_mmio(apic_pa, PAGE_SIZE, false);
        // Enable xAPIC
        wrmsr(MSR_APIC_BASE, apic_base_msr | (1 << 11));
    }

    // Enable LAPIC (SVR bit 8), vector 0xFF for spurious
    lapic_write(LAPIC_SVR, 0x1FF);

    // Set TPR to 0 (accept all interrupts)
    lapic_write(LAPIC_TPR, 0);

    // Mask all LVT entries initially
    lapic_write(LAPIC_LVT_TIMER, LAPIC_MASKED);
    lapic_write(LAPIC_LVT_PMI,   LAPIC_MASKED);
    lapic_write(LAPIC_LVT_LINT0, LAPIC_MASKED);
    lapic_write(LAPIC_LVT_LINT1, LAPIC_MASKED);
    lapic_write(LAPIC_LVT_ERROR, LAPIC_ERROR_VECTOR);

    console::printf("[apic] %s mode, TSC-deadline: %s\n",
                    use_x2apic ? "x2APIC" : "xAPIC",
                    use_tsc_deadline ? "yes" : "no");
}

void eoi() {
    lapic_write(LAPIC_EOI, 0);
}

u32 id() {
    if (use_x2apic) return (u32)rdmsr(0x802);
    return lapic_read(LAPIC_ID) >> 24;
}

// ── TSC-deadline timer (§3.3) ─────────────────────────────────────────────
static u64 tsc_freq_hz = 0;

// Calibrate TSC against PIT channel 2 (mode 0, ~10 ms one-shot)
static u64 calibrate_tsc_with_pit() {
    constexpr u32 PIT_FREQ  = 1193182;
    constexpr u16 PIT_TICKS = 11932;            // ~10 ms

    outb(0x61, (inb(0x61) & ~2) | 1);           // gate off, speaker off
    outb(0x43, 0xB0);                           // ch2, lobyte/hibyte, mode 0
    outb(0x42, PIT_TICKS & 0xFF);
    outb(0x42, PIT_TICKS >> 8);
    outb(0x61, inb(0x61) | 1);                  // gate on -> start count

    u64 tsc_start = rdtsc();
    while (!(inb(0x61) & 0x20)) {}              // OUT2 goes high at terminal count
    u64 tsc_end = rdtsc();

    return (tsc_end - tsc_start) * PIT_FREQ / PIT_TICKS;
}

void calibrate_tsc() {
    // Try CPUID 0x15 first (enumerates TSC/core crystal ratio)
    u32 eax, ebx, ecx, edx;
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(0x15),"c"(0));
    if (eax && ebx && ecx) {
        u64 hz = (u64)ecx * ebx / eax;
        // Sanity: virtual CPUs can report bogus ratios. Reject < 100 MHz.
        if (hz >= 100000000ULL) {
            tsc_freq_hz = hz;
            console::printf("[tsc] CPUID 0x15: %lu MHz\n", tsc_freq_hz / 1000000);
            return;
        }
    }

    // Fall back to PIT calibration
    tsc_freq_hz = calibrate_tsc_with_pit();
    console::printf("[tsc] PIT calibration: %lu MHz\n", tsc_freq_hz / 1000000);
}

u64 tsc_hz() { return tsc_freq_hz; }

void schedule_timer_ns(u64 ns) {
    if (use_tsc_deadline) {
        u64 ticks = ns * tsc_freq_hz / 1000000000ULL;
        lapic_write(LAPIC_LVT_TIMER, LAPIC_TIMER_DEADLINE | LAPIC_TIMER_VECTOR);
        mfence();
        wrmsr(MSR_TSC_DEADLINE, rdtsc() + ticks);
    } else {
        // Periodic mode with LAPIC timer using divide-by-16
        lapic_write(LAPIC_DCR, 0x3);  // divide by 16
        u64 freq = tsc_freq_hz / 16;
        u32 count = (u32)(ns * freq / 1000000000ULL);
        if (count == 0) count = 1;
        lapic_write(LAPIC_LVT_TIMER, LAPIC_TIMER_ONESHOT | LAPIC_TIMER_VECTOR);
        lapic_write(LAPIC_INIT_CNT, count);
    }
}

// ── IPI send ──────────────────────────────────────────────────────────────
void send_ipi(u32 dest_apic_id, u8 vector, u8 delivery, bool level, bool assert) {
    u64 icr = ((u64)dest_apic_id << 32) |
              ((u64)(delivery & 0x7) << 8) |
              ((u64)vector) |
              (level ? (1ULL << 15) : 0) |
              (assert ? (1ULL << 14) : 0);
    lapic_write64(LAPIC_ICR_LO, icr);
}

void send_init(u32 dest_id)       { send_ipi(dest_id, 0, 5, true,  true);  }
void send_init_deassert(u32 did)  { send_ipi(did,     0, 5, true,  false); }
void send_sipi(u32 dest_id, u8 v) { send_ipi(dest_id, v, 6, false, true);  }
void send_ipi_wake(u32 dest_id)   { send_ipi(dest_id, 0xF1, 0, false, true); }
void send_ipi_nmi(u32 dest_id)    { send_ipi(dest_id, 0, 4, false, true); }

// Destination shorthand "all excluding self" (ICR bits 19:18 = 0b11): needs no
// APIC ID list, so it is safe to use from the panic path. In xAPIC mode
// lapic_write64() writes ICR_HI = 0, which the shorthand ignores.
static void send_ipi_others(u8 vector, u8 delivery) {
    u64 icr = ((u64)(delivery & 0x7) << 8) | (u64)vector |
              (1ULL << 14) |            // level: assert
              (3ULL << 18);             // shorthand: all excluding self
    lapic_write64(LAPIC_ICR_LO, icr);
}
void broadcast_ipi_others(u8 vector) { send_ipi_others(vector, 0); }   // fixed
void broadcast_nmi_others()          { send_ipi_others(0, 4); }        // NMI

// ── 1 kHz watchdog tick setup (Tier 1 hang detection, §2.4) ──────────────
void setup_watchdog_tick() {
    // TSC-deadline 1 ms
    schedule_timer_ns(1000000);
}

} // namespace apic

// ── MSR / SYSCALL setup (§2.1, §7.2) ─────────────────────────────────────
extern "C" void syscall_entry();

void cpu_setup_syscall() {
    // Enable SYSCALL/SYSRET
    u64 efer = rdmsr(MSR_EFER);
    efer |= 1;  // SCE
    wrmsr(MSR_EFER, efer);

    // STAR: on SYSCALL → CS=0x08, SS=0x10; on SYSRET64 → CS=0x2B, SS=0x23
    wrmsr(MSR_STAR, (0x0018ULL << 48) | (0x0008ULL << 32));
    wrmsr(MSR_LSTAR, (u64)syscall_entry);
    // FMASK: clear TF|IF|DF|IOPL|NT|AC
    wrmsr(MSR_FMASK, 0x47700ULL);
}

void cpu_enable_features() {
    // SMEP
    u32 eax, ebx, ecx, edx;
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(7),"c"(0));
    u64 cr4 = read_cr4();
    if (ebx & (1 << 7))  cr4 |= (1ULL << 20);  // SMEP
    if (ebx & (1 << 20)) cr4 |= (1ULL << 21);  // SMAP
    if ((ecx & (1 << 2))) cr4 |= (1ULL << 11); // UMIP

    // FSGSBASE
    if (ebx & (1 << 0))  cr4 |= (1ULL << 16);  // FSGSBASE

    // PCID
    bool has_pcid = false, has_invpcid = false;
    u32 eax1, ebx1, ecx1, edx1;
    __asm__("cpuid" : "=a"(eax1),"=b"(ebx1),"=c"(ecx1),"=d"(edx1) : "a"(1),"c"(0));
    if (ecx1 & (1 << 17)) has_pcid = true;
    if (ebx & (1 << 10)) has_invpcid = true;

    if (has_pcid && has_invpcid) cr4 |= (1ULL << 17);  // PCIDE

    // NX
    u64 efer = rdmsr(MSR_EFER);
    efer |= (1ULL << 11);  // NXE
    wrmsr(MSR_EFER, efer);

    // FPU & SSE in CR0 / CR4
    u64 cr0 = read_cr0();
    cr0 &= ~(1ULL << 2);  // clear EM (coprocessor emulation)
    cr0 |=  (1ULL << 1);  // set MP (monitor coprocessor)
    cr0 |=  (1ULL << 16); // set WP in CR0 (§2.1)
    write_cr0(cr0);

    cr4 |= (1ULL << 9);   // OSFXSR: enable SSE/FXSAVE
    cr4 |= (1ULL << 10);  // OSXMMEXCPT: enable SIMD exceptions

    // XSAVE: the scheduler context-switches FPU/SIMD state with xsave64/xrstor64,
    // which raise #UD unless CR4.OSXSAVE is set and XCR0 has been programmed.
    bool has_xsave = (ecx1 & (1u << 26)) != 0;
    bool has_avx   = (ecx1 & (1u << 28)) != 0;
    if (has_xsave) cr4 |= (1ULL << 18);        // OSXSAVE

    write_cr4(cr4);

    if (has_xsave) {
        u64 xcr0 = 0x3;                         // x87 | SSE
        if (has_avx) xcr0 |= 0x4;               // AVX (YMM state)
        __asm__ volatile("xsetbv" :: "c"(0), "a"((u32)xcr0), "d"((u32)(xcr0 >> 32)) : "memory");
    }

    // Intel CET (Shadow Stacks & IBT) and PKS (§0.4, §2.1, §9 M3)
    bool has_cet_ss  = (ecx & (1u << 7)) != 0;
    bool has_cet_ibt = (edx & (1u << 20)) != 0;
    bool has_pks     = (ecx & (1u << 31)) != 0;
    if (has_cet_ss || has_cet_ibt || has_pks) {
        u64 cr4_ext = read_cr4();
        if (has_cet_ss || has_cet_ibt) cr4_ext |= (1ULL << 23); // CR4.CET
        if (has_pks)                   cr4_ext |= (1ULL << 24); // CR4.PKS
        write_cr4(cr4_ext);
        if (has_pks) {
            wrmsr(0x6E1, 0ULL); // IA32_PKRS: default all keys permitted
        }
        if (has_cet_ibt) {
            // Enable IBT tracking for userland; kernel remains compatible without -fcf-protection
            wrmsr(0x6A0, rdmsr(0x6A0) | (1ULL << 2)); // IA32_U_CET.ENDBR_EN
        }
    }
}

bool cpu_has_cet_ss() {
    u32 a, b, c, d;
    __asm__("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(7),"c"(0));
    return (c & (1u << 7)) != 0;
}

bool cpu_has_cet_ibt() {
    u32 a, b, c, d;
    __asm__("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(7),"c"(0));
    return (d & (1u << 20)) != 0;
}

bool cpu_has_pks() {
    u32 a, b, c, d;
    __asm__("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(7),"c"(0));
    return (c & (1u << 31)) != 0;
}

u32 cpu_microcode_rev() {
    wrmsr(0x8B, 0ULL); // IA32_BIOS_SIGN_ID = 0
    u32 a, b, c, d;
    __asm__("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(1),"c"(0));
    return (u32)(rdmsr(0x8B) >> 32);
}
