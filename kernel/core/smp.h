#pragma once
#include <aero/types.h>

void percpu_init_bsp();

// Called from AP trampoline in 64-bit mode
extern "C" void ap_entry_64(u32 cpu_index);

// Bring up all APs (one at a time per M1 spec)
struct MadtEntry;
void smp_bringup(const MadtEntry *entries, u32 count,
                 paddr_t trampoline_phys, paddr_t low_pt_phys,
                 paddr_t kernel_pml4_phys);

u32 smp_online_count();     // CPUs that came up (for logging)
u32 smp_cpu_id_limit();     // iterate cpu ids with `id < smp_cpu_id_limit()`

// ── Panic support (spec 2.10) ────────────────────────────────────────────
static constexpr u8 SMP_PANIC_STOP_VECTOR = 0xF4;

// Called by the CPU that owns the panic: IPI 0xF4 to all other CPUs, wait
// 100 ms, then an NMI IPI to any that are still running (e.g. spinning with
// interrupts off), then a short settle delay. No-op while only the BSP exists.
void smp_panic_stop_others();

// Runs on a CPU that receives the stop IPI or a panic NMI. Never returns.
[[noreturn]] void smp_panic_halt();
