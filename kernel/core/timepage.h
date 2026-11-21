// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — TimePage (§3.3)
// A single read-only page shared with every user process, holding the
// parameters needed to compute monotonic time and wall time without a syscall.
// Layout matches abi/aero_abi.h's TimePage struct (kept in sync).
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <aero/types.h>

// ── Shared layout (matches abi/aero_abi.h) ───────────────────────────────
struct TimePage {
    volatile u32 seq;        // odd while kernel is updating; seqlock protocol
    volatile u32 flags;      // bit0 = TSC_UNSTABLE
    volatile u64 tsc_base;
    volatile u64 ns_base;    // monotonic ns when tsc_base was sampled
    volatile u32 mult;       // ns = ns_base + (u128)(tsc-tsc_base)*mult >> shift
    volatile u32 shift;
    volatile u64 wall_ns_base; // wall-clock ns at ns_base
};

#define TIMEPAGE_FLAG_TSC_UNSTABLE  (1u << 0)

// AT_AERO_TIMEPAGE is defined in abi/aero_abi.h as 0x7004

// ── Kernel interface ──────────────────────────────────────────────────────
namespace timepage {

// wall_origin_ns: Unix-epoch ns (UTC) at monotonic time 0, from the RTC (0 = unknown).
void init(u64 tsc_hz, bool tsc_unstable, u64 wall_origin_ns);

// Monotonic ns since init computed from the page itself (seqlock read), exactly
// as the libc does; used by kclock when the TSC is trusted.
u64 mono_ns();

// Called from the timer tick (scheduler_timer_tick) to refresh the page.
void update();

// Physical address of the global timepage (mapped read-only into each proc)
paddr_t phys();

} // namespace timepage
