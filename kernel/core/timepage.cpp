// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — TimePage implementation (§3.3)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/pmm.h>
#include <aero/console.h>
#include "timepage.h"
#include "vm.h"

// rdtsc helper (also in apic.cpp; redeclare here)
static inline u64 tp_rdtsc() {
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

namespace timepage {

static paddr_t s_phys = 0;
static TimePage *s_tp  = nullptr;
static u64 s_tsc_hz    = 0;

// ── Compute mult/shift from tsc_hz ──────────────────────────────────────
// ns = tsc_cycles * (10^9 / tsc_hz)  = tsc_cycles * mult >> shift
// Closed-form: pick shift=32, then mult = round(2^32 * 1e9 / tsc_hz).
// If mult overflows u32 (tsc_hz < ~1 GHz), clamp — for M1 that's fine.
static void compute_mult_shift(u64 tsc_hz, u32 &mult, u32 &shift) {
    if (tsc_hz == 0) { mult = 1000; shift = 0; return; }
    // ns = (delta * mult) >> shift, so mult = 1e9 * 2^shift / tsc_hz.
    // 1e9 * 2^32 = 4.3e18 fits in a u64 (max 1.8e19), so this is an ordinary
    // 64-bit divide: no 128-bit division is needed. Take the largest shift <= 32
    // for which mult still fits in 32 bits (shift 32 works for any tsc_hz >= ~1 GHz;
    // slower clocks drop to a smaller shift). The old shift=20 gave mult ~ 2.8e5
    // for a 3.7 GHz TSC, i.e. ~3.5 ppm of rounding error (about 0.3 s per day);
    // shift=32 brings that down by ~4000x. The multiply itself is done in 128 bits
    // in update() and by the libc reader (spec 3.3), so a larger shift cannot overflow.
    u32 s = 32;
    u64 m = (1000000000ULL << s) / tsc_hz;
    while (m > 0xFFFFFFFFULL && s > 0) { s--; m = (1000000000ULL << s) / tsc_hz; }
    mult  = (u32)m;
    shift = s;
}

void init(u64 tsc_hz, bool tsc_unstable, u64 wall_origin_ns) {
    s_tsc_hz = tsc_hz;

    // Allocate one physical page (order 0) for the timepage
    s_phys = pmm::alloc_pages(0);
    if (!s_phys) {
        console::puts("[timepage] WARNING: failed to allocate timepage\n");
        return;
    }

    s_tp = (TimePage *)phys_to_virt(s_phys);
    __builtin_memset(s_tp, 0, PAGE_SIZE);

    u32 mult, shift;
    compute_mult_shift(tsc_hz, mult, shift);

    // Initial fill — no seqlock needed here (not yet exposed to users)
    s_tp->seq          = 0;
    s_tp->flags        = tsc_unstable ? TIMEPAGE_FLAG_TSC_UNSTABLE : 0;
    s_tp->tsc_base     = tp_rdtsc();
    s_tp->ns_base      = 0;
    s_tp->mult         = mult;
    s_tp->shift        = shift;
    s_tp->wall_ns_base = wall_origin_ns;   // wall time at ns_base == 0 (RTC read by kclock::init)

    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    console::printf("[timepage] phys=0x%lx mult=%u shift=%u tsc_hz=%lu\n",
                    s_phys, mult, shift, tsc_hz);
}

void update() {
    if (!s_tp) return;

    // Begin seqlock write: set seq to odd
    u32 seq = s_tp->seq + 1;
    __atomic_store_n(&s_tp->seq, seq, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);

    u64 now_tsc = tp_rdtsc();
    // Monotonic ns since boot
    // ns = ns_base + ((now_tsc - tsc_base) * mult) >> shift
    // We update tsc_base = now_tsc, ns_base = current_ns (rolling)
    u64 delta = now_tsc - s_tp->tsc_base;
    u64 ns_delta = (u64)(((unsigned __int128)delta * s_tp->mult) >> s_tp->shift);
    u64 new_ns_base = s_tp->ns_base + ns_delta;

    s_tp->ns_base  = new_ns_base;
    s_tp->tsc_base = now_tsc;
    // wall_ns_base is wall time at ns_base, so it advances by the same delta.
    s_tp->wall_ns_base = s_tp->wall_ns_base + ns_delta;

    __atomic_thread_fence(__ATOMIC_RELEASE);
    // End seqlock: set seq to even
    __atomic_store_n(&s_tp->seq, seq + 1, __ATOMIC_RELEASE);
}

u64 mono_ns() {
    if (!s_tp) return 0;
    for (;;) {
        u32 s1 = __atomic_load_n(&s_tp->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1) { pause(); continue; }          // update in progress
        u64 tsc_base = s_tp->tsc_base;
        u64 ns_base  = s_tp->ns_base;
        u32 mult     = s_tp->mult;
        u32 shift    = s_tp->shift;
        u64 now      = tp_rdtsc();
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s_tp->seq, __ATOMIC_RELAXED) != s1) continue;
        // An AP's TSC can read slightly behind the BSP's tsc_base; never go backwards.
        u64 delta = now > tsc_base ? now - tsc_base : 0;
        return ns_base + (u64)(((unsigned __int128)delta * mult) >> shift);
    }
}

paddr_t phys() { return s_phys; }

} // namespace timepage
