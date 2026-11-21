// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — kernel clocks (spec 3.3, 3.5)
//
//  * Monotonic clock: the TSC (through the TimePage) normally; the ACPI PM
//    timer when the TSC is unstable (spec 0.5, D31), which is the TIME_NOW
//    fallback path.
//  * Wall clock: the CMOS RTC read once at boot, then advanced by the
//    monotonic clock.
//
// Both share one origin, "init time", so the TimePage and TIME_NOW agree and a
// process that switches from the TimePage to TIME_NOW sees no jump.
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <aero/types.h>

namespace kclock {

// Call once, after acpi::init() and TSC calibration, immediately before
// timepage::init(). Reads the RTC and, if the TSC is unstable, arms the PM timer.
void init(u64 tsc_hz, bool tsc_unstable);

// Unix-epoch nanoseconds (UTC) at the monotonic origin; 0 if the RTC could not
// be read (wall clock then counts from boot).
u64 wall_origin_ns();

// Called from the 4 ms scheduler tick on CPU 0. Keeps the PM timer's 24-bit
// counter from wrapping unseen (it wraps every ~4.7 s). No-op otherwise.
void tick();

// Monotonic nanoseconds since init, and Unix-epoch nanoseconds (UTC).
u64 mono_ns();
u64 wall_ns();

} // namespace kclock
