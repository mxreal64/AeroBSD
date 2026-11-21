#pragma once
#include <aero/types.h>

// Called once during boot (§2.8) — reads CPUID/MSRs, builds and logs the
// mitigation table, applies retpoline-vs-eIBRS patching, sets taint bits.
void mitigation_table_init();
void mitigation_table_init_ap();   // per-CPU MSR state; call on every AP
