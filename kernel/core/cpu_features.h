#pragma once
#include <aero/types.h>

void cpu_enable_features();
void cpu_setup_syscall();
bool cpu_has_cet_ss();
bool cpu_has_cet_ibt();
bool cpu_has_pks();
u32  cpu_microcode_rev();
