// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — PS/2 keyboard Tier 1 driver (§2.3)
// IRQ 1 → I/O APIC → vector 0xE1 → irq_dispatch → ps2_irq_handler()
// Scancode set 1 → ASCII ring buffer for console input.
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <aero/types.h>

namespace ps2 {

void init();             // route IRQ 1, flush controller
void irq_handler();      // called from irq_dispatch for vector PS2_VECTOR

// Read one ASCII byte from the ring buffer (returns 0 if empty)
u8   getchar();

// PS/2 IRQ vector (I/O APIC delivers it here)
static constexpr u8 PS2_VECTOR = 0xE1;

} // namespace ps2
