// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — PS/2 keyboard Tier 1 driver (§2.3)
// IRQ 1 → I/O APIC → vector 0xE1 → irq_dispatch → ps2_irq_handler()
// Scancode set 1 → ASCII ring buffer for console input.
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <aero/types.h>
#include "../../abi/aero_abi.h"

namespace ps2 {

void init();             // route IRQ 1 (kbd) + IRQ 12 (aux mouse)
void irq_handler();      // called from irq_dispatch for vector PS2_VECTOR
void mouse_irq_handler();// called from irq_dispatch for vector PS2_MOUSE_VECTOR

// Read one ASCII byte from the ring buffer (returns 0 if empty)
u8   getchar();

// Unified HID input queue (M4)
void push_input_event(const aero_abi::AeroInputEvent &ev);
bool pop_input_event(aero_abi::AeroInputEvent *out);
bool has_input_event();

// PS/2 IRQ vectors (I/O APIC)
static constexpr u8 PS2_VECTOR       = 0xE1;
static constexpr u8 PS2_MOUSE_VECTOR = 0xEC;

} // namespace ps2
