// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — PS/2 keyboard Tier 1 driver (§2.3)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include "ps2.h"
#include "../core/acpi.h"
#include "../core/apic.h"

namespace ps2 {

// ── I/O port helpers ─────────────────────────────────────────────────────
static inline u8 inb(u16 port) {
    u8 v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void outb(u16 port, u8 v) {
    __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port));
}
static inline void io_wait() { outb(0x80, 0); }

static constexpr u16 PS2_DATA   = 0x60;
static constexpr u16 PS2_STATUS = 0x64;
static constexpr u16 PS2_CMD    = 0x64;

static constexpr u8 PS2_STATUS_OBF = (1 << 0);  // output buffer full
static constexpr u8 PS2_STATUS_IBF = (1 << 1);  // input buffer full

// ── Scancode set 1 → ASCII (US QWERTY, unshifted) ───────────────────────
// Index = make-code (0x00–0x58). 0 = no ASCII representation.
static constexpr u8 sc1_to_ascii[0x59] = {
//  0     1     2     3     4     5     6     7     8     9     A     B     C     D     E     F
    0,    0,    '1',  '2',  '3',  '4',  '5',  '6',  '7',  '8',  '9',  '0',  '-',  '=',  '\b', '\t',
    'q',  'w',  'e',  'r',  't',  'y',  'u',  'i',  'o',  'p',  '[',  ']',  '\n', 0,    'a',  's',
    'd',  'f',  'g',  'h',  'j',  'k',  'l',  ';',  '\'', '`',  0,    '\\', 'z',  'x',  'c',  'v',
    'b',  'n',  'm',  ',',  '.',  '/',  0,    '*',  0,    ' ',  0,    0,    0,    0,    0,    0,
    0,    0,    0,    0,    0,    0,    0,    '7',  '8',  '9',  '-',  '4',  '5',  '6',  '+',  '1',
    '2',  '3',  '0',  '.',
};

// ── Ring buffer for key events (lock-free single-producer / single-consumer)
static constexpr u32 RING_SIZE = 256;  // must be power of 2
static volatile u8  ring_buf[RING_SIZE];
static volatile u32 ring_head = 0;  // producer (IRQ handler)
static volatile u32 ring_tail = 0;  // consumer (getchar)

static void ring_push(u8 ch) {
    u32 next = (__atomic_load_n(&ring_head, __ATOMIC_RELAXED) + 1) & (RING_SIZE - 1);
    if (next == __atomic_load_n(&ring_tail, __ATOMIC_RELAXED)) return; // full, drop
    ring_buf[__atomic_load_n(&ring_head, __ATOMIC_RELAXED)] = ch;
    __atomic_store_n(&ring_head, next, __ATOMIC_RELEASE);
}

u8 getchar() {
    u32 tail = __atomic_load_n(&ring_tail, __ATOMIC_ACQUIRE);
    if (tail == __atomic_load_n(&ring_head, __ATOMIC_RELAXED)) return 0;
    u8 ch = ring_buf[tail];
    __atomic_store_n(&ring_tail, (tail + 1) & (RING_SIZE - 1), __ATOMIC_RELEASE);
    return ch;
}

// ── Modifier state ───────────────────────────────────────────────────────
static bool shift_held   = false;
static bool capslock_on  = false;
static bool extended_key = false;  // 0xE0 prefix

static u8 apply_shift(u8 /*sc*/, u8 ascii) {
    if (!ascii) return 0;
    bool shifted = shift_held ^ (capslock_on && ascii >= 'a' && ascii <= 'z');
    if (!shifted) return ascii;
    // Simple upper / shifted-symbol map
    if (ascii >= 'a' && ascii <= 'z') return ascii - 32;
    static const char shift_sym[] = { ')','!','@','#','$','%','^','&','*','(' };
    if (ascii >= '0' && ascii <= '9') return shift_sym[ascii - '0'];
    switch (ascii) {
        case '-': return '_';  case '=': return '+';
        case '[': return '{';  case ']': return '}';
        case '\\': return '|'; case ';': return ':';
        case '\'': return '"'; case '`': return '~';
        case ',': return '<';  case '.': return '>';
        case '/': return '?';
    }
    return ascii;
}

void irq_handler() {
    // Always drain the output buffer; ignore if OBF is not set.
    if (!(inb(PS2_STATUS) & PS2_STATUS_OBF)) return;

    u8 sc = inb(PS2_DATA);

    if (sc == 0xE0) { extended_key = true; return; }

    bool release = (sc & 0x80) != 0;
    u8   make    = sc & 0x7F;

    if (extended_key) {
        // Handle extended keys (arrows, etc.) — for M1 we just ignore them
        extended_key = false;
        return;
    }

    // Track modifiers
    if (make == 0x2A || make == 0x36) { shift_held   = !release; return; }  // LShift, RShift
    if (make == 0x3A && !release)     { capslock_on  = !capslock_on; return; } // CapsLock toggle

    if (release) return;  // Key release: nothing to do for normal keys

    if (make >= 0x59) return;  // out of table range
    u8 ascii = sc1_to_ascii[make];
    if (ascii) ring_push(apply_shift(make, ascii));
}

// ── Init ─────────────────────────────────────────────────────────────────
void init() {
    // 1. Flush any stale data in the output buffer
    for (int i = 0; i < 16; i++) {
        if (!(inb(PS2_STATUS) & PS2_STATUS_OBF)) break;
        (void)inb(PS2_DATA);
        io_wait();
    }

    // 2. Route I/O APIC IRQ 1 → vector PS2_VECTOR on APIC 0, edge, active-high.
    //    Do this BEFORE enabling scanning: the keyboard answers 0xF4 with an ACK
    //    byte (0xFA) that sits in the output buffer until irq_handler() reads it.
    //    If the route is not live yet, the ACK's edge can be lost (edge-triggered
    //    lines are not re-delivered when the entry is unmasked later); the unread
    //    byte then keeps the output buffer full and stalls later keystrokes.
    acpi::ioapic_set_irq(1, PS2_VECTOR, 0, /*level=*/false, /*active_low=*/false);

    // 3. Enable scanning (command 0xF4)
    // Wait for input buffer clear
    for (int i = 0; i < 1000; i++) {
        if (!(inb(PS2_STATUS) & PS2_STATUS_IBF)) break;
        io_wait();
    }
    outb(PS2_DATA, 0xF4);
    io_wait();

    console::puts("[ps2] keyboard ready\n");
}

} // namespace ps2
