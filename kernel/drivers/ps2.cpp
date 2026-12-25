// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — PS/2 keyboard Tier 1 driver (§2.3)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include "ps2.h"
#include "../core/acpi.h"
#include "../core/apic.h"
#include "../core/kclock.h"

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

static constexpr u8 PS2_STATUS_OBF  = (1 << 0);  // output buffer full
static constexpr u8 PS2_STATUS_IBF  = (1 << 1);  // input buffer full
static constexpr u8 PS2_STATUS_AUXB = (1 << 5);  // byte belongs to aux mouse

// ── Unified HID InputEvent Queue (M4, §14) ────────────────────────────────
static constexpr u32 IN_Q_SIZE = 256;
static aero_abi::AeroInputEvent in_q[IN_Q_SIZE];
static u32 in_head = 0;
static u32 in_tail = 0;
static IrqSpinlock in_lock;

void push_input_event(const aero_abi::AeroInputEvent &ev) {
    IrqSpinlockGuard g(in_lock);
    u32 next = (in_head + 1) & (IN_Q_SIZE - 1);
    if (next == in_tail) return; // full
    in_q[in_head] = ev;
    in_head = next;
}

bool pop_input_event(aero_abi::AeroInputEvent *out) {
    if (!out) return false;
    IrqSpinlockGuard g(in_lock);
    if (in_tail == in_head) return false;
    *out = in_q[in_tail];
    in_tail = (in_tail + 1) & (IN_Q_SIZE - 1);
    return true;
}

bool has_input_event() {
    IrqSpinlockGuard g(in_lock);
    return in_tail != in_head;
}

static void emit_ev(u16 type, u16 code, i32 value, u32 dev_id, u32 flags = 0) {
    aero_abi::AeroInputEvent ev = {};
    ev.timestamp_ns = kclock::mono_ns();
    ev.type         = type;
    ev.code         = code;
    ev.value        = value;
    ev.dev_id       = dev_id;
    ev.flags        = flags;
    push_input_event(ev);
}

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
    u8 st = inb(PS2_STATUS);
    if (!(st & PS2_STATUS_OBF)) return;
    if (st & PS2_STATUS_AUXB) { mouse_irq_handler(); return; }

    u8 sc = inb(PS2_DATA);

    if (sc == 0xE0) { extended_key = true; return; }

    bool release = (sc & 0x80) != 0;
    u8   make    = sc & 0x7F;
    u16  keycode = extended_key ? (u16)(0xE000u | make) : (u16)make;
    extended_key = false;

    emit_ev(aero_abi::INPUT_KEY, keycode, release ? 0 : 1, 0);
    emit_ev(aero_abi::INPUT_SYN, 0, 0, 0);

    if (keycode >= 0xE000u) return;

    // Track modifiers for ASCII console ring
    if (make == 0x2A || make == 0x36) { shift_held   = !release; return; }  // LShift, RShift
    if (make == 0x3A && !release)     { capslock_on  = !capslock_on; return; } // CapsLock toggle

    if (release) return;

    if (make >= 0x59) return;
    u8 ascii = sc1_to_ascii[make];
    if (ascii) ring_push(apply_shift(make, ascii));
}

// ── PS/2 Auxiliary Mouse (IRQ 12 -> 0xEC, IntelliMouse wheel support, M4) ─
static u8   m_pkt[4];
static u8   m_idx      = 0;
static bool m_has_wheel = false;
static u8   m_prev_btn = 0;

static void wait_ibf() {
    for (int i = 0; i < 10000; i++) {
        if (!(inb(PS2_STATUS) & PS2_STATUS_IBF)) return;
        io_wait();
    }
}

static bool wait_obf() {
    for (int i = 0; i < 10000; i++) {
        if (inb(PS2_STATUS) & PS2_STATUS_OBF) return true;
        io_wait();
    }
    return false;
}

static void mouse_write(u8 val) {
    wait_ibf();
    outb(PS2_CMD, 0xD4);
    wait_ibf();
    outb(PS2_DATA, val);
}

static u8 mouse_read() {
    return wait_obf() ? inb(PS2_DATA) : 0;
}

void mouse_irq_handler() {
    u8 st = inb(PS2_STATUS);
    if (!(st & PS2_STATUS_OBF)) return;
    u8 b = inb(PS2_DATA);

    if (m_idx == 0 && !(b & 0x08)) return; // resync on always-1 sync bit
    m_pkt[m_idx++] = b;
    u8 expected = m_has_wheel ? 4 : 3;
    if (m_idx < expected) return;
    m_idx = 0;

    u8 hdr = m_pkt[0];
    if (hdr & 0xC0) return; // X/Y overflow

    i32 dx = (i32)m_pkt[1] - ((hdr & 0x10) ? 256 : 0);
    i32 dy = -((i32)m_pkt[2] - ((hdr & 0x20) ? 256 : 0)); // screen Y is top-down
    i32 dz = 0;
    if (m_has_wheel) {
        i8 w = (i8)(m_pkt[3] & 0x0F);
        if (w & 0x08) w |= (i8)0xF0;
        dz = -(i32)w;
    }

    if (dx != 0) emit_ev(aero_abi::INPUT_REL_MOVE, 0, dx, 1);
    if (dy != 0) emit_ev(aero_abi::INPUT_REL_MOVE, 1, dy, 1);
    if (dz != 0) emit_ev(aero_abi::INPUT_WHEEL, 0, dz, 1);

    u8 btns = hdr & 0x07;
    u8 diff = btns ^ m_prev_btn;
    if (diff & 0x01) emit_ev(aero_abi::INPUT_BUTTON, aero_abi::BTN_LEFT,   (btns & 1) ? 1 : 0, 1);
    if (diff & 0x02) emit_ev(aero_abi::INPUT_BUTTON, aero_abi::BTN_RIGHT,  (btns & 2) ? 1 : 0, 1);
    if (diff & 0x04) emit_ev(aero_abi::INPUT_BUTTON, aero_abi::BTN_MIDDLE, (btns & 4) ? 1 : 0, 1);
    m_prev_btn = btns;
    emit_ev(aero_abi::INPUT_SYN, 0, 0, 1);
}

// ── Init ─────────────────────────────────────────────────────────────────
void init() {
    for (int i = 0; i < 16; i++) {
        if (!(inb(PS2_STATUS) & PS2_STATUS_OBF)) break;
        (void)inb(PS2_DATA);
        io_wait();
    }

    acpi::ioapic_set_irq(1,  PS2_VECTOR,       0, false, false);
    acpi::ioapic_set_irq(12, PS2_MOUSE_VECTOR, 0, false, false);

    // Enable keyboard scanning
    wait_ibf();
    outb(PS2_DATA, 0xF4);
    (void)mouse_read();

    // Enable PS/2 auxiliary port + IRQ 12 in controller config
    wait_ibf(); outb(PS2_CMD, 0xA8);
    wait_ibf(); outb(PS2_CMD, 0x20);
    u8 cfg = mouse_read();
    cfg = (u8)((cfg | 0x03) & ~0x20); // enable IRQ1+IRQ12, clear aux clock disable
    wait_ibf(); outb(PS2_CMD, 0x60);
    wait_ibf(); outb(PS2_DATA, cfg);

    // Reset/defaults + IntelliMouse scroll probe (200, 100, 80 -> ID=3)
    mouse_write(0xF6); (void)mouse_read();
    const u8 probe[6] = {0xF3, 200, 0xF3, 100, 0xF3, 80};
    for (u8 c : probe) { mouse_write(c); (void)mouse_read(); }
    mouse_write(0xF2); (void)mouse_read();
    u8 dev_id = mouse_read();
    m_has_wheel = (dev_id == 3 || dev_id == 4);

    mouse_write(0xF4); (void)mouse_read();

    console::printf("[ps2] keyboard (IRQ1->0x%x) + mouse (IRQ12->0x%x, wheel=%s) ready\n",
                    PS2_VECTOR, PS2_MOUSE_VECTOR, m_has_wheel ? "yes" : "no");
}

} // namespace ps2
