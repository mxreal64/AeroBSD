// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — inputd (Tier S Seat & Unified HID Input Daemon, §14 M4)
// Opens CapType::INPUT_DEVICE via OP_INPUT_OPEN, drains AeroInputEvent
// batches via OP_READ / OP_POLL, maintains pointer coordinates & key modifiers,
// and exposes IPC service "input/seat0" for displayd / clients.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
#include "../abi/aero_abi.h"

using namespace aero_abi;

static inline u8 inb(u16 port) { u8 r; __asm__ volatile("inb %1,%0":"=a"(r):"Nd"(port)); return r; }
static inline void outb(u16 port, u8 v) { __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port)); }
static void write_str(const char *s) { for (; *s; s++) { while (!(inb(0x3F8+5)&0x20)){} outb(0x3F8,(u8)*s); } }
static void proc_exit(i32 c) { __asm__ volatile("syscall"::"a"(3ULL),"D"((u64)c):"rcx","r11","memory"); __builtin_unreachable(); }

struct Ring {
    u64 handle; RingHeader *hdr; SqEntry *sq; const CqEntry *cq;
    u32 sq_mask, cq_mask, cq_head;
};
static bool ring_setup(Ring *r, u64 handle, u64 base) {
    r->handle = handle; r->hdr = (RingHeader *)base;
    if (!r->hdr->sq_entries || (r->hdr->sq_entries & (r->hdr->sq_entries - 1))) return false;
    r->sq_mask = r->hdr->sq_entries - 1; r->cq_mask = r->hdr->cq_entries - 1;
    r->sq = (SqEntry *)(base + RING_SQ_OFF);
    r->cq = (const CqEntry *)(base + RING_SQ_OFF + (u64)r->hdr->sq_entries * sizeof(SqEntry));
    r->cq_head = 0; return true;
}
static inline i64 ring_enter(u64 h, u32 sub, u32 wait, u32 fl) {
    i64 ret; register u64 r10 __asm__("r10") = fl;
    __asm__ volatile("syscall":"=a"(ret):"0"(0ULL),"D"(h),"S"((u64)sub),"d"((u64)wait),"r"(r10):"rcx","r11","memory");
    return ret;
}
static i32 ring_call(Ring *r, const SqEntry &e, CqEntry *out) {
    u32 t = r->hdr->sq_tail; r->sq[t & r->sq_mask] = e;
    __atomic_store_n(&r->hdr->sq_tail, t + 1, __ATOMIC_RELEASE);
    ring_enter(r->handle, 1, 1, 0);
    CqEntry c;
    while (true) {
        u32 ct = __atomic_load_n(&r->hdr->cq_tail, __ATOMIC_ACQUIRE);
        if (r->cq_head != ct) {
            c = r->cq[r->cq_head & r->cq_mask];
            __atomic_store_n(&r->hdr->cq_head, ++r->cq_head, __ATOMIC_RELEASE);
            break;
        }
        ring_enter(r->handle, 0, 1, 0);
    }
    if (out) *out = c;
    return c.result;
}

struct SeatState {
    i32 x, y;
    u32 width, height;
    u32 buttons;
    u32 modifiers;
    u64 event_count;
};

static constexpr u8 sc1_unshifted[0x59] = {
    0, 27,'1','2','3','4','5','6','7','8','9','0','-','=','\b','\t',
    'q','w','e','r','t','y','u','i','o','p','[',']','\n',0,'a','s',
    'd','f','g','h','j','k','l',';','\'','`',0,'\\','z','x','c','v',
    'b','n','m',',','.','/',0,'*',0,' ',
};

static u8 translate_key(u16 code, bool shift) {
    if (code >= 0x59) return 0;
    u8 c = sc1_unshifted[code];
    if (!c || !shift) return c;
    if (c >= 'a' && c <= 'z') return (u8)(c - 32);
    static const char num_sh[10] = {')','!','@','#','$','%','^','&','*','('};
    if (c >= '0' && c <= '9') return (u8)num_sh[c - '0'];
    switch (c) {
        case '-': return '_'; case '=': return '+'; case '[': return '{'; case ']': return '}';
        case '\\': return '|'; case ';': return ':'; case '\'': return '"'; case '`': return '~';
        case ',': return '<'; case '.': return '>'; case '/': return '?';
    }
    return c;
}

static void drain_hw_input(Ring *ring, u64 input_cap, SeatState *seat,
                           AeroInputEvent *out_evs, u32 max_out, u32 *out_n) {
    *out_n = 0;
    if (!input_cap) return;
    AeroInputEvent raw[32];
    SqEntry re = {};
    re.opcode    = OP_READ;
    re.user_data = 0x1D01;
    re.handle    = input_cap;
    re.arg0      = (u64)raw;
    re.arg1      = sizeof(raw);
    CqEntry rc = {};
    if (ring_call(ring, re, &rc) <= 0) return;

    u32 cnt = (u32)(rc.value / (i64)sizeof(AeroInputEvent));
    for (u32 i = 0; i < cnt; i++) {
        const AeroInputEvent &ev = raw[i];
        seat->event_count++;
        if (ev.type == INPUT_REL_MOVE) {
            if (ev.code == 0) {
                seat->x += ev.value;
                if (seat->x < 0) seat->x = 0;
                if (seat->x >= (i32)seat->width) seat->x = (i32)seat->width - 1;
            } else if (ev.code == 1) {
                seat->y += ev.value;
                if (seat->y < 0) seat->y = 0;
                if (seat->y >= (i32)seat->height) seat->y = (i32)seat->height - 1;
            }
        } else if (ev.type == INPUT_ABS_MOVE) {
            if (ev.code == 0) seat->x = (i32)(((u64)ev.value * seat->width) / 32768ULL);
            if (ev.code == 1) seat->y = (i32)(((u64)ev.value * seat->height) / 32768ULL);
        } else if (ev.type == INPUT_BUTTON) {
            u32 mask = (ev.code == BTN_LEFT) ? 1U : (ev.code == BTN_RIGHT ? 2U : (ev.code == BTN_MIDDLE ? 4U : 0U));
            if (ev.value) seat->buttons |= mask; else seat->buttons &= ~mask;
        } else if (ev.type == INPUT_KEY) {
            if (ev.code == 0x2A || ev.code == 0x36) { if (ev.value) seat->modifiers |= 1; else seat->modifiers &= ~1U; }
            if (ev.code == 0x1D) { if (ev.value) seat->modifiers |= 2; else seat->modifiers &= ~2U; }
            if (ev.code == 0x38) { if (ev.value) seat->modifiers |= 4; else seat->modifiers &= ~4U; }
            AeroInputEvent cooked = ev;
            if (ev.value && !(seat->modifiers & 2)) {
                u8 ch = translate_key(ev.code, (seat->modifiers & 1) != 0);
                if (ch) cooked.flags = ch; // cooked ASCII hint in low byte
            }
            if (*out_n < max_out) out_evs[(*out_n)++] = cooked;
            continue;
        }
        if (*out_n < max_out && ev.type != INPUT_SYN) out_evs[(*out_n)++] = ev;
    }
}

extern "C" void inputd_main(const u64 *sp) {
    write_str("[inputd] started\n");
    u64 rh = 0, rb = 0;
    const u64 *p = sp + 1 + sp[0] + 1;
    while (*p) p++;
    p++;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_AERO_RING)    rh = p[1];
        if (p[0] == AT_AERO_RINGMEM) rb = p[1];
    }
    Ring ring;
    if (!rh || !rb || !ring_setup(&ring, rh, rb)) proc_exit(1);

    u64 input_cap = 0;
    {
        SqEntry ie = {}; ie.opcode = OP_INPUT_OPEN; ie.user_data = 1;
        CqEntry ic = {};
        if (ring_call(&ring, ie, &ic) == 0) input_cap = (u64)ic.value;
    }

    static constexpr char SVC_NAME[] = "input/seat0";
    u64 svc_handle = 0;
    {
        SqEntry se = {}; se.opcode = OP_SVC_REGISTER; se.user_data = 2;
        se.arg0 = (u64)SVC_NAME; se.arg1 = sizeof(SVC_NAME) - 1;
        CqEntry sc = {};
        if (ring_call(&ring, se, &sc) == 0) svc_handle = (u64)sc.value;
    }

    write_str(input_cap && svc_handle
              ? "[inputd] unified HID seat \"input/seat0\" ready (PS/2 kbd+mouse + USB HID)\n"
              : "[inputd] WARN: input seat degraded\n");

    SeatState seat = { 640, 400, 1280, 800, 0, 0, 0 };
    static u8 req[64];
    static struct {
        i32 x, y;
        u32 buttons, modifiers;
        u32 count;
        u32 _pad;
        AeroInputEvent events[32];
    } __attribute__((packed)) resp;

    for (;;) {
        if (!svc_handle) { ring_enter(ring.handle, 0, 1, 0); continue; }
        SqEntry re = {}; re.opcode = OP_SVC_RECV; re.user_data = 10;
        re.handle = svc_handle; re.arg0 = (u64)req; re.arg1 = sizeof(req);
        CqEntry rc = {};
        i32 rlen = ring_call(&ring, re, &rc);
        if (rlen < 4) continue;

        u32 cmd = *(const u32 *)req;
        u32 resp_len = 4;
        i32 status = 0;
        if (cmd == 1) {
            // Poll seat events + return pointer state & up to 32 events
            if (rlen >= 12) {
                const u32 *dims = (const u32 *)(req + 4);
                if (dims[0] >= 320 && dims[1] >= 200) { seat.width = dims[0]; seat.height = dims[1]; }
            }
            u32 n = 0;
            drain_hw_input(&ring, input_cap, &seat, resp.events, 32, &n);
            resp.x         = seat.x;
            resp.y         = seat.y;
            resp.buttons   = seat.buttons;
            resp.modifiers = seat.modifiers;
            resp.count     = n;
            resp._pad      = (u32)seat.event_count;
            resp_len = (u32)(24 + n * sizeof(AeroInputEvent));
        } else {
            status = -22;
        }

        SqEntry rep = {}; rep.opcode = OP_SVC_RECV; rep.user_data = 11;
        rep.handle = svc_handle; rep.arg0 = (u64)&resp; rep.arg1 = resp_len;
        rep.arg2 = (u64)rc.value; rep.arg3 = (u64)(i64)status;
        ring_call(&ring, rep, nullptr);
    }
}

__asm__(".text\n.globl _start\n_start:\n xorl %ebp,%ebp\n movq %rsp,%rdi\n andq $-16,%rsp\n call inputd_main\n ud2\n");
