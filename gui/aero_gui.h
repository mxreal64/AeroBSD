// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Real Desktop GUI Client Toolkit (gui/aero_gui.h, §15 M4)
// Shared-memory Wayland-style MemObject window client for standalone ELF apps.
// ──────────────────────────────────────────────────────────────────────────
#pragma once

#include <stdint.h>
#include "../abi/aero_abi.h"
#include "../abi/aero_font8x16.h"
#include "../abi/aero_gui_proto.h"

extern "C" void *memset(void *dst, int c, unsigned long n) {
    uint8_t *p = (uint8_t *)dst;
    for (unsigned long i = 0; i < n; i++) p[i] = (uint8_t)c;
    return dst;
}
extern "C" void *memcpy(void *dst, const void *src, unsigned long n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (unsigned long i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

namespace gui {

using namespace aero_abi;
using namespace aero_gui;

struct Ring {
    u64 handle;
    RingHeader *hdr;
    SqEntry *sq;
    const CqEntry *cq;
    u32 sq_mask, cq_mask, cq_head;
};

static inline bool ring_setup(Ring *r, u64 handle, u64 base) {
    r->handle = handle;
    r->hdr = (RingHeader *)base;
    if (!r->hdr->sq_entries || (r->hdr->sq_entries & (r->hdr->sq_entries - 1))) return false;
    r->sq_mask = r->hdr->sq_entries - 1;
    r->cq_mask = r->hdr->cq_entries - 1;
    r->sq = (SqEntry *)(base + RING_SQ_OFF);
    r->cq = (const CqEntry *)(base + RING_SQ_OFF + (u64)r->hdr->sq_entries * sizeof(SqEntry));
    r->cq_head = 0;
    return true;
}

static inline i64 ring_enter(u64 h, u32 sub, u32 wait, u32 fl) {
    i64 ret;
    register u64 r10 __asm__("r10") = fl;
    __asm__ volatile("syscall" : "=a"(ret) : "0"(0ULL), "D"(h), "S"((u64)sub), "d"((u64)wait), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

static inline i32 ring_call(Ring *r, const SqEntry &e, CqEntry *out = nullptr) {
    u32 t = r->hdr->sq_tail;
    r->sq[t & r->sq_mask] = e;
    __atomic_store_n(&r->hdr->sq_tail, t + 1, __ATOMIC_RELEASE);
    ring_enter(r->handle, 1, 1, 0);
    CqEntry c;
    for (;;) {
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

[[noreturn]] static inline void proc_exit(i32 code) {
    __asm__ volatile("syscall" :: "a"(3ULL), "D"((u64)code) : "rcx", "r11", "memory");
    __builtin_unreachable();
}

static inline void sleep_ms(Ring *r, u64 ms) {
    SqEntry ne = {}; ne.opcode = OP_TIME_NOW; ne.user_data = 0xE001;
    CqEntry nc = {};
    if (ring_call(r, ne, &nc) == 0 && nc.value > 0) {
        SqEntry te = {}; te.opcode = OP_TIMEOUT; te.user_data = 0xE002;
        te.arg0 = (u64)nc.value + ms * 1000000ULL;
        ring_call(r, te, nullptr);
    }
}

static inline u32 slen(const char *s) { u32 n = 0; while (s[n]) n++; return n; }
static inline bool seq(const char *a, const char *b) { while (*a && *b && *a == *b) { a++; b++; } return *a == *b; }
static inline void scopy(char *d, const char *s, u32 max) {
    u32 i = 0; for (; i + 1 < max && s[i]; i++) d[i] = s[i]; d[i] = '\0';
}
static inline void sappend(char *d, const char *s, u32 max) {
    u32 i = slen(d); for (u32 j = 0; i + 1 < max && s[j]; j++) d[i++] = s[j]; d[i] = '\0';
}
static inline void u64_to_str(u64 v, char *out, u32 max) {
    char tmp[24]; int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v && n < 22) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    u32 i = 0;
    while (n > 0 && i + 1 < max) out[i++] = tmp[--n];
    out[i] = '\0';
}
static inline void i64_to_str(i64 v, char *out, u32 max) {
    if (v < 0 && max > 2) { out[0] = '-'; u64_to_str((u64)(-v), out + 1, max - 1); }
    else u64_to_str((u64)v, out, max);
}

// ── Shared-Memory Compositor Window Client ─────────────────────────────────
struct Window {
    Ring     ring;
    u64      comp_cap;
    u64      mo_cap;
    u32     *pixels; // 0x00RRGGBB stride SURF_STRIDE_PX
    i32      win_id;
    u32      w, h;
    u64      timepage_va;
    bool     alive;

    bool init(const u64 *sp, const char *title, u32 width, u32 height,
              i32 x = -1, i32 y = -1, u32 flags = WIN_RESIZABLE) {
        u64 rh = 0, rb = 0, tp = 0;
        const u64 *p = sp + 1 + sp[0] + 1;
        while (*p) p++;
        p++;
        for (; p[0] != AT_NULL; p += 2) {
            if (p[0] == AT_AERO_RING)     rh = p[1];
            if (p[0] == AT_AERO_RINGMEM)  rb = p[1];
            if (p[0] == AT_AERO_TIMEPAGE) tp = p[1];
        }
        timepage_va = tp;
        if (!rh || !rb || !ring_setup(&ring, rh, rb)) return false;

        // 1. Allocate ARGB32 MemObject backing store
        SqEntry mo = {}; mo.opcode = OP_MEM_OBJECT_CREATE; mo.user_data = 0xA01;
        mo.arg0 = SURF_BYTES;
        CqEntry mc = {};
        if (ring_call(&ring, mo, &mc) < 0 || !mc.value) return false;
        mo_cap = (u64)mc.value;

        // 2. Map RW into client address space
        SqEntry mp = {}; mp.opcode = OP_MEM_MAP; mp.user_data = 0xA02;
        mp.handle = mo_cap; mp.arg1 = SURF_BYTES; mp.arg2 = 2; // RW
        CqEntry mpc = {};
        if (ring_call(&ring, mp, &mpc) < 0 || !mpc.value) return false;
        pixels = (u32 *)mpc.value;

        // 3. Connect to ui/compositor (retry briefly during boot)
        comp_cap = 0;
        for (int i = 0; i < 80 && !comp_cap; i++) {
            SqEntry ce = {}; ce.opcode = OP_SVC_CONNECT; ce.user_data = 0xA03;
            ce.arg0 = (u64)COMPOSITOR_SVC; ce.arg1 = slen(COMPOSITOR_SVC); ce.arg2 = 1;
            CqEntry cc = {};
            if (ring_call(&ring, ce, &cc) == 0 && cc.value) comp_cap = (u64)cc.value;
            else sleep_ms(&ring, 5);
        }
        if (!comp_cap) return false;

        // 4. Transfer MemObject capability via SQE_CAP_TRANSFER
        CompReq req = {};
        req.cmd = CMD_WIN_CREATE; req.w = width; req.h = height;
        req.flags = flags; req.stride_px = SURF_STRIDE_PX;
        req.x = x; req.y = y;
        scopy(req.text, title, sizeof(req.text));
        CompResp resp = {};
        SqEntry sc = {}; sc.opcode = OP_SVC_CALL; sc.user_data = 0xA04;
        sc.flags = SQE_CAP_TRANSFER; sc.handle = comp_cap; sc.offset = mo_cap;
        sc.arg0 = (u64)&req; sc.arg1 = sizeof(req);
        sc.arg2 = (u64)&resp; sc.arg3 = sizeof(resp);
        CqEntry scc = {};
        if (ring_call(&ring, sc, &scc) != 0 || resp.status < 0) return false;

        win_id = resp.win_id;
        w = resp.w ? resp.w : width;
        h = resp.h ? resp.h : height;
        alive = true;
        return true;
    }

    void commit() {
        if (!alive) return;
        CompReq req = {}; req.cmd = CMD_WIN_COMMIT; req.win_id = win_id;
        req.w = w; req.h = h;
        CompResp resp = {};
        SqEntry sc = {}; sc.opcode = OP_SVC_CALL; sc.user_data = 0xA05; sc.handle = comp_cap;
        sc.arg0 = (u64)&req; sc.arg1 = sizeof(req); sc.arg2 = (u64)&resp; sc.arg3 = sizeof(resp);
        ring_call(&ring, sc, nullptr);
    }

    u32 poll_events(GuiEvent *out, u32 max_n) {
        if (!alive) return 0;
        CompReq req = {}; req.cmd = CMD_WIN_POLL_EVT; req.win_id = win_id;
        CompResp resp = {};
        SqEntry sc = {}; sc.opcode = OP_SVC_CALL; sc.user_data = 0xA06; sc.handle = comp_cap;
        sc.arg0 = (u64)&req; sc.arg1 = sizeof(req); sc.arg2 = (u64)&resp; sc.arg3 = sizeof(resp);
        if (ring_call(&ring, sc, nullptr) != 0 || resp.status < 0) return 0;
        u32 n = resp.count < max_n ? resp.count : max_n;
        for (u32 i = 0; i < n; i++) out[i] = resp.evts[i];
        return n;
    }

    void set_title(const char *t) {
        CompReq req = {}; req.cmd = CMD_WIN_SET_TITLE; req.win_id = win_id;
        scopy(req.text, t, sizeof(req.text));
        CompResp resp = {};
        SqEntry sc = {}; sc.opcode = OP_SVC_CALL; sc.user_data = 0xA07; sc.handle = comp_cap;
        sc.arg0 = (u64)&req; sc.arg1 = sizeof(req); sc.arg2 = (u64)&resp; sc.arg3 = sizeof(resp);
        ring_call(&ring, sc, nullptr);
    }

    void launch_app(const char *bin_path) {
        CompReq req = {}; req.cmd = CMD_LAUNCH_APP;
        scopy(req.text, bin_path, sizeof(req.text));
        CompResp resp = {};
        SqEntry sc = {}; sc.opcode = OP_SVC_CALL; sc.user_data = 0xA08; sc.handle = comp_cap;
        sc.arg0 = (u64)&req; sc.arg1 = sizeof(req); sc.arg2 = (u64)&resp; sc.arg3 = sizeof(resp);
        ring_call(&ring, sc, nullptr);
    }

    void set_clip(const char *s) {
        CompReq req = {}; req.cmd = CMD_SET_CLIP;
        scopy(req.text, s, sizeof(req.text));
        CompResp resp = {};
        SqEntry sc = {}; sc.opcode = OP_SVC_CALL; sc.user_data = 0xA09; sc.handle = comp_cap;
        sc.arg0 = (u64)&req; sc.arg1 = sizeof(req); sc.arg2 = (u64)&resp; sc.arg3 = sizeof(resp);
        ring_call(&ring, sc, nullptr);
    }

    bool get_clip(char *out, u32 max_n) {
        CompReq req = {}; req.cmd = CMD_GET_CLIP;
        CompResp resp = {};
        SqEntry sc = {}; sc.opcode = OP_SVC_CALL; sc.user_data = 0xA0A; sc.handle = comp_cap;
        sc.arg0 = (u64)&req; sc.arg1 = sizeof(req); sc.arg2 = (u64)&resp; sc.arg3 = sizeof(resp);
        if (ring_call(&ring, sc, nullptr) != 0 || resp.status < 0 || !resp.text[0]) return false;
        scopy(out, resp.text, max_n);
        return true;
    }

    void destroy() {
        if (!alive) return;
        alive = false;
        CompReq req = {}; req.cmd = CMD_WIN_DESTROY; req.win_id = win_id;
        CompResp resp = {};
        SqEntry sc = {}; sc.opcode = OP_SVC_CALL; sc.user_data = 0xA0B; sc.handle = comp_cap;
        sc.arg0 = (u64)&req; sc.arg1 = sizeof(req); sc.arg2 = (u64)&resp; sc.arg3 = sizeof(resp);
        ring_call(&ring, sc, nullptr);
    }

    // ── Canvas Drawing Primitives (8x16 crisp glyphs) ──────────────────────
    void clear(u32 rgb) { fill_rect(0, 0, (i32)w, (i32)h, rgb); }

    void fill_rect(i32 x, i32 y, i32 rw, i32 rh, u32 rgb) {
        if (rw <= 0 || rh <= 0) return;
        i32 x0 = x < 0 ? 0 : x, y0 = y < 0 ? 0 : y;
        i32 x1 = (x + rw > (i32)w) ? (i32)w : (x + rw);
        i32 y1 = (y + rh > (i32)h) ? (i32)h : (y + rh);
        for (i32 yy = y0; yy < y1; yy++) {
            u32 *row = pixels + (u32)yy * SURF_STRIDE_PX;
            for (i32 xx = x0; xx < x1; xx++) row[xx] = rgb;
        }
    }

    void draw_rect(i32 x, i32 y, i32 rw, i32 rh, u32 rgb) {
        fill_rect(x, y, rw, 1, rgb);
        fill_rect(x, y + rh - 1, rw, 1, rgb);
        fill_rect(x, y, 1, rh, rgb);
        fill_rect(x + rw - 1, y, 1, rh, rgb);
    }

    void fill_rounded_rect(i32 x, i32 y, i32 rw, i32 rh, u32 rgb) {
        if (rw < 4 || rh < 4) { fill_rect(x, y, rw, rh, rgb); return; }
        fill_rect(x + 2, y, rw - 4, 1, rgb);
        fill_rect(x + 1, y + 1, rw - 2, 1, rgb);
        fill_rect(x, y + 2, rw, rh - 4, rgb);
        fill_rect(x + 1, y + rh - 2, rw - 2, 1, rgb);
        fill_rect(x + 2, y + rh - 1, rw - 4, 1, rgb);
    }

    void draw_char(i32 x, i32 y, char ch, u32 rgb) {
        if ((u8)ch < 32 || (u8)ch > 126) ch = ' ';
        const uint8_t *g = aero_font::FONT8X16[(u8)ch - 32];
        for (i32 r = 0; r < 16; r++) {
            i32 py = y + r;
            if (py < 0 || py >= (i32)h) continue;
            uint8_t bits = g[r];
            u32 *row = pixels + (u32)py * SURF_STRIDE_PX;
            for (i32 c = 0; c < 8; c++) {
                if (!(bits & (0x80u >> c))) continue;
                i32 px = x + c;
                if (px >= 0 && px < (i32)w) row[px] = rgb;
            }
        }
    }

    void draw_text(i32 x, i32 y, const char *s, u32 rgb) {
        for (i32 i = 0; s[i]; i++) draw_char(x + i * 8, y, s[i], rgb);
    }

    void draw_button(i32 x, i32 y, i32 rw, i32 rh, const char *lbl, u32 bg, u32 border, u32 fg) {
        fill_rounded_rect(x, y, rw, rh, bg);
        fill_rect(x + 2, y, rw - 4, 1, border);
        fill_rect(x + 2, y + rh - 1, rw - 4, 1, border);
        fill_rect(x, y + 2, 1, rh - 4, border);
        fill_rect(x + rw - 1, y + 2, 1, rh - 4, border);
        i32 tw = (i32)slen(lbl) * 8;
        draw_text(x + (rw - tw) / 2, y + (rh - 16) / 2, lbl, fg);
    }

    static bool hit(i32 px, i32 py, i32 rx, i32 ry, i32 rw, i32 rh) {
        return px >= rx && px < rx + rw && py >= ry && py < ry + rh;
    }
};

} // namespace gui
