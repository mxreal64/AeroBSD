// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — displayd (True Multi-Process Compositor & Window Manager, §15 M4)
// Pure Tier S display server:
//   * Maps GOP framebuffer WC via OP_DISPLAY_MAP + WB shadow compositor
//   * Hosts "ui/compositor" multi-threaded RPC service (OP_THREAD_CREATE)
//   * Receives transferred MemObject surfaces via SQE_CAP_TRANSFER
//   * Routes mouse move/click/wheel & keyboard events per-window
//   * Renders top menu bar (real UTC clock, sys stats), desktop icons,
//     floating dock, context menus, shadows, titlebars, and resize grips
//   * Spawns sandboxed GUI client ELFs via AT_AERO_SPAWNCAP (OP_PROC_SPAWN)
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
#include "../abi/aero_abi.h"
#include "../abi/aero_font8x16.h"
#include "../abi/aero_gui_proto.h"

using namespace aero_abi;
using namespace aero_gui;

extern "C" void *memset(void *dst, int c, unsigned long n) {
    u8 *p = (u8 *)dst;
    for (unsigned long i = 0; i < n; i++) p[i] = (u8)c;
    return dst;
}
extern "C" void *memcpy(void *dst, const void *src, unsigned long n) {
    u8 *d = (u8 *)dst; const u8 *s = (const u8 *)src;
    for (unsigned long i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

static inline u8 inb(u16 port) { u8 r; __asm__ volatile("inb %1,%0":"=a"(r):"Nd"(port)); return r; }
static inline void outb(u16 port, u8 v) { __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port)); }
static void write_str(const char *s) { for (; *s; s++) { while (!(inb(0x3F8 + 5) & 0x20)) {} outb(0x3F8, (u8)*s); } }

// ── RingPair IPC ──────────────────────────────────────────────────────────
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
static i32 ring_call(Ring *r, const SqEntry &e, CqEntry *out = nullptr) {
    u32 t = r->hdr->sq_tail; r->sq[t & r->sq_mask] = e;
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
static void sleep_ms(Ring *r, u64 ms) {
    SqEntry ne = {}; ne.opcode = OP_TIME_NOW; ne.user_data = 0xD001;
    CqEntry nc = {};
    if (ring_call(r, ne, &nc) == 0 && nc.value > 0) {
        SqEntry te = {}; te.opcode = OP_TIMEOUT; te.user_data = 0xD002;
        te.arg0 = (u64)nc.value + ms * 1000000ULL;
        ring_call(r, te, nullptr);
    }
}

static u32 slen(const char *s) { u32 n = 0; while (s[n]) n++; return n; }
static void scopy(char *d, const char *s, u32 max) {
    u32 i = 0; for (; i + 1 < max && s[i]; i++) d[i] = s[i]; d[i] = '\0';
}
static void sappend(char *d, const char *s, u32 max) {
    u32 i = slen(d); for (u32 j = 0; i + 1 < max && s[j]; j++) d[i++] = s[j]; d[i] = '\0';
}
static void u64_to_str(u64 v, char *out, u32 max) {
    char tmp[24]; int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v && n < 22) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    u32 i = 0;
    while (n > 0 && i + 1 < max) out[i++] = tmp[--n];
    out[i] = '\0';
}
static void two_digits(u32 v, char *out) {
    out[0] = (char)('0' + (v / 10) % 10);
    out[1] = (char)('0' + (v % 10));
}

// ── Framebuffer & Shadow Compositor State ─────────────────────────────────
static DisplayModeInfo g_mode = {};
static volatile u32   *g_fb     = nullptr;
static u32            *g_shadow = nullptr;
static volatile u32    g_dirty  = 1;

static inline u32 pack_rgb(u32 rgb) {
    if (g_mode.format == 0) {
        u8 r = (u8)((rgb >> 16) & 0xFF), g = (u8)((rgb >> 8) & 0xFF), b = (u8)(rgb & 0xFF);
        return (u32)r | ((u32)g << 8) | ((u32)b << 16);
    }
    return rgb;
}

static inline u32 blend_rgb(u32 bg, u32 fg, u8 alpha) {
    u32 rb = (bg >> 16) & 0xFF, gb = (bg >> 8) & 0xFF, bb = bg & 0xFF;
    u32 rf = (fg >> 16) & 0xFF, gf = (fg >> 8) & 0xFF, bf = fg & 0xFF;
    u32 a = alpha, ia = 255 - alpha;
    u32 r = (rf * a + rb * ia) / 255;
    u32 g = (gf * a + gb * ia) / 255;
    u32 b = (bf * a + bb * ia) / 255;
    return (r << 16) | (g << 8) | b;
}

static void fill_rect(i32 x, i32 y, i32 w, i32 h, u32 rgb) {
    if (w <= 0 || h <= 0) return;
    u32 col = pack_rgb(rgb);
    i32 x0 = x < 0 ? 0 : x, y0 = y < 0 ? 0 : y;
    i32 x1 = (x + w > (i32)g_mode.width) ? (i32)g_mode.width : (x + w);
    i32 y1 = (y + h > (i32)g_mode.height) ? (i32)g_mode.height : (y + h);
    for (i32 yy = y0; yy < y1; yy++) {
        u32 *row = g_shadow + (u32)yy * g_mode.stride_px;
        for (i32 xx = x0; xx < x1; xx++) row[xx] = col;
    }
}

static void fill_rect_alpha(i32 x, i32 y, i32 w, i32 h, u32 rgb, u8 alpha) {
    if (w <= 0 || h <= 0) return;
    i32 x0 = x < 0 ? 0 : x, y0 = y < 0 ? 0 : y;
    i32 x1 = (x + w > (i32)g_mode.width) ? (i32)g_mode.width : (x + w);
    i32 y1 = (y + h > (i32)g_mode.height) ? (i32)g_mode.height : (y + h);
    for (i32 yy = y0; yy < y1; yy++) {
        u32 *row = g_shadow + (u32)yy * g_mode.stride_px;
        for (i32 xx = x0; xx < x1; xx++) {
            row[xx] = pack_rgb(blend_rgb(row[xx], rgb, alpha));
        }
    }
}

static void draw_rect(i32 x, i32 y, i32 w, i32 h, u32 rgb) {
    fill_rect(x, y, w, 1, rgb);
    fill_rect(x, y + h - 1, w, 1, rgb);
    fill_rect(x, y, 1, h, rgb);
    fill_rect(x + w - 1, y, 1, h, rgb);
}

static void fill_rounded(i32 x, i32 y, i32 w, i32 h, u32 rgb) {
    if (w < 6 || h < 6) { fill_rect(x, y, w, h, rgb); return; }
    fill_rect(x + 2, y, w - 4, 1, rgb);
    fill_rect(x + 1, y + 1, w - 2, 1, rgb);
    fill_rect(x, y + 2, w, h - 4, rgb);
    fill_rect(x + 1, y + h - 2, w - 2, 1, rgb);
    fill_rect(x + 2, y + h - 1, w - 4, 1, rgb);
}

static void draw_rounded_border(i32 x, i32 y, i32 w, i32 h, u32 rgb) {
    if (w < 6 || h < 6) { draw_rect(x, y, w, h, rgb); return; }
    fill_rect(x + 2, y, w - 4, 1, rgb);
    fill_rect(x + 1, y + 1, 1, 1, rgb); fill_rect(x + w - 2, y + 1, 1, 1, rgb);
    fill_rect(x, y + 2, 1, h - 4, rgb); fill_rect(x + w - 1, y + 2, 1, h - 4, rgb);
    fill_rect(x + 1, y + h - 2, 1, 1, rgb); fill_rect(x + w - 2, y + h - 2, 1, 1, rgb);
    fill_rect(x + 2, y + h - 1, w - 4, 1, rgb);
}

static void fill_circle(i32 cx, i32 cy, i32 r, u32 rgb) {
    u32 col = pack_rgb(rgb);
    for (i32 dy = -r; dy <= r; dy++) {
        i32 py = cy + dy;
        if (py < 0 || py >= (i32)g_mode.height) continue;
        u32 *row = g_shadow + (u32)py * g_mode.stride_px;
        for (i32 dx = -r; dx <= r; dx++) {
            if (dx * dx + dy * dy <= r * r) {
                i32 px = cx + dx;
                if (px >= 0 && px < (i32)g_mode.width) row[px] = col;
            }
        }
    }
}

static void draw_char(i32 x, i32 y, char ch, u32 rgb) {
    if ((u8)ch < 32 || (u8)ch > 126) ch = ' ';
    const u8 *g = aero_font::FONT8X16[(u8)ch - 32];
    u32 col = pack_rgb(rgb);
    for (i32 r = 0; r < 16; r++) {
        i32 py = y + r;
        if (py < 0 || py >= (i32)g_mode.height) continue;
        u8 bits = g[r];
        u32 *row = g_shadow + (u32)py * g_mode.stride_px;
        for (i32 c = 0; c < 8; c++) {
            if (!(bits & (0x80u >> c))) continue;
            i32 px = x + c;
            if (px >= 0 && px < (i32)g_mode.width) row[px] = col;
        }
    }
}

static void draw_text(i32 x, i32 y, const char *s, u32 rgb) {
    for (i32 i = 0; s[i]; i++) draw_char(x + i * 8, y, s[i], rgb);
}

static void flush_shadow_to_fb() {
    u64 nwords = ((u64)g_mode.stride_px * g_mode.height) / 2;
    const u64 *src = (const u64 *)g_shadow;
    volatile u64 *dst = (volatile u64 *)g_fb;
    for (u64 i = 0; i < nwords; i++) dst[i] = src[i];
}

// ── Cursor Sprites ────────────────────────────────────────────────────────
static const char *CURSOR_ARROW[18] = {
    "X...........", "XX..........", "X#X.........", "X##X........",
    "X###X.......", "X####X......", "X#####X.....", "X######X....",
    "X#######X...", "X########X..", "X#########X.", "X#####XXXXX.",
    "X##X##X.....", "X#X.X##X....", "XX..X##X....", "X....X##X...",
    ".....X##X...", "......XX....",
};
static const char *CURSOR_RESIZE[12] = {
    "XXXXXX......", "X####X......", "X###X.......", "X##X#X......",
    "X#X..X#X....", "XX....X#X...", ".......X#X..", "....X#X..X#X",
    ".....X#X..XX", "......X#X..X", ".......XXXXX", "............",
};

static void draw_cursor(i32 cx, i32 cy, bool resize_shape) {
    u32 blk = pack_rgb(0x090D16), wht = pack_rgb(0xF8FAFC);
    if (resize_shape) {
        for (i32 r = 0; r < 12; r++) {
            i32 py = cy + r - 6; if (py < 0 || py >= (i32)g_mode.height) continue;
            for (i32 c = 0; c < 12; c++) {
                i32 px = cx + c - 6; if (px < 0 || px >= (i32)g_mode.width) continue;
                char p = CURSOR_RESIZE[r][c];
                if (p == 'X') g_shadow[(u32)py * g_mode.stride_px + (u32)px] = blk;
                else if (p == '#') g_shadow[(u32)py * g_mode.stride_px + (u32)px] = wht;
            }
        }
        return;
    }
    for (i32 r = 0; r < 18; r++) {
        i32 py = cy + r; if (py < 0 || py >= (i32)g_mode.height) continue;
        for (i32 c = 0; c < 12; c++) {
            i32 px = cx + c; if (px < 0 || px >= (i32)g_mode.width) continue;
            char p = CURSOR_ARROW[r][c];
            if (p == 'X') g_shadow[(u32)py * g_mode.stride_px + (u32)px] = blk;
            else if (p == '#') g_shadow[(u32)py * g_mode.stride_px + (u32)px] = wht;
        }
    }
}

// ── Procedural App Icons (34x34 crisp desktop & dock artwork) ─────────────
struct AppSpec {
    const char *name;
    const char *bin;
    u32         accent;
    u32         bg;
};
static constexpr u32 APP_COUNT = 5;
static const AppSpec g_apps[APP_COUNT] = {
    { "Terminal", "bin/aero_term",  0x10B981, 0x0F2922 },
    { "Files",    "bin/aero_files", 0x38BDF8, 0x0F2537 },
    { "Editor",   "bin/aero_edit",  0xF59E0B, 0x2D1F0B },
    { "Monitor",  "bin/aero_mon",   0xA855F7, 0x241236 },
    { "Calc",     "bin/aero_calc",  0xEC4899, 0x2F1123 },
};

static void draw_app_icon(i32 x, i32 y, u32 idx, bool hovered) {
    const AppSpec &a = g_apps[idx];
    fill_rounded(x, y, 36, 36, hovered ? 0x1E293B : a.bg);
    draw_rounded_border(x, y, 36, 36, hovered ? 0xF8FAFC : a.accent);
    if (idx == 0) {
        // Terminal >_
        fill_rect(x + 6, y + 7, 24, 22, 0x090D16);
        draw_text(x + 9, y + 10, ">_", a.accent);
    } else if (idx == 1) {
        // Folder icon
        fill_rounded(x + 6, y + 9, 12, 5, 0x0284C7);
        fill_rounded(x + 6, y + 12, 24, 16, a.accent);
        fill_rect(x + 8, y + 16, 20, 2, 0xE0F2FE);
    } else if (idx == 2) {
        // Document + lines
        fill_rounded(x + 9, y + 6, 18, 24, 0xFEF3C7);
        fill_rect(x + 12, y + 11, 12, 2, 0x92400E);
        fill_rect(x + 12, y + 16, 12, 2, 0xB45309);
        fill_rect(x + 12, y + 21, 8,  2, 0xD97706);
    } else if (idx == 3) {
        // Pulse waveform
        fill_rect(x + 6, y + 8, 24, 20, 0x140A20);
        fill_rect(x + 7,  y + 19, 4, 2, a.accent);
        fill_rect(x + 11, y + 13, 3, 8, a.accent);
        fill_rect(x + 14, y + 10, 3, 14, 0xE879F9);
        fill_rect(x + 17, y + 15, 3, 9, a.accent);
        fill_rect(x + 20, y + 18, 8, 2, a.accent);
    } else if (idx == 4) {
        // Calculator grid
        fill_rounded(x + 8, y + 6, 20, 24, 0x1F1228);
        fill_rect(x + 10, y + 8, 16, 5, 0xF9A8D4);
        for (i32 rr = 0; rr < 3; rr++)
            for (i32 cc = 0; cc < 3; cc++)
                fill_rect(x + 10 + cc * 6, y + 15 + rr * 5, 4, 3, (cc == 2) ? a.accent : 0x64748B);
    }
}

// ── Multi-Process Window Registry & Event Queues ──────────────────────────
static constexpr u32 MAX_WINS     = 12;
static constexpr i32 TOPBAR_H     = 28;
static constexpr i32 TITLEBAR_H   = 28;
static constexpr i32 WIN_BORDER   = 1;
static constexpr u32 EVT_Q_CAP    = 32;

struct WinSlot {
    bool     used;
    bool     minimized;
    bool     maximized;
    bool     resizable;
    i32      id;
    i32      x, y, w, h;           // client size (w, h); outer is w+2, h+TITLEBAR_H+1
    i32      saved_x, saved_y, saved_w, saved_h;
    u32     *pixels;               // read-only mapped MemObject (stride SURF_STRIDE_PX)
    char     title[48];
    GuiEvent evts[EVT_Q_CAP];
    u32      q_head, q_tail;
};

static WinSlot      g_wins[MAX_WINS] = {};
static u32          g_zorder[MAX_WINS] = {};
static u32          g_zcount = 0;
static i32          g_focused = -1;
static volatile u32 g_win_lock = 0;

static char         g_clip[112] = "";
static char         g_spawn_q[8][48];
static volatile u32 g_spawn_head = 0, g_spawn_tail = 0;
static volatile u32 g_spawn_lock = 0;

static void win_lock()   { while (__atomic_exchange_n(&g_win_lock, 1u, __ATOMIC_ACQUIRE)) {} }
static void win_unlock() { __atomic_store_n(&g_win_lock, 0u, __ATOMIC_RELEASE); }

static void enqueue_spawn(const char *path) {
    while (__atomic_exchange_n(&g_spawn_lock, 1u, __ATOMIC_ACQUIRE)) {}
    u32 nxt = (g_spawn_tail + 1) % 8;
    if (nxt != g_spawn_head) {
        scopy(g_spawn_q[g_spawn_tail], path, 48);
        g_spawn_tail = nxt;
    }
    __atomic_store_n(&g_spawn_lock, 0u, __ATOMIC_RELEASE);
}

static bool dequeue_spawn(char *out) {
    while (__atomic_exchange_n(&g_spawn_lock, 1u, __ATOMIC_ACQUIRE)) {}
    bool ok = false;
    if (g_spawn_head != g_spawn_tail) {
        scopy(out, g_spawn_q[g_spawn_head], 48);
        g_spawn_head = (g_spawn_head + 1) % 8;
        ok = true;
    }
    __atomic_store_n(&g_spawn_lock, 0u, __ATOMIC_RELEASE);
    return ok;
}

static void push_evt_locked(WinSlot *win, const GuiEvent &ev) {
    if (!win || !win->used) return;
    u32 count = win->q_tail - win->q_head;
    // Coalesce trailing mouse move events cleanly
    if (ev.type == EVT_MOUSE_MOVE && count > 0) {
        GuiEvent &last = win->evts[(win->q_tail - 1) % EVT_Q_CAP];
        if (last.type == EVT_MOUSE_MOVE) { last = ev; return; }
    }
    if (count >= EVT_Q_CAP) win->q_head++;
    win->evts[win->q_tail % EVT_Q_CAP] = ev;
    win->q_tail++;
}

static void bring_to_front_locked(i32 win_id) {
    u32 pos = g_zcount;
    for (u32 i = 0; i < g_zcount; i++) if ((i32)g_zorder[i] == win_id) { pos = i; break; }
    if (pos < g_zcount) {
        for (u32 i = pos; i + 1 < g_zcount; i++) g_zorder[i] = g_zorder[i + 1];
        g_zorder[g_zcount - 1] = (u32)win_id;
    }
    if (g_focused != win_id) {
        if (g_focused >= 0 && g_focused < (i32)MAX_WINS && g_wins[g_focused].used) {
            GuiEvent f0 = { EVT_FOCUS, 0, 0, 0, 0, 0 };
            push_evt_locked(&g_wins[g_focused], f0);
        }
        g_focused = win_id;
        if (win_id >= 0 && win_id < (i32)MAX_WINS && g_wins[win_id].used) {
            GuiEvent f1 = { EVT_FOCUS, 0, 0, 0, 1, 0 };
            push_evt_locked(&g_wins[win_id], f1);
        }
    }
    __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);
}

static void remove_window_locked(i32 win_id) {
    if (win_id < 0 || win_id >= (i32)MAX_WINS || !g_wins[win_id].used) return;
    g_wins[win_id].used = false;
    g_wins[win_id].pixels = nullptr;
    u32 out = 0;
    for (u32 i = 0; i < g_zcount; i++) {
        if ((i32)g_zorder[i] != win_id) g_zorder[out++] = g_zorder[i];
    }
    g_zcount = out;
    if (g_focused == win_id) {
        g_focused = g_zcount ? (i32)g_zorder[g_zcount - 1] : -1;
        if (g_focused >= 0) {
            GuiEvent f1 = { EVT_FOCUS, 0, 0, 0, 1, 0 };
            push_evt_locked(&g_wins[g_focused], f1);
        }
    }
    __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);
}

// ── Compositor RPC Worker Thread ("ui/compositor") ──────────────────────────
static volatile u64 g_comp_svc_handle = 0;
static volatile u32 g_worker_ready = 0;
static u64 g_t2_ring_handle = 0;
static constexpr u64 T2_RING_BASE = 0x0000710000000000ULL;

static void compositor_worker(u64 arg) {
    (void)arg;
    Ring r2;
    if (!ring_setup(&r2, g_t2_ring_handle, T2_RING_BASE)) return;
    __atomic_store_n(&g_worker_ready, 1u, __ATOMIC_RELEASE);

    static CompReq  req;
    static CompResp resp;

    for (;;) {
        SqEntry re = {}; re.opcode = OP_SVC_RECV; re.user_data = 0xC1;
        re.handle = g_comp_svc_handle; re.arg0 = (u64)&req; re.arg1 = sizeof(req);
        CqEntry rc = {};
        i32 rlen = ring_call(&r2, re, &rc);
        if (rlen < 4) continue;

        __builtin_memset(&resp, 0, sizeof(resp));
        resp.status = -22;

        if (req.cmd == CMD_WIN_CREATE && rc.reserved != 0) {
            u64 mo_cap = rc.reserved;
            u32 w = req.w < 200 ? 200 : (req.w > SURF_STRIDE_PX ? SURF_STRIDE_PX : req.w);
            u32 h = req.h < 140 ? 140 : (req.h > SURF_MAX_H ? SURF_MAX_H : req.h);
            // Map transferred MemObject read-only outside lock
            SqEntry me = {}; me.opcode = OP_MEM_MAP; me.user_data = 0xC2;
            me.handle = mo_cap; me.arg1 = SURF_BYTES; me.arg2 = 0; // RO
            CqEntry mc = {};
            if (ring_call(&r2, me, &mc) >= 0 && mc.value) {
                win_lock();
                i32 slot = -1;
                for (u32 i = 0; i < MAX_WINS; i++) {
                    if (!g_wins[i].used) { slot = (i32)i; break; }
                }
                if (slot >= 0) {
                    WinSlot &ws = g_wins[slot];
                    __builtin_memset(&ws, 0, sizeof(ws));
                    ws.used      = true;
                    ws.resizable = (req.flags & WIN_RESIZABLE) != 0;
                    ws.id        = slot;
                    ws.w         = (i32)w;
                    ws.h         = (i32)h;
                    ws.x         = (req.x >= 0) ? req.x : (130 + (slot % 5) * 38);
                    ws.y         = (req.y >= TOPBAR_H + 4) ? req.y : (TOPBAR_H + 22 + (slot % 5) * 28);
                    if (ws.x + ws.w > (i32)g_mode.width - 8) ws.x = (i32)g_mode.width - ws.w - 8;
                    if (ws.y + ws.h + TITLEBAR_H > (i32)g_mode.height - 70) ws.y = TOPBAR_H + 16;
                    ws.pixels    = (u32 *)mc.value;
                    scopy(ws.title, req.text[0] ? req.text : "AeroBSD App", sizeof(ws.title));
                    g_zorder[g_zcount++] = (u32)slot;
                    bring_to_front_locked(slot);
                    resp.status = 0;
                    resp.win_id = slot;
                    resp.w = w; resp.h = h;
                } else {
                    resp.status = -12;
                }
                win_unlock();
            }
        } else if (req.cmd == CMD_WIN_COMMIT) {
            win_lock();
            if (req.win_id >= 0 && req.win_id < (i32)MAX_WINS && g_wins[req.win_id].used) {
                resp.status = 0;
                __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);
            } else {
                resp.status = -2;
            }
            win_unlock();
        } else if (req.cmd == CMD_WIN_POLL_EVT) {
            win_lock();
            if (req.win_id >= 0 && req.win_id < (i32)MAX_WINS && g_wins[req.win_id].used) {
                WinSlot &ws = g_wins[req.win_id];
                u32 n = 0;
                while (ws.q_head != ws.q_tail && n < 8) {
                    resp.evts[n++] = ws.evts[ws.q_head % EVT_Q_CAP];
                    ws.q_head++;
                }
                resp.count  = n;
                resp.status = 0;
            } else {
                resp.status = -2;
            }
            win_unlock();
        } else if (req.cmd == CMD_WIN_DESTROY) {
            win_lock();
            remove_window_locked(req.win_id);
            win_unlock();
            resp.status = 0;
        } else if (req.cmd == CMD_WIN_SET_TITLE) {
            win_lock();
            if (req.win_id >= 0 && req.win_id < (i32)MAX_WINS && g_wins[req.win_id].used) {
                scopy(g_wins[req.win_id].title, req.text, sizeof(g_wins[req.win_id].title));
                __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);
                resp.status = 0;
            }
            win_unlock();
        } else if (req.cmd == CMD_LAUNCH_APP) {
            enqueue_spawn(req.text);
            resp.status = 0;
        } else if (req.cmd == CMD_SET_CLIP) {
            win_lock(); scopy(g_clip, req.text, sizeof(g_clip)); win_unlock();
            resp.status = 0;
        } else if (req.cmd == CMD_GET_CLIP) {
            win_lock(); scopy(resp.text, g_clip, sizeof(resp.text)); win_unlock();
            resp.status = 0;
        }

        SqEntry rep = {}; rep.opcode = OP_SVC_RECV; rep.user_data = 0xC3;
        rep.handle = g_comp_svc_handle; rep.arg0 = (u64)&resp; rep.arg1 = sizeof(resp);
        rep.arg2 = (u64)rc.value; rep.arg3 = (u64)(i64)resp.status;
        ring_call(&r2, rep, nullptr);
    }
}

// ── UTC Calendar Formatter from TimePage Wall Time ────────────────────────
static void format_utc_clock(u64 wall_ns, char *out) {
    u64 secs = wall_ns / 1000000000ULL;
    u64 days = secs / 86400ULL;
    u64 rem  = secs % 86400ULL;
    u32 hh = (u32)(rem / 3600ULL), mm = (u32)((rem % 3600ULL) / 60ULL), ss = (u32)(rem % 60ULL);
    i64 z = (i64)days + 719468LL;
    i64 era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    u64 doe = (u64)(z - era * 146097LL);
    u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    i64 y   = (i64)yoe + era * 400;
    u64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    u64 mp  = (5 * doy + 2) / 153;
    u32 d   = (u32)(doy - (153 * mp + 2) / 5 + 1);
    u32 m   = (u32)(mp < 10 ? mp + 3 : mp - 9);
    if (m <= 2) y += 1;
    // "YYYY-MM-DD  HH:MM:SS UTC"
    char ybuf[12]; u64_to_str((u64)y, ybuf, 12);
    scopy(out, ybuf, 32);
    u32 p = slen(out);
    out[p++] = '-'; two_digits(m, out + p); p += 2;
    out[p++] = '-'; two_digits(d, out + p); p += 2;
    out[p++] = ' '; out[p++] = ' ';
    two_digits(hh, out + p); p += 2; out[p++] = ':';
    two_digits(mm, out + p); p += 2; out[p++] = ':';
    two_digits(ss, out + p); p += 2;
    scopy(out + p, " UTC", 8);
}

static bool app_is_running_locked(const char *app_title_prefix) {
    for (u32 i = 0; i < MAX_WINS; i++) {
        if (!g_wins[i].used) continue;
        bool m = true;
        for (u32 j = 0; app_title_prefix[j]; j++) {
            if (g_wins[i].title[j] != app_title_prefix[j]) { m = false; break; }
        }
        if (m) return true;
    }
    return false;
}

extern "C" void displayd_main(const u64 *sp) {
    write_str("[displayd] started\n");
    u64 rh = 0, rb = 0, tp_va = 0, spawn_cap = 0;
    const u64 *p = sp + 1 + sp[0] + 1;
    while (*p) p++;
    p++;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_AERO_RING)     rh = p[1];
        if (p[0] == AT_AERO_RINGMEM)  rb = p[1];
        if (p[0] == AT_AERO_TIMEPAGE) tp_va = p[1];
        if (p[0] == AT_AERO_SPAWNCAP) spawn_cap = p[1];
    }
    Ring ring;
    if (!rh || !rb || !ring_setup(&ring, rh, rb)) return;

    // 1. Claim linear framebuffer via OP_DISPLAY_MAP
    SqEntry de = {}; de.opcode = OP_DISPLAY_MAP; de.user_data = 1; de.arg0 = (u64)&g_mode;
    CqEntry dc = {};
    if (ring_call(&ring, de, &dc) != 0 || !g_mode.fb_va) return;
    g_fb = (volatile u32 *)g_mode.fb_va;

    // 2. Allocate WB shadow backbuffer
    SqEntry me = {}; me.opcode = OP_MEM_MAP; me.user_data = 2; me.arg1 = g_mode.fb_bytes; me.arg2 = 2;
    CqEntry mc = {};
    if (ring_call(&ring, me, &mc) < 0 || !mc.value) return;
    g_shadow = (u32 *)mc.value;

    // 3. Register "ui/compositor" and start worker thread
    SqEntry se = {}; se.opcode = OP_SVC_REGISTER; se.user_data = 3;
    se.arg0 = (u64)COMPOSITOR_SVC; se.arg1 = sizeof(COMPOSITOR_SVC) - 1;
    CqEntry sc = {};
    if (ring_call(&ring, se, &sc) == 0) g_comp_svc_handle = (u64)sc.value;

    SqEntry re2 = {}; re2.opcode = OP_RING_CREATE; re2.user_data = 4;
    re2.arg0 = 64; re2.arg1 = 0; re2.arg2 = T2_RING_BASE;
    CqEntry rc2 = {};
    if (ring_call(&ring, re2, &rc2) == 0 && rc2.value) {
        g_t2_ring_handle = (u64)rc2.value;
        SqEntry st = {}; st.opcode = OP_MEM_MAP; st.user_data = 5; st.arg1 = 32768; st.arg2 = 2;
        CqEntry stc = {};
        if (ring_call(&ring, st, &stc) >= 0 && stc.value) {
            SqEntry te = {}; te.opcode = OP_THREAD_CREATE; te.user_data = 6;
            te.arg0 = (u64)compositor_worker; te.arg1 = (u64)stc.value + 32768;
            ring_call(&ring, te, nullptr);
        }
    }

    // 4. Connect to input/seat0
    u64 input_cap = 0;
    for (int i = 0; i < 80 && !input_cap; i++) {
        static constexpr char IN_SVC[] = "input/seat0";
        SqEntry ie = {}; ie.opcode = OP_SVC_CONNECT; ie.user_data = 7;
        ie.arg0 = (u64)IN_SVC; ie.arg1 = sizeof(IN_SVC) - 1; ie.arg2 = 1;
        CqEntry ic = {};
        if (ring_call(&ring, ie, &ic) == 0 && ic.value) input_cap = (u64)ic.value;
        else sleep_ms(&ring, 5);
    }

    for (int w = 0; w < 100 && !__atomic_load_n(&g_worker_ready, __ATOMIC_ACQUIRE); w++) sleep_ms(&ring, 5);

    // 5. Auto-launch initial desktop apps (Terminal + XFS Files) as real processes!
    if (spawn_cap) {
        enqueue_spawn("bin/aero_term");
        enqueue_spawn("bin/aero_files");
    }

    write_str("[displayd] scanout mapped\n");
    if (input_cap) write_str("[displayd] input/seat0 connected\n");
    if (__atomic_load_n(&g_worker_ready, __ATOMIC_ACQUIRE)) write_str("[displayd] ui/compositor worker ready\n");
    write_str("[displayd] composited desktop running (shadow->WC + input/seat0 + ui/compositor)\n");

    i32 cur_x = (i32)g_mode.width / 2, cur_y = (i32)g_mode.height / 2;
    u32 prev_btn = 0;
    i32 drag_win = -1, drag_ox = 0, drag_oy = 0;
    i32 resize_win = -1, res_sx = 0, res_sy = 0, res_sw = 0, res_sh = 0;
    i32 sel_icon = -1;
    bool app_menu_open = false;
    bool ctx_menu_open = false;
    bool about_open = false;
    i32  ctx_x = 0, ctx_y = 0;

    u64 frame = 0;
    u64 hw_stats[3] = {1, 0, 0};

    static struct { u32 cmd, w, h; } __attribute__((packed)) in_req;
    static struct {
        i32 x, y; u32 buttons, modifiers, count, _pad;
        AeroInputEvent events[32];
    } __attribute__((packed)) in_resp;

    for (;; frame++) {
        // Spawn requested GUI apps cleanly & reap exited app zombies (WNOHANG)
        if (spawn_cap) {
            char app_path[48];
            while (dequeue_spawn(app_path)) {
                SqEntry sp_e = {}; sp_e.opcode = OP_PROC_SPAWN; sp_e.user_data = 0xD50;
                sp_e.handle = spawn_cap; sp_e.arg0 = (u64)app_path; sp_e.arg1 = slen(app_path);
                ring_call(&ring, sp_e, nullptr);
            }
            SqEntry wt = {}; wt.opcode = OP_PROC_WAIT; wt.flags = 1; wt.arg0 = 0;
            ring_call(&ring, wt, nullptr);
        }

        // Poll hardware stats every ~500 ms + tick clock every ~1s
        if ((frame % 30) == 0) {
            SqEntry s3 = {}; s3.opcode = OP_SYSINFO; s3.arg0 = 3; s3.arg1 = (u64)hw_stats; s3.arg2 = sizeof(hw_stats);
            ring_call(&ring, s3, nullptr);
            __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);
        }

        // Poll unified input seat ("input/seat0")
        if (input_cap) {
            in_req = { 1, g_mode.width, g_mode.height };
            SqEntry ie = {}; ie.opcode = OP_SVC_CALL; ie.user_data = 0x51;
            ie.handle = input_cap; ie.arg0 = (u64)&in_req; ie.arg1 = sizeof(in_req);
            ie.arg2 = (u64)&in_resp; ie.arg3 = sizeof(in_resp);
            CqEntry ic = {};
            if (ring_call(&ring, ie, &ic) == 0 && ic.result >= 0) {
                bool moved = (cur_x != in_resp.x || cur_y != in_resp.y);
                cur_x = in_resp.x; cur_y = in_resp.y;
                if (moved) __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);

                u32 btns = in_resp.buttons;
                bool l_down = (btns & 1) && !(prev_btn & 1);
                bool l_up   = !(btns & 1) && (prev_btn & 1);
                bool r_down = (btns & 2) && !(prev_btn & 2);
                prev_btn = btns;

                if (r_down && cur_y > TOPBAR_H && cur_y < (i32)g_mode.height - 68) {
                    app_menu_open = false;
                    ctx_menu_open = true;
                    ctx_x = cur_x; ctx_y = cur_y;
                    if (ctx_x + 190 > (i32)g_mode.width) ctx_x = (i32)g_mode.width - 190;
                    if (ctx_y + 220 > (i32)g_mode.height) ctx_y = (i32)g_mode.height - 220;
                    __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);
                }

                // Geometry for Dock
                i32 dock_w = (i32)APP_COUNT * 48 + 20;
                i32 dock_x = ((i32)g_mode.width - dock_w) / 2;
                i32 dock_y = (i32)g_mode.height - 58;

                if (l_down) {
                    bool handled = false;
                    __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);

                    // 1. About modal close click
                    if (about_open) {
                        i32 ax = ((i32)g_mode.width - 420) / 2, ay = ((i32)g_mode.height - 230) / 2;
                        if (cur_x >= ax + 165 && cur_x < ax + 255 && cur_y >= ay + 186 && cur_y < ay + 216) {
                            about_open = false; handled = true;
                        }
                    }

                    // 2. Top Menu Bar clicks
                    if (!handled && cur_y < TOPBAR_H) {
                        ctx_menu_open = false;
                        if (cur_x >= 6 && cur_x < 96) {
                            app_menu_open = !app_menu_open;
                            handled = true;
                        } else if (cur_x >= (i32)g_mode.width - 78) {
                            SqEntry sh = {}; sh.opcode = OP_SHUTDOWN; sh.arg0 = 0;
                            ring_call(&ring, sh, nullptr);
                            handled = true;
                        } else {
                            app_menu_open = false;
                            handled = true;
                        }
                    }

                    // 3. AeroBSD Dropdown Menu items
                    if (!handled && app_menu_open) {
                        i32 mx = 8, my = TOPBAR_H + 2, mw = 210, row_h = 28;
                        if (cur_x >= mx && cur_x < mx + mw && cur_y >= my && cur_y < my + 8 * row_h) {
                            i32 item = (cur_y - my) / row_h;
                            app_menu_open = false;
                            if (item == 0) about_open = true;
                            else if (item >= 1 && item <= 5) enqueue_spawn(g_apps[item - 1].bin);
                            else if (item == 6) {
                                win_lock();
                                for (u32 i = 0; i < MAX_WINS; i++) if (g_wins[i].used) g_wins[i].minimized = false;
                                win_unlock();
                            } else if (item == 7) {
                                SqEntry sh = {}; sh.opcode = OP_SHUTDOWN; sh.arg0 = 0;
                                ring_call(&ring, sh, nullptr);
                            }
                            handled = true;
                        } else {
                            app_menu_open = false;
                        }
                    }

                    // 4. Right-click Context Menu
                    if (!handled && ctx_menu_open) {
                        i32 row_h = 28;
                        if (cur_x >= ctx_x && cur_x < ctx_x + 190 && cur_y >= ctx_y && cur_y < ctx_y + 7 * row_h) {
                            i32 item = (cur_y - ctx_y) / row_h;
                            ctx_menu_open = false;
                            if (item >= 0 && item < 5) enqueue_spawn(g_apps[item].bin);
                            else if (item == 5) about_open = true;
                            else if (item == 6) {
                                SqEntry sh = {}; sh.opcode = OP_SHUTDOWN; sh.arg0 = 0;
                                ring_call(&ring, sh, nullptr);
                            }
                            handled = true;
                        } else {
                            ctx_menu_open = false;
                        }
                    }

                    // 5. Bottom Floating Dock clicks
                    if (!handled && cur_y >= dock_y && cur_y < dock_y + 52 && cur_x >= dock_x && cur_x < dock_x + dock_w) {
                        i32 slot = (cur_x - (dock_x + 14)) / 48;
                        if (slot >= 0 && slot < (i32)APP_COUNT) {
                            // If minimized window exists matching prefix, unminimize & focus; else spawn new instance
                            win_lock();
                            i32 found_id = -1;
                            for (u32 i = 0; i < g_zcount; i++) {
                                WinSlot &w = g_wins[g_zorder[i]];
                                if (w.used && w.minimized && w.title[0] == g_apps[slot].name[0]) { found_id = w.id; break; }
                            }
                            if (found_id >= 0) {
                                g_wins[found_id].minimized = false;
                                bring_to_front_locked(found_id);
                            }
                            win_unlock();
                            if (found_id < 0) enqueue_spawn(g_apps[slot].bin);
                            handled = true;
                        }
                    }

                    // 6. Window Chrome & Client Hit-Testing (front to back)
                    if (!handled) {
                        win_lock();
                        for (i32 zi = (i32)g_zcount - 1; zi >= 0; zi--) {
                            WinSlot &win = g_wins[g_zorder[zi]];
                            if (!win.used || win.minimized) continue;
                            i32 ox = win.x - WIN_BORDER, oy = win.y - TITLEBAR_H;
                            i32 ow = win.w + WIN_BORDER * 2, oh = win.h + TITLEBAR_H + WIN_BORDER;
                            if (cur_x >= ox && cur_x < ox + ow && cur_y >= oy && cur_y < oy + oh) {
                                bring_to_front_locked(win.id);
                                if (cur_y < win.y) {
                                    // Titlebar buttons: [ _ ] [ [] ] [ X ]
                                    if (cur_x >= win.x + win.w - 26) {
                                        GuiEvent ce = { EVT_CLOSE, 0, 0, 0, 0, 0 };
                                        push_evt_locked(&win, ce);
                                    } else if (cur_x >= win.x + win.w - 52 && cur_x < win.x + win.w - 28) {
                                        if (!win.maximized) {
                                            win.saved_x = win.x; win.saved_y = win.y;
                                            win.saved_w = win.w; win.saved_h = win.h;
                                            win.x = 4; win.y = TOPBAR_H + TITLEBAR_H + 2;
                                            i32 mw = (i32)g_mode.width - 8;
                                            i32 mh = (i32)g_mode.height - TOPBAR_H - TITLEBAR_H - 68;
                                            win.w = mw > (i32)SURF_STRIDE_PX ? (i32)SURF_STRIDE_PX : mw;
                                            win.h = mh > (i32)SURF_MAX_H ? (i32)SURF_MAX_H : mh;
                                            win.maximized = true;
                                        } else {
                                            win.x = win.saved_x; win.y = win.saved_y;
                                            win.w = win.saved_w; win.h = win.saved_h;
                                            win.maximized = false;
                                        }
                                        GuiEvent re = { EVT_RESIZE, 0, 0, 0, win.w, win.h };
                                        push_evt_locked(&win, re);
                                    } else if (cur_x >= win.x + win.w - 78 && cur_x < win.x + win.w - 54) {
                                        win.minimized = true;
                                    } else if (!win.maximized) {
                                        drag_win = win.id;
                                        drag_ox = cur_x - win.x; drag_oy = cur_y - win.y;
                                    }
                                } else if (win.resizable && !win.maximized &&
                                           cur_x >= win.x + win.w - 14 && cur_y >= win.y + win.h - 14) {
                                    resize_win = win.id;
                                    res_sx = cur_x; res_sy = cur_y;
                                    res_sw = win.w; res_sh = win.h;
                                } else {
                                    GuiEvent me = { EVT_MOUSE_DOWN, in_resp.modifiers, cur_x - win.x, cur_y - win.y, 1, 0 };
                                    push_evt_locked(&win, me);
                                }
                                handled = true;
                                break;
                            }
                        }
                        win_unlock();
                    }

                    // 7. Desktop Icons (left column)
                    if (!handled) {
                        for (u32 i = 0; i < APP_COUNT; i++) {
                            i32 ix = 22, iy = TOPBAR_H + 20 + (i32)i * 82;
                            if (cur_x >= ix && cur_x < ix + 64 && cur_y >= iy && cur_y < iy + 70) {
                                if (sel_icon == (i32)i) enqueue_spawn(g_apps[i].bin);
                                sel_icon = (i32)i;
                                handled = true;
                                break;
                            }
                        }
                        if (!handled) sel_icon = -1;
                    }
                }

                if (l_up) {
                    if (drag_win < 0 && resize_win < 0 && g_focused >= 0) {
                        win_lock();
                        if (g_wins[g_focused].used) {
                            WinSlot &fw = g_wins[g_focused];
                            GuiEvent ue = { EVT_MOUSE_UP, in_resp.modifiers, cur_x - fw.x, cur_y - fw.y, 1, 0 };
                            push_evt_locked(&fw, ue);
                        }
                        win_unlock();
                    }
                    drag_win = -1;
                    resize_win = -1;
                }

                if (drag_win >= 0 && (btns & 1)) {
                    win_lock();
                    if (g_wins[drag_win].used) {
                        g_wins[drag_win].x = cur_x - drag_ox;
                        i32 ny = cur_y - drag_oy;
                        if (ny < TOPBAR_H + TITLEBAR_H) ny = TOPBAR_H + TITLEBAR_H;
                        if (ny > (i32)g_mode.height - 64) ny = (i32)g_mode.height - 64;
                        g_wins[drag_win].y = ny;
                    }
                    win_unlock();
                    __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);
                } else if (resize_win >= 0 && (btns & 1)) {
                    win_lock();
                    if (g_wins[resize_win].used) {
                        WinSlot &rw = g_wins[resize_win];
                        i32 nw = res_sw + (cur_x - res_sx);
                        i32 nh = res_sh + (cur_y - res_sy);
                        if (nw < 240) nw = 240;
                        if (nw > (i32)SURF_STRIDE_PX) nw = (i32)SURF_STRIDE_PX;
                        if (nh < 160) nh = 160;
                        if (nh > (i32)SURF_MAX_H) nh = (i32)SURF_MAX_H;
                        if (nw != rw.w || nh != rw.h) {
                            rw.w = nw; rw.h = nh;
                            GuiEvent re = { EVT_RESIZE, 0, 0, 0, nw, nh };
                            push_evt_locked(&rw, re);
                        }
                    }
                    win_unlock();
                    __atomic_store_n(&g_dirty, 1u, __ATOMIC_RELEASE);
                } else if (moved && g_focused >= 0) {
                    win_lock();
                    if (g_wins[g_focused].used) {
                        WinSlot &fw = g_wins[g_focused];
                        GuiEvent me = { EVT_MOUSE_MOVE, in_resp.modifiers, cur_x - fw.x, cur_y - fw.y, 0, 0 };
                        push_evt_locked(&fw, me);
                    }
                    win_unlock();
                }

                // Route keyboard & mouse wheel events to focused window (or Alt+Tab WM)
                for (u32 i = 0; i < in_resp.count; i++) {
                    const AeroInputEvent &ev = in_resp.events[i];
                    if (ev.type == INPUT_KEY && ev.value == 1) {
                        u8 ch = (u8)(ev.flags & 0xFF);
                        if ((ev.flags & 0x400U) && ch == '\t') {
                            // Alt+Tab window switcher
                            win_lock();
                            if (g_zcount > 1) bring_to_front_locked((i32)g_zorder[0]);
                            win_unlock();
                            continue;
                        }
                        if (g_focused >= 0) {
                            win_lock();
                            if (g_wins[g_focused].used) {
                                GuiEvent ke = { EVT_KEY, ev.flags, 0, 0, (i32)ev.code, (i32)ch };
                                push_evt_locked(&g_wins[g_focused], ke);
                            }
                            win_unlock();
                        }
                    } else if (ev.type == INPUT_WHEEL && g_focused >= 0) {
                        win_lock();
                        if (g_wins[g_focused].used) {
                            WinSlot &fw = g_wins[g_focused];
                            GuiEvent we = { EVT_MOUSE_WHEEL, 0, cur_x - fw.x, cur_y - fw.y, ev.value, 0 };
                            push_evt_locked(&fw, we);
                        }
                        win_unlock();
                    }
                }
            }
        }

        if (__atomic_exchange_n(&g_dirty, 0u, __ATOMIC_ACQ_REL) == 0 && (frame % 10) != 0) {
            sleep_ms(&ring, 16);
            continue;
        }

        // ── Render Wallpaper (Deep Midnight Gradient + Radial Aurora Glow) ──
        i32 W = (i32)g_mode.width, H = (i32)g_mode.height;
        for (i32 yy = TOPBAR_H; yy < H; yy++) {
            i32 t = (yy - TOPBAR_H);
            u32 base_r = (u32)(9 + (t * 8) / H);
            u32 base_g = (u32)(15 + (t * 20) / H);
            u32 base_b = (u32)(30 + (t * 34) / H);
            u32 *row = g_shadow + (u32)yy * g_mode.stride_px;
            u32 col = pack_rgb((base_r << 16) | (base_g << 8) | base_b);
            for (i32 xx = 0; xx < W; xx++) row[xx] = col;
        }
        // Subtle radial glow upper-right & dot grid
        i32 glow_cx = (W * 3) / 4, glow_cy = H / 3;
        for (i32 yy = TOPBAR_H; yy < H; yy += 28) {
            for (i32 xx = 28; xx < W; xx += 28) {
                i32 d2 = ((xx - glow_cx) * (xx - glow_cx)) / 64 + ((yy - glow_cy) * (yy - glow_cy)) / 64;
                u32 dot = d2 < 2400 ? 0x1E3A5F : 0x152238;
                g_shadow[(u32)yy * g_mode.stride_px + (u32)xx] = pack_rgb(dot);
            }
        }

        // ── Desktop Icons (Left Column) ───────────────────────────────────
        for (u32 i = 0; i < APP_COUNT; i++) {
            i32 ix = 22, iy = TOPBAR_H + 20 + (i32)i * 82;
            bool hov = (cur_x >= ix && cur_x < ix + 64 && cur_y >= iy && cur_y < iy + 70);
            if (sel_icon == (i32)i || hov) {
                fill_rounded(ix, iy, 64, 68, sel_icon == (i32)i ? 0x1E3A5F : 0x16243D);
                draw_rounded_border(ix, iy, 64, 68, sel_icon == (i32)i ? 0x38BDF8 : 0x334155);
            }
            draw_app_icon(ix + 14, iy + 6, i, hov);
            i32 tw = (i32)slen(g_apps[i].name) * 8;
            draw_text(ix + (64 - tw) / 2, iy + 46, g_apps[i].name, 0xE2E8F0);
        }

        // ── Composited Client Windows (Back-to-Front Z-Order) ─────────────
        bool cursor_resize = false;
        win_lock();
        for (u32 zi = 0; zi < g_zcount; zi++) {
            WinSlot &win = g_wins[g_zorder[zi]];
            if (!win.used || win.minimized) continue;
            bool foc = (win.id == g_focused);
            i32 ox = win.x - WIN_BORDER, oy = win.y - TITLEBAR_H;
            i32 ow = win.w + WIN_BORDER * 2, oh = win.h + TITLEBAR_H + WIN_BORDER;

            // Multi-step soft shadow halo
            fill_rect_alpha(ox + 6, oy + 6, ow, oh, 0x020617, 130);
            fill_rect_alpha(ox + 3, oy + 3, ow + 2, oh + 2, 0x020617, 90);

            // Outer frame + Titlebar gradient
            fill_rect(ox, oy, ow, oh, foc ? 0x38BDF8 : 0x334155);
            for (i32 r = 0; r < TITLEBAR_H - 1; r++) {
                u32 c = foc ? blend_rgb(0x1E3A5F, 0x132642, (u8)((r * 220) / TITLEBAR_H))
                            : blend_rgb(0x1E293B, 0x151E2E, (u8)((r * 220) / TITLEBAR_H));
                fill_rect(win.x, oy + 1 + r, win.w, 1, c);
            }
            fill_rect(win.x, win.y - 1, win.w, 1, foc ? 0x0284C7 : 0x1E293B);

            // Title + active indicator dot
            fill_circle(win.x + 12, oy + 14, 4, foc ? 0x38BDF8 : 0x475569);
            draw_text(win.x + 24, oy + 6, win.title, foc ? 0xF8FAFC : 0x94A3B8);

            // Window control buttons (_, [], X)
            i32 bx_min = win.x + win.w - 78, bx_max = win.x + win.w - 52, bx_cls = win.x + win.w - 26;
            fill_rounded(bx_min, oy + 4, 22, 20, 0x24344D); draw_text(bx_min + 7, oy + 6, "_", 0xE2E8F0);
            fill_rounded(bx_max, oy + 4, 22, 20, 0x24344D); draw_rect(bx_max + 6, oy + 9, 10, 10, 0xE2E8F0);
            bool chov = (cur_x >= bx_cls && cur_x < bx_cls + 22 && cur_y >= oy + 4 && cur_y < oy + 24);
            fill_rounded(bx_cls, oy + 4, 22, 20, chov ? 0xEF4444 : 0x991B1B);
            draw_text(bx_cls + 7, oy + 6, "x", 0xFFFFFF);

            // Blit client shared MemObject pixels into shadow framebuffer
            if (win.pixels) {
                i32 cx0 = win.x < 0 ? -win.x : 0;
                i32 cy0 = win.y < TOPBAR_H ? (TOPBAR_H - win.y) : 0;
                i32 cx1 = (win.x + win.w > W) ? (W - win.x) : win.w;
                i32 cy1 = (win.y + win.h > H) ? (H - win.y) : win.h;
                for (i32 py = cy0; py < cy1; py++) {
                    const u32 *src = win.pixels + (u32)py * SURF_STRIDE_PX;
                    u32 *dst = g_shadow + (u32)(win.y + py) * g_mode.stride_px + (u32)win.x;
                    for (i32 px = cx0; px < cx1; px++) dst[px] = src[px];
                }
            }

            // Bottom-right resize grip indicator
            if (win.resizable && !win.maximized) {
                i32 gx = win.x + win.w, gy = win.y + win.h;
                fill_rect(gx - 10, gy - 2, 8, 1, 0x64748B);
                fill_rect(gx - 6,  gy - 6, 4, 1, 0x64748B);
                if (foc && cur_x >= gx - 14 && cur_x <= gx && cur_y >= gy - 14 && cur_y <= gy) cursor_resize = true;
            }
        }

        // Capture active window title + running flags under lock
        char active_title[48] = "Desktop";
        if (g_focused >= 0 && g_wins[g_focused].used) scopy(active_title, g_wins[g_focused].title, 48);
        bool running[APP_COUNT];
        for (u32 i = 0; i < APP_COUNT; i++) running[i] = app_is_running_locked(g_apps[i].name);
        win_unlock();

        // ── Top Menu Bar (28px translucent bar) ───────────────────────────
        fill_rect(0, 0, W, TOPBAR_H, 0x0A0F1A);
        fill_rect(0, TOPBAR_H - 1, W, 1, 0x1E293B);
        fill_rounded(6, 3, 90, 22, app_menu_open ? 0x0284C7 : 0x162236);
        draw_text(18, 6, "AeroBSD", 0xF8FAFC);
        draw_text(112, 6, active_title, 0x94A3B8);

        // Live UTC wall clock in center
        char clk[32] = "2026-12-22  00:00:00 UTC";
        if (tp_va) {
            const volatile u64 *tp = (const volatile u64 *)tp_va;
            u64 wall_base = tp[3];
            if (wall_base > 1000000000000000000ULL) format_utc_clock(wall_base, clk);
        }
        draw_text(W / 2 - 96, 6, clk, 0xE2E8F0);

        // Right Hardware & Memory strip + Power button
        u64 free_mib = hw_stats[1] / (1024 * 1024), tot_mib = hw_stats[2] / (1024 * 1024);
        u64 used_mib = tot_mib > free_mib ? tot_mib - free_mib : 0;
        char status[64] = "SMP:"; char nbuf[12];
        u64_to_str(hw_stats[0], nbuf, 12); sappend(status, nbuf, 64);
        sappend(status, "  RAM:", 64); u64_to_str(used_mib, nbuf, 12); sappend(status, nbuf, 64);
        sappend(status, "/", 64); u64_to_str(tot_mib, nbuf, 12); sappend(status, nbuf, 64); sappend(status, "M", 64);
        draw_text(W - 320, 6, status, 0x94A3B8);
        fill_circle(W - 102, 14, 4, 0x10B981);
        draw_text(W - 94, 6, "XFS", 0x34D399);
        fill_rounded(W - 62, 3, 56, 22, 0x7F1D1D);
        draw_text(W - 50, 6, "Power", 0xFEE2E2);

        // ── Bottom Floating Glass Dock ────────────────────────────────────
        i32 dock_w = (i32)APP_COUNT * 48 + 20;
        i32 dock_x = (W - dock_w) / 2;
        i32 dock_y = H - 58;
        fill_rect_alpha(dock_x + 3, dock_y + 4, dock_w, 50, 0x020617, 140);
        fill_rounded(dock_x, dock_y, dock_w, 50, 0x0F172A);
        draw_rounded_border(dock_x, dock_y, dock_w, 50, 0x334155);
        for (u32 i = 0; i < APP_COUNT; i++) {
            i32 ix = dock_x + 14 + (i32)i * 48, iy = dock_y + 5;
            bool hov = (cur_x >= ix && cur_x < ix + 38 && cur_y >= dock_y && cur_y < dock_y + 50);
            draw_app_icon(ix, hov ? iy - 3 : iy, i, hov);
            if (running[i]) fill_circle(ix + 18, dock_y + 45, 2, 0x38BDF8);
            if (hov) {
                i32 lw = (i32)slen(g_apps[i].name) * 8 + 14;
                fill_rounded(ix + 18 - lw / 2, dock_y - 26, lw, 22, 0x1E293B);
                draw_rounded_border(ix + 18 - lw / 2, dock_y - 26, lw, 22, 0x475569);
                draw_text(ix + 18 - lw / 2 + 7, dock_y - 23, g_apps[i].name, 0xF8FAFC);
            }
        }

        // ── Dropdown & Context Menus ──────────────────────────────────────
        if (app_menu_open) {
            static const char *ITEMS[8] = {
                "About AeroBSD 0.4", "Terminal", "File Manager (XFS)",
                "Text Editor", "System Monitor", "Calculator", "Show All Windows", "Shut Down..."
            };
            i32 mx = 8, my = TOPBAR_H + 2, mw = 210, row_h = 28;
            fill_rect_alpha(mx + 4, my + 4, mw, 8 * row_h, 0x020617, 150);
            fill_rounded(mx, my, mw, 8 * row_h, 0x0F172A);
            draw_rounded_border(mx, my, mw, 8 * row_h, 0x38BDF8);
            for (i32 i = 0; i < 8; i++) {
                i32 ry = my + i * row_h;
                bool hov = (cur_x >= mx && cur_x < mx + mw && cur_y >= ry && cur_y < ry + row_h);
                if (hov) fill_rect(mx + 2, ry + 2, mw - 4, row_h - 4, 0x1D4ED8);
                draw_text(mx + 12, ry + 6, ITEMS[i], i == 7 ? 0xFCA5A5 : 0xF1F5F9);
            }
        }

        if (ctx_menu_open) {
            static const char *CTX[7] = {
                "Open Terminal", "Open File Manager", "Open Text Editor",
                "Open Sys Monitor", "Open Calculator", "About AeroBSD", "Shut Down"
            };
            i32 row_h = 28;
            fill_rect_alpha(ctx_x + 4, ctx_y + 4, 190, 7 * row_h, 0x020617, 150);
            fill_rounded(ctx_x, ctx_y, 190, 7 * row_h, 0x0F172A);
            draw_rounded_border(ctx_x, ctx_y, 190, 7 * row_h, 0x475569);
            for (i32 i = 0; i < 7; i++) {
                i32 ry = ctx_y + i * row_h;
                bool hov = (cur_x >= ctx_x && cur_x < ctx_x + 190 && cur_y >= ry && cur_y < ry + row_h);
                if (hov) fill_rect(ctx_x + 2, ry + 2, 186, row_h - 4, 0x1D4ED8);
                draw_text(ctx_x + 12, ry + 6, CTX[i], i == 6 ? 0xFCA5A5 : 0xF1F5F9);
            }
        }

        if (about_open) {
            i32 ax = (W - 420) / 2, ay = (H - 230) / 2;
            fill_rect_alpha(ax + 6, ay + 6, 420, 230, 0x020617, 170);
            fill_rounded(ax, ay, 420, 230, 0x0F172A);
            draw_rounded_border(ax, ay, 420, 230, 0x38BDF8);
            draw_text(ax + 24, ay + 22, "AeroBSD 0.4 M4 Workstation", 0x38BDF8);
            draw_text(ax + 24, ay + 54, "Kernel: x86_64 Microkernel (KPTI+eIBRS+VT-d)", 0xE2E8F0);
            draw_text(ax + 24, ay + 78, "Display: Multi-Process MemObject Compositor", 0xCBD5E1);
            draw_text(ax + 24, ay + 102, "Storage: Cleanroom XFS v5 (NVMe) + FAT16 (AHCI)", 0xCBD5E1);
            draw_text(ax + 24, ay + 126, "Network: VirtIO-PCI 1.0 + VT-d IOVA", 0xCBD5E1);
            draw_text(ax + 24, ay + 150, "IPC: Shared RingPair + Capability Transfer", 0x94A3B8);
            fill_rounded(ax + 165, ay + 186, 90, 30, 0x0284C7);
            draw_text(ax + 202, ay + 193, "OK", 0xFFFFFF);
        }

        draw_cursor(cur_x, cur_y, cursor_resize);
        flush_shadow_to_fb();
        sleep_ms(&ring, 16);
    }
}

__asm__(".text\n.globl _start\n_start:\n xorl %ebp,%ebp\n movq %rsp,%rdi\n andq $-16,%rsp\n call displayd_main\n ud2\n");
