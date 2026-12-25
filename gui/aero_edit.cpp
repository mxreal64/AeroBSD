// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Multi-line Text Editor (bin/aero_edit, §15 M4)
// Loads & saves files persistently onto XFS v5 via storaged RingPair RPC.
// ──────────────────────────────────────────────────────────────────────────
#include "aero_gui.h"
#include "../storaged/xfs_rpc.h"

using namespace gui;

static constexpr u32 MAX_LINES = 24;
static constexpr u32 MAX_COLS  = 72;

static char g_buf[MAX_LINES][MAX_COLS + 1];
static u32  g_num_lines = 1;
static u32  g_cur_r = 0, g_cur_c = 0;
static char g_path[128] = "/notes.txt";
static char g_status[64] = "Ready";
static bool g_modified = false;

static u64 g_xfs_cap = 0;
static xfs_rpc::Req  g_xreq;
static xfs_rpc::Resp g_xresp;

static bool connect_xfs(Ring *r) {
    if (g_xfs_cap) return true;
    SqEntry ce = {}; ce.opcode = OP_SVC_CONNECT; ce.arg0 = (u64)xfs_rpc::STORAGED_UUID;
    ce.arg1 = slen(xfs_rpc::STORAGED_UUID); ce.arg2 = 1;
    CqEntry cc = {};
    if (ring_call(r, ce, &cc) == 0 && cc.value) g_xfs_cap = (u64)cc.value;
    return g_xfs_cap != 0;
}

static void load_file(Ring *r) {
    for (u32 i = 0; i < MAX_LINES; i++) g_buf[i][0] = '\0';
    g_num_lines = 1; g_cur_r = 0; g_cur_c = 0; g_modified = false;
    if (!connect_xfs(r)) return;
    __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
    g_xreq.op = xfs_rpc::OP_READ; scopy(g_xreq.path, g_path, sizeof(g_xreq.path));
    g_xreq.data_len = 1500;
    SqEntry re = {}; re.opcode = OP_SVC_CALL; re.handle = g_xfs_cap;
    re.arg0 = (u64)&g_xreq; re.arg1 = sizeof(g_xreq);
    re.arg2 = (u64)&g_xresp; re.arg3 = sizeof(g_xresp);
    if (ring_call(r, re, nullptr) == 0 && g_xresp.status >= 0) {
        u32 row = 0, col = 0;
        for (u32 i = 0; i < g_xresp.count && row < MAX_LINES; i++) {
            char c = (char)g_xresp.data[i];
            if (c == '\n') { g_buf[row][col] = '\0'; row++; col = 0; }
            else if (c >= 32 && c < 127 && col < MAX_COLS) { g_buf[row][col++] = c; }
        }
        g_buf[row < MAX_LINES ? row : MAX_LINES - 1][col] = '\0';
        g_num_lines = (row < MAX_LINES) ? (row + 1) : MAX_LINES;
        g_cur_r = g_num_lines - 1; g_cur_c = slen(g_buf[g_cur_r]);
        scopy(g_status, "Loaded from XFS v5", sizeof(g_status));
    } else {
        scopy(g_buf[0], "Welcome to AeroBSD Notes!", MAX_COLS + 1);
        scopy(g_buf[1], "Type text below and click 'Save XFS' to persist to NVMe.", MAX_COLS + 1);
        g_num_lines = 2; g_cur_r = 1; g_cur_c = slen(g_buf[1]);
        scopy(g_status, "New document", sizeof(g_status));
    }
}

static void save_file(Ring *r) {
    if (!connect_xfs(r)) return;
    __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
    g_xreq.op = xfs_rpc::OP_CREATE; scopy(g_xreq.path, g_path, sizeof(g_xreq.path));
    SqEntry ce = {}; ce.opcode = OP_SVC_CALL; ce.handle = g_xfs_cap;
    ce.arg0 = (u64)&g_xreq; ce.arg1 = sizeof(g_xreq);
    ce.arg2 = (u64)&g_xresp; ce.arg3 = sizeof(g_xresp);
    ring_call(r, ce, nullptr);

    __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
    g_xreq.op = xfs_rpc::OP_WRITE; scopy(g_xreq.path, g_path, sizeof(g_xreq.path));
    u32 pos = 0;
    for (u32 r0 = 0; r0 < g_num_lines && pos + 2 < xfs_rpc::MAX_DATA; r0++) {
        for (u32 c = 0; g_buf[r0][c] && pos + 2 < xfs_rpc::MAX_DATA; c++) {
            g_xreq.data[pos++] = (u8)g_buf[r0][c];
        }
        g_xreq.data[pos++] = '\n';
    }
    g_xreq.data_len = pos;
    SqEntry we = {}; we.opcode = OP_SVC_CALL; we.handle = g_xfs_cap;
    we.arg0 = (u64)&g_xreq; we.arg1 = sizeof(g_xreq);
    we.arg2 = (u64)&g_xresp; we.arg3 = sizeof(g_xresp);
    if (ring_call(r, we, nullptr) == 0 && g_xresp.status >= 0) {
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq)); g_xreq.op = xfs_rpc::OP_SYNC;
        ring_call(r, we, nullptr);
        g_modified = false;
        scopy(g_status, "Saved & synced to XFS v5!", sizeof(g_status));
    } else {
        scopy(g_status, "Save failed", sizeof(g_status));
    }
}

extern "C" void app_main(const u64 *sp) {
    Window win = {};
    if (!win.init(sp, "Editor - AeroBSD Notes", 560, 400, 220, 140)) proc_exit(1);

    char clip[112];
    if (win.get_clip(clip, sizeof(clip)) && clip[0] == '/') scopy(g_path, clip, sizeof(g_path));
    load_file(&win.ring);

    bool focused = true, dirty = true;
    u64 tick = 0;

    for (;; tick++) {
        GuiEvent evts[8];
        u32 n = win.poll_events(evts, 8);
        for (u32 i = 0; i < n; i++) {
            const GuiEvent &ev = evts[i];
            if (ev.type == EVT_CLOSE) { win.destroy(); proc_exit(0); }
            else if (ev.type == EVT_RESIZE) { win.w = (u32)ev.dx; win.h = (u32)ev.dy; dirty = true; }
            else if (ev.type == EVT_FOCUS)  { focused = (ev.dx != 0); dirty = true; }
            else if (ev.type == EVT_MOUSE_DOWN) {
                if (Window::hit(ev.x, ev.y, 10, 6, 86, 28)) { save_file(&win.ring); dirty = true; }
                else if (Window::hit(ev.x, ev.y, 104, 6, 74, 28)) { load_file(&win.ring); dirty = true; }
                else if (ev.y >= 46) {
                    u32 row = (u32)((ev.y - 46) / 18);
                    if (row < g_num_lines) {
                        g_cur_r = row;
                        u32 col = ev.x > 46 ? (u32)((ev.x - 46) / 8) : 0;
                        u32 ll = slen(g_buf[row]);
                        g_cur_c = col < ll ? col : ll;
                        dirty = true;
                    }
                }
            } else if (ev.type == EVT_KEY) {
                char ch = (char)(ev.dy & 0xFF);
                if (ch == '\n' || ch == '\r') {
                    if (g_num_lines < MAX_LINES) {
                        for (u32 r0 = g_num_lines; r0 > g_cur_r + 1; r0--) scopy(g_buf[r0], g_buf[r0 - 1], MAX_COLS + 1);
                        scopy(g_buf[g_cur_r + 1], g_buf[g_cur_r] + g_cur_c, MAX_COLS + 1);
                        g_buf[g_cur_r][g_cur_c] = '\0';
                        g_num_lines++; g_cur_r++; g_cur_c = 0; g_modified = true; dirty = true;
                    }
                } else if (ch == '\b') {
                    if (g_cur_c > 0) {
                        u32 l = slen(g_buf[g_cur_r]);
                        for (u32 k = g_cur_c - 1; k < l; k++) g_buf[g_cur_r][k] = g_buf[g_cur_r][k + 1];
                        g_cur_c--; g_modified = true; dirty = true;
                    } else if (g_cur_r > 0) {
                        u32 prev_len = slen(g_buf[g_cur_r - 1]);
                        sappend(g_buf[g_cur_r - 1], g_buf[g_cur_r], MAX_COLS + 1);
                        for (u32 r0 = g_cur_r; r0 + 1 < g_num_lines; r0++) scopy(g_buf[r0], g_buf[r0 + 1], MAX_COLS + 1);
                        g_num_lines--; g_cur_r--; g_cur_c = prev_len; g_modified = true; dirty = true;
                    }
                } else if (ch >= 32 && ch < 127) {
                    u32 l = slen(g_buf[g_cur_r]);
                    if (l < MAX_COLS) {
                        for (u32 k = l + 1; k > g_cur_c; k--) g_buf[g_cur_r][k] = g_buf[g_cur_r][k - 1];
                        g_buf[g_cur_r][g_cur_c++] = ch;
                        g_modified = true; dirty = true;
                    }
                }
            }
        }

        if (dirty || (focused && (tick % 20) == 0)) {
            dirty = false;
            win.clear(0x111827);
            win.fill_rect(0, 0, (i32)win.w, 40, 0x162236);
            win.fill_rect(0, 39, (i32)win.w, 1, 0x2A3B55);
            win.draw_button(10,  6, 86, 28, "Save XFS", 0x065F46, 0x10B981, 0xECFDF5);
            win.draw_button(104, 6, 74, 28, "Reload",   0x1E293B, 0x475569, 0xE2E8F0);
            win.draw_text(192, 12, g_path, 0x38BDF8);
            if (g_modified) win.draw_text((i32)win.w - 76, 12, "[edited]", 0xFBBF24);

            // Gutter + Lines
            win.fill_rect(0, 40, 38, (i32)win.h - 66, 0x0B1220);
            win.fill_rect(38, 40, 1, (i32)win.h - 66, 0x1E293B);
            for (u32 r0 = 0; r0 < g_num_lines; r0++) {
                i32 ry = 46 + (i32)r0 * 18;
                if (ry > (i32)win.h - 44) break;
                char ln[8]; u64_to_str(r0 + 1, ln, 8);
                win.draw_text(10, ry, ln, r0 == g_cur_r ? 0x38BDF8 : 0x475569);
                win.draw_text(46, ry, g_buf[r0], 0xE2E8F0);
                if (focused && r0 == g_cur_r && ((tick / 15) & 1) == 0) {
                    win.fill_rect(46 + (i32)g_cur_c * 8, ry + 1, 2, 15, 0x38BDF8);
                }
            }

            win.fill_rect(0, (i32)win.h - 26, (i32)win.w, 26, 0x0A0F1A);
            win.fill_rect(0, (i32)win.h - 26, (i32)win.w, 1, 0x1E293B);
            win.draw_text(10, (i32)win.h - 21, g_status, 0x94A3B8);
            win.commit();
        }
        sleep_ms(&win.ring, 20);
    }
}

__asm__(".text\n.globl _start\n_start:\n xorl %ebp,%ebp\n movq %rsp,%rdi\n andq $-16,%rsp\n call app_main\n ud2\n");
