// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Graphical XFS v5 & FAT16 File Manager (bin/aero_files, §15 M4)
// Real desktop file explorer talking to storaged & fatd over RingPair RPC.
// ──────────────────────────────────────────────────────────────────────────
#include "aero_gui.h"
#include "../storaged/xfs_rpc.h"

using namespace gui;

static u64 g_xfs_cap = 0;
static xfs_rpc::Req  g_xreq;
static xfs_rpc::Resp g_xresp;

struct FileEntry {
    char name[64];
    u64  size;
    bool is_dir;
};
static FileEntry g_items[24];
static u32       g_count = 0;
static i32       g_sel   = -1;
static char      g_cwd[128] = "/";
static char      g_preview[384] = "Select a file to inspect contents or click 'Edit' to open in Text Editor.";
static char      g_status[64]   = "Mounted: XFS v5 (NVMe) rw";
static u32       g_new_seq = 1;

static void join_path(const char *dir, const char *name, char *out, u32 max) {
    scopy(out, dir, max);
    if (out[slen(out) - 1] != '/') sappend(out, "/", max);
    sappend(out, name, max);
}

static void load_dir(Ring *r) {
    if (!g_xfs_cap) {
        SqEntry ce = {}; ce.opcode = OP_SVC_CONNECT; ce.arg0 = (u64)xfs_rpc::STORAGED_UUID;
        ce.arg1 = slen(xfs_rpc::STORAGED_UUID); ce.arg2 = 1;
        CqEntry cc = {};
        if (ring_call(r, ce, &cc) == 0 && cc.value) g_xfs_cap = (u64)cc.value;
    }
    if (!g_xfs_cap) return;
    __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
    g_xreq.op = xfs_rpc::OP_READDIR; scopy(g_xreq.path, g_cwd, sizeof(g_xreq.path));
    SqEntry re = {}; re.opcode = OP_SVC_CALL; re.handle = g_xfs_cap;
    re.arg0 = (u64)&g_xreq; re.arg1 = sizeof(g_xreq);
    re.arg2 = (u64)&g_xresp; re.arg3 = sizeof(g_xresp);
    if (ring_call(r, re, nullptr) == 0 && g_xresp.status >= 0) {
        g_count = 0; g_sel = -1;
        for (u32 i = 0; i < g_xresp.count && g_count < 24; i++) {
            scopy(g_items[g_count].name, g_xresp.entries[i].name, 64);
            g_items[g_count].size   = g_xresp.entries[i].size;
            g_items[g_count].is_dir = (g_xresp.entries[i].is_dir != 0);
            g_count++;
        }
    }
}

static void load_preview(Ring *r, const char *name) {
    if (!g_xfs_cap) return;
    char full[128]; join_path(g_cwd, name, full, sizeof(full));
    __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
    g_xreq.op = xfs_rpc::OP_READ; scopy(g_xreq.path, full, sizeof(g_xreq.path));
    g_xreq.data_len = 360;
    SqEntry re = {}; re.opcode = OP_SVC_CALL; re.handle = g_xfs_cap;
    re.arg0 = (u64)&g_xreq; re.arg1 = sizeof(g_xreq);
    re.arg2 = (u64)&g_xresp; re.arg3 = sizeof(g_xresp);
    if (ring_call(r, re, nullptr) == 0 && g_xresp.status >= 0) {
        u32 n = g_xresp.count < 360 ? g_xresp.count : 360;
        for (u32 i = 0; i < n; i++) {
            u8 b = g_xresp.data[i];
            g_preview[i] = (b == '\n' || (b >= 32 && b < 127)) ? (char)b : '.';
        }
        g_preview[n] = '\0';
        if (n == 0) scopy(g_preview, "(0 bytes - empty file)", sizeof(g_preview));
    } else {
        scopy(g_preview, "(unreadable)", sizeof(g_preview));
    }
}

extern "C" void app_main(const u64 *sp) {
    Window win = {};
    if (!win.init(sp, "Files - XFS v5 Explorer", 520, 420, 730, 48)) proc_exit(1);

    load_dir(&win.ring);
    bool dirty = true;

    for (;;) {
        GuiEvent evts[8];
        u32 n = win.poll_events(evts, 8);
        for (u32 i = 0; i < n; i++) {
            const GuiEvent &ev = evts[i];
            if (ev.type == EVT_CLOSE) { win.destroy(); proc_exit(0); }
            else if (ev.type == EVT_RESIZE) { win.w = (u32)ev.dx; win.h = (u32)ev.dy; dirty = true; }
            else if (ev.type == EVT_MOUSE_DOWN) {
                i32 mx = ev.x, my = ev.y;
                if (my >= 6 && my < 34) {
                    if (Window::hit(mx, my, 10, 6, 48, 28)) {
                        u32 len = slen(g_cwd);
                        while (len > 1 && g_cwd[len - 1] != '/') len--;
                        if (len > 1) len--;
                        g_cwd[len] = '\0'; if (!g_cwd[0]) scopy(g_cwd, "/", sizeof(g_cwd));
                        load_dir(&win.ring);
                        dirty = true;
                    } else if (Window::hit(mx, my, 64, 6, 70, 28)) {
                        load_dir(&win.ring); scopy(g_status, "Refreshed XFS directory", sizeof(g_status)); dirty = true;
                    } else if (Window::hit(mx, my, 140, 6, 72, 28)) {
                        char num[12]; u64_to_str(g_new_seq++, num, 12);
                        char fn[32] = "note_"; sappend(fn, num, 32); sappend(fn, ".txt", 32);
                        char full[128]; join_path(g_cwd, fn, full, sizeof(full));
                        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
                        g_xreq.op = xfs_rpc::OP_CREATE; scopy(g_xreq.path, full, sizeof(g_xreq.path));
                        SqEntry re = {}; re.opcode = OP_SVC_CALL; re.handle = g_xfs_cap;
                        re.arg0 = (u64)&g_xreq; re.arg1 = sizeof(g_xreq);
                        re.arg2 = (u64)&g_xresp; re.arg3 = sizeof(g_xresp);
                        ring_call(&win.ring, re, nullptr);
                        load_dir(&win.ring);
                        scopy(g_status, "Created ", sizeof(g_status)); sappend(g_status, fn, sizeof(g_status));
                        dirty = true;
                    } else if (Window::hit(mx, my, 218, 6, 66, 28)) {
                        char num[12]; u64_to_str(g_new_seq++, num, 12);
                        char dn[32] = "dir_"; sappend(dn, num, 32);
                        char full[128]; join_path(g_cwd, dn, full, sizeof(full));
                        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
                        g_xreq.op = xfs_rpc::OP_CREATE; g_xreq.flags = 1; scopy(g_xreq.path, full, sizeof(g_xreq.path));
                        SqEntry re = {}; re.opcode = OP_SVC_CALL; re.handle = g_xfs_cap;
                        re.arg0 = (u64)&g_xreq; re.arg1 = sizeof(g_xreq);
                        re.arg2 = (u64)&g_xresp; re.arg3 = sizeof(g_xresp);
                        ring_call(&win.ring, re, nullptr);
                        load_dir(&win.ring);
                        dirty = true;
                    } else if (Window::hit(mx, my, 290, 6, 64, 28) && g_sel >= 0 && !g_items[g_sel].is_dir) {
                        char full[128]; join_path(g_cwd, g_items[g_sel].name, full, sizeof(full));
                        win.set_clip(full);
                        win.launch_app("bin/aero_edit");
                        scopy(g_status, "Opened in Text Editor", sizeof(g_status));
                        dirty = true;
                    } else if (Window::hit(mx, my, 360, 6, 70, 28) && g_sel >= 0) {
                        char full[128]; join_path(g_cwd, g_items[g_sel].name, full, sizeof(full));
                        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
                        g_xreq.op = xfs_rpc::OP_UNLINK; g_xreq.flags = g_items[g_sel].is_dir ? 1U : 0U;
                        scopy(g_xreq.path, full, sizeof(g_xreq.path));
                        SqEntry re = {}; re.opcode = OP_SVC_CALL; re.handle = g_xfs_cap;
                        re.arg0 = (u64)&g_xreq; re.arg1 = sizeof(g_xreq);
                        re.arg2 = (u64)&g_xresp; re.arg3 = sizeof(g_xresp);
                        ring_call(&win.ring, re, nullptr);
                        load_dir(&win.ring);
                        dirty = true;
                    }
                } else if (my >= 68 && my < (i32)win.h - 28 && mx < ((i32)win.w * 56) / 100) {
                    i32 idx = (my - 72) / 24;
                    if (idx >= 0 && idx < (i32)g_count) {
                        if (g_sel == idx && g_items[idx].is_dir) {
                            char next_dir[128]; join_path(g_cwd, g_items[idx].name, next_dir, sizeof(next_dir));
                            scopy(g_cwd, next_dir, sizeof(g_cwd));
                            load_dir(&win.ring);
                        } else {
                            g_sel = idx;
                            if (!g_items[idx].is_dir) load_preview(&win.ring, g_items[idx].name);
                            else scopy(g_preview, "(Directory - click again to open)", sizeof(g_preview));
                        }
                        dirty = true;
                    }
                }
            }
        }

        if (dirty) {
            dirty = false;
            win.clear(0x0F172A);
            // Toolbar
            win.fill_rect(0, 0, (i32)win.w, 40, 0x162236);
            win.fill_rect(0, 39, (i32)win.w, 1, 0x2A3B55);
            win.draw_button(10,  6, 48, 28, "Up",      0x1E293B, 0x475569, 0xE2E8F0);
            win.draw_button(64,  6, 70, 28, "Refresh", 0x1E293B, 0x475569, 0xE2E8F0);
            win.draw_button(140, 6, 72, 28, "+ File",  0x065F46, 0x10B981, 0xECFDF5);
            win.draw_button(218, 6, 66, 28, "+ Dir",   0x1E3A5F, 0x38BDF8, 0xE0F2FE);
            win.draw_button(290, 6, 64, 28, "Edit",    0x78350F, 0xF59E0B, 0xFEF3C7);
            win.draw_button(360, 6, 70, 28, "Delete",  0x7F1D1D, 0xEF4444, 0xFEE2E2);

            // Address Bar
            win.fill_rect(0, 40, (i32)win.w, 26, 0x0B1220);
            win.fill_rect(0, 65, (i32)win.w, 1, 0x1E293B);
            win.draw_text(10, 45, "Path:", 0x64748B);
            win.draw_text(58, 45, g_cwd, 0x38BDF8);

            // Split List & Preview Pane
            i32 split_x = ((i32)win.w * 56) / 100;
            win.fill_rect(split_x, 66, 1, (i32)win.h - 94, 0x1E293B);

            for (u32 i = 0; i < g_count && i < 13; i++) {
                i32 ry = 72 + (i32)i * 24;
                if ((i32)i == g_sel) win.fill_rounded_rect(8, ry, split_x - 16, 22, 0x1E3A5F);
                win.fill_rounded_rect(14, ry + 3, 28, 16, g_items[i].is_dir ? 0x78350F : 0x164E63);
                win.draw_text(16, ry + 3, g_items[i].is_dir ? "DIR" : "FIL", g_items[i].is_dir ? 0xFCD34D : 0x38BDF8);
                win.draw_text(50, ry + 3, g_items[i].name, 0xF1F5F9);
            }

            // Right-side Inspector / Preview
            win.draw_text(split_x + 12, 74, "Inspector", 0x94A3B8);
            win.fill_rect(split_x + 12, 92, (i32)win.w - split_x - 24, 1, 0x334155);
            i32 py = 102, col = 0;
            char line[32] = {};
            i32 cols = ((i32)win.w - split_x - 24) / 8;
            if (cols > 30) cols = 30;
            if (cols < 10) cols = 10;
            for (u32 i = 0; g_preview[i] && py < (i32)win.h - 40; i++) {
                if (g_preview[i] == '\n' || col >= cols) {
                    line[col] = '\0';
                    win.draw_text(split_x + 12, py, line, 0xCBD5E1);
                    py += 18; col = 0;
                    if (g_preview[i] == '\n') continue;
                }
                line[col++] = g_preview[i];
            }
            if (col > 0) { line[col] = '\0'; win.draw_text(split_x + 12, py, line, 0xCBD5E1); }

            // Footer
            win.fill_rect(0, (i32)win.h - 26, (i32)win.w, 26, 0x0A0F1A);
            win.fill_rect(0, (i32)win.h - 26, (i32)win.w, 1, 0x1E293B);
            win.draw_text(10, (i32)win.h - 21, g_status, 0x94A3B8);
            win.commit();
        }
        sleep_ms(&win.ring, 30);
    }
}

__asm__(".text\n.globl _start\n_start:\n xorl %ebp,%ebp\n movq %rsp,%rdi\n andq $-16,%rsp\n call app_main\n ud2\n");
