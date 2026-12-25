// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Real GUI Terminal Emulator (bin/aero_term, §15 M4)
// Connects to storaged (XFS v5), fatd (FAT16 ESP), netd (VirtIO-Net), and
// renders into its own shared MemObject surface via ui/compositor.
// ──────────────────────────────────────────────────────────────────────────
#include "aero_gui.h"
#include "../storaged/xfs_rpc.h"

using namespace gui;

static constexpr char FATD_UUID[] = "fat/esp";
static constexpr char NETD_UUID[] = "net/eth0";

struct TermLine {
    u32  color;
    char text[96];
};

static constexpr u32 MAX_HIST = 96;
static TermLine g_lines[MAX_HIST];
static u32      g_line_cnt = 0;
static i32      g_scroll   = 0;
static char     g_cwd[128] = "/";
static char     g_cmd[96]  = "";
static u32      g_cmd_len  = 0;

static u64 g_xfs_cap = 0, g_fat_cap = 0, g_net_cap = 0;
static xfs_rpc::Req  g_xreq;
static xfs_rpc::Resp g_xresp;

static void term_push(const char *s, u32 col = 0xCBD5E1) {
    if (g_line_cnt < MAX_HIST) {
        g_lines[g_line_cnt].color = col;
        scopy(g_lines[g_line_cnt].text, s, 96);
        g_line_cnt++;
    } else {
        for (u32 i = 0; i + 1 < MAX_HIST; i++) g_lines[i] = g_lines[i + 1];
        g_lines[MAX_HIST - 1].color = col;
        scopy(g_lines[MAX_HIST - 1].text, s, 96);
    }
    g_scroll = 0;
}

static void resolve_path(const char *arg, char *out, u32 max) {
    if (!arg || !arg[0]) { scopy(out, g_cwd, max); return; }
    if (arg[0] == '/') { scopy(out, arg, max); return; }
    scopy(out, g_cwd, max);
    if (out[slen(out) - 1] != '/') sappend(out, "/", max);
    sappend(out, arg, max);
}

static u64 ensure_svc(Ring *r, u64 &cache, const char *uuid) {
    if (cache) return cache;
    SqEntry ce = {}; ce.opcode = OP_SVC_CONNECT; ce.user_data = 0x901;
    ce.arg0 = (u64)uuid; ce.arg1 = slen(uuid); ce.arg2 = 1;
    CqEntry cc = {};
    if (ring_call(r, ce, &cc) == 0 && cc.value) cache = (u64)cc.value;
    return cache;
}

static i32 call_xfs(Ring *r) {
    u64 cap = ensure_svc(r, g_xfs_cap, xfs_rpc::STORAGED_UUID);
    if (!cap) return -2;
    SqEntry se = {}; se.opcode = OP_SVC_CALL; se.user_data = 0x902; se.handle = cap;
    se.arg0 = (u64)&g_xreq; se.arg1 = sizeof(g_xreq);
    se.arg2 = (u64)&g_xresp; se.arg3 = sizeof(g_xresp);
    CqEntry sc = {};
    if (ring_call(r, se, &sc) != 0) return -5;
    return g_xresp.status;
}

static void exec_command(Window &win, const char *line) {
    char pfx[112] = "aerobsd:"; sappend(pfx, g_cwd, 112); sappend(pfx, "# ", 112); sappend(pfx, line, 112);
    term_push(pfx, 0x38BDF8);

    // Split verb + rest
    char cmd[32] = {}; const char *rest = line;
    while (*rest == ' ') rest++;
    u32 ci = 0;
    while (*rest && *rest != ' ' && ci + 1 < sizeof(cmd)) cmd[ci++] = *rest++;
    cmd[ci] = '\0';
    while (*rest == ' ') rest++;

    if (!cmd[0]) return;
    if (seq(cmd, "help")) {
        term_push("XFS v5:  ls [dir] | cd <dir> | cat <f> | touch <f> | write <f> <txt>", 0xA7F3D0);
        term_push("         mkdir <d> | rm <f> | statfs | sync", 0xA7F3D0);
        term_push("System:  ps | free | uname | net | fat | open <app> | clear | exit", 0xBAE6FD);
    } else if (seq(cmd, "clear")) {
        g_line_cnt = 0;
    } else if (seq(cmd, "exit")) {
        win.destroy();
        proc_exit(0);
    } else if (seq(cmd, "uname")) {
        term_push("AeroBSD 0.4 M4 Workstation x86_64-elf (RingPair + VT-d + XFS v5)", 0xE2E8F0);
    } else if (seq(cmd, "pwd")) {
        term_push(g_cwd, 0xE2E8F0);
    } else if (seq(cmd, "cd")) {
        if (!rest[0] || seq(rest, "/")) { scopy(g_cwd, "/", sizeof(g_cwd)); return; }
        if (seq(rest, "..")) {
            u32 n = slen(g_cwd);
            while (n > 1 && g_cwd[n - 1] != '/') n--;
            if (n > 1) n--;
            g_cwd[n] = '\0';
            if (!g_cwd[0]) scopy(g_cwd, "/", sizeof(g_cwd));
            return;
        }
        char p[128]; resolve_path(rest, p, sizeof(p));
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
        g_xreq.op = xfs_rpc::OP_STAT; scopy(g_xreq.path, p, sizeof(g_xreq.path));
        if (call_xfs(&win.ring) >= 0 && g_xresp.is_dir) scopy(g_cwd, p, sizeof(g_cwd));
        else term_push("cd: not a directory", 0xFCA5A5);
    } else if (seq(cmd, "ls")) {
        char p[128]; resolve_path(rest, p, sizeof(p));
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
        g_xreq.op = xfs_rpc::OP_READDIR; scopy(g_xreq.path, p, sizeof(g_xreq.path));
        if (call_xfs(&win.ring) >= 0) {
            if (g_xresp.count == 0) term_push("(empty directory)", 0x94A3B8);
            for (u32 i = 0; i < g_xresp.count; i++) {
                char row[96] = {};
                scopy(row, g_xresp.entries[i].is_dir ? "d  " : "-  ", 96);
                char sz[16]; u64_to_str(g_xresp.entries[i].size, sz, 16);
                sappend(row, sz, 96);
                while (slen(row) < 12) sappend(row, " ", 96);
                sappend(row, g_xresp.entries[i].name, 96);
                term_push(row, g_xresp.entries[i].is_dir ? 0xFCD34D : 0xE2E8F0);
            }
        } else {
            term_push("ls: XFS error", 0xFCA5A5);
        }
    } else if (seq(cmd, "touch") && rest[0]) {
        char p[128]; resolve_path(rest, p, sizeof(p));
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
        g_xreq.op = xfs_rpc::OP_CREATE; scopy(g_xreq.path, p, sizeof(g_xreq.path));
        term_push(call_xfs(&win.ring) >= 0 ? "created file on XFS v5" : "touch failed", 0x4ADE80);
    } else if (seq(cmd, "mkdir") && rest[0]) {
        char p[128]; resolve_path(rest, p, sizeof(p));
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
        g_xreq.op = xfs_rpc::OP_CREATE; g_xreq.flags = 1; scopy(g_xreq.path, p, sizeof(g_xreq.path));
        term_push(call_xfs(&win.ring) >= 0 ? "created directory" : "mkdir failed", 0x4ADE80);
    } else if (seq(cmd, "rm") && rest[0]) {
        char p[128]; resolve_path(rest, p, sizeof(p));
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
        g_xreq.op = xfs_rpc::OP_UNLINK; scopy(g_xreq.path, p, sizeof(g_xreq.path));
        term_push(call_xfs(&win.ring) >= 0 ? "removed" : "rm failed", 0xFDE68A);
    } else if (seq(cmd, "write") && rest[0]) {
        char fn[64] = {}; u32 fi = 0;
        while (*rest && *rest != ' ' && fi + 1 < sizeof(fn)) fn[fi++] = *rest++;
        fn[fi] = '\0';
        while (*rest == ' ') rest++;
        char p[128]; resolve_path(fn, p, sizeof(p));
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
        g_xreq.op = xfs_rpc::OP_CREATE; scopy(g_xreq.path, p, sizeof(g_xreq.path));
        (void)call_xfs(&win.ring);
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
        g_xreq.op = xfs_rpc::OP_WRITE; scopy(g_xreq.path, p, sizeof(g_xreq.path));
        u32 dlen = slen(rest); if (dlen > 512) dlen = 512;
        g_xreq.data_len = dlen;
        for (u32 i = 0; i < dlen; i++) g_xreq.data[i] = (u8)rest[i];
        term_push(call_xfs(&win.ring) >= 0 ? "wrote to XFS v5" : "write failed", 0x4ADE80);
    } else if (seq(cmd, "cat") && rest[0]) {
        char p[128]; resolve_path(rest, p, sizeof(p));
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq));
        g_xreq.op = xfs_rpc::OP_READ; scopy(g_xreq.path, p, sizeof(g_xreq.path));
        g_xreq.data_len = 512;
        if (call_xfs(&win.ring) >= 0) {
            char ln[92] = {}; u32 li = 0;
            for (u32 i = 0; i < g_xresp.count; i++) {
                char c = (char)g_xresp.data[i];
                if (c == '\n' || li >= 88) { ln[li] = '\0'; term_push(ln, 0xE2E8F0); li = 0; }
                if (c != '\n' && c != '\r') ln[li++] = c;
            }
            if (li > 0 || g_xresp.count == 0) { ln[li] = '\0'; term_push(ln[0] ? ln : "(empty)", 0xE2E8F0); }
        } else {
            term_push("cat: file not found", 0xFCA5A5);
        }
    } else if (seq(cmd, "sync")) {
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq)); g_xreq.op = xfs_rpc::OP_SYNC;
        term_push(call_xfs(&win.ring) >= 0 ? "XFS v5 synced to NVMe" : "sync failed", 0x4ADE80);
    } else if (seq(cmd, "statfs")) {
        __builtin_memset(&g_xreq, 0, sizeof(g_xreq)); g_xreq.op = xfs_rpc::OP_STATFS;
        if (call_xfs(&win.ring) >= 0) {
            char row[96] = "XFS v5  bsize="; char n[16];
            u64_to_str(g_xresp.statfs.blocksize, n, 16); sappend(row, n, 96);
            sappend(row, "  free_blk=", 96); u64_to_str(g_xresp.statfs.fdblocks, n, 16); sappend(row, n, 96);
            sappend(row, "/", 96); u64_to_str(g_xresp.statfs.dblocks, n, 16); sappend(row, n, 96);
            term_push(row, 0xE2E8F0);
        }
    } else if (seq(cmd, "ps")) {
        SysProcInfo procs[32];
        SqEntry se = {}; se.opcode = OP_SYSINFO; se.arg0 = 2; se.arg1 = (u64)procs; se.arg2 = sizeof(procs);
        CqEntry sc = {};
        if (ring_call(&win.ring, se, &sc) >= 0) {
            term_push("PID   PPID  THR  TICKS   NAME", 0x94A3B8);
            for (i64 i = 0; i < sc.value; i++) {
                char row[96] = {}, n[16];
                u64_to_str(procs[i].pid, n, 16); scopy(row, n, 96);
                while (slen(row) < 6) sappend(row, " ", 96);
                u64_to_str(procs[i].ppid, n, 16); sappend(row, n, 96);
                while (slen(row) < 12) sappend(row, " ", 96);
                u64_to_str(procs[i].thread_count, n, 16); sappend(row, n, 96);
                while (slen(row) < 17) sappend(row, " ", 96);
                u64_to_str(procs[i].cpu_ticks, n, 16); sappend(row, n, 96);
                while (slen(row) < 25) sappend(row, " ", 96);
                sappend(row, procs[i].name[0] ? procs[i].name : "kernel", 96);
                term_push(row, 0xE2E8F0);
            }
        }
    } else if (seq(cmd, "free")) {
        u64 stats[3] = {};
        SqEntry se = {}; se.opcode = OP_SYSINFO; se.arg0 = 3; se.arg1 = (u64)stats; se.arg2 = sizeof(stats);
        ring_call(&win.ring, se, nullptr);
        char row[96] = "Free RAM: "; char n[16];
        u64_to_str(stats[1] / (1024 * 1024), n, 16); sappend(row, n, 96);
        sappend(row, " MiB / Total: ", 96);
        u64_to_str(stats[2] / (1024 * 1024), n, 16); sappend(row, n, 96); sappend(row, " MiB", 96);
        term_push(row, 0xE2E8F0);
    } else if (seq(cmd, "fat")) {
        u64 cap = ensure_svc(&win.ring, g_fat_cap, FATD_UUID);
        static struct { u32 cmd; char path[64]; } rq = { 1, "/EFI/aerobsd" };
        static struct { i32 st; u32 cnt; char names[12][32]; } rp;
        SqEntry se = {}; se.opcode = OP_SVC_CALL; se.handle = cap;
        se.arg0 = (u64)&rq; se.arg1 = sizeof(rq); se.arg2 = (u64)&rp; se.arg3 = sizeof(rp);
        if (cap && ring_call(&win.ring, se, nullptr) == 0 && rp.st == 0) {
            for (u32 i = 0; i < rp.cnt && i < 12; i++) term_push(rp.names[i], 0xFCD34D);
        } else {
            term_push("fat: fatd unreachable", 0xFCA5A5);
        }
    } else if (seq(cmd, "net")) {
        u64 cap = ensure_svc(&win.ring, g_net_cap, NETD_UUID);
        static struct { u32 cmd; u8 pad[60]; } rq = { 1, {} };
        static struct { i32 st; char info[120]; } rp;
        SqEntry se = {}; se.opcode = OP_SVC_CALL; se.handle = cap;
        se.arg0 = (u64)&rq; se.arg1 = sizeof(rq); se.arg2 = (u64)&rp; se.arg3 = sizeof(rp);
        if (cap && ring_call(&win.ring, se, nullptr) == 0) term_push(rp.info[0] ? rp.info : "net/eth0 online (VT-d VirtIO-Net)", 0x93C5FD);
        else term_push("net/eth0: unreachable", 0xFCA5A5);
    } else if (seq(cmd, "open") && rest[0]) {
        char p[48] = "bin/aero_"; sappend(p, rest, 48);
        win.launch_app(p);
        term_push("launched desktop app", 0x34D399);
    } else {
        term_push("unknown command (type 'help')", 0xFCA5A5);
    }
}

extern "C" void app_main(const u64 *sp) {
    Window win = {};
    if (!win.init(sp, "Terminal - AeroBSD Shell", 600, 420, 108, 48)) proc_exit(1);

    term_push("AeroBSD 0.4 M4 Interactive XFS Terminal (PID isolated)", 0x38BDF8);
    term_push("Type 'help' for XFS v5, FAT16, process, & app commands.", 0x94A3B8);

    bool focused = true;
    bool dirty = true;
    u64 tick = 0;

    for (;; tick++) {
        GuiEvent evts[8];
        u32 n = win.poll_events(evts, 8);
        for (u32 i = 0; i < n; i++) {
            const GuiEvent &ev = evts[i];
            if (ev.type == EVT_CLOSE) { win.destroy(); proc_exit(0); }
            else if (ev.type == EVT_RESIZE) { win.w = (u32)ev.dx; win.h = (u32)ev.dy; dirty = true; }
            else if (ev.type == EVT_FOCUS)  { focused = (ev.dx != 0); dirty = true; }
            else if (ev.type == EVT_MOUSE_WHEEL) {
                g_scroll += (ev.dx > 0) ? 2 : -2;
                if (g_scroll < 0) g_scroll = 0;
                if (g_scroll >= (i32)g_line_cnt) g_scroll = (i32)g_line_cnt - 1;
                dirty = true;
            } else if (ev.type == EVT_KEY) {
                char ch = (char)(ev.dy & 0xFF);
                if (ch == '\n' || ch == '\r') {
                    g_cmd[g_cmd_len] = '\0';
                    exec_command(win, g_cmd);
                    g_cmd_len = 0; g_cmd[0] = '\0';
                    dirty = true;
                } else if (ch == '\b') {
                    if (g_cmd_len > 0) { g_cmd[--g_cmd_len] = '\0'; dirty = true; }
                } else if (ch >= 32 && ch < 127 && g_cmd_len + 1 < sizeof(g_cmd)) {
                    g_cmd[g_cmd_len++] = ch; g_cmd[g_cmd_len] = '\0';
                    dirty = true;
                }
            }
        }

        if (dirty || (focused && (tick % 20) == 0)) {
            dirty = false;
            win.clear(0x090D16);
            // Status subheader
            win.fill_rect(0, 0, (i32)win.w, 24, 0x0F172A);
            win.fill_rect(0, 23, (i32)win.w, 1, 0x1E293B);
            win.draw_text(10, 4, "CWD:", 0x64748B);
            win.draw_text(46, 4, g_cwd, 0x38BDF8);
            win.draw_text((i32)win.w - 130, 4, "XFS v5 + SVC", 0x34D399);

            i32 max_rows = ((i32)win.h - 40) / 18;
            if (max_rows < 1) max_rows = 1;
            i32 end_idx = (i32)g_line_cnt - g_scroll;
            if (end_idx < 0) end_idx = 0;
            i32 start_idx = end_idx - (max_rows - 1);
            if (start_idx < 0) start_idx = 0;

            i32 y = 30;
            for (i32 i = start_idx; i < end_idx; i++) {
                win.draw_text(12, y, g_lines[i].text, g_lines[i].color);
                y += 18;
            }
            char pr[128] = "aerobsd:"; sappend(pr, g_cwd, 128); sappend(pr, "# ", 128); sappend(pr, g_cmd, 128);
            win.draw_text(12, y, pr, 0x4ADE80);
            if (focused && ((tick / 15) & 1) == 0) {
                win.fill_rect(12 + (i32)slen(pr) * 8, y + 1, 8, 14, 0x4ADE80);
            }
            win.commit();
        }
        sleep_ms(&win.ring, 20);
    }
}

__asm__(".text\n.globl _start\n_start:\n xorl %ebp,%ebp\n movq %rsp,%rdi\n andq $-16,%rsp\n call app_main\n ud2\n");
