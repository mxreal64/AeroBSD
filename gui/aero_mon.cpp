// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Live System Monitor & Process Table (bin/aero_mon, §15 M4)
// Real-time OP_SYSINFO telemetry, memory sparkline, and process list.
// ──────────────────────────────────────────────────────────────────────────
#include "aero_gui.h"

using namespace gui;

static u32 g_mem_hist[48] = {};
static u32 g_hist_pos = 0;

extern "C" void app_main(const u64 *sp) {
    Window win = {};
    if (!win.init(sp, "Monitor - AeroBSD System Telemetry", 580, 420, 320, 110)) proc_exit(1);

    SysProcInfo procs[32] = {};
    u32 proc_n = 0;
    u64 stats[3] = {1, 0, 1};
    u64 tick = 0;

    for (;; tick++) {
        GuiEvent evts[8];
        u32 n = win.poll_events(evts, 8);
        for (u32 i = 0; i < n; i++) {
            if (evts[i].type == EVT_CLOSE) { win.destroy(); proc_exit(0); }
            else if (evts[i].type == EVT_RESIZE) { win.w = (u32)evts[i].dx; win.h = (u32)evts[i].dy; }
        }

        if ((tick % 12) == 0) {
            SqEntry s2 = {}; s2.opcode = OP_SYSINFO; s2.arg0 = 2; s2.arg1 = (u64)procs; s2.arg2 = sizeof(procs);
            CqEntry c2 = {};
            if (ring_call(&win.ring, s2, &c2) >= 0 && c2.value > 0) proc_n = (u32)c2.value;

            SqEntry s3 = {}; s3.opcode = OP_SYSINFO; s3.arg0 = 3; s3.arg1 = (u64)stats; s3.arg2 = sizeof(stats);
            ring_call(&win.ring, s3, nullptr);

            u64 tot = stats[2] ? stats[2] : 1;
            u64 used = tot > stats[1] ? (tot - stats[1]) : 0;
            u32 pct = (u32)((used * 100ULL) / tot);
            g_mem_hist[g_hist_pos++ % 48] = pct;

            win.clear(0x0B1220);

            // Top summary cards
            win.fill_rounded_rect(12, 12, 170, 68, 0x162236);
            win.draw_text(22, 20, "SMP CPUs", 0x94A3B8);
            char cbuf[16]; u64_to_str(stats[0], cbuf, 16); sappend(cbuf, " Online", 16);
            win.draw_text(22, 46, cbuf, 0x38BDF8);

            u64 free_m = stats[1] / (1024 * 1024), tot_m = stats[2] / (1024 * 1024);
            u64 used_m = tot_m > free_m ? tot_m - free_m : 0;
            win.fill_rounded_rect(194, 12, (i32)win.w - 206, 68, 0x162236);
            char mb[48] = "Memory: "; char n1[12], n2[12];
            u64_to_str(used_m, n1, 12); u64_to_str(tot_m, n2, 12);
            sappend(mb, n1, 48); sappend(mb, " / ", 48); sappend(mb, n2, 48); sappend(mb, " MiB", 48);
            win.draw_text(208, 20, mb, 0xE2E8F0);
            i32 bar_max = (i32)win.w - 234;
            win.fill_rect(208, 46, bar_max, 14, 0x0B1220);
            i32 fill_w = tot_m ? (i32)(((u64)bar_max * used_m) / tot_m) : 0;
            win.fill_rect(208, 46, fill_w, 14, 0x10B981);

            // Live Scrolling Memory History Graph
            win.fill_rounded_rect(12, 90, (i32)win.w - 24, 54, 0x0F172A);
            win.draw_text(20, 94, "RAM Utilization History", 0x64748B);
            i32 gx = 20, gy = 138, bw = ((i32)win.w - 40) / 48;
            if (bw < 3) bw = 3;
            for (u32 i = 0; i < 48; i++) {
                u32 v = g_mem_hist[(g_hist_pos + i) % 48];
                i32 bh = (i32)(v * 24) / 100; if (bh < 2 && v > 0) bh = 2;
                win.fill_rect(gx + (i32)i * bw, gy - bh, bw - 1, bh, 0xA855F7);
            }

            // Process Table
            win.draw_text(14, 154, "PID   PPID  THR  TICKS    STATE    EXECUTABLE", 0x94A3B8);
            win.fill_rect(12, 174, (i32)win.w - 24, 1, 0x334155);
            i32 y = 182;
            for (u32 i = 0; i < proc_n && y + 18 < (i32)win.h - 10; i++) {
                char row[80] = {}, num[16];
                u64_to_str(procs[i].pid, num, 16); scopy(row, num, 80);
                while (slen(row) < 6) sappend(row, " ", 80);
                u64_to_str(procs[i].ppid, num, 16); sappend(row, num, 80);
                while (slen(row) < 12) sappend(row, " ", 80);
                u64_to_str(procs[i].thread_count, num, 16); sappend(row, num, 80);
                while (slen(row) < 17) sappend(row, " ", 80);
                u64_to_str(procs[i].cpu_ticks, num, 16); sappend(row, num, 80);
                while (slen(row) < 26) sappend(row, " ", 80);
                sappend(row, procs[i].state == 0 ? "RUN      " : "EXIT     ", 80);
                sappend(row, procs[i].name[0] ? procs[i].name : "kernel", 80);
                win.draw_text(14, y, row, procs[i].state == 0 ? 0xE2E8F0 : 0x64748B);
                y += 18;
            }
            win.commit();
        }
        sleep_ms(&win.ring, 30);
    }
}

__asm__(".text\n.globl _start\n_start:\n xorl %ebp,%ebp\n movq %rsp,%rdi\n andq $-16,%rsp\n call app_main\n ud2\n");
