// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — GUI Desktop Calculator (bin/aero_calc, §15 M4)
// Real independent ELF GUI client with clickable keypad + keyboard input.
// ──────────────────────────────────────────────────────────────────────────
#include "aero_gui.h"

using namespace gui;

static i64  g_acc = 0, g_cur = 0;
static char g_op  = 0;
static bool g_new_num = true;
static char g_disp[32] = "0";

static void update_disp() { i64_to_str(g_cur, g_disp, sizeof(g_disp)); }

static void apply_op() {
    if (g_op == '+') g_acc += g_cur;
    else if (g_op == '-') g_acc -= g_cur;
    else if (g_op == '*') g_acc *= g_cur;
    else if (g_op == '/') g_acc = (g_cur != 0) ? (g_acc / g_cur) : 0;
    else if (g_op == '%') g_acc = (g_cur != 0) ? (g_acc % g_cur) : 0;
    else g_acc = g_cur;
    g_cur = g_acc;
    update_disp();
}

static void press_key(char c) {
    if (c >= '0' && c <= '9') {
        if (g_new_num) { g_cur = 0; g_new_num = false; }
        g_cur = g_cur * 10 + (c - '0');
        update_disp();
    } else if (c == 'C' || c == 'c') {
        g_acc = 0; g_cur = 0; g_op = 0; g_new_num = true; update_disp();
    } else if (c == '<') {
        g_cur /= 10; update_disp();
    } else if (c == 'n') {
        g_cur = -g_cur; update_disp();
    } else if (c == '+' || c == '-' || c == '*' || c == '/' || c == '%') {
        if (!g_new_num) apply_op();
        else g_acc = g_cur;
        g_op = c; g_new_num = true;
    } else if (c == '=' || c == '\n' || c == '\r') {
        apply_op();
        g_op = 0; g_new_num = true;
    }
}

extern "C" void app_main(const u64 *sp) {
    Window win = {};
    if (!win.init(sp, "Calc", 276, 360, 480, 140, WIN_NONE)) proc_exit(1);

    static const char *LABELS[5][4] = {
        { "C",   "+/-", "%",   "/" },
        { "7",   "8",   "9",   "*" },
        { "4",   "5",   "6",   "-" },
        { "1",   "2",   "3",   "+" },
        { "<-",  "0",   "00",  "=" },
    };
    static const char KEYS[5][4] = {
        { 'C', 'n', '%', '/' },
        { '7', '8', '9', '*' },
        { '4', '5', '6', '-' },
        { '1', '2', '3', '+' },
        { '<', '0', '0', '=' },
    };

    bool dirty = true;
    for (;;) {
        GuiEvent evts[8];
        u32 n = win.poll_events(evts, 8);
        for (u32 i = 0; i < n; i++) {
            const GuiEvent &ev = evts[i];
            if (ev.type == EVT_CLOSE) { win.destroy(); proc_exit(0); }
            else if (ev.type == EVT_KEY) {
                char ch = (char)(ev.dy & 0xFF);
                if (ch == '\b') ch = '<';
                press_key(ch); dirty = true;
            } else if (ev.type == EVT_MOUSE_DOWN) {
                for (i32 r = 0; r < 5; r++) {
                    for (i32 c = 0; c < 4; c++) {
                        i32 bx = 12 + c * 64, by = 84 + r * 52;
                        if (Window::hit(ev.x, ev.y, bx, by, 58, 44)) {
                            if (r == 4 && c == 2) { press_key('0'); press_key('0'); }
                            else press_key(KEYS[r][c]);
                            dirty = true;
                        }
                    }
                }
            }
        }

        if (dirty) {
            dirty = false;
            win.clear(0x0F172A);
            win.fill_rounded_rect(12, 12, (i32)win.w - 24, 58, 0x090D16);
            win.draw_rect(12, 12, (i32)win.w - 24, 58, 0x334155);
            if (g_op) {
                char op[2] = { g_op, '\0' };
                win.draw_text(22, 20, op, 0xEC4899);
            }
            i32 dw = (i32)slen(g_disp) * 8;
            win.draw_text((i32)win.w - 24 - dw, 36, g_disp, 0xF8FAFC);

            for (i32 r = 0; r < 5; r++) {
                for (i32 c = 0; c < 4; c++) {
                    i32 bx = 12 + c * 64, by = 84 + r * 52;
                    u32 bg = (c == 3) ? 0xBE185D : (r == 0 ? 0x334155 : 0x1E293B);
                    u32 br = (c == 3) ? 0xEC4899 : 0x475569;
                    win.draw_button(bx, by, 58, 44, LABELS[r][c], bg, br, 0xF8FAFC);
                }
            }
            win.commit();
        }
        sleep_ms(&win.ring, 25);
    }
}

__asm__(".text\n.globl _start\n_start:\n xorl %ebp,%ebp\n movq %rsp,%rdi\n andq $-16,%rsp\n call app_main\n ud2\n");
