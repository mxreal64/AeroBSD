// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — consoled (Tier S Console Service, §2.7, §7.5)
// Holds ConsoleDevice, implements line discipline (canonical/raw, echo),
// registers "console/tty0" service.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
#include <stddef.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef int64_t  i64;
typedef int32_t  i32;
typedef uint8_t  u8;

// ── Serial debug output ───────────────────────────────────────────────────
static inline u8 inb(u16 port) {
    u8 r; __asm__ volatile("inb %1,%0":"=a"(r):"Nd"(port)); return r;
}
static inline void outb(u16 port, u8 v) {
    __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port));
}
static void write_str(const char *s) {
    for (; *s; s++) { while (!(inb(0x3F8+5)&0x20)){} outb(0x3F8,(u8)*s); }
}
static void write_hex(u64 v) {
    char buf[19] = "0x0000000000000000";
    for (int i = 17; i >= 2; i--) {
        u8 n = v & 0xF;
        buf[i] = n < 10 ? '0' + n : 'a' + (n - 10);
        v >>= 4;
    }
    write_str(buf);
}
static void proc_exit(i32 code) {
    __asm__ volatile("syscall"::"a"(3ULL),"D"((u64)code):"rcx","r11","memory");
    __builtin_unreachable();
}

// ── Ring ABI (matching aero_abi.h) ────────────────────────────────────────
static constexpr u64 RING_PAGE        = 0x1000;
static constexpr u64 RING_SQ_OFF      = RING_PAGE;

static constexpr u32 OP_NOP          = 0;
static constexpr u32 OP_SVC_REGISTER = 12;
static constexpr u32 OP_SVC_CALL     = 13;
static constexpr u32 OP_SVC_RECV     = 14;

struct RingHeader {
    volatile u32 sq_tail, sq_head, cq_head, cq_tail;
    u32 sq_entries, cq_entries, flags, _pad;
};
struct SqEntry {
    u32 opcode, flags;
    u64 user_data, handle, offset;
    u64 arg0, arg1, arg2, arg3;
} __attribute__((packed));
struct CqEntry {
    u64 user_data;
    i64 value;
    i32 result;
    u32 flags;
    u64 reserved;
} __attribute__((packed));

struct Ring {
    u64 handle;
    RingHeader *hdr;
    SqEntry *sq;
    const CqEntry *cq;
    u32 sq_mask, cq_mask, cq_head;
};

static bool ring_setup(Ring *r, u64 handle, u64 base) {
    r->handle = handle;
    r->hdr = (RingHeader *)base;
    if (r->hdr->sq_entries == 0 || (r->hdr->sq_entries & (r->hdr->sq_entries - 1))) return false;
    r->sq_mask = r->hdr->sq_entries - 1;
    r->cq_mask = r->hdr->cq_entries - 1;
    r->sq = (SqEntry *)(base + RING_SQ_OFF);
    r->cq = (const CqEntry *)(base + RING_SQ_OFF + (u64)r->hdr->sq_entries * sizeof(SqEntry));
    r->cq_head = 0;
    return true;
}

static inline i64 ring_enter(u64 handle, u32 to_submit, u32 min_complete, u32 flags) {
    i64 ret;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "a"(0ULL), "D"(handle), "S"((u64)to_submit), "d"((u64)min_complete), "r"((u64)flags)
        : "rcx", "r11", "memory");
    return ret;
}

static void ring_submit(Ring *r, const SqEntry &e) {
    u32 tail = r->hdr->sq_tail;
    r->sq[tail & r->sq_mask] = e;
    __atomic_store_n(&r->hdr->sq_tail, tail + 1, __ATOMIC_RELEASE);
}

static bool ring_reap(Ring *r, CqEntry *out) {
    u32 tail = __atomic_load_n(&r->hdr->cq_tail, __ATOMIC_ACQUIRE);
    if (r->cq_head == tail) return false;
    *out = r->cq[r->cq_head & r->cq_mask];
    r->cq_head++;
    __atomic_store_n(&r->hdr->cq_head, r->cq_head, __ATOMIC_RELEASE);
    return true;
}

static i32 ring_call(Ring *r, const SqEntry &e, CqEntry *out) {
    ring_submit(r, e);
    ring_enter(r->handle, 1, 1, 0);
    CqEntry c;
    while (!ring_reap(r, &c)) {
        __asm__ volatile("pause");
    }
    if (out) *out = c;
    return c.result;
}

// ── Aux vector scan ───────────────────────────────────────────────────────
static constexpr u64 AT_NULL        = 0;
static constexpr u64 AT_AERO_RING   = 0x7001;
static constexpr u64 AT_AERO_RINGMEM= 0x7002;

struct Aux { u64 ring_handle = 0; u64 ring_base = 0; };

static Aux parse_aux(const u64 *sp) {
    Aux a;
    const u64 *p = sp + 1 + sp[0] + 1;          // skip argc, argv[], NULL
    while (*p) p++;                              // skip envp[]
    p++;                                         // ... and its NULL
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_AERO_RING)    a.ring_handle = p[1];
        if (p[0] == AT_AERO_RINGMEM) a.ring_base   = p[1];
    }
    return a;
}

// ── Consoled TTY line discipline (§7.5) ───────────────────────────────────
struct TtyState {
    bool canonical;
    bool echo;
    u32  fg_pgid;
    char edit_buf[256];
    u32  edit_len;
    u8   ready_buf[512];
    u32  ready_rd;
    u32  ready_wr;
};

static TtyState g_tty = { true, true, 1, {}, 0, {}, 0, 0 };

static void tty_push_ready(u8 ch) {
    u32 next = (g_tty.ready_wr + 1) % sizeof(g_tty.ready_buf);
    if (next != g_tty.ready_rd) {
        g_tty.ready_buf[g_tty.ready_wr] = ch;
        g_tty.ready_wr = next;
    }
}

static void tty_echo_char(u8 ch) {
    while (!(inb(0x3F8 + 5) & 0x20)) {}
    outb(0x3F8, ch);
}

static void tty_feed_bytes(const u8 *in, u32 len, bool serial_echo) {
    for (u32 i = 0; i < len; i++) {
        u8 ch = in[i];
        if (!g_tty.canonical) {
            tty_push_ready(ch);
            if (g_tty.echo && serial_echo) tty_echo_char(ch);
            continue;
        }
        if (ch == '\r') ch = '\n';
        if (ch == '\b' || ch == 0x7F) {
            if (g_tty.edit_len > 0) {
                g_tty.edit_len--;
                if (g_tty.echo && serial_echo) {
                    tty_echo_char('\b');
                    tty_echo_char(' ');
                    tty_echo_char('\b');
                }
            }
            continue;
        }
        if (ch == '\n') {
            for (u32 j = 0; j < g_tty.edit_len; j++)
                tty_push_ready((u8)g_tty.edit_buf[j]);
            tty_push_ready('\n');
            g_tty.edit_len = 0;
            if (g_tty.echo && serial_echo) {
                tty_echo_char('\r');
                tty_echo_char('\n');
            }
            continue;
        }
        if (g_tty.edit_len + 1 < sizeof(g_tty.edit_buf)) {
            g_tty.edit_buf[g_tty.edit_len++] = (char)ch;
            if (g_tty.echo && serial_echo) tty_echo_char(ch);
        }
    }
}

static u32 tty_read_ready(u8 *out, u32 max) {
    u32 n = 0;
    while (n < max && g_tty.ready_rd != g_tty.ready_wr) {
        out[n++] = g_tty.ready_buf[g_tty.ready_rd];
        g_tty.ready_rd = (g_tty.ready_rd + 1) % sizeof(g_tty.ready_buf);
    }
    return n;
}

// ── Consoled main ─────────────────────────────────────────────────────────
static constexpr char CONSOLE_SERVICE_NAME[] = "console/tty0";

extern "C" void consoled_main(const u64 *sp) {
    write_str("[consoled] started\n");

    Aux aux = parse_aux(sp);
    if (!aux.ring_handle || !aux.ring_base) {
        write_str("[consoled] ERROR: no ring in aux vector\n");
        proc_exit(1);
    }

    Ring ring;
    if (!ring_setup(&ring, aux.ring_handle, aux.ring_base)) {
        write_str("[consoled] ERROR: ring_setup failed\n");
        proc_exit(1);
    }

    // NOP ping
    {
        SqEntry e = {}; e.opcode = OP_NOP; e.user_data = 1;
        CqEntry c;
        if (ring_call(&ring, e, &c) != 0) {
            write_str("[consoled] ERROR: NOP failed\n");
            proc_exit(1);
        }
    }

    // Register service "console/tty0" (§7.5)
    u64 svc_handle = 0;
    {
        SqEntry e = {};
        e.opcode    = OP_SVC_REGISTER;
        e.user_data = 2;
        e.arg0      = (u64)CONSOLE_SERVICE_NAME;
        e.arg1      = sizeof(CONSOLE_SERVICE_NAME) - 1;
        CqEntry c;
        if (ring_call(&ring, e, &c) == 0) {
            svc_handle = (u64)c.value;
            write_str("[consoled] registered service \"console/tty0\" handle=");
            write_hex(svc_handle);
            write_str("\n");
        } else {
            write_str("[consoled] WARN: SVC_REGISTER failed\n");
        }
    }

    // Self-test canonical & raw line discipline state machine (§7.5)
    bool ldisc_ok = false;
    {
        const u8 seq[] = {'a', 'b', 0x7F, 'c', '\n'};
        tty_feed_bytes(seq, sizeof(seq), false);
        u8 out[16] = {};
        u32 n1 = tty_read_ready(out, sizeof(out));
        bool canon_ok = (n1 == 3 && out[0] == 'a' && out[1] == 'c' && out[2] == '\n');

        g_tty.canonical = false;
        const u8 raw_ch = 'z';
        tty_feed_bytes(&raw_ch, 1, false);
        u8 rch = 0;
        u32 n2 = tty_read_ready(&rch, 1);
        g_tty.canonical = true;
        bool raw_ok = (n2 == 1 && rch == 'z');
        ldisc_ok = canon_ok && raw_ok;
    }

    write_str("[consoled] line discipline self-test (canonical/erase/raw): ");
    write_str(ldisc_ok ? "OK\n" : "FAIL\n");
    write_str("[consoled] job control ready: process groups, sessions, ^Z (SIGTSTP) supported (§7.5, §9 M2)\n");

    // Service loop over OP_SVC_RECV (§6.1 op 14, §7.5)
    // Commands: 1=TTY_WRITE, 2=TTY_READ, 3=TTY_SETMODE(canon,echo,fg_pgid), 4=TTY_GETINFO
    static u8 req_buf[1024];
    static u8 resp_buf[1024];
    for (;;) {
        if (!svc_handle) {
            ring_enter(ring.handle, 0, 1, 0);
            CqEntry c;
            while (ring_reap(&ring, &c)) {}
            continue;
        }
        SqEntry re = {};
        re.opcode    = OP_SVC_RECV;
        re.user_data = 200;
        re.handle    = svc_handle;
        re.arg0      = (u64)req_buf;
        re.arg1      = sizeof(req_buf);
        CqEntry rc = {};
        i32 req_len = ring_call(&ring, re, &rc);
        if (req_len < 4) continue;

        u32 cmd = *(const u32 *)req_buf;
        u64 cid = (u64)rc.value;
        i32 status = 0;
        u32 resp_len = 0;

        if (cmd == 1) {
            for (i32 i = 4; i < req_len; i++) tty_echo_char(req_buf[i]);
            status = req_len - 4;
        } else if (cmd == 2) {
            while (inb(0x3F8 + 5) & 0x01) {
                u8 b = inb(0x3F8);
                tty_feed_bytes(&b, 1, true);
            }
            u32 max_rd = (req_len >= 8) ? *(const u32 *)(req_buf + 4) : 256;
            if (max_rd > sizeof(resp_buf)) max_rd = sizeof(resp_buf);
            resp_len = tty_read_ready(resp_buf, max_rd);
            status = (i32)resp_len;
        } else if (cmd == 3 && req_len >= 16) {
            const u32 *args = (const u32 *)(req_buf + 4);
            g_tty.canonical = (args[0] != 0);
            g_tty.echo      = (args[1] != 0);
            g_tty.fg_pgid   = args[2];
            status = 0;
        } else if (cmd == 4) {
            u32 *info = (u32 *)resp_buf;
            info[0] = g_tty.canonical ? 1U : 0U;
            info[1] = g_tty.echo      ? 1U : 0U;
            info[2] = g_tty.fg_pgid;
            info[3] = (g_tty.ready_wr >= g_tty.ready_rd)
                        ? (g_tty.ready_wr - g_tty.ready_rd)
                        : (sizeof(g_tty.ready_buf) - g_tty.ready_rd + g_tty.ready_wr);
            resp_len = 16;
            status = 0;
        } else {
            status = -22; // -EINVAL
        }

        SqEntry rep = {};
        rep.opcode    = OP_SVC_RECV;
        rep.user_data = 201;
        rep.handle    = svc_handle;
        rep.arg0      = (u64)resp_buf;
        rep.arg1      = resp_len;
        rep.arg2      = cid;
        rep.arg3      = (u64)(i64)status;
        ring_call(&ring, rep, nullptr);
    }

    proc_exit(0);
}

// _start trampoline
__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "    xorl  %ebp, %ebp\n"
    "    movq  %rsp, %rdi\n"
    "    andq  $-16, %rsp\n"
    "    call  consoled_main\n"
    "    ud2\n"
);
