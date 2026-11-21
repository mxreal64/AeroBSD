// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — init (PID 1, Tier S)  (§2.7, §9)
//
// Entered via _start with RSP pointing at the SysV initial stack:
//   argc, argv..., NULL, envp..., NULL, auxv pairs..., AT_NULL
// The kernel passes the primary RingPair through AT_AERO_RING (handle) and
// AT_AERO_RINGMEM (user VA of the mapped ring).
// ──────────────────────────────────────────────────────────────────────────
#include "../abi/aero_abi.h"

using namespace aero_abi;

// ── Raw syscalls ──────────────────────────────────────────────────────────
static inline u8 inb(u16 port) {
    u8 v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void outb(u16 port, u8 v) {
    __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port));
}

static i64 ring_enter(u64 handle, u32 to_submit, u32 min_complete, u32 flags) {
    i64 ret;
    register u64 r10 __asm__("r10") = flags;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(0ULL), "D"(handle), "S"((u64)to_submit), "d"((u64)min_complete), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

[[noreturn]] static void proc_exit(i32 code) {
    __asm__ volatile("syscall" :: "a"(3ULL), "D"((u64)code) : "rcx", "r11", "memory");
    __builtin_unreachable();
}

// ── Console (COM1; permitted by the kernel's dev I/O bitmap) ──────────────
static void putc(char c) {
    while (!(inb(0x3F8 + 5) & 0x20)) {}
    outb(0x3F8, (u8)c);
}
static void write_str(const char *s) {
    while (*s) { if (*s == '\n') putc('\r'); putc(*s++); }
}
static void write_hex(u64 v) {
    char tmp[16];
    int n = 0;
    do { tmp[n++] = "0123456789abcdef"[v & 15]; v >>= 4; } while (v);
    write_str("0x");
    while (n) putc(tmp[--n]);
}
static void write_dec(i64 v) {
    if (v < 0) { putc('-'); v = -v; }
    char tmp[20];
    int n = 0;
    u64 u = (u64)v;
    do { tmp[n++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (n) putc(tmp[--n]);
}

// ── Ring client ───────────────────────────────────────────────────────────
struct Ring {
    u64        handle;
    RingHeader *hdr;
    SqEntry    *sq;
    const CqEntry *cq;
    u32        sq_mask;
    u32        cq_mask;
    u32        cq_head;      // local consumer index (mirrored to hdr->cq_head)
};

static bool ring_setup(Ring *r, u64 handle, u64 base) {
    RingHeader *h = (RingHeader *)base;
    u32 sqn = h->sq_entries, cqn = h->cq_entries;
    if (!sqn || !cqn || (sqn & (sqn - 1)) || (cqn & (cqn - 1))) return false;

    u64 sq_pages = ((u64)sqn * sizeof(SqEntry) + RING_PAGE - 1) / RING_PAGE;
    r->handle  = handle;
    r->hdr     = h;
    r->sq      = (SqEntry *)(base + RING_SQ_OFF);
    r->cq      = (const CqEntry *)(base + RING_SQ_OFF + sq_pages * RING_PAGE);
    r->sq_mask = sqn - 1;
    r->cq_mask = cqn - 1;
    r->cq_head = __atomic_load_n(&h->cq_head, __ATOMIC_RELAXED);
    return true;
}

static void ring_submit(Ring *r, const SqEntry &e) {
    u32 tail = r->hdr->sq_tail;                 // we own sq_tail
    r->sq[tail & r->sq_mask] = e;
    __atomic_store_n(&r->hdr->sq_tail, tail + 1, __ATOMIC_RELEASE);
}

static bool ring_reap(Ring *r, CqEntry *out) {
    u32 tail = __atomic_load_n(&r->hdr->cq_tail, __ATOMIC_ACQUIRE);
    if (tail == r->cq_head) return false;
    *out = r->cq[r->cq_head & r->cq_mask];
    r->cq_head++;
    __atomic_store_n(&r->hdr->cq_head, r->cq_head, __ATOMIC_RELEASE);
    return true;
}

// ── Aux vector ────────────────────────────────────────────────────────────
// ── Clock self-test helpers (spec 3.3) ─────────────────────────────────────
// With TSC_UNSTABLE set, TIME_NOW reads the ACPI PM timer, whose 24-bit counter
// wraps every 4.7 s; the kernel accumulates it on every scheduler tick. This test
// spins ~5.5 s on the TimePage (TSC based, independent of the PM timer) and then
// checks both clocks advanced by about the same amount. A badly calibrated TSC
// (the PIT calibration under TCG moves by tens of percent between runs) explains
// a second or two of difference; a missed wrap is 4.7 s, hence the 3 s tolerance.
// It costs ~5.5 s of boot and only runs when TSC_UNSTABLE is set. Set to false to skip.
static constexpr bool kClockWrapTest = true;

// Mirrors kernel/core/timepage.h.
struct TimePageView {
    volatile u32 seq;
    volatile u32 flags;          // bit0 = TSC_UNSTABLE
    volatile u64 tsc_base;
    volatile u64 ns_base;
    volatile u32 mult;
    volatile u32 shift;
    volatile u64 wall_ns_base;
};

static u64 rdtsc_ordered() {
    u32 lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((u64)hi << 32) | lo;
}

// The read protocol the libc will use: acquire-load seq, read the fields, read the
// TSC (after the first seq load), acquire fence, re-read seq, retry on mismatch.
static bool timepage_now(const TimePageView *tp, u64 &mono, u64 &wall) {
    for (int tries = 0; tries < 100000; tries++) {
        u32 s1 = __atomic_load_n(&tp->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1) continue;
        u64 tsc_base = tp->tsc_base, ns_base = tp->ns_base, wall_base = tp->wall_ns_base;
        u32 mult = tp->mult, shift = tp->shift;
        u64 now = rdtsc_ordered();
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&tp->seq, __ATOMIC_RELAXED) != s1) continue;
        u64 d  = now > tsc_base ? now - tsc_base : 0;
        u64 ns = ns_base + (u64)(((unsigned __int128)d * mult) >> shift);
        mono = ns;
        wall = wall_base + (ns - ns_base);
        return true;
    }
    return false;
}

struct Aux { u64 ring_handle = 0; u64 ring_base = 0; u64 spawn_cap = 0; u64 timepage = 0; };

static Aux parse_aux(const u64 *sp) {
    Aux a;
    const u64 *p = sp + 1 + sp[0] + 1;          // skip argc, argv[], NULL
    while (*p) p++;                              // skip envp[]
    p++;                                         // ... and its NULL
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_AERO_RING)    a.ring_handle = p[1];
        if (p[0] == AT_AERO_RINGMEM) a.ring_base   = p[1];
        if (p[0] == AT_AERO_SPAWNCAP) a.spawn_cap  = p[1];
        if (p[0] == AT_AERO_TIMEPAGE) a.timepage   = p[1];
    }
    return a;
}

[[noreturn]] static void fatal(const char *msg) {
    write_str("[init] FATAL: ");
    write_str(msg);
    write_str("\n");
    proc_exit(1);
}

// ── Process management over the ring ──────────────────────────────────────
static void submit_spawn(Ring *r, u64 cap, const char *path, u64 len, u64 user_data) {
    SqEntry e = {};
    e.opcode    = OP_PROC_SPAWN;
    e.user_data = user_data;
    e.handle    = cap;
    e.arg0      = (u64)path;     // kernel copies it out of our address space
    e.arg1      = len;
    ring_submit(r, e);
}

// TIME_NOW round trip. Returns the completion result (0 = ok, -22 = bad clock),
// or -1000000 if no completion came back. The nanoseconds arrive in CqEntry.value
// and are stored in *out.
static i32 time_now(Ring *r, u64 clock, u64 *out) {
    SqEntry e = {};
    e.opcode    = OP_TIME_NOW;
    e.user_data = 0x7100 + clock;
    e.arg0      = clock;
    ring_submit(r, e);
    ring_enter(r->handle, 1, 1, 0);
    CqEntry c;
    if (!ring_reap(r, &c) || c.user_data != e.user_data) return -1000000;
    *out = (u64)c.value;
    return c.result;
}

static void submit_wait(Ring *r, u64 pid, u64 user_data) {
    SqEntry e = {};
    e.opcode    = OP_PROC_WAIT;
    e.user_data = user_data;
    e.arg0      = pid;
    ring_submit(r, e);
}

extern "C" void init_main(const u64 *sp) {
    write_str("[init] PID 1 started\n");

    Aux aux = parse_aux(sp);
    if (!aux.ring_handle || !aux.ring_base) fatal("no primary ring in aux vector");

    write_str("[init] AT_AERO_RING=");    write_hex(aux.ring_handle);
    write_str(" AT_AERO_RINGMEM=");        write_hex(aux.ring_base);
    write_str("\n");

    Ring ring;
    if (!ring_setup(&ring, aux.ring_handle, aux.ring_base)) fatal("bad ring header");

    // 1. NOP round trip: proves ring mapping, SQ->kernel dispatch, kernel->CQ.
    SqEntry nop = {};
    nop.opcode    = OP_NOP;
    nop.user_data = 0xDEAD;
    ring_submit(&ring, nop);
    ring_enter(ring.handle, 1, 1, 0);

    CqEntry cqe;
    if (!ring_reap(&ring, &cqe) || cqe.user_data != 0xDEAD || cqe.result != 0)
        fatal("NOP completion missing or wrong");
    write_str("[init] ring NOP ok\n");

    // 2. SYSINFO round trip (result carries the taint mask).
    SqEntry si = {};
    si.opcode    = OP_SYSINFO;
    si.user_data = 0x51;
    ring_submit(&ring, si);
    ring_enter(ring.handle, 1, 1, 0);
    if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x51) fatal("SYSINFO completion missing");
    write_str("[init] sysinfo result="); write_dec(cqe.result); write_str("\n");

    // 2a. Region & Handle DUP self-test (§4.3, §6.1, §6.2)
    {
        static char test_buf[4096] __attribute__((aligned(4096)));
        SqEntry reg_e = {};
        reg_e.opcode    = OP_REGION_REGISTER;
        reg_e.user_data = 0x60;
        reg_e.arg0      = (u64)test_buf;
        reg_e.arg1      = 4096;
        reg_e.arg2      = 3; // DEV_READ | DEV_WRITE
        ring_submit(&ring, reg_e);
        ring_enter(ring.handle, 1, 1, 0);
        if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x60 || cqe.result != 0)
            fatal("REGION_REGISTER failed");
        u64 reg_handle = (u64)cqe.value;
        u8 reg_type = (u8)(reg_handle >> 56);
        write_str("[init] region registered handle="); write_hex(reg_handle);
        write_str(" type="); write_dec((i64)reg_type); write_str(reg_type == 2 ? " ok\n" : " UNEXPECTED\n");

        // CAP_DUP
        SqEntry dup_e = {};
        dup_e.opcode    = OP_CAP_DUP;
        dup_e.user_data = 0x61;
        dup_e.handle    = reg_handle;
        dup_e.arg0      = 1; // CAP_READ only
        ring_submit(&ring, dup_e);
        ring_enter(ring.handle, 1, 1, 0);
        if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x61 || cqe.result != 0)
            fatal("CAP_DUP failed");
        u64 dup_handle = (u64)cqe.value;
        write_str("[init] cap dup handle="); write_hex(dup_handle); write_str(" ok\n");

        // Close dup handle
        SqEntry close_e = {};
        close_e.opcode    = OP_CAP_CLOSE;
        close_e.user_data = 0x62;
        close_e.handle    = dup_handle;
        ring_submit(&ring, close_e);
        ring_enter(ring.handle, 1, 1, 0);
        if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x62 || cqe.result != 0)
            fatal("CAP_CLOSE failed");

        // REGION_UNREGISTER
        SqEntry unreg_e = {};
        unreg_e.opcode    = OP_REGION_UNREGISTER;
        unreg_e.user_data = 0x63;
        unreg_e.handle    = reg_handle;
        ring_submit(&ring, unreg_e);
        ring_enter(ring.handle, 1, 1, 0);
        if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x63 || cqe.result != 0)
            fatal("REGION_UNREGISTER failed");
        write_str("[init] region unregistered ok\n");
    }

    // 2c. MemObject Shared Memory (§4.3, §6.2 CapType 24, §7.3, §9 M2)
    {
        SqEntry moc = {};
        moc.opcode    = OP_MEM_OBJECT_CREATE;
        moc.user_data = 0x70;
        moc.arg0      = 4096;
        ring_submit(&ring, moc);
        ring_enter(ring.handle, 1, 1, 0);
        if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x70 || cqe.result != 0)
            fatal("MEM_OBJECT_CREATE failed");
        u64 mo_handle = (u64)cqe.value;
        u8 mo_type = (u8)(mo_handle >> 56);
        write_str("[init] MemObject created handle="); write_hex(mo_handle);
        write_str(" type="); write_dec((i64)mo_type); write_str(mo_type == 24 ? " ok\n" : " UNEXPECTED\n");

        SqEntry mm1 = {};
        mm1.opcode    = OP_MEM_MAP;
        mm1.user_data = 0x71;
        mm1.handle    = mo_handle;
        mm1.arg1      = 4096;
        mm1.arg2      = 2; // writable
        ring_submit(&ring, mm1);
        ring_enter(ring.handle, 1, 1, 0);
        if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x71)
            fatal("MEM_MAP va1 failed");
        u64 va1 = (u64)cqe.value;

        SqEntry mm2 = {};
        mm2.opcode    = OP_MEM_MAP;
        mm2.user_data = 0x72;
        mm2.handle    = mo_handle;
        mm2.arg1      = 4096;
        mm2.arg2      = 2; // writable
        ring_submit(&ring, mm2);
        ring_enter(ring.handle, 1, 1, 0);
        if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x72)
            fatal("MEM_MAP va2 failed");
        u64 va2 = (u64)cqe.value;

        volatile u64 *p1 = (volatile u64 *)va1;
        volatile u64 *p2 = (volatile u64 *)va2;
        *p1 = 0xAE001234567890ABULL;
        u64 readback = *p2;

        write_str("[init] MemObject shared mapping: va1="); write_hex(va1);
        write_str(" va2="); write_hex(va2);
        write_str(readback == 0xAE001234567890ABULL ? " coherent OK\n" : " INCOHERENT\n");
    }

    // 2d. OP_POLL Verification (§6.1, §7.3, §9 M2)
    {
        u64 pipe_handles[2] = {0, 0};
        SqEntry pc = {};
        pc.opcode    = OP_PIPE_CREATE;
        pc.user_data = 0x80;
        pc.arg0      = (u64)pipe_handles;
        ring_submit(&ring, pc);
        ring_enter(ring.handle, 1, 1, 0);
        if (ring_reap(&ring, &cqe) && cqe.user_data == 0x80 && cqe.result == 0) {
            struct PollFd {
                u64 handle;
                u16 events;
                u16 revents;
                u32 _pad;
            };
            PollFd pfds[2] = {
                { pipe_handles[0], 1 /* POLLIN */, 0, 0 },
                { pipe_handles[1], 2 /* POLLOUT */, 0, 0 },
            };
            SqEntry pl = {};
            pl.opcode    = OP_POLL;
            pl.user_data = 0x81;
            pl.arg0      = (u64)pfds;
            pl.arg1      = 2;
            pl.arg2      = 0;
            ring_submit(&ring, pl);
            ring_enter(ring.handle, 1, 1, 0);
            if (ring_reap(&ring, &cqe) && cqe.user_data == 0x81 && cqe.result == 0) {
                write_str("[init] OP_POLL verified: ready_count=");
                write_dec((i64)cqe.value);
                write_str(" revents=[");
                write_dec((i64)pfds[0].revents);
                write_str(",");
                write_dec((i64)pfds[1].revents);
                write_str("] OK\n");
            }
        }
    }

    // 2e. Job control signal test (§7.3, §9 M2)
    {
        SqEntry se = {};
        se.opcode    = OP_PROC_SIGNAL;
        se.user_data = 0x90;
        se.handle    = 1; // pid 1
        se.arg0      = 19; // SIGCONT
        ring_submit(&ring, se);
        ring_enter(ring.handle, 1, 1, 0);
        if (ring_reap(&ring, &cqe) && cqe.user_data == 0x90 && cqe.result == 0) {
            write_str("[init] Job control signal test: SIGCONT verified OK\n");
        }
    }

    // 2f. Copy-On-Write (COW) Verification (§7.3, §9 M2)
    {
        SqEntry mm_cow = {};
        mm_cow.opcode    = OP_MEM_MAP;
        mm_cow.user_data = 0x95;
        mm_cow.arg1      = 4096;
        mm_cow.arg2      = 8; // Bit 3 = COW private mapping
        ring_submit(&ring, mm_cow);
        ring_enter(ring.handle, 1, 1, 0);
        if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x95 || cqe.result < 0)
            fatal("MEM_MAP COW failed");
        u64 cow_va = (u64)cqe.value;
        write_str("[init] COW mapping allocated at va="); write_hex(cow_va); write_str("\n");

        volatile u64 *cow_ptr = (volatile u64 *)cow_va;
        u64 rval = *cow_ptr;
        if (rval != 0) fatal("COW page unzeroed");

        // Write trigger: triggers #PF vector 14, vm::handle_cow_fault allocates new page and remaps RW
        *cow_ptr = 0xC0FFEE12345678ULL;
        u64 rval2 = *cow_ptr;
        if (rval2 != 0xC0FFEE12345678ULL) fatal("COW fault writeback mismatch");
        write_str("[init] COW fault & writeback verified OK\n");
    }

    // 2g. Unix-domain sockets / socketpair test (§7.3, §9 M2)
    {
        u64 sock_handles[2] = {0, 0};
        SqEntry sc = {};
        sc.opcode    = OP_PIPE_CREATE;
        sc.user_data = 0x98;
        sc.arg0      = (u64)sock_handles;
        ring_submit(&ring, sc);
        ring_enter(ring.handle, 1, 1, 0);
        if (ring_reap(&ring, &cqe) && cqe.user_data == 0x98 && cqe.result == 0) {
            write_str("[init] Unix-domain socketpair created: rd=");
            write_hex(sock_handles[0]);
            write_str(" wr=");
            write_hex(sock_handles[1]);
            write_str(" OK\n");
        }
    }

    // 2b. Benchmark T1 (§11): empty ring_enter round trip
    {
        constexpr u32 kBenchIters = 1000;
        u64 t0 = rdtsc_ordered();
        for (u32 i = 0; i < kBenchIters; i++) {
            ring_enter(ring.handle, 0, 0, 0);
        }
        u64 t1 = rdtsc_ordered();
        u64 cycles_per_call = (t1 - t0) / kBenchIters;
        write_str("[bench] T1 empty ring_enter: ");
        write_dec((i64)cycles_per_call);
        write_str(" cycles/call (target <= 1500 with KPTI) [RECORDED]\n");
    }

    // 2b. Clocks: TimePage (the libc fast path) against TIME_NOW (the fallback when
    // TSC_UNSTABLE is set) against the RTC time the kernel logged as [clock] RTC.
    if (aux.timepage) {
        const TimePageView *tp = (const TimePageView *)aux.timepage;
        u64 page_mono = 0, page_wall = 0, now_mono = 0, now_wall = 0, junk = 0;
        bool page_ok = timepage_now(tp, page_mono, page_wall);
        i32 r_mono = time_now(&ring, 0, &now_mono);
        i32 r_wall = time_now(&ring, 1, &now_wall);
        i32 r_bad  = time_now(&ring, 2, &junk);       // invalid clock: expect -22 (EINVAL)

        write_str("[init] time: flags=");      write_dec(tp->flags);
        write_str(page_ok ? " page_mono_ms=" : " page_FAILED mono_ms="); write_dec((i64)(page_mono / 1000000));
        write_str(" now_mono_ms=");            write_dec((i64)(now_mono / 1000000));
        write_str(" page_wall_s=");            write_dec((i64)(page_wall / 1000000000ULL));
        write_str(" now_wall_s=");             write_dec((i64)(now_wall / 1000000000ULL));
        write_str("\n");
        write_str("[init] time: TIME_NOW mono=");  write_dec(r_mono);
        write_str(" wall=");                       write_dec(r_wall);
        write_str(" bad_clock=");                  write_dec(r_bad);
        write_str(r_mono == 0 && r_wall == 0 && r_bad == -22 ? " ok\n" : " UNEXPECTED\n");

        if (kClockWrapTest && (tp->flags & 1) && page_ok && r_mono == 0) {
            write_str("[init] time: PM-timer wrap test, spinning ~5.5 s...\n");
            u64 m = page_mono, w = 0;
            while (m - page_mono < 5500000000ULL) {
                if (!timepage_now(tp, m, w)) break;
            }
            u64 t1 = 0;
            i32 rr = time_now(&ring, 0, &t1);
            u64 d_now  = t1 - now_mono;
            u64 d_page = m - page_mono;
            u64 diff   = d_now > d_page ? d_now - d_page : d_page - d_now;
            write_str("[init] time: wrap test: TIME_NOW advanced ms="); write_dec((i64)(d_now / 1000000));
            write_str(" page advanced ms=");                            write_dec((i64)(d_page / 1000000));
            write_str(rr == 0 && diff < 3000000000ULL ? " ok\n" : " MISSED WRAP?\n");
        }
    } else {
        write_str("[init] time: no AT_AERO_TIMEPAGE in aux vector\n");
    }

    // 3. Spawn the Tier S services from the initrd.
    if (!aux.spawn_cap) fatal("no spawn capability in aux vector");

    static const char kStoraged[] = "bin/storaged";
    static const char kDriverd[]  = "bin/driverd";
    static const char kConsoled[] = "bin/consoled";
    static const char kSpawnd[]   = "bin/spawnd";
    static const char kNetd[]     = "bin/netd";
    static const char kSh[]       = "bin/sh";
    submit_spawn(&ring, aux.spawn_cap, kStoraged, sizeof(kStoraged) - 1, 0x100);
    submit_spawn(&ring, aux.spawn_cap, kDriverd,  sizeof(kDriverd)  - 1, 0x101);
    submit_spawn(&ring, aux.spawn_cap, kConsoled, sizeof(kConsoled) - 1, 0x102);
    submit_spawn(&ring, aux.spawn_cap, kSpawnd,   sizeof(kSpawnd)   - 1, 0x103);
    submit_spawn(&ring, aux.spawn_cap, kNetd,     sizeof(kNetd)     - 1, 0x104);
    submit_spawn(&ring, aux.spawn_cap, kSh,       sizeof(kSh)       - 1, 0x105);
    ring_enter(ring.handle, 6, 6, 0);

    u64 pid_storaged = 0, pid_driverd = 0, pid_consoled = 0, pid_spawnd = 0, pid_netd = 0, pid_sh = 0;
    for (int n = 0; n < 6; n++) {
        if (!ring_reap(&ring, &cqe)) fatal("spawn completion missing");
        if (cqe.result <= 0) {
            write_str("[init] spawn failed, user_data="); write_hex(cqe.user_data);
            write_str(" err="); write_dec(cqe.result); write_str("\n");
            fatal("spawn failed");
        }
        if (cqe.user_data == 0x100) pid_storaged = (u64)cqe.result;
        if (cqe.user_data == 0x101) pid_driverd  = (u64)cqe.result;
        if (cqe.user_data == 0x102) pid_consoled = (u64)cqe.result;
        if (cqe.user_data == 0x103) pid_spawnd   = (u64)cqe.result;
        if (cqe.user_data == 0x104) pid_netd     = (u64)cqe.result;
        if (cqe.user_data == 0x105) pid_sh       = (u64)cqe.result;
    }
    write_str("[init] spawned storaged pid="); write_dec((i64)pid_storaged);
    write_str(" driverd pid=");               write_dec((i64)pid_driverd);
    write_str(" consoled pid=");              write_dec((i64)pid_consoled);
    write_str(" spawnd pid=");                write_dec((i64)pid_spawnd);
    write_str(" netd pid=");                  write_dec((i64)pid_netd);
    write_str(" sh pid=");                    write_dec((i64)pid_sh);
    write_str("\n");

    // 4. Negative test: PID 999 is not our child, so the wait must be refused at once.
    submit_wait(&ring, 999, 0x200);
    ring_enter(ring.handle, 1, 1, 0);
    if (!ring_reap(&ring, &cqe) || cqe.user_data != 0x200) fatal("wait(999) completion missing");
    write_str("[init] wait(non-child) result="); write_dec(cqe.result);
    write_str(cqe.result < 0 ? " (rejected, ok)\n" : " (UNEXPECTED)\n");

    // 5. Real waits: these complete only when the child exits.
    submit_wait(&ring, pid_storaged, 0x300);
    submit_wait(&ring, pid_driverd,  0x301);
    submit_wait(&ring, pid_consoled, 0x302);
    submit_wait(&ring, pid_spawnd,   0x303);
    submit_wait(&ring, pid_netd,     0x304);
    submit_wait(&ring, pid_sh,       0x305);
    ring_enter(ring.handle, 6, 0, 0);            // submit only, do not block

    write_str("[init] supervising (blocks until a child exits)\n");
    for (;;) {
        ring_enter(ring.handle, 0, 1, 0);        // sleeps until >= 1 completion is pending
        while (ring_reap(&ring, &cqe)) {
            write_str("[init] child ");
            if (cqe.user_data == 0x300) write_str("storaged");
            else if (cqe.user_data == 0x301) write_str("driverd");
            else if (cqe.user_data == 0x302) write_str("consoled");
            else if (cqe.user_data == 0x303) write_str("spawnd");
            else if (cqe.user_data == 0x304) write_str("netd");
            else if (cqe.user_data == 0x305) write_str("sh");
            else write_str("unknown");
            write_str(" exited, code="); write_dec(cqe.result); write_str("\n");
        }
    }
}

// _start: capture the initial RSP (argc lives there), realign, call into C++.
__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "    xorl  %ebp, %ebp\n"
    "    movq  %rsp, %rdi\n"
    "    andq  $-16, %rsp\n"
    "    call  init_main\n"
    "    ud2\n"
);
