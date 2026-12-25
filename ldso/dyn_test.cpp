// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Dynamic ELF64 test binary (PT_INTERP = "/lib/ld.so", §7.1, §9 M3)
// Invokes aero_dyn_magic() exported dynamically by ld.so via PLT/GOT.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef int32_t  i32;
typedef uint8_t  u8;

extern "C" u64 aero_dyn_magic();

static inline u8 inb(u16 port) {
    u8 r; __asm__ volatile("inb %1,%0":"=a"(r):"Nd"(port)); return r;
}
static inline void outb(u16 port, u8 v) {
    __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port));
}
static void write_str(const char *s) {
    for (; *s; s++) { while (!(inb(0x3F8 + 5) & 0x20)) {} outb(0x3F8, (u8)*s); }
}
static void write_hex(u64 v) {
    char b[19] = "0x0000000000000000";
    for (int i = 17; i >= 2; i--) {
        u8 n = (u8)(v & 0xF);
        b[i] = (char)(n < 10 ? '0' + n : 'a' + (n - 10));
        v >>= 4;
    }
    write_str(b);
}
static void proc_exit(i32 code) {
    __asm__ volatile("syscall" :: "a"(3ULL), "D"((u64)code) : "rcx", "r11", "memory");
    __builtin_unreachable();
}

extern "C" void dyn_test_main(const u64 *sp) {
    u64 magic = aero_dyn_magic();
    write_str("[dyn_test] dynamic PLT call aero_dyn_magic()=");
    write_hex(magic);
    write_str(magic == 0xA320ULL ? " OK\n" : " FAIL\n");

    // M4 privilege isolation check: untrusted app must be denied OP_DISPLAY_MAP & OP_INPUT_OPEN (-EPERM)
    u64 rh = 0, rb = 0;
    const u64 *p = sp + 1 + sp[0] + 1;
    while (*p) p++;
    p++;
    for (; p[0] != 0; p += 2) {
        if (p[0] == 0x7001) rh = p[1];
        if (p[0] == 0x7002) rb = p[1];
    }
    bool priv_ok = false;
    if (rh && rb) {
        volatile u32 *hdr = (volatile u32 *)rb;
        u32 sq_mask = hdr[4] - 1, cq_mask = hdr[5] - 1;
        struct Sq { u32 op, fl; u64 ud, h, off, a0, a1, a2, a3; } __attribute__((packed));
        struct Cq { u64 ud; int64_t val; i32 res; u32 fl; u64 rsv; } __attribute__((packed));
        Sq *sq = (Sq *)(rb + 0x1000);
        const Cq *cq = (const Cq *)(rb + 0x1000 + (u64)hdr[4] * sizeof(Sq));
        u64 dummy_mode[6] = {};
        u32 t = hdr[0];
        sq[t & sq_mask] = { 54, 0, 1, 0, 0, (u64)dummy_mode, 0, 0, 0 }; // OP_DISPLAY_MAP
        sq[(t + 1) & sq_mask] = { 55, 0, 2, 0, 0, 0, 0, 0, 0 };         // OP_INPUT_OPEN
        __atomic_store_n(&hdr[0], t + 2, __ATOMIC_RELEASE);
        register u64 r10 __asm__("r10") = 0;
        __asm__ volatile("syscall" :: "a"(0ULL), "D"(rh), "S"(2ULL), "d"(2ULL), "r"(r10) : "rcx", "r11", "memory");
        u32 cqh = hdr[2];
        i32 r1 = cq[cqh & cq_mask].res, r2 = cq[(cqh + 1) & cq_mask].res;
        __atomic_store_n(&hdr[2], cqh + 2, __ATOMIC_RELEASE);
        priv_ok = (r1 == -1 && r2 == -1);
        write_str("[dyn_test] M4 capability isolation (OP_DISPLAY_MAP/INPUT_OPEN -> -EPERM): ");
        write_str(priv_ok ? "OK\n" : "FAIL\n");
    }

    proc_exit((magic == 0xA320ULL && priv_ok) ? 42 : 1);
}

__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "    xorl  %ebp, %ebp\n"
    "    movq  %rsp, %rdi\n"
    "    andq  $-16, %rsp\n"
    "    call  dyn_test_main\n"
    "    ud2\n"
);
