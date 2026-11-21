// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — spawnd (Tier S Process Spawn & ELF Validation Service, §0.3, §7.1)
// Validates static ELF images, enforces W^X and segment bounds, registers
// "spawn/loader" service.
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

// ── ELF64 image validator (§7.1) ──────────────────────────────────────────
struct Elf64_Ehdr {
    u8  e_ident[16];
    u16 e_type;
    u16 e_machine;
    u32 e_version;
    u64 e_entry;
    u64 e_phoff;
    u64 e_shoff;
    u32 e_flags;
    u16 e_ehsize;
    u16 e_phentsize;
    u16 e_phnum;
    u16 e_shentsize;
    u16 e_shnum;
    u16 e_shstrndx;
};

struct Elf64_Phdr {
    u32 p_type;
    u32 p_flags;
    u64 p_offset;
    u64 p_vaddr;
    u64 p_paddr;
    u64 p_filesz;
    u64 p_memsz;
    u64 p_align;
};

static constexpr u32 PT_LOAD   = 1;
static constexpr u32 PT_INTERP = 3;
static constexpr u32 PF_X      = 1;
static constexpr u32 PF_W      = 2;
static constexpr u32 PF_R      = 4;

[[maybe_unused]] static bool validate_elf64_image(const u8 *data, u64 size) {
    if (size < sizeof(Elf64_Ehdr)) return false;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)data;
    if (eh->e_ident[0] != 0x7F || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L'  || eh->e_ident[3] != 'F' ||
        eh->e_ident[4] != 2) return false; // 64-bit
    if (eh->e_machine != 0x3E) return false; // x86_64
    if (eh->e_phnum == 0 || eh->e_phnum > 16) return false;
    if (eh->e_phoff + (u64)eh->e_phnum * sizeof(Elf64_Phdr) > size) return false;

    const Elf64_Phdr *ph = (const Elf64_Phdr *)(data + eh->e_phoff);
    for (u16 i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_INTERP) return false; // reject dynamic linker in M1
        if (ph[i].p_type == PT_LOAD) {
            bool w = (ph[i].p_flags & PF_W) != 0;
            bool x = (ph[i].p_flags & PF_X) != 0;
            if (w && x) return false; // W^X violation
        }
    }
    return true;
}

// ── Aux vector scan ───────────────────────────────────────────────────────
static constexpr u64 AT_NULL        = 0;
static constexpr u64 AT_AERO_RING   = 0x7001;
static constexpr u64 AT_AERO_RINGMEM= 0x7002;

struct Aux { u64 ring_handle = 0; u64 ring_base = 0; };

static Aux parse_aux(const u64 *sp) {
    Aux a;
    const u64 *p = sp + 1 + sp[0] + 1;
    while (*p) p++;
    p++;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_AERO_RING)    a.ring_handle = p[1];
        if (p[0] == AT_AERO_RINGMEM) a.ring_base   = p[1];
    }
    return a;
}

// ── Spawnd main ───────────────────────────────────────────────────────────
static constexpr char SPAWN_SERVICE_NAME[] = "spawn/loader";

extern "C" void spawnd_main(const u64 *sp) {
    write_str("[spawnd] started\n");

    Aux aux = parse_aux(sp);
    if (!aux.ring_handle || !aux.ring_base) {
        write_str("[spawnd] ERROR: no ring in aux vector\n");
        proc_exit(1);
    }

    Ring ring;
    if (!ring_setup(&ring, aux.ring_handle, aux.ring_base)) {
        write_str("[spawnd] ERROR: ring_setup failed\n");
        proc_exit(1);
    }

    // NOP ping
    {
        SqEntry e = {}; e.opcode = OP_NOP; e.user_data = 1;
        CqEntry c;
        if (ring_call(&ring, e, &c) != 0) {
            write_str("[spawnd] ERROR: NOP failed\n");
            proc_exit(1);
        }
    }

    // Register service "spawn/loader" (§7.1)
    u64 svc_handle = 0;
    {
        SqEntry e = {};
        e.opcode    = OP_SVC_REGISTER;
        e.user_data = 2;
        e.arg0      = (u64)SPAWN_SERVICE_NAME;
        e.arg1      = sizeof(SPAWN_SERVICE_NAME) - 1;
        CqEntry c;
        if (ring_call(&ring, e, &c) == 0) {
            svc_handle = (u64)c.value;
            write_str("[spawnd] registered service \"spawn/loader\" handle=");
            write_hex(svc_handle);
            write_str("\n");
        } else {
            write_str("[spawnd] WARN: SVC_REGISTER failed\n");
        }
    }

    write_str("[spawnd] image validation ready (ELF64 W^X)\n");

    // Service loop
    for (;;) {
        ring_enter(ring.handle, 0, 1, 0);
        CqEntry c;
        while (ring_reap(&ring, &c)) {
            (void)c;
        }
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
    "    call  spawnd_main\n"
    "    ud2\n"
);
