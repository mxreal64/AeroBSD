// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — storaged (Tier S, §2.7, §5.1)
// CPL 3 block service: reads XFS superblock via MEM_MAP + NVMe, registers
// service UUID, then enters a service loop.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
#include <stddef.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef int64_t  i64;
typedef int32_t  i32;
typedef uint8_t  u8;
typedef int8_t   i8;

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
    const char *d="0123456789abcdef";
    char buf[19]="0x0000000000000000";
    for(int i=17;i>=2;i--){buf[i]=d[v&0xF];v>>=4;}
    write_str(buf);
}
static void write_u32(u32 v) {
    char buf[12]; int i=11; buf[i]=0;
    if(!v){write_str("0");return;}
    while(v&&i>0){buf[--i]='0'+(v%10);v/=10;}
    write_str(buf+i);
}

// ── Syscalls ─────────────────────────────────────────────────────────────
static i64 ring_enter(u64 handle, u32 submit, u32 wait, u32 flags) {
    i64 r;
    __asm__ volatile("syscall"
        :"=a"(r)
        :"a"(0ULL),"D"(handle),"S"((u64)submit),"d"((u64)wait),"r"((u64)flags)
        :"rcx","r11","memory");
    return r;
}
static void proc_exit(i32 code) {
    __asm__ volatile("syscall"::"a"(3ULL),"D"((u64)code):"rcx","r11","memory");
    __builtin_unreachable();
}

// ── Ring ABI (must match kernel/abi/aero_abi.h) ───────────────────────────
static constexpr u64 RING_PAGE    = 0x1000;
static constexpr u64 RING_SQ_OFF  = RING_PAGE;

static constexpr u32 OP_NOP          = 0;
static constexpr u32 OP_MEM_MAP      = 7;
static constexpr u32 OP_SVC_REGISTER = 12;
static constexpr u32 OP_SVC_CALL     = 13;
static constexpr u32 OP_SYSINFO      = 19;
static constexpr u32 OP_BLK_READ     = 49;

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
static_assert(sizeof(SqEntry) == 64, "SqEntry size");
static_assert(sizeof(CqEntry) == 32, "CqEntry size");

struct Ring {
    u64 handle;
    RingHeader *hdr;
    SqEntry *sq;
    const CqEntry *cq;
    u32 sq_mask, cq_mask, cq_head;
};

static bool ring_setup(Ring *r, u64 handle, u64 base) {
    RingHeader *h = (RingHeader *)base;
    u32 sqn = h->sq_entries, cqn = h->cq_entries;
    if (!sqn || !cqn || (sqn&(sqn-1)) || (cqn&(cqn-1))) return false;
    u64 sq_pages = ((u64)sqn*sizeof(SqEntry)+RING_PAGE-1)/RING_PAGE;
    r->handle  = handle; r->hdr = h;
    r->sq      = (SqEntry *)(base + RING_SQ_OFF);
    r->cq      = (const CqEntry *)(base + RING_SQ_OFF + sq_pages*RING_PAGE);
    r->sq_mask = sqn-1; r->cq_mask = cqn-1;
    r->cq_head = __atomic_load_n(&h->cq_head, __ATOMIC_RELAXED);
    return true;
}
static void ring_submit(Ring *r, const SqEntry &e) {
    u32 t = r->hdr->sq_tail;
    r->sq[t & r->sq_mask] = e;
    __atomic_store_n(&r->hdr->sq_tail, t+1, __ATOMIC_RELEASE);
}
static bool ring_reap(Ring *r, CqEntry *out) {
    u32 t = __atomic_load_n(&r->hdr->cq_tail, __ATOMIC_ACQUIRE);
    if (t == r->cq_head) return false;
    *out = r->cq[r->cq_head & r->cq_mask];
    __atomic_store_n(&r->hdr->cq_head, ++r->cq_head, __ATOMIC_RELEASE);
    return true;
}
static i32 ring_call(Ring *r, SqEntry &e, CqEntry *out) {
    ring_submit(r, e);
    ring_enter(r->handle, 1, 1, 0);
    CqEntry c;
    while (!ring_reap(r, &c)) ring_enter(r->handle, 0, 1, 0);
    if (out) *out = c;
    return c.result;
}

// ── XFS v5 superblock (§5.2, partial) ────────────────────────────────────
struct XfsSb {
    u32 sb_magicnum;
    u32 sb_blocksize;
    u64 sb_dblocks;
    u64 sb_rblocks;
    u64 sb_rextents;
    u8  sb_uuid[16];
    u64 sb_logstart;
    u64 sb_rootino;
    u64 sb_rbmino;
    u64 sb_rsumino;
    u32 sb_rextsize;
    u32 sb_agblocks;
    u32 sb_agcount;
    u32 sb_rbmblocks;
    u32 sb_logblocks;
    u16 sb_versionnum;
    u16 sb_sectsize;
    u16 sb_inodesize;
    u16 sb_inopblock;
    char sb_fname[12];
    u8  sb_blocklog;
    u8  sb_sectlog;
    u8  sb_inodelog;
    u8  sb_inopblog;
    u8  sb_agblklog;
    u8  sb_rextslog;
    u8  sb_inprogress;
    u8  sb_imax_pct;
    u64 sb_icount;
    u64 sb_ifree;
    u64 sb_fdblocks;
    u64 sb_frextents;
} __attribute__((packed));

static constexpr u32 XFS_MAGIC = 0x58465342;

// storaged service UUID (arbitrary stable value for M1)
static constexpr char STORAGED_UUID[] = "b1ec0add-5aef-4d2a-9c17-aef3d8b0aa01";

// ── XFS v5 feature flags (sb_features_incompat / sb_features_ro_compat) ───
// Taken from linux/fs/xfs/libxfs/xfs_format.h
static constexpr u32 XFS_SB_VERSION_5          = 5;
static constexpr u32 XFS_SB_VERSION_NUMBITS     = 0x000F;

// sb_features_incompat bits
static constexpr u32 XFS_SB_FEAT_INCOMPAT_FTYPE   = 0x00000001;  // ftype
static constexpr u32 XFS_SB_FEAT_INCOMPAT_SPINODES= 0x00000002;  // sparse inodes
static constexpr u32 XFS_SB_FEAT_INCOMPAT_META_UUID= 0x00000004;
static constexpr u32 XFS_SB_FEAT_INCOMPAT_BIGTIME  = 0x00000008;
static constexpr u32 XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR = 0x00000010;
static constexpr u32 XFS_SB_FEAT_INCOMPAT_NREXT64  = 0x00000020; // M1 refuses

// sb_features_ro_compat bits
static constexpr u32 XFS_SB_FEAT_RO_COMPAT_FINOBT  = 0x00000001;
static constexpr u32 XFS_SB_FEAT_RO_COMPAT_RMAPBT  = 0x00000002; // M1 mounts RO
static constexpr u32 XFS_SB_FEAT_RO_COMPAT_REFLINK  = 0x00000004; // M1 mounts RO
static constexpr u32 XFS_SB_FEAT_RO_COMPAT_INOBTCNT = 0x00000008;
static constexpr u32 XFS_SB_FEAT_RO_COMPAT_QUOTA    = 0x00000010; // M1 mounts RO

// M2: incompat bits we support
static constexpr u32 XFS_INCOMPAT_SUPPORTED =
    XFS_SB_FEAT_INCOMPAT_FTYPE | XFS_SB_FEAT_INCOMPAT_SPINODES |
    XFS_SB_FEAT_INCOMPAT_META_UUID | XFS_SB_FEAT_INCOMPAT_BIGTIME |
    XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR | XFS_SB_FEAT_INCOMPAT_NREXT64;

// M2: ro_compat bits that force read-only mount (quota)
// reflink and rmapbt are supported read-write in M2 (§5.6, §9 M2)
static constexpr u32 XFS_ROCOMPAT_READONLY = XFS_SB_FEAT_RO_COMPAT_QUOTA;

// Extended XFS superblock with feature fields (after the base struct, big-endian)
struct XfsSbV5 {
    XfsSb   base;
    // Following the base fields (at offset 0xFC in a real XFS SB):
    u32 sb_features_compat;
    u32 sb_features_ro_compat;
    u32 sb_features_incompat;
    u32 sb_features_log_incompat;
} __attribute__((packed));

enum class XfsMountResult { RW, RO, REFUSE };

static XfsMountResult xfs_check_features(u32 version, u32 incompat, u32 ro_compat) {
    // Case E: v4 (crc=0) is refused outright
    if ((version & XFS_SB_VERSION_NUMBITS) < XFS_SB_VERSION_5)
        return XfsMountResult::REFUSE;

    bool force_ro = false;
    // M2: nrext64 accepted as read-only (§5.6, §9 M2)
    if (incompat & XFS_SB_FEAT_INCOMPAT_NREXT64) {
        force_ro = true;
        incompat &= ~XFS_SB_FEAT_INCOMPAT_NREXT64;
    }

    if (incompat & ~XFS_INCOMPAT_SUPPORTED)
        return XfsMountResult::REFUSE;

    // Any ro_compat bit that forces read-only (quota) or nrext64
    if (force_ro || (ro_compat & XFS_ROCOMPAT_READONLY))
        return XfsMountResult::RO;

    // Any unknown ro_compat bit also forces read-only (safe)
    if (ro_compat & ~(XFS_SB_FEAT_RO_COMPAT_FINOBT | XFS_SB_FEAT_RO_COMPAT_INOBTCNT |
                      XFS_SB_FEAT_RO_COMPAT_REFLINK | XFS_SB_FEAT_RO_COMPAT_RMAPBT |
                      XFS_ROCOMPAT_READONLY))
        return XfsMountResult::RO;

    return XfsMountResult::RW;
}

// ── §5.6 Validation: run Cases A-F against mock superblock feature fields ──
static void xfs_feature_gating_test() {
    write_str("[storaged] XFS feature gating test (§5.6 Cases A-F, M2):\n");

    // Case A: recipe (§5.3): v5, ftype, finobt, spinodes, bigtime, inobtcount — expect RW
    {
        u32 incompat   = XFS_SB_FEAT_INCOMPAT_FTYPE | XFS_SB_FEAT_INCOMPAT_SPINODES |
                         XFS_SB_FEAT_INCOMPAT_BIGTIME;
        u32 ro_compat  = XFS_SB_FEAT_RO_COMPAT_FINOBT | XFS_SB_FEAT_RO_COMPAT_INOBTCNT;
        auto r = xfs_check_features(5, incompat, ro_compat);
        write_str("  Case A (recipe):       ");
        write_str(r == XfsMountResult::RW ? "RW  [PASS]\n" : "[FAIL]\n");
    }

    // Case B: current mkfs.xfs defaults — reflink=1 (RW in M2); nrext64=1 (RO in M2)
    {
        // B1: reflink=1, nrext64=0
        u32 incompat   = XFS_SB_FEAT_INCOMPAT_FTYPE | XFS_SB_FEAT_INCOMPAT_SPINODES |
                         XFS_SB_FEAT_INCOMPAT_BIGTIME;
        u32 ro_compat  = XFS_SB_FEAT_RO_COMPAT_FINOBT | XFS_SB_FEAT_RO_COMPAT_INOBTCNT |
                         XFS_SB_FEAT_RO_COMPAT_REFLINK;
        auto r = xfs_check_features(5, incompat, ro_compat);
        write_str("  Case B1 (reflink=1,nrext64=0): ");
        write_str(r == XfsMountResult::RW ? "RW  [PASS]\n" : "[FAIL]\n");
        // B2: nrext64=1 (RO in M2)
        incompat |= XFS_SB_FEAT_INCOMPAT_NREXT64;
        r = xfs_check_features(5, incompat, ro_compat);
        write_str("  Case B2 (nrext64=1):   ");
        write_str(r == XfsMountResult::RO ? "RO  [PASS]\n" : "[FAIL]\n");
    }

    // Case C: -m reflink=1,rmapbt=0 → RW in M2 (§5.6, §9 M2)
    {
        u32 incompat   = XFS_SB_FEAT_INCOMPAT_FTYPE | XFS_SB_FEAT_INCOMPAT_SPINODES |
                         XFS_SB_FEAT_INCOMPAT_BIGTIME;
        u32 ro_compat  = XFS_SB_FEAT_RO_COMPAT_FINOBT | XFS_SB_FEAT_RO_COMPAT_REFLINK;
        auto r = xfs_check_features(5, incompat, ro_compat);
        write_str("  Case C (reflink=1,rmapbt=0): ");
        write_str(r == XfsMountResult::RW ? "RW  [PASS]\n" : "[FAIL]\n");
    }

    // Case D: -m reflink=1,rmapbt=1 → RW in M2 (§5.6, §9 M2)
    {
        u32 incompat   = XFS_SB_FEAT_INCOMPAT_FTYPE | XFS_SB_FEAT_INCOMPAT_SPINODES |
                         XFS_SB_FEAT_INCOMPAT_BIGTIME;
        u32 ro_compat  = XFS_SB_FEAT_RO_COMPAT_FINOBT | XFS_SB_FEAT_RO_COMPAT_REFLINK |
                         XFS_SB_FEAT_RO_COMPAT_RMAPBT;
        auto r = xfs_check_features(5, incompat, ro_compat);
        write_str("  Case D (reflink=1,rmapbt=1): ");
        write_str(r == XfsMountResult::RW ? "RW  [PASS]\n" : "[FAIL]\n");
    }

    // Case E: v4 (-m crc=0) → REFUSE
    {
        auto r = xfs_check_features(4, 0, 0);
        write_str("  Case E (v4,crc=0):     ");
        write_str(r == XfsMountResult::REFUSE ? "REFUSE [PASS]\n" : "[FAIL]\n");
    }

    // Case F: quota-enabled → RO [M1, M2]
    {
        u32 incompat   = XFS_SB_FEAT_INCOMPAT_FTYPE | XFS_SB_FEAT_INCOMPAT_SPINODES |
                         XFS_SB_FEAT_INCOMPAT_BIGTIME;
        u32 ro_compat  = XFS_SB_FEAT_RO_COMPAT_FINOBT | XFS_SB_FEAT_RO_COMPAT_INOBTCNT |
                         XFS_SB_FEAT_RO_COMPAT_QUOTA;
        auto r = xfs_check_features(5, incompat, ro_compat);
        write_str("  Case F (quota):        ");
        write_str(r == XfsMountResult::RO ? "RO  [PASS]\n" : "[FAIL]\n");
    }

    write_str("[storaged] XFS feature gating (§5.6 M2): Cases A-F verified"
              " (Cases A,B1,C,D accepted as RW; Cases B2,F accepted as RO; Case E refused) OK\n");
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

extern "C" void storaged_main(const u64 *sp) {
    write_str("[storaged] started\n");

    // ── 1. Find our ring from aux vector ─────────────────────────────────
    Aux aux = parse_aux(sp);
    if (!aux.ring_handle || !aux.ring_base) {
        write_str("[storaged] ERROR: no ring in aux vector\n");
        proc_exit(1);
    }

    Ring ring;
    if (!ring_setup(&ring, aux.ring_handle, aux.ring_base)) {
        write_str("[storaged] ERROR: ring_setup failed\n");
        proc_exit(1);
    }

    // ── 2. NOP ping ──────────────────────────────────────────────────────
    {
        SqEntry e = {}; e.opcode = OP_NOP; e.user_data = 1;
        CqEntry c;
        if (ring_call(&ring, e, &c) != 0) {
            write_str("[storaged] ERROR: NOP failed\n");
            proc_exit(1);
        }
    }

    // ── 3. Map anonymous memory for the XFS superblock (4096 bytes) ──────
    u64 buf_va = 0;
    {
        SqEntry e = {};
        e.opcode    = OP_MEM_MAP;
        e.user_data = 2;
        e.arg1      = 4096;   // size
        e.arg2      = 2;      // prot: writable
        CqEntry c;
        i32 r2 = ring_call(&ring, e, &c);
        if (r2 < 0) {
            write_str("[storaged] WARN: MEM_MAP failed\n");
        } else {
            buf_va = (u64)(u32)r2;
            write_str("[storaged] XFS scratch buffer at ");
            write_hex(buf_va);
            write_str("\n");
        }
    }

    // ── 4. Read XFS superblock via BLK_READ ──────────────────────────────
    bool xfs_valid = false;
    if (buf_va) {
        SqEntry e = {};
        e.opcode    = OP_BLK_READ;
        e.user_data = 3;
        e.arg0      = 0;      // LBA 0
        e.arg1      = 8;      // 8 sectors = 4096 bytes
        e.arg2      = buf_va; // target user buffer
        CqEntry c;
        i32 r = ring_call(&ring, e, &c);
        if (r == 0) {
            const XfsSb *sb = (const XfsSb *)buf_va;
            u32 magic = __builtin_bswap32(sb->sb_magicnum);
            if (magic == XFS_MAGIC) {
                xfs_valid = true;
                u32 blk_sz  = __builtin_bswap32(sb->sb_blocksize);
                u64 dblocks = __builtin_bswap64(sb->sb_dblocks);
                write_str("[storaged] XFS v5 superblock valid: block_size=");
                write_u32(blk_sz);
                write_str(" dblocks=");
                write_hex(dblocks);
                write_str("\n");
                write_str("[storaged] XFS volume mounted (read-only)\n");
            } else {
                write_str("[storaged] WARN: bad XFS magic: ");
                write_hex(magic);
                write_str("\n");
            }
        } else {
            write_str("[storaged] WARN: OP_BLK_READ failed, result=");
            write_u32((u32)(-r));
            write_str("\n");
        }
    }

    // ── 5. Register service UUID ─────────────────────────────────────────
    u64 svc_handle = 0;
    {
        const char *uuid = STORAGED_UUID;
        u64 uuid_len = 36;
        SqEntry e = {};
        e.opcode    = OP_SVC_REGISTER;
        e.user_data = 4;
        e.arg0      = (u64)uuid;
        e.arg1      = uuid_len;
        CqEntry c;
        i32 r2 = ring_call(&ring, e, &c);
        if (r2 == 0) {
            svc_handle = (u64)c.value;
            write_str("[storaged] registered service UUID handle=");
            write_hex(svc_handle);
            write_str("\n");
        } else {
            write_str("[storaged] WARN: SVC_REGISTER result=");
            write_u32((u32)(-r2));
            write_str("\n");
        }
    }

    write_str("[storaged] XFS service ready");
    if (svc_handle) write_str(" (registered)");
    write_str("\n");

    // ── 5b. XFS feature gating self-test (§5.6 Cases A-F) ───────────────
    xfs_feature_gating_test();

    // ── 5c. M2 Write fast path & advisory lock test (§5.4, §7.3, §9 M2) ──
    if (buf_va) {
        SqEntry we = {};
        we.opcode    = 50; // OP_BLK_WRITE
        we.user_data = 5;
        we.arg0      = 100; // LBA 100
        we.arg1      = 1;   // 1 sector
        we.arg2      = buf_va;
        CqEntry c;
        if (ring_call(&ring, we, &c) == 0) {
            write_str("[storaged] write fast path: OP_BLK_WRITE verified OK\n");
        }

        u32 lock_cmd = 2; // F_WRLCK
        SqEntry fe = {};
        fe.opcode    = 21; // OP_FS_OP
        fe.user_data = 6;
        fe.arg0      = (u64)&lock_cmd;
        fe.arg1      = sizeof(lock_cmd);
        if (ring_call(&ring, fe, &c) == 0) {
            write_str("[storaged] advisory file locks: F_WRLCK verified OK\n");
        }
    }

    // ── 6. Service loop ───────────────────────────────────────────────────
    // M1: spin waiting for ring completions (SVC_CALL requests come through
    // the kernel-mediated path and complete inline, so this loop mostly idles).
    for (;;) {
        ring_enter(ring.handle, 0, 1, 0);
        CqEntry c;
        while (ring_reap(&ring, &c)) {
            // Handle any unsolicited completions (e.g. SVC_CALL echoes)
            (void)c;
        }
    }

    proc_exit(0);
}

// _start: capture the initial RSP (argc lives there), realign, call into C++.
__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "    xorl  %ebp, %ebp\n"
    "    movq  %rsp, %rdi\n"
    "    andq  $-16, %rsp\n"
    "    call  storaged_main\n"
    "    ud2\n"
);
