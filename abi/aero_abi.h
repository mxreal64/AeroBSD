// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — kernel/userland ABI constants (shared by the kernel and Tier S).
// Uses compiler-provided fixed-width types so it works in freestanding builds
// without <stdint.h> and without clashing with the kernel's u64/u32 typedefs.
// ──────────────────────────────────────────────────────────────────────────
#pragma once

namespace aero_abi {

using u8  = __UINT8_TYPE__;
using u16 = __UINT16_TYPE__;
using u32 = __UINT32_TYPE__;
using u64 = __UINT64_TYPE__;
using i32 = __INT32_TYPE__;
using i64 = __INT64_TYPE__;

// ── Initial process stack (SysV layout) ───────────────────────────────────
//   [rsp] argc, argv[0..argc-1], NULL, envp[...], NULL, auxv pairs..., AT_NULL
constexpr u64 AT_NULL        = 0;
constexpr u64 AT_PAGESZ      = 6;
constexpr u64 AT_AERO_RING   = 0x7001;   // handle of the primary RingPair
constexpr u64 AT_AERO_RINGMEM= 0x7002;   // user VA of the primary ring mapping
constexpr u64 AT_AERO_SPAWNCAP  = 0x7003;  // PROC_TOKEN capability (init only): may OP_PROC_SPAWN
constexpr u64 AT_AERO_TIMEPAGE  = 0x7004;  // VA of the read-only TimePage (§3.3)

// ── Ring mapping layout (current kernel ABI, see ring.cpp) ────────────────
//   base + 0x0000          RingHeader        (user read/write)
//   base + 0x1000          SQ array          (user read/write)
//   base + 0x1000 + SQ     CQ array          (user read-only)
// SQ bytes = sq_entries * 64, rounded up to a page. Geometry is in the header.
constexpr u64 RING_PAGE      = 0x1000;
constexpr u64 RING_SQ_OFF    = RING_PAGE;

// ── Ring opcodes (SPEC §6.1) ──────────────────────────────────────────────
constexpr u32 OP_NOP              = 0;
constexpr u32 OP_RING_CREATE      = 1;
constexpr u32 OP_RING_DESTROY     = 2;
constexpr u32 OP_CAP_DUP          = 3;
constexpr u32 OP_CAP_CLOSE        = 4;
constexpr u32 OP_REGION_REGISTER  = 5;
constexpr u32 OP_REGION_UNREGISTER= 6;
constexpr u32 OP_MEM_MAP          = 7;
constexpr u32 OP_OPEN             = 8;
constexpr u32 OP_READ             = 9;
constexpr u32 OP_WRITE            = 10;
constexpr u32 OP_FSYNC            = 11;
constexpr u32 OP_SVC_CONNECT      = 12;
constexpr u32 OP_SVC_CALL         = 13;
constexpr u32 OP_SVC_RECV         = 14;
constexpr u32 OP_PROC_SPAWN       = 15;
constexpr u32 OP_PROC_WAIT        = 16;  // row 15 in spec table; differentiated op
constexpr u32 OP_TIMEOUT          = 17;
constexpr u32 OP_TIME_NOW         = 18;
constexpr u32 OP_SYSINFO          = 19;
constexpr u32 OP_PROC_SET_SSBD    = 20;
constexpr u32 OP_FS_OP            = 21;
constexpr u32 OP_CANCEL           = 22;
constexpr u32 OP_PROC_SIGNAL      = 23;
constexpr u32 OP_FAULT_HANDLER_SET= 24;
constexpr u32 OP_TIME_SET         = 25;
constexpr u32 OP_PROC_SET_CLASS   = 26;
constexpr u32 OP_LOG_READ         = 27;
constexpr u32 OP_SHUTDOWN         = 28;
constexpr u32 OP_THREAD_SET_TLS   = 29;
constexpr u32 OP_PIPE_CREATE      = 30;
constexpr u32 OP_MEM_OBJECT_CREATE = 31;
constexpr u32 OP_POLL              = 32;

// Tier S Block Device Opcodes (rows 48-55)
constexpr u32 OP_BLK_SLICE        = 48;
constexpr u32 OP_BLK_READ         = 49;
constexpr u32 OP_BLK_WRITE        = 50;
constexpr u32 OP_BLK_FLUSH        = 51;

// Service Registration Alias
constexpr u32 OP_SVC_REGISTER     = OP_SVC_CONNECT; // 12

// ── ring_enter flags ──────────────────────────────────────────────────────
constexpr u32 RING_ENTER_NO_WAIT = 1u << 1;

struct RingHeader {                 // page 0
    volatile u32 sq_tail;           // written by the user
    volatile u32 sq_head;           // kernel hint
    volatile u32 cq_head;           // written by the user
    volatile u32 cq_tail;           // kernel hint
    u32 sq_entries;
    u32 cq_entries;
    u32 flags;
    u32 _pad;
};

struct SqEntry {                    // 64 bytes
    u32 opcode;
    u32 flags;
    u64 user_data;
    u64 handle;
    u64 offset;
    u64 arg0, arg1, arg2, arg3;
} __attribute__((packed));

struct CqEntry {                    // 32 bytes (spec 6.1, D38)
    u64 user_data;
    i64 value;                      // op-specific 64-bit result: handle, address, nanoseconds, ...
    i32 result;                     // >= 0 success, < 0 is -errno
    u32 flags;                      // all bits 0 in ABI 1
    u64 reserved;                   // MBZ in ABI 1
} __attribute__((packed));

static_assert(sizeof(RingHeader) == 32, "RingHeader layout");
static_assert(sizeof(SqEntry)    == 64, "SqEntry layout");
static_assert(sizeof(CqEntry)    == 32, "CqEntry layout");

} // namespace aero_abi
