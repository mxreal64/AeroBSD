#pragma once
#include <aero/types.h>
#include "caps.h"

// process.h is included by ring.h; avoid circular by forward-declaring
struct Process;

// Ring opcodes (§6.1 M1 table)
static constexpr u32 OP_NOP              = 0;
static constexpr u32 OP_RING_CREATE      = 1;
static constexpr u32 OP_RING_DESTROY     = 2;
static constexpr u32 OP_CAP_DUP          = 3;
static constexpr u32 OP_CAP_CLOSE        = 4;
static constexpr u32 OP_REGION_REGISTER  = 5;
static constexpr u32 OP_REGION_UNREGISTER= 6;
static constexpr u32 OP_MEM_MAP          = 7;
static constexpr u32 OP_OPEN             = 8;
static constexpr u32 OP_READ             = 9;
static constexpr u32 OP_WRITE            = 10;
static constexpr u32 OP_FSYNC            = 11;
static constexpr u32 OP_SVC_CONNECT      = 12;
static constexpr u32 OP_SVC_CALL         = 13;
static constexpr u32 OP_SVC_RECV         = 14;
static constexpr u32 OP_PROC_SPAWN       = 15;
static constexpr u32 OP_PROC_WAIT        = 16;
static constexpr u32 OP_TIMEOUT          = 17;
static constexpr u32 OP_TIME_NOW         = 18;
static constexpr u32 OP_SYSINFO          = 19;
static constexpr u32 OP_PROC_SET_SSBD    = 20;
static constexpr u32 OP_FS_OP            = 21;
static constexpr u32 OP_CANCEL           = 22;
static constexpr u32 OP_PROC_SIGNAL      = 23;
static constexpr u32 OP_FAULT_HANDLER_SET= 24;
static constexpr u32 OP_TIME_SET         = 25;
static constexpr u32 OP_PROC_SET_CLASS   = 26;
static constexpr u32 OP_LOG_READ         = 27;
static constexpr u32 OP_SHUTDOWN         = 28;
static constexpr u32 OP_THREAD_SET_TLS   = 29;
static constexpr u32 OP_PIPE_CREATE      = 30;
static constexpr u32 OP_MEM_OBJECT_CREATE = 31;
static constexpr u32 OP_POLL              = 32;
static constexpr u32 OP_THREAD_CREATE     = 33;
static constexpr u32 OP_THREAD_EXIT       = 34;

// Tier S block ops (§6.1 rows 48-55)
static constexpr u32 OP_BLK_SLICE        = 48;
static constexpr u32 OP_BLK_READ         = 49;
static constexpr u32 OP_BLK_WRITE        = 50;
static constexpr u32 OP_BLK_FLUSH        = 51;
static constexpr u32 OP_DEV_MMIO_MAP     = 52;
static constexpr u32 OP_DMA_MAP_IOVA     = 53;
static constexpr u32 OP_DISPLAY_MAP      = 54;
static constexpr u32 OP_INPUT_OPEN       = 55;

// Service Registration Alias
static constexpr u32 OP_SVC_REGISTER     = OP_SVC_CONNECT; // 12

// ring_enter flags
static constexpr u32 RING_FLAG_POLL    = 1 << 0;  // kernel polls (no sleep)
static constexpr u32 RING_ENTER_NO_WAIT = 1 << 1; // don't block for min_complete

namespace ring {
    struct Ring;
    struct SqEntry;

    Result<Ring*> create(Process *owner, u32 sq_entries, u32 flags);
    i32   process_submissions(Ring *r, u32 to_submit);
    void  complete(Ring *r, u64 user_data, i32 result, i64 value = 0, u64 reserved = 0);
    void  poison(Ring *r);
    void  reset(Ring *r);
    void  destroy(Ring *r);

    // Map header (RW), SQ (RW) and CQ (RO) contiguously into a user address
    // space at `base` (layout: see abi/aero_abi.h).
    bool  map_to_user(Ring *r, paddr_t pml4_pa, vaddr_t base);

    // Completions the user has not consumed yet (clamped to the CQ size, since
    // cq_head lives in user-writable memory). Used by blocking ring_enter.
    u32   pending(Ring *r);
    u32   cq_capacity(Ring *r);
}
