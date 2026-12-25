// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — storaged XFS RPC wire protocol (§5.1, §6.3)
// Shared between storaged (Tier S server) and sh / libc clients over
// OP_SVC_CONNECT + OP_SVC_CALL / OP_SVC_RECV / OP_SVC_REPLY (<= 4096 B).
// ──────────────────────────────────────────────────────────────────────────
#pragma once

#include <stdint.h>

namespace xfs_rpc {

using u8  = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i32 = int32_t;

static constexpr char STORAGED_UUID[] = "b1ec0add-5aef-4d2a-9c17-aef3d8b0aa01";

enum Op : u32 {
    OP_STATFS  = 1, // -> StatFsInfo
    OP_READDIR = 2, // path -> DirEntry[count]
    OP_STAT    = 3, // path -> ino, size, nblocks, nextents, is_dir
    OP_CREATE  = 4, // path, flags (bit0=is_dir) -> ino
    OP_READ    = 5, // path, offset, data_len -> bytes in data[]
    OP_WRITE   = 6, // path, offset, flags (bit0=append), data_len, data[] -> bytes written
    OP_UNLINK  = 7, // path, flags (bit0=is_dir) -> 0
    OP_RENAME  = 8, // path (src), path2 (dst) -> 0
    OP_SYNC    = 9, // flush block cache -> 0
};

static constexpr u32 MAX_DATA = 3584;
static constexpr u32 MAX_DIRS = 40;

struct Req {
    u32  op;
    u32  flags;
    u64  offset;
    u32  data_len;
    u32  _pad;
    char path[128];
    char path2[128];
    u8   data[MAX_DATA];
};
static_assert(sizeof(Req) <= 4096, "Req fits in 4 KiB SVC_CALL payload");

struct DirEntry {
    u64  ino;
    u64  size;
    u8   is_dir;
    u8   name_len;
    char name[78];
};

struct StatFs {
    u32 blocksize;
    u32 agcount;
    u32 agblocks;
    u32 inodesize;
    u64 dblocks;
    u64 fdblocks;
    u64 icount;
    u64 ifree;
    u64 rootino;
};

struct Resp {
    i32 status;    // 0 on success, -errno on error
    u32 count;     // number of DirEntrys or payload bytes returned
    u64 ino;
    u64 size;
    u64 nblocks;
    u32 nextents;
    u32 is_dir;
    union {
        DirEntry entries[MAX_DIRS];
        u8       data[MAX_DATA];
        StatFs   statfs;
    };
};
static_assert(sizeof(Resp) <= 4096, "Resp fits in 4 KiB SVC_CALL reply");

} // namespace xfs_rpc
