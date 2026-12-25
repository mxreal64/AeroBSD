// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Compositor & GUI Client IPC Protocol ("ui/compositor", §15 M4)
// Shared between displayd window server and unprivileged/system GUI apps.
// ──────────────────────────────────────────────────────────────────────────
#pragma once

#include <stdint.h>

namespace aero_gui {

using u8  = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i32 = int32_t;
using i64 = int64_t;

static constexpr char COMPOSITOR_SVC[] = "ui/compositor";

// Fixed backing stride for flicker-free zero-realloc drag-resizing (1024x720x4 = 2.81 MiB)
static constexpr u32 SURF_STRIDE_PX = 1024;
static constexpr u32 SURF_MAX_H     = 720;
static constexpr u64 SURF_BYTES     = (u64)SURF_STRIDE_PX * SURF_MAX_H * 4ULL;

enum CompCmd : u32 {
    CMD_WIN_CREATE    = 1, // + SQE_CAP_TRANSFER(MemObject) -> win_id
    CMD_WIN_COMMIT    = 2, // commit window damage
    CMD_WIN_POLL_EVT  = 3, // non-blocking poll up to 8 events
    CMD_WIN_DESTROY   = 4, // close & unmap surface
    CMD_WIN_SET_TITLE = 5, // update title bar string
    CMD_LAUNCH_APP    = 6, // ask desktop shell / displayd to spawn bin/<name>
    CMD_SET_CLIP      = 7, // set shared desktop clipboard / open-file handoff
    CMD_GET_CLIP      = 8, // read shared desktop clipboard
};

enum GuiEvtType : u32 {
    EVT_NONE        = 0,
    EVT_MOUSE_MOVE  = 1, // x, y in client pixels
    EVT_MOUSE_DOWN  = 2, // x, y, dx = btn (1=L, 2=R, 3=M)
    EVT_MOUSE_UP    = 3, // x, y, dx = btn
    EVT_MOUSE_WHEEL = 4, // x, y, dx = delta
    EVT_KEY         = 5, // dx = scancode/key, dy = ascii char, flags = modifiers
    EVT_FOCUS       = 6, // dx = 1 (focused) or 0 (unfocused)
    EVT_RESIZE      = 7, // dx = new_w, dy = new_h
    EVT_CLOSE       = 8, // window close requested
};

enum WinFlags : u32 {
    WIN_NONE      = 0,
    WIN_RESIZABLE = 1u << 0,
    WIN_NO_MAX    = 1u << 1,
};

struct GuiEvent {
    u32 type;
    u32 flags;
    i32 x;
    i32 y;
    i32 dx;
    i32 dy;
} __attribute__((packed));

struct CompReq {
    u32  cmd;
    i32  win_id;
    u32  w;
    u32  h;
    u32  flags;
    u32  stride_px;
    i32  x;
    i32  y;
    char text[112];
} __attribute__((packed));

struct CompResp {
    i32      status;
    i32      win_id;
    u32      w;
    u32      h;
    u32      count;
    u32      _pad;
    GuiEvent evts[8];
    char     text[112];
} __attribute__((packed));

static_assert(sizeof(CompReq) <= 4096, "CompReq fits OP_SVC_CALL");
static_assert(sizeof(CompResp) <= 4096, "CompResp fits OP_SVC_CALL");

} // namespace aero_gui
