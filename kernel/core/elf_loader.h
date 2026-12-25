#pragma once
#include <aero/types.h>
#include "process.h"

void elf_loader_init(u64 seed);
// elf_spawn flags
static constexpr u32 ELF_SPAWN_PROC_TOKEN  = 1u << 0;  // grant a PROC_TOKEN (may spawn) — init only
static constexpr u32 ELF_SPAWN_DEFER_START = 1u << 1;  // caller sets parent/tier before enqueuing
Process *elf_spawn(const u8 *image, u64 image_size, u8 priority, u32 flags);
