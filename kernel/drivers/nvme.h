#pragma once
#include <aero/types.h>

bool nvme_init(paddr_t bar0_pa, u64 bar0_size);
bool nvme_read(u64 lba, u32 count, paddr_t buf_pa);
bool nvme_read_sgl(u64 lba, u32 count, paddr_t buf_pa);
bool nvme_write(u64 lba, u32 count, paddr_t buf_pa);
bool nvme_trim(u64 lba, u32 count);
u64  nvme_lba_count();
u32  nvme_lba_size();
