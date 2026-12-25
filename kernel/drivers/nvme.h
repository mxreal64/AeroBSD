#pragma once
#include <aero/types.h>

bool nvme_init(paddr_t bar0_pa, u64 bar0_size);
bool nvme_read(u64 lba, u32 count, paddr_t buf_pa);
bool nvme_read_sgl(u64 lba, u32 count, paddr_t buf_pa);
bool nvme_write(u64 lba, u32 count, paddr_t buf_pa);
bool nvme_write_sgl(u64 lba, u32 count, paddr_t buf_pa);
bool nvme_flush();
bool nvme_trim(u64 lba, u32 count);
u64  nvme_lba_count();
u32  nvme_lba_size();

bool ahci_init();
bool ahci_read(u64 lba, u32 count, paddr_t buf_pa);

// GPU & NVMe-to-GPU Peer-to-Peer DMA (§5.4, §9 M3)
struct GpuP2pInfo {
    bool    gpu_found;
    bool    acs_p2p_ok;
    paddr_t bar_phys;
    u64     bar_size;
    u16     vendor_id;
    u16     device_id;
};
GpuP2pInfo gpu_probe_and_check_p2p();
bool       nvme_p2p_dma_transfer(u64 lba, u32 count, paddr_t gpu_bar_pa, bool write);
