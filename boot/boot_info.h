// ──────────────────────────────────────────────────────────────────────────
// AeroBSD shared boot/kernel ABI structures
// Included by both the UEFI stub (C) and the kernel (C++20).
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <stdint.h>

// ── Memory types (stub converts EFI types; kernel never sees EFI types) ──
typedef enum {
    AERO_MEM_USABLE      = 1,
    AERO_MEM_BOOT_RECLAIM= 2,
    AERO_MEM_KERNEL_IMAGE= 3,
    AERO_MEM_BOOT_INFO   = 4,
    AERO_MEM_INITRD      = 5,
    AERO_MEM_TRAMPOLINE  = 6,
    AERO_MEM_LOW_PT      = 7,
    AERO_MEM_ACPI_RECLAIM= 8,
    AERO_MEM_ACPI_NVS    = 9,
    AERO_MEM_MMIO        = 10,
    AERO_MEM_RESERVED    = 11,
    AERO_MEM_UNUSABLE    = 12,
    AERO_MEM_PERSISTENT  = 13,
} AeroMemType;

typedef struct AeroMemEntry {
    uint64_t phys;   // 4 KiB aligned
    uint64_t pages;  // count of 4 KiB pages
    uint32_t type;   // AeroMemType
    uint32_t attr;   // bit0: WB-capable, bit1: WC-capable, bit2: UC-only
} __attribute__((packed)) AeroMemEntry;

typedef struct {
    uint64_t phys;
    uint64_t size;
    uint32_t width, height, stride_px;
    uint32_t format;               // 0=RGBX8888, 1=BGRX8888, 2=bitmask
    uint32_t r_mask, g_mask, b_mask;
    uint32_t valid;                // 0 = absent
} __attribute__((packed)) AeroFramebuffer;

// BootInfo.flags bits
#define BOOTFLAG_SECURE_BOOT      (1ULL << 0)
#define BOOTFLAG_KERNEL_VERIFIED  (1ULL << 1)
#define BOOTFLAG_TPM_PRESENT      (1ULL << 2)
#define BOOTFLAG_INSECURE_BOOT    (1ULL << 3)

#define BOOTINFO_MAGIC  UINT64_C(0x544F4F424F524541)  // "AEROBOOT"
#define BOOTINFO_VERSION 1

typedef struct {
    uint64_t magic;           // BOOTINFO_MAGIC
    uint32_t abi_version;     // 1
    uint32_t header_size;     // sizeof(BootInfo)
    uint64_t flags;

    uint64_t memmap_phys;
    uint32_t memmap_count;
    uint32_t memmap_entry_size;  // 24

    AeroFramebuffer framebuffer;

    uint64_t rsdp_phys;

    uint64_t kernel_phys;
    uint64_t kernel_size;
    uint64_t kernel_virt;    // 0xFFFFFFFF80000000

    uint64_t initrd_phys;
    uint64_t initrd_size;

    uint64_t trampoline_phys;  // below 0xA0000
    uint64_t low_pt_phys;      // 3 pages below 4 GiB

    uint64_t cmdline_phys;
    uint32_t cmdline_len;
    uint32_t reserved0;

    uint8_t  rng_seed[64];     // zeroed if unavailable; kernel scrubs after use
} __attribute__((packed)) BootInfo;

// ── Boot manifest ────────────────────────────────────────────────────────
#define MANIFEST_MAGIC   0x4D424541u  // "AEBM"
#define MANIFEST_VERSION 1

typedef struct {
    uint32_t magic;        // MANIFEST_MAGIC
    uint16_t version;
    uint16_t flags;        // bit0: dev_boot
    uint64_t sequence;     // anti-rollback counter (§1.3)
    uint8_t  kernel_hash[64];  // SHA-512
    uint8_t  initrd_hash[64];  // SHA-512
    uint32_t cmdline_len;  // 0-1024
    // followed by cmdline_len bytes of UTF-8 command line
} __attribute__((packed)) BootManifest;
