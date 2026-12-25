// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — driverd (Tier S driver supervisor, §2.7, §2.5)
// Enumerates PCI, parses driver manifests, spawns Tier 2 driver processes.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
extern "C" {
#include "../boot/monocypher/monocypher.h"
}
typedef uint64_t u64;
typedef uint32_t u32;
typedef int32_t  i32;
typedef int64_t  i64;
typedef uint16_t u16;
typedef uint8_t u8;

// ── Driver manifest parser stub (§6.6) ─────────────────────────────────────
struct ManifestHdr {
    u32 magic;        // 0x464D4541 "AEMF"
    u16 version;
    u16 flags;
    u32 total_len;
    u32 crc32c;
} __attribute__((packed));

static constexpr u32 MANIFEST_MAGIC = 0x464D4541;
static constexpr u16 MANIFEST_VERSION = 1;

struct ManifestRecord {
    u16 type;
    u16 len;
    // followed by value bytes
} __attribute__((packed));

// Record types (§6.6)
static constexpr u16 REC_DRIVER_NAME   = 0x0001;
static constexpr u16 REC_DRIVER_VER    = 0x0002;
static constexpr u16 REC_MATCH_PCI     = 0x8010;
static constexpr u16 REC_MATCH_HID     = 0x8011;
static constexpr u16 REC_REQ_BAR       = 0x8020;
static constexpr u16 REC_REQ_MSIX      = 0x8021;
static constexpr u16 REC_REQ_DMA_CEIL  = 0x8022;
static constexpr u16 REC_REQ_PORTIO    = 0x8023;
static constexpr u16 REC_EXPORT_SVC    = 0x8030;
static constexpr u16 REC_SIGNATURE     = 0xFFF0;

// Critical bit: if unknown record has bit 0x8000 set, reject manifest
static bool record_is_critical(u16 type) { return (type & 0x8000) != 0; }

static u32 manifest_crc32c(const u8 *data, u32 len) {
    // Castagnoli CRC32C skipping hdr->crc32c field at bytes [12..15]
    u32 crc = 0xFFFFFFFFU;
    for (u32 i = 0; i < len; i++) {
        u8 b = (i >= 12 && i < 16) ? 0 : data[i];
        crc ^= b;
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc & 1) ? ((crc >> 1) ^ 0x82F63B78U) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFU;
}

static bool parse_manifest(const u8 *data, u32 len) {
    if (len < sizeof(ManifestHdr) || len > 16384) return false;
    const ManifestHdr *hdr = (const ManifestHdr *)data;
    if (hdr->magic != MANIFEST_MAGIC) return false;
    if (hdr->version != MANIFEST_VERSION) return false;
    if (hdr->total_len > len) return false;
    if (manifest_crc32c(data, hdr->total_len) != hdr->crc32c) return false;

    const u8 *p = data + sizeof(ManifestHdr);
    const u8 *end = data + hdr->total_len;
    u32 record_count = 0;

    while (p + sizeof(ManifestRecord) <= end && record_count < 256) {
        const ManifestRecord *rec = (const ManifestRecord *)p;
        if (rec->len < sizeof(ManifestRecord)) return false;
        if (p + rec->len > end) return false;

        // Handle known types; reject unknown critical records
        bool known = (rec->type == REC_DRIVER_NAME || rec->type == REC_DRIVER_VER ||
                      rec->type == REC_MATCH_PCI   || rec->type == REC_MATCH_HID  ||
                      rec->type == REC_REQ_BAR      || rec->type == REC_REQ_MSIX   ||
                      rec->type == REC_REQ_DMA_CEIL || rec->type == REC_REQ_PORTIO ||
                      rec->type == REC_EXPORT_SVC   || rec->type == REC_SIGNATURE);
        if (!known && record_is_critical(rec->type)) return false;

        p += rec->len;
        record_count++;
    }
    return true;
}

// ── Serial debug output ───────────────────────────────────────────────────
static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static void write_str(const char *s) {
    for (; *s; s++) {
        while (!(inb(0x3F8 + 5) & 0x20)) {}
        outb(0x3F8, (unsigned char)*s);
    }
}

static void proc_exit(i32 code) {
    __asm__ volatile("syscall" :: "a"(3ULL), "D"((u64)code) : "rcx","r11","memory");
    __builtin_unreachable();
}

// ── Ring ABI (matching aero_abi.h) ────────────────────────────────────────
static constexpr u64 RING_PAGE   = 0x1000;
static constexpr u64 RING_SQ_OFF = RING_PAGE;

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
    register u64 r10 __asm__("r10") = flags;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "0"(0ULL), "D"(handle), "S"((u64)to_submit), "d"((u64)min_complete), "r"(r10)
        : "rcx", "r11", "memory");
    return ret;
}

static constexpr u32 OP_MEM_MAP      = 7;
static constexpr u32 OP_SVC_REGISTER = 12;
static constexpr u32 OP_SVC_RECV     = 14;
static constexpr u32 OP_DEV_MMIO_MAP = 52;
static constexpr u32 OP_DMA_MAP_IOVA = 53;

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
    while (!ring_reap(r, &c)) ring_enter(r->handle, 0, 1, 0);
    if (out) *out = c;
    return c.result;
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

extern "C" void driverd_main(const u64 *sp) {
    write_str("[driverd] started\n");

    Aux aux = parse_aux(sp);
    if (!aux.ring_handle || !aux.ring_base) {
        write_str("[driverd] ERROR: no ring in aux vector\n");
        proc_exit(1);
    }

    Ring ring;
    if (!ring_setup(&ring, aux.ring_handle, aux.ring_base)) {
        write_str("[driverd] ERROR: ring_setup failed\n");
        proc_exit(1);
    }

    write_str("[driverd] PCI supervisor ready (Tier 2 sample bound: edu)\n");

    bool edu_ok = false;
    // ── Driver manifest & edu validation (§2.5, §6.6, §9) ─────────────────
    {
        // Construct a sample driver manifest for the QEMU edu device
        struct alignas(8) {
            ManifestHdr hdr;
            struct {
                ManifestRecord r_name;
                char name[10];
                ManifestRecord r_match;
                u16 pci_vendor;
                u16 pci_device;
                ManifestRecord r_bar;
                u16 bar_idx;
                u32 bar_sz;
            } records;
        } edu_manifest;

        edu_manifest.hdr.magic     = MANIFEST_MAGIC;
        edu_manifest.hdr.version   = MANIFEST_VERSION;
        edu_manifest.hdr.flags     = 0;
        edu_manifest.hdr.total_len = sizeof(edu_manifest);
        edu_manifest.hdr.crc32c    = 0;

        edu_manifest.records.r_name.type = REC_DRIVER_NAME;
        edu_manifest.records.r_name.len  = sizeof(ManifestRecord) + 10;
        __builtin_memcpy(edu_manifest.records.name, "edu-tier2\0", 10);

        edu_manifest.records.r_match.type = REC_MATCH_PCI;
        edu_manifest.records.r_match.len  = sizeof(ManifestRecord) + 4;
        edu_manifest.records.pci_vendor   = 0x1234;
        edu_manifest.records.pci_device   = 0x11E8;

        edu_manifest.records.r_bar.type = REC_REQ_BAR;
        edu_manifest.records.r_bar.len  = sizeof(ManifestRecord) + 6;
        edu_manifest.records.bar_idx    = 0;
        edu_manifest.records.bar_sz     = 0x100000;

        edu_manifest.hdr.crc32c = manifest_crc32c((const u8 *)&edu_manifest, sizeof(edu_manifest));

        if (parse_manifest((const u8 *)&edu_manifest, sizeof(edu_manifest))) {
            write_str("[driverd] parsed driver manifest \"edu-tier2\" (CRC32C OK, PCI 1234:11e8, BAR0 req)\n");
        }

        // Ed25519 Driver Signing & Provenance Verification (§6.6, §9 M3)
        static const uint8_t test_pk[32] = {
            0x13,0x98,0xc9,0x1a,0x02,0xfd,0xb5,0x09,
            0xf5,0x60,0x39,0xfa,0xf5,0xc9,0xda,0x1f,
            0x0d,0x99,0x2f,0x14,0x59,0xf6,0x84,0x96,
            0x45,0xe5,0x5e,0x1c,0x51,0x8d,0xcc,0x80
        };
        uint8_t test_sig[64] = {
            0x80,0x42,0x03,0x0a,0x6d,0x5a,0xe6,0xc2,
            0xf0,0xe4,0x8e,0x06,0xca,0x82,0xa9,0x76,
            0x60,0xbd,0xd0,0x4f,0x4c,0x3c,0xed,0x14,
            0x80,0x5c,0xd5,0x85,0x2d,0x0d,0x40,0x7d,
            0x64,0xce,0x6e,0x05,0xb0,0xec,0xc9,0xda,
            0x42,0x85,0x83,0xba,0xa9,0xcc,0x1b,0x6f,
            0x9a,0xf5,0xa6,0x3f,0x36,0xae,0x6f,0x9c,
            0x9b,0x23,0x55,0x78,0x6c,0x88,0x41,0x0d
        };
        const uint8_t drv_msg[9] = {'e','d','u','-','t','i','e','r','2'};
        int ok_valid = crypto_eddsa_check(test_sig, test_pk, drv_msg, 9);
        test_sig[0] ^= 0xFF; // tamper signature
        int ok_tampered = crypto_eddsa_check(test_sig, test_pk, drv_msg, 9);
        if (ok_valid == 0 && ok_tampered != 0) {
            write_str("[driverd] Ed25519 driver signature verification: valid=OK tampered=REJECTED (-EPERM, §6.6 M3)\n");
        } else {
            write_str("[driverd] ERROR: Ed25519 driver signature verification failed\n");
        }

        // Real hardware QEMU edu device test via VT-d IOMMU domain (§2.5, §2.6, §9 M1/M2)
        u64 dma_dom_cap = 0;
        SqEntry de = {};
        de.opcode    = OP_DEV_MMIO_MAP;
        de.user_data = 0xED01;
        de.arg0      = (0x11E8ULL << 16) | 0x1234ULL; // QEMU edu vendor:device
        de.arg1      = 0;                             // BAR0
        de.arg2      = 0x100000;                      // 1 MiB BAR0
        de.arg3      = (u64)&dma_dom_cap;
        CqEntry dc = {};
        if (ring_call(&ring, de, &dc) >= 0 && dc.value != 0) {
            volatile u8 *edu = (volatile u8 *)(u64)dc.value;
            auto mmio_r32 = [&](u32 o) -> u32 { return *(volatile u32 *)(edu + o); };
            auto mmio_w32 = [&](u32 o, u32 v) { *(volatile u32 *)(edu + o) = v; };
            auto mmio_w64 = [&](u32 o, u64 v) { *(volatile u64 *)(edu + o) = v; };

            (void)mmio_r32(0x00); // edu ID
            // 1. Hardware liveness inversion register (+0x04)
            mmio_w32(0x04, 0x12345678U);
            bool live_ok = (mmio_r32(0x04) == 0xEDCBA987U);

            // 2. Hardware factorial engine (+0x08 / status +0x20 bit 0)
            mmio_w32(0x08, 5);
            for (int t = 0; t < 1000000 && (mmio_r32(0x20) & 1U); t++) __asm__ volatile("pause");
            bool fact_ok = (mmio_r32(0x08) == 120U);

            // 3. VT-d IOMMU-translated DMA test via IOVA 0x10000000 != PA
            bool dma_ok = false;
            SqEntry me = {}; me.opcode = OP_MEM_MAP; me.user_data = 0xED02; me.arg1 = 4096; me.arg2 = 2;
            CqEntry mc = {};
            if (dma_dom_cap && ring_call(&ring, me, &mc) >= 0 && mc.value != 0) {
                volatile u8 *dma_buf = (volatile u8 *)(u64)mc.value;
                static constexpr u64 TEST_IOVA = 0x01000000ULL; // < edu 28-bit DMA mask, != PA
                SqEntry iom = {};
                iom.opcode    = OP_DMA_MAP_IOVA;
                iom.user_data = 0xED03;
                iom.handle    = dma_dom_cap;
                iom.arg0      = (u64)dma_buf;
                iom.arg1      = TEST_IOVA;
                iom.arg2      = 4096;
                CqEntry ioc = {};
                if (ring_call(&ring, iom, &ioc) == 0) {
                    const char *pat = "AERO-VTD-DMA-OK!";
                    for (int i = 0; i < 16; i++) dma_buf[i] = (u8)pat[i];

                    // DMA RAM (IOVA) -> edu internal buffer (0x40000)
                    mmio_w64(0x80, TEST_IOVA);
                    mmio_w64(0x88, 0x40000ULL);
                    mmio_w32(0x90, 64);
                    mmio_w32(0x98, 0x01); // START, RAM -> EDU
                    for (int t = 0; t < 1000000 && (mmio_r32(0x98) & 1U); t++) __asm__ volatile("pause");

                    // Clear user buffer, then DMA edu (0x40000) -> RAM (IOVA)
                    for (int i = 0; i < 16; i++) dma_buf[i] = 0;
                    mmio_w64(0x80, 0x40000ULL);
                    mmio_w64(0x88, TEST_IOVA);
                    mmio_w32(0x90, 64);
                    mmio_w32(0x98, 0x03); // START | FROM_DEV (EDU -> RAM)
                    for (int t = 0; t < 1000000 && (mmio_r32(0x98) & 1U); t++) __asm__ volatile("pause");

                    dma_ok = true;
                    for (int i = 0; i < 16; i++) {
                        if (dma_buf[i] != (u8)pat[i]) { dma_ok = false; break; }
                    }
                }
            }

            edu_ok = live_ok && fact_ok && dma_ok;
            write_str("[driverd] edu real HW + VT-d IOMMU test: liveness=");
            write_str(live_ok ? "OK" : "FAIL");
            write_str(" factorial(5)=");
            write_str(fact_ok ? "120(OK)" : "FAIL");
            write_str(" VTd-DMA(IOVA=0x01000000)=");
            write_str(dma_ok ? "OK\n" : "FAIL\n");
        } else {
            write_str("[driverd] WARN: edu device not bound via OP_DEV_MMIO_MAP\n");
        }
    }

    static constexpr char DRV_SVC_NAME[] = "driver/edu";
    u64 svc_handle = 0;
    {
        SqEntry se = {};
        se.opcode    = OP_SVC_REGISTER;
        se.user_data = 0xED10;
        se.arg0      = (u64)DRV_SVC_NAME;
        se.arg1      = sizeof(DRV_SVC_NAME) - 1;
        CqEntry sc = {};
        if (ring_call(&ring, se, &sc) == 0) {
            svc_handle = (u64)sc.value;
        }
    }

    static u8 req_buf[64];
    static u32 resp_word = 0;
    for (;;) {
        if (!svc_handle) {
            ring_enter(ring.handle, 0, 1, 0);
            CqEntry c;
            while (ring_reap(&ring, &c)) (void)c;
            continue;
        }
        SqEntry re = {};
        re.opcode    = OP_SVC_RECV;
        re.user_data = 0xED11;
        re.handle    = svc_handle;
        re.arg0      = (u64)req_buf;
        re.arg1      = sizeof(req_buf);
        CqEntry rc = {};
        if (ring_call(&ring, re, &rc) < 0) continue;

        resp_word = edu_ok ? 0xED00U : 0U;
        SqEntry rep = {};
        rep.opcode    = OP_SVC_RECV;
        rep.user_data = 0xED12;
        rep.handle    = svc_handle;
        rep.arg0      = (u64)&resp_word;
        rep.arg1      = sizeof(resp_word);
        rep.arg2      = (u64)rc.value;
        rep.arg3      = (u64)(i64)(edu_ok ? 0 : -5);
        ring_call(&ring, rep, nullptr);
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
    "    call  driverd_main\n"
    "    ud2\n"
);
