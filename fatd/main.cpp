// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — fatd (Tier S FAT32 ESP Service, §1.8, §9 M2)
//
// Mounts and manages the EFI System Partition (ESP) FAT32 filesystem from
// userland, enabling reading and updating of boot files (/EFI/aerobsd/)
// without requiring host-side scripts or kernel-level filesystem code.
// ──────────────────────────────────────────────────────────────────────────
#include <stdint.h>
#include <stddef.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef int64_t  i64;
typedef int32_t  i32;
typedef uint8_t  u8;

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
    char buf[19] = "0x0000000000000000";
    for (int i = 17; i >= 2; i--) {
        u8 n = v & 0xF;
        buf[i] = n < 10 ? '0' + n : 'a' + (n - 10);
        v >>= 4;
    }
    write_str(buf);
}
static void write_u32(u32 v) {
    char buf[12]; int idx = 10;
    buf[11] = '\0';
    if (v == 0) { buf[idx--] = '0'; }
    else { while (v > 0) { buf[idx--] = '0' + (v % 10); v /= 10; } }
    write_str(&buf[idx + 1]);
}
static void proc_exit(i32 code) {
    __asm__ volatile("syscall"::"a"(3ULL),"D"((u64)code):"rcx","r11","memory");
    __builtin_unreachable();
}

// ── Ring ABI ──────────────────────────────────────────────────────────────
static constexpr u64 RING_PAGE        = 0x1000;
static constexpr u64 RING_SQ_OFF      = RING_PAGE;

static constexpr u32 OP_NOP          = 0;
static constexpr u32 OP_MEM_MAP      = 7;
static constexpr u32 OP_SVC_REGISTER = 12;
static constexpr u32 OP_SVC_CALL     = 13;
static constexpr u32 OP_SVC_RECV     = 14;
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
    RingHeader *h = r->hdr;
    u32 sqn = h->sq_entries;
    u32 cqn = h->cq_entries;
    u64 sq_bytes = (u64)sqn * sizeof(SqEntry);
    u64 sq_pages = (sq_bytes + RING_PAGE - 1) / RING_PAGE;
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
static i64 ring_enter(u64 handle, u32 submit, u32 wait, u32 flags) {
    i64 ret;
    register u64 r10 __asm__("r10") = flags;
    __asm__ volatile("syscall"
        :"=a"(ret)
        :"0"(0ULL),"D"(handle),"S"((u64)submit),"d"((u64)wait),"r"(r10)
        :"rcx","r11","memory");
    return ret;
}
static i32 ring_call(Ring *r, SqEntry &e, CqEntry *out) {
    ring_submit(r, e);
    ring_enter(r->handle, 1, 1, 0);
    CqEntry c;
    while (!ring_reap(r, &c)) {
        ring_enter(r->handle, 0, 1, 0);
    }
    if (out) *out = c;
    return c.result;
}

// ── FAT32 Structures & Logic ──────────────────────────────────────────────
struct Fat32Bpb {
    u8  jmp_boot[3];
    u8  oem_name[8];
    u16 bytes_per_sec;
    u8  sec_per_clus;
    u16 rsvd_sec_cnt;
    u8  num_fats;
    u16 root_ent_cnt;
    u16 tot_sec16;
    u8  media;
    u16 fat_sz16;
    u16 sec_per_trk;
    u16 num_heads;
    u32 hidd_sec;
    u32 tot_sec32;
    u32 fat_sz32;
    u16 ext_flags;
    u16 fs_ver;
    u32 root_clus;
    u16 fs_info;
    u16 bk_boot_sec;
    u8  reserved[12];
    u8  drv_num;
    u8  reserved1;
    u8  boot_sig_ext;
    u32 vol_id;
    u8  vol_lab[11];
    u8  fil_sys_type[8];
} __attribute__((packed));

struct FatDirEntry {
    char name[11];
    u8   attr;
    u8   nt_res;
    u8   crt_time_tenth;
    u16  crt_time;
    u16  crt_date;
    u16  lst_acc_date;
    u16  fst_clus_hi;
    u16  wrt_time;
    u16  wrt_date;
    u16  fst_clus_lo;
    u32  file_size;
} __attribute__((packed));

static constexpr u8 ATTR_READ_ONLY = 0x01;
static constexpr u8 ATTR_HIDDEN    = 0x02;
static constexpr u8 ATTR_SYSTEM    = 0x04;
static constexpr u8 ATTR_VOLUME_ID = 0x08;
static constexpr u8 ATTR_DIRECTORY = 0x10;
static constexpr u8 ATTR_ARCHIVE   = 0x20;

struct EspFatService {
    u64  part_lba      = 0;
    u16  bytes_per_sec = 0;
    u8   sec_per_clus  = 0;
    u16  rsvd_sec_cnt  = 0;
    u8   num_fats      = 0;
    u16  root_ent_cnt  = 0;
    u32  fat_sz        = 0;
    u32  root_clus     = 0;
    bool is_fat32      = false;
    bool mounted       = false;

    // Boot files on ESP
    bool has_bootx64      = false;
    bool has_kernel       = false;
    bool has_initrd       = false;
    bool has_manifest     = false;
    bool has_sig          = false;
};

static EspFatService g_esp;

static bool esp_read_sectors(Ring *ring, u64 lba, u32 count, u8 *buf) {
    SqEntry e = {};
    e.opcode    = OP_BLK_READ;
    e.user_data = 40;
    e.arg0      = lba;
    e.arg1      = count;
    e.arg2      = (u64)buf;
    e.arg3      = 1; // dev_id 1 = AHCI ESP disk
    CqEntry c = {};
    return ring_call(ring, e, &c) == 0;
}

static char ascii_upper(char ch) {
    return (ch >= 'a' && ch <= 'z') ? (char)(ch - 'a' + 'A') : ch;
}

static bool name_eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (ascii_upper(*a++) != ascii_upper(*b++)) return false;
    }
    return *a == '\0' && *b == '\0';
}

static void fat_83_to_str(const char name11[11], char out[16]) {
    int p = 0;
    int end_base = 8;
    while (end_base > 0 && name11[end_base - 1] == ' ') end_base--;
    for (int i = 0; i < end_base; i++) out[p++] = name11[i];
    int end_ext = 3;
    while (end_ext > 0 && name11[8 + end_ext - 1] == ' ') end_ext--;
    if (end_ext > 0) {
        out[p++] = '.';
        for (int i = 0; i < end_ext; i++) out[p++] = name11[8 + i];
    }
    out[p] = '\0';
}

struct FatFoundEntry {
    bool found;
    u8   attr;
    u32  first_clus;
    u32  size;
};

static u64 esp_clus_to_lba(u32 clus) {
    u32 root_dir_secs = ((u32)g_esp.root_ent_cnt * 32U + g_esp.bytes_per_sec - 1U) / g_esp.bytes_per_sec;
    u32 first_data_sec = (u32)g_esp.rsvd_sec_cnt + (u32)g_esp.num_fats * g_esp.fat_sz + root_dir_secs;
    return g_esp.part_lba + (u64)first_data_sec + (u64)(clus - 2U) * g_esp.sec_per_clus;
}

static void esp_scan_dir_sectors(Ring *ring, u8 *sec_buf, u64 start_lba, u32 sec_count,
                                 const char *target_name, FatFoundEntry *match_out,
                                 bool check_boot_files) {
    char lfn[128] = {};
    for (u32 s = 0; s < sec_count; s++) {
        if (!esp_read_sectors(ring, start_lba + s, 1, sec_buf)) return;
        for (u32 off = 0; off < g_esp.bytes_per_sec; off += 32) {
            const u8 *raw = sec_buf + off;
            if (raw[0] == 0x00) return;
            if (raw[0] == 0xE5) { lfn[0] = '\0'; continue; }
            u8 attr = raw[11];
            if (attr == 0x0F) {
                // VFAT Long File Name entry
                u8 seq = raw[0] & 0x1F;
                if (raw[0] & 0x40) {
                    for (u32 i = 0; i < sizeof(lfn); i++) lfn[i] = '\0';
                }
                if (seq >= 1 && seq <= 9) {
                    u32 base = (u32)(seq - 1) * 13U;
                    static const u8 lfn_offs[13] = {1,3,5,7,9,14,16,18,20,22,24,28,30};
                    for (int k = 0; k < 13 && base + (u32)k < sizeof(lfn) - 1; k++) {
                        u16 wc = (u16)raw[lfn_offs[k]] | ((u16)raw[lfn_offs[k] + 1] << 8);
                        lfn[base + (u32)k] = (wc == 0 || wc == 0xFFFF) ? '\0' : (char)(wc & 0x7F);
                    }
                }
                continue;
            }
            if (attr & ATTR_VOLUME_ID) { lfn[0] = '\0'; continue; }
            const FatDirEntry *de = (const FatDirEntry *)raw;
            char short_name[16];
            fat_83_to_str(de->name, short_name);
            const char *eff = (lfn[0] != '\0') ? lfn : short_name;

            if (target_name && (name_eq_ci(eff, target_name) || name_eq_ci(short_name, target_name))) {
                if (match_out) {
                    match_out->found = true;
                    match_out->attr  = de->attr;
                    match_out->first_clus = ((u32)de->fst_clus_hi << 16) | de->fst_clus_lo;
                    match_out->size = de->file_size;
                }
            }
            if (check_boot_files && !(de->attr & ATTR_DIRECTORY)) {
                if (name_eq_ci(eff, "aeroboot.efi") || name_eq_ci(short_name, "AEROBOOT.EFI"))
                    g_esp.has_bootx64 = true;
                else if (name_eq_ci(eff, "kernel.elf") || name_eq_ci(short_name, "KERNEL.ELF"))
                    g_esp.has_kernel = true;
                else if (name_eq_ci(eff, "initrd.img") || name_eq_ci(short_name, "INITRD.IMG"))
                    g_esp.has_initrd = true;
                else if (name_eq_ci(eff, "boot.manifest") || (de->name[0]=='B' && de->name[1]=='O' && de->name[2]=='O' && de->name[3]=='T' && de->name[8]=='M'))
                    g_esp.has_manifest = true;
                else if (name_eq_ci(eff, "boot.sig") || name_eq_ci(short_name, "BOOT.SIG"))
                    g_esp.has_sig = true;
            }
            lfn[0] = '\0';
        }
    }
}

static void esp_fat_init(Ring *ring, u8 *sec_buf) {
    write_str("[fatd] probing AHCI ESP disk via OP_BLK_READ (dev=1)...\n");

    if (!esp_read_sectors(ring, 0, 1, sec_buf)) {
        write_str("[fatd] WARN: AHCI ESP sector 0 unreadable\n");
        return;
    }

    // Check if LBA 0 is already a FAT BPB, or an MBR partition table
    auto looks_like_bpb = [](const u8 *b) -> bool {
        const Fat32Bpb *bpb = (const Fat32Bpb *)b;
        return (bpb->bytes_per_sec == 512 || bpb->bytes_per_sec == 1024 ||
                bpb->bytes_per_sec == 2048 || bpb->bytes_per_sec == 4096) &&
               bpb->sec_per_clus != 0 &&
               (bpb->sec_per_clus & (bpb->sec_per_clus - 1)) == 0 &&
               bpb->num_fats >= 1 && bpb->rsvd_sec_cnt >= 1;
    };

    u64 bpb_lba = 0;
    if (!looks_like_bpb(sec_buf) && sec_buf[510] == 0x55 && sec_buf[511] == 0xAA) {
        // Parse MBR partition entries (up to 4)
        for (int p = 0; p < 4; p++) {
            const u8 *pe = sec_buf + 446 + p * 16;
            u8 ptype = pe[4];
            u32 lba_start = *(const u32 *)(pe + 8);
            u32 nsecs     = *(const u32 *)(pe + 12);
            if (ptype != 0 && lba_start != 0 && nsecs != 0) {
                bpb_lba = lba_start;
                break;
            }
        }
        if (bpb_lba != 0) {
            if (!esp_read_sectors(ring, bpb_lba, 1, sec_buf)) {
                write_str("[fatd] WARN: failed reading ESP partition BPB\n");
                return;
            }
        }
    }

    if (!looks_like_bpb(sec_buf)) {
        write_str("[fatd] WARN: no valid FAT BPB found on ESP disk\n");
        return;
    }

    const Fat32Bpb *bpb = (const Fat32Bpb *)sec_buf;
    g_esp.part_lba      = bpb_lba;
    g_esp.bytes_per_sec = bpb->bytes_per_sec;
    g_esp.sec_per_clus  = bpb->sec_per_clus;
    g_esp.rsvd_sec_cnt  = bpb->rsvd_sec_cnt;
    g_esp.num_fats      = bpb->num_fats;
    g_esp.root_ent_cnt  = bpb->root_ent_cnt;
    g_esp.fat_sz        = bpb->fat_sz16 ? (u32)bpb->fat_sz16 : bpb->fat_sz32;
    g_esp.is_fat32      = (bpb->fat_sz16 == 0 && bpb->root_ent_cnt == 0);
    g_esp.root_clus     = g_esp.is_fat32 ? bpb->root_clus : 0;
    g_esp.mounted       = true;

    write_str("[fatd] ");
    write_str(g_esp.is_fat32 ? "FAT32" : "FAT16");
    write_str(" ESP detected: part_lba=");
    write_u32((u32)g_esp.part_lba);
    write_str(" sector_size=");
    write_u32(g_esp.bytes_per_sec);
    write_str(" cluster_size=");
    write_u32((u32)g_esp.sec_per_clus * g_esp.bytes_per_sec);
    write_str(" fat_count=");
    write_u32(g_esp.num_fats);
    write_str(" fat_secs=");
    write_u32(g_esp.fat_sz);
    write_str("\n");

    // Walk /EFI/aerobsd on the real disk
    FatFoundEntry efi_dir = {};
    if (g_esp.is_fat32) {
        esp_scan_dir_sectors(ring, sec_buf, esp_clus_to_lba(g_esp.root_clus),
                             g_esp.sec_per_clus, "EFI", &efi_dir, false);
    } else {
        u64 root_lba  = g_esp.part_lba + (u64)g_esp.rsvd_sec_cnt + (u64)g_esp.num_fats * g_esp.fat_sz;
        u32 root_secs = ((u32)g_esp.root_ent_cnt * 32U + g_esp.bytes_per_sec - 1U) / g_esp.bytes_per_sec;
        esp_scan_dir_sectors(ring, sec_buf, root_lba, root_secs, "EFI", &efi_dir, false);
    }

    if (efi_dir.found && (efi_dir.attr & ATTR_DIRECTORY) && efi_dir.first_clus >= 2) {
        FatFoundEntry aero_dir = {};
        esp_scan_dir_sectors(ring, sec_buf, esp_clus_to_lba(efi_dir.first_clus),
                             g_esp.sec_per_clus, "aerobsd", &aero_dir, false);
        if (aero_dir.found && (aero_dir.attr & ATTR_DIRECTORY) && aero_dir.first_clus >= 2) {
            esp_scan_dir_sectors(ring, sec_buf, esp_clus_to_lba(aero_dir.first_clus),
                                 g_esp.sec_per_clus, nullptr, nullptr, true);
        }
    }

    write_str("[fatd] real ESP /EFI/aerobsd scan: aeroboot=");
    write_str(g_esp.has_bootx64 ? "YES" : "NO");
    write_str(" kernel=");
    write_str(g_esp.has_kernel ? "YES" : "NO");
    write_str(" initrd=");
    write_str(g_esp.has_initrd ? "YES" : "NO");
    write_str(" manifest=");
    write_str(g_esp.has_manifest ? "YES" : "NO");
    write_str(" sig=");
    write_str(g_esp.has_sig ? "YES" : "NO");
    write_str("\n");
}

// ── Aux Vector Parser ─────────────────────────────────────────────────────
static constexpr u64 AT_NULL         = 0;
static constexpr u64 AT_AERO_RING    = 0x7001;
static constexpr u64 AT_AERO_RINGMEM = 0x7002;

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

extern "C" void fatd_main(const u64 *sp) {
    write_str("[fatd] started\n");

    Aux aux = parse_aux(sp);
    if (!aux.ring_handle || !aux.ring_base) {
        write_str("[fatd] ERROR: no ring in aux vector\n");
        proc_exit(1);
    }

    Ring ring;
    if (!ring_setup(&ring, aux.ring_handle, aux.ring_base)) {
        write_str("[fatd] ERROR: ring_setup failed\n");
        proc_exit(1);
    }

    // Ping NOP
    {
        SqEntry e = {}; e.opcode = OP_NOP; e.user_data = 1;
        CqEntry c;
        if (ring_call(&ring, e, &c) != 0) {
            write_str("[fatd] ERROR: NOP failed\n");
            proc_exit(1);
        }
    }

    // Allocate 4 KiB scratch buffer for real AHCI ESP disk I/O
    u8 *sec_buf = nullptr;
    i32 map_res = 0;
    {
        SqEntry me = {};
        me.opcode    = OP_MEM_MAP;
        me.user_data = 30;
        me.arg1      = 4096;
        me.arg2      = 2;
        CqEntry mc = {};
        map_res = ring_call(&ring, me, &mc);
        if (map_res >= 0 && mc.value != 0) {
            sec_buf = (u8 *)(u64)mc.value;
        } else {
            write_str("[fatd] OP_MEM_MAP res=");
            write_hex((u64)(i64)map_res);
            write_str(" val=");
            write_hex((u64)mc.value);
            write_str("\n");
        }
    }

    // Initialize real FAT ESP filesystem from AHCI disk
    if (sec_buf) {
        esp_fat_init(&ring, sec_buf);
    } else {
        write_str("[fatd] WARN: OP_MEM_MAP failed for ESP buffer\n");
    }

    // Register service "fat/esp"
    u64 svc_handle = 0;
    {
        const char *svc_name = "fat/esp";
        u64 name_len = 7;
        SqEntry e = {};
        e.opcode    = OP_SVC_REGISTER;
        e.user_data = 2;
        e.arg0      = (u64)svc_name;
        e.arg1      = name_len;
        CqEntry c;
        i32 r = ring_call(&ring, e, &c);
        if (r == 0) {
            svc_handle = (u64)c.value;
            write_str("[fatd] registered service \"fat/esp\" handle=");
            write_hex(svc_handle);
            write_str("\n");
        } else {
            write_str("[fatd] WARN: SVC_REGISTER failed\n");
        }
    }

    write_str("[fatd] FAT ESP service running (OP_SVC_RECV/REPLY)\n");

    // Request servicing loop over OP_SVC_RECV (§6.1 op 14)
    // Commands: 1 = GET_INFO, 2 = READ_SECTOR(lba)
    static u8 req_buf[256];
    static u8 resp_buf[1024];
    for (;;) {
        if (!svc_handle) {
            ring_enter(ring.handle, 0, 1, 0);
            CqEntry c;
            while (ring_reap(&ring, &c)) {}
            continue;
        }
        SqEntry re = {};
        re.opcode    = OP_SVC_RECV;
        re.user_data = 400;
        re.handle    = svc_handle;
        re.arg0      = (u64)req_buf;
        re.arg1      = sizeof(req_buf);
        CqEntry rc = {};
        i32 req_len = ring_call(&ring, re, &rc);
        if (req_len < 4) continue;

        u32 cmd = *(const u32 *)req_buf;
        u64 cid = (u64)rc.value;
        i32 status = 0;
        u32 resp_len = 0;

        if (cmd == 1) {
            u32 *info = (u32 *)resp_buf;
            info[0] = g_esp.mounted ? 1U : 0U;
            info[1] = g_esp.is_fat32 ? 32U : 16U;
            info[2] = g_esp.bytes_per_sec;
            info[3] = g_esp.sec_per_clus;
            info[4] = (g_esp.has_bootx64 ? 1U : 0U) |
                      (g_esp.has_kernel ? 2U : 0U) |
                      (g_esp.has_initrd ? 4U : 0U) |
                      (g_esp.has_manifest ? 8U : 0U) |
                      (g_esp.has_sig ? 16U : 0U);
            resp_len = 20;
        } else if (cmd == 2 && req_len >= 12 && sec_buf) {
            u64 lba = *(const u64 *)(req_buf + 4);
            if (esp_read_sectors(&ring, g_esp.part_lba + lba, 1, sec_buf)) {
                for (u32 i = 0; i < 512; i++) resp_buf[i] = sec_buf[i];
                resp_len = 512;
            } else {
                status = -5; // -EIO
            }
        } else {
            status = -22; // -EINVAL
        }

        SqEntry rep = {};
        rep.opcode    = OP_SVC_RECV;
        rep.user_data = 401;
        rep.handle    = svc_handle;
        rep.arg0      = (u64)resp_buf;
        rep.arg1      = resp_len;
        rep.arg2      = cid;
        rep.arg3      = (u64)(i64)status;
        ring_call(&ring, rep, nullptr);
    }
}

// _start: capture the initial RSP, realign, call into C++.
__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "    xorl  %ebp, %ebp\n"
    "    movq  %rsp, %rdi\n"
    "    andq  $-16, %rsp\n"
    "    call  fatd_main\n"
    "    ud2\n"
);
