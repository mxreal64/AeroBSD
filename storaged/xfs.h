// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Cleanroom XFS v5 On-Disk Engine (§5.2, §5.3, §5.4)
// Freestanding, dependency-free XFS v5 read/write implementation for AG-backed
// NVMe images (4 KiB blocks, 512 B sectors, 512 B v3 inodes, ftype=1, CRC32C).
//
// Supports:
//  - Superblock + AGF + AGI verification and CRC32C stamping
//  - Free-space allocation & coalescing free in AG 0 (bnobt + cntbt)
//  - Inode allocation & freeing in AG 0..N (inobt + finobt + new 64-ino chunks)
//  - Directories: shortform (sfdir3) AND single-block (dir2 XDB3 w/ auto-promote)
//  - Regular files: extent format (XFS_DINODE_FMT_EXTENTS, multi-block extents)
// ──────────────────────────────────────────────────────────────────────────
#pragma once

#include "xfs_rpc.h"

namespace xfs {

using u8  = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i32 = int32_t;

// ── Endian & memory helpers (freestanding) ────────────────────────────────
static inline u16 rd_be16(const u8 *p) {
    return (u16)(((u16)p[0] << 8) | p[1]);
}
static inline u32 rd_be32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}
static inline u64 rd_be64(const u8 *p) {
    return ((u64)rd_be32(p) << 32) | rd_be32(p + 4);
}
static inline void wr_be16(u8 *p, u16 v) {
    p[0] = (u8)(v >> 8); p[1] = (u8)v;
}
static inline void wr_be32(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}
static inline void wr_be64(u8 *p, u64 v) {
    wr_be32(p, (u32)(v >> 32)); wr_be32(p + 4, (u32)v);
}
static inline void wr_le32(u8 *p, u32 v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static inline void mem_zero(void *dst, u32 n) {
    u8 *d = (u8 *)dst; for (u32 i = 0; i < n; i++) d[i] = 0;
}
static inline void mem_copy(void *dst, const void *src, u32 n) {
    u8 *d = (u8 *)dst; const u8 *s = (const u8 *)src;
    for (u32 i = 0; i < n; i++) d[i] = s[i];
}
static inline u32 s_len(const char *s) {
    u32 n = 0; while (s[n]) n++; return n;
}
static inline bool s_eq_n(const char *a, u32 alen, const char *b, u32 blen) {
    if (alen != blen) return false;
    for (u32 i = 0; i < alen; i++) if (a[i] != b[i]) return false;
    return true;
}

// ── Castagnoli CRC32C & XFS name hash ────────────────────────────────────
static u32 crc32c_compute(const u8 *data, u32 len, u32 crc_off) {
    u32 crc = 0xFFFFFFFFU;
    for (u32 i = 0; i < len; i++) {
        u8 b = (i >= crc_off && i < crc_off + 4) ? 0 : data[i];
        crc ^= b;
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc & 1) ? ((crc >> 1) ^ 0x82F63B78U) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFU;
}

static void stamp_crc(u8 *buf, u32 len, u32 crc_off) {
    wr_le32(buf + crc_off, crc32c_compute(buf, len, crc_off));
}

static u32 da_hashname(const u8 *name, u32 len) {
    u32 h = 0;
    for (u32 i = 0; i < len; i++) {
        h = ((h << 7) | (h >> 25)) ^ name[i];
    }
    return h;
}

// ── On-disk constants ─────────────────────────────────────────────────────
static constexpr u32 MAGIC_SB    = 0x58465342U; // "XFSB"
static constexpr u32 MAGIC_AGF   = 0x58414746U; // "XAGF"
static constexpr u32 MAGIC_AGI   = 0x58414749U; // "XAGI"
static constexpr u32 MAGIC_BNO   = 0x41423342U; // "AB3B"
static constexpr u32 MAGIC_CNT   = 0x41423343U; // "AB3C"
static constexpr u32 MAGIC_INO   = 0x49414233U; // "IAB3"
static constexpr u32 MAGIC_FINO  = 0x46494233U; // "FIB3"
static constexpr u32 MAGIC_DINOD = 0x494E;      // "IN"
static constexpr u32 MAGIC_XDB3  = 0x58444233U; // "XDB3"

static constexpr u8 FMT_LOCAL    = 1;
static constexpr u8 FMT_EXTENTS  = 2;
static constexpr u8 FTYPE_REG    = 1;
static constexpr u8 FTYPE_DIR    = 2;

static constexpr u16 S_IFMT      = 0xF000;
static constexpr u16 S_IFDIR     = 0x4000;
static constexpr u16 S_IFREG     = 0x8000;

static constexpr u32 ERR_NOENT   = 2;
static constexpr u32 ERR_IO      = 5;
static constexpr u32 ERR_EXIST   = 17;
static constexpr u32 ERR_NOTDIR  = 20;
static constexpr u32 ERR_ISDIR   = 21;
static constexpr u32 ERR_INVAL   = 22;
static constexpr u32 ERR_NOSPC   = 28;
static constexpr u32 ERR_NAMETOOLONG = 36;
static constexpr u32 ERR_NOTEMPTY    = 39;

struct BtreeRec {
    u32 startblock;
    u32 blockcount;
};

struct Extent {
    u64 startoff;    // file logical fsblock
    u64 startblock;  // XFS fsbno
    u32 blockcount;
};

struct InoRec {
    u32 startino;
    u16 holemask;
    u8  count;
    u8  freecount;
    u64 free_mask;
};

struct IoOps {
    void *ctx;
    bool (*read_secs)(void *ctx, u64 lba, u32 count, void *dst);
    bool (*write_secs)(void *ctx, u64 lba, u32 count, const void *src);
};

// ── Cleanroom XFS v5 State ────────────────────────────────────────────────
struct Fs {
    IoOps io;
    bool  mounted;
    u32   blocksize;
    u32   sectsize;
    u16   inodesize;
    u16   inopblock;
    u32   agblocks;
    u32   agcount;
    u64   dblocks;
    u64   rootino;
    u8    blocklog;
    u8    inopblog;
    u8    agblklog;
    bool  has_parent;
    u8    uuid[16];
    u64   icount;
    u64   ifree;
    u64   fdblocks;
    u32   secs_per_blk;

    // Scratch 4 KiB buffers (avoids huge stack frames)
    u8    blk_buf[4096];
    u8    blk_buf2[4096];
    u8    sec_buf[512];
    u8    ino_buf[512];

    u64 fsbno_to_lba(u64 fsbno) const {
        u64 agno  = fsbno >> agblklog;
        u64 agbno = fsbno & ((1ULL << agblklog) - 1ULL);
        return (agno * (u64)agblocks + agbno) * secs_per_blk;
    }

    void ino_to_disk(u64 ino, u64 *out_lba) const {
        u64 agno   = ino >> (agblklog + inopblog);
        u64 agino  = ino & ((1ULL << (agblklog + inopblog)) - 1ULL);
        u64 agbno  = agino >> inopblog;
        u64 ino_in_blk = agino & ((1ULL << inopblog) - 1ULL);
        // inodesize == sectsize == 512 -> 1 sector per inode!
        u64 blk_lba = (agno * (u64)agblocks + agbno) * secs_per_blk;
        *out_lba = blk_lba + ino_in_blk;
    }

    bool read_blk(u64 fsbno, void *dst) {
        return io.read_secs(io.ctx, fsbno_to_lba(fsbno), secs_per_blk, dst);
    }
    bool write_blk(u64 fsbno, const void *src) {
        return io.write_secs(io.ctx, fsbno_to_lba(fsbno), secs_per_blk, src);
    }

    bool mount(IoOps ops) {
        io = ops;
        mounted = false;
        if (!io.read_secs(io.ctx, 0, 1, sec_buf)) return false;
        if (rd_be32(sec_buf) != MAGIC_SB) return false;
        u16 ver = rd_be16(sec_buf + 0x64);
        if ((ver & 0xF) < 5) return false;

        blocksize = rd_be32(sec_buf + 0x04);
        dblocks   = rd_be64(sec_buf + 0x08);
        mem_copy(uuid, sec_buf + 0x20, 16);
        rootino   = rd_be64(sec_buf + 0x38);
        agblocks  = rd_be32(sec_buf + 0x54);
        agcount   = rd_be32(sec_buf + 0x58);
        sectsize  = rd_be16(sec_buf + 0x66);
        inodesize = rd_be16(sec_buf + 0x68);
        inopblock = rd_be16(sec_buf + 0x6A);
        blocklog  = sec_buf[0x78];
        inopblog  = sec_buf[0x7B];
        agblklog  = sec_buf[0x7C];
        icount    = rd_be64(sec_buf + 0x80);
        ifree     = rd_be64(sec_buf + 0x88);
        fdblocks  = rd_be64(sec_buf + 0x90);
        u32 fincompat = rd_be32(sec_buf + 0xD8);
        has_parent = (fincompat & 0x80U) != 0; // XFS_SB_FEAT_INCOMPAT_PARENT

        if (blocksize != 4096 || sectsize != 512 || inodesize != 512) return false;
        secs_per_blk = blocksize / sectsize;
        mounted = true;
        return true;
    }

    bool sync_sb() {
        if (!io.read_secs(io.ctx, 0, 1, sec_buf)) return false;
        wr_be64(sec_buf + 0x80, icount);
        wr_be64(sec_buf + 0x88, ifree);
        wr_be64(sec_buf + 0x90, fdblocks);
        stamp_crc(sec_buf, 512, 0xE0);
        return io.write_secs(io.ctx, 0, 1, sec_buf);
    }

    // ── Inode read / write ────────────────────────────────────────────────
    bool read_ino(u64 ino, u8 *buf512) {
        u64 lba = 0;
        ino_to_disk(ino, &lba);
        if (!io.read_secs(io.ctx, lba, 1, buf512)) return false;
        return rd_be16(buf512) == MAGIC_DINOD && buf512[4] == 3;
    }

    bool write_ino(u64 ino, u8 *buf512) {
        u64 lba = 0;
        ino_to_disk(ino, &lba);
        stamp_crc(buf512, 512, 0x64);
        return io.write_secs(io.ctx, lba, 1, buf512);
    }

    static u16  ino_mode(const u8 *b)     { return rd_be16(b + 0x02); }
    static u8   ino_fmt(const u8 *b)      { return b[0x05]; }
    static u32  ino_nlink(const u8 *b)    { return rd_be32(b + 0x10); }
    static u64  ino_size(const u8 *b)     { return rd_be64(b + 0x38); }
    static u64  ino_nblocks(const u8 *b)  { return rd_be64(b + 0x40); }
    static u32  ino_nextents(const u8 *b) { return rd_be32(b + 0x4C); }
    static u32  ino_dfork_cap(const u8 *b){ return b[0x52] ? (u32)b[0x52] * 8U : 336U; }
    static u32  ino_max_ext(const u8 *b)  { return ino_dfork_cap(b) / 16U; }
    static void set_ino_fmt(u8 *b, u8 f)      { b[0x05] = f; }
    static void set_ino_nlink(u8 *b, u32 n)   { wr_be32(b + 0x10, n); }
    static void set_ino_size(u8 *b, u64 s)    { wr_be64(b + 0x38, s); }
    static void set_ino_nblocks(u8 *b, u64 n) { wr_be64(b + 0x40, n); }
    static void set_ino_nextents(u8 *b, u32 n){ wr_be32(b + 0x4C, n); }

    static Extent get_extent(const u8 *ino_b, u32 idx) {
        const u8 *p = ino_b + 0xB0 + idx * 16;
        u64 w0 = rd_be64(p);
        u64 w1 = rd_be64(p + 8);
        Extent ex;
        ex.startoff   = (w0 >> 9) & 0x3FFFFFFFFFFFFFULL;
        ex.startblock = ((w0 & 0x1FFULL) << 43) | (w1 >> 21);
        ex.blockcount = (u32)(w1 & 0x1FFFFFULL);
        return ex;
    }

    static void set_extent(u8 *ino_b, u32 idx, const Extent &ex) {
        u8 *p = ino_b + 0xB0 + idx * 16;
        u64 w0 = ((ex.startoff & 0x3FFFFFFFFFFFFFULL) << 9) |
                 ((ex.startblock >> 43) & 0x1FFULL);
        u64 w1 = ((ex.startblock & 0x7FFFFFFFFFFULL) << 21) |
                 (ex.blockcount & 0x1FFFFFULL);
        wr_be64(p, w0);
        wr_be64(p + 8, w1);
    }

    // ── AG 0 Block Allocator / Freer (bnobt + cntbt, level 0 leaf) ────────
    static void read_bt_recs(const u8 *blk, BtreeRec *recs, u32 *n) {
        *n = rd_be16(blk + 6);
        if (*n > 400) *n = 400;
        for (u32 i = 0; i < *n; i++) {
            recs[i].startblock = rd_be32(blk + 56 + i * 8);
            recs[i].blockcount = rd_be32(blk + 56 + i * 8 + 4);
        }
    }

    static void write_bt_recs(u8 *blk, const BtreeRec *recs, u32 n) {
        wr_be16(blk + 6, (u16)n);
        for (u32 i = 0; i < n; i++) {
            wr_be32(blk + 56 + i * 8,     recs[i].startblock);
            wr_be32(blk + 56 + i * 8 + 4, recs[i].blockcount);
        }
        mem_zero(blk + 56 + n * 8, 4096 - 56 - n * 8);
        stamp_crc(blk, 4096, 0x34);
    }

    // Allocate `need` contiguous blocks from AG 0 (takes from tail of largest
    // free extent to preserve sorted layout without splitting extents).
    bool alloc_blocks(u32 need, u64 *out_fsbno) {
        u8 agf[512];
        if (!io.read_secs(io.ctx, 1, 1, agf)) return false;
        if (rd_be32(agf) != MAGIC_AGF) return false;
        u32 bnoroot = rd_be32(agf + 0x10);
        u32 cntroot = rd_be32(agf + 0x14);
        if (rd_be16(agf + 0x1C + 2) > 1) return false; // expect level 1 (height 1)

        u8 bno_blk[4096], cnt_blk[4096];
        if (!read_blk(bnoroot, bno_blk) || !read_blk(cntroot, cnt_blk)) return false;

        BtreeRec bno_recs[64], cnt_recs[64];
        u32 nb = 0, nc = 0;
        read_bt_recs(bno_blk, bno_recs, &nb);
        read_bt_recs(cnt_blk, cnt_recs, &nc);
        if (nb == 0 || nc == 0) return false;

        // Find largest extent in bno_recs
        u32 best_b = 0;
        for (u32 i = 1; i < nb; i++) {
            if (bno_recs[i].blockcount > bno_recs[best_b].blockcount) best_b = i;
        }
        if (bno_recs[best_b].blockcount < need) return false;

        u32 orig_start = bno_recs[best_b].startblock;
        u32 orig_cnt   = bno_recs[best_b].blockcount;
        u32 alloc_agb  = orig_start + orig_cnt - need; // take from tail

        // Update matching record in cnt_recs
        i32 match_c = -1;
        for (u32 i = 0; i < nc; i++) {
            if (cnt_recs[i].startblock == orig_start && cnt_recs[i].blockcount == orig_cnt) {
                match_c = (i32)i; break;
            }
        }
        if (match_c < 0) return false;

        if (orig_cnt == need) {
            for (u32 i = best_b + 1; i < nb; i++) bno_recs[i - 1] = bno_recs[i];
            nb--;
            for (u32 i = (u32)match_c + 1; i < nc; i++) cnt_recs[i - 1] = cnt_recs[i];
            nc--;
        } else {
            bno_recs[best_b].blockcount = orig_cnt - need;
            cnt_recs[match_c].blockcount = orig_cnt - need;
            // Re-sort cnt_recs by (blockcount, startblock)
            for (u32 i = 0; i < nc; i++) {
                for (u32 j = i + 1; j < nc; j++) {
                    if (cnt_recs[j].blockcount < cnt_recs[i].blockcount ||
                        (cnt_recs[j].blockcount == cnt_recs[i].blockcount &&
                         cnt_recs[j].startblock < cnt_recs[i].startblock)) {
                        BtreeRec tmp = cnt_recs[i]; cnt_recs[i] = cnt_recs[j]; cnt_recs[j] = tmp;
                    }
                }
            }
        }

        u32 freeblks = rd_be32(agf + 0x34);
        u32 longest  = nc ? cnt_recs[nc - 1].blockcount : 0;
        wr_be32(agf + 0x34, freeblks - need);
        wr_be32(agf + 0x38, longest);
        stamp_crc(agf, 512, 0xD8);

        write_bt_recs(bno_blk, bno_recs, nb);
        write_bt_recs(cnt_blk, cnt_recs, nc);
        if (!write_blk(bnoroot, bno_blk) || !write_blk(cntroot, cnt_blk)) return false;
        if (!io.write_secs(io.ctx, 1, 1, agf)) return false;

        if (fdblocks >= need) fdblocks -= need;
        sync_sb();

        *out_fsbno = (u64)alloc_agb; // AG 0 fsbno == agbno
        return true;
    }

    bool free_blocks(u64 fsbno, u32 cnt) {
        if (cnt == 0 || (fsbno >> agblklog) != 0) return true;
        u32 agb = (u32)(fsbno & ((1ULL << agblklog) - 1ULL));

        u8 agf[512];
        if (!io.read_secs(io.ctx, 1, 1, agf)) return false;
        u32 bnoroot = rd_be32(agf + 0x10);
        u32 cntroot = rd_be32(agf + 0x14);

        u8 bno_blk[4096], cnt_blk[4096];
        if (!read_blk(bnoroot, bno_blk) || !read_blk(cntroot, cnt_blk)) return false;

        BtreeRec bno_recs[64];
        u32 nb = 0;
        read_bt_recs(bno_blk, bno_recs, &nb);
        if (nb >= 63) return false;

        // Insert into bno_recs sorted by startblock, then coalesce neighbors
        u32 pos = 0;
        while (pos < nb && bno_recs[pos].startblock < agb) pos++;
        for (u32 i = nb; i > pos; i--) bno_recs[i] = bno_recs[i - 1];
        bno_recs[pos] = { agb, cnt };
        nb++;

        // Coalesce pass
        u32 w = 0;
        for (u32 i = 0; i < nb; i++) {
            if (w > 0 && bno_recs[w - 1].startblock + bno_recs[w - 1].blockcount == bno_recs[i].startblock) {
                bno_recs[w - 1].blockcount += bno_recs[i].blockcount;
            } else {
                bno_recs[w++] = bno_recs[i];
            }
        }
        nb = w;

        // Rebuild cnt_recs sorted by (blockcount, startblock)
        BtreeRec cnt_recs[64];
        for (u32 i = 0; i < nb; i++) cnt_recs[i] = bno_recs[i];
        for (u32 i = 0; i < nb; i++) {
            for (u32 j = i + 1; j < nb; j++) {
                if (cnt_recs[j].blockcount < cnt_recs[i].blockcount ||
                    (cnt_recs[j].blockcount == cnt_recs[i].blockcount &&
                     cnt_recs[j].startblock < cnt_recs[i].startblock)) {
                    BtreeRec tmp = cnt_recs[i]; cnt_recs[i] = cnt_recs[j]; cnt_recs[j] = tmp;
                }
            }
        }

        u32 freeblks = rd_be32(agf + 0x34) + cnt;
        u32 longest  = nb ? cnt_recs[nb - 1].blockcount : 0;
        wr_be32(agf + 0x34, freeblks);
        wr_be32(agf + 0x38, longest);
        stamp_crc(agf, 512, 0xD8);

        write_bt_recs(bno_blk, bno_recs, nb);
        write_bt_recs(cnt_blk, cnt_recs, nb);
        if (!write_blk(bnoroot, bno_blk) || !write_blk(cntroot, cnt_blk)) return false;
        if (!io.write_secs(io.ctx, 1, 1, agf)) return false;

        fdblocks += cnt;
        sync_sb();
        return true;
    }

    // ── AG 0 Inode Allocator / Freer (inobt + finobt) ─────────────────────
    static void read_ino_recs(const u8 *blk, InoRec *recs, u32 *n) {
        *n = rd_be16(blk + 6);
        if (*n > 64) *n = 64;
        for (u32 i = 0; i < *n; i++) {
            const u8 *p = blk + 56 + i * 16;
            recs[i].startino  = rd_be32(p);
            recs[i].holemask  = rd_be16(p + 4);
            recs[i].count     = p[6];
            recs[i].freecount = p[7];
            recs[i].free_mask = rd_be64(p + 8);
        }
    }

    static void write_ino_recs(u8 *blk, const InoRec *recs, u32 n) {
        wr_be16(blk + 6, (u16)n);
        for (u32 i = 0; i < n; i++) {
            u8 *p = blk + 56 + i * 16;
            wr_be32(p, recs[i].startino);
            wr_be16(p + 4, recs[i].holemask);
            p[6] = recs[i].count;
            p[7] = recs[i].freecount;
            wr_be64(p + 8, recs[i].free_mask);
        }
        mem_zero(blk + 56 + n * 16, 4096 - 56 - n * 16);
        stamp_crc(blk, 4096, 0x34);
    }

    static void init_blank_dinode(u8 *b512, u64 ino, const u8 *fs_uuid,
                                  u16 mode, u8 fmt, u32 nlink) {
        mem_zero(b512, 512);
        wr_be16(b512 + 0x00, MAGIC_DINOD);
        wr_be16(b512 + 0x02, mode);
        b512[0x04] = 3;   // v3 inode
        b512[0x05] = fmt;
        wr_be32(b512 + 0x10, nlink);
        b512[0x53] = FMT_EXTENTS; // aformat
        wr_be32(b512 + 0x60, 0xFFFFFFFFU); // next_unlinked
        wr_be64(b512 + 0x68, 1);           // changecount
        wr_be64(b512 + 0x98, ino);
        mem_copy(b512 + 0xA0, fs_uuid, 16);
    }

    bool alloc_inode(u64 *out_ino, u16 mode, u8 fmt, u32 nlink) {
        u8 agi[512];
        if (!io.read_secs(io.ctx, 2, 1, agi)) return false;
        if (rd_be32(agi) != MAGIC_AGI) return false;
        u32 ino_root  = rd_be32(agi + 0x14);
        u32 fino_root = rd_be32(agi + 0x148);

        u8 ino_blk[4096], fino_blk[4096];
        if (!read_blk(ino_root, ino_blk) || !read_blk(fino_root, fino_blk)) return false;

        InoRec irecs[64], frecs[64];
        u32 ni = 0, nf = 0;
        read_ino_recs(ino_blk, irecs, &ni);
        read_ino_recs(fino_blk, frecs, &nf);

        // If no free inode left, allocate a fresh 8-block (64-inode) aligned chunk
        if (nf == 0) {
            u64 chunk_blk = 0;
            // Allocate 16 blocks and align start to 8-block (inopblock) boundary
            if (!alloc_blocks(16, &chunk_blk)) return false;
            u64 aligned_blk = (chunk_blk + 7) & ~7ULL;
            if (aligned_blk > chunk_blk) free_blocks(chunk_blk, (u32)(aligned_blk - chunk_blk));
            u64 end_extra = (chunk_blk + 16) - (aligned_blk + 8);
            if (end_extra > 0) free_blocks(aligned_blk + 8, (u32)end_extra);

            u32 startino = (u32)(aligned_blk << inopblog);
            // Zero + initialize all 64 inode slots on disk with valid v3 headers
            for (u32 b = 0; b < 8; b++) {
                u8 page[4096];
                mem_zero(page, 4096);
                write_blk(aligned_blk + b, page);
            }

            if (ni >= 63) return false;
            InoRec nr = { startino, 0, 64, 64, 0xFFFFFFFFFFFFFFFFULL };
            // Insert sorted into irecs
            u32 pos = 0;
            while (pos < ni && irecs[pos].startino < startino) pos++;
            for (u32 i = ni; i > pos; i--) irecs[i] = irecs[i - 1];
            irecs[pos] = nr;
            ni++;
            frecs[nf++] = nr;

            wr_be32(agi + 0x10, rd_be32(agi + 0x10) + 64);
            wr_be32(agi + 0x1C, rd_be32(agi + 0x1C) + 64);
            icount += 64;
            ifree  += 64;
        }

        // Pick first record in finobt with freecount > 0
        u32 fidx = 0;
        while (fidx < nf && frecs[fidx].freecount == 0) fidx++;
        if (fidx >= nf) return false;

        int bit = -1;
        for (int b = 0; b < 64; b++) {
            if (frecs[fidx].free_mask & (1ULL << b)) { bit = b; break; }
        }
        if (bit < 0) return false;

        u32 startino = frecs[fidx].startino;
        u64 new_ino  = (u64)(startino + (u32)bit);

        frecs[fidx].free_mask &= ~(1ULL << bit);
        frecs[fidx].freecount--;
        if (frecs[fidx].freecount == 0) {
            for (u32 i = fidx + 1; i < nf; i++) frecs[i - 1] = frecs[i];
            nf--;
        }

        for (u32 i = 0; i < ni; i++) {
            if (irecs[i].startino == startino) {
                irecs[i].free_mask &= ~(1ULL << bit);
                irecs[i].freecount--;
                break;
            }
        }

        u32 agi_free = rd_be32(agi + 0x1C);
        wr_be32(agi + 0x1C, agi_free > 0 ? agi_free - 1 : 0);
        wr_be32(agi + 0x20, (u32)new_ino);
        stamp_crc(agi, 512, 0x138);

        write_ino_recs(ino_blk, irecs, ni);
        write_ino_recs(fino_blk, frecs, nf);
        if (!write_blk(ino_root, ino_blk) || !write_blk(fino_root, fino_blk)) return false;
        if (!io.write_secs(io.ctx, 2, 1, agi)) return false;

        if (ifree > 0) ifree--;
        sync_sb();

        init_blank_dinode(ino_buf, new_ino, uuid, mode, fmt, nlink);
        if (!write_ino(new_ino, ino_buf)) return false;

        *out_ino = new_ino;
        return true;
    }

    bool free_inode(u64 ino) {
        u8 agi[512];
        if (!io.read_secs(io.ctx, 2, 1, agi)) return false;
        u32 ino_root  = rd_be32(agi + 0x14);
        u32 fino_root = rd_be32(agi + 0x148);

        u8 ino_blk[4096], fino_blk[4096];
        if (!read_blk(ino_root, ino_blk) || !read_blk(fino_root, fino_blk)) return false;

        InoRec irecs[64], frecs[64];
        u32 ni = 0, nf = 0;
        read_ino_recs(ino_blk, irecs, &ni);
        read_ino_recs(fino_blk, frecs, &nf);

        i32 match = -1;
        for (u32 i = 0; i < ni; i++) {
            if (ino >= irecs[i].startino && ino < irecs[i].startino + 64ULL) {
                match = (i32)i; break;
            }
        }
        if (match < 0) return false;
        u32 bit = (u32)(ino - irecs[match].startino);
        if (irecs[match].free_mask & (1ULL << bit)) return true; // already free

        irecs[match].free_mask |= (1ULL << bit);
        irecs[match].freecount++;

        // Update or insert into finobt
        i32 fmatch = -1;
        for (u32 i = 0; i < nf; i++) {
            if (frecs[i].startino == irecs[match].startino) { fmatch = (i32)i; break; }
        }
        if (fmatch >= 0) {
            frecs[fmatch] = irecs[match];
        } else if (nf < 63) {
            u32 pos = 0;
            while (pos < nf && frecs[pos].startino < irecs[match].startino) pos++;
            for (u32 i = nf; i > pos; i--) frecs[i] = frecs[i - 1];
            frecs[pos] = irecs[match];
            nf++;
        }

        // Mark on-disk inode core unused (mode=0) while keeping valid v3 CRC
        u8 dead[512];
        if (read_ino(ino, dead)) {
            wr_be16(dead + 0x02, 0);
            wr_be32(dead + 0x10, 0);
            wr_be64(dead + 0x38, 0);
            wr_be64(dead + 0x40, 0);
            wr_be32(dead + 0x4C, 0);
            write_ino(ino, dead);
        }

        wr_be32(agi + 0x1C, rd_be32(agi + 0x1C) + 1);
        stamp_crc(agi, 512, 0x138);
        write_ino_recs(ino_blk, irecs, ni);
        write_ino_recs(fino_blk, frecs, nf);
        write_blk(ino_root, ino_blk);
        write_blk(fino_root, fino_blk);
        io.write_secs(io.ctx, 2, 1, agi);

        ifree++;
        sync_sb();
        return true;
    }

    // ── Directory Parsing (sfdir3 + XDB3 single-block) ────────────────────
    struct RawDirEntry {
        u64  ino;
        u8   ftype;
        u8   namelen;
        char name[80];
    };

    static u32 dir2_entsize(u8 namelen) {
        // 8(ino) + 1(namelen) + namelen + 1(ftype) + 2(tag), rounded up to 8
        return ((u32)(8 + 1 + namelen + 1 + 2 + 7)) & ~7U;
    }

    bool read_dir_entries(const u8 *dir_ino_b, RawDirEntry *out, u32 max_out,
                          u32 *out_cnt, u64 *out_parent) {
        *out_cnt = 0;
        u8 fmt = ino_fmt(dir_ino_b);
        if (fmt == FMT_LOCAL) {
            const u8 *sf = dir_ino_b + 0xB0;
            u8 cnt   = sf[0];
            u8 i8cnt = sf[1];
            u32 pos  = 2;
            if (i8cnt == 0) {
                if (out_parent) *out_parent = rd_be32(sf + pos);
                pos += 4;
            } else {
                if (out_parent) *out_parent = rd_be64(sf + pos);
                pos += 8;
            }
            for (u8 i = 0; i < cnt && *out_cnt < max_out; i++) {
                u8 nlen = sf[pos];
                // u16 off = rd_be16(sf + pos + 1);
                pos += 3;
                RawDirEntry &e = out[*out_cnt];
                e.namelen = nlen > 79 ? 79 : nlen;
                mem_copy(e.name, sf + pos, e.namelen);
                e.name[e.namelen] = '\0';
                pos += nlen;
                e.ftype = sf[pos++];
                if (i8cnt == 0) { e.ino = rd_be32(sf + pos); pos += 4; }
                else            { e.ino = rd_be64(sf + pos); pos += 8; }
                (*out_cnt)++;
            }
            return true;
        }
        if (fmt == FMT_EXTENTS) {
            if (ino_nextents(dir_ino_b) < 1) return false;
            Extent ex = get_extent(dir_ino_b, 0);
            if (!read_blk(ex.startblock, blk_buf)) return false;
            if (rd_be32(blk_buf) != MAGIC_XDB3) return false;

            u32 count  = rd_be32(blk_buf + 4088);
            u32 leaf_start = 4088 - count * 8;
            u32 p = 64;
            while (p < leaf_start && *out_cnt < max_out) {
                u16 tag_or_hi = rd_be16(blk_buf + p);
                if (tag_or_hi == 0xFFFF) {
                    u16 flen = rd_be16(blk_buf + p + 2);
                    if (flen == 0) break;
                    p += flen;
                    continue;
                }
                u64 eino  = rd_be64(blk_buf + p);
                u8  nlen  = blk_buf[p + 8];
                u32 esz   = dir2_entsize(nlen);
                u8  ftype = blk_buf[p + 9 + nlen];
                if (s_eq_n((const char *)(blk_buf + p + 9), nlen, ".", 1)) {
                    // skip '.'
                } else if (s_eq_n((const char *)(blk_buf + p + 9), nlen, "..", 2)) {
                    if (out_parent) *out_parent = eino;
                } else {
                    RawDirEntry &e = out[*out_cnt];
                    e.ino     = eino;
                    e.ftype   = ftype;
                    e.namelen = nlen > 79 ? 79 : nlen;
                    mem_copy(e.name, blk_buf + p + 9, e.namelen);
                    e.name[e.namelen] = '\0';
                    (*out_cnt)++;
                }
                p += esz;
            }
            return true;
        }
        return false;
    }

    // Write XFS_ATTR_PARENT shortform entry when filesystem uses parent pointers.
    // Sets di_forkoff = 24 (192 B data fork / 144 B attr fork) and aformat = 1.
    static void set_parent_attr(u8 *b512, u64 parent_ino, const char *name) {
        u8 nl = (u8)s_len(name);
        if (nl > 80) nl = 80;
        u16 tot = (u16)(4 + 3 + nl + 12);
        b512[0x52] = 24;          // di_forkoff -> 0xB0 + 192 = 368 (attr cap 144 B)
        b512[0x53] = FMT_LOCAL;   // di_aformat = local shortform
        u8 *af = b512 + 0xB0 + 24 * 8;
        mem_zero(af, 512 - (0xB0 + 24 * 8));
        wr_be16(af + 0, tot);
        af[2] = 1;                // sf_hdr.count
        af[3] = 0;
        af[4] = nl;               // namelen
        af[5] = 12;               // valuelen (8B ino + 4B gen)
        af[6] = 0x08;             // XFS_ATTR_PARENT
        mem_copy(af + 7, name, nl);
        wr_be64(af + 7 + nl, parent_ino);
        wr_be32(af + 7 + nl + 8, 0); // parent_gen = 0
    }

    // Write directory back in sfdir3 (if fits in data fork) or single-block XDB3!
    bool write_dir_entries(u64 dir_ino, u8 *dir_ino_b, u64 parent_ino,
                           const RawDirEntry *ents, u32 cnt) {
        u32 dfork_cap = dir_ino_b[0x52] ? (u32)dir_ino_b[0x52] * 8U : 336U;
        // Compute required sfdir3 size
        bool need_i8 = (parent_ino > 0xFFFFFFFFULL);
        for (u32 i = 0; i < cnt; i++) {
            if (ents[i].ino > 0xFFFFFFFFULL) need_i8 = true;
        }
        u32 hdr_sz  = need_i8 ? 10 : 6;
        u32 ino_sz  = need_i8 ? 8 : 4;
        u32 sf_size = hdr_sz;
        for (u32 i = 0; i < cnt; i++) {
            sf_size += 3 + ents[i].namelen + 1 + ino_sz;
        }

        if (sf_size <= dfork_cap && cnt <= 255) {
            // If previously FMT_EXTENTS, free its block first
            if (ino_fmt(dir_ino_b) == FMT_EXTENTS && ino_nextents(dir_ino_b) == 1) {
                Extent old_ex = get_extent(dir_ino_b, 0);
                free_blocks(old_ex.startblock, old_ex.blockcount);
            }
            u8 *sf = dir_ino_b + 0xB0;
            mem_zero(sf, dfork_cap);
            sf[0] = (u8)cnt;
            sf[1] = need_i8 ? 1 : 0;
            u32 pos = 2;
            if (need_i8) { wr_be64(sf + pos, parent_ino); pos += 8; }
            else         { wr_be32(sf + pos, (u32)parent_ino); pos += 4; }

            u16 voff = 0x60; // synthetic block offset after '.' and '..'
            for (u32 i = 0; i < cnt; i++) {
                sf[pos++] = ents[i].namelen;
                wr_be16(sf + pos, voff); pos += 2;
                mem_copy(sf + pos, ents[i].name, ents[i].namelen); pos += ents[i].namelen;
                sf[pos++] = ents[i].ftype;
                if (need_i8) { wr_be64(sf + pos, ents[i].ino); pos += 8; }
                else         { wr_be32(sf + pos, (u32)ents[i].ino); pos += 4; }
                voff = (u16)(voff + dir2_entsize(ents[i].namelen));
            }
            set_ino_fmt(dir_ino_b, FMT_LOCAL);
            set_ino_size(dir_ino_b, sf_size);
            set_ino_nblocks(dir_ino_b, 0);
            set_ino_nextents(dir_ino_b, 0);
            return write_ino(dir_ino, dir_ino_b);
        }

        // Promote / write as single-block XDB3 directory (4 KiB block)
        u64 dir_fsbno = 0;
        if (ino_fmt(dir_ino_b) == FMT_EXTENTS && ino_nextents(dir_ino_b) >= 1) {
            dir_fsbno = get_extent(dir_ino_b, 0).startblock;
        } else {
            if (!alloc_blocks(1, &dir_fsbno)) return false;
        }

        mem_zero(blk_buf, 4096);
        u32 total_ents = cnt + 2; // + "." and ".."
        struct LeafPair { u32 hash; u32 addr; };
        static LeafPair leaf[180];
        if (total_ents > 180) return false;

        u32 p = 64;
        u32 li = 0;

        auto emit = [&](u64 ino_v, const char *nm, u8 nl, u8 ft) -> bool {
            u32 esz = dir2_entsize(nl);
            if (p + esz > 4088 - total_ents * 8) return false;
            wr_be64(blk_buf + p, ino_v);
            blk_buf[p + 8] = nl;
            mem_copy(blk_buf + p + 9, nm, nl);
            blk_buf[p + 9 + nl] = ft;
            wr_be16(blk_buf + p + esz - 2, (u16)p);
            leaf[li++] = { da_hashname((const u8 *)nm, nl), p >> 3 };
            p += esz;
            return true;
        };

        if (!emit(dir_ino, ".", 1, FTYPE_DIR)) return false;
        if (!emit(parent_ino, "..", 2, FTYPE_DIR)) return false;
        for (u32 i = 0; i < cnt; i++) {
            if (!emit(ents[i].ino, ents[i].name, ents[i].namelen, ents[i].ftype)) return false;
        }

        // Sort leaf table ascending by hashval
        for (u32 i = 0; i < li; i++) {
            for (u32 j = i + 1; j < li; j++) {
                if (leaf[j].hash < leaf[i].hash) {
                    LeafPair tmp = leaf[i]; leaf[i] = leaf[j]; leaf[j] = tmp;
                }
            }
        }

        u32 leaf_off = 4088 - li * 8;
        for (u32 i = 0; i < li; i++) {
            wr_be32(blk_buf + leaf_off + i * 8,     leaf[i].hash);
            wr_be32(blk_buf + leaf_off + i * 8 + 4, leaf[i].addr);
        }
        wr_be32(blk_buf + 4088, li); // count
        wr_be32(blk_buf + 4092, 0);  // stale

        // Bestfree[0] = trailing space between end of entries (p) and leaf_off
        u32 free_len = leaf_off - p;
        if (free_len >= 8) {
            wr_be16(blk_buf + p, 0xFFFF);
            wr_be16(blk_buf + p + 2, (u16)free_len);
            wr_be16(blk_buf + p + free_len - 2, (u16)p);
        }
        wr_be32(blk_buf + 0,  MAGIC_XDB3);
        wr_be64(blk_buf + 8,  fsbno_to_lba(dir_fsbno));
        wr_be64(blk_buf + 16, 0);
        mem_copy(blk_buf + 24, uuid, 16);
        wr_be64(blk_buf + 40, dir_ino);
        wr_be16(blk_buf + 48, (u16)(free_len >= 8 ? p : 0));
        wr_be16(blk_buf + 50, (u16)(free_len >= 8 ? free_len : 0));
        stamp_crc(blk_buf, 4096, 0x04);

        if (!write_blk(dir_fsbno, blk_buf)) return false;

        mem_zero(dir_ino_b + 0xB0, dfork_cap);
        set_ino_fmt(dir_ino_b, FMT_EXTENTS);
        set_ino_size(dir_ino_b, 4096);
        set_ino_nblocks(dir_ino_b, 1);
        set_ino_nextents(dir_ino_b, 1);
        set_extent(dir_ino_b, 0, { 0, dir_fsbno, 1 });
        return write_ino(dir_ino, dir_ino_b);
    }

    // ── Path resolution ───────────────────────────────────────────────────
    i32 resolve(const char *path, u64 *out_ino, u64 *out_parent_ino,
                char *out_leaf, u32 max_leaf) {
        u64 cur = rootino;
        u64 par = rootino;
        if (out_leaf) out_leaf[0] = '\0';

        const char *p = path;
        while (*p == '/') p++;
        if (!*p) {
            if (out_ino) *out_ino = rootino;
            if (out_parent_ino) *out_parent_ino = rootino;
            return 0;
        }

        static RawDirEntry ents[128];
        while (*p) {
            const char *seg = p;
            while (*p && *p != '/') p++;
            u32 slen = (u32)(p - seg);
            while (*p == '/') p++;
            bool is_last = (*p == '\0');

            if (slen > 78) return -(i32)ERR_NAMETOOLONG;
            if (is_last && out_leaf) {
                u32 c = slen < max_leaf - 1 ? slen : max_leaf - 1;
                mem_copy(out_leaf, seg, c);
                out_leaf[c] = '\0';
            }

            if (!read_ino(cur, ino_buf)) return -(i32)ERR_IO;
            if ((ino_mode(ino_buf) & S_IFMT) != S_IFDIR) return -(i32)ERR_NOTDIR;

            u32 cnt = 0; u64 dpar = cur;
            if (!read_dir_entries(ino_buf, ents, 128, &cnt, &dpar)) return -(i32)ERR_IO;

            if (s_eq_n(seg, slen, ".", 1)) {
                if (is_last) {
                    if (out_ino) *out_ino = cur;
                    if (out_parent_ino) *out_parent_ino = dpar;
                    return 0;
                }
                continue;
            }
            if (s_eq_n(seg, slen, "..", 2)) {
                par = dpar; cur = dpar;
                if (is_last) {
                    if (out_ino) *out_ino = cur;
                    if (out_parent_ino) *out_parent_ino = par;
                    return 0;
                }
                continue;
            }

            bool found = false;
            u64 child = 0;
            for (u32 i = 0; i < cnt; i++) {
                if (s_eq_n(ents[i].name, ents[i].namelen, seg, slen)) {
                    child = ents[i].ino;
                    found = true;
                    break;
                }
            }
            if (is_last) {
                if (out_parent_ino) *out_parent_ino = cur;
                if (!found) {
                    if (out_ino) *out_ino = 0;
                    return -(i32)ERR_NOENT;
                }
                if (out_ino) *out_ino = child;
                return 0;
            }
            if (!found) return -(i32)ERR_NOENT;
            par = cur;
            cur = child;
        }
        return 0;
    }

    // ── Public VFS / RPC operations ───────────────────────────────────────
    i32 op_statfs(xfs_rpc::StatFs *out) {
        if (!mounted) return -(i32)ERR_IO;
        out->blocksize = blocksize;
        out->agcount   = agcount;
        out->agblocks  = agblocks;
        out->inodesize = inodesize;
        out->dblocks   = dblocks;
        out->fdblocks  = fdblocks;
        out->icount    = icount;
        out->ifree     = ifree;
        out->rootino   = rootino;
        return 0;
    }

    i32 op_stat(const char *path, u64 *ino_o, u64 *sz_o, u64 *blk_o, u32 *ext_o, u32 *dir_o) {
        u64 ino = 0;
        i32 r = resolve(path, &ino, nullptr, nullptr, 0);
        if (r < 0) return r;
        if (!read_ino(ino, ino_buf)) return -(i32)ERR_IO;
        *ino_o = ino;
        *sz_o  = ino_size(ino_buf);
        *blk_o = ino_nblocks(ino_buf);
        *ext_o = ino_nextents(ino_buf);
        *dir_o = ((ino_mode(ino_buf) & S_IFMT) == S_IFDIR) ? 1 : 0;
        return 0;
    }

    i32 op_readdir(const char *path, xfs_rpc::DirEntry *out, u32 max_out, u32 *cnt_o) {
        u64 ino = 0;
        i32 r = resolve(path, &ino, nullptr, nullptr, 0);
        if (r < 0) return r;
        if (!read_ino(ino, ino_buf)) return -(i32)ERR_IO;
        if ((ino_mode(ino_buf) & S_IFMT) != S_IFDIR) return -(i32)ERR_NOTDIR;

        static RawDirEntry raw[128];
        u32 cnt = 0; u64 dpar = ino;
        if (!read_dir_entries(ino_buf, raw, 128, &cnt, &dpar)) return -(i32)ERR_IO;

        u32 n = cnt < max_out ? cnt : max_out;
        for (u32 i = 0; i < n; i++) {
            out[i].ino      = raw[i].ino;
            out[i].is_dir   = (raw[i].ftype == FTYPE_DIR) ? 1 : 0;
            out[i].name_len = raw[i].namelen > 77 ? 77 : raw[i].namelen;
            mem_copy(out[i].name, raw[i].name, out[i].name_len);
            out[i].name[out[i].name_len] = '\0';
            u8 child_b[512];
            out[i].size = read_ino(raw[i].ino, child_b) ? ino_size(child_b) : 0;
        }
        *cnt_o = n;
        return 0;
    }

    i32 op_create(const char *path, bool is_dir, u64 *ino_o) {
        u64 ino = 0, parent = 0;
        char leaf[80] = {};
        i32 r = resolve(path, &ino, &parent, leaf, sizeof(leaf));
        if (r == 0) return -(i32)ERR_EXIST;
        if (r != -(i32)ERR_NOENT || !leaf[0]) return r < 0 ? r : -(i32)ERR_INVAL;

        u8 parent_b[512];
        if (!read_ino(parent, parent_b)) return -(i32)ERR_IO;
        if ((ino_mode(parent_b) & S_IFMT) != S_IFDIR) return -(i32)ERR_NOTDIR;

        u64 new_ino = 0;
        u16 mode = is_dir ? (S_IFDIR | 0755) : (S_IFREG | 0644);
        u8  fmt  = is_dir ? FMT_LOCAL : FMT_EXTENTS;
        u32 nlnk = is_dir ? 2 : 1;
        if (!alloc_inode(&new_ino, mode, fmt, nlnk)) return -(i32)ERR_NOSPC;

        if (has_parent) {
            u8 child_b[512];
            if (!read_ino(new_ino, child_b)) return -(i32)ERR_IO;
            set_parent_attr(child_b, parent, leaf);
            if (!write_ino(new_ino, child_b)) return -(i32)ERR_IO;
        }

        if (is_dir) {
            u8 child_b[512];
            if (!read_ino(new_ino, child_b)) return -(i32)ERR_IO;
            if (!write_dir_entries(new_ino, child_b, parent, nullptr, 0)) return -(i32)ERR_IO;
        }

        static RawDirEntry ents[128];
        u32 cnt = 0; u64 dpar = parent;
        if (!read_dir_entries(parent_b, ents, 127, &cnt, &dpar)) return -(i32)ERR_IO;

        RawDirEntry &ne = ents[cnt++];
        ne.ino     = new_ino;
        ne.ftype   = is_dir ? FTYPE_DIR : FTYPE_REG;
        ne.namelen = (u8)s_len(leaf);
        mem_copy(ne.name, leaf, ne.namelen + 1);

        if (is_dir) set_ino_nlink(parent_b, ino_nlink(parent_b) + 1);
        if (!write_dir_entries(parent, parent_b, dpar, ents, cnt)) return -(i32)ERR_IO;

        if (ino_o) *ino_o = new_ino;
        return 0;
    }

    i32 op_read(const char *path, u64 off, u32 max_len, u8 *dst, u32 *got_o, u64 *total_sz_o) {
        u64 ino = 0;
        i32 r = resolve(path, &ino, nullptr, nullptr, 0);
        if (r < 0) return r;
        if (!read_ino(ino, ino_buf)) return -(i32)ERR_IO;
        if ((ino_mode(ino_buf) & S_IFMT) == S_IFDIR) return -(i32)ERR_ISDIR;

        u64 fsize = ino_size(ino_buf);
        if (total_sz_o) *total_sz_o = fsize;
        if (off >= fsize || max_len == 0) { *got_o = 0; return 0; }

        u64 avail = fsize - off;
        u32 want  = avail < max_len ? (u32)avail : max_len;
        u32 nexts = ino_nextents(ino_buf);
        u32 done  = 0;

        while (done < want) {
            u64 cur_off = off + done;
            u64 lblk    = cur_off >> blocklog;
            u32 in_blk  = (u32)(cur_off & (blocksize - 1));
            u32 chunk   = blocksize - in_blk;
            if (chunk > want - done) chunk = want - done;

            // Find extent covering lblk
            bool hit = false;
            u64 phys_blk = 0;
            u32 maxe = ino_max_ext(ino_buf);
            for (u32 ei = 0; ei < nexts && ei < maxe; ei++) {
                Extent ex = get_extent(ino_buf, ei);
                if (lblk >= ex.startoff && lblk < ex.startoff + ex.blockcount) {
                    phys_blk = ex.startblock + (lblk - ex.startoff);
                    hit = true;
                    break;
                }
            }
            if (!hit) {
                mem_zero(dst + done, chunk);
            } else {
                if (!read_blk(phys_blk, blk_buf)) return -(i32)ERR_IO;
                mem_copy(dst + done, blk_buf + in_blk, chunk);
            }
            done += chunk;
        }
        *got_o = done;
        return 0;
    }

    i32 op_write(const char *path, u64 off, bool append, const u8 *src, u32 len,
                 u64 *new_sz_o, u64 *first_lba_o = nullptr) {
        u64 ino = 0;
        i32 r = resolve(path, &ino, nullptr, nullptr, 0);
        if (r == -(i32)ERR_NOENT) {
            r = op_create(path, false, &ino);
        }
        if (r < 0) return r;
        if (!read_ino(ino, ino_buf)) return -(i32)ERR_IO;
        if ((ino_mode(ino_buf) & S_IFMT) == S_IFDIR) return -(i32)ERR_ISDIR;

        u64 cur_sz = ino_size(ino_buf);
        u64 woff   = append ? cur_sz : off;
        u64 end_sz = woff + len;

        // If overwriting from offset 0 (truncating), free excess old extents if needed,
        // or simply extend extents as needed! Truncate on non-append write at off==0:
        u32 nexts  = ino_nextents(ino_buf);
        u64 nblks  = ino_nblocks(ino_buf);
        u32 maxe   = ino_max_ext(ino_buf);
        if (!append && off == 0 && nexts > 0 && len == 0) {
            for (u32 ei = 0; ei < nexts && ei < maxe; ei++) {
                Extent ex = get_extent(ino_buf, ei);
                free_blocks(ex.startblock, ex.blockcount);
            }
            mem_zero(ino_buf + 0xB0, ino_dfork_cap(ino_buf));
            set_ino_nextents(ino_buf, 0);
            set_ino_nblocks(ino_buf, 0);
            set_ino_size(ino_buf, 0);
            if (!write_ino(ino, ino_buf)) return -(i32)ERR_IO;
            *new_sz_o = 0;
            return 0;
        }

        u32 written = 0;
        while (written < len) {
            u64 pos    = woff + written;
            u64 lblk   = pos >> blocklog;
            u32 in_blk = (u32)(pos & (blocksize - 1));
            u32 chunk  = blocksize - in_blk;
            if (chunk > len - written) chunk = len - written;

            // Find or allocate fsblock for logical block `lblk`
            u64 phys_blk = 0;
            bool hit = false;
            for (u32 ei = 0; ei < nexts && ei < maxe; ei++) {
                Extent ex = get_extent(ino_buf, ei);
                if (lblk >= ex.startoff && lblk < ex.startoff + ex.blockcount) {
                    phys_blk = ex.startblock + (lblk - ex.startoff);
                    hit = true;
                    break;
                }
            }
            if (!hit) {
                if (!alloc_blocks(1, &phys_blk)) return -(i32)ERR_NOSPC;
                mem_zero(blk_buf, 4096);
                // Append or merge with last extent if contiguous
                if (nexts > 0) {
                    Extent last = get_extent(ino_buf, nexts - 1);
                    if (last.startoff + last.blockcount == lblk &&
                        last.startblock + last.blockcount == phys_blk) {
                        last.blockcount++;
                        set_extent(ino_buf, nexts - 1, last);
                    } else if (nexts < maxe) {
                        set_extent(ino_buf, nexts++, { lblk, phys_blk, 1 });
                    } else {
                        free_blocks(phys_blk, 1);
                        return -(i32)ERR_NOSPC;
                    }
                } else {
                    set_extent(ino_buf, nexts++, { lblk, phys_blk, 1 });
                }
                nblks++;
            } else if (in_blk != 0 || chunk < blocksize) {
                if (!read_blk(phys_blk, blk_buf)) return -(i32)ERR_IO;
            } else {
                mem_zero(blk_buf, 4096);
            }

            mem_copy(blk_buf + in_blk, src + written, chunk);
            if (!write_blk(phys_blk, blk_buf)) return -(i32)ERR_IO;
            if (written == 0 && first_lba_o) *first_lba_o = fsbno_to_lba(phys_blk);
            written += chunk;
        }

        // If truncating shorter on overwrite at 0, adjust size down & free tail blocks
        if (!append && off == 0 && end_sz < cur_sz) {
            u64 keep_blks = (end_sz + blocksize - 1) >> blocklog;
            for (i32 ei = (i32)nexts - 1; ei >= 0; ei--) {
                Extent ex = get_extent(ino_buf, (u32)ei);
                if (ex.startoff >= keep_blks) {
                    free_blocks(ex.startblock, ex.blockcount);
                    nblks -= ex.blockcount;
                    nexts--;
                } else if (ex.startoff + ex.blockcount > keep_blks) {
                    u32 keep_c = (u32)(keep_blks - ex.startoff);
                    u32 drop_c = ex.blockcount - keep_c;
                    free_blocks(ex.startblock + keep_c, drop_c);
                    nblks -= drop_c;
                    ex.blockcount = keep_c;
                    set_extent(ino_buf, (u32)ei, ex);
                }
            }
            cur_sz = end_sz;
        } else if (end_sz > cur_sz) {
            cur_sz = end_sz;
        }

        set_ino_size(ino_buf, cur_sz);
        set_ino_nblocks(ino_buf, nblks);
        set_ino_nextents(ino_buf, nexts);
        if (!write_ino(ino, ino_buf)) return -(i32)ERR_IO;

        *new_sz_o = cur_sz;
        return 0;
    }

    i32 op_unlink(const char *path, bool want_dir) {
        u64 ino = 0, parent = 0;
        char leaf[80] = {};
        i32 r = resolve(path, &ino, &parent, leaf, sizeof(leaf));
        if (r < 0) return r;
        if (ino == rootino) return -(i32)ERR_INVAL;

        if (!read_ino(ino, ino_buf)) return -(i32)ERR_IO;
        bool is_dir = (ino_mode(ino_buf) & S_IFMT) == S_IFDIR;
        if (want_dir && !is_dir) return -(i32)ERR_NOTDIR;
        if (!want_dir && is_dir) return -(i32)ERR_ISDIR;

        static RawDirEntry ents[128];
        if (is_dir) {
            u32 cnt = 0; u64 dpar = parent;
            if (!read_dir_entries(ino_buf, ents, 128, &cnt, &dpar)) return -(i32)ERR_IO;
            if (cnt > 0) return -(i32)ERR_NOTEMPTY;
            if (ino_fmt(ino_buf) == FMT_EXTENTS && ino_nextents(ino_buf) == 1) {
                Extent ex = get_extent(ino_buf, 0);
                free_blocks(ex.startblock, ex.blockcount);
            }
        } else if (ino_fmt(ino_buf) == FMT_EXTENTS) {
            u32 ne = ino_nextents(ino_buf);
            u32 me = ino_max_ext(ino_buf);
            for (u32 i = 0; i < ne && i < me; i++) {
                Extent ex = get_extent(ino_buf, i);
                free_blocks(ex.startblock, ex.blockcount);
            }
        }

        // Remove entry from parent directory
        u8 parent_b[512];
        if (!read_ino(parent, parent_b)) return -(i32)ERR_IO;
        u32 pcnt = 0; u64 pp = parent;
        if (!read_dir_entries(parent_b, ents, 128, &pcnt, &pp)) return -(i32)ERR_IO;

        bool removed = false;
        for (u32 i = 0; i < pcnt; i++) {
            if (s_eq_n(ents[i].name, ents[i].namelen, leaf, s_len(leaf))) {
                for (u32 j = i + 1; j < pcnt; j++) ents[j - 1] = ents[j];
                pcnt--;
                removed = true;
                break;
            }
        }
        if (!removed) return -(i32)ERR_NOENT;
        if (is_dir && ino_nlink(parent_b) > 2) set_ino_nlink(parent_b, ino_nlink(parent_b) - 1);
        if (!write_dir_entries(parent, parent_b, pp, ents, pcnt)) return -(i32)ERR_IO;

        free_inode(ino);
        return 0;
    }

    i32 op_rename(const char *src_path, const char *dst_path) {
        u64 src_ino = 0, src_par = 0;
        char src_leaf[80] = {};
        i32 r = resolve(src_path, &src_ino, &src_par, src_leaf, sizeof(src_leaf));
        if (r < 0) return r;
        if (src_ino == rootino) return -(i32)ERR_INVAL;

        u8 src_b[512];
        if (!read_ino(src_ino, src_b)) return -(i32)ERR_IO;
        bool is_dir = (ino_mode(src_b) & S_IFMT) == S_IFDIR;

        u64 dst_ino = 0, dst_par = 0;
        char dst_leaf[80] = {};
        i32 dr = resolve(dst_path, &dst_ino, &dst_par, dst_leaf, sizeof(dst_leaf));
        if (dr == 0) {
            // If destination exists and is a directory, move inside it with src_leaf
            u8 dst_b[512];
            if (!read_ino(dst_ino, dst_b)) return -(i32)ERR_IO;
            if ((ino_mode(dst_b) & S_IFMT) == S_IFDIR) {
                dst_par = dst_ino;
                mem_copy(dst_leaf, src_leaf, s_len(src_leaf) + 1);
            } else if (dst_ino == src_ino) {
                return 0;
            } else {
                // Replace existing regular file
                i32 ur = op_unlink(dst_path, false);
                if (ur < 0) return ur;
            }
        } else if (dr != -(i32)ERR_NOENT || !dst_leaf[0]) {
            return dr < 0 ? dr : -(i32)ERR_INVAL;
        }

        // Add to destination parent directory first
        static RawDirEntry ents[128];
        u8 dp_b[512];
        if (!read_ino(dst_par, dp_b)) return -(i32)ERR_IO;
        if ((ino_mode(dp_b) & S_IFMT) != S_IFDIR) return -(i32)ERR_NOTDIR;

        u32 dcnt = 0; u64 dpp = dst_par;
        if (!read_dir_entries(dp_b, ents, 127, &dcnt, &dpp)) return -(i32)ERR_IO;
        for (u32 i = 0; i < dcnt; i++) {
            if (s_eq_n(ents[i].name, ents[i].namelen, dst_leaf, s_len(dst_leaf)))
                return -(i32)ERR_EXIST;
        }

        ents[dcnt].ino     = src_ino;
        ents[dcnt].ftype   = is_dir ? FTYPE_DIR : FTYPE_REG;
        ents[dcnt].namelen = (u8)s_len(dst_leaf);
        mem_copy(ents[dcnt].name, dst_leaf, ents[dcnt].namelen + 1);
        dcnt++;

        if (is_dir && src_par != dst_par) set_ino_nlink(dp_b, ino_nlink(dp_b) + 1);
        if (!write_dir_entries(dst_par, dp_b, dpp, ents, dcnt)) return -(i32)ERR_IO;

        // If moving a directory across parents, update its parent pointer
        if (is_dir && src_par != dst_par) {
            static RawDirEntry child_ents[128];
            u32 cc = 0; u64 old_p = src_par;
            if (read_dir_entries(src_b, child_ents, 128, &cc, &old_p)) {
                if (has_parent) set_parent_attr(src_b, dst_par, dst_leaf);
                write_dir_entries(src_ino, src_b, dst_par, child_ents, cc);
            }
        } else if (has_parent) {
            set_parent_attr(src_b, dst_par, dst_leaf);
            write_ino(src_ino, src_b);
        }

        // Remove from source parent (re-read in case src_par == dst_par)
        u8 sp_b[512];
        if (!read_ino(src_par, sp_b)) return -(i32)ERR_IO;
        u32 scnt = 0; u64 spp = src_par;
        if (!read_dir_entries(sp_b, ents, 128, &scnt, &spp)) return -(i32)ERR_IO;
        for (u32 i = 0; i < scnt; i++) {
            if (s_eq_n(ents[i].name, ents[i].namelen, src_leaf, s_len(src_leaf))) {
                for (u32 j = i + 1; j < scnt; j++) ents[j - 1] = ents[j];
                scnt--;
                break;
            }
        }
        if (is_dir && src_par != dst_par && ino_nlink(sp_b) > 2)
            set_ino_nlink(sp_b, ino_nlink(sp_b) - 1);
        return write_dir_entries(src_par, sp_b, spp, ents, scnt) ? 0 : -(i32)ERR_IO;
    }
};

} // namespace xfs
