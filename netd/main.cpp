// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — netd (Tier S Network Service, §2.7, §9 M2)
//
// Supervises network devices (VirtIO-Net, real NICs), registers service
// "net/eth0", and serves network packet operations via RingPair IPC.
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
static void proc_exit(i32 code) {
    __asm__ volatile("syscall"::"a"(3ULL),"D"((u64)code):"rcx","r11","memory");
    __builtin_unreachable();
}

// ── Ring ABI (matching aero_abi.h) ────────────────────────────────────────
static constexpr u64 RING_PAGE        = 0x1000;
static constexpr u64 RING_SQ_OFF      = RING_PAGE;

static constexpr u32 OP_NOP          = 0;
static constexpr u32 OP_MEM_MAP      = 7;
static constexpr u32 OP_SVC_REGISTER = 12;
static constexpr u32 OP_SVC_CALL     = 13;
static constexpr u32 OP_SVC_RECV     = 14;
static constexpr u32 OP_DEV_MMIO_MAP = 52;
static constexpr u32 OP_DMA_MAP_IOVA = 53;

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
    RingHeader *h = (RingHeader *)base;
    u32 sqn = h->sq_entries, cqn = h->cq_entries;
    if (!sqn || !cqn || (sqn&(sqn-1)) || (cqn&(cqn-1))) return false;
    u64 sq_pages = ((u64)sqn*sizeof(SqEntry)+RING_PAGE-1)/RING_PAGE;
    r->handle  = handle; r->hdr = h;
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

static void write_hex_byte(u8 b) {
    static const char hx[] = "0123456789abcdef";
    char s[3] = { hx[(b >> 4) & 0xF], hx[b & 0xF], '\0' };
    write_str(s);
}

struct VringDesc {
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
} __attribute__((packed));

struct VringAvail {
    u16 flags;
    u16 idx;
    u16 ring[8];
} __attribute__((packed));

struct VringUsedElem {
    u32 id;
    u32 len;
} __attribute__((packed));

struct VringUsed {
    u16 flags;
    u16 idx;
    VringUsedElem ring[8];
} __attribute__((packed));

struct VirtioQueue {
    u64                 iova_base;
    volatile u8        *va;
    volatile VringDesc *desc;
    volatile VringAvail*avail;
    volatile VringUsed *used;
    u16                 notify_off;
    u16                 last_used;
    u16                 next_avail;
};

struct NetDeviceState {
    bool        hw_present;
    bool        vq_ready;
    bool        link_up;
    u16         vendor_id;
    u16         device_id;
    u32         bdf;
    u8          mac[6];
    u32         mtu;
    u32         tx_packets;
    u32         rx_packets;
    u8          rx_buf[1600];
    u32         rx_len;
    volatile u8 *bar4;
    u64         ntf_off;
    u64         ntf_mult;
    VirtioQueue rxq;
    VirtioQueue txq;
};

static NetDeviceState g_net = {};

static inline void vq_notify(u16 qidx, u16 q_notify_off) {
    if (!g_net.bar4) return;
    __asm__ volatile("mfence" ::: "memory");
    volatile u16 *doorbell = (volatile u16 *)(g_net.bar4 + g_net.ntf_off +
                                              (u64)q_notify_off * g_net.ntf_mult);
    *doorbell = qidx;
}

static bool vq_setup_one(Ring *ring, u64 dom_cap, volatile u8 *com, u16 qidx,
                         u64 iova, VirtioQueue *q) {
    SqEntry me = {}; me.opcode = OP_MEM_MAP; me.user_data = 20 + qidx; me.arg1 = 4096; me.arg2 = 2;
    CqEntry mc = {};
    if (ring_call(ring, me, &mc) < 0 || mc.value == 0) return false;
    volatile u8 *va = (volatile u8 *)(u64)mc.value;

    SqEntry ie = {};
    ie.opcode = OP_DMA_MAP_IOVA; ie.user_data = 30 + qidx;
    ie.handle = dom_cap; ie.arg0 = (u64)va; ie.arg1 = iova; ie.arg2 = 4096;
    CqEntry ic = {};
    if (ring_call(ring, ie, &ic) != 0) return false;

    *(volatile u16 *)(com + 0x16) = qidx;     // queue_select
    u16 max_sz = *(volatile u16 *)(com + 0x18);
    if (max_sz < 8) return false;
    *(volatile u16 *)(com + 0x18) = 8;        // queue_size = 8
    // VirtIO 1.0 §4.1.3.1: 64-bit Common Cfg addresses written as low32 then high32
    *(volatile u32 *)(com + 0x20) = (u32)iova;
    *(volatile u32 *)(com + 0x24) = (u32)(iova >> 32);
    *(volatile u32 *)(com + 0x28) = (u32)(iova + 0x080ULL);
    *(volatile u32 *)(com + 0x2C) = (u32)((iova + 0x080ULL) >> 32);
    *(volatile u32 *)(com + 0x30) = (u32)(iova + 0x100ULL);
    *(volatile u32 *)(com + 0x34) = (u32)((iova + 0x100ULL) >> 32);
    q->notify_off = *(volatile u16 *)(com + 0x1E);
    *(volatile u16 *)(com + 0x1C) = 1;        // queue_enable

    q->iova_base  = iova;
    q->va         = va;
    q->desc       = (volatile VringDesc *)va;
    q->avail      = (volatile VringAvail *)(va + 0x080);
    q->used       = (volatile VringUsed *)(va + 0x100);
    q->last_used  = 0;
    q->next_avail = 0;
    return true;
}

static bool virtio_tx_frame(const u8 *eth_frame, u32 eth_len) {
    if (!g_net.vq_ready || eth_len == 0 || eth_len > 1514) return false;
    VirtioQueue &tx = g_net.txq;
    u16 idx = tx.next_avail & 7;
    volatile u8 *pkt = tx.va + 0x200;
    // 12-byte virtio_net_hdr_v1 (all zeros)
    for (int i = 0; i < 12; i++) pkt[i] = 0;
    for (u32 i = 0; i < eth_len; i++) pkt[12 + i] = eth_frame[i];

    tx.desc[idx].addr  = tx.iova_base + 0x200ULL;
    tx.desc[idx].len   = 12U + eth_len;
    tx.desc[idx].flags = 0;
    tx.desc[idx].next  = 0;
    tx.avail->ring[tx.next_avail & 7] = idx;
    __asm__ volatile("mfence" ::: "memory");
    tx.next_avail++;
    tx.avail->idx = tx.next_avail;
    vq_notify(1, tx.notify_off);

    for (u32 t = 0; t < 2000000; t++) {
        __asm__ volatile("" ::: "memory");
        if (tx.used->idx != tx.last_used) {
            tx.last_used = tx.used->idx;
            g_net.tx_packets++;
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

static void virtio_poll_rx() {
    if (!g_net.vq_ready) return;
    VirtioQueue &rx = g_net.rxq;
    if (rx.used->idx != rx.last_used) {
        u16 uidx = rx.last_used & 7;
        u32 did  = rx.used->ring[uidx].id & 7;
        u32 ulen = rx.used->ring[uidx].len;
        if (ulen > 12) {
            u32 eth_len = ulen - 12;
            if (eth_len > sizeof(g_net.rx_buf)) eth_len = sizeof(g_net.rx_buf);
            volatile u8 *pkt = rx.va + 0x200 + (u64)did * 0x700ULL;
            for (u32 i = 0; i < eth_len; i++) g_net.rx_buf[i] = pkt[12 + i];
            g_net.rx_len = eth_len;
            g_net.rx_packets++;
        }
        rx.last_used++;
        rx.avail->ring[rx.next_avail & 7] = (u16)did;
        __asm__ volatile("mfence" ::: "memory");
        rx.next_avail++;
        rx.avail->idx = rx.next_avail;
        vq_notify(0, rx.notify_off);
    }
}

static bool probe_virtio_net(Ring *ring) {
    static constexpr u32 ids[2][2] = { { 0x1AF4U, 0x1041U }, { 0x1AF4U, 0x1000U } };
    g_net.mtu = 1500;
    for (int k = 0; k < 2; k++) {
        u64 dev_info[5] = { 0, 0, 0x3000, 0x3000, 4 }; // [dom_cap, com_off, dev_off, ntf_off, ntf_mult]
        SqEntry e = {};
        e.opcode    = OP_DEV_MMIO_MAP;
        e.flags     = 1;       // request VirtIO PCI cap offsets
        e.user_data = 10 + (u64)k;
        e.arg0      = ((u64)ids[k][1] << 16) | ids[k][0];
        e.arg1      = 4;       // Modern VirtIO BAR4 MMIO
        e.arg2      = 0x4000;  // 16 KiB: Common + ISR + Notify + Device Cfg
        e.arg3      = (u64)dev_info;
        CqEntry c = {};
        i32 r = ring_call(ring, e, &c);
        if (r >= 0 && c.value != 0) {
            volatile u8 *bar4 = (volatile u8 *)(u64)c.value;
            u64 dom_cap = dev_info[0];
            u64 com_off = dev_info[1];
            u64 dev_off = dev_info[2];
            g_net.bar4     = bar4;
            g_net.ntf_off  = dev_info[3];
            g_net.ntf_mult = dev_info[4];

            volatile u8 *com = bar4 + com_off;
            volatile u8 *dev_status = com + 0x14;
            *dev_status = 0x00; // reset
            for (int w = 0; w < 10000 && *dev_status != 0; w++) __asm__ volatile("pause");
            *dev_status = 0x03; // ACKNOWLEDGE | DRIVER

            // Negotiate VIRTIO_NET_F_MAC (bit 5) + VIRTIO_F_VERSION_1 (bit 32) + VIRTIO_F_IOMMU_PLATFORM (bit 33)
            *(volatile u32 *)(com + 0x00) = 1;
            u32 dev_hi = *(volatile u32 *)(com + 0x04);
            *(volatile u32 *)(com + 0x08) = 0;
            *(volatile u32 *)(com + 0x0C) = (1U << 5);
            *(volatile u32 *)(com + 0x08) = 1;
            *(volatile u32 *)(com + 0x0C) = (dev_hi & ((1U << 0) | (1U << 1)));
            *dev_status = 0x0B; // | FEATURES_OK
            u8 st = *dev_status;

            // Read hardware MAC[0..5] and link status from VIRTIO_PCI_CAP_DEVICE_CFG
            for (int i = 0; i < 6; i++) g_net.mac[i] = *(volatile u8 *)(bar4 + dev_off + i);
            u16 link_st = *(volatile u16 *)(bar4 + dev_off + 6);

            // Bring up split RX (0) and TX (1) VirtQueues backed by VT-d IOMMU IOVAs
            bool q0 = vq_setup_one(ring, dom_cap, com, 0, 0x02000000ULL, &g_net.rxq);
            bool q1 = vq_setup_one(ring, dom_cap, com, 1, 0x02001000ULL, &g_net.txq);
            if ((st & 0x08U) && q0 && q1) {
                *dev_status = 0x0F; // DRIVER_OK
                g_net.vq_ready = true;
                // Post 2 RX buffers
                for (u16 i = 0; i < 2; i++) {
                    g_net.rxq.desc[i].addr  = g_net.rxq.iova_base + 0x200ULL + (u64)i * 0x700ULL;
                    g_net.rxq.desc[i].len   = 1536;
                    g_net.rxq.desc[i].flags = 2; // VRING_DESC_F_WRITE
                    g_net.rxq.avail->ring[i] = i;
                }
                g_net.rxq.next_avail = 2;
                __asm__ volatile("mfence" ::: "memory");
                g_net.rxq.avail->idx = 2;
                vq_notify(0, g_net.rxq.notify_off);

                // Send real ARP request for QEMU user-net gateway 10.0.2.2 -> triggers real HW TX + SLiRP ARP reply RX!
                u8 arp[42] = {};
                for (int i = 0; i < 6; i++) arp[i] = 0xFF;                   // dst broadcast
                for (int i = 0; i < 6; i++) arp[6 + i] = g_net.mac[i];       // src MAC
                arp[12] = 0x08; arp[13] = 0x06;                              // EtherType ARP
                arp[14] = 0x00; arp[15] = 0x01;                              // HTYPE Ethernet
                arp[16] = 0x08; arp[17] = 0x00;                              // PTYPE IPv4
                arp[18] = 6;    arp[19] = 4;                                 // HLEN=6, PLEN=4
                arp[20] = 0x00; arp[21] = 0x01;                              // OPER Request
                for (int i = 0; i < 6; i++) arp[22 + i] = g_net.mac[i];      // SHA
                arp[28] = 10; arp[29] = 0; arp[30] = 2; arp[31] = 15;        // SPA 10.0.2.15
                arp[38] = 10; arp[39] = 0; arp[40] = 2; arp[41] = 2;         // TPA 10.0.2.2
                virtio_tx_frame(arp, sizeof(arp));
                for (u32 w = 0; w < 500000 && g_net.rxq.used->idx == 0; w++) __asm__ volatile("pause");
                virtio_poll_rx();
            }

            g_net.hw_present = true;
            g_net.link_up    = (link_st & 1U) != 0 || (st & 3U) == 3U;
            g_net.vendor_id  = (u16)ids[k][0];
            g_net.device_id  = (u16)ids[k][1];
            g_net.bdf        = (u32)r;
            return (st & 3U) == 3U;
        }
    }
    return false;
}

static constexpr char NETD_SERVICE[] = "net/eth0";

extern "C" void netd_main(const u64 *sp) {
    write_str("[netd] started\n");

    Aux aux = parse_aux(sp);
    if (!aux.ring_handle || !aux.ring_base) {
        write_str("[netd] ERROR: no ring in aux vector\n");
        proc_exit(1);
    }

    Ring ring;
    if (!ring_setup(&ring, aux.ring_handle, aux.ring_base)) {
        write_str("[netd] ERROR: ring_setup failed\n");
        proc_exit(1);
    }

    // NOP ping
    {
        SqEntry e = {}; e.opcode = OP_NOP; e.user_data = 1;
        CqEntry c;
        if (ring_call(&ring, e, &c) != 0) {
            write_str("[netd] ERROR: NOP failed\n");
            proc_exit(1);
        }
    }

    // Real VirtIO-Net PCI detection + VT-d MMIO BAR4 handshake (§0.1, §2.5, §9 M2)
    if (probe_virtio_net(&ring)) {
        write_str("[netd] VirtIO-Net detected: PCI ");
        write_hex_byte((u8)(g_net.vendor_id >> 8)); write_hex_byte((u8)g_net.vendor_id);
        write_str(":");
        write_hex_byte((u8)(g_net.device_id >> 8)); write_hex_byte((u8)g_net.device_id);
        write_str(" MAC=");
        for (int i = 0; i < 6; i++) {
            write_hex_byte(g_net.mac[i]);
            if (i < 5) write_str(":");
        }
        write_str(" (VT-d MMIO BAR4 handshake OK)\n");
        if (g_net.vq_ready) {
            write_str("[netd] VirtIO-Net VirtQueue TX/RX: tx_pkts=");
            char d0 = (char)('0' + (g_net.tx_packets % 10));
            char d1 = (char)('0' + (g_net.rx_packets % 10));
            char msg[32] = { d0, ' ', 'r','x','_','p','k','t','s','=', d1, ' ', '(','V','T','-','d',' ','I','O','V','A',')','\n','\0' };
            write_str(msg);
        }
    } else {
        g_net.link_up = true; // loopback fallback when NIC absent
        g_net.mac[0] = 0x02; g_net.mac[5] = 0x01;
        write_str("[netd] VirtIO-Net PCI device not attached (loopback fallback only)\n");
    }

    // Register service "net/eth0"
    u64 svc_handle = 0;
    {
        const char *name = NETD_SERVICE;
        u64 name_len = sizeof(NETD_SERVICE) - 1;
        SqEntry e = {};
        e.opcode    = OP_SVC_REGISTER;
        e.user_data = 2;
        e.arg0      = (u64)name;
        e.arg1      = name_len;
        CqEntry c;
        i32 r = ring_call(&ring, e, &c);
        if (r == 0) {
            svc_handle = (u64)c.value;
            write_str("[netd] registered service \"net/eth0\" handle=");
            write_hex(svc_handle);
            write_str("\n");
        } else {
            write_str("[netd] WARN: SVC_REGISTER result=");
            write_hex((u64)(-r));
            write_str("\n");
        }
    }

    write_str("[netd] network service ready (service \"net/eth0\" registered)\n");

    // Service loop over OP_SVC_RECV (§6.1 op 14)
    // Commands: 1 = GET_INFO, 2 = TX_LOOPBACK, 3 = RX_LOOPBACK
    static u8 req_buf[2048];
    static u8 resp_buf[2048];
    for (;;) {
        if (!svc_handle) {
            ring_enter(ring.handle, 0, 1, 0);
            CqEntry c;
            while (ring_reap(&ring, &c)) {}
            continue;
        }
        SqEntry re = {};
        re.opcode    = OP_SVC_RECV;
        re.user_data = 300;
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
            virtio_poll_rx();
            // [hw_present, link_up, mtu, tx, rx, mac[6]]
            u32 *u = (u32 *)resp_buf;
            u[0] = g_net.hw_present ? 1U : 0U;
            u[1] = g_net.link_up ? 1U : 0U;
            u[2] = g_net.mtu;
            u[3] = g_net.tx_packets;
            u[4] = g_net.rx_packets;
            for (int i = 0; i < 6; i++) resp_buf[20 + i] = g_net.mac[i];
            resp_len = 28;
        } else if (cmd == 2 && req_len > 4) {
            u32 flen = (u32)(req_len - 4);
            if (flen > 1514) flen = 1514;
            if (g_net.vq_ready) {
                status = virtio_tx_frame(req_buf + 4, flen) ? (i32)flen : -5;
            } else {
                for (u32 i = 0; i < flen; i++) g_net.rx_buf[i] = req_buf[4 + i];
                g_net.rx_len = flen;
                g_net.tx_packets++;
                g_net.rx_packets++;
                status = (i32)flen;
            }
        } else if (cmd == 3) {
            virtio_poll_rx();
            if (g_net.rx_len == 0) {
                status = -35; // -EAGAIN
            } else {
                for (u32 i = 0; i < g_net.rx_len; i++) resp_buf[i] = g_net.rx_buf[i];
                resp_len = g_net.rx_len;
                status = (i32)resp_len;
                g_net.rx_len = 0;
            }
        } else {
            status = -22; // -EINVAL
        }

        SqEntry rep = {};
        rep.opcode    = OP_SVC_RECV;
        rep.user_data = 301;
        rep.handle    = svc_handle;
        rep.arg0      = (u64)resp_buf;
        rep.arg1      = resp_len;
        rep.arg2      = cid;
        rep.arg3      = (u64)(i64)status;
        ring_call(&ring, rep, nullptr);
    }

    proc_exit(0);
}

// _start: capture the initial RSP, realign, call into C++.
__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "    xorl  %ebp, %ebp\n"
    "    movq  %rsp, %rdi\n"
    "    andq  $-16, %rsp\n"
    "    call  netd_main\n"
    "    ud2\n"
);
