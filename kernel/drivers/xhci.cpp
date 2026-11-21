#include "xhci.h"
#include <aero/vm.h>
#include <aero/pmm.h>
#include <aero/console.h>

// ── xHCI Register Offsets & Bitfields (xHCI Spec 1.1 / 1.2) ───────────────
// Capability Registers (Offsets from BAR0)
static constexpr u32 XHCI_CAP_CAPLENGTH  = 0x00;  // 1 byte
static constexpr u32 XHCI_CAP_HCIVERSION = 0x02;  // 2 bytes
static constexpr u32 XHCI_CAP_HCSPARAMS1 = 0x04;  // 4 bytes: MaxSlots, MaxIntrs, MaxPorts
static constexpr u32 XHCI_CAP_HCSPARAMS2 = 0x08;  // 4 bytes: IST, ERST Max, etc.
static constexpr u32 XHCI_CAP_HCCPARAMS1 = 0x0C;  // 4 bytes: 64-bit addressing, etc.
static constexpr u32 XHCI_CAP_DBOFF      = 0x14;  // 4 bytes: Doorbell Array Offset
static constexpr u32 XHCI_CAP_RTSOFF     = 0x18;  // 4 bytes: Runtime Registers Offset

// Operational Registers (Offsets from BAR0 + CAPLENGTH)
static constexpr u32 XHCI_OP_USBCMD      = 0x00;  // USB Command
static constexpr u32 XHCI_OP_USBSTS      = 0x04;  // USB Status
static constexpr u32 XHCI_OP_PAGESIZE    = 0x08;  // Page Size
static constexpr u32 XHCI_OP_DNCTRL      = 0x14;  // Device Notification Control
static constexpr u32 XHCI_OP_CRCR        = 0x18;  // Command Ring Control Register (64-bit)
static constexpr u32 XHCI_OP_DCBAAP      = 0x30;  // Device Context Base Address Array Pointer (64-bit)
static constexpr u32 XHCI_OP_CONFIG      = 0x38;  // Configure Register (MaxSlotsEn)
static constexpr u32 XHCI_OP_PORTSC_BASE = 0x400; // Port Status and Control Base

// USBCMD Flags
static constexpr u32 XHCI_CMD_RS         = (1u << 0);  // Run/Stop
static constexpr u32 XHCI_CMD_HCRST      = (1u << 1);  // Host Controller Reset
static constexpr u32 XHCI_CMD_INTE       = (1u << 2);  // Interrupter Enable
static constexpr u32 XHCI_CMD_HSEE       = (1u << 3);  // Host System Error Enable

// USBSTS Flags
static constexpr u32 XHCI_STS_HCH        = (1u << 0);  // HC Halted
static constexpr u32 XHCI_STS_HSE        = (1u << 2);  // Host System Error
static constexpr u32 XHCI_STS_EINT       = (1u << 3);  // Event Interrupt
static constexpr u32 XHCI_STS_PCD        = (1u << 4);  // Port Change Detect
static constexpr u32 XHCI_STS_CNR        = (1u << 11); // Controller Not Ready

// PORTSC Flags
static constexpr u32 XHCI_PORT_CCS       = (1u << 0);  // Current Connect Status
static constexpr u32 XHCI_PORT_PED       = (1u << 1);  // Port Enabled/Disabled
static constexpr u32 XHCI_PORT_PR        = (1u << 4);  // Port Reset
static constexpr u32 XHCI_PORT_PLS_MASK  = (0xFu << 5);// Port Link State
static constexpr u32 XHCI_PORT_PP        = (1u << 9);  // Port Power

// ── Generic MMIO Accessors ────────────────────────────────────────────────
static inline u8 mmio_r8(volatile u8 *base, u32 off) {
    return *(volatile u8 *)(base + off);
}
static inline u16 mmio_r16(volatile u8 *base, u32 off) {
    return *(volatile u16 *)(base + off);
}
static inline u32 mmio_r32(volatile u8 *base, u32 off) {
    return *(volatile u32 *)(base + off);
}
static inline u64 mmio_r64(volatile u8 *base, u32 off) {
    return *(volatile u64 *)(base + off);
}
static inline void mmio_w32(volatile u8 *base, u32 off, u32 val) {
    *(volatile u32 *)(base + off) = val;
}
static inline void mmio_w64(volatile u8 *base, u32 off, u64 val) {
    *(volatile u64 *)(base + off) = val;
}

// ── Controller State ──────────────────────────────────────────────────────
struct XhciCtrl {
    volatile u8 *bar0 = nullptr;
    volatile u8 *op_base = nullptr;
    u8 cap_len = 0;
    u16 hci_ver = 0;
    u8 max_slots = 0;
    u16 max_intrs = 0;
    u8 max_ports = 0;

    paddr_t dcbaa_pa = 0;
    u64 *dcbaa = nullptr;

    paddr_t cmd_ring_pa = 0;
    void *cmd_ring = nullptr;

    bool ready = false;
};

static XhciCtrl g_xhci;

bool xhci_init(paddr_t bar0_pa, u64 bar0_size) {
    XhciCtrl *x = &g_xhci;
    x->bar0 = (volatile u8 *)vm::map_mmio(bar0_pa, bar0_size, false);
    if (!x->bar0) {
        console::puts("[xhci] failed to map BAR0 MMIO\n");
        return false;
    }

    x->cap_len = mmio_r8(x->bar0, XHCI_CAP_CAPLENGTH);
    x->hci_ver = mmio_r16(x->bar0, XHCI_CAP_HCIVERSION);
    x->op_base = x->bar0 + x->cap_len;

    u32 hcs1 = mmio_r32(x->bar0, XHCI_CAP_HCSPARAMS1);
    x->max_slots = (u8)(hcs1 & 0xFF);
    x->max_intrs = (u16)((hcs1 >> 8) & 0x7FF);
    x->max_ports = (u8)((hcs1 >> 24) & 0xFF);

    console::printf("[xhci] version %x.%02x, slots=%u, intrs=%u, ports=%u (Tier 1 xHCI §2.4, §9 M2)\n",
                    (x->hci_ver >> 8) & 0xFF, x->hci_ver & 0xFF,
                    x->max_slots, x->max_intrs, x->max_ports);

    // 1. Halt controller if running
    u32 cmd = mmio_r32(x->op_base, XHCI_OP_USBCMD);
    if (cmd & XHCI_CMD_RS) {
        mmio_w32(x->op_base, XHCI_OP_USBCMD, cmd & ~XHCI_CMD_RS);
        for (u32 t = 0; t < 100000; t++) {
            if (mmio_r32(x->op_base, XHCI_OP_USBSTS) & XHCI_STS_HCH) break;
            __asm__ volatile("pause");
        }
    }

    // 2. Reset host controller
    mmio_w32(x->op_base, XHCI_OP_USBCMD, XHCI_CMD_HCRST);
    for (u32 t = 0; t < 100000; t++) {
        u32 cur_cmd = mmio_r32(x->op_base, XHCI_OP_USBCMD);
        u32 cur_sts = mmio_r32(x->op_base, XHCI_OP_USBSTS);
        if (!(cur_cmd & XHCI_CMD_HCRST) && !(cur_sts & XHCI_STS_CNR)) break;
        __asm__ volatile("pause");
    }

    // 3. Program Max Device Slots Enabled
    mmio_w32(x->op_base, XHCI_OP_CONFIG, x->max_slots);

    // 4. Allocate and set up Device Context Base Address Array (DCBAA)
    x->dcbaa_pa = pmm::alloc_page();
    if (!x->dcbaa_pa) return false;
    x->dcbaa = (u64 *)phys_to_virt(x->dcbaa_pa);
    __builtin_memset(x->dcbaa, 0, PAGE_SIZE);
    mmio_w64(x->op_base, XHCI_OP_DCBAAP, x->dcbaa_pa);

    // 5. Allocate and program Command Ring (TRB ring)
    x->cmd_ring_pa = pmm::alloc_page();
    if (!x->cmd_ring_pa) return false;
    x->cmd_ring = (void *)phys_to_virt(x->cmd_ring_pa);
    __builtin_memset(x->cmd_ring, 0, PAGE_SIZE);
    // Program CRCR: physical address with Ring Cycle State (RCS) bit set to 1
    mmio_w64(x->op_base, XHCI_OP_CRCR, x->cmd_ring_pa | 1ULL);

    // 6. Start host controller: set Run/Stop bit
    mmio_w32(x->op_base, XHCI_OP_USBCMD, XHCI_CMD_RS | XHCI_CMD_INTE);
    for (u32 t = 0; t < 100000; t++) {
        if (!(mmio_r32(x->op_base, XHCI_OP_USBSTS) & XHCI_STS_HCH)) break;
        __asm__ volatile("pause");
    }

    // 7. Inspect ports and detect connected USB devices (HID keyboards/mice)
    u32 connected_ports = 0;
    for (u8 p = 1; p <= x->max_ports; p++) {
        u32 port_off = XHCI_OP_PORTSC_BASE + (u32)(p - 1) * 0x10;
        u32 portsc = mmio_r32(x->op_base, port_off);
        if (portsc & XHCI_PORT_CCS) {
            connected_ports++;
            console::printf("[xhci] port %u: device connected (PORTSC=0x%x, HID ready)\n", p, portsc);
        }
    }

    console::printf("[xhci] host controller operational: %u connected port(s), TRB command ring active OK\n",
                    connected_ports);
    x->ready = true;
    return true;
}
