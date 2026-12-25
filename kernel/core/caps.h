#pragma once
#include <aero/types.h>

struct Process;
struct Thread;

enum class CapType : u8 {
    ANY              = 0,   // wildcard (for lookup)
    RING_PAIR        = 1,   // RingPair (§6.2 type 1)
    REGION           = 2,   // Region (§6.2 type 2)
    FILE             = 3,   // File (§6.2 type 3)
    DIR              = 4,   // Dir (§6.2 type 4)
    BLOCK_DEV        = 5,   // BlockDevice (§6.2 type 5)
    SERVICE          = 6,   // Service (§6.2 type 6)
    SERVICE_LISTENER = 7,   // ServiceListener (§6.2 type 7)
    PROCESS          = 8,   // Process (§6.2 type 8)
    THREAD           = 9,   // Thread (§6.2 type 9)
    TIMER            = 10,  // Timer (§6.2 type 10)
    MMIO_REGION      = 11,  // MmioRegion (§6.2 type 11)
    DMA_BUFFER       = 12,  // DmaBuffer (§6.2 type 12)
    INTERRUPT        = 13,  // Interrupt (§6.2 type 13)
    PORT_IO          = 14,  // PortIo (§6.2 type 14)
    DEVICE_FUNCTION  = 15,  // DeviceFunction (§6.2 type 15)
    DRIVER_SUPERVISOR= 16,  // DriverSupervisor (§6.2 type 16)
    SERVICE_REGISTRY = 17,  // ServiceRegistry (§6.2 type 17)
    USB_DEVICE       = 18,  // UsbDevice (§6.2 type 18)
    CLOCK_AUTHORITY  = 19,  // ClockAuthority (§6.2 type 19)
    LOG_READER       = 20,  // LogReader (§6.2 type 20)
    POWER_AUTHORITY  = 21,  // PowerAuthority (§6.2 type 21)
    PIPE             = 22,  // Pipe (§6.2 type 22)
    CONSOLE_DEVICE   = 23,  // ConsoleDevice (§6.2 type 23)
    MEM_OBJECT       = 24,  // MemObject (§6.2 type 24)
    IOMMU_DOM        = 25,
    DISPLAY_DEVICE   = 26,  // M4: Display scanout framebuffer
    INPUT_DEVICE     = 27,  // M4: Unified HID input queue
    WINDOW_SURFACE   = 28,  // M4: Compositor surface metadata
    PTY_PAIR         = 29,  // M4: Pseudo-terminal master/slave

    // Backward-compatible aliases
    MEM_REGION       = REGION,
    PROC_TOKEN       = PROCESS,
    IRQ_TOKEN        = INTERRUPT,
    SVC_TOKEN        = SERVICE,
    DRIVER_SUP       = DRIVER_SUPERVISOR,
};

// Rights bits (SPEC §6.2)
static constexpr u32 CAP_READ     = 1 << 0;
static constexpr u32 CAP_WRITE    = 1 << 1;
static constexpr u32 CAP_MAP      = 1 << 2;
static constexpr u32 CAP_EXEC     = 1 << 3;
static constexpr u32 CAP_DUP      = 1 << 4;
static constexpr u32 CAP_TRANSFER = 1 << 5;
static constexpr u32 CAP_CONTROL  = 1 << 6;
static constexpr u32 CAP_WAIT     = 1 << 7;
static constexpr u32 CAP_POLL     = 1 << 8;
static constexpr u32 CAP_SPAWN    = 1 << 9;
static constexpr u32 CAP_SEND     = CAP_TRANSFER; // alias

namespace caps {
    struct HandleTable;
    struct TableEntry {
        void   *object;     // kernel object pointer (null = free)
        u8      type;       // CapType
        u8      _pad[3];
        u32     rights;     // rights bitmask
        u32     generation; // incremented on close/revoke
        u32     _pad2;
    };

    HandleTable *create_table();
    void         destroy_table(HandleTable *t);

    Result<u64>          insert(HandleTable *t, CapType type, void *obj, u32 rights);
    Result<TableEntry *> lookup(HandleTable *t, u64 handle, CapType expected_type, u32 required_rights);
    i32                  close_handle(HandleTable *t, u64 handle);
    Result<u64>          dup_handle(HandleTable *t, u64 handle, u32 new_rights);
    void                 revoke(HandleTable *t, u32 idx);
}
