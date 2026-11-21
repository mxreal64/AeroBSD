// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — minimal UEFI type definitions
// Enough for aeroboot.efi; no dependency on EDK2 or gnu-efi.
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <stdint.h>
#include <stddef.h>

// ── Basic UEFI types ──────────────────────────────────────────────────────
typedef uint64_t  UINTN;
typedef int64_t   INTN;
typedef uint64_t  EFI_PHYSICAL_ADDRESS;
typedef uint64_t  EFI_VIRTUAL_ADDRESS;
typedef void     *EFI_HANDLE;
typedef void     *EFI_EVENT;
typedef uint64_t  EFI_STATUS;
typedef uint16_t  CHAR16;
typedef uint16_t  char16_t;
typedef unsigned char BOOLEAN;

#define TRUE  1
#define FALSE 0
#define NULL  ((void*)0)

#define EFI_SUCCESS              0ULL
#define EFI_LOAD_ERROR           (0x8000000000000001ULL)
#define EFI_INVALID_PARAMETER    (0x8000000000000002ULL)
#define EFI_UNSUPPORTED          (0x8000000000000003ULL)
#define EFI_BAD_BUFFER_SIZE      (0x8000000000000004ULL)
#define EFI_BUFFER_TOO_SMALL     (0x8000000000000005ULL)
#define EFI_NOT_FOUND            (0x800000000000000EULL)
#define EFI_OUT_OF_RESOURCES     (0x8000000000000009ULL)
#define EFI_ERROR(s)             ((s) & 0x8000000000000000ULL)

#ifdef _WIN32
#define EFIAPI __cdecl
#else
#define EFIAPI
#endif

// ── GUID ─────────────────────────────────────────────────────────────────
typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
} EFI_GUID;

// ── Memory types ──────────────────────────────────────────────────────────
typedef enum {
    EfiReservedMemoryType,
    EfiLoaderCode,
    EfiLoaderData,
    EfiBootServicesCode,
    EfiBootServicesData,
    EfiRuntimeServicesCode,
    EfiRuntimeServicesData,
    EfiConventionalMemory,
    EfiUnusableMemory,
    EfiACPIReclaimMemory,
    EfiACPIMemoryNVS,
    EfiMemoryMappedIO,
    EfiMemoryMappedIOPortSpace,
    EfiPalCode,
    EfiPersistentMemory,
    EfiUnacceptedMemoryType,
    EfiMaxMemoryType
} EFI_MEMORY_TYPE;

// EFI memory attribute flags
#define EFI_MEMORY_UC   0x0000000000000001ULL
#define EFI_MEMORY_WC   0x0000000000000002ULL
#define EFI_MEMORY_WT   0x0000000000000004ULL
#define EFI_MEMORY_WB   0x0000000000000008ULL
#define EFI_MEMORY_UCE  0x0000000000000010ULL
#define EFI_MEMORY_WP   0x0000000000001000ULL
#define EFI_MEMORY_RP   0x0000000000002000ULL
#define EFI_MEMORY_XP   0x0000000000004000ULL
#define EFI_MEMORY_NV   0x0000000000008000ULL
#define EFI_MEMORY_MORE_RELIABLE 0x0000000000010000ULL
#define EFI_MEMORY_RO   0x0000000000020000ULL
#define EFI_MEMORY_RUNTIME 0x8000000000000000ULL

typedef struct {
    uint32_t           Type;
    EFI_PHYSICAL_ADDRESS PhysicalStart;
    EFI_VIRTUAL_ADDRESS  VirtualStart;
    uint64_t           NumberOfPages;
    uint64_t           Attribute;
} EFI_MEMORY_DESCRIPTOR;

// ── Allocate types ────────────────────────────────────────────────────────
typedef enum {
    AllocateAnyPages,
    AllocateMaxAddress,
    AllocateAddress,
    MaxAllocateType
} EFI_ALLOCATE_TYPE;

// ── Table header ──────────────────────────────────────────────────────────
typedef struct {
    uint64_t Signature;
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
} EFI_TABLE_HEADER;

// ── Forward declarations ──────────────────────────────────────────────────
typedef struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;
typedef struct _EFI_BOOT_SERVICES EFI_BOOT_SERVICES;
typedef struct _EFI_SYSTEM_TABLE EFI_SYSTEM_TABLE;
typedef struct _EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;

// ── Simple Text Output ────────────────────────────────────────────────────
typedef EFI_STATUS (EFIAPI *EFI_TEXT_STRING)(
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This,
    CHAR16 *String);

struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
    void           *Reset;
    EFI_TEXT_STRING OutputString;
    void           *pad[6];
};

// ── File Protocol ─────────────────────────────────────────────────────────
#define EFI_FILE_MODE_READ   0x0000000000000001ULL
#define EFI_FILE_MODE_WRITE  0x0000000000000002ULL
#define EFI_FILE_MODE_CREATE 0x8000000000000000ULL

typedef EFI_STATUS (EFIAPI *EFI_FILE_OPEN)(
    EFI_FILE_PROTOCOL *This, EFI_FILE_PROTOCOL **NewHandle,
    CHAR16 *FileName, uint64_t OpenMode, uint64_t Attributes);
typedef EFI_STATUS (EFIAPI *EFI_FILE_CLOSE)(EFI_FILE_PROTOCOL *This);
typedef EFI_STATUS (EFIAPI *EFI_FILE_READ)(
    EFI_FILE_PROTOCOL *This, UINTN *BufferSize, void *Buffer);
typedef EFI_STATUS (EFIAPI *EFI_FILE_GET_INFO)(
    EFI_FILE_PROTOCOL *This, EFI_GUID *InformationType,
    UINTN *BufferSize, void *Buffer);

struct _EFI_FILE_PROTOCOL {
    uint64_t       Revision;
    EFI_FILE_OPEN  Open;
    EFI_FILE_CLOSE Close;
    void          *Delete;
    EFI_FILE_READ  Read;
    void          *Write;
    void          *GetPosition;
    void          *SetPosition;
    EFI_FILE_GET_INFO GetInfo;
    void          *SetInfo;
    void          *Flush;
};

// EFI_FILE_INFO GUID
#define EFI_FILE_INFO_ID \
    { 0x09576e92, 0x6d3f, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b} }

typedef struct {
    uint64_t  Size;
    uint64_t  FileSize;
    uint64_t  PhysicalSize;
    // EFI_TIME CreateTime, LastAccessTime, ModificationTime (24 bytes each)
    uint8_t   Times[72];
    uint64_t  Attribute;
    CHAR16    FileName[1];
} EFI_FILE_INFO;

// ── Simple File System Protocol ───────────────────────────────────────────
struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_SIMPLE_FILE_SYSTEM_OPEN_VOLUME)(
    struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This,
    EFI_FILE_PROTOCOL **Root);

typedef struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
    uint64_t                          Revision;
    EFI_SIMPLE_FILE_SYSTEM_OPEN_VOLUME OpenVolume;
} EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

#define EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID \
    { 0x0964e5b22, 0x6459, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b} }

// ── Loaded Image Protocol ─────────────────────────────────────────────────
typedef struct {
    uint32_t           Revision;
    EFI_HANDLE         ParentHandle;
    EFI_SYSTEM_TABLE  *SystemTable;
    EFI_HANDLE         DeviceHandle;
    void              *FilePath;
    void              *Reserved;
    uint32_t           LoadOptionsSize;
    void              *LoadOptions;
    void              *ImageBase;
    uint64_t           ImageSize;
    EFI_MEMORY_TYPE    ImageCodeType;
    EFI_MEMORY_TYPE    ImageDataType;
    void              *Unload;
} EFI_LOADED_IMAGE_PROTOCOL;

#define EFI_LOADED_IMAGE_PROTOCOL_GUID \
    { 0x5b1b31a1, 0x9562, 0x11d2, {0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b} }

// ── GOP ───────────────────────────────────────────────────────────────────
typedef enum {
    PixelRedGreenBlueReserved8BitPerColor,
    PixelBlueGreenRedReserved8BitPerColor,
    PixelBitMask,
    PixelBltOnly,
    PixelFormatMax
} EFI_GRAPHICS_PIXEL_FORMAT;

typedef struct {
    uint32_t               Version;
    uint32_t               HorizontalResolution;
    uint32_t               VerticalResolution;
    EFI_GRAPHICS_PIXEL_FORMAT PixelFormat;
    uint32_t               PixelInformation[4];
    uint32_t               PixelsPerScanLine;
} EFI_GRAPHICS_OUTPUT_MODE_INFORMATION;

typedef struct {
    uint32_t                          MaxMode;
    uint32_t                          Mode;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
    UINTN                             SizeOfInfo;
    EFI_PHYSICAL_ADDRESS              FrameBufferBase;
    UINTN                             FrameBufferSize;
} EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE;

typedef struct _EFI_GRAPHICS_OUTPUT_PROTOCOL {
    void                              *QueryMode;
    void                              *SetMode;
    void                              *Blt;
    EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE *Mode;
} EFI_GRAPHICS_OUTPUT_PROTOCOL;

#define EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID \
    { 0x9042a9de, 0x23dc, 0x4a38, {0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a} }

// ── RNG Protocol ─────────────────────────────────────────────────────────
typedef struct _EFI_RNG_PROTOCOL {
    void *GetInfo;
    EFI_STATUS (EFIAPI *GetRNG)(struct _EFI_RNG_PROTOCOL *This,
        EFI_GUID *RNGAlgorithm, UINTN RNGValueLength, uint8_t *RNGValue);
} EFI_RNG_PROTOCOL;

#define EFI_RNG_PROTOCOL_GUID \
    { 0x3152bca5, 0xeade, 0x433d, {0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44} }

// ── TCG2 Protocol (TPM) ───────────────────────────────────────────────────
typedef struct _EFI_TCG2_PROTOCOL {
    void *GetCapability;
    void *GetEventLog;
    void *HashLogExtendEvent;
    void *SubmitCommand;
    void *GetActivePcrBanks;
    void *SetActivePcrBanks;
    void *GetResultOfSetActivePcrBanks;
} EFI_TCG2_PROTOCOL;

#define EFI_TCG2_PROTOCOL_GUID \
    { 0x607f766c, 0x7455, 0x42be, {0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f} }

// ── ACPI Table GUIDs ──────────────────────────────────────────────────────
#define EFI_ACPI_20_TABLE_GUID \
    { 0x8868e871, 0xe4f1, 0x11d3, {0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81} }
#define ACPI_TABLE_GUID \
    { 0xeb9d2d30, 0x2d88, 0x11d3, {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d} }

// ── Configuration Table ───────────────────────────────────────────────────
typedef struct {
    EFI_GUID  VendorGuid;
    void     *VendorTable;
} EFI_CONFIGURATION_TABLE;

// ── EFI_GLOBAL_VARIABLE GUID ──────────────────────────────────────────────
#define EFI_GLOBAL_VARIABLE \
    { 0x8be4df61, 0x93ca, 0x11d2, {0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c} }

// ── Boot Services ─────────────────────────────────────────────────────────
struct _EFI_BOOT_SERVICES {
    EFI_TABLE_HEADER Hdr;

    // Task priority
    void *RaiseTpl;
    void *RestoreTpl;

    // Memory services
    EFI_STATUS (EFIAPI *AllocatePages)(EFI_ALLOCATE_TYPE, EFI_MEMORY_TYPE,
                                        UINTN, EFI_PHYSICAL_ADDRESS *);
    EFI_STATUS (EFIAPI *FreePages)(EFI_PHYSICAL_ADDRESS, UINTN);
    EFI_STATUS (EFIAPI *GetMemoryMap)(UINTN *MapSize, EFI_MEMORY_DESCRIPTOR *Map,
                                       UINTN *MapKey, UINTN *DescSize, uint32_t *DescVer);
    EFI_STATUS (EFIAPI *AllocatePool)(EFI_MEMORY_TYPE, UINTN, void **);
    EFI_STATUS (EFIAPI *FreePool)(void *);

    // Event / timer
    void *CreateEvent, *SetTimer, *WaitForEvent, *SignalEvent, *CloseEvent, *CheckEvent;

    // Protocol handler services
    void *InstallProtocolInterface, *ReinstallProtocolInterface;
    void *UninstallProtocolInterface;
    EFI_STATUS (EFIAPI *HandleProtocol)(EFI_HANDLE, EFI_GUID *, void **);
    void *Reserved;
    void *RegisterProtocolNotify;
    void *LocateHandle;
    void *LocateDevicePath;
    void *InstallConfigurationTable;

    // Image services
    void *LoadImage, *StartImage, *Exit, *UnloadImage;
    EFI_STATUS (EFIAPI *ExitBootServices)(EFI_HANDLE, UINTN);

    // Misc
    void *GetNextMonotonicCount;
    void *Stall;
    void *SetWatchdogTimer;

    // Driver support
    void *ConnectController, *DisconnectController;

    // Open/close protocol
    void *OpenProtocol, *CloseProtocol, *OpenProtocolInformation;

    // Library services
    void *ProtocolsPerHandle, *LocateHandleBuffer;
    EFI_STATUS (EFIAPI *LocateProtocol)(EFI_GUID *, void *, void **);
    void *InstallMultipleProtocolInterfaces, *UninstallMultipleProtocolInterfaces;

    // 32-bit CRC
    void *CalculateCrc32;

    // Misc
    void *CopyMem, *SetMem, *CreateEventEx;
};

// ── Runtime Services (UEFI spec 4.5; offsets match the spec table) ───────
// GetVariable/SetVariable live HERE, not in Boot Services. Calling them
// before ExitBootServices is fine (the stub does so, §1.2 step 3).
typedef struct _EFI_RUNTIME_SERVICES {
    EFI_TABLE_HEADER Hdr;
    void *GetTime, *SetTime, *GetWakeupTime, *SetWakeupTime;
    void *SetVirtualAddressMap, *ConvertPointer;
    EFI_STATUS (EFIAPI *GetVariable)(CHAR16 *VariableName, EFI_GUID *VendorGuid,
                                      uint32_t *Attributes, UINTN *DataSize, void *Data);
    void *GetNextVariableName;
    EFI_STATUS (EFIAPI *SetVariable)(CHAR16 *VariableName, EFI_GUID *VendorGuid,
                                      uint32_t Attributes, UINTN DataSize, void *Data);
    void *GetNextHighMonotonicCount, *ResetSystem;
    void *UpdateCapsule, *QueryCapsuleCapabilities, *QueryVariableInfo;
} EFI_RUNTIME_SERVICES;

// ── System Table ─────────────────────────────────────────────────────────
struct _EFI_SYSTEM_TABLE {
    EFI_TABLE_HEADER                 Hdr;
    CHAR16                          *FirmwareVendor;
    uint32_t                         FirmwareRevision;
    EFI_HANDLE                       ConsoleInHandle;
    void                            *ConIn;
    EFI_HANDLE                       ConsoleOutHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
    EFI_HANDLE                       StandardErrorHandle;
    void                            *StdErr;
    EFI_RUNTIME_SERVICES            *RuntimeServices;
    EFI_BOOT_SERVICES               *BootServices;
    UINTN                            NumberOfTableEntries;
    EFI_CONFIGURATION_TABLE         *ConfigurationTable;
};

// Entry point signature
EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);
