# AeroBSD Architecture Specification

**Revision:** 8. Supersedes Revision 7, Revision 6 (draft 2) and Revision 5. Revision 8 closes the gaps a full audit of Revision 7 found (Appendix F): the ring ABI is now fully encoded, and the process, console, shutdown, machine-check, TLB, memory-accounting and test gaps are specified.
**Target:** `x86_64` (Intel/AMD), native UEFI boot, 4-level paging. 5-level paging is out of scope.
**Toolchain:** GCC 14 or newer, C++20. Freestanding for the boot stub, Core Domain and Tier 1 drivers. Hosted (with the AeroBSD libc shim) for everything that runs at CPL 3.
**Design philosophy:** Reduce syscall and locking overhead through asynchronous shared-memory rings, zero-copy data paths for registered buffers, a shared kernel address space for trusted in-tree code, and IOMMU-enforced device isolation. Third-party code never shares the kernel address space. Every safety claim is stated against the threat model in Section 0.

---

## Reading guide

* **Requirement words.** MUST, MUST NOT, SHOULD, MAY have their RFC 2119 meaning. A sentence without one of these words describes the design; it is not a testable requirement.
* **Milestone tags.** Requirements carry **[M1]**, **[M2]** or **[M3]**. An untagged requirement is **[M1]**. Section 9 defines the milestones and their exit criteria.
* **Vocabulary.** The spec says "CPL 3", never "Ring 3". The shared-memory submission/completion queue pair is a **RingPair** (Revision 5 called it "URB"; renamed to avoid the USB Request Block clash). Terms are collected in Appendix A.
* **Numbers.** Hex values use `0x`. KiB, MiB, GiB, TiB are powers of 1024. A value marked "default" is a compile-time constant; it is overridable on the kernel command line only where an `aero.<name>` option is named.
* **Taint.** Any condition or option that weakens a security guarantee sets a bit in the kernel taint mask (Section 2.8). Taint is never a policy setting: it records that a guarantee is off. Two further bits are informational event markers (a containment mechanism ran) and are labelled as such.
* **Where decisions live.** Section 8 lists every decision with its section. Appendix B maps each Revision 5 review finding to its resolution. Appendix C records every choice made where earlier revisions were silent, each with its ratified status. Appendix D records the Revision 6 review findings, all closed. Appendix E lists the changes made in Revision 7 and Appendix F those made in Revision 8.

---

## 0. Threat Model, Trust Domains & Build Configuration

### 0.1 Trust domains

| Domain | Privilege | Trust | Isolation mechanism |
|---|---|---|---|
| **Core Domain** | CPL 0 | Fully trusted | None needed; a fault here is a kernel panic |
| **Trusted Driver Domain (Tier 1)** | CPL 0, shared kernel address space | In-tree, reviewed, built with the kernel. Assumed *buggy*, not *malicious* | `RuntimeSlice` bounds checks, per-driver arena, IOMMU for DMA, watchdog, abort-and-restart (Section 2.4) |
| **System Services (Tier S)** | CPL 3, own address space | In-tree, built by the project, listed in the signed boot manifest. Assumed *buggy*, not *malicious* | Page tables, capability table. Holds a small set of privileged capabilities (for example `BlockDevice`, `DriverSupervisor`). Compromise costs only what those capabilities cover |
| **Isolated Driver Process (Tier 2)** | CPL 3, own address space | Third-party. Assumed potentially *malicious*, as is its device | Page tables, capability grants, IOMMU with interrupt remapping, mediated PCI config space, ATS off |
| **Userland** | CPL 3, own address space | Untrusted | Page tables, SMEP/SMAP, capability table, ring validation |

Tier S members in Revision 8: `init` (PID 1), `spawnd` (image validation for `PROC_SPAWN`), `consoled` (terminal line discipline, Section 7.5), `driverd` (driver supervisor), `storaged` (partition parsing and XFS; one instance per volume class, Section 5.1), `netd` **[M2]**.

### 0.2 Attackers in and out of scope

In scope:

* **A1.** A malicious userland process.
* **A2.** A malicious third-party driver and the device it drives.
* **A3.** A malicious external peripheral on a hot-pluggable port (Thunderbolt, USB4, ExpressCard).
* **A4.** A malicious on-disk filesystem image (for example a USB stick).
* **A5.** An attacker who can modify files on the EFI System Partition but cannot sign with the project key.

Out of scope:

* **O1.** A device that attacks the PCIe link itself.
* **O2.** Malicious platform firmware (SMM, ME, PSP).
* **O3.** An attacker who holds the project signing key.
* **O4.** Microarchitectural leaks not covered by the mitigation table in Section 2.8.

### 0.3 Key rules

* Rings 1 and 2 provide no isolation on x86_64 (all supervisor for page protection, flat segmentation, `SYSCALL`/`SYSRET` only switch CPL 0 and 3). AeroBSD does not use them.
* **Software isolation inside the shared kernel address space is a bug-containment aid, not a security boundary.** Freestanding C++ cannot prevent inline assembly, `reinterpret_cast` or raw MMIO, and a third-party *binary* cannot be verified to follow any source-level rule.
* **Admission rule.** Third-party drivers always run as Tier 2. A driver is Tier 1 only if it is audited, merged in-tree and compiled into the kernel image. Tier is decided at build time. No runtime flag, signature, manifest field or command-line option can promote a driver to Tier 1 or Tier S.
* **Tier S admission.** A binary runs as Tier S only if its SHA-512 appears in `boot.policy` inside the verified initrd (Section 1.3). The kernel creates exactly two processes directly, `init` and `spawnd`, both from the verified initrd with its minimal static-ELF mapper (Section 7.1). `init` starts the other Tier S services, through `spawnd`, with the capabilities that `boot.policy` lists for each.
* **Hardware-enforced boundaries:** user/kernel page tables, the IOMMU (DMA and interrupt remapping), and `CR0.WP`, `EFER.NXE`, `CR4.SMEP`, `CR4.SMAP`.

### 0.4 Build configuration

Core Domain, Tier 1 drivers and the boot stub's non-PE parts build with these flags. The PE/COFF link flags for `aeroboot.efi` live in `boot/CMakeLists.txt`.

```
-std=c++20 -ffreestanding -fno-exceptions -fno-rtti -fno-threadsafe-statics
-fno-pic -fno-pie -mcmodel=kernel -mno-red-zone -mgeneral-regs-only
-fno-omit-frame-pointer -Wframe-larger-than=2048
-fstack-protector-strong -mstack-protector-guard=global
-mindirect-branch=thunk-extern -mindirect-branch-register
-fcf-protection=none
```

* `-mno-red-zone` is mandatory. Interrupts arrive on the interrupted stack for kernel-to-kernel entries, and the CPU pushes below RSP, which would destroy red-zone data.
* `-mgeneral-regs-only` applies to the **whole** kernel including Tier 1, not only interrupt code. Otherwise the compiler may emit SSE and corrupt user FPU state. SIMD code lives in translation units built with `-msse4.2 -mavx2` (target `kernel_simd`) and is entered only through `KernelFpuGuard` (Section 2.1). Tier 1 code MUST NOT use `KernelFpuGuard`.
* `-fcf-protection=none` is explicit because distribution GCC builds enable it by default. CET is **[M3]**.
* `-mindirect-branch=thunk-extern` makes every indirect branch go through `__x86_indirect_thunk_<reg>`. The thunk bodies are patched at boot to a plain `jmp *%reg` when eIBRS is active (Section 2.8).
* The stack canary is one global value randomized at boot (`__stack_chk_guard`). Coroutine migration cannot invalidate it because no stack frame lives across a suspension point.
* Stacks are 16 KiB, so a frame over 2 KiB is a build error.
* Linker: `-nostdlib -static -z max-page-size=0x1000 -z noexecstack -T kernel.ld`. The linker script places each Tier 1 driver in its own `.t1.<name>.text` and `.t1.<name>.rodata` output sections and exports `__t1_<name>_start` / `__t1_<name>_end`. A registry table in `.aero.t1drivers` lists each driver's name, text range and criticality flag (Section 2.4).
* Userland (CPL 3) code uses standard hosted flags with SSE/AVX allowed.

### 0.5 CPU feature requirements

Required. Boot MUST stop with a message on serial and framebuffer naming the missing feature if any is absent: long mode, `NX`, `SYSCALL`, `PAT`, `XSAVE`, `CX16`, local APIC, `RDTSCP`, and invariant TSC on bare metal. Under a hypervisor (`CPUID.1:ECX[31]` set), absence of invariant TSC is allowed: the kernel sets `TimePage.flags.TSC_UNSTABLE` from the start and uses the HPET or ACPI PM timer as the monotonic clock and as the LAPIC-timer calibration reference (Section 3.3).

Feature-detected. Used if present, and boot continues if absent (absent SMEP or SMAP sets a taint bit, Section 2.8): `SMEP`, `SMAP`, `UMIP`, `PCID`, `INVPCID`, `FSGSBASE`, 1 GiB pages, x2APIC, TSC-deadline timer, `MONITOR/MWAIT`, `RDRAND`, `RDSEED`, SSE4.2 (`crc32`), Intel CET **[M3]**, Intel PKS **[M3]**.

Entropy. The kernel seeds its CSPRNG from `RDSEED` (or `RDRAND`) mixed with `BootInfo.rng_seed` (Section 1.4). If none of the three exists, boot continues and sets `T_WEAK_ENTROPY`.

**Microcode.** The kernel never loads microcode in **[M1]**; the firmware is responsible for it. The kernel logs the microcode revision at boot, and the mitigation table keys on the MSR bits the loaded microcode reports (`ARCH_CAPABILITIES` and the mitigation `CPUID` bits), not on a revision number. Early microcode loading from the initrd is **[M3]**.

---

## 1. Boot Phase & Kernel Handoff

### 1.1 Files and chain of trust

```
/EFI/aerobsd/aeroboot.efi    PE32+ stub, signed for UEFI Secure Boot
/EFI/aerobsd/kernel.elf      ELF64 ET_EXEC linked at 0xFFFFFFFF80000000
/EFI/aerobsd/initrd.img      USTAR archive (uncompressed) [M1]
/EFI/aerobsd/boot.manifest   fixed-layout binary, Section 1.3
/EFI/aerobsd/boot.sig        64 bytes: Ed25519 signature over boot.manifest
/loader/entries/aerobsd.conf systemd-boot Type #1 entry: `title` and `efi` keys only
```

```
[ UEFI firmware ] -> [ systemd-boot ] -> [ aeroboot.efi ]
   (Secure Boot verifies aeroboot.efi when enabled)        |
                                                           v
                        verify boot.manifest signature, then kernel.elf and initrd.img hashes
                                                           |
                       load kernel, query GOP, find RSDP, reserve trampoline, build BootInfo
                                                           |
                                                  ExitBootServices()
                                                           |
                                  load boot page tables -> jump to higher-half kernel_entry
```

* **Bootloader.** `systemd-boot` chain-loads `aeroboot.efi` through the Type #1 `efi` key. Any `options` line in the entry is **ignored**. The kernel command line comes only from the signed manifest.
* **Why two stages.** `aeroboot.efi` is relocated by firmware to an arbitrary address, so a clean higher-half link is awkward. The stub loads the ELF image, builds the final mapping and jumps to it.
* **Firmware state on entry.** The BSP is in 64-bit Long Mode with firmware identity-mapped paging. Interrupts are enabled until the stub disables them in step 15 of Section 1.2.

### 1.2 Stub procedure (ordered, normative)

1. Get `EFI_LOADED_IMAGE_PROTOCOL` for the stub and open the volume in `DeviceHandle`. Read `CR4`: if `LA57` is set (the firmware enabled 5-level paging), halt with a message naming the firmware setting, because the stub builds 4-level tables.
2. Read `kernel.elf`, `initrd.img`, `boot.manifest`, `boot.sig` into `AllocatePages(AllocateAnyPages, EfiLoaderData)` buffers. Maximum sizes: kernel 64 MiB, initrd 256 MiB, manifest 4 KiB. The initrd holds only `init`, `spawnd`, the Tier S services and `boot.policy`; everything else loads from the root volume. The cap bounds the time the stub spends reading and hashing before the kernel runs.
3. Read the `SecureBoot` and `SetupMode` variables with `GetVariable`. (`GetVariable` is a Runtime Services entry point; the stub calls it here, before `ExitBootServices`, while the firmware is still in its boot-time environment. See Section 1.8.) Then verify per Section 1.3. On failure, print the reason to the GOP console and halt. The stub never falls back to an unverified boot unless it was built with `AERO_DEV_BOOT=1`, and that stub halts here if `SecureBoot == 1` (Section 1.3).
4. Parse the ELF. Require `e_type == ET_EXEC`, `e_machine == EM_X86_64`, at most 16 `PT_LOAD` segments, every `p_vaddr` in `[0xFFFFFFFF80000000, 0xFFFFFFFFC0000000)`, no segment both writable and executable, `p_filesz <= p_memsz`, no overlap, `p_offset + p_filesz` inside the file. Reject `PT_INTERP`, `PT_TLS` and `PT_DYNAMIC` (the last until **[M2]**), ignore `PT_NOTE`, `PT_GNU_STACK` and `PT_GNU_RELRO`, and reject every other segment type. Copy segments to freshly allocated physical pages and zero the remainder of `p_memsz`.
5. Allocate the **AP trampoline page**: `AllocatePages(AllocateMaxAddress, EfiLoaderData, 1)` with maximum address `0x9F000`. The SIPI vector is `phys >> 12` and must fit in 8 bits and avoid `0xA0`-`0xBF`, hence the limit.
6. Allocate **3 contiguous pages** below 4 GiB for the AP low page tables (`AllocateMaxAddress 0xFFFFF000`).
7. Allocate, in this step and nowhere later: the boot stack (64 KiB), the BootInfo page, the command-line buffer, the **boot page tables** (page count from the bound in Section 1.6), one page for the private GDT image, the **raw EFI memory-map buffer** and the **converted memory-map buffer**. Both map buffers have capacity `efi_entry_count + 2 * A + 32` entries. `efi_entry_count` comes from a sizing call to `GetMemoryMap` (stepping through the buffer by the returned `DescriptorSize`, never by `sizeof(EFI_MEMORY_DESCRIPTOR)`). `A` is the total number of `AllocatePages` calls the stub makes, including the ones in this step and the two map buffers, because each allocation can split one map entry into at most three. Steps 8-13 MUST NOT allocate. All allocations happen **before** the final `GetMemoryMap`, because allocation changes the map. Firmware allocations made by the calls in steps 8-12 can add a few more entries, which the constant 32 absorbs. If the final `GetMemoryMap` returns `EFI_BUFFER_TOO_SMALL`, the stub halts with a message, because a larger buffer cannot be allocated without changing the map again.
8. Query GOP, using the instance on the console-out handle if there is one, else the first instance. Keep the mode firmware already set; do not change modes. If the mode is `PixelBltOnly` (no linear framebuffer), set `framebuffer.valid = 0` and continue with serial only.
9. Find the RSDP: `EFI_ACPI_20_TABLE_GUID` first, else `ACPI_TABLE_GUID`. If neither exists, halt with a message.
10. If `EFI_RNG_PROTOCOL` exists, read 64 bytes into `rng_seed`.
11. If `EFI_TCG2_PROTOCOL` exists, measure `kernel.elf` into PCR 4 and `boot.manifest` (including its command line) into PCR 12 with `HashLogExtendEvent`. **[M1]** measures only; sealing secrets to PCRs is **[M3]**.
12. Set `BootInfo.flags.secure_boot` to 1 only if `SecureBoot == 1` **and** `SetupMode == 0` (a platform in setup mode does not enforce Secure Boot, so it counts as off). If the manifest `sequence` exceeds the stored anti-rollback value, write it as described in Section 1.3 (the stub's only variable write).
13. Fill in the boot page tables (Section 1.6) and the private GDT image (null, 64-bit code, data) in the pages allocated in step 7. Do **not** load either yet: interrupts are still enabled and the firmware IDT's gates refer to selectors in the firmware GDT, so loading a different GDT now could fault on the next timer tick. The firmware GDT lives in Boot Services memory that will be reclaimed, which is why the stub switches to its own GDT in step 15.
14. Call `GetMemoryMap` into a pre-allocated buffer, convert to `AeroMemEntry` with the table in Section 1.5, and call `ExitBootServices(ImageHandle, MapKey)`. If it returns `EFI_INVALID_PARAMETER`, call `GetMemoryMap` again, reconvert and retry. No other Boot Services call is allowed between `GetMemoryMap` and `ExitBootServices`. At most 8 attempts, then halt.
15. Disable interrupts (`cli`). Load the private GDT, reload `CS` with a far return and reload the data segment registers (the stub's own code is identity-mapped, so execution continues). Set `CR3` to the boot page tables, load RDI with the BootInfo virtual address, and `jmp` to `kernel_entry`.

### 1.3 Boot manifest and verification

`boot.manifest` layout (all little-endian):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `0x4D424541` (bytes `AEBM`) |
| 4 | 2 | version = 1 |
| 6 | 2 | flags, reserved, MUST be 0 |
| 8 | 8 | `sequence`, anti-rollback counter (see below) |
| 16 | 64 | SHA-512 of `kernel.elf` |
| 80 | 64 | SHA-512 of `initrd.img` |
| 144 | 4 | `cmdline_len` (0-1024) |
| 148 | N | command line, UTF-8, no NUL |

Verification:

1. Check `boot.sig` against the exact bytes of `boot.manifest` with Ed25519, using the 32-byte public key embedded in the stub at build time. Before this check passes, the only manifest property the stub relies on is its file size (at least 148 and at most 4096 bytes).
2. Parse the manifest. Require the right `magic`, `version == 1`, `flags == 0`, `cmdline_len <= 1024`, a file size of exactly `148 + cmdline_len`, and a command line that is valid UTF-8 without NUL bytes. Reject anything else.
3. Anti-rollback. Read the variable `AeroBootSeq` (vendor GUID of the project, attributes `NON_VOLATILE | BOOTSERVICE_ACCESS` only, so the OS cannot see or write it). A missing variable counts as 0. Refuse to boot if the manifest `sequence` is lower than the stored value. After verification succeeds, step 12 of Section 1.2 stores `sequence` if it is higher. A deliberate downgrade therefore needs a newly signed manifest with a higher `sequence` that names the older kernel; replaying an old signed manifest is rejected. The variable lives in firmware NVRAM and is cleared only from firmware setup or a Boot Services shell. This protection holds only while Secure Boot is on (below). The signing tool MUST raise `sequence` by exactly 1 per release and refuses to sign a jump of more than 1000, so a typing error cannot lock out later releases. If a bad value is stored anyway, recovery needs physical presence: clear `AeroBootSeq` from the UEFI shell or firmware setup.
4. Compute SHA-512 of the kernel and initrd and compare with the manifest. Use a small, audited, permissively licensed implementation (Monocypher with its Ed25519/SHA-512 module is the reference choice).
5. The `boot.policy` file inside the initrd lists SHA-512 digests of Tier S binaries and the capabilities each receives. It is covered by the initrd hash, so changing it changes the manifest.

Rules:

* The firmware verifies `aeroboot.efi` when Secure Boot is enabled. The stub verifies everything after it. Together they cover A5 in Section 0.2, but only while Secure Boot is enabled: with Secure Boot off, A5 can replace the stub itself, so the kernel sets `T_SECURE_BOOT_OFF` (Section 2.8).
* Key rotation means rebuilding and re-signing the stub. There is no runtime key store.
* `AERO_DEV_BOOT=1` builds a stub that skips the signature check, the anti-rollback check and the hash checks (verification items 1, 3 and 4 above). It still performs the structural checks of item 2 and takes the command line from the manifest. It MUST read `SecureBoot` first (step 3 of Section 1.2) and halt if it is 1. When it runs, it sets `BootInfo.flags.insecure_boot` and the kernel sets `T_INSECURE_BOOT`. The manifest `flags` field has no dev-boot bit: the stub's build, not the manifest, decides.

### 1.4 BootInfo ABI

`BootInfo` is versioned and lives in physical memory the stub allocated. The kernel receives a pointer to it through the direct map.

```cpp
struct AeroMemEntry {            // 24 bytes
    uint64_t phys;               // 4 KiB aligned
    uint64_t pages;              // count of 4 KiB pages
    uint32_t type;               // AeroMemType, Section 1.5
    uint32_t attr;               // bit 0: WB-capable, bit 1: WC-capable, bit 2: UC-only
};

struct AeroFramebuffer {
    uint64_t phys;  uint64_t size;
    uint32_t width, height, stride_px;   // stride in pixels
    uint32_t format;                     // 0 = RGBX8888, 1 = BGRX8888, 2 = bitmask
    uint32_t r_mask, g_mask, b_mask;
    uint32_t valid;                      // 0 = absent
};

struct BootInfo {
    uint64_t magic;              // 0x544F4F424F524541, bytes "AEROBOOT"
    uint32_t abi_version;        // 1
    uint32_t header_size;        // sizeof(BootInfo)
    uint64_t flags;              // bit0 secure_boot, bit1 kernel_verified, bit2 tpm_present,
                                 // bit3 insecure_boot
    uint64_t memmap_phys;  uint32_t memmap_count;  uint32_t memmap_entry_size;  // 24
    AeroFramebuffer framebuffer;
    uint64_t rsdp_phys;
    uint64_t kernel_phys;  uint64_t kernel_size;   uint64_t kernel_virt;        // virt = 0xFFFFFFFF80000000
    uint64_t initrd_phys;  uint64_t initrd_size;
    uint64_t trampoline_phys;                      // below 0xA0000
    uint64_t low_pt_phys;                          // 3 pages below 4 GiB
    uint64_t cmdline_phys; uint32_t cmdline_len;   uint32_t reserved0;
    uint8_t  rng_seed[64];                         // zeroed if unavailable; the kernel scrubs it after use
};
```

### 1.5 Memory-type translation (stub converts; the kernel never sees EFI types)

| EFI type | `AeroMemType` | Kernel treatment |
|---|---|---|
| `EfiConventionalMemory` | `Usable` (1) | Given to the page allocator |
| `EfiBootServicesCode/Data` | `BootReclaim` (2) | Reclaimed after `vm_init` finishes and the boot stack is abandoned (Section 1.7) |
| `EfiLoaderCode/Data` (unclaimed) | `BootReclaim` (2) | Same |
| stub-allocated: kernel image | `KernelImage` (3) | Reserved permanently |
| stub-allocated: BootInfo, memory maps, cmdline, boot stack, boot page tables, private GDT image | `BootInfoData` (4) | Reclaimed together with `BootReclaim` |
| stub-allocated: initrd | `Initrd` (5) | Reclaimed after `spawnd` has loaded all Tier S images |
| stub-allocated: AP trampoline page | `Trampoline` (6) | **Reserved permanently** (Section 3.1, Section 3.6) |
| stub-allocated: 3 low page-table pages | `LowPageTables` (7) | **Reserved permanently** |
| `EfiACPIReclaimMemory` | `AcpiReclaim` (8) | Reserved; the AML interpreter refers to table contents |
| `EfiACPIMemoryNVS` | `AcpiNvs` (9) | Reserved |
| `EfiMemoryMappedIO`, `EfiMemoryMappedIOPortSpace` | `Mmio` (10) | Reserved |
| `EfiRuntimeServicesCode/Data`, `EfiReservedMemoryType`, `EfiPalCode` | `Reserved` (11) | Reserved |
| `EfiUnusableMemory`, `EfiUnacceptedMemoryType`, anything unknown | `Unusable` (12) | Never touched |
| `EfiPersistentMemory` | `Persistent` (13) | Not given to the page allocator **[M1]** |

The stub records its own allocations in a small array and overlays them onto the converted map, splitting `EfiLoaderData` entries. The physical page allocator additionally treats the first 1 MiB as reserved.

### 1.6 Boot page tables and CPU state at `kernel_entry`

* **Identity map:** only what execution needs until the kernel leaves it: the stub image (code and data), BootInfo, the memory-map buffers, the boot page tables, the private GDT image and the boot stack, each rounded to 4 KiB and mapped with 4 KiB pages. Nothing else is identity-mapped, in particular no device memory. The kernel deletes `PML4[0]` after it has switched to its bootstrap stack and its final tables in `vm_init` (Section 1.7).
* **Higher-half kernel:** each `PT_LOAD` at its link address with the segment's permissions (R, RW+NX, RX).
* **Direct map:** at `0xFFFF800000000000`, write-back, RW, NX, covering **only** memory-map ranges of types `Usable` through `AcpiNvs` (types 1-9 in Section 1.5) and never `Mmio`, `Reserved`, `Unusable` or `Persistent` ranges, so the PCI hole and other device ranges inside `[0, highest RAM end)` are not mapped. Each range uses the largest page that lies entirely inside it (1 GiB if `CPUID` reports it, then 2 MiB, then 4 KiB). MMIO is **not** in the direct map; the kernel maps MMIO itself with the correct PAT attributes (Section 2.2). Physical addresses outside the direct map that the kernel must read, such as an RSDP or ACPI table placed in `Reserved` memory, are read through temporary Core-owned mappings.
* **Page-table budget:** the stub computes an upper bound from the memory map and its own range list and allocates that many pages in step 7 of Section 1.2. The bound counts one PML4, one PDPT per distinct 512 GiB window and one PD per distinct 1 GiB window touched, and one PT per 2 MiB window that is only partly covered. Running out is a stub bug: it halts with a message.
* **Control registers:** `CR0.PE=PG=WP=1`, `CR4.PAE=1`, `EFER.LME=LMA=NXE=1`, `EFER.SCE=0` (the kernel enables it later), `RFLAGS.IF=0`, `DF=0`.
* **Entry convention:** `extern "C" [[noreturn]] void kernel_entry(const BootInfo* bi)`. RDI holds the **direct-map virtual address** of BootInfo. RSP is the top of the 64 KiB boot stack (an identity-mapped address, valid only until `PML4[0]` is deleted) with a zero return address pushed (so RSP + 8 is 16-byte aligned at entry). `GS` base is 0.

### 1.7 First actions of `kernel_entry` and early console

In order: (1) load the kernel GDT and an early IDT whose every vector calls `early_panic`; (2) initialize COM1 (`0x3F8`, 115200 8N1) if a loopback probe of the scratch register succeeds; (3) validate `BootInfo.magic`, `abi_version == 1`, `header_size`, and copy `BootInfo` and the command line into kernel `.bss`; (4) switch to the bootstrap stack, a static 16 KiB array in the kernel image's `.bss`, and abandon the boot stack; (5) set up the page allocator and `vm_init` (final page tables, PAT, MMIO region, delete `PML4[0]`), then release `BootReclaim` and `BootInfoData` memory, which holds the memory map, the boot stack, the boot page tables, the private GDT image and the stub image; (6) map the framebuffer write-combining and start the blit console; (7) mix `rng_seed` into the CSPRNG and scrub it. Panic output goes to both serial and framebuffer.

### 1.8 UEFI Runtime Services are not used

* The kernel never calls `GetTime`, `ResetSystem`, `GetVariable`/`SetVariable` or `SetVirtualAddressMap`. Replacements are in Section 3.5.
* The stub, **before** `ExitBootServices`, MAY call Boot Services and, because the firmware is still in its boot-time environment, the Runtime Services entry points `GetVariable` (for `SecureBoot` and `SetupMode`) and `SetVariable` (only for the anti-rollback variable of Section 1.3). `GetVariable` and `SetVariable` belong to the Runtime Services table even when called before `ExitBootServices`. After `ExitBootServices` nothing calls them.
* Consequences, stated so nobody is surprised: no capsule updates, no EFI variable writes from the OS, no `OsIndications` (so no "reboot into firmware setup" from the OS), no `BootNext`. Persistent settings are files on the root XFS volume under `/etc/aero/`.
* **The kernel does not mount the ESP [M1].** Updating boot files from the running system needs a FAT service and is **[M2]**.

### 1.9 Kernel command line **[M1]**

The command line is at most 1024 bytes of UTF-8 from the signed manifest. It is a list of tokens separated by single spaces. There is no quoting or escaping, so a value cannot contain a space. A token is `key` or `key=value`. The kernel parses tokens that begin with `aero.`; every other token is ignored by the kernel and handed to `init` through `SYSINFO`. An unknown `aero.` key is logged and ignored. A known key with an invalid value is logged and ignored, which leaves the safe default in force. A repeated key uses its last value. The line is signed, so its options are trusted; options that weaken a guarantee still set a taint bit (Section 2.8).

| Option | Values | Default | Effect |
|---|---|---|---|
| `aero.root` | `PARTUUID=<guid>` | none | Selects the root partition (Section 5.1) |
| `aero.rootflags` | `ro` | none | Mounts the root volume read-only |
| `aero.panic` | `halt`, or `reboot:<seconds>` (1-600) | `halt` | Action after a panic (Section 2.10) |
| `aero.loglevel` | 0-7 | 6 | Highest level kept and mirrored to serial (Section 3.8) |
| `aero.console` | `serial`, `fb`, `both` | `both` | Early console targets |
| `aero.t1_hang_ms` | 10-10000 | 100 | Tier 1 hang threshold (Section 2.4) |
| `aero.kpti` | `auto`, `on`, `off` | `auto` | Section 2.8 |
| `aero.smt` | `on`, `off` | `on` | Section 2.8 |
| `aero.mitigations` | `auto`, `off` | `auto` | Section 2.8 |
| `aero.iommu_override` | `0`, `1` | `0` | Section 2.5 |

---

## 2. Core Kernel, Privilege Model & CPU State

```
+--------------------------------------------------------------------------+
|                  CPL 3 (each process has its own CR3 pair)               |
|  Applications + POSIX shim | Tier S services       | Tier 2 drivers      |
|  (libc over RingPairs)     | init driverd storaged | (third-party)       |
+--------------------------------------------------------------------------+
        | SYSCALL / SYSRET (+ CR3 view switch when KPTI is active)
        v
+--------------------------------------------------------------------------+
|                    KERNEL ADDRESS SPACE (CPL 0, shared)                  |
|  +---------------------+  C++ module  +-------------------------------+  |
|  |    CORE DOMAIN      | <----------> | TRUSTED DRIVER DOMAIN (Tier 1)|  |
|  | page tables, GDT,   |  interfaces  | RuntimeSlice, MmioReg,        |  |
|  | IDT, MSRs, IOMMU,   |              | DriverArena                   |  |
|  | scheduler, caps,    |              +-------------------------------+  |
|  | blk router, AML thr |                                                 |
|  +---------------------+                                                 |
+--------------------------------------------------------------------------+
        | IOMMU (VT-d / AMD-Vi): one DMA domain per IOMMU group
        v
     [ PCIe devices ]
```

### 2.1 CPU Control Initialization

**GDT** (per CPU; flat 64-bit segments):

| Selector | Descriptor | Purpose |
|---|---|---|
| `0x00` | null | |
| `0x08` | `KERNEL_CS` | 64-bit code, DPL 0 |
| `0x10` | `KERNEL_DS` | data, DPL 0 |
| `0x18` | `USER_CS32` | 32-bit code, DPL 3, **not present (P = 0)**. It only reserves the slot the `SYSRET` layout needs (64-bit `SYSRET` never loads it), so a far jump to selector `0x1B` raises #NP and compatibility mode is unreachable |
| `0x20` | `USER_DS` | data, DPL 3. Selector value with RPL: `0x23` |
| `0x28` | `USER_CS` | 64-bit code (L=1), DPL 3. Selector value with RPL: `0x2B` |
| `0x30` | TSS | 16-byte descriptor, occupies `0x30` and `0x38` |
| `0x40` | `CPUNODE` | data, DPL 0, limit encodes the CPU index; read with `LSL` |

* `IA32_STAR = (0x0018 << 48) | (0x0008 << 32)`. On `SYSCALL`, CS = `0x08`, SS = `0x10`. On 64-bit `SYSRET`, SS = `0x18 + 8 = 0x20` (RPL forced to 3, giving `0x23`) and CS = `0x18 + 16 = 0x28` (giving `0x2B`).
* `IA32_LSTAR` = address of `syscall_entry`.
* `IA32_FMASK = 0x47700` (clears `TF`, `IF`, `DF`, `IOPL`, `NT`, `AC` on entry).
* `IA32_SYSENTER_CS = 0`, so `SYSENTER` raises #GP. `IA32_CSTAR` points at a stub that terminates the calling process. There is no LDT (`LDTR` is null and no operation loads one), so no 32-bit or call-gate code segment can be created. 32-bit userland is not supported.

**TSS and IST** (per CPU). Each IST stack is 16 KiB with a guard page below it:

| IST | Vector | Why |
|---|---|---|
| IST1 | #DF (8) | Handle kernel-stack overflow |
| IST2 | NMI (2) | NMI can arrive anywhere, including inside the `SYSCALL` stub |
| IST3 | #MC (18) | Same reason |
| IST4 | #DB (1) | Same reason |

Ordinary #PF and all other vectors use the normal kernel stack (RSP0, 16 KiB plus a guard page below it). A kernel stack overflow hits the guard page, faults, and escalates to #DF on IST1.

**IDT.** Vectors 0-31 are CPU exceptions. Vectors 32 and up follow the table in Section 3.2.

* GCC `__attribute__((interrupt))` is allowed only for kernel-to-kernel vectors. Every vector that can arrive from CPL 3, and `syscall_entry`, is a hand-written assembly stub because it must run `swapgs` and switch stacks before touching C++.
* **Paranoid entry** (NMI, #MC, #DB, #DF). These can land in the window between `SYSCALL` and the stub's `swapgs`, where `CS` is the kernel's but `GS` is still the user's. The entry code therefore never infers GS state from `CS` or from the GS-base value. It does:
  1. With KPTI on, save `CR3` and switch to the kernel view. The entry stubs and the IST stacks are mapped in both views, so this is safe from either one.
  2. Save the current GS base (`RDGSBASE` if `FSGSBASE` is enabled, else `RDMSR IA32_GS_BASE`).
  3. Read the CPU index with `LSL` on selector `0x40`. Index the `percpu_entry_base[]` table. The table lives in the shared entry text (Section 2.2 and the KPTI list below), which is mapped in both views, so no GS and no kernel-only memory is needed.
  4. Write that value (the address of the CPU's entry-state page) to the GS base.
  5. On exit, restore the saved GS base, then, with KPTI on, restore the saved `CR3` as the last step before `IRETQ`.
* With `FSGSBASE` enabled, user code can set any canonical GS base, which is why step 4 is unconditional.

**Per-CPU data.** The kernel `GS` base points at the CPU's **entry-state page** in the CPU entry area, which is mapped in both KPTI views. Fixed offsets, `static_assert`-ed in C++ and exported to assembly by a generated header: `KERNEL_RSP0 = 0`, `USER_RSP = 8`, `SCRATCH = 16`, `CPU_ID = 24`, `CURRENT = 32`, `PERCPU_BASE = 40`. `PERCPU_BASE` points at the CPU's full per-CPU area (Section 2.2), which exists only in the kernel view; ordinary per-CPU variables are reached through it. Nothing but the entry-state page is reachable before the `CR3` switch.

**FPU/SIMD state.** Eager `XSAVE`/`XRSTOR` (`XSAVEOPT`/`XSAVES` when available) on every context switch between threads. No lazy FPU switching. In-kernel SIMD needs `KernelFpuGuard`, which disables preemption, saves the current thread's state, and restores it on exit. It is forbidden in Tier 1, in IRQ context, and in coroutines across a suspension.

**Hardening set enabled at boot.**

| Register bit | Requirement |
|---|---|
| `CR0.WP`, `EFER.NXE` | Required |
| `CR4.SMEP`, `CR4.SMAP`, `CR4.UMIP` | Enabled if CPU has them |
| `CR4.PCIDE` and `INVPCID` | Enabled if present |
| `CR4.FSGSBASE` | Enabled if present |
| `CR4.OSXSAVE`, `XCR0` | `XCR0` enables x87, SSE and AVX state (AVX only if present). AVX-512 and AMX state stay off in **[M1]** and become a per-process opt-in in **[M2]**: they add 2.5 KiB to 10 KiB to every eager save, and AMX needs a permission model. The save-area size comes from `CPUID` leaf `0xD`; `XSAVEC` and `XSAVEOPT` are used when present |
| `CR4.PGE` | Global pages are used only for kernel-half mappings when KPTI is off. With KPTI on, no mapping is global and PCID provides TLB retention |
| `CR4.MCE` | Enabled when `MCG_CAP` is present (Section 2.10) |
| `CR4.TSD = 0` | User code may use `RDTSC` (needed for the time page, Section 3.3) |
| User/kernel page-table separation (KPTI) | On exactly when Section 2.8 says so |
| CET shadow stacks, IBT, PKS | **[M3]** |

SMAP: kernel access to user memory goes only through `copy_from_user`/`copy_to_user` helpers, which wrap the access in `stac`/`clac`. Any other access to a user address faults.

**PAT.** `IA32_PAT = 0x0007050100070406`:

| Index | Type | Index | Type |
|---|---|---|---|
| PA0 | WB | PA4 | WC |
| PA1 | WT | PA5 | WP |
| PA2 | UC- | PA6 | UC- |
| PA3 | UC | PA7 | UC |

WC is selected by setting only the PTE PAT bit (bit 7 for 4 KiB pages, bit 12 for 2 MiB/1 GiB pages). UC- is PA2 (`PCD=1`).

**KPTI mechanics.** When KPTI is on:

* Each address space allocates an 8 KiB-aligned **pair** of PML4 pages. The kernel view is at offset 0 and the user view at +4 KiB. Entry code switches views by toggling CR3 bit 12 (and, with PCID, bit 11, because the user PCID is the kernel PCID `| 0x800`), so it needs one scratch register.
* The user-view PML4 contains the user half and the **CPU entry area** only. The entry area is at PML4 index 508 (`0xFFFFFE0000000000`). It exists with or without KPTI; with KPTI off it is simply part of the one view. It begins with a shared, read-only, executable **entry text** region (the entry stubs and the `percpu_entry_base[]` table, one 8-byte pointer per CPU), followed by one **256 KiB slot per CPU**. A slot holds the entry-state page, the GDT page, the IDT page, the TSS with its 8 KiB I/O permission bitmap (12 KiB), the four 16 KiB IST stacks with an unmapped guard page below each, and a 4 KiB entry stack with a guard page. That is about 112 KiB, so the slot has headroom; 1024 CPUs use 256 MiB of the 512 GiB region.
* PCID: kernel view uses PCID = `asid` (1-2047); user view uses `asid | 0x800`. Each CPU keeps a 6-entry ASID cache; a miss evicts the least-recently-used entry and flushes its PCIDs with `INVPCID` single-context.
* `SYSCALL` with KPTI: `swapgs`; save user RSP in `USER_RSP`; use RSP as the scratch register to switch CR3 to the kernel view; load RSP from `KERNEL_RSP0`. `GS` points at the entry-state page, which is mapped in the user view, so the first two steps are safe before the `CR3` switch.

### 2.2 Virtual Address Layout (4-level paging)

All regions are 512 GiB (one PML4 entry) aligned so the kernel half is shared as whole subtrees: PML4[256..511] of every address space point to the same kernel PDPTs.

| Range | Size | Use |
|---|---|---|
| `0x0000000000000000`-`0x00007FFFFFFFFFFF` | 128 TiB | Userland (per process). Page 0 is never mapped |
| `0xFFFF800000000000`-`0xFFFFBFFFFFFFFFFF` | 64 TiB | Direct map of RAM, fixed offset, write-back |
| `0xFFFFC00000000000`-`0xFFFFC7FFFFFFFFFF` | 8 TiB | MMIO mappings (UC-/WC via PAT) |
| `0xFFFFC80000000000`-`0xFFFFCFFFFFFFFFFF` | 8 TiB | Kernel stacks (guard page below each) |
| `0xFFFFD00000000000`-`0xFFFFD7FFFFFFFFFF` | 8 TiB | Per-CPU areas |
| `0xFFFFD80000000000`-`0xFFFFDFFFFFFFFFFF` | 8 TiB | Frame table (`struct Page`, 32 bytes per 4 KiB page) |
| `0xFFFFE00000000000`-`0xFFFFEFFFFFFFFFFF` | 16 TiB | Kernel virtual allocations (`kvmalloc`, extent caches) |
| `0xFFFFFE0000000000`-`0xFFFFFE7FFFFFFFFF` | 512 GiB | CPU entry area: entry text, per-CPU entry-state page, GDT, IDT, TSS, IST stacks (Section 2.1). Present with or without KPTI |
| `0xFFFFFFFF80000000`-`0xFFFFFFFFFFFFFFFF` | 2 GiB | Kernel image (`-mcmodel=kernel`) |

* The direct map exposes all RAM to CPL 0. Tier 1 isolation therefore depends on software rules, not page tables, which is why only audited code may run there.
* **KASLR [M2]:** the image slides within `[0xFFFFFFFF80000000, 0xFFFFFFFFC0000000)` in 2 MiB steps, and the direct-map base slides by whole 512 GiB steps inside its 64 TiB window, keeping the mapped RAM end inside the window (entropy is 7 bits minus log2 of the RAM size in 512 GiB units, rounded up). Sliding the image needs relocatable code, so **[M2]** changes the kernel build to `-fPIE` (keeping `-mcmodel=kernel`), links it as `ET_DYN` with `R_X86_64_RELATIVE` relocations only, and the stub applies them; step 4 of Section 1.2 accepts `ET_DYN` from M2. **[M1]** uses the fixed layout above and the `ET_EXEC` build of Section 0.4. Userland ASLR is **[M1]** (Section 7).

### 2.3 Core Domain

* Unrestricted supervisor access.
* Owns: page tables, GDT/IDT/MSRs, interrupt controllers, IOMMU programming, scheduler, capability tables, PCI configuration policy, the block router (`blk`), the page allocator and kernel heap, and the AML interpreter thread.
* Vector handlers (IRQ context) belong to Core. They acknowledge the interrupt and enqueue a preallocated `IrqWork` node. They never allocate and never block.

### 2.4 Trusted Driver Domain (Tier 1)

**What it is.** In-tree drivers compiled into the kernel image, for latency- and bandwidth-critical devices: NVMe, NICs, xHCI **[M2]**, PS/2, virtio, core platform devices. It shares the Core address space, which avoids CR3 switches and TLB flushes on driver calls.

**Rules.**

1. **Slices, not pointers.** Drivers get device memory and buffers as `RuntimeSlice<T>` (`{T* base; size_t len;}`, constructible only by the runtime module). `operator[]` and `subslice()` bounds-check with overflow-safe arithmetic. A failed check calls `driver_fault(OutOfBounds)` (below). Checks are on in all build types.
2. **Typed MMIO.** Registers are `MmioReg<T>` values whose accessors include the required compiler and hardware ordering. MMIO is mapped UC- (WC only for prefetchable BARs the driver is declared to treat as WC).
3. **Own arena.** Each driver instance allocates only from its `DriverArena`: slab caches whose backing pages are tagged with the instance ID. Slab metadata lives **out of line** (frame table plus a separate header page), never in adjacent object memory.
4. **No IRQ context.** Tier 1 code never runs in an interrupt handler. Core owns the vector and wakes the driver's coroutine.
5. **No Core locks.** Tier 1 code never takes a Core lock directly. It calls non-blocking Core APIs, which take Core locks internally for bounded time (target at most 5 µs).
6. **CI lint.** `aero-lint` (libclang based, run in CI even though the kernel builds with GCC) rejects in Tier 1 sources: `asm`, `__asm__`, `reinterpret_cast`, C-style casts to pointer types, `memcpy`/`memmove`/`memset` and their builtins outside the runtime module, `volatile` on anything other than `MmioReg` internals, `new`/`delete` outside `RuntimeAlloc`, and includes other than the driver SDK modules.
7. **Interface hooks.** `probe`, `attach`, `detach`, `suspend(PowerState)` and `resume()`. The suspend/resume hooks are in the interface from **[M1]** (empty bodies allowed); S3 itself is **[M2]**.

**This blocks bugs, not attackers.** It stops accidental out-of-range accesses. It cannot stop a malicious driver; that is why third-party code is never Tier 1.

**Fault and hang policy (normative).**

*What counts as a Tier 1 fault.*

* `driver_fault()` from a failed bounds check.
* A CPU exception (#PF, #GP, #UD, ...) whose faulting `RIP` is inside a Tier 1 text range or the runtime module's text.
* A hang: one coroutine resume lasting longer than `aero.t1_hang_ms` (default 100 ms).

*Detection of hangs.* Each CPU records `resume_start_tsc` and `in_domain` when it begins a coroutine step. A per-CPU 1 kHz LAPIC-timer watchdog tick, armed whenever the CPU is executing coroutine work, compares `now - resume_start_tsc`. Resumes longer than 50 µs are logged once per driver per 10 s. At the hang threshold, the observing CPU sends an **NMI IPI** to the stuck CPU (a spinning core cannot be reached any other way). An **NMI watchdog** covers cores that run with interrupts disabled. It uses a performance counter (architectural `UnHalted Core Cycles` on Intel, event `0x76` on AMD) delivered as NMI through LVT PMI with a 1 s period. On every watchdog NMI the handler (a) checks `in_domain` and `resume_start_tsc` and, if a Tier 1 resume has exceeded `aero.t1_hang_ms`, classifies it as below, and (b) checks that the CPU's timer-tick counter advanced since the previous watchdog NMI; ten consecutive watchdog NMIs without progress (a 10 s hard lockup) panic. Tier 1 code never disables interrupts, so a Tier 1 hang with interrupts off is caught in about 1 s, not 10 s.

*Classifying the NMI.* The NMI handler looks up the interrupted `RIP`:

* In a Tier 1 text range and the driver is **not** `critical` in `.aero.t1drivers` → **abort-and-restart** (below).
* In a Tier 1 text range and the driver is `critical` (it holds the root block device or the console) → **panic** with a register and backtrace dump.
* Anywhere else (Core text) → **panic**. A Core API called by Tier 1 is bounded and non-blocking, so a hang inside it is a Core bug.

*Critical drivers.* Every Tier 1 fault of a `critical` driver panics, whichever path detects it (`driver_fault()`, the exception handler or the NMI classifier). Abort-and-restart applies only to non-critical drivers.

*Abort-and-restart.* Steps 1 and 2 run in the detecting context. The NMI path takes no locks, allocates nothing, logs only into a lock-free per-CPU `nmi_log`, and executes no `IRET` other than its final return. Steps 3-7 run in `t1_worker_abort`, in ordinary kernel thread context with interrupts enabled, because they take the IOMMU and allocator locks. In order:

1. Set the driver state to `FAULTED` (atomic). The scheduler stops resuming its coroutines.
2. Rewrite the interrupted frame so the stuck core returns into `t1_worker_abort` on a fresh worker stack, with `RFLAGS.IF = 1`; reset the CPU's `PerCpuGuard` depth and `in_domain` flag and clear `resume_start_tsc`. For `driver_fault()` called from the driver's own code this is a direct switch to the worker stack. The stuck stack and the stuck coroutine frame are abandoned. No destructors run.
3. Clear PCI `Bus Master Enable` on the device, then reset it (FLR if the capability exists, else a secondary bus reset on the parent bridge when that is safe (no other device sits behind that bridge port and no `RMRR` names a device behind it), else leave BME clear).
4. Set the device's IOMMU domain to blocking, unmap everything, wait for IOTLB invalidation to complete.
5. Complete every in-flight request that referenced the driver with `-EIO` and revoke handles that referenced it.
6. Free the whole `DriverArena` (every page tagged with the instance). This comes after step 5 so that no completed request or revoked handle can still point into the arena.
7. Set `T_TIER1_FAULTED`. Restart the driver with backoff `min(100 ms * 2^n, 30 s)`. After 3 faults within 10 minutes the driver is `QUARANTINED` until reboot.

Abort is safe to attempt only because of rules 3-5 above: the driver holds no Core lock, owns its own memory, and cannot be inside Core text when aborted.

### 2.5 Isolated Driver Processes (Tier 2)

Third-party drivers run as ordinary CPL 3 processes in their own address spaces, loaded by the standard ELF loader (Section 7). They use the same RingPairs and capability table as any application plus device-facing grants.

**Driver manifest** (format defined in Section 6.6). Declares the devices matched, resources requested and service exported. The kernel grants exactly what the manifest requests **and** the hard caps below and policy allow.

**Granted capability types.**

* `MmioRegion`: one BAR mapped into the driver. The kernel picks cacheability (UC- by default, WC only if the manifest says so and the BAR is prefetchable). The page range holding the MSI-X table and PBA is **never** mapped to the driver. If device registers share a 4 KiB page with the MSI-X table, the device is **not eligible for Tier 2** and binding is refused with a log message.
* `DmaBuffer`: pinned memory the kernel allocates, mapped into the driver's address space and the device's IOMMU domain. The device sees IOVAs, never physical addresses.
* `Interrupt`: a kernel-owned MSI-X vector bound through an interrupt-remapping entry (Section 2.6). Delivery posts to the driver's ring and notification word. The driver never installs an IDT entry. **Storm control:** if a vector fires more than 50,000 times per second, the kernel masks it, posts `IRQ_STORM` to the driver's ring, and unmasks only on `DEV_IRQ_ACK`.
* `PortIo`: only I/O ranges inside the device's own I/O BARs, or ranges the manifest declares for a legacy device when policy allows. Implemented through the per-process I/O permission bitmap in the TSS.
* `DeviceFunction`: the control handle for `DEV_*` operations (Section 6.1).

**Mediated PCI configuration space.**

* Reads: any offset in the standard header and capability chains, returned through `DEV_CFG_READ`.
* Writes: **denied** from the driver. The kernel owns Bus Master Enable, BAR programming, MSI/MSI-X, ACS, AER, SR-IOV and power state. The driver can ask for `DEV_SET_POWER` and `DEV_FLR`.
* Exception: if the manifest has a `REQ_CFG_WRITE(offset, len)` record, writes are allowed only inside a vendor-specific capability (ID `0x09`) of that device.
* AML accesses to the configuration space of a Tier 2-bound device go through the same mediation.

**Hard caps (kernel-enforced regardless of policy).**

| Resource | Cap |
|---|---|
| `DmaBuffer` total | 4 GiB per driver (policy default 256 MiB) |
| MSI-X vectors | `min(device table size, 64)` |
| BARs | only BARs of devices in the driver's IOMMU group |
| Port ranges | only inside the device's I/O BARs (or declared legacy ranges when policy allows) |
| Processes per IOMMU group | 1 |

**Binding algorithm.**

1. The PnP manager enumerates a device. An in-tree Tier 1 match wins. Admin policy can blacklist the Tier 1 driver for a device, which makes the device eligible for Tier 2.
2. `driverd` finds matching manifests in the driver images under `/drivers/` on the root volume (Section 6.6), discards images rejected by the digest allow-list policy (Section 6.6), and picks the most specific match (vendor+device+subsystem, then vendor+device, then class).
3. The kernel checks prerequisites (below). If any fail, binding is refused and the reason is logged and exposed through `SYSINFO`.
4. `driverd` spawns the driver process with no device capabilities and calls `DEV_GRANT` (needs the `DriverSupervisor` capability). The kernel validates the request and then: puts the device into a blocking IOMMU domain, resets it, programs BARs, creates the grants.
5. The driver starts. Bus Master Enable stays **clear** until the driver's first `DEV_DMA_ALLOC` or an explicit `DEV_ENABLE_DMA`.

**Isolation prerequisites (all required).**

* The IOMMU is present and enabled, and interrupt remapping is enabled.
* The device's IOMMU group (Section 2.6) can be computed and ACS is effective, or the whole group binds to one driver process.
* The device is not a bridge, a host bridge, or the IOMMU itself.
* ATS, PRI and PASID are disabled on the device, and Direct Translated P2P is not enabled on upstream ports.

**Containment and restart.** A crashed, killed or hung Tier 2 driver is a normal process failure. The kernel: blocks the IOMMU domain, quiesces the device (FLR where supported, else secondary bus reset when safe), invalidates the IOTLB, revokes capabilities, then `driverd` restarts it. Backoff is `min(100 ms * 2^n, 30 s)`; after 5 crashes within 10 minutes the driver is `QUARANTINED` until reboot or admin action.

**Block-device providers (Tier 2).** A Tier 2 driver for a block controller (for example the Tier 2 build of the NVMe driver) exports the service UUID `BLOCK_PROVIDER_V1` and calls `BLKDRV_REGISTER` once per namespace with the geometry: logical block size, block count, maximum transfer size, and flags (volatile write cache, `FUA`, discard). The kernel creates the matching `BlockDevice` object in the `blk` router. Requests reach the driver as completions of buffers it posted with `BLKDRV_RECV`. Each is a fixed `BlkReq` (`op`, `lba`, `nblocks`, `tag`, and an IOVA list for the data that the kernel built from the request's `Region` and the device's IOMMU domain, with only the direction the request needs). The driver programs the device and answers with `BLKDRV_COMPLETE(tag, status)`. The driver never sees user memory, only IOVAs. The `blk` router applies the timeout rule of Section 5.5: a request completes to its submitter only after the command completed, the driver reported it aborted, or the kernel blocked the device's IOMMU domain.

**Hot-removal.** A device can vanish without warning (hot-unplug, link loss). The kernel detects it from the ACPI hotplug `Notify`, from a PCIe link-down or presence-detect event, or from configuration reads that return all ones. It then marks the device `GONE`, blocks its IOMMU domain, and replaces every kernel and driver mapping of its BARs with a shared scratch page that initially reads `0xFF` (writes land in the scratch page, so a later read may return them). It completes in-flight requests with `-ENODEV`, and calls Tier 1 `detach(device_gone = true)` or posts `DEVICE_GONE` to the Tier 2 driver's ring and revokes its capabilities. A Tier 1 driver MUST tolerate all-ones register reads between the removal and its `detach`. ASPM and link power states stay as the firmware set them in **[M1]**.

**Performance.** Tier 2 pays a privilege transition (and CR3 view switch when KPTI is on) per doorbell. Batching and polled mode (Section 6.1) amortize it. Tier 2 is expected to be slower than Tier 1 for the same device; the tier choice is a trust decision first. The NVMe driver is built in both forms to measure the cost (Section 11).

**No IOMMU, or Tier 2 refused.** Tier 2 drivers refuse to bind and the log tells the user to enable VT-d/AMD-Vi in firmware. In a VM without a virtual IOMMU, only Tier 1 drivers load (virtio is Tier 1). A developer override `aero.iommu_override=1` lets Tier 2 bind without protection, prints a banner at boot and at every Tier 2 bind, and sets `T_IOMMU_OVERRIDE`. It is never a policy setting. Reduced-trust modes (Tier 2 without DMA at all) are **not offered**; a Tier 2 driver with unrestricted DMA is effectively Tier 1.

### 2.6 IOMMU Boundary (hardware-enforced)

1. **Enabling order** (VT-d): queued invalidation, then interrupt remapping (with EIM when x2APIC is in use), then DMA translation. AMD-Vi uses its equivalents (command buffer, device table, interrupt remapping table). If the firmware left DMA translation enabled (pre-boot DMA protection, or a previous kernel), the kernel first performs the early DMA quiesce of item 2, then disables translation (VT-d `GCMD.TE`, AMD-Vi `IommuEn`), discards the firmware's tables, and continues in the order above. Devices named by `RMRR` or unity-map entries keep identity mappings of those ranges only.
2. **Early DMA quiesce.** Before enabling translation, the kernel clears Bus Master Enable on every PCI **endpoint** (type 0 header) except devices named in a `RMRR`/unity-map entry or the early console. It does **not** clear bridges, since that would block forwarded DMA from downstream devices that are exempt.
3. **Domains.** One DMA domain per IOMMU group. Every device, including Tier 1, gets a translated domain. Identity (passthrough) domains are not used. Page sizes 4 KiB, 2 MiB and 1 GiB are used when a mapping is aligned.
4. **IOVA space.** Per-domain allocator. Never allocated: IOVA `0x0`-`0xFFFF` (null-DMA guard), `0xFEE00000`-`0xFEEFFFFF` (MSI window), and any RMRR range of the device.
5. **IOMMU groups.** Devices not separable by ACS (no ACS between them, conventional PCI behind a bridge, multifunction devices without ACS) form one group. Required ACS bits on downstream ports: Source Validation, Translation Blocking, P2P Request Redirect, P2P Completion Redirect, Upstream Forwarding. All devices in a group bind to one Tier 2 process, or the group is Tier 1 only. Devices that isolate their functions without advertising ACS may be listed in a reviewed quirk table (`acs_quirks.cpp`); the default is no quirk.
6. **Interrupt remapping is mandatory** for any Tier 2 device. The kernel programs MSI-X messages itself against remapping-table entries with Source-ID verification (VT-d `SVT=01`, `SQ=00`, `SID` = device requester ID). A driver cannot make its device raise arbitrary vectors. Once interrupt remapping is enabled, the kernel also configures the IOMMU to block compatibility-format (non-remappable) interrupt requests, because those carry the target vector in the message and would bypass the table.
7. **Strict invalidation.** Unmapping completes only after the IOTLB invalidation (queued invalidation with a wait descriptor) completes. Deferred or lazy invalidation is **never** used. Mappings are long lived (registered regions, Section 4.3), so the invalidation rate is low.
8. **Firmware regions.** `RMRR` (Intel) and unity maps (AMD) are honored so firmware-owned DMA (legacy USB, GPU, management engines) keeps working.
9. **External-facing ports.** Devices behind ports flagged external-facing (ACPI `ExternalFacingPort` property, Thunderbolt/USB4 roots) are **untrusted**: Tier 2 only, ATS off, never bound to Tier 1 when hot-plugged.
10. **Fault handling.** Violations are not synchronous CPU exceptions. VT-d records faults in its fault recording registers; AMD-Vi writes its event log. Both raise an MSI. The kernel handler reads the record, matches the PCIe Source ID to a driver, and quarantines it: block DMA, revoke capabilities, schedule restart. More than 100 faults per second from one Source ID quarantines immediately and skips the restart backoff.
11. The IOMMU constrains **device** accesses only, not CPU accesses by driver code.

### 2.7 System Services (Tier S) **[M1]**

* CPL 3 processes started by `init` (through `spawnd`) from the initrd, each with exactly the capabilities `boot.policy` lists. `init` and `spawnd` themselves are created by the kernel (Section 0.3).
* `driverd` holds `DriverSupervisor`. `spawnd` holds the capability to receive spawn requests and returns validated mapping plans; it holds no device, block or service-registration capability. Each `storaged` instance holds `BlockDevice` capabilities only for the disks of its own volume class (Section 5.1) and a service name registration. `consoled` holds `ConsoleDevice` (Section 7.5). `init` also holds `PowerAuthority` and `ClockAuthority` and passes `LogReader` to the tools that need it, each as `boot.policy` lists. `netd` **[M2]** holds the NIC's frame-ring capability.
* A compromised Tier S service is bounded by its capabilities: for `storaged`, the block devices it holds (it can corrupt its volumes; it cannot touch kernel memory or other processes).
* Tier S processes are ordinary preemptible CPL 3 processes. They are in the TCB for the data they handle, not for kernel integrity.

### 2.8 Speculative-execution mitigations and kernel taint

Mitigations are table-driven: `mitigation_table.cpp` maps CPU vendor, family, model, stepping and `IA32_ARCH_CAPABILITIES` bits to the set below. The table is data, updated as vendors publish guidance.

| Issue | Mitigation | Detection / rule |
|---|---|---|
| Meltdown | KPTI (Section 2.1) | On unless `ARCH_CAPABILITIES.RDCL_NO = 1`, or vendor is AuthenticAMD or HygonGenuine. `aero.kpti=auto|on|off`; `off` on a vulnerable CPU sets `T_KPTI_OFF` |
| Spectre v1 | `array_index_nospec()` on every user-controlled index (ring head/tail math, handle index, opcode and syscall dispatch) | Always |
| Spectre v2, kernel | eIBRS if `ARCH_CAPABILITIES.IBRS_ALL`; else retpoline thunks (the `__x86_indirect_thunk_<reg>` bodies are patched at boot) plus RSB fill on context switch | Always |
| Spectre v2, cross-process | `IBPB` when a CPU switches from a thread of one **trust group** to a thread of a different group (Section 6.7); never between threads of one group | Always |
| Speculative Store Bypass | SSBD, per process, opt-in via `PROC_SET_SSBD` | Default off |
| MDS / TAA / MMIO stale data / RFDS | `VERW` before returning to CPL 3 | When `MD_CLEAR` is present and the matching `*_NO` bits are 0 |
| L1TF | PTE inversion for non-present PTEs, always applied (no runtime cost) | On Intel when `ARCH_CAPABILITIES.RDCL_NO = 0` |
| Cross-thread attacks (MDS, L1TF and others the table flags) | SMT policy: `aero.smt=on` (default) or `aero.smt=off` | A CPU the table flags as SMT-unsafe, with SMT on, sets `T_SMT_UNSAFE`. `aero.smt=off` brings up one thread per core and clears the condition |
| Retbleed / SRSO (AMD) and later | Per the mitigation table | Table-driven |

`aero.mitigations=auto|off`. `off` sets `T_MITIGATIONS_OFF`.

**Taint mask** (`SYSINFO` exposes it; the boot banner prints any set bit):

| Bit | Name | Set when |
|---|---|---|
| 0 | `T_INSECURE_BOOT` | stub built with `AERO_DEV_BOOT=1` |
| 1 | `T_MITIGATIONS_OFF` | `aero.mitigations=off` |
| 2 | `T_IOMMU_OVERRIDE` | `aero.iommu_override=1` |
| 3 | `T_KPTI_OFF` | KPTI off on a vulnerable CPU |
| 4 | `T_WEAK_ENTROPY` | no hardware entropy source |
| 5 | `T_TIER1_FAULTED` | any Tier 1 abort-and-restart happened (informational event marker, not a guarantee-off bit) |
| 6 | `T_FIRMWARE_BUG` | AML method abort or denied operation-region access happened (informational event marker, not a guarantee-off bit) |
| 7 | `T_SECURE_BOOT_OFF` | `BootInfo.flags.secure_boot == 0`; A5 coverage and anti-rollback depend on Secure Boot |
| 8 | `T_NO_SMEP` | CPU lacks SMEP, or it could not be enabled |
| 9 | `T_NO_SMAP` | CPU lacks SMAP, or it could not be enabled |
| 10 | `T_SMT_UNSAFE` | SMT is on while the mitigation table flags the CPU as SMT-unsafe |

### 2.9 Locking rules

* All Core locks are spinlocks. Locks taken from IRQ context use the IRQ-saving variant.
* **Order** (acquire lower numbers first): 1 process table, 2 per-process handle table, 3 address-space (VMA tree and page tables), 4 per-ring lock, 5 IOMMU domain, 6 per-CPU run queue, 7 page-allocator zone, 8 log buffer.
* No lock is held across `co_await`, across a blocking call, or while calling into Tier 1.
* NMI and #MC handlers take no locks. They write to per-CPU lock-free buffers (`nmi_log`), and panic output breaks the log and console locks before printing, so a panic never waits on a lock held by the code it interrupted.
* Debug builds run a lock-order checker (`lockdep-lite`) that panics on a violation. Release builds compile it out.
* Per-CPU data is accessed through `PerCpuGuard` (disables preemption). The scheduler's suspend hook **asserts the guard depth is 0** at every `co_await`, in all build types, because a coroutine may resume on a different CPU.

### 2.10 Machine checks and panic

* **Setup.** `CR4.MCE` is set when `MCG_CAP` reports MCA support, and every bank's control register is enabled.
* **#MC (IST3).** The handler takes no locks, reads `MCG_STATUS` and every bank's `MCi_STATUS`, and decodes them into `nmi_log`. Any uncorrected error (`UC` set with `VAL`) panics, whether it came from kernel or user mode, because **[M1]** has no recovery path. Recovery from action-required errors (poisoned user pages) is **[M3]**.
* **Corrected errors.** They arrive by CMCI (vector `0xE0`) when `MCG_CAP` has `MCG_CMCI_P`, else by polling every 5 s. They are counted per bank and logged under the rate limit of Section 3.8. A bank that reports more than 100 corrected errors in a minute has its CMCI disabled and is polled once per second, and the kernel logs that once. Corrected errors set no taint bit.
* **Panic sequence.** The first CPU to panic takes a global panic flag. A second panic, including one inside the panic path, prints one line to the serial port and halts that CPU. The panicking CPU stops the others (IPI `0xF4`, then an NMI IPI after 100 ms), prints the reason, registers, a backtrace and the last 64 kernel log lines to serial and framebuffer, then acts on `aero.panic`: `halt` (the default) leaves every CPU in `cli; hlt` so the screen stays readable, and `reboot:<n>` waits `n` seconds and resets as in Section 3.5.
* **No persistence in M1.** The kernel has no place to keep a crash record across a reset: it never uses Runtime Services and does not mount the ESP. Persistent crash records through ACPI ERST/APEI are **[M3]**.
* **Triple faults** and CPU shutdown states are not recoverable; the platform resets.

---

## 3. SMP, Interrupts & Platform Services

### 3.1 SMP Bring-Up

* **Discovery.** The BSP enumerates cores from the MADT (xAPIC or x2APIC entries). `MAX_CPUS = 1024`; extra CPUs are ignored with a log line.
* **One AP at a time [M1]** (parallel bring-up is **[M2]**). For each AP the BSP: writes the `TrampolineData` fields below, sends INIT (level assert), waits 10 ms, sends SIPI with vector `trampoline_phys >> 12`, waits 200 µs, sends a second SIPI, then waits up to 100 ms for `ready`. If `ready` never appears, the CPU is marked failed, logged, and bring-up continues. When the BSP is in x2APIC mode it uses ICR MSR writes.
* **Trampoline page layout** (`trampoline_phys`, below `0xA0000`):

| Offset | Content |
|---|---|
| `+0x000` | 16-bit real-mode entry (SIPI target) |
| `+0x080` | 16-bit real-mode **resume** entry for S3 (Section 3.6) |
| `+0x200` | Temporary GDT: null, 32-bit code, 32-bit data, 64-bit code (L=1) |
| `+0xE00` | `u32 low_pml4_phys`, `u64 ap_entry_va`, `u64 ap_stack_top`, `u32 cpu_index`, `u32 apic_id`, `u32 ready` |

* **Low page tables** (the 3 pages at `low_pt_phys`, below 4 GiB): `PML4`, one `PDPT`, one `PD`. `PML4[0]` → `PDPT` → `PD` identity-maps `[0, 1 GiB)` with 2 MiB pages. `PML4[256..511]` are copies of the kernel's upper-half PML4 entries. All upper-half PDPTs are populated at `vm_init`, so the copy stays valid for the lifetime of the system; this is what makes the AP stack (in the kernel-stacks region) and the higher-half entry reachable.
* **AP path.** An AP starts in 16-bit real mode. The stub: loads the temporary GDT, sets `CR0.PE`, enables `CR4.PAE`, loads `CR3` with `low_pml4_phys` (a 32-bit value, which is why the tables are below 4 GiB), sets `EFER.LME` and `EFER.NXE` (the low tables and the copied upper-half entries use NX bits, so `NXE` must be on before paging is enabled), sets `CR0.PG`, executes a far jump to the 64-bit code segment, loads RSP from `ap_stack_top`, and jumps to `ap_entry_va`.
* **`ap_entry`** (higher half): switch `CR3` to the idle process's kernel view; load the CPU's GDT/IDT/TSS; set GS base and per-CPU data; program the BSP's MTRR snapshot into this CPU (the **MTRRs** bullet below); enable the hardening set (Section 2.1); enable the LAPIC (x2APIC if the BSP did); run the TSC check below; store `ready = 1` with release semantics; enter the scheduler.
* **TSC check.** The BSP and AP exchange `RDTSCP` readings over 10 rounds. If skew exceeds 1 µs after correcting through `IA32_TSC_ADJUST`, the TSC is marked unreliable (`TimePage.flags.TSC_UNSTABLE`) and the monotonic clock falls back to the HPET or ACPI PM timer.
* **MTRRs.** The BSP snapshots the fixed and variable MTRRs and `IA32_MTRR_DEF_TYPE` at boot and never changes them afterwards. Every AP programs that snapshot in `ap_entry` with the architectural sequence (disable caching in `CR0`, `WBINVD`, write the registers, flush the TLB, re-enable caching), because all CPUs must have identical MTRRs. S3 resume restores the snapshot the same way (Section 3.6). A CPU without MTRR support (`CPUID.1:EDX[12] = 0`) skips this. PAT (Section 2.1) selects memory types for kernel mappings, and the firmware-set MTRRs are the baseline underneath.
* The trampoline page and the low page tables stay reserved **permanently** (`Trampoline` and `LowPageTables` in Section 1.5) so APs can restart on resume.

### 3.2 Interrupts

The legacy 8259 PIC is remapped to vectors `0x20`-`0x2F` and then fully masked, so spurious PIC interrupts cannot alias a CPU exception. Interrupts flow through LAPIC and I/O APIC; high-throughput devices use MSI/MSI-X steered to specific cores. Interrupt remapping (Section 2.6) is used whenever the IOMMU supports it.

| Vector | Use |
|---|---|
| `0x00`-`0x1F` | CPU exceptions |
| `0x20`-`0x2F` | Remapped PIC (masked, spurious only) |
| `0x30`-`0xDF` | Dynamic: I/O APIC GSIs, MSI, MSI-X. Allocated per CPU |
| `0xE0` | CMCI (corrected machine-check interrupt, Section 2.10) |
| `0xE1`-`0xEF` | Reserved |
| `0xF0` | LAPIC timer |
| `0xF1` | Reschedule / wake IPI |
| `0xF2` | TLB shootdown IPI |
| `0xF3` | Call-function IPI |
| `0xF4` | Panic / stop IPI |
| `0xFE` | LAPIC error |
| `0xFF` | Spurious |

The LVT PMI is configured with NMI delivery for the NMI watchdog, so it uses no vector.

The kernel applies MADT Interrupt Source Override entries when routing ISA interrupts (PS/2 IRQ1 and IRQ12, serial IRQ3 and IRQ4, RTC IRQ8). Each maps a bus IRQ to a GSI with its own polarity and trigger mode, and an ISA IRQ with no override is identity-mapped, edge-triggered and active-high. MADT Local APIC NMI entries configure `LINT0` and `LINT1`. A malformed or contradictory override is ignored and logged.

* **TLB shootdown.** Each address space has a 64-bit `tlb_gen` and a mask of the CPUs that currently have it loaded. Each CPU's ASID-cache entry records the `tlb_gen` its PCIDs were last synchronized to. A mapping change increments `tlb_gen` and sends IPI `0xF2` only to CPUs in the loaded mask. They flush and record the new generation, and the change completes only after every target acknowledges (the sender waits at most 1 ms per CPU and then panics with that CPU's state, because a CPU that never acknowledges is a kernel bug). A CPU that is not running the address space, including an idle CPU that still caches its PCIDs, is not interrupted: when it next switches to that address space it compares generations and, if its copy is behind, flushes both PCIDs of the ASID before running user code. For a change to user mappings the flush covers **both** the kernel and the user PCID (`INVPCID` individual-address for each when available, else a full flush of the ASID by a `CR3` write with the no-flush bit clear). A batch of more than 32 pages uses a full-ASID flush. For kernel-half mappings, which all address spaces share, the IPI goes to every online CPU, except that mappings that are only ever created (never changed or removed) need no shootdown.
* **IRQ budget:** an IRQ handler runs at most 20 µs, never allocates, never blocks; it enqueues an `IrqWork` node and returns.

### 3.3 Timekeeping

* **Monotonic clock:** the invariant TSC, calibrated from `CPUID` leaf `0x15` when the crystal frequency is reported, otherwise against the ACPI PM timer (HPET is an optional alternative reference). When `TSC_UNSTABLE` is set (Section 0.5), the HPET or ACPI PM timer is the monotonic clock and the calibration reference.
* **Scheduler ticks:** LAPIC timer in TSC-deadline mode when available (and the TSC is stable), otherwise one-shot mode calibrated against the monotonic clock's reference (the TSC, or the HPET/ACPI PM timer when the TSC is unstable).
* **TimePage [M1].** A read-only page mapped into every process (address in `AT_AERO_TIMEPAGE`):

```cpp
struct TimePage {
    uint32_t seq;            // odd while the kernel updates
    uint32_t flags;          // bit0 TSC_UNSTABLE
    uint64_t tsc_base;
    uint64_t ns_base;        // monotonic ns at tsc_base
    uint32_t mult, shift;    // ns = ns_base + (uint64_t)(((unsigned __int128)(tsc - tsc_base) * mult) >> shift)
    uint64_t wall_ns_base;   // wall-clock ns at ns_base
};
```

  The product is computed in 128 bits, so no TSC delta can overflow it. The libc reads the TSC with `RDTSCP` (or `LFENCE; RDTSC`) so the read cannot be hoisted above the first `seq` load, loads `seq` with acquire ordering and the other fields with relaxed loads, issues an acquire fence, re-reads `seq`, and retries on mismatch. The kernel refreshes the page at least once per second and on every step or frequency change. `wall_ns_base` is wall time at `ns_base`, so wall time is `wall_ns_base + (ns - ns_base)`. If `TSC_UNSTABLE` is set it uses the `TIME_NOW` ring operation instead. `clock_gettime` needs no syscall in the normal case.

### 3.4 ACPI & the Embedded AML Interpreter

* **Static tables parsed:** `MADT`, `MCFG`, `FADT`, `FACS`, `DMAR`/`IVRS`, `SRAT`, `SLIT` (optional), `HPET` (optional). `DSDT`/`SSDT`s go to the AML interpreter.
* **Library:** uACPI (MIT licensed). ACPICA is not used. License terms are rechecked at integration. The kernel supplies the OS-services layer: physical memory mapping, port/MMIO/PCI-config access, mutexes, events, timers and stalls, SCI interrupt registration, logging.
* **Execution context.** The interpreter runs in a **dedicated preemptible kernel thread with its own stack**. Other contexts queue requests to it. Per-method time limit: 5 s (10 s for `_PTS` and `_WAK`). An overrun aborts the method, logs it and sets `T_FIRMWARE_BUG`.
* **Uses:** `_PRT` routing for non-MSI devices, `_CRS`/`_PRS`, `_STA`/`_INI`, the Embedded Controller, battery/AC/thermal objects, GPE and SCI handling (power button, lid), `_S5`.
* **`_OSI` and `_OS`.** `_REV = 2`. `_OS` returns `"Microsoft Windows NT"`. `_OSI` answers true for uACPI's default non-vendor interface set up to `"Windows 2015"`, and false for every `"Linux"` and `"FreeBSD"` string. Per-machine quirks go in a table, not in code.
* **`_OSC`.** The kernel evaluates `_OSC` on each PCI host bridge and requests no control bits beyond the mandatory PCI Express capability-structure control. Hotplug is therefore ACPI-driven in **[M1]**: the firmware raises a `Notify`, the AML thread forwards it to the PnP manager, and a newly appeared device is placed in its IOMMU domain before bus mastering is enabled (Section 2.6). Native PCIe hotplug and AER are **[M2]**.
* **Operation Region policy.** AML is trusted-but-buggy. `SystemMemory` regions are checked against the physical memory map and denied if they overlap `Usable`, `KernelImage`, `BootInfoData`, `Initrd`, `Trampoline` or `LowPageTables` memory, IOMMU register blocks, the LAPIC page (`0xFEE00000`-`0xFEE00FFF`), any I/O APIC base from the MADT, the ECAM windows listed in `MCFG` (configuration space is reachable only through `PCI_Config`), or any BAR of a device bound to a Tier 1 or Tier 2 driver. `SystemIO` regions are denied if they cover ports `0xCF8`-`0xCFF` (the legacy configuration mechanism, which would bypass the same mediation) or an I/O BAR of a device bound to a Tier 2 driver. `PCI_Config` access to a Tier 2-bound device uses the mediation in Section 2.5. Denials are logged and set `T_FIRMWARE_BUG`.
* **Enumeration:** ACPI-enumerated devices (PNP IDs) feed the same PnP manager and follow the same tier rules as PCI devices.
* **Thermal.** The AML thread evaluates `_TMP` for each thermal zone every 5 s. On a `_CRT` trip it asks `init` for an emergency orderly shutdown (Section 3.7). If `init` has not begun the shutdown within 5 s, the kernel runs the forced path of Section 3.7. `_HOT`, `_PSV` and active cooling (`_AC0` and so on) are **[M2]**.
* **Idle and frequency.** An idle CPU executes `MWAIT` at the C1 hint when `MONITOR/MWAIT` exists, else `HLT`; deeper C-states from `_CST` are **[M2]**. **[M1]** never programs `IA32_PERF_CTL`, `IA32_HWP_*` or `IA32_ENERGY_PERF_BIAS`, so frequency stays as the firmware and the hardware governor leave it. A cpufreq policy is **[M2]**.

### 3.5 Wall Clock, Reset & Power (replacing UEFI Runtime Services)

* **Wall clock.** Read the CMOS RTC (ports `0x70`/`0x71`). Wait for update-in-progress to clear, read twice until two reads match. Honor the data-mode bits in status register B (BCD vs binary, 12 vs 24 hour). Century comes from the FADT century register if present, otherwise `20xx`. The RTC is assumed UTC unless `/etc/aero/time.conf` says `rtc=local`. If the FADT says there is no CMOS RTC, use the ACPI Time and Alarm device or network time.
* **Reboot.** After the orderly sequence of Section 3.7, in order: FADT `RESET_REG`/`RESET_VALUE`; PCI reset via port `0xCF9`; keyboard-controller pulse; deliberate triple fault.
* **Power off.** After the orderly sequence of Section 3.7, ACPI S5: through the AML thread, evaluate `_PTS(5)` and `_GTS(5)` when they exist (many platforms need them to power off), evaluate `_S5`, then write `SLP_TYP | SLP_EN` to PM1a/PM1b control.

### 3.6 Suspend to RAM (S3) **[M2]**

S4 is **[M3]**. S3 sequence, in order:

1. Freeze userland threads (stop scheduling them).
2. Set the `QUIESCE` flag on every RingPair; wait for in-flight requests to complete or time out (default 3 s, then fail the requests with `-EINTR`).
3. Call Tier 1 `suspend(S3)` hooks in reverse bind order. Tier 2 drivers are torn down exactly as in Section 2.5 containment (resume restarts them).
4. Evaluate `_PTS(3)` and `_GTS(3)` through the AML thread.
5. Offline the APs (park them in `HLT` with interrupts disabled).
6. Save BSP context: GDT/IDT/TSS pointers, `CR0/CR3/CR4`, `EFER`, `STAR/LSTAR/FMASK`, `PAT`, GS bases, LAPIC and I/O APIC state, MTRRs.
7. Set the FACS `Firmware_Waking_Vector` to `trampoline_phys + 0x80` and write `SLP_TYP | SLP_EN` for S3.

On resume, firmware enters the real-mode resume entry. It reuses the AP path (temporary GDT, low page tables, long mode) and jumps to `resume_bsp_va`, which: restores BSP context; **reprograms the IOMMU (translation tables, interrupt remapping) before any device DMA is re-enabled**; restarts APs through the trampoline; re-syncs the TSC and re-reads the RTC to compute the sleep duration; runs Tier 1 `resume()` hooks in bind order; evaluates `_WAK(3)`; restarts Tier 2 drivers; thaws userland.

### 3.7 Orderly shutdown and reboot **[M1]**

Power-off and reboot go through one sequence so the filesystem is left clean. `init` starts it with the `SHUTDOWN` opcode (needs `PowerAuthority`). The power button (SCI) and a `_CRT` trip deliver an event to `init` over the `power/events` service, and `init` calls `SHUTDOWN`.

1. **Userland.** `init` sends `SIGTERM` to every process it started, in reverse start order, waits up to 5 s, then sends `SIGKILL`.
2. **Filesystems.** The kernel sends `QUIESCE` to every `storaged` instance. Each instance finishes outstanding I/O, issues the equivalent of `FSYNC` for open files, checkpoints the log, writes the XFS unmount record and flushes the device (15 s limit). A timeout is logged and does not stop the sequence.
3. **Drivers.** Tier 1 `detach()` hooks run in reverse bind order, and Tier 2 drivers are torn down as in Section 2.5.
4. **Devices.** Bus Master Enable is cleared on every PCI endpoint. The IOMMU stays enabled until the platform resets.
5. **CPUs.** The APs are parked.
6. **Platform.** Reset, or ACPI S5 with `_PTS(5)` and `_GTS(5)` (Section 3.5).

If `init` is dead or silent, the kernel runs steps 2-6 itself 30 s after a power-button event, or at once after a `_CRT` escalation. A panic does not run this sequence.

### 3.8 Kernel log **[M1]**

* **Buffer.** A 1 MiB ring of fixed-size records (sequence number, CPU, level 0-7, source tag, text of up to 240 bytes). When it is full, the oldest records are overwritten and the loss is counted. Records at or below `aero.loglevel` are also mirrored to serial.
* **Rate limit.** Each source tag (a driver instance, a process ID or a kernel subsystem) has a token bucket of 10 records per second with a burst of 50. Dropped records are replaced by one summary record per second giving the count. Only the kernel writes to the log, so a Tier 2 driver or a userland process cannot flood it.
* **Reading.** `LOG_READ` (Section 6.8) returns records from a caller-supplied sequence number and needs a `LogReader` handle, which `boot.policy` gives only to `consoled` and to the administrative tools `init` starts.
* **Panic.** The panic path reads the buffer without taking locks (Section 2.10).

---

## 4. Memory Model & Allocators

No single global heap lock. Each execution context owns its allocation state. Locks are not eliminated: the page allocator and cross-context frees still synchronize, but rarely and lock-free where possible.

### 4.1 Physical memory

* **Frame table.** `struct Page` (32 bytes) per 4 KiB frame: flags, refcount, pin count, buddy order, NUMA node, owner tag. Stored in the frame-table region (Section 2.2).
* **Zones.** `ZONE_DMA32` (below 4 GiB) and `ZONE_NORMAL`, per NUMA node. The first 1 MiB is never allocated. NUMA: `SRAT` is parsed. **[M1]** allocates node-local first with no balancing; with no `SRAT`, everything is node 0.
* **Buddy allocator.** Orders 0-10 (4 KiB to 4 MiB) with one IRQ-safe spinlock per zone.
* **Per-CPU magazines.** Each CPU holds two order-0 magazines of 32 pages (loaded and previous). Refill and drain move 32 pages under one zone-lock acquisition.
* **Reclaim.** `BootReclaim` and `BootInfoData` memory are released together, after `vm_init` has finished and the kernel has left the boot stack (Section 1.7). `Initrd` is released after `spawnd` has loaded all Tier S images listed in `boot.policy`.
* **Zeroing.** A page is zeroed before it is first mapped into any CPL 3 address space, before it becomes a `DmaBuffer` or is mapped into an IOMMU domain, and before the allocator hands it to a new Tier 1 `DriverArena`. Demand-zero faults take pages from a pool that idle CPUs zero in advance, and fall back to zeroing in the fault path. Kernel heap allocations (`kmalloc`, `kvmalloc`, slab objects) are zeroed on allocation in all builds, with no switch to turn that off. Code that handles keys or credentials also calls `secure_zero` before it frees the memory.

### 4.2 Kernel heap

* `kmalloc` size classes: 16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096 bytes. Larger requests use `kvmalloc` from the kernel virtual-allocation region.
* Per-CPU slab caches with a lock-free fast path guarded by `PerCpuGuard` (disables preemption). Nothing allocates from IRQ context (Section 2.3). Slab metadata is out of line.
* Coroutine frames (`promise_type::operator new`) use per-CPU slabs. A frame freed on a different CPU than it was allocated on goes through the remote-free path (Section 4.4).
* Tier 1 drivers do not call `kmalloc`. They use `RuntimeAlloc` and their `DriverArena` (Section 2.4).
* A failed allocation in a non-fallible Core path panics. Fallible paths return `-ENOMEM`.

### 4.3 Userland virtual memory and registered regions

* **VMAs** are kept per process in an augmented balanced tree. **[M1]** supports anonymous private memory only: demand-zero, guard pages, `MEM_MAP`/`MEM_UNMAP`/`MEM_PROTECT`. W^X is enforced: a mapping is never both writable and executable. `MEM_PROTECT` may change RW to RX (or back) in one call, because the result never includes both; adding `X` requires removing `W` in the same call. `MEM_MAP` accepts a best-effort `HUGE` flag (2 MiB pages from buddy order 9, silent fallback to 4 KiB); registered regions over huge pages get 2 MiB IOMMU mappings (Section 2.6).
* **No copy-on-write in [M1]** (there is no `fork`, Section 7.3). Private file mappings with COW are **[M2]**.
* **Registered regions.** `REGION_REGISTER(addr, len, flags)` faults in and **pins** the pages (pin count in `struct Page`), marks the VMAs `VM_PINNED`, and returns a `Region` handle. While pinned, `MEM_UNMAP`, `MEM_PROTECT` and remap on the range return `-EBUSY`. Regions are `VM_DONTCOPY` and are not inherited by spawned processes. Only anonymous private memory can be registered **[M1]**.
* **DMA direction.** `REGION_REGISTER` flags: bit 0 `DEV_READ` (a device may read the region, as for a disk write or a network transmit), bit 1 `DEV_WRITE` (a device may write it, as for a disk read or a network receive), bit 2 `ARENA` (the region may serve as an argument arena). A region with neither device bit is never mapped into an IOMMU domain. IOMMU mappings use exactly the direction bits the request needs, so a `READ` needs `DEV_WRITE`, a `WRITE` needs `DEV_READ`, and a derived grant can only clear bits. The `READ` and `WRITE` rights on the `Region` handle govern CPU-side use and are independent of these bits.
* **Zero-copy requires a registered region.** The first time a device uses a region, the kernel allocates IOVAs from that device's domain and maps the region once (Section 2.6). The mapping is cached on the region and removed at `REGION_UNREGISTER`, process exit, or device removal. Unregistered buffers are **copied** through a kernel-owned bounce pool (`DmaBuffer` pool); they are never mapped for DMA.
* **Teardown order (normative):** unmap IOVA → wait for IOTLB invalidation → unpin → free. Pages are never freed or reused while an IOMMU mapping may still reference them. Teardown first waits for in-flight operations holding a reference to the region.
* **Limits.** Per-process `max_pages` (default 4 GiB) is enforced on `MEM_MAP` and `REGION_REGISTER`; exceeding it returns `-ENOMEM`. Further limits are in Section 4.5. An OOM killer is **[M2]**.

### 4.4 Userland allocator (libc shim)

```
        malloc / free / realloc / aligned_alloc  (application)
                              |
                      +----------------+
                      | AeroBSD libc   |
                      +----------------+
                              |
      +-----------------------+--------------------------+
      | size <= 64 KiB                                   | batch / arena API
      v                                                  v
+---------------------------+                +---------------------------+
| Per-thread slab allocator |                |        Linear arena       |
| size classes + free lists |                | bump pointer + reset      |
| + atomic remote free list |                +---------------------------+
+---------------------------+
              |  per-CPU page caches (kernel) -> global page allocator
```

* **Size classes:** four per power of two (spacing keeps internal waste at or below 25%), 16 B to 64 KiB. Above 64 KiB: direct `MEM_MAP`.
* **Per-thread slabs.** The owner thread allocates with no lock. Slabs refill from the kernel through `MEM_MAP`.
* **Remote frees.** A different thread frees an object by pushing it on the owner's slab **remote free list** with an atomic CAS (multi-producer). The owner drains the whole list with a single atomic **exchange** (single consumer), which avoids ABA. The pusher also sets a bit in the owner's `remote_pending` bitmask (one 64-bit word, one bit per size class). The owner checks that word with one relaxed load at every `malloc`/`free` and drains flagged classes.
* **Thread exit.** All of the thread's slabs are **orphaned**: moved to a global per-size-class orphan list. Remote frees to an orphaned slab still land on its remote list. Any thread that refills from the orphan list adopts the slab and drains it first.
* **Accepted limitation.** If the owner thread blocks forever and never allocates again, remote-freed memory stays unreclaimed. It is bounded by what that thread allocated.
* **Linear arenas.** Release is one store resetting the offset. Objects with destructors need explicit teardown first.
* **Compatibility.** `malloc`, `free`, `realloc`, `calloc`, `aligned_alloc` sit on these allocators. Request categorization uses thread identity and optional lifetime hints.

### 4.5 Resource limits **[M1]**

Every resource a userland process can create has a limit, so no single process can exhaust kernel memory or pinned RAM. Defaults are compile-time constants. Limits are inherited downward: a child's limit for each resource is the lower of its parent's limit and the value in its spawn request (Section 6.7), and a request that names no value gets the default below, capped by the parent's limit. `init` holds the system-wide limits, `boot.policy` gives each Tier S service its limits explicitly, and a child can never raise a limit. Exceeding a limit fails the request with `-ENOMEM` (memory) or `-EMFILE` (handles, rings, threads, processes).

| Resource | Per-process default | System-wide limit |
|---|---|---|
| Mapped pages (`max_pages`, includes pinned) | 4 GiB | none (RAM) |
| Pinned pages (registered Regions) | 1 GiB | 50% of `Usable` RAM at boot, shared with `DmaBuffer` and the bounce pool |
| Tier 2 `DmaBuffer` | The per-driver cap of Section 2.5 (policy default 256 MiB, hard cap 4 GiB). It is accounted to the driver, not to the 1 GiB pinned-page limit | Counts toward the 50% limit above |
| Regions | 1,024 | none |
| VMAs | 65,536 | none |
| Kernel-object charge (request slots, page tables, VMAs, handle table, ring memory, pipe buffers) | 64 MiB | none |
| Pending calls to one service | 64 per client process | 1,024 per service |
| Handles | 65,536 (Section 6.2) | none |
| RingPairs | 16 | none |
| Threads | 4,096 | `min(262,144, RAM / 64 KiB)` (each thread costs a 16 KiB kernel stack plus bookkeeping) |
| Child processes | 1,024 | `min(32,768, RAM / 256 KiB)` |
| Bounce pool | 1/16 of the pool per ring | Fixed at boot: RAM / 64, at least 8 MiB and at most 64 MiB |

These are the Revision 8 values (Appendix C item 19). Pinned memory is never over-committed: `REGION_REGISTER` and `DEV_DMA_ALLOC` fail rather than pin past either limit. **[M1]** has no OOM killer: fallible Core paths return `-ENOMEM`, and a user page fault that cannot be satisfied terminates the faulting process as if it had received `SIGKILL`. The kernel never kills a different process to free memory.

---

## 5. Storage & Filesystem: XFS v5

### 5.1 Architecture: who does what

| Component | Domain | Responsibility |
|---|---|---|
| NVMe driver | Tier 1 | Queues, PRP lists, interrupts. Exposes block devices to the `blk` router |
| `blk` router | Core Domain | Validates block requests (capability, LBA range, region bounds) and forwards them to the driver. No filesystem knowledge |
| `storaged` (one instance per volume class) | Tier S (CPL 3) | GPT parsing, XFS, path resolution, journal, metadata buffer cache, `FS_OP` handling |
| Applications | CPL 3 | Hold `File`/`Dir` handles and submit `READ`/`WRITE` on RingPairs |

**Decision: the filesystem is not in the kernel.** XFS parses on-disk metadata from untrusted media (attacker A4). Parsing it at CPL 0 would make fuzzing the only defence. `storaged` runs at CPL 3, so a parser bug costs its volumes, not kernel integrity.

**Instances.** The same `storaged` binary runs as one instance per volume class: a `fixed` instance for the internal disks that hold the root volume, and one `removable` instance per externally attached or hot-plugged disk (including every disk behind an external-facing port, Section 2.6 item 9). An instance holds `BlockDevice` capabilities only for its own disks, so a malicious filesystem image on a removable disk (A4) can compromise only the instance that parses it, never the root volume. `boot.policy` lists the binary once with an `instance_per_class` flag. `init` starts the `fixed` instance at boot, and starts a `removable` instance, with a `BlockDevice` capability for that one disk, when the PnP manager reports a new removable disk to it. The kernel delivers the `BlockDevice` handle of each newly discovered disk to `init` only, with `TRANSFER`, and `init` passes it to the right instance.

**Root volume.** The root volume is the partition named by `aero.root=PARTUUID=<guid>` on the command line (Section 1.9) if present. Otherwise it is the single partition on a `fixed` disk whose partition-type GUID is the AeroBSD root type (a constant generated once and kept in `libagpt/guids.h`). With no match, or with more than one, `init` prints the candidates to the console and halts the boot; it never guesses. `aero.rootflags=ro` mounts it read-only.

* `storaged` receives a `BlockDevice` capability for the whole disk. It parses the GPT (`libagpt`) and creates partition-range capabilities with `BLK_SLICE(dev, lba_base, lba_count)`. A slice can only narrow, never widen. The kernel checks every request's LBA range against the slice. GPT handling is strict: the primary header and entry array must pass their CRC32s, else the backup is used and the mismatch is logged; if both fail, the disk has no partitions. The protective MBR is not required, and **[M1]** never writes a GPT.
* **The XFS core library (`libaxfs`) performs no syscalls.** All I/O goes through an abstract `BlockIo` interface. This lets the same code run natively on Linux under fuzzers and unit tests.
* Path resolution happens once, at open, inside `storaged`, and produces a `File` handle. There is no per-I/O path parsing and no VFS layering.

### 5.2 XFS v5 implementation

* **Target:** v5 only (CRC-protected, self-describing metadata). v4 volumes are rejected at mount.
* **Provenance.** A from-scratch implementation written from the published on-disk format documentation, without copying Linux kernel source. Provenance and licensing are reviewed before the project calls it "clean-room" or BSD-licensed.
* **Metadata verification.** Every v5 metadata block carries CRC32C, the filesystem UUID, its own block number and owner/LSN, verified on read and generated on write. CRC32C uses the SSE4.2 `crc32` instruction when present (a general-register instruction, so it works under `-mgeneral-regs-only`; `storaged` is CPL 3 and may also use any instruction set) with a software fallback.
* **Allocation Groups.** Each AG has its own free-space and inode metadata and its own lock. Operations on different AGs run in parallel.
* **Extents.** On-disk B+ tree (XFS format) plus an in-memory extent cache laid out for cache locality.
* **Journaling.** Metadata changes go through the XFS write-ahead log (internal log only). Recovery replays a log item only if the item's LSN is newer than the LSN stored in the target metadata block. Log commit records are written with FUA, followed by a `FLUSH`. The log is a serialization point and uses batching and per-thread commit buffering.
* **Block sizes** 512 B to 64 KiB. Directory formats (shortform, block, leaf, node, btree) and attribute forks are handled; **[M1]** preserves attribute forks and frees them on inode deletion but does not expose extended attributes to applications (**[M2]**).
* **Counters.** After a log replay, or whenever the superblock is not marked clean, `storaged` recomputes the free-block, inode and free-inode counters from the AG headers before the first allocation (v5 volumes always use lazy superblock counters).
* **Access time.** **[M1]** does not update access times (`noatime`). `/etc/aero/mount.toml` may select `relatime` from **[M2]**.
* **Limits.** `NAME_MAX` 255 bytes, `PATH_MAX` 4096 bytes, at most 40 symbolic links followed per path. Names are byte strings; there is no Unicode normalization or case folding.
* **Corruption.** A metadata CRC or consistency failure on the write path shuts the volume down: every later operation on it returns `-EIO` until it is remounted, and a remount after corruption is read-only. A failure on read returns `-EINTEGRITY` for that object. Repair is external (`xfs_repair` on a host); there is no in-system `fsck`.
* **Not in M1.** Advisory file locks (`flock`, `fcntl`; **[M2]**, so those calls fail with `-ENOSYS`), `TRIM` and discard (**[M2]**), and at-rest encryption (none in M1 or M2; **[M3]** adds TPM-sealed secrets only).

### 5.3 Mount-time feature gating

At mount `storaged` reads the superblock feature masks:

| Condition | Result |
|---|---|
| Unknown **incompat** bit | Refuse mount. The log message names the bits |
| `needsrepair`, `meta_uuid`, `nrext64` set **[M1]** | Refuse mount (`nrext64` is **[M2]**; message suggests `mkfs.xfs -i nrext64=0` if the installed `mkfs.xfs` supports it) |
| Unknown **ro-compat** bit | Mount read-only |
| `reflink` or `rmapbt` set **[M1]** | Mount **read-only**. Reads work normally; a reflinked extent reads like any other |
| Quota accounting flags set in `sb_qflags` **[M1]** | Mount read-only (read-write would desynchronize quota accounting) |
| Unknown **log-incompat** bit | Refuse unless the log is clean |
| External log device or realtime device (`sb_rextents != 0`) | Refuse mount |
| Dirty log, supported features | Replay, then mount |

**Initial read-write feature set (M1):** v5 base, `ftype`, `finobt`, `spinodes` (sparse inodes), `bigtime`, `inobtcount`. `reflink` and `rmapbt` become read-write together in **[M2]**, because they touch the allocator, journal and recovery at once.

**Practical note.** Stock `mkfs.xfs` enables reflink by default in current releases, so volumes made with default flags mount read-only in **[M1]**. `xfsprogs` 6.5 and later also enable `nrext64` (and `rmapbt`) by default, and a volume with `nrext64` is refused outright in **[M1]**. The boot log says so, and the supported recipe is below. `nrext64=0` is accepted from `xfsprogs` 5.19; drop it on older releases, which do not enable the feature:

```
mkfs.xfs -f -m crc=1,finobt=1,reflink=0,rmapbt=0,bigtime=1,inobtcount=1 -n ftype=1 -i sparse=1,nrext64=0 <device>
```

### 5.4 Data paths

**Registered-buffer rule.** Zero-copy applies only to buffers in a `Region` (Section 4.3). Unregistered buffers are copied through the kernel bounce pool.

**Read fast path [M1].** On `OPEN`, the kernel forwards the request to the owning `storaged` instance (Section 6.8), and the reply carries an `ExtentGrant` for the file, which the kernel validates and attaches to the `File` object it creates. An `ExtentGrant` is a compact list of `(file_offset, lba, length)` for **written** extents only, plus an `i_size` snapshot and a generation number. The kernel validates that every range lies inside the file's volume slice. Limit: 1024 extents per grant (LRU; a miss goes to `storaged`). A `READ` then flows:

1. The application submits `READ(file, region, region_off, len, file_off)` on its RingPair.
2. The kernel copies the entry, validates the handle, rights, region bounds and overflow-safe arithmetic. If `file_off`, `region_off` or `len` is not a multiple of the volume's logical block size, the request takes the slow path (forwarded to `storaged`, step 4).
3. It clamps `len` to the `i_size` snapshot. A stale snapshot can only make a read shorter, never expose data past EOF.
4. If the whole range is covered by written extents in the grant, the kernel builds one or more block requests and sends them to the NVMe driver. Otherwise (hole, unwritten extent, grant miss) it forwards the request to `storaged` as an `SVC_CALL`.
5. The NVMe driver DMA-writes straight into the application's registered region through the region's cached IOVA mapping.
6. The completion posts to the application's CQ.

**Write path [M1].** All writes go through `storaged`. `storaged` holds a derived grant for the application's region (rights: DMA read only, range-limited), allocates blocks, logs metadata, and issues block writes. A direct write fast path, only for overwrites of already-written extents (no allocation, no size change), is **[M2]**.

**Grant invalidation.** `storaged` revokes or updates an `ExtentGrant` (`GRANT_REVOKE`, `GRANT_UPDATE`) before any operation that changes the extent map (truncate, hole punch, reflink copy-on-write **[M2]**). The kernel stops issuing new fast-path reads for that grant, waits for in-flight reads to drain, bumps the generation, and only then acknowledges to `storaged`. Appends do not need revocation: they extend `i_size` through `GRANT_UPDATE`. If a `storaged` instance dies, the kernel revokes every grant it issued: it stops new fast-path reads, lets in-flight reads drain, bumps the generation of each grant, and fails later `READ`, `WRITE` and `FS_OP` calls on that instance's handles with `-EPIPE` until a restarted instance reopens the files. Handles are never silently rebound.

**Consistency.** A write completes to the application only after `storaged` has issued the block write and received the NVMe completion, so a later fast-path read observes it.

**File lifecycle.** The kernel creates every `File` and `Dir` object; `storaged` only supplies a token. For `OPEN` the kernel copies the path (Section 6.1), sends `FS_OPEN{dir_token, path, flags, mode}` to the owning instance, and `storaged` replies `{status, file_token, i_size, generation, extent list}`. The kernel validates the reply (every extent inside the volume slice, at most 1024 extents, sorted and non-overlapping), mints the handle and attaches the grant. When the last handle to a `File` closes, or its owner dies, the kernel queues `FS_CLOSE{file_token}` to `storaged`, which drops its inode reference; an unlinked file is freed at its last close. If the instance is gone, the message is dropped and volume recovery handles the rest. `GRANT_UPDATE` and `GRANT_REVOKE` name the file by `file_token`.

**Buffered I/O.** **[M1]** has no kernel page cache. File I/O is explicit ring `READ`/`WRITE`. The POSIX shim keeps a per-file-descriptor userland cache for small and unaligned I/O (block-aligned bounce reads, write-behind flushed on `fsync` and `close`). `mmap` of regular files: **[M1]** supports only `MAP_PRIVATE | PROT_READ`, implemented in libc as an eager read into anonymous memory; every other file mapping returns `-ENODEV`. A kernel **PageCache** (per-file page tree, demand-paged `mmap`, readahead, write-back through `storaged`) is **[M2]**.

**Peer-to-peer DMA [M3, optional].** NVMe-to-GPU transfers target the GPU's PCIe BAR (needs a large or resizable BAR). It requires platform support: P2P must be permitted by ACS settings on intermediate switches and root ports (typically routed via the root complex so the IOMMU translates and validates the traffic). If the platform cannot support it, the system stages through pinned host memory. P2P is a property of a GPU/NVMe pair, not a baseline assumption.

### 5.5 NVMe Tier 1 driver profile **[M1]**

* Admin queue depth 64. One I/O queue pair per CPU up to the controller's maximum, depth `min(1024, CAP.MQES + 1)`. Each completion queue has its own MSI-X vector pinned to the owning CPU.
* PRP lists (SGL is **[M2]**). Namespaces with 512 B and 4 KiB LBA formats.
* Interrupt coalescing off by default. Polled completion is available per ring (Section 6.1).
* The same driver source is also built as a Tier 2 process to measure the cost of the tier boundary (Section 11).
* **Timeouts and recovery.** Each I/O command has a 5 s deadline and each admin command 10 s. The driver arms the deadlines from its completion path, separately from the hang watchdog. On a missed deadline it issues an NVMe Abort for that command once. If the command does not complete within 1 s of the abort, or `CSTS.CFS` is set, the driver resets the controller (`CC.EN = 0`, wait for `CSTS.RDY = 0` within `CAP.TO`, re-initialize the admin and I/O queues) and completes every outstanding command with `-EIO`. A reset guarantees that no DMA to a request's `Region` continues, so the teardown order of Section 4.3 can proceed. Three resets within 10 minutes mark the controller failed and take the removal path of Section 2.5; if it holds the root volume the driver is `critical` and the kernel panics. A request is completed to its submitter only after its command completed, was aborted, or the controller was reset.

### 5.6 Validation

CI round-trips volumes with Linux `mkfs.xfs`, `xfs_repair` and `xfs_db`: volumes created by each side are mounted by the other. Every case states its `mkfs.xfs` flags:

| Case | Flags | Expected AeroBSD result |
|---|---|---|
| A | The recipe in Section 5.3 | Read-write |
| B | Current `mkfs.xfs` defaults | Read-only if reflink is on; refuse if `nrext64` or another unsupported incompat bit is on |
| C | `-m reflink=1,rmapbt=0` | Read-only **[M1]**; read-write **[M2]** |
| D | `-m reflink=1,rmapbt=1` | Read-only **[M1]**; read-write **[M2]** |
| E | v4 (`-m crc=0`) | Refuse |
| F | Quota-enabled mount | Read-only **[M1]** |

Plus fuzzed metadata images fed to `libaxfs` natively on the host.

### 5.7 Namespace and mounts **[M1]**

There is no global mount table and no VFS. Each `storaged` instance exports a root `Dir` handle for each volume it mounts, and a process sees only the volumes whose root `Dir` handles it was given (Section 6.7). Path resolution is "beneath" a `Dir` handle: an absolute path is resolved against that handle as its root, `..` cannot leave it, and symbolic links resolve inside their own volume only. **[M1]** has no mount-point crossing: a path never leads from one volume into another. `/etc/aero/` and `/drivers/` are directories of the root volume. A mount-namespace service in `init` for the POSIX shim is **[M2]**.

---

## 6. Communications & Async Execution Engine

### 6.1 RingPair ABI

A **RingPair** is a submission queue (SQ) and completion queue (CQ) in memory mapped into both the owner and the kernel. Every process has one **primary RingPair**, created by the loader; its handle is in the auxiliary vector as `AT_AERO_RING`. Further rings come from `RING_CREATE`.

**Layout.** One contiguous mapping that the kernel allocates and maps into the owner: page 0 is the header (user-writable), page 1 is `RingParams` (read-only to the user), then the SQ array, then the CQ array. `RingParams` holds `abi_version`, `self_handle`, `sq_entries`, `cq_entries`, and `sq_off` and `cq_off` (byte offsets from the base). A ring's base address comes from `AT_AERO_RINGMEM` for the primary ring and from the `value` of the `RING_CREATE` completion for others.

```cpp
struct RingHeader {                          // page 0; every field is user-writable memory
    alignas(64) std::atomic<uint32_t> sq_tail;   // written by the user, read by the kernel
    alignas(64) std::atomic<uint32_t> sq_head;   // hint written by the kernel, never read by it
    alignas(64) std::atomic<uint32_t> cq_head;   // written by the user, read by the kernel
    alignas(64) std::atomic<uint32_t> cq_tail;   // hint written by the kernel, never read by it
    alignas(64) std::atomic<uint32_t> flags;     // bit0 NEED_WAKEUP (kernel hint), bit1 CQ_OVERFLOW_RISK
    alignas(64) std::atomic<uint64_t> notify;    // kernel increments on completion when user waits on it
};
struct SqEntry {                             // 64 bytes
    uint16_t opcode;  uint16_t flags;  uint32_t reserved;
    uint64_t user_data;
    uint64_t handle;                         // primary capability
    uint64_t handle2;                        // secondary capability (e.g. Region)
    uint64_t arg0, arg1, arg2, arg3;
};
struct CqEntry {                             // 32 bytes
    uint64_t user_data;
    int64_t  value;      // op-specific 64-bit result: handle, address, nanoseconds, call ID
    int32_t  result;     // >= 0 success (byte count or 0), < 0 is -errno
    uint32_t flags;      // all bits 0 in ABI 1
    uint64_t reserved;   // MBZ in ABI 1
};
```

* **Entry fields.** `reserved` MUST be zero. `flags` bits 0-3 select the sub-operation for rows of the opcode table that list two or more names (0 selects the first name, 1 the second, and so on); bit 4 is `F_LINK`, bit 5 is `F_DRAIN`, and bits 6-15 are reserved and MUST be zero. The kernel rejects a non-zero reserved field or an out-of-range sub-operation with `-EINVAL`. `F_LINK`: the next entry of the same submission batch starts only after this one completes with `result >= 0`; if this one fails, every later entry of the chain completes with `-ECANCELED` without running, and a chain ends at the first entry without `F_LINK`. A chain cannot cross a batch, so `F_LINK` on the last entry a `ring_enter` consumes fails that entry with `-EINVAL`. `F_DRAIN`: this entry starts only after every earlier entry of the ring has completed, and no later entry starts until it completes.
* Entry counts are powers of two: SQ 64-16384 entries (default 256), CQ twice the SQ. Indices are free-running 32-bit values masked by `entries - 1`.
* **The kernel keeps the authoritative `sq_head`/`cq_tail` in kernel memory.** It reads only `sq_tail` and `cq_head` from the header (the user could scribble on anything else). It copies the ring geometry into a kernel `Ring` object at creation and never rereads it from user memory.
* **Submission.** The user writes entries, then release-stores `sq_tail`, then calls `ring_enter`.
* **Consumption.** The kernel acquire-loads `sq_tail` **once per batch** into a local, computes `avail = local_tail - kernel_sq_head` (unsigned wrap). If `avail > sq_entries`, the ring is corrupt: the kernel **poisons** the ring (every later `ring_enter` on it returns `-EINVAL` until `RING_RESET`), posts nothing, and the rest of the process is unaffected.
* **Copy-once.** For each entry the kernel copies all 64 bytes into a kernel-owned request slot with `copy_from_user`, validates the copy, and never reads the user entry again.
* **CQ flow control.** The kernel never overruns the CQ. A submission is accepted only if `inflight + unconsumed_cq <= cq_entries`; otherwise it fails with `-EBUSY`. The kernel never blocks waiting on a user to drain a CQ.
* **Untrusted payloads.** The kernel **never parses user-writable memory in place.** Entry arguments are either inline (up to 32 bytes in `arg0`-`arg3`) or reference an **argument arena**: a registered `Region` the kernel copies in full (at most 4 KiB per call, except `PROC_SPAWN`, which allows 128 KiB for argv and envp) into a kernel buffer before parsing. Opaque bulk data (file contents, network frames) is the only exception, because the kernel never interprets it; the device DMAs it directly.
* **Polled mode.** A ring created with the `POLL` flag of `RING_CREATE` (needs the `POLL` right on the caller's own `Process` handle, Section 6.2) gets a kernel poller (at most one per 4 CPUs system-wide). After 2 ms idle the poller sleeps and sets `NEED_WAKEUP`; the user then calls `ring_enter` with `ENTER_WAKE`. Polled mode lets a process submit and reap with no syscalls while the poller runs.
* **Waiting.** `ring_enter(min_complete = n)` with `ENTER_WAIT` blocks until the CQ has at least `n` new entries or the thread is killed. A deadline is a `TIMEOUT` entry submitted on the same ring: its completion counts toward `n`, so it ends the wait.
* **`ring_enter` contract.** `ring_enter(ring, to_submit, min_complete, flags)` consumes at most `to_submit` entries (fewer if fewer are available) and returns the number consumed, or a negative errno for a ring-level failure: `-EBADF` for a bad handle, `-EINVAL` for a poisoned ring or reserved flag bits, `-EINTR` for an interrupted wait. A failing entry never changes the return value; it posts its own completion with `result < 0`. `flags`: `ENTER_WAIT` (bit 0), `ENTER_WAKE` (bit 1, wake the poller), `ENTER_UPRET` (bit 2, return from a fault upcall, Section 6.3). All other bits MUST be zero.

**M1 opcode table.** Adding an opcode requires a spec change, a defined rights mask and a fuzz harness.

| # | Opcode | Needs | Meaning |
|---|---|---|---|
| 0 | `NOP` | none | Completes with 0 |
| 1 | `RING_CREATE` | none; the `POLL` flag needs `POLL` on the caller's own `Process` handle | New RingPair; `value` is the base address and the handle is in `RingParams.self_handle` (Section 6.8) |
| 2 | `RING_DESTROY` / `RING_RESET` | `CONTROL` | Destroy, or clear poison |
| 3 | `CAP_DUP` | `DUP` | New handle with a rights **subset** |
| 4 | `CAP_CLOSE` | none | Drop a handle (bumps generation) |
| 5 | `REGION_REGISTER` | none | Pin a range, return `Region` |
| 6 | `REGION_UNREGISTER` | `CONTROL` | Teardown per Section 4.3 |
| 7 | `MEM_MAP` / `MEM_UNMAP` / `MEM_PROTECT` | none | Anonymous memory (W^X) |
| 8 | `OPEN` | `READ` on dir | Path in the argument arena, resolved beneath the `Dir` handle (Section 5.7); returns `File` |
| 9 | `READ` | `READ` on file | Fast or slow path (Section 5.4) |
| 10 | `WRITE` | `WRITE` on file | Through `storaged` |
| 11 | `FSYNC` | `WRITE` on file | Flush through `storaged` |
| 12 | `SVC_CONNECT` | `ServiceRegistry` with `READ` | Connect to a named service inside the registry handle's name scope (Section 6.7) |
| 13 | `SVC_CALL` | `Service` | Send a message (copy, at most 4 KiB) and await reply |
| 14 | `SVC_RECV` / `SVC_REPLY` | `ServiceListener` | Server side: post receive buffers, answer |
| 15 | `PROC_SPAWN` / `PROC_WAIT` | `SPAWN` on the caller's own `Process` handle / `WAIT` on the child's `Process` handle | Create a process from an image `File` (Section 7.1), or wait for one |
| 16 | `THREAD_CREATE` | none | New thread in this process |
| 17 | `TIMEOUT` | none | CQ completion after a deadline |
| 18 | `TIME_NOW` | none | Fallback when `TSC_UNSTABLE` |
| 19 | `SYSINFO` | none | Taint mask, mitigations, build, refusal reasons |
| 20 | `PROC_SET_SSBD` | none | Per-process SSBD opt-in |
| 21 | `FS_OP` | `READ` or `WRITE` on the `Dir`/`File`, per sub-operation | Sub-operations (`flags` bits 0-3): 0 `STAT`, 1 `READDIR`, 2 `READLINK` (need `READ`); 3 `CREATE`, 4 `MKDIR`, 5 `UNLINK`, 6 `RENAME`, 7 `SYMLINK` (need `WRITE` on the parent `Dir`); 8 `TRUNCATE`, 9 `SETATTR` (need `WRITE` on the `File`). The request (at most 4 KiB) is copied from the argument arena and forwarded unparsed to the owning `storaged` instance as an `SVC_CALL`; the reply lands in the caller's registered region |
| 22 | `CANCEL` | none (own ring) | Cancel the pending entry whose `user_data` is `arg0`, or with `arg1` bit 0 set every pending entry of this ring. Completes `0`, `-ENOENT` (not found) or `-EALREADY` (past the point of no return) |
| 23 | `PROC_SIGNAL` | `CONTROL` on the target `Process` | Send signal `arg0` (1-64, FreeBSD numbering). `SIGKILL`, `SIGSTOP` and `SIGCONT` are enforced by the kernel; others set a pending bit and wake the target |
| 24 | `FAULT_HANDLER_SET` | own `Process` | Register the synchronous-fault upcall: entry `arg0`, alternate stack base `arg1` and size `arg2` (Section 6.3) |
| 25 | `TIME_SET` | `ClockAuthority` | Set wall-clock nanoseconds `arg0`; the kernel writes the RTC |
| 26 | `PROC_SET_CLASS` | `CONTROL` on the target `Process` | Set scheduling class `arg0` (0-3); it may only keep the parent's class or lower the priority (Section 6.4) |
| 27 | `LOG_READ` | `LogReader` | Copy kernel log records from sequence `arg2` into the argument region (Section 3.8) |
| 28 | `SHUTDOWN` | `PowerAuthority` | `arg0` = 0 power off, 1 reboot; runs Section 3.7 |
| 29 | `THREAD_SET_TLS` | own `Thread` | Set the calling thread's FS base to `arg0`; works with or without `FSGSBASE` |
| 30 | `PIPE_CREATE` | none | New pipe: the read-end and write-end handles are written as two `u64` at offset `arg0` of the argument region; `value` is 0 |
| 32-39 | `DEV_*` (Tier 2 only) | `DeviceFunction` | `DEV_CFG_READ`, `DEV_ENABLE_DMA`, `DEV_DMA_ALLOC`, `DEV_IRQ_ACK`, `DEV_FLR`, `DEV_SET_POWER` |
| 40-41 | `DEV_GRANT`, `DEV_REVOKE` | `DriverSupervisor` with `CONTROL` | Supervisor side of the Section 2.5 binding (`driverd` only) |
| 48-55 | `BLK_*` (Tier S only) | `BlockDevice` | `BLK_SLICE`, `BLK_READ`, `BLK_WRITE`, `BLK_FLUSH`, `GRANT_UPDATE`, `GRANT_REVOKE` |
| 56-58 | `BLKDRV_REGISTER`, `BLKDRV_RECV`, `BLKDRV_COMPLETE` (Tier 2 block providers only) | `DeviceFunction` with `CONTROL` | Section 2.5 |

**Service RPC semantics (`SVC_*`).** A server registers with a `ServiceRegistry` capability. A client's `SVC_CALL` copies the message into a receive buffer the server posted with `SVC_RECV` (the server's completion carries the client's call ID). `SVC_REPLY` copies the answer back into the client's reply region and completes the client's `SVC_CALL`. A server that dies completes all outstanding calls with `-EPIPE`. A message may carry up to 4 handles, listed in the first 32 bytes of the message body (the kernel reads its own copy); each needs `TRANSFER` and is moved or duplicated into the receiver's table with rights no greater than the sender's. A server has at most 1,024 pending calls and one client process at most 64 (Section 4.5); a call beyond either limit completes at once with `-EAGAIN`.

### 6.2 Handles and capabilities

* A **handle** is an opaque 64-bit value:

| Bits | Field |
|---|---|
| 0-23 | Table index (default table cap: 65,536 entries) |
| 24-55 | Generation (32 bits; 0 is never valid) |
| 56-63 | Type tag (early reject; the entry's type is authoritative) |

* The table is **per process** and lives in the Core Domain. Each entry stores the object reference, the type and a **32-bit rights mask**. Every use validates bounds (with `array_index_nospec`), generation, type and rights. Handles are unforgeable because the kernel validates every use, not because the index is secret. No cryptography is involved.
* **Revocation** increments the slot's generation, so stale handles fail with `-EBADF`. A slot whose generation reaches `0xFFFFFFFF` is retired until process exit.
* **Locking.** Lookups read the entry under an epoch (no lock); mutations take the table lock (Section 2.9).
* **Rights bits:** `READ` (0), `WRITE` (1), `MAP` (2), `EXEC` (3), `DUP` (4), `TRANSFER` (5), `CONTROL` (6), `WAIT` (7), `POLL` (8), `SPAWN` (9). Bits 10-31 are reserved and must be zero. `TRANSFER`: the handle may be sent in an `SVC_CALL`/`SVC_REPLY` message or inherited by a spawned child. `WAIT`: the holder may wait on the object (`PROC_WAIT` on a `Process`). `POLL`: the process may create rings in polled mode or switch rings to it, which costs a share of a kernel poller (Section 6.1). `SPAWN`: a `Process` handle may create children.
* **Types:** 1 `RingPair`, 2 `Region`, 3 `File`, 4 `Dir`, 5 `BlockDevice`, 6 `Service`, 7 `ServiceListener`, 8 `Process`, 9 `Thread`, 10 `Timer`, 11 `MmioRegion`, 12 `DmaBuffer`, 13 `Interrupt`, 14 `PortIo`, 15 `DeviceFunction`, 16 `DriverSupervisor`, 17 `ServiceRegistry`, 18 `UsbDevice` **[M2]**, 19 `ClockAuthority`, 20 `LogReader`, 21 `PowerAuthority`, 22 `Pipe`, 23 `ConsoleDevice`, 24 `MemObject` **[M2]**.
* Device capabilities are ordinary entries in the same table.

### 6.3 Syscall ABI

* `RAX` = number; arguments `RDI, RSI, RDX, R10, R8, R9`; result in `RAX`; `RCX` and `R11` are clobbered by `SYSCALL`. Errors are returned as `-errno` in `[-4095, -1]`, using FreeBSD errno numbering.
* The table has four entries; every other number returns `-ENOSYS`. The dispatch index goes through `array_index_nospec`.

| # | Name | Purpose |
|---|---|---|
| 0 | `ring_enter(ring, to_submit, min_complete, flags)` | Doorbell, and optional wait |
| 1 | `futex(addr, op, val, timeout)` | Wait and wake on user addresses (for pthreads) |
| 2 | `thread_exit(code)` | End the calling thread |
| 3 | `proc_exit(code)` | End the process |

* **`futex(addr, op, val, timeout)`.** `op` bits 0-1: 0 `WAIT` (sleep if `*addr == val`), 1 `WAKE` (wake up to `val` waiters). Bit 8 `ABSOLUTE`: the timeout is an absolute monotonic time in nanoseconds, otherwise relative. A timeout of `UINT64_MAX` waits forever. **[M1]** futexes are private to a process (keyed by address space and virtual address). `CMP_REQUEUE`, priority-inheritance futexes and shared futexes (keyed by `MemObject` offset) are **[M2]**. The result is the number woken for `WAKE`, 0 for a completed `WAIT`, or `-EAGAIN`, `-ETIMEDOUT` or `-EINTR`.
* **Fault upcall.** When a user thread takes a synchronous fault (#PF with no valid mapping, #GP, #UD, #DE, #MF, #XF, #AC) and the process registered a handler with `FAULT_HANDLER_SET`, the kernel builds a `FaultFrame` on the alternate stack if one is set, else below the faulting thread's RSP (skipping the 128-byte red zone), and resumes the thread at the handler with `RDI` pointing at the frame. The frame holds `signo` (FreeBSD numbering), the fault address and error code, and the saved general registers, `RIP`, `RSP` and `RFLAGS`. The thread's FP state is preserved as at the fault. The handler returns with `ring_enter` using `ENTER_UPRET` and `ring` set to the frame address. The kernel validates the frame (it lies in user memory, `RIP` is canonical and below `0x0000800000000000`, `RFLAGS` is masked to the user-modifiable bits, `CS` and `SS` are forced to the user selectors) and restores the registers. A fault inside the handler, or in a process with no handler, terminates the process, and its exit status records the signal.
* A `SYSCALL` still crosses the privilege boundary: cheaper than a full thread context switch, not free. The entry stub validates, enqueues work on the scheduler (waking a worker by IPI when needed), and returns to CPL 3 immediately for asynchronous operations.

### 6.4 Scheduling

**Kernel and Tier 1 work** is C++20 stackless coroutines resumed by one **core worker** per CPU. The scheduler uses per-CPU Chase-Lev deques (capacity 4096; overflow goes to a global MPMC queue) with work stealing. An idle CPU waits in `MWAIT` when available, else `HLT`, and is woken by IPI `0xF1`. Coroutines are cooperative: they run until `co_await`. A core worker yields to userland after 200 µs of continuous work so userland cannot be starved.

**Userland threads** (including Tier S and Tier 2 processes) are preemptive. **[M1]** policy: per-CPU run queues, round-robin within four priority classes, 4 ms time slice (TSC-deadline timer), idle CPUs steal from busy ones. Class 0 is for latency-critical Tier S services and Tier 2 block and network drivers, 1 for interactive work, 2 for normal work and 3 for batch work. The class comes from the spawn request (from `boot.policy` for Tier S services, otherwise the parent's class by default), and `PROC_SET_CLASS` can only keep it or lower its priority, so a process cannot raise itself above its parent. Strict priority between classes is softened by aging: a thread that waits more than 50 ms runs for one slice at the next higher class. Context switch saves `XSAVE` state eagerly (Section 2.1).

### 6.5 Watchdog and fault policy

* Userland process, Tier S service or Tier 2 driver: preempt or kill as a normal CPL 3 thread. For drivers, follow Section 2.5 containment.
* Tier 1 driver coroutine: abort-and-restart or panic per the exact rules in Section 2.4. The LAPIC tick cannot make code yield; the NMI IPI and the performance-counter NMI watchdog are what reach a spinning core.
* Core Domain: a non-yielding Core coroutine is a kernel bug and panics with diagnostics.

### 6.6 Driver manifest format

A small, versioned, fixed-schema TLV blob in the ELF section `.aero.manifest`. No expressions, no conditionals, no recursion.

**Header:** `u32 magic = 0x464D4541` (`AEMF`), `u16 version = 1`, `u16 flags`, `u32 total_len`, `u32 crc32c` (over the records). Total size at most 16 KiB, at most 256 records.

**Records:** `u16 type`, `u16 len`, value. Types with bit `0x8000` set are **critical**: an unknown critical record rejects the manifest; other unknown records are ignored.

| Type | Name | Value |
|---|---|---|
| `0x0001` | `DRIVER_NAME` | UTF-8, at most 64 bytes |
| `0x0002` | `DRIVER_VERSION` | `u32` packed major.minor.patch |
| `0x8010` | `MATCH_PCI` | `u16 vendor, u16 device, u16 subvendor, u16 subdevice, u32 class, u32 class_mask` (`0xFFFF` = any) |
| `0x8011` | `MATCH_ACPI_HID` | 8 bytes, ASCII padded |
| `0x8020` | `REQ_BAR` | `u8 index, u8 flags` (bit0 WC allowed) |
| `0x8021` | `REQ_MSIX` | `u16 min, u16 max` |
| `0x8022` | `REQ_DMA_CEILING` | `u64 bytes` |
| `0x8023` | `REQ_PORTIO` | `u16 base, u16 len` |
| `0x8024` | `REQ_CFG_WRITE` | `u16 offset, u16 len` |
| `0x8030` | `EXPORT_SERVICE` | `u8[16] uuid, u32 version` |
| `0x7FF0` | `SIGNATURE` | `u16 alg, u8 key_id[8], sig` (at most 512 bytes). Non-critical: a supervisor that predates signing ignores it |

* The **supervisor** (`driverd`, a Tier S service) parses the manifest and turns it into a grant request. The **kernel** validates only the request against the hard caps (Section 2.5) and the device topology; it never parses the manifest.
* Restart policy lives in `driverd` policy (`/etc/aero/drivers.toml`) with the Section 2.5 defaults. Policy may make restart stricter (fewer crashes tolerated, longer backoff) and never more permissive than those defaults.
* **Discovery and install gate [M1].** `driverd` loads Tier 2 driver images and manifests only from `/drivers/` on the root volume. Writing there needs a `Dir` handle with `WRITE` on `/drivers/`, which only `init` and the administrator's shell hold. `/etc/aero/drivers.toml` may set `allowlist = true`, in which case `driverd` binds only images whose SHA-512 is listed; this is the M1 substitute for the signing of M3. The allow-list narrows what binds and never widens what a driver receives.
* **Signing is [M3].** The `SIGNATURE` record is reserved now. A signature is for provenance and administrator policy only. It never influences which tier a driver gets.
* The parser is a pure function with no recursion, bounds-checked length fields and a host-side fuzz target.

### 6.7 Authority model **[M1]**

AeroBSD has no ambient authority. The kernel knows no user IDs; what a process can do is exactly what its handles allow.

* **Initial handles.** A new process holds its primary RingPair, a `Process` handle for itself, and the handles its parent lists in the `inherit` array of the spawn request. Each inherited handle needs `TRANSFER`; the child's rights are a subset of the parent's, and the parent may set them lower. The spawn request may also carry lower resource limits (Section 4.5). Nothing else is inherited: no Regions, no ambient root directory, no service lookup.
* **Files.** Authority over a subtree is a `Dir` handle for it with a rights mask (`READ`, `WRITE`, `MAP`, `EXEC`). `OPEN` resolves paths beneath that handle (Section 5.7) and returns a `File` whose rights are the intersection of the request and the `Dir` rights. XFS owner and mode bits are stored and preserved but **not enforced** in M1. Multi-user permission enforcement is **[M2]**: the kernel will attach an immutable credential to each process and pass it to `storaged` with every forwarded request.
* **Services.** A `ServiceRegistry` handle carries a name-prefix scope. `SVC_CONNECT` needs `READ` on a registry handle and connects only to services whose registered name begins with that prefix. `CAP_DUP` of a registry handle may lengthen the prefix, never shorten it. A server registers a name through a registry handle with `WRITE`; a name can be registered once. `init` holds the full registry and gives each process the narrowest scope it needs.
* **Privileged operations.** `DEV_GRANT` and `BLK_*` need handles of types (`DriverSupervisor`, `BlockDevice`) that only processes listed in `boot.policy` receive; the kernel creates them for no other process.
* **Revocation.** Closing or revoking a handle bumps its generation (Section 6.2). Killing a process closes all its handles.
* **Service names.** Names are ASCII `[a-z0-9._/-]`, 1-128 bytes, with no `..` or `//`. A name is registered once and freed when its listener closes or dies. Reserved prefixes: `sys/` (only `init` may register), `drv/` followed by the 32 lowercase hex digits of a driver's `EXPORT_SERVICE` UUID (registered by `driverd` on the driver's behalf), `fs/<instance>` (`storaged`), `console/` (`consoled`) and `power/` (the kernel and `init`).
* **Trust groups.** Every process belongs to one trust group. A process inherits its parent's group by default, so a user's own processes share one group. Every Tier S service, every Tier 2 driver and every process whose spawn request sets `NEW_GROUP` gets a group of its own. The kernel compares group IDs only. **[M1]** has no users, so a user session is one group. The IBPB rule of Section 2.8 uses these groups.
* **Authority handles.** `ClockAuthority`, `PowerAuthority`, `LogReader` and `ConsoleDevice` (Section 6.2) are created by the kernel only for the processes `boot.policy` names, like `DriverSupervisor` and `BlockDevice`.
* **Process lifetime.** A `Process` object lives until its last handle closes, so an exit status can be collected after the process exited. The handle `PROC_SPAWN` returns carries `WAIT`, `CONTROL`, `DUP` and `TRANSFER`. There is no PID table in the kernel: libc keeps a pid-to-`Process`-handle table for the children its process spawned, and `kill(pid)` works only for those (any other pid fails with `-ESRCH`). The spawn flag `DIE_WITH_PARENT` is on by default: when the parent exits, the kernel kills the child, so orphans do not accumulate. A parent clears it explicitly for daemons.

### 6.8 Opcode argument encoding **[M1]**

Every entry has `handle`, `handle2` and `arg0`-`arg3` (64 bits each). Unused fields MUST be zero. "Arena" means the `Region` named by `handle2`, which must have the `ARENA` flag (Section 4.3); offsets are bytes from its start. A completion's `result` is `>= 0` on success and `-errno` on failure, and `value` carries a 64-bit result where the table says so. `-EINVAL` covers any malformed argument or non-zero reserved field, `-EBADF` a bad handle, `-EPERM` a missing right, `-EFAULT` an arena offset outside the region, `-E2BIG` an oversized request, and `-ECANCELED` an entry cancelled by `CANCEL`, by a failed `F_LINK` predecessor or by a ring reset.

| Op | `handle` / `handle2` | `arg0` / `arg1` / `arg2` / `arg3` | Result |
|---|---|---|---|
| 0 `NOP` | none | all 0 | `result` 0 |
| 1 `RING_CREATE` | own `Process` | `sq_entries` (power of two, 64-16384) / flags (bit 0 `POLL`) / 0 / 0 | `value` = ring base address; handle in `RingParams.self_handle` |
| 2 `RING_DESTROY`, `RING_RESET` | ring | 0 / 0 / 0 / 0 | `result` 0 |
| 3 `CAP_DUP` | source / arena (registry handles only) | rights mask (a subset) / prefix offset / prefix length (at most 64) / 0 | `value` = new handle |
| 4 `CAP_CLOSE` | handle | 0 / 0 / 0 / 0 | `result` 0 |
| 5 `REGION_REGISTER` | none | address / length / flags (Section 4.3) / 0 | `value` = `Region` handle; `-ENOMEM`, `-EMFILE` |
| 6 `REGION_UNREGISTER` | `Region` | flags (bit 0 waits for in-flight operations, else `-EBUSY`) / 0 / 0 / 0 | `result` 0 |
| 7 `MEM_MAP`, `MEM_UNMAP`, `MEM_PROTECT` | none (`MemObject` **[M2]**) | address (0 = kernel chooses, `MAP` only) / length / protection (bits 0-2: R, W, X) plus flags (bit 8 `HUGE`, bit 9 `FIXED`: fail if occupied) / 0 | `value` = address (`MAP`) |
| 8 `OPEN` | `Dir` / arena | path offset / path length / flags (bit 0 read, 1 write, 2 create, 3 exclusive, 4 truncate, 5 append, 6 directory) / mode bits for create | `value` = `File` or `Dir` handle |
| 9 `READ` | `File` or `Pipe` / `Region` | region offset / length / file offset (ignored for pipes) / 0 | `result` = bytes read |
| 10 `WRITE` | `File` or `Pipe` / `Region` | region offset / length / file offset (ignored for pipes) / flags (bit 0 append) | `result` = bytes written |
| 11 `FSYNC` | `File` | flags (bit 0 data only) / 0 / 0 / 0 | `result` 0 |
| 12 `SVC_CONNECT` | `ServiceRegistry` / arena | name offset / name length (1-128) / 0 / 0 | `value` = `Service` handle |
| 13 `SVC_CALL` | `Service` / arena | request offset / request length (at most 4096) / reply offset / reply capacity | `result` = reply length |
| 14 `SVC_RECV`, `SVC_REPLY` | `ServiceListener` / arena | RECV: buffer offset / buffer length (at least 4096) / 0 / 0. REPLY: reply offset / reply length / call ID / 0 | RECV: `result` = request length, `value` = call ID |
| 15 `PROC_SPAWN`, `PROC_WAIT` | own `Process` / arena (SPAWN); child `Process` (WAIT) | SPAWN: `SpawnRequest` offset / its length (at most 128 KiB) / 0 / 0. WAIT: all 0 | SPAWN: `value` = child `Process` handle. WAIT: `value` = exit status |
| 16 `THREAD_CREATE` | own `Process` | entry / stack top / argument / TLS base | `value` = `Thread` handle |
| 17 `TIMEOUT` | none | deadline in monotonic nanoseconds / flags (bit 0 relative) / 0 / 0 | `result` 0 at the deadline |
| 18 `TIME_NOW` | none | clock (0 monotonic, 1 wall) / 0 / 0 / 0 | `value` = nanoseconds |
| 19 `SYSINFO` | none / arena | buffer offset / capacity / query (0 taint and mitigations, 1 build, 2 refusal reasons, 3 command line, 4 CPU features) / 0 | `result` = bytes copied |
| 20 `PROC_SET_SSBD` | own `Process` | 0 or 1 / 0 / 0 / 0 | `result` 0 |
| 21 `FS_OP` | `Dir` or `File` / arena | request offset / request length (at most 4096) / reply offset / reply capacity | `result` = reply length |
| 22 `CANCEL` | none | `user_data` / flags (bit 0 all) / 0 / 0 | `result` 0, `-ENOENT` or `-EALREADY` |
| 23 `PROC_SIGNAL` | target `Process` | signal / 0 / 0 / 0 | `result` 0 |
| 24 `FAULT_HANDLER_SET` | own `Process` | entry / alternate stack base / alternate stack size / 0 | `result` 0 |
| 25 `TIME_SET` | `ClockAuthority` | wall-clock nanoseconds / 0 / 0 / 0 | `result` 0 |
| 26 `PROC_SET_CLASS` | target `Process` | class / 0 / 0 / 0 | `result` 0 |
| 27 `LOG_READ` | `LogReader` / arena | buffer offset / capacity / sequence / 0 | `result` = bytes, `value` = next sequence |
| 28 `SHUTDOWN` | `PowerAuthority` | 0 power off or 1 reboot / 0 / 0 / 0 | does not return on success |
| 29 `THREAD_SET_TLS` | own `Thread` | FS base / 0 / 0 / 0 | `result` 0 |
| 30 `PIPE_CREATE` | none / arena | offset of two `u64` / 0 / 0 / 0 | `result` 0 |

`SpawnRequest` sits in the arena (at most 128 KiB) and is copied whole before parsing. Its fields, in order: `u32 version` (1); `u32 flags` (bit 0 `NEW_GROUP`, bit 1 `KEEP_ORPHAN`, which clears `DIE_WITH_PARENT`); `u64 image` (a `File` handle with `READ` and `EXEC`); `u32 sched_class`; `u32 stack_size_kib` (default 8192); `u64 max_pages`; `u64 max_pinned_pages`; `u32 max_threads`; `u32 max_children` (each limit 0 means inherit the parent's, Section 4.5); `u32 inherit_count` (at most 16); `u32 cwd_index` (index into the inherit array, or `0xFFFFFFFF`); `u32 stdio_index[3]` (inherit-array index for descriptors 0, 1 and 2, or `0xFFFFFFFF`); `u32 argc`; `u32 envc`; then `inherit_count` entries of `{u64 handle, u32 rights, u32 fd_slot}`; then `argc + envc` NUL-terminated strings. The strings total at most 120 KiB.

---

## 7. Userland Process Model & Execution Entry

### 7.1 ELF64 loader

Loads static and static-PIE executables (applications, Tier S and Tier 2). It rejects `PT_INTERP`; a dynamic linker is **[M3]**. Limits: at most 16 `PT_LOAD` segments; every segment W^X; `PT_GNU_STACK` must be non-executable; all offsets and sizes checked overflow-safely. ASLR entropy: at least 28 bits for the PIE base and mmap region, 22 bits for the stack. The loader builds the initial stack in the System V layout (argc, argv, envp, auxiliary vector) with a guard page below it. The stack has the size the spawn request gives (default 8 MiB) and does not grow. The auxiliary vector holds the standard `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_ENTRY` and `AT_RANDOM`, plus `AT_AERO_ABI` (1), `AT_AERO_FEATURES` (a bit mask of optional features), `AT_AERO_RING` (the primary ring's handle), `AT_AERO_RINGMEM` (its base address), `AT_AERO_TIMEPAGE`, `AT_AERO_PROCESS` (the process's own `Process` handle) and `AT_AERO_INHERIT` (the address and count of the inherited `{fd_slot, handle}` pairs). The loader creates the primary RingPair with 256 SQ entries. libc processes the program's `PT_TLS` at startup: it allocates the TLS block and calls `THREAD_SET_TLS`. The kernel preserves each thread's FS base and user GS base across context switches.

Because parsing untrusted binaries is high risk, the parser stage is a pure function, fuzzed on the host, and **runs in `spawnd`**, a Tier S service with no device, block or registry capabilities, rather than in the Core Domain or in `init`. A `PROC_SPAWN` request names an image `File`, an `inherit` array and optional lower limits; the kernel hands the image to `spawnd`, which returns a mapping plan (segment list, entry point, auxv inputs), and the kernel re-checks the plan for bounds before it maps anything. A parser bug therefore costs `spawnd`, not `init` and not the Core Domain. The exception is the pair `init` and `spawnd` themselves: the kernel contains a minimal static-ELF mapper used only for these two, which come from the hash-verified initrd (Section 0.3).

### 7.2 Syscall entry

* The kernel sets `EFER.SCE` and programs `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK` per Section 2.1.
* **Entry stub requirements.** `SYSCALL` does not switch stacks or `GS`. The stub: `swapgs`; saves user RSP in `USER_RSP` (entry-state page, mapped in both views, Section 2.1); (with KPTI) switches CR3 to the kernel view; loads `KERNEL_RSP0`; saves user state; dispatches.
* **Return path.** `SYSRET` is used only if all hold: user `RCX` (RIP) is canonical and below `0x0000800000000000`, the saved RIP equals `RCX`, the saved `R11` is the saved RFLAGS with `RF` and `TF` clear, and CS/SS are the standard user selectors. Otherwise the stub returns with `IRETQ`. This avoids the non-canonical-address `SYSRET` escalation.
* **Workflow.** A process writes requests to its ring and calls `ring_enter` as a doorbell; asynchronous operations return to CPL 3 immediately. Polled mode (Section 6.1) removes the syscall entirely.

### 7.3 POSIX shim decisions

| Feature | Decision |
|---|---|
| `fork()` | **Not provided.** Returns `-ENOSYS` **[M1]**. Use `posix_spawn` (backed by `PROC_SPAWN`). Rationale: copy-on-write fork conflicts with pinned regions and the capability model |
| Signals | No asynchronous in-kernel signals. Process-directed signals set bits in a pending word; libc delivers them at safe points (return from `ring_enter`, blocking calls return `EINTR`). Signals are sent with `PROC_SIGNAL` and use FreeBSD numbering. Synchronous faults (SIGSEGV, SIGFPE, SIGILL, SIGBUS) are delivered by the kernel as a fault upcall (Section 6.3) to the handler registered with `FAULT_HANDLER_SET`. `SIGKILL` and `SIGSTOP`/`SIGCONT` are enforced by the kernel |
| Threads | `pthread` over `THREAD_CREATE` and `futex` |
| File `mmap` | See Section 5.4 |
| `poll`/`select`/`epoll` | **[M2]**, built on a `POLL` ring operation |
| Time | `clock_gettime` reads the TimePage (Section 3.3) |
| Process IDs, `kill` | `getpid` returns a libc-assigned number. libc maps child pids to `Process` handles, and `kill` works only on children it spawned (Section 6.7) |
| Users and permissions | `getuid`, `geteuid` and `getgid` return 0. `chmod` and `chown` store bits through `FS_OP`, and nothing enforces them in **[M1]** (Section 6.7) |
| `execve` | **Not provided.** Use `posix_spawn` |
| Pipes | `pipe()` over `PIPE_CREATE`. Named pipes (FIFOs) and Unix-domain sockets are **[M2]** |
| Shared memory | **[M1]** has no `MAP_SHARED`, `shm_open` or System V shared memory. Cross-process shared mappings arrive with `MemObject` in **[M2]** |
| File locks | `flock` and `fcntl` locks return `-ENOSYS` until **[M2]** |
| 32-bit programs | Not supported (Section 2.1) |

### 7.4 libc subset and ABI stability **[M1]**

**Subset.** `<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<math.h>`, `<ctype.h>`, `<time.h>` (UTC only; time zones are **[M2]**), `<errno.h>`, `<assert.h>`, `<stdint.h>`, `<pthread.h>`, `<spawn.h>`, `<signal.h>` (Section 7.3), `<unistd.h>` (`read`, `write`, `close`, `lseek`, `dup`, `dup2`, `pipe`, `getcwd`, `chdir`, `unlink`, `rmdir`, `isatty`, `getpid`), `<fcntl.h>` (`open`, no locks), `<sys/stat.h>`, `<dirent.h>`, `<sys/mman.h>` (anonymous private mappings and read-only private file mappings) and `<termios.h>` (the subset `consoled` implements). `<sys/socket.h>`, `<poll.h>`, `<sys/select.h>`, locales other than `C`, and wide-character conversions other than UTF-8 are **[M2]**. libc keeps the file-descriptor table: each descriptor maps to a handle (`File`, `Dir`, `Pipe`, or a `Service` connection to `consoled`). A spawned process gets descriptors 0-2 from the spawn request's `stdio_index` and the rest from its inherit array.

**ABI stability.** `AT_AERO_ABI = 1`. Within ABI 1, opcode numbers, struct layouts, flag bits and error meanings never change. New behaviour arrives as new opcodes, or as flag bits that `AT_AERO_FEATURES` advertises; a process that sets an unadvertised bit gets `-EINVAL`. An unknown opcode completes with `-ENOSYS`. A change that cannot be made this way needs `AT_AERO_ABI = 2`, and the kernel then serves both versions for at least one milestone.

### 7.5 Console and standard streams **[M1]**

* **Devices.** The Tier 1 serial (16550), framebuffer-text and PS/2 keyboard drivers register one kernel `ConsoleDevice` object. It accepts text output, which the kernel renders to serial and framebuffer, and delivers input as key events and serial bytes.
* **`consoled`** is the Tier S service that holds `ConsoleDevice`. It implements the line discipline in userland: canonical and raw modes, echo, backspace, `^C` (sends `SIGINT` to the foreground process with `PROC_SIGNAL`) and `^D`. It registers the service `console/tty0`.
* **Interface.** A client connects with `SVC_CONNECT("console/tty0")` and sends `SVC_CALL` messages: `TTY_READ(len)`, `TTY_WRITE(bytes)` (at most 4 KiB), `TTY_SETMODE(flags)` and `TTY_SET_FG(Process handle, transferred)`. libc's `read(0)` and `write(1)` map to these calls.
* **Standard streams.** `init` gives the first shell the `console/tty0` connection as descriptors 0, 1 and 2. Children inherit them, or get pipes through the spawn request's `stdio_index`.
* **Job control.** Process groups, sessions and `^Z` are **[M2]**. **[M1]** has one foreground process per terminal.
* **Panics and early boot** write straight to the serial port and framebuffer and never go through `consoled`.

---

## 8. Decisions

Every item below is **decided**. Nothing in Revision 8 is left as an open question; the only remaining unknowns are the measured results of the Section 11 targets.

| # | Decision | Where |
|---|---|---|
| D1 | An AML interpreter is embedded in the kernel; library is uACPI (MIT), ACPICA is not used | 3.4 |
| D2 | Third-party drivers are supported, as Tier 2 CPL 3 processes. Tier 1 is in-tree audited code only, decided at build time | 0.3, 2.4, 2.5 |
| D3 | XFS target is v5 only | 5.2 |
| D4 | UEFI Runtime Services are never used by the kernel; replacements in 3.5 | 1.8, 3.5 |
| D5 | No IOMMU or no effective ACS: Tier 2 refuses to bind. No reduced-trust modes. `aero.iommu_override=1` is a loud, tainting developer flag | 2.5, 2.8 |
| D6 | XFS reflink and rmapbt: read-only in M1, read-write together in M2 | 5.3 |
| D7 | Driver lifecycle: suspend/resume hooks exist from M1; Tier 2 resume is teardown and restart; trampoline and low page tables stay reserved permanently; the IOMMU is reprogrammed before DMA is re-enabled. **S3 is M2, S4 is M3** | 2.4, 3.6 |
| D8 | Driver manifest is a flat TLV blob in `.aero.manifest`; `driverd` parses it, the kernel validates only the resulting grant request; signing is M3 and never affects tier | 6.6 |
| D9 | Driver supervisor `driverd` restarts with exponential backoff (100 ms to 30 s) and quarantines after 5 crashes in 10 minutes (Tier 1: 3 faults) | 2.4, 2.5 |
| D10 | Tier 2 without any IOMMU, even for no-DMA devices, is **not** allowed | 2.5 |
| D11 | The filesystem runs as a CPL 3 Tier S service (`storaged`, one instance per volume class); the kernel only validates block requests against capabilities | 5.1 |
| D12 | Zero-copy requires registered regions; IOMMU mappings are made once per region and device, with strict invalidation | 4.3, 2.6 |
| D13 | A read fast path (kernel-held extent grants) exists in M1; write fast path is M2 | 5.4 |
| D14 | No kernel page cache and no file-backed `mmap` in M1; PageCache is M2 | 5.4 |
| D15 | Tier 1 fault and hang policy: NMI IPI, classify by interrupted `RIP`; abort-and-restart for non-critical drivers; panic for every fault of a critical driver and for anything inside Core | 2.4 |
| D16 | KPTI is enabled only on CPUs that need it | 2.8 |
| D17 | Boot chain: Secure Boot covers the stub; the stub verifies a signed manifest (Ed25519, SHA-512) covering kernel, initrd and command line, with an anti-rollback sequence number | 1.3 |
| D18 | ATS, PRI and PASID are off for every Tier 2 device; external-facing ports are always untrusted | 2.5, 2.6 |
| D19 | The kernel never parses user-writable memory in place; one 64-byte copy per ring entry; argument arenas are copied whole | 6.1 |
| D20 | No `fork()`; signals are emulated in libc except faults, `SIGKILL`, `SIGSTOP`/`SIGCONT` | 7.3 |
| D21 | Syscall surface is four calls; everything else is a ring opcode, and opcode additions need a spec change plus a fuzz harness | 6.1, 6.3 |
| D22 | Compiler policy: `-mno-red-zone` and `-mgeneral-regs-only` apply to the whole kernel; SIMD only in `kernel_simd` translation units through `KernelFpuGuard` | 0.4, 2.1 |
| D23 | The ring type is named `RingPair` (not URB) | Reading guide |
| D24 | Test strategy (QEMU matrix, fuzz targets, DSDT replay, hardware rig) is as in Section 10 | 10 |
| D25 | Authority model: no ambient authority, no kernel user IDs, handle inheritance at spawn, scoped service registry; file permissions are M2 | 6.7, 5.7 |
| D26 | `PROC_SPAWN` image validation runs in `spawnd` (Tier S, minimal capabilities); the kernel creates `init` and `spawnd` directly | 0.3, 2.7, 7.1 |
| D27 | Anti-rollback: signed manifest `sequence` checked against a Boot-Services-only NVRAM variable | 1.3 |
| D28 | KPTI entry area: 256 KiB slot per CPU, `GS` base targets the entry-state page, paranoid entry saves and switches `CR3` | 2.1, 2.2 |
| D29 | Every userland resource has a limit; no OOM killer in M1, and an unsatisfiable fault kills only the faulting process | 4.5 |
| D30 | A4 containment: one `storaged` instance per volume class; no mount-point crossing in M1 | 5.1, 5.7 |
| D31 | Invariant TSC is required on bare metal only; under a hypervisor the monotonic clock falls back to HPET/ACPI PM | 0.5, 3.3 |
| D32 | L1TF is mitigated by PTE inversion; SMT stays on by default and unsafe combinations are tainted | 2.8 |
| D33 | File operations beyond `OPEN`/`READ`/`WRITE`/`FSYNC` are the single `FS_OP` opcode, forwarded to `storaged` | 6.1 |
| D34 | Tier 1 hang detection is two-stage: a tick-driven check at 100 ms plus a 1 s NMI watchdog; a hard lockup is 10 s without tick progress | 2.4 |
| D35 | Resource limits are inherited downward; system-wide thread and process limits scale with RAM; `DmaBuffer` has its own accounting | 4.5, 2.5 |
| D36 | The Section 11 targets are the M2 gate: a miss of more than 20% on T1-T4 blocks M2 work until a design review is recorded | 9, 11 |
| D37 | The initrd is capped at 256 MiB and holds only boot-critical files | 1.2 |
| D38 | Opcode argument encoding is fixed per opcode; the CQE is 32 bytes with a 64-bit `value`; rings have a read-only `RingParams` page; `ring_enter` has a defined contract; entries can be linked or drained | 6.1, 6.8 |
| D39 | Process control opcodes: `CANCEL`, `PROC_SIGNAL`, `FAULT_HANDLER_SET`, `PROC_SET_CLASS`, `THREAD_SET_TLS`; fault upcalls return through `ENTER_UPRET` | 6.1, 6.3 |
| D40 | Spawn request carries argv, envp, inherit array, stdio, limits and class; trust groups; `DIE_WITH_PARENT` is the default; no kernel PID table | 6.7, 6.8, 7.1 |
| D41 | The console is a Tier S service (`consoled`); pipes are a kernel object; there is no shared memory in M1 | 7.3, 7.5 |
| D42 | The root volume is chosen by `aero.root` or a unique root-type GUID; GPT handling is strict | 5.1, 1.9 |
| D43 | The kernel creates `File` and `Dir` objects from `storaged` tokens and sends `FS_CLOSE` on last close | 5.4 |
| D44 | Tier 2 block providers use `BLKDRV_*`; NVMe has deadlines and resets, and a request completes only after its DMA has stopped | 2.5, 5.5 |
| D45 | Regions carry DMA-direction flags (`DEV_READ`, `DEV_WRITE`) | 4.3 |
| D46 | Orderly shutdown with an unmount record, and a forced path when `init` is silent | 3.7 |
| D47 | Any uncorrected machine check panics; the default panic action is halt | 2.10 |
| D48 | TLB shootdown uses per-address-space generations that cover both PCIDs; IBPB is per trust group | 3.2, 2.8, 6.7 |
| D49 | Pages are zeroed on allocation with no off switch; kernel objects are charged to processes; log sources are rate-limited | 4.1, 4.5, 3.8 |
| D50 | CPU-state policy: `RDTSCP` required, `XCR0` without AVX-512/AMX, MTRR synchronization, no global pages with KPTI, `LA57` refused, compatibility mode unreachable | 0.5, 1.2, 2.1, 3.1 |
| D51 | A firmware-enabled IOMMU is taken over after the DMA quiesce; surprise removal replaces BAR mappings with a scratch page | 2.6, 2.5 |

---

## 9. Milestones & Exit Criteria

**M1 (first bootable, usable system).**

* Boots on QEMU q35 under OVMF with Secure Boot on (project key enrolled) and off, and on one real Intel and one real AMD machine from the hardware matrix.
* SMP works at `-smp 1, 2, 4, 8, 64`. TSC check and fallback tested.
* IOMMU on, interrupt remapping on. The sample Tier 2 driver for QEMU's `edu` device binds, does DMA and MSI, survives `kill -9` and restart, and an injected IOMMU fault quarantines it.
* NVMe Tier 1 driver. `storaged` mounts Section 5.6 case A read-write, cases B-D and F read-only, and refuses case E.
* RingPair ABI, handles, registered regions, `posix_spawn` (through `spawnd`), pthreads, libc subset, serial and framebuffer console, PS/2 keyboard.
* Security tests pass: a replayed older signed manifest is rejected with Secure Boot on; an NMI injected in the `SYSCALL` window recovers with KPTI on and off; a malicious XFS image on a removable disk compromises only its own `storaged` instance (fault injection).
* A scripted session boots to a shell on `consoled`, runs a pipeline of two spawned programs through `pipe()`, and `SHUTDOWN` leaves the XFS volume with a clean log (no replay at the next mount).
* The malicious-device tests of Section 10 pass for a Tier 1 and a Tier 2 driver.
* Ring-entry validation, ELF loader, manifest parser, XFS metadata and `libagpt` fuzz targets each run 1 hour clean in CI.
* Benchmarks T1-T5 in Section 11 are measured and recorded (meeting them is not an exit criterion; recording them is).

**M2.** Gate: the Section 11 targets (a miss of more than 20% on T1-T4 needs a recorded design review before M2 work starts). Scope: S3. Parallel AP bring-up. `MemObject` shared memory, Unix-domain sockets, job control, advisory file locks, `TRIM`, `relatime`, AVX-512 and AMX opt-in, cpufreq and deeper C-states, native PCIe hotplug and AER, multi-user permission enforcement. KASLR. PageCache and `mmap`. XFS reflink + rmapbt read-write, `nrext64`, extended attributes. Write fast path. USB xHCI and HID as Tier 1, `UsbDevice` capability. `netd` with a virtio-net and one real NIC driver. FAT service for the ESP. `poll`/`epoll`. OOM killer. NVMe SGL. Private file mappings with COW.

**M3.** S4. Persistent crash records (ACPI ERST/APEI), recovery from poisoned-page machine checks, early microcode loading. Driver signing. CET and PKS. Dynamic linker. TPM-sealed secrets. GPU support. Optional NVMe-to-GPU P2P.

---

## 10. Test & CI Strategy

* **QEMU/OVMF configurations.** Intel IOMMU:

```
qemu-system-x86_64 -accel kvm -machine q35,kernel-irqchip=split -cpu host,migratable=off,+invtsc -smp 4 -m 2G \
  -device intel-iommu,intremap=on,eim=on \
  -drive if=pflash,format=raw,readonly=on,file=OVMF_CODE.fd \
  -drive if=pflash,format=raw,file=OVMF_VARS.fd \
  -drive format=raw,file=esp.img \
  -drive if=none,id=nvm0,format=raw,file=xfs.img -device nvme,serial=aero0,drive=nvm0 \
  -device edu -serial stdio -display none -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
```

  An AMD configuration replaces the IOMMU device with `-device amd-iommu,intremap=on`. Both run at `-smp 1, 2, 4, 8, 64`. Flags are verified against the QEMU version pinned in CI. `esp.img` is a prebuilt FAT32 image (made in CI with `mkfs.vfat` and `mtools`), which avoids QEMU's `fat:` directory emulation and its size limits for an initrd of up to 256 MiB. Each configuration has two legs. The **KVM leg** (the command above) is mandatory in nightly CI: QEMU treats invariant TSC as unmigratable and exposes it only with `migratable=off` and `+invtsc`, and the leg expects the kernel to report invariant TSC. The **TCG leg** (`-accel tcg -cpu max`) runs on every commit and expects the hypervisor fallback of Section 0.5 (`TSC_UNSTABLE` set, HPET or ACPI PM clock); if a pinned QEMU does expose invariant TSC under TCG, that leg's expectation is flipped in the CI configuration, not in the kernel. The smoke test prints the CPU features it observed as its first serial line and fails the leg if the observation differs from the leg's expectation.
* **Smoke test.** Serial boot to `init`, `storaged` mount, a scripted read/write, clean power-off through `isa-debug-exit`.
* **Fault injection.** IOMMU faults, Tier 2 driver kills, Tier 1 abort (injected `driver_fault` and an injected spin loop), AML method overruns, a corrupt ring header, a corrupted `boot.sig`, a replayed older signed manifest, an NMI injected between `SYSCALL` and `swapgs` with KPTI on and off, a fault in a critical Tier 1 driver (must panic), `storaged` killed with grants outstanding.
* **Host-side fuzz targets** (pure functions, no kernel required): ring-entry validation, `FS_OP` message handling in `storaged`, the `spawnd` image validator (ELF loader parser), `libaxfs` metadata parsers, `libagpt`, manifest parser, boot-manifest parser.
* **ACPI.** Replay real DSDT/SSDT dumps through uACPI in CI; run uACPI against ACPICA's test AML.
* **Hardware matrix** on a rig with remote power control and serial capture: one Intel desktop (VT-d, NVMe), one AMD machine (AMD-Vi), one laptop (EC, battery, lid AML), and one machine with NVMe plus GPU for P2P **[M3]**.
* **Malicious-device model.** An out-of-tree QEMU device (`aero-evil`) that, on command from the test harness, issues DMA to an IOVA outside its domain and to the MSI window, raises an MSI-X storm, writes to its own configuration space, tries to enable ATS, and returns all ones for every read. The A2 and A3 tests run it bound to a Tier 2 driver and to a Tier 1 driver, and remove it while it is active (hot-removal).
* **Sanitizers and analysis.** Every host-side pure-function library builds and fuzzes under ASan and UBSan. A debug kernel leg uses GCC `-fsanitize=undefined` (minimal runtime) in **[M1]** and `-fsanitize=kernel-address` in **[M2]**. All builds use `-Wall -Wextra -Werror`, Core and the stub also build with `-fanalyzer`, and `aero-lint` runs on Tier 1 sources.
* **Reproducible builds.** Because the manifest signs hashes, CI builds the kernel, stub and initrd twice in clean containers with a fixed `SOURCE_DATE_EPOCH`, fixed paths and deterministic archive ordering, and fails if the SHA-512 of any artifact differs.
* **Mitigation regression tests.** On the hardware matrix a user-mode Meltdown and Spectre-v1 canary reads a kernel marker. With mitigations on it must fail. On a test-only kernel booted with `aero.mitigations=off` it is expected to leak on vulnerable CPUs, which proves the canary works. KPTI and PCID tests stress `munmap`, `mprotect` and `REGION_UNREGISTER` across CPUs, and check that no stale translation is used by remapping a canary page between threads.
* **Resource exhaustion.** A test process exhausts each limit of Section 4.5 in turn (handles, regions, VMAs, threads, children, pinned pages, pending service calls, kernel-object charge) and checks that only that process fails and the system keeps running.

### 10.1 Attacker-to-test traceability

| Attacker | Mechanism | Tests |
|---|---|---|
| A1 malicious process | Ring validation (6.1), handles (6.2), limits (4.5), KPTI, SMEP and SMAP (2.1), zeroing (4.1) | Ring fuzzing, corrupt-ring fault injection, mitigation canaries, resource exhaustion |
| A2 malicious driver or device | IOMMU and interrupt remapping (2.6), mediated configuration space and capabilities (2.5), Tier 1 containment (2.4) | `aero-evil` tests, `edu` driver lifecycle, IOMMU fault injection, Tier 1 abort and critical-driver panic |
| A3 external peripheral | Untrusted-port rule (2.6 item 9), ACPI hotplug (3.4), hot-removal (2.5), Tier 2 only | `aero-evil` hot-plug and hot-removal |
| A4 malicious filesystem image | One `storaged` instance per volume class (5.1), feature gating (5.3), kernel validation of `storaged` replies (5.4) | XFS metadata fuzzing, malicious removable image, `storaged` kill with grants outstanding |
| A5 ESP modification | Signed manifest, hashes, anti-rollback (1.3) | Corrupted `boot.sig`, replayed manifest, Secure Boot on and off |

---

## 11. Performance Targets & Baselines

The design goal is lower syscall and locking overhead, so it is measured. The targets below are the **M2 gate** (Section 9), not M1 exit criteria. They are measured on the reference rig (the Intel desktop in the matrix) against baseline versions pinned in CI. A miss of more than 20% on T1-T4 blocks M2 work until a design review is recorded; a smaller miss is recorded and reviewed at M2 exit. A miss never changes the spec automatically: the review decides whether the design or the target changes. No target has been measured yet.

| ID | Test | Baseline | Target |
|---|---|---|---|
| T1 | Empty `ring_enter` round trip | Raw `SYSCALL`/`SYSRET` on the same CPU | At most 400 cycles without KPTI, at most 1500 with KPTI |
| T2 | 4 KiB random read, queue depth 32, one thread, registered buffers, polled | SPDK on the same hardware | At least 95% of SPDK IOPS |
| T3 | Same, interrupt driven | Linux `io_uring` (`O_DIRECT`, registered buffers) on the same hardware | At least 90% of `io_uring` IOPS |
| T4 | File read through the extent-grant fast path | T3 on the raw block device | At least 90% of T3 |
| T5 | NVMe driver built as Tier 2 (polled, queue depth at least 16, batch at least 8) | The Tier 1 build | At least 75% of Tier 1 IOPS; latency delta reported |
| T6 | `malloc`/`free` pair, small object, single thread | none | At most 20 ns |
| T7 | 4 KiB synchronous write (`WRITE` then `FSYNC`), queue depth 1, through `storaged` | Linux XFS on the same hardware (`O_DSYNC`) | At least 60% of the Linux rate; the cost of the extra `storaged` hop is reported separately |

---

## Appendix A. Glossary

| Term | Meaning |
|---|---|
| ACS | PCIe Access Control Services; stops devices from talking peer-to-peer around the IOMMU |
| AP / BSP | Application processor / bootstrap processor |
| Capability / handle | Entry in a per-process table, validated on every use (Section 6.2) |
| Core Domain | Fully trusted CPL 0 kernel code |
| CPL | Current privilege level; AeroBSD uses 0 and 3 only |
| Entry-state page | Per-CPU page in the CPU entry area that `GS` points at; mapped in both KPTI views (Section 2.1) |
| `ExtentGrant` | Kernel-held list of a file's written extents, supplied by `storaged` (Section 5.4) |
| IST | Interrupt Stack Table; separate stacks for #DF, NMI, #MC, #DB |
| KPTI | Kernel page-table isolation (separate user and kernel CR3 views) |
| Paranoid entry | Exception entry that does not trust the current GS state (Section 2.1) |
| Region | Pinned, registered user memory range usable for zero-copy DMA (Section 4.3) |
| RingPair | Submission and completion queue pair in shared memory (formerly "URB") |
| Taint | Kernel mask recording that a security guarantee is off (Section 2.8) |
| Trust group | The unit the IBPB rule compares: a process's group is its parent's unless it is a Tier S service, a Tier 2 driver, or asked for `NEW_GROUP` (Section 6.7) |
| `consoled` | Tier S service implementing the terminal line discipline over `ConsoleDevice` (Section 7.5) |
| Tier 1 / Tier 2 / Tier S | In-tree CPL 0 driver / third-party CPL 3 driver / project-built CPL 3 system service |

---

## Appendix B. Revision 5 review findings and their resolutions

| Finding | Resolution | Section |
|---|---|---|
| `-mno-red-zone` missing; SSE policy inconsistent | Added; `-mgeneral-regs-only` kernel-wide; `KernelFpuGuard` | 0.4, 2.1 |
| S3 scope contradicted between 3.5 and 8.1 | S3 is M2, S4 is M3; hooks exist from M1 | 3.5, 3.6, D7 |
| Trampoline page memory type undefined | `EfiLoaderData` below `0xA0000`, converted to permanent `Trampoline` type; low page tables likewise | 1.2, 1.5 |
| NMI / `swapgs` window | Paranoid entry with `LSL`-based CPU lookup | 2.1 |
| Boot chain trust (Secure Boot, kernel verification) | Signed manifest, hashes, TPM measurement, taint on dev boot | 1.3 |
| ATS on untrusted devices | ATS/PRI/PASID off; external ports untrusted | 2.5, 2.6 |
| Ring payload TOCTOU beyond the entry | No in-place parsing; argument arenas; opcode discipline | 6.1 |
| Where XFS runs | `storaged` at CPL 3 with a kernel read fast path | 5.1, 5.4 |
| Per-I/O IOMMU cost, strict vs lazy | Registered regions, map once, strict invalidation always | 4.3, 2.6 |
| KPTI unconditional | Enabled only when needed | 2.8 |
| Tier 1 hang recovery not designed | NMI classification and abort-and-restart rules | 2.4 |
| Per-CPU data across `co_await` | `PerCpuGuard` plus suspend-hook assertion | 2.9 |
| Remote-free memory stranded | Orphan lists, pending bitmask, stated limitation | 4.4 |
| No page cache / mmap story | Deferred explicitly: M1 libc cache, M2 PageCache | 5.4 |
| No kernel heap design | Buddy allocator, magazines, `kmalloc` classes | 4.1, 4.2 |
| No fork/signals strategy | Decided | 7.3 |
| Networking, USB, display missing | Placed in milestones | 9 |
| No performance targets | Targets and baselines | 11 |
| URB name clash | Renamed `RingPair` | Reading guide |
| Default `mkfs.xfs` yields read-only volumes | Documented, recipe and CI matrix | 5.3, 5.6 |
| Manifest, supervisor, signing, test strategy open | Decided | 6.6, 10, D8-D9, D24 |

---

## Appendix C. Ratified choices (closed)

Every choice below was made where an earlier revision was silent. Revision 7 ratified each one, changing it where the review found a safety or performance reason. Items 28 onward were made and ratified in Revision 8. Decision numbers (D#) point to Section 8.

| # | Choice | Status |
|---|---|---|
| 1 | `storaged` and the XFS parser run at CPL 3 (D11) | Ratified. The cost is one IPC hop on writes, which T7 measures and the M2 write fast path reduces |
| 2 | Ed25519 + SHA-512 for the boot manifest, Monocypher as the reference implementation (D17) | Ratified |
| 3 | The kernel command line comes only from the signed manifest; the `systemd-boot` `options` line is ignored | Ratified |
| 4 | No `fork()` (D20) | Ratified |
| 5 | Four-syscall ABI, FreeBSD errno numbering (D21) | Ratified |
| 6 | `_OS = "Microsoft Windows NT"`, `_OSI` up to Windows 2015, no Linux or FreeBSD strings | Ratified; per-machine quirks stay in a table |
| 7 | Restart and quarantine numbers (100 ms to 30 s backoff; 5 crashes in 10 minutes for Tier 2, 3 faults in 10 minutes for Tier 1) | Ratified as normative defaults. Policy may only tighten them (Section 6.6) |
| 8 | Timeouts: 100 ms Tier 1 hang, 50 µs slice warning, 10 s hard lockup, 5 s AML method limit | Ratified with one change: the NMI watchdog now runs at a 1 s period and catches a Tier 1 hang with interrupts off in about 1 s (D34) |
| 9 | DMA ceilings: 256 MiB default, 4 GiB hard cap per Tier 2 driver | Ratified. `DmaBuffer` has its own accounting and counts toward the system pinned limit (Section 4.5) |
| 10 | Vector map and the 1 kHz Tier 1 watchdog tick | Ratified |
| 11 | M1 is anonymous-memory-only for registered regions and has no kernel page cache | Ratified. The libc per-descriptor cache covers small I/O; PageCache is M2 |
| 12 | `init` and `spawnd` have a minimal in-kernel ELF mapper; everything else loads through `spawnd` | Ratified |
| 13 | XFS M1 refuses `nrext64`, `meta_uuid`, `needsrepair` and mounts quota-enabled volumes read-only | Ratified. The `nrext64` default of current `mkfs.xfs` is confirmed (Appendix D) |
| 14 | Performance numbers in Section 11 are placeholders | Resolved: they are the M2 gate with a 20% review rule (D36). They are still unmeasured, and the spec says so |
| 15 | `spawnd` is a separate Tier S service; the kernel creates both `init` and `spawnd` (D26) | Ratified |
| 16 | Anti-rollback by manifest `sequence` and a Boot-Services-only NVRAM variable; manifest `flags` reserved (D27) | Ratified. A downgrade needs a newly signed manifest with a higher sequence |
| 17 | Capability-only authority; XFS owner and mode bits not enforced in M1 (D25) | Ratified. This is the largest limit on multi-user use until M2 |
| 18 | One `storaged` instance per volume class; no mount-point crossing in M1 (D30) | Ratified |
| 19 | Resource-limit defaults of Section 4.5 and no OOM killer in M1 (D29) | Resolved: values fixed, inherited downward, and scaled by RAM where a fixed number is unsafe on a small machine (D35) |
| 20 | 256 KiB entry-area slot and `GS` base in the entry area (D28) | Ratified |
| 21 | Invariant TSC required on bare metal only (D31) | Ratified. CI legs are defined from confirmed QEMU behaviour (Appendix D) |
| 22 | SMT on by default, tainted when the table calls it unsafe; L1TF by PTE inversion (D32) | Ratified |
| 23 | File operations beyond `OPEN`/`READ`/`WRITE`/`FSYNC` are one `FS_OP` opcode (D33) | Ratified |
| 24 | Driver install gate: `/drivers/` on the root volume plus an optional digest allow-list | Ratified; the allow-list only narrows |
| 25 | Direct map covers RAM-type ranges only; the boot identity map covers only the stub's own ranges | Ratified |
| 26 | The dev-boot stub reads the manifest for the command line; manifest `flags` has no dev-boot bit | Ratified |
| 27 | The initrd is capped at 256 MiB and holds only boot-critical files (D37) | Ratified (new in Revision 7) |
| 28 | The CQE is 32 bytes with a 64-bit `value` (D38) | Ratified. It removes the result-slot indirection for handles, addresses and nanoseconds; the cost is two CQEs per cache line instead of four |
| 29 | `noatime` by default in M1; a corrupted volume shuts down, and repair is external (5.2) | Ratified |
| 30 | The console is a Tier S service and pipes are a kernel object; no shared memory in M1 (D41) | Ratified |
| 31 | AVX-512 and AMX state are off in M1 (D50) | Ratified. They cost 2.5 KiB to 10 KiB per eager save and AMX needs a permission model |
| 32 | `RDTSCP` is a required CPU feature (D50) | Ratified |
| 33 | Any uncorrected machine check panics, and the default panic action is halt (D47) | Ratified. Halting keeps the screen readable; `aero.panic=reboot:<n>` is available |
| 34 | `DIE_WITH_PARENT` is on by default (6.7) | Ratified |
| 35 | IBPB is per trust group, and a user session is one group (D48) | Ratified |
| 36 | The kernel has no PID table; `kill` works only on children a process spawned (6.7) | Ratified. A consequence of the capability model, not an omission |
| 37 | Pages are zeroed on allocation with no off switch (D49) | Ratified |
| 38 | Compatibility mode is made unreachable by a non-present `0x18` descriptor and the absence of an LDT (2.1) | Ratified |
| 39 | Chains and barriers use `F_LINK` and `F_DRAIN` in `SqEntry.flags` (6.1) | Ratified |

---

## Appendix D. Revision 6 review findings and resolutions (closed)

Every finding below was resolved in Revision 6 draft 2 and ratified in Revision 7. The design choices made while fixing them are items 15-26 of Appendix C.

| Finding in draft 1 | Resolution | Section |
|---|---|---|
| KPTI entry-area slot (64 KiB) smaller than its contents (four 16 KiB IST stacks alone fill it, plus the I/O bitmap) | 256 KiB slot per CPU with the layout listed | 2.1, 2.2 |
| `SYSCALL` touched per-CPU data that the user view does not map | `GS` base points at an entry-state page inside the entry area | 2.1, 7.2 |
| Paranoid entry had no `CR3` handling and read a table outside the entry area | `CR3` saved, switched and restored; `percpu_entry_base[]` moved into the entry text | 2.1 |
| Private GDT loaded while interrupts and the firmware IDT were live | GDT loaded after `cli`, `CS` reloaded | 1.2 |
| Boot stack dropped with `PML4[0]`; boot page tables and GDT had no memory type; two reclaim points | Stack switch step; both covered by `BootInfoData`; one release point | 1.5, 1.7, 4.1 |
| Direct map covered the PCI hole and other MMIO | Direct map covers RAM-type ranges only; identity map reduced to the stub's own ranges | 1.6 |
| Memory-map slack of 32 entries; page-table allocation unlisted | Slack formula; every allocation in step 7; page-table budget rule | 1.2, 1.6 |
| AP trampoline did not enable `EFER.NXE` | Added | 3.1 |
| Image parser ran in `init`, which holds every Tier S capability | Separate `spawnd`; kernel re-checks its mapping plan | 0.1, 0.3, 2.7, 7.1 |
| `RingPoll` and the spawn right had no bit; `TRANSFER`/`WAIT` undefined; combined opcodes without selector; `DEV_GRANT` listed as Tier 2 | Rights 8-9, rights semantics, `flags` sub-operation, split `DEV_*` rows | 6.1, 6.2 |
| `critical` flag consulted only on the NMI path | Every fault of a critical driver panics | 2.4 |
| Abort steps ambiguous about NMI context; arena freed before requests completed; frame rewrite left stale state | Steps 3-7 in the worker; steps 5 and 6 swapped; frame rewrite resets state; NMI path rules | 2.4, 2.9 |
| `TimePage` multiply could overflow | 128-bit multiply, ordering rules, refresh interval | 3.3 |
| `REQ_CFG_WRITE` lacked the critical bit; `SIGNATURE` had it, so signed manifests would be rejected by older supervisors | `0x8024` and `0x7FF0` | 6.6 |
| Dev-boot check ran before `SecureBoot` was read; `dev_boot` flag undefined; manifest length unchecked | Read moved to step 3; flag reserved; exact size and structure checks | 1.2, 1.3 |
| `GetVariable` described as a Boot Services function | Described as a Runtime Services entry point used before `ExitBootServices` | 1.2, 1.8 |
| Replay of an old signed manifest; A5 claim silent about Secure Boot off | `sequence` and `AeroBootSeq`; `T_SECURE_BOOT_OFF` | 1.3, 2.8 |
| One `storaged` held every disk, including the root volume | One instance per volume class | 5.1 |
| No access-control model, spawn inheritance or service policy | Authority model | 6.7 |
| No namespace or mount model | Beneath-`Dir` resolution, no mount crossing in M1 | 5.7 |
| No resource limits beyond `max_pages` | Limits table; M1 out-of-memory behaviour | 4.5 |
| AML deny list omitted ECAM, device BARs and port `0xCF8` | Added | 3.4 |
| L1TF and SMT policy missing | Added | 2.8 |
| Taint rule contradicted the table (absent SMEP/SMAP, informational bits) | New bits; informational bits labelled | 0.5, 2.8 |
| `_OSC` missing; power-off lacked `_PTS(5)`/`_GTS(5)` | Added | 3.4, 3.5 |
| No file operations beyond `OPEN`/`READ`/`WRITE`/`FSYNC` | `FS_OP` opcode | 6.1 |
| Fast-path alignment unspecified; `storaged` death left grants undefined | Slow-path rule; grant revocation | 5.4 |
| Compatibility-format interrupts could bypass remapping | Blocked once remapping is on | 2.6 |
| KASLR claim contradicted the `-fno-pic` ET_EXEC build; direct-map slide range | M2 build change; slide rule | 2.2 |
| Invariant TSC required, but QEMU CI may not expose it | Bare-metal-only requirement, hypervisor fallback, CI notes | 0.5, 3.3, 10 |
| `fat:rw:` ESP for a 1 GiB initrd | Prebuilt `esp.img` | 10 |
| `mkfs.xfs` recipe did not clear `nrext64` | `nrext64=0` added | 5.3, 5.6 |

### D.2 External facts, now resolved

| Item | Outcome | Where |
|---|---|---|
| QEMU and invariant TSC | Confirmed: QEMU marks invariant TSC unmigratable, so a guest sees it only with `migratable=off` and `+invtsc` (under KVM). Not confirmed for TCG, so the spec does not depend on it: the TCG leg expects the fallback, the KVM leg expects invariant TSC, and the smoke test fails any leg whose observed features differ from its expectation | 0.5, 3.3, 10 |
| QEMU `fat:` limits | Moot: CI uses a prebuilt `esp.img` | 10 |
| `xfsprogs` defaults | Confirmed: `mkfs.xfs` 6.5 and later enable `nrext64` by default (the option exists from 5.19), and current releases also enable `rmapbt`. The recipe keeps `reflink=0,rmapbt=0` and `nrext64=0` | 5.3, 5.6 |

---

## Appendix E. Revision 7 changes

Revision 7 resolves Appendices C and D and fixes the problems a second full read of draft 2 found.

| Finding in draft 2 | Resolution | Section |
|---|---|---|
| `KernelFpuGuard` cross-reference pointed at Section 2.2 | Corrected to 2.1 | 0.4 |
| `DmaBuffer` cap (4 GiB per driver) conflicted with the 1 GiB per-process pinned limit | Separate accounting; both count toward the system pinned limit | 2.5, 4.5 |
| Resource limits had no inheritance rule; system-wide thread and process limits ignored RAM | Inherited downward; limits scale with RAM | 4.5 |
| The `POLL` right had no handle to be checked on | Checked on the caller's own `Process` handle | 6.1, 6.2 |
| Delivery of `BlockDevice` handles for removable disks was undefined | Delivered to `init` only, with `TRANSFER` | 5.1 |
| Memory-map slack of 16 extra entries was thin; no rule for a too-small buffer | Slack 32; the stub halts on `EFI_BUFFER_TOO_SMALL` | 1.2 |
| The 10 s NMI watchdog was too slow for a Tier 1 hang with interrupts off | 1 s period, two-stage check, 10 s hard lockup | 2.4 |
| A 1 GiB initrd cap allowed long boot-time reads and hashing before the kernel runs | 256 MiB cap, boot-critical files only | 1.2, 10 |
| Section 11 numbers were "placeholders" with no consequence | M2 gate with a 20% review rule; write-path target T7 added | 9, 11 |
| Restart policy could in principle loosen the defaults | Policy may only tighten them | 6.6 |
| CI CPU flags did not expose invariant TSC and had no TCG expectation | Two legs with stated expectations | 10 |
| `nrext64` default of `mkfs.xfs` unverified | Confirmed from 6.5; recipe note corrected | 5.3 |
| Section 8 said nothing was open in Revision 6 | Restated for Revision 7; D34-D37 added | 8 |

---

## Appendix F. Revision 8 changes

Revision 8 closes the gaps a full audit of Revision 7 found. Each row names the gap and where it is now specified.

| Gap in Revision 7 | Resolution | Section |
|---|---|---|
| Opcode arguments, `CqEntry` use, ring address delivery, `ring_enter` return and flags undefined | Per-opcode encoding table, 32-byte CQE with `value`, `RingParams` page, `ring_enter` contract | 6.1, 6.8 |
| No way to kill, cancel, order or register a fault handler | `PROC_SIGNAL`, `CANCEL`, `F_LINK`/`F_DRAIN`, `FAULT_HANDLER_SET` and `ENTER_UPRET` | 6.1, 6.3 |
| No wall-clock set, log read, shutdown or TLS operation | `TIME_SET`, `LOG_READ`, `SHUTDOWN`, `THREAD_SET_TLS` and their authority handles | 6.1, 6.2, 6.7 |
| No console, stdio or pipes | `consoled`, `ConsoleDevice`, `PIPE_CREATE`; shared memory deferred to M2 and stated | 7.3, 7.5 |
| Spawn lacked argv, envp, cwd, stdio, class, stack size, TLS, futex ops, exit and orphan rules | `SpawnRequest`, auxiliary vector, `THREAD_SET_TLS`, futex operations, process lifetime | 6.3, 6.7, 6.8, 7.1 |
| Root volume undefined; GPT corruption policy missing | `aero.root` or unique root-type GUID; strict GPT | 5.1, 1.9 |
| File object creation, close notification and grant creation undefined | Kernel-created objects from `storaged` tokens, `FS_CLOSE`, grant in the open reply | 5.4 |
| Tier 2 block drivers had no kernel interface; UUID services vs name registry | `BLKDRV_*`; `drv/<uuid>` names | 2.5, 6.7, 6.1 |
| Region DMA direction undefined | `DEV_READ` and `DEV_WRITE` flags | 4.3 |
| No orderly shutdown | Six-step sequence with forced path | 3.7 |
| No machine-check or panic policy | Uncorrected panics, CMCI handling, panic sequence | 2.10 |
| MTRR sync, `RDTSCP`, `LA57`, `XCR0`, `CR4.PGE` | Specified | 0.5, 1.2, 2.1, 3.1 |
| TLB shootdown ignored PCID and KPTI | Generation scheme covering both PCIDs | 3.2 |
| "Different trust" undefined for IBPB | Trust groups | 2.8, 6.7 |
| No zeroing guarantee | Zero on allocation, no off switch | 4.1 |
| Kernel-side memory not charged; no service queue limits; no log rate limit or reader | Charge, VMA and queue limits; kernel log section | 4.5, 6.1, 3.8 |
| No NVMe timeout or reset policy | Deadlines, abort, reset, completion-after-quiesce rule | 5.5, 2.5 |
| Firmware-enabled IOMMU, ACS quirks, hot-removal | Takeover sequence, quirk table, `GONE` handling | 2.6, 2.5 |
| MADT overrides, idle and thermal policy, microcode, 32-bit userland | Specified; compatibility mode made unreachable | 3.2, 3.4, 0.5, 2.1 |
| XFS counters, atime, limits, corruption, locks, TRIM, encryption | Specified or deferred with a stated milestone | 5.2 |
| No huge pages; W^X transition ambiguous | `HUGE` flag; RW-to-RX in one call | 4.3 |
| No ABI version, libc subset or error set | `AT_AERO_ABI`, stability rule, libc subset, error set | 7.4, 6.8 |
| No scheduling-class assignment | Spawn-request class, lower-only change, aging | 6.4 |
| Command-line grammar, `SetupMode`, `sequence` recovery, GOP choice, ELF segment types | Specified | 1.2, 1.3, 1.9 |
| No attacker-to-test mapping; no malicious-device model, sanitizers, reproducible builds, mitigation canaries | Traceability matrix and new test items | 10, 10.1 |
