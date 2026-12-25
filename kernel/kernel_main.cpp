// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — kernel_main: top-level boot sequence (§1.7)
// Called from kernel_entry (assembly) with BootInfo* in RDI.
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include <aero/pmm.h>
#include "../boot/boot_info.h"
#include "vm.h"
#include "kmalloc.h"
#include "gdt.h"
#include "acpi.h"
#include "apic.h"
#include "smp.h"
#include "process.h"
#include "elf_loader.h"
#include "caps.h"
#include "cpu_features.h"
#include "nvme.h"
#include "timepage.h"
#include "kclock.h"
#include "mitigation_table.h"
#include "ps2.h"
#include "iommu.h"
#include "tpm.h"
#include "drivers/xhci.h"

// Kernel taint mask (§2.8)
u32 kernel_taint = 0;

static char g_cmdline[1024] = {};
static u32  g_cmdline_len = 0;

extern "C" const char *kernel_get_cmdline(u32 *out_len) {
    if (out_len) *out_len = g_cmdline_len;
    return g_cmdline;
}

// Decided in check_required_cpu_features() (spec 0.5, D31) and used when the
// clock and TimePage are created: true only under a hypervisor without an
// invariant TSC.
static bool g_tsc_unstable = false;

// ── CPU feature check (§0.5) ───────────────────────────────────────────────
static void check_required_cpu_features() {
    // Check: long mode (we're in it), NX, SYSCALL, PAT, XSAVE, CX16,
    // invariant TSC, local APIC.
    u32 eax, ebx, ecx, edx;

    // CPUID 1: NX (EFER), SYSCALL (EDX bit 11), PAT (EDX bit 16), XSAVE (ECX bit 26)
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(1),"c"(0));
    bool hypervisor = (ecx >> 31) & 1;     // CPUID.1:ECX[31]
    if (!(edx & (1 << 11))) KPANIC("CPU missing SYSCALL/SYSRET");
    if (!(edx & (1 << 16))) KPANIC("CPU missing PAT");
    if (!(ecx & (1 << 26))) KPANIC("CPU missing XSAVE");
    if (!(ecx & (1 << 13))) KPANIC("CPU missing CX16 (CMPXCHG16B)");
    if (!(edx & (1 << 9)))  KPANIC("CPU missing local APIC");

    // CPUID 0x80000001: NX (EDX bit 20), invariant TSC
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(0x80000001),"c"(0));
    if (!(edx & (1 << 20))) KPANIC("CPU missing NX bit");

    // Invariant TSC: CPUID 0x80000007 EDX bit 8 (the leaf only exists if the
    // maximum extended leaf reaches it).
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(0x80000000),"c"(0));
    bool invariant_tsc = false;
    if (eax >= 0x80000007) {
        __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(0x80000007),"c"(0));
        invariant_tsc = (edx >> 8) & 1;
    }
    if (!invariant_tsc) {
        // Spec 0.5 / D31: required on bare metal, so boot stops. Under a hypervisor
        // it is allowed; the TimePage then carries TSC_UNSTABLE from the start and
        // the monotonic clock is the ACPI PM timer (see kclock).
        if (!hypervisor) KPANIC("CPU missing invariant TSC (required on bare metal)");
        g_tsc_unstable = true;
        console::puts("[cpu] no invariant TSC under a hypervisor: TSC_UNSTABLE, "
                      "monotonic clock will be the ACPI PM timer\n");
    }
}

// ── CSPRNG init (§0.5) ────────────────────────────────────────────────────
static u64 csprng_state[4];

static void csprng_init(const u8 *seed64) {
    // Mix rng_seed (64 bytes) into state using xoshiro256** style
    for (int i = 0; i < 4; i++) {
        u64 v = 0;
        for (int j = 0; j < 8; j++)
            v |= (u64)seed64[i * 8 + j] << (j * 8);
        csprng_state[i] = v;
    }
    // Also try RDRAND
    u64 rand_val;
    for (int i = 0; i < 64; i++) {
        unsigned char ok;
        __asm__ volatile("rdrand %0; setc %1" : "=r"(rand_val), "=qm"(ok));
        if (ok)
            csprng_state[i % 4] ^= rand_val;
    }
    if (csprng_state[0] == 0 && csprng_state[1] == 0 &&
        csprng_state[2] == 0 && csprng_state[3] == 0) {
        kernel_taint |= (1 << 4);  // T_WEAK_ENTROPY
        console::puts("[rng] WARNING: no hardware entropy, setting T_WEAK_ENTROPY\n");
    }
}

static inline u64 rot_l64(u64 x, int k) {
    return (x << k) | (x >> (64 - k));
}

u64 csprng_next() {
    // xoshiro256** — simplified for kernel use
    u64 result = rot_l64(csprng_state[1] * 5, 7) * 9;
    u64 t = csprng_state[1] << 17;
    csprng_state[2] ^= csprng_state[0];
    csprng_state[3] ^= csprng_state[1];
    csprng_state[1] ^= csprng_state[2];
    csprng_state[0] ^= csprng_state[3];
    csprng_state[2] ^= t;
    csprng_state[3] = rot_l64(csprng_state[3], 45);
    return result;
}

// ── USTAR initrd parser (§1.7, §2.7) ─────────────────────────────────────
struct UstarHdr {
    char name[100];
    char mode[8];
    char uid[8], gid[8];
    char size[12];   // octal string
    char mtime[12];
    char checksum[8];
    char type;       // '0' or '\0' = regular file, '5' = dir
    char link[100];
    char ustar[6];   // "ustar"
    char ustar_ver[2];
    char owner[32], group[32];
    char devmaj[8], devmin[8];
    char prefix[155];
    char _pad[12];
} PACKED;

static_assert(sizeof(UstarHdr) == 512);

static u64 octal_to_u64(const char *s, int n) {
    u64 v = 0;
    for (int i = 0; i < n && s[i] >= '0' && s[i] <= '7'; i++)
        v = v * 8 + (s[i] - '0');
    return v;
}

struct InitrdFile {
    const char *name;
    const u8   *data;
    u64         size;
};

static InitrdFile initrd_files[256];
static u32 initrd_file_count = 0;

static void parse_initrd(const u8 *initrd, u64 initrd_size) {
    const u8 *p = initrd;
    const u8 *end = initrd + initrd_size;

    while (p + 512 <= end) {
        const UstarHdr *hdr = (const UstarHdr *)p;
        if (hdr->name[0] == '\0') break;  // two zero blocks = end

        u64 file_size = octal_to_u64(hdr->size, 12);
        p += 512;

        if (hdr->type == '0' || hdr->type == '\0') {
            // Regular file
            if (initrd_file_count < 256) {
                // `tar -C dir -c .` stores names as "./bin/init"; normalize.
                const char *nm = hdr->name;
                while (nm[0] == '.' && nm[1] == '/') nm += 2;
                initrd_files[initrd_file_count++] = {
                    nm, p, file_size
                };
            }
        }
        // Advance to next 512-byte aligned block
        p += (file_size + 511) & ~(u64)511;
    }
    console::printf("[initrd] %u file(s)\n", initrd_file_count);
}

static const InitrdFile *find_initrd_file(const char *name) {
    for (u32 i = 0; i < initrd_file_count; i++) {
        const char *a = initrd_files[i].name, *b = name;
        while (*a && *a == *b) { a++; b++; }
        if (*a == *b) return &initrd_files[i];
    }
    return nullptr;
}

// Used by OP_PROC_SPAWN to find a program in the initrd by path.
bool initrd_lookup(const char *name, const u8 **data, u64 *size) {
    const InitrdFile *f = find_initrd_file(name);
    if (!f) return false;
    *data = f->data;
    *size = f->size;
    return true;
}

// ── Early CPU microcode loader from initrd (§0.5, §9 M3) ───────────────────
struct IntelMicrocodeHdr {
    u32 header_ver;
    u32 update_rev;
    u32 date;
    u32 proc_sig;
    u32 checksum;
    u32 loader_ver;
    u32 proc_flags;
    u32 data_size;
    u32 total_size;
    u32 reserved[3];
} PACKED;

static void load_early_microcode() {
    u32 rev_before = cpu_microcode_rev();
    const InitrdFile *uf = find_initrd_file("ucode/intel.bin");
    if (!uf) uf = find_initrd_file("microcode.bin");
    if (uf && uf->size >= sizeof(IntelMicrocodeHdr)) {
        const auto *hdr = (const IntelMicrocodeHdr *)uf->data;
        u32 eax, ebx, ecx, edx;
        __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(1),"c"(0));
        if (hdr->header_ver == 1 && hdr->proc_sig == eax && hdr->update_rev > rev_before) {
            u64 payload_pa = virt_to_phys((vaddr_t)(uf->data + sizeof(IntelMicrocodeHdr)));
            wrmsr(0x79, payload_pa); // IA32_BIOS_UPDT_TRIG
            u32 rev_after = cpu_microcode_rev();
            console::printf("[ucode] updated microcode 0x%x -> 0x%x (§0.5, §9 M3)\n",
                            rev_before, rev_after);
            return;
        }
    }
    console::printf("[ucode] revision=0x%x (early initrd microcode loader ready, §0.5 M3)\n", rev_before);
}

// ── PCI scan stub (to find NVMe BAR0) ────────────────────────────────────
static paddr_t find_nvme_bar0(u64 *out_size) {
    // Scan PCI bus 0 for device class 0x010802 (NVMe = Mass Storage, NVM, NVM Express)
    for (u32 bus = 0; bus < 256; bus++) {
        for (u32 dev = 0; dev < 32; dev++) {
            for (u32 fn = 0; fn < 8; fn++) {
                u32 addr = (1u << 31) | (bus << 16) | (dev << 11) | (fn << 8);
                outl(0xCF8, addr | 0x00);
                u32 vendor_dev = inl(0xCFC);
                if ((vendor_dev & 0xFFFF) == 0xFFFF) continue;

                outl(0xCF8, addr | 0x08);
                u32 class_rev = inl(0xCFC);
                u32 classcode = class_rev >> 8;

                if (vendor_dev == ((0x11E8u << 16) | 0x1234u)) {
                    // QEMU edu device (Tier 2 sample target, §9)
                    outl(0xCF8, addr | 0x10);
                    u32 edu_bar = inl(0xCFC) & ~0xFu;
                    console::printf("[pci] edu at bus=%u dev=%u fn=%u BAR0=0x%x (Tier 2 ready)\n",
                                    bus, dev, fn, edu_bar);
                }

                if (classcode == 0x010802) {  // NVMe
                    // Read BAR0 (64-bit MMIO BAR)
                    outl(0xCF8, addr | 0x10);
                    u32 bar0_lo = inl(0xCFC);
                    outl(0xCF8, addr | 0x14);
                    u32 bar0_hi = inl(0xCFC);

                    // Write all-1s to get size
                    outl(0xCF8, addr | 0x10);
                    outl(0xCFC, 0xFFFFFFFF);
                    u32 size_lo = inl(0xCFC);
                    outl(0xCF8, addr | 0x10);
                    outl(0xCFC, bar0_lo);  // restore

                    paddr_t bar = ((u64)bar0_hi << 32) | (bar0_lo & ~0xFULL);
                    // Size must be computed in 32 bits: with a u64 mask the ~ flips the
                    // upper 32 bits too and yields 0xFFFFFFFF000xxxxx (exabytes).
                    u32 size32 = (u32)(~(size_lo & ~0xFu) + 1u);
                    *out_size = (size32 != 0) ? size32 : 4ULL * 1024 * 1024;

                    console::printf("[pci] NVMe at bus=%u dev=%u fn=%u BAR0=0x%lx size=0x%lx\n",
                                    bus, dev, fn, bar, *out_size);

                    // Enable bus-master + memory-space
                    outl(0xCF8, addr | 0x04);
                    u32 cmd = inl(0xCFC);
                    outl(0xCFC, cmd | 0x06);

                    return bar;
                }
            }
        }
    }
    return 0;
}

static paddr_t find_xhci_bar0(u64 *out_size) {
    for (u32 bus = 0; bus < 256; bus++) {
        for (u32 dev = 0; dev < 32; dev++) {
            for (u32 fn = 0; fn < 8; fn++) {
                u32 addr = (1u << 31) | (bus << 16) | (dev << 11) | (fn << 8);
                outl(0xCF8, addr | 0x00);
                u32 vendor_dev = inl(0xCFC);
                if ((vendor_dev & 0xFFFF) == 0xFFFF) continue;

                outl(0xCF8, addr | 0x08);
                u32 class_rev = inl(0xCFC);
                u32 classcode = class_rev >> 8;

                if (classcode == 0x0C0330) {  // USB xHCI
                    outl(0xCF8, addr | 0x10);
                    u32 bar0_lo = inl(0xCFC);
                    outl(0xCF8, addr | 0x14);
                    u32 bar0_hi = inl(0xCFC);

                    outl(0xCF8, addr | 0x10);
                    outl(0xCFC, 0xFFFFFFFF);
                    u32 size_lo = inl(0xCFC);
                    outl(0xCF8, addr | 0x10);
                    outl(0xCFC, bar0_lo);

                    paddr_t bar = ((u64)bar0_hi << 32) | (bar0_lo & ~0xFULL);
                    u32 size32 = (u32)(~(size_lo & ~0xFu) + 1u);
                    *out_size = (size32 != 0) ? size32 : 64ULL * 1024;

                    console::printf("[pci] xHCI USB controller at bus=%u dev=%u fn=%u BAR0=0x%lx size=0x%lx\n",
                                    bus, dev, fn, bar, *out_size);

                    // Enable bus-master + memory-space
                    outl(0xCF8, addr | 0x04);
                    u32 cmd = inl(0xCFC);
                    outl(0xCFC, cmd | 0x06);

                    return bar;
                }
            }
        }
    }
    return 0;
}

// ── kernel_main ───────────────────────────────────────────────────────────
extern "C" [[noreturn]] void kernel_main(const BootInfo *bi) {
    // 1. Validate BootInfo
    if (bi->magic != BOOTINFO_MAGIC)      KPANIC("BootInfo magic invalid");
    if (bi->abi_version != BOOTINFO_VERSION) KPANIC("BootInfo version mismatch");

    // 2. Serial console (§1.7 step 2)
    console::init_serial();
    console::puts("\n\nAeroBSD kernel starting\n");
    console::printf("  Revision 6 / M1\n");
    console::printf("  BootInfo at 0x%lx\n", (u64)bi);

    // 3. Check required CPU features (§0.5)
    check_required_cpu_features();

    // 4. Taint flags from boot
    if (bi->flags & BOOTFLAG_INSECURE_BOOT) {
        kernel_taint |= (1 << 0);  // T_INSECURE_BOOT
        console::puts("[taint] T_INSECURE_BOOT\n");
    }

    // 4b. Record command line from boot manifest (§1.3, §1.9)
    if (bi->cmdline_phys && bi->cmdline_len) {
        const char *cmd = (const char *)phys_to_virt(bi->cmdline_phys);
        u32 len = bi->cmdline_len < 1023 ? bi->cmdline_len : 1023;
        __builtin_memcpy(g_cmdline, cmd, len);
        g_cmdline[len] = '\0';
        g_cmdline_len = len;
        console::printf("[boot] cmdline: %s\n", g_cmdline);
    }

    // 5. Page allocator init (§4.1)
    const AeroMemEntry *mmap = (const AeroMemEntry *)phys_to_virt(bi->memmap_phys);
    pmm::init(mmap, bi->memmap_count);

    // 6. VM init: final page tables, PAT, MMIO (§1.7 step 4, §2.2)
    vm::init(bi);
    console::puts("[vm] final page tables loaded\n");
    if (bi->kernel_virt != 0xFFFFFFFF80000000ULL) {
        console::printf("[vm] KASLR: kernel slide 0x%lx applied (virt=0x%lx)\n",
                        (u64)(bi->kernel_virt - 0xFFFFFFFF80000000ULL), (u64)bi->kernel_virt);
    } else {
        console::puts("[vm] KASLR: base layout active (virt=0xFFFFFFFF80000000)\n");
    }

    // 7. Framebuffer console (§1.7 step 5)
    if (bi->framebuffer.valid) {
        console::init_framebuffer(bi->framebuffer.phys,
                                   bi->framebuffer.width,
                                   bi->framebuffer.height,
                                   bi->framebuffer.stride_px,
                                   bi->framebuffer.format);
        console::puts("AeroBSD\n");
    }

    // 8. Scrub RNG seed (§1.7 step 6)
    csprng_init(bi->rng_seed);
    __builtin_memset((void *)bi->rng_seed, 0, 64);

    // 9. Kernel heap
    kmalloc_init();

    // 10. BSP per-CPU setup (GDT, IDT, LAPIC, SYSCALL MSRs)
    setup_early_idt();   // replaced below, but guards against early exceptions
    percpu_init_bsp();
    idt_init();
    cpu_enable_features();
    apic::pic_disable();   // spec 3.2; BSP only, before the first sti()
    apic::init();
    apic::calibrate_tsc();
    cpu_setup_syscall();
    sti();

    console::puts("[cpu] BSP initialized\n");
    console::printf("[cpu] M3 extensions: CET_SS=%s CET_IBT=%s PKS=%s\n",
                    cpu_has_cet_ss() ? "yes" : "no",
                    cpu_has_cet_ibt() ? "yes" : "no",
                    cpu_has_pks() ? "yes" : "no");

    // 11. ACPI / MADT
    acpi::init(bi->rsdp_phys);
    acpi::ioapic_init();
    acpi::cpufreq_init();
    acpi::pcie_aer_init();
    acpi::erst_init();
    {
        acpi::ErstCrashRecord rec = {};
        bool w_ok = acpi::erst_write_record(1, 0xdeadbeefULL, 0xcafebabeULL, 0, kernel_taint);
        bool r_ok = w_ok && acpi::erst_read_boot_record(&rec) &&
                    rec.magic == 0x45525354U && rec.reason == 1 && rec.rip == 0xdeadbeefULL;
        acpi::erst_clear_records();
        acpi::ErstCrashRecord cleared = {};
        bool c_ok = !acpi::erst_read_boot_record(&cleared);
        console::printf("[acpi] ERST record write/readback/clear self-test: write=%s read=%s clear=%s\n",
                        w_ok ? "OK" : "FAIL", r_ok ? "OK" : "FAIL", c_ok ? "OK" : "FAIL");
    }

    // 11b. PS/2 keyboard (Tier 1, §2.3)
    ps2::init();

    // 11c. IOMMU (§2.6) — after ACPI, before SMP so APs see it active
    iommu::init();

    // 11d. TPM 2.0 & PCR-sealed secrets (§1.2 step 11, §9 M3)
    tpm::init((bi->flags & BOOTFLAG_TPM_PRESENT) != 0);
    if (bi->initrd_phys && bi->initrd_size) {
        u64 meas_len = bi->initrd_size < 4096 ? bi->initrd_size : 4096;
        tpm::extend_pcr(4, (const void *)phys_to_virt(bi->initrd_phys), meas_len);
    }
    tpm::extend_pcr(12, g_cmdline, sizeof(g_cmdline));
    {
        static const u8 test_secret[16] = {'A','E','R','O','B','S','D','-','M','3','-','S','E','A','L','!'};
        u8 blob[320] = {};
        u32 blen = 0;
        u8 unsealed[256] = {};
        u32 ulen = 0;
        bool sealed_ok = tpm::seal_secret(test_secret, sizeof(test_secret), blob, &blen);
        bool unsealed_ok = sealed_ok && tpm::unseal_secret(blob, blen, unsealed, &ulen) &&
                           ulen == sizeof(test_secret) &&
                           __builtin_memcmp(unsealed, test_secret, sizeof(test_secret)) == 0;
        if (blen > 0) blob[blen - 1] ^= 0x01; // tamper ciphertext
        bool tamper_rejected = sealed_ok && !tpm::unseal_secret(blob, blen, unsealed, &ulen);
        console::printf("[tpm] PCR-bound seal/unseal/tamper-reject self-test: seal=%s unseal=%s tamper=%s\n",
                        sealed_ok ? "OK" : "FAIL",
                        unsealed_ok ? "OK" : "FAIL",
                        tamper_rejected ? "REJECTED" : "FAIL");
    }

    // 12. CSPRNG seeding complete; init ASLR
    elf_loader_init(csprng_next());

    // 13. Scheduler init
    scheduler_init();

    // 14. Speculative execution mitigations (§2.8)
    mitigation_table_init();

    // 14b. Clock + TimePage init — after ACPI (FADT) and TSC calibration (§3.3, §3.5).
    // g_tsc_unstable comes from check_required_cpu_features().
    kclock::init(apic::tsc_hz(), g_tsc_unstable);   // reads the RTC; same origin as the page
    timepage::init(apic::tsc_hz(), g_tsc_unstable, kclock::wall_origin_ns());

    // 14c. Parse initrd early and load CPU microcode before AP wake (§0.5, §9 M3)
    console::printf("[initrd] phys=0x%lx size=%lu\n", bi->initrd_phys, bi->initrd_size);
    parse_initrd((const u8 *)phys_to_virt(bi->initrd_phys), bi->initrd_size);
    load_early_microcode();

    // 15. SMP bring-up (§3.1, one AP at a time for M1)
    smp_bringup(acpi::cpu_entries(), acpi::cpu_count(),
                bi->trampoline_phys, bi->low_pt_phys,
                vm::kernel_pml4_phys_addr());

    // 16. Print taint mask
    if (kernel_taint) {
        console::printf("[taint] mask=0x%x\n", kernel_taint);
    } else {
        console::puts("[taint] clean\n");
    }

    // 17. Discover and initialize NVMe (Tier 1) and AHCI ESP
    u64 nvme_bar_size = 0;
    paddr_t nvme_bar0 = find_nvme_bar0(&nvme_bar_size);
    if (nvme_bar0) {
        if (!nvme_init(nvme_bar0, nvme_bar_size))
            console::puts("[nvme] init failed\n");
    } else {
        console::puts("[nvme] not found (no NVMe device on bus 0)\n");
    }
    ahci_init();

    // 18b. Discover and initialize USB xHCI (Tier 1, §9 M2)
    u64 xhci_bar_size = 0;
    paddr_t xhci_bar0 = find_xhci_bar0(&xhci_bar_size);
    if (xhci_bar0) {
        if (!xhci_init(xhci_bar0, xhci_bar_size))
            console::puts("[xhci] init failed\n");
    }

    // 18c. Probe GPU & NVMe-to-GPU P2P DMA capability (§5.4, §9 M3)
    gpu_probe_and_check_p2p();

    // 19. Spawn init (PID 1) from initrd
    const InitrdFile *init_file = find_initrd_file("init");
    if (!init_file) init_file = find_initrd_file("bin/init");
    if (!init_file) KPANIC("init not found in initrd");

    console::printf("[init] loading %s (%lu bytes)\n", init_file->name, init_file->size);
    Process *init_proc = elf_spawn(init_file->data, init_file->size, 0, ELF_SPAWN_PROC_TOKEN);
    if (!init_proc) KPANIC("failed to spawn init");
    init_proc->is_tier_s = true;
    process_set_name(init_proc, "init");

    console::printf("[init] PID %u spawned\n", init_proc->pid);

    // 20. Enter scheduler (this becomes the idle thread for CPU 0)
    console::puts("[kernel] entering scheduler\n");

    // Arm the timer for the first preemption
    apic::schedule_timer_ns(4000000);  // 4 ms

    // Enable LAPIC timer interrupt and fall into idle
    scheduler_idle_loop();
    __builtin_unreachable();
}
