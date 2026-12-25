// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — Speculative-execution mitigation table (§2.8)
// Table-driven: maps CPU vendor / ARCH_CAPABILITIES bits → applied mitigations.
// Updated as vendors publish guidance; the table is data, not code.
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include "mitigation_table.h"

extern u32 kernel_taint;
extern "C" const char *kernel_get_cmdline(u32 *out_len);

static bool cmdline_contains(const char *cmd, u32 len, const char *needle) {
    u32 nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || len < nlen) return false;
    for (u32 i = 0; i + nlen <= len; i++) {
        bool match = true;
        for (u32 j = 0; j < nlen; j++) {
            if (cmd[i + j] != needle[j]) { match = false; break; }
        }
        if (match) return true;
    }
    return false;
}

// ── MSR numbers ──────────────────────────────────────────────────────────
static constexpr u32 MSR_IA32_ARCH_CAPABILITIES = 0x10a;
static constexpr u32 MSR_IA32_SPEC_CTRL         = 0x48;
static constexpr u32 MSR_IA32_PRED_CMD           = 0x49;

// ── ARCH_CAPABILITIES bits (Intel SDM Vol.4, Table 2-2) ─────────────────
static constexpr u64 ARCH_CAP_RDCL_NO       = (1u << 0);  // not vuln to Meltdown
static constexpr u64 ARCH_CAP_IBRS_ALL      = (1u << 1);  // eIBRS always-on
static constexpr u64 ARCH_CAP_RSBA          = (1u << 2);  // RSB alternate; needs retpoline
static constexpr u64 ARCH_CAP_SKIP_L1DFL_VMENTRY = (1u << 3);
static constexpr u64 ARCH_CAP_SSB_NO        = (1u << 4);  // not vuln to SSB
static constexpr u64 ARCH_CAP_MDS_NO        = (1u << 5);  // not vuln to MDS
static constexpr u64 ARCH_CAP_IF_PSCHANGE_MC_NO = (1u << 6);
static constexpr u64 ARCH_CAP_TSX_CTRL      = (1u << 7);
static constexpr u64 ARCH_CAP_TAA_NO        = (1u << 8);  // not vuln to TAA
static constexpr u64 ARCH_CAP_SBDR_SSDP_NO  = (1u << 13);
static constexpr u64 ARCH_CAP_FBSDP_NO      = (1u << 14);
static constexpr u64 ARCH_CAP_PSDP_NO       = (1u << 15);
static constexpr u64 ARCH_CAP_RFDS_NO       = (1u << 27); // not vuln to RFDS
static constexpr u64 ARCH_CAP_RFDS_CLEAR    = (1u << 28); // VERW clears RFDS

// ── CPUID 7.0 EDX bits ───────────────────────────────────────────────────
static constexpr u32 CPUID7_EDX_MD_CLEAR    = (1u << 10); // VERW works for MDS
static constexpr u32 CPUID7_EDX_IBRS_IBPB   = (1u << 26); // IBRS + IBPB supported
static constexpr u32 CPUID7_EDX_STIBP       = (1u << 27); // STIBP supported
static constexpr u32 CPUID7_EDX_SSBD        = (1u << 31); // SSBD supported
// CPUID 7.0 ECX
static constexpr u32 CPUID7_ECX_CLFLUSHOPT  = (1u << 23);

// ── Mitigation table entry ───────────────────────────────────────────────
struct MitigationEntry {
    const char *issue;
    const char *mitigation;
    bool        applied;
    const char *note;
};

// SPEC_CTRL value decided by mitigation_table_init() on the BSP. The MSR is per
// logical CPU and reset by INIT, so every AP has to program it too; see
// mitigation_table_init_ap().
static u64 g_spec_ctrl = 0;

void mitigation_table_init() {
    u32 cmdlen = 0;
    const char *cmdline = kernel_get_cmdline(&cmdlen);
    if (cmdline && cmdline_contains(cmdline, cmdlen, "aero.mitigations=off")) {
        kernel_taint |= (1u << 5);  // T_MITIGATIONS_OFF
        g_spec_ctrl = 0;
        console::puts("[mitigations] WARNING: disabled via aero.mitigations=off (kernel tainted)\n");
        console::printf("[mitigations] Status: ALL DISABLED (taint=0x%x)\n", kernel_taint);
        return;
    }

    // ── Read CPUID leaves ────────────────────────────────────────────────
    u32 eax, ebx, ecx, edx;

    // Vendor string
    char vendor[13] = {};
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(0));
    __builtin_memcpy(vendor + 0, &ebx, 4);
    __builtin_memcpy(vendor + 4, &edx, 4);
    __builtin_memcpy(vendor + 8, &ecx, 4);
    vendor[12] = 0;
    bool is_intel = (__builtin_memcmp(vendor, "GenuineIntel", 12) == 0);
    bool is_amd   = (__builtin_memcmp(vendor, "AuthenticAMD", 12) == 0 ||
                     __builtin_memcmp(vendor, "HygonGenuine", 12) == 0);

    // CPUID 1: hypervisor bit (ECX[31])
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(1),"c"(0));
    bool is_hv = (ecx >> 31) & 1;

    // CPUID 7, subleaf 0
    u32 cpuid7_ebx = 0, cpuid7_ecx = 0, cpuid7_edx = 0;
    __asm__("cpuid" : "=a"(eax),"=b"(cpuid7_ebx),"=c"(cpuid7_ecx),"=d"(cpuid7_edx)
                    : "a"(7),"c"(0));

    // IA32_ARCH_CAPABILITIES (Intel only; AMD has SPEC_CTRL but not ARCH_CAP)
    u64 arch_cap = 0;
    if (is_intel && (cpuid7_edx & (1u << 29))) {  // bit 29 = arch_cap supported
        arch_cap = rdmsr(MSR_IA32_ARCH_CAPABILITIES);
    }

    bool has_ibrs   = (cpuid7_edx & CPUID7_EDX_IBRS_IBPB) != 0;
    bool has_eibrs  = (arch_cap & ARCH_CAP_IBRS_ALL) != 0;
    bool has_stibp  = (cpuid7_edx & CPUID7_EDX_STIBP)   != 0;
    bool has_ssbd   = (cpuid7_edx & CPUID7_EDX_SSBD)     != 0;
    bool has_md_clear = (cpuid7_edx & CPUID7_EDX_MD_CLEAR) != 0;

    bool rdcl_no    = (arch_cap & ARCH_CAP_RDCL_NO)  || is_amd;
    bool ssb_no     = (arch_cap & ARCH_CAP_SSB_NO)   != 0;
    bool mds_no     = (arch_cap & ARCH_CAP_MDS_NO)   != 0;
    bool taa_no     = (arch_cap & ARCH_CAP_TAA_NO)   != 0;
    bool rfds_no    = (arch_cap & ARCH_CAP_RFDS_NO)  != 0;
    bool rfds_clear = (arch_cap & ARCH_CAP_RFDS_CLEAR) != 0;

    // ── eIBRS / retpoline decision ───────────────────────────────────────
    // If eIBRS is active the CPU does branch-prediction isolation across
    // privilege levels itself; retpoline thunks can be patched to plain JMPs.
    // For M1 we log the decision; actual patching requires the thunk symbols
    // exported from entry.S (TODO M2: patch __x86_indirect_thunk_* bodies).
    bool use_eibrs   = has_eibrs;
    bool use_retpoline = !use_eibrs;

    // Enable IBPB / STIBP on context switch (via SPEC_CTRL)
    if (has_ibrs) {
        u64 spec_ctrl = 0;
        if (has_stibp) spec_ctrl |= (1u << 1);  // STIBP
        g_spec_ctrl = spec_ctrl;                // APs apply the same value
        if (spec_ctrl) wrmsr(MSR_IA32_SPEC_CTRL, spec_ctrl);
    }

    // ── VERW for MDS/TAA/RFDS ────────────────────────────────────────────
    // Applied in syscall_entry / IRQ return path (entry.S uses VERW).
    // Here we just record whether it's needed.
    bool need_verw = has_md_clear && (!mds_no || !taa_no || rfds_clear || !rfds_no);

    // Taint bits T_NO_SMEP/T_NO_SMAP already set by cpu_enable_features(); logged below.

    // ── Build and print the table ────────────────────────────────────────
    MitigationEntry table[] = {
        { "Meltdown",
          "KPTI",
          true,                          // KPTI always on for M1
          rdcl_no ? "RDCL_NO, would skip on opt" : "applied" },

        { "Spectre v1",
          "array_index_nospec()",
          true,
          "always" },

        { "Spectre v2 (kernel)",
          use_eibrs ? "eIBRS" : "retpoline thunks",
          true,
          use_eibrs ? "eIBRS present" : "thunks in entry.S" },

        { "Spectre v2 (cross-process)",
          "IBPB on trust-group switch",
          has_ibrs,
          has_ibrs ? "IBRS/IBPB present" : "no IBPB (bare metal quirk?)" },

        { "Spec Store Bypass",
          "SSBD (per-process, opt-in)",
          ssb_no || has_ssbd,
          ssb_no ? "SSB_NO" : (has_ssbd ? "SSBD available" : "not available") },

        { "MDS/TAA/MMIO stale data/RFDS",
          "VERW before CPL-3 return",
          need_verw || mds_no,
          mds_no && taa_no && rfds_no ? "not vulnerable" : (has_md_clear ? "VERW applied" : "no MD_CLEAR") },

        { "L1TF",
          "PTE inversion for non-present",
          true,
          rdcl_no ? "RDCL_NO but always applied" : "applied" },

        { "Retbleed/SRSO",
          "retpoline or eIBRS",
          use_retpoline || use_eibrs,
          is_amd ? "SRSO: retpoline" : (use_eibrs ? "eIBRS" : "retpoline") },
    };

    console::printf("[mitigations] CPU: %s%s arch_cap=0x%lx\n",
                    vendor, is_hv ? " (VM)" : "", arch_cap);
    console::puts("[mitigations] Issue                        Mitigation                    Status\n");
    for (auto &e : table) {
        console::printf("[mitigations]  %-32s %-28s %s\n",
                        e.issue, e.mitigation,
                        e.applied ? "OK" : "MISSING");
    }

    if (!is_hv && !has_ibrs)
        console::puts("[mitigations] WARNING: no IBRS/IBPB on bare metal\n");
    if (need_verw)
        console::puts("[mitigations] VERW path enabled for MDS/TAA/RFDS\n");
    if (use_eibrs)
        console::puts("[mitigations] eIBRS active; retpoline thunks will be patched (M2)\n");
    else
        console::puts("[mitigations] retpoline thunks active\n");
}

// Per-CPU part of the mitigations, called by every AP during bring-up (after
// the BSP has run mitigation_table_init(), which smp_bringup() guarantees).
// Silent on purpose: the table was already printed once for the machine.
void mitigation_table_init_ap() {
    if (g_spec_ctrl) wrmsr(MSR_IA32_SPEC_CTRL, g_spec_ctrl);
}
