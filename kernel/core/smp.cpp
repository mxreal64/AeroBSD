// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — per-CPU state, SMP bring-up (§2.1, §3.1)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/pmm.h>
#include <aero/console.h>
#include "apic.h"
#include "mitigation_table.h"
#include "smp.h"
#include "gdt.h"
#include "acpi.h"
#include "process.h"   // scheduler_idle_loop

// ── Per-CPU data (accessed through GS) ────────────────────────────────────
// Fixed offsets (static_assert'd, exported to asm):
//   KERNEL_RSP0 = 0    (rsp0 for this CPU's TSS, used by syscall_entry)
//   USER_RSP    = 8    (user RSP saved on syscall entry)
//   SCRATCH     = 16   (scratch register for KPTI)
//   CPU_ID      = 24   (this CPU's index)
//   CURRENT     = 32   (pointer to current Thread*)
struct PerCpu {
    u64  kernel_rsp0;      // 0
    u64  user_rsp;         // 8
    u64  scratch;          // 16
    u32  cpu_id;           // 24
    u32  _pad0;
    void *current_thread;  // 32
    u64  resume_start_tsc; // 40  (for Tier 1 watchdog)
    u8   in_domain;        // 48  (non-zero while in T1 coroutine)
    u8   _pad1[7];
} __attribute__((aligned(64)));

static_assert(offsetof(PerCpu, kernel_rsp0)     == 0);
static_assert(offsetof(PerCpu, user_rsp)         == 8);
static_assert(offsetof(PerCpu, scratch)          == 16);
static_assert(offsetof(PerCpu, cpu_id)           == 24);
static_assert(offsetof(PerCpu, current_thread)   == 32);

static PerCpu percpu_data[MAX_CPUS];

// percpu_base[] is referenced by paranoid_nmi_entry in entry.S
extern "C" u64 percpu_base[MAX_CPUS];
u64 percpu_base[MAX_CPUS];

// IST stacks (§2.1)
static constexpr usize IST_STACK_SIZE = 16 * 1024;
struct CpuStacks {
    u8 ist[4][IST_STACK_SIZE + PAGE_SIZE];  // +PAGE_SIZE guard
    u8 rsp0[KERNEL_STACK_SIZE + PAGE_SIZE];
};
static CpuStacks cpu_stacks[MAX_CPUS];

static u32 online_cpus = 0;          // APs the BSP saw come up in time
static u32 next_cpu_id  = 1;          // next cpu_id to hand out; ids are NEVER reused
static u32 ap_ready[MAX_CPUS];        // per-AP flag, written by that AP once it is running

// ── BSP per-CPU init ──────────────────────────────────────────────────────
void percpu_init_bsp() {
    u32 id = 0;
    PerCpu *pc = &percpu_data[id];
    pc->cpu_id = id;

    // IST stacks: guard page is the first page (leave unmapped / just accept the fault)
    u64 ist1 = (u64)cpu_stacks[id].ist[0] + PAGE_SIZE + IST_STACK_SIZE;
    u64 ist2 = (u64)cpu_stacks[id].ist[1] + PAGE_SIZE + IST_STACK_SIZE;
    u64 ist3 = (u64)cpu_stacks[id].ist[2] + PAGE_SIZE + IST_STACK_SIZE;
    u64 ist4 = (u64)cpu_stacks[id].ist[3] + PAGE_SIZE + IST_STACK_SIZE;
    u64 rsp0 = (u64)cpu_stacks[id].rsp0   + PAGE_SIZE + KERNEL_STACK_SIZE;

    pc->kernel_rsp0 = rsp0;

    gdt_init(id, rsp0, ist1, ist2, ist3, ist4);

    percpu_base[id] = (u64)pc;

    // Set GS base to point to PerCpu
    write_gsbase((u64)pc);
    write_kernelgsbase((u64)pc);  // kernel GS base (after swapgs on entry)

    online_cpus = 1;
    console::printf("[smp] BSP CPU%u online\n", id);
}

// ── AP entry point (called from trampoline in 64-bit mode) ───────────────
extern "C" void ap_entry_64(u32 cpu_index) {
    PerCpu *pc = &percpu_data[cpu_index];
    pc->cpu_id = cpu_index;

    u64 ist1 = (u64)cpu_stacks[cpu_index].ist[0] + PAGE_SIZE + IST_STACK_SIZE;
    u64 ist2 = (u64)cpu_stacks[cpu_index].ist[1] + PAGE_SIZE + IST_STACK_SIZE;
    u64 ist3 = (u64)cpu_stacks[cpu_index].ist[2] + PAGE_SIZE + IST_STACK_SIZE;
    u64 ist4 = (u64)cpu_stacks[cpu_index].ist[3] + PAGE_SIZE + IST_STACK_SIZE;
    u64 rsp0 = (u64)cpu_stacks[cpu_index].rsp0   + PAGE_SIZE + KERNEL_STACK_SIZE;

    pc->kernel_rsp0 = rsp0;

    gdt_init(cpu_index, rsp0, ist1, ist2, ist3, ist4);
    // IDT is shared — just reload
    idt_reload_ap();

    percpu_base[cpu_index] = (u64)pc;
    write_gsbase((u64)pc);
    write_kernelgsbase((u64)pc);

    cpu_enable_features();
    apic::init();
    cpu_setup_syscall();
    mitigation_table_init_ap();   // SPEC_CTRL is per logical CPU and reset by INIT

    // Tell the BSP this id is alive. A per-id flag (not a shared counter) means a
    // late AP can never be mistaken for the one the BSP is currently waiting on.
    __atomic_store_n(&ap_ready[cpu_index], 1u, __ATOMIC_RELEASE);

    console::printf("[smp] CPU%u online\n", cpu_index);

    // Start APIC timer for scheduler ticks (§3.1: 4 ms timeslice)
    apic::schedule_timer_ns(4000000);

    // Enter scheduler idle loop
    scheduler_idle_loop();
}

// ── SMP bring-up (§3.1, §9 Parallel AP Bring-Up) ─────────────────────────
struct ApSlot {
    u64 stack_top;
    u32 cpu_index;
    u32 apic_id;
};
static ApSlot ap_slots[MAX_CPUS];

// TrampolineData offsets (matching entry.S .org 0xE00)
struct TrampolineData {
    u32 low_pml4_phys;
    u32 tramp_lock;
    u64 ap_entry_va;
    u64 slot_table_va;
    u32 slot_counter;
    u32 _pad;
} PACKED;

void smp_bringup(const struct MadtEntry *entries, u32 count,
                 paddr_t trampoline_phys, paddr_t low_pt_phys,
                 paddr_t kernel_pml4_phys) {
    // Set up the low page tables (3 pages: PML4, PDPT, PD)
    // PML4[0] → PDPT → PD → identity map [0, 1GiB) with 2M pages
    // PML4[256..511] → kernel upper-half (copy from kernel PML4)
    u64 *low_pml4 = (u64 *)phys_to_virt(low_pt_phys);
    u64 *low_pdpt = (u64 *)phys_to_virt(low_pt_phys + PAGE_SIZE);
    u64 *low_pd   = (u64 *)phys_to_virt(low_pt_phys + 2 * PAGE_SIZE);
    __builtin_memset(low_pml4, 0, PAGE_SIZE * 3);

    low_pml4[0] = (low_pt_phys + PAGE_SIZE) | 0x3;  // P | RW
    low_pdpt[0] = (low_pt_phys + 2 * PAGE_SIZE) | 0x3;
    for (int i = 0; i < 512; i++)
        low_pd[i] = ((u64)i << 21) | 0x83;  // P | RW | PS (2M)

    // Copy kernel upper half into low PML4
    u64 *kpml4 = (u64 *)phys_to_virt(kernel_pml4_phys);
    for (int i = 256; i < 512; i++)
        low_pml4[i] = kpml4[i];

    // Copy the (position-independent) trampoline image into the low page.
    // Section is placed by kernel.ld between __trampoline_start/_end.
    {
        extern const u8 __trampoline_start[], __trampoline_end[];
        usize tlen = (usize)(__trampoline_end - __trampoline_start);
        if (tlen > PAGE_SIZE) { console::printf("[smp] trampoline too big (%u)\n", (u32)tlen); return; }
        __builtin_memcpy((void *)phys_to_virt(trampoline_phys), __trampoline_start, tlen);
    }

    // Write trampoline GDT pointer (at trampoline + 0x100)
    // (The temporary GDT is at trampoline + 0x110; tramp_gdt_ptr at +0x100)
    // We write the absolute physical address.
    u32 *tramp_gdt_ptr_addr = (u32 *)(phys_to_virt(trampoline_phys) + 0x102);
    *tramp_gdt_ptr_addr = (u32)(trampoline_phys + 0x110);

    TrampolineData *td = (TrampolineData *)(phys_to_virt(trampoline_phys) + 0xE00);

    u32 ap_count = 0;
    for (u32 i = 0; i < count; i++) {
        if (entries[i].type != 0) continue;  // type 0 = lapic
        u32 lapic_id = entries[i].apic_id;
        if (lapic_id == apic::id()) continue;   // never INIT/SIPI the BSP itself
        u32 cpu_id   = next_cpu_id;

        if (cpu_id >= MAX_CPUS) {
            console::printf("[smp] too many CPUs, ignoring APIC %u\n", lapic_id);
            continue;
        }

        // Allocate AP stack
        paddr_t stack_pa = pmm::alloc_pages(4);  // 64 KiB
        if (!stack_pa) { console::printf("[smp] no memory for CPU%u stack\n", cpu_id); continue; }
        u64 stack_top = phys_to_virt(stack_pa) + (1 << 4) * PAGE_SIZE;

        ap_slots[ap_count].stack_top = stack_top;
        ap_slots[ap_count].cpu_index = cpu_id;
        ap_slots[ap_count].apic_id   = lapic_id;
        __atomic_store_n(&ap_ready[cpu_id], 0u, __ATOMIC_RELAXED);
        next_cpu_id++;
        ap_count++;
    }

    if (ap_count == 0) {
        console::printf("[smp] uniprocessor system: 1 CPU online\n");
        return;
    }

    td->low_pml4_phys    = (u32)low_pt_phys;
    td->tramp_lock       = 0;
    td->ap_entry_va      = (u64)ap_entry_64;
    td->slot_table_va    = (u64)ap_slots;
    td->slot_counter     = 0;
    td->_pad             = 0;
    BARRIER();

    console::printf("[smp] parallel AP bring-up (§3.1, §9): waking %u AP(s)...\n", ap_count);

    // 1. Send INIT IPI to all APs in parallel
    for (u32 i = 0; i < ap_count; i++) {
        apic::send_init(ap_slots[i].apic_id);
    }

    // 2. Busy-wait 10 ms ONCE for all APs combined
    u64 wait_tsc = apic::tsc_hz() / 100;
    u64 t0 = rdtsc();
    while (rdtsc() - t0 < wait_tsc) pause();

    // 3. SIPI × 2 to all APs
    u8 sipi_vec = (u8)(trampoline_phys >> 12);
    for (u32 i = 0; i < ap_count; i++) {
        apic::send_sipi(ap_slots[i].apic_id, sipi_vec);
    }
    // 200 µs ONCE
    t0 = rdtsc();
    while (rdtsc() - t0 < apic::tsc_hz() / 5000) pause();
    for (u32 i = 0; i < ap_count; i++) {
        apic::send_sipi(ap_slots[i].apic_id, sipi_vec);
    }

    // 4. Wait for all APs to report ready (up to 1 second total)
    u64 timeout = apic::tsc_hz();
    t0 = rdtsc();
    u32 ready_count = 0;
    while (rdtsc() - t0 < timeout) {
        ready_count = 0;
        for (u32 i = 0; i < ap_count; i++) {
            if (__atomic_load_n(&ap_ready[ap_slots[i].cpu_index], __ATOMIC_ACQUIRE))
                ready_count++;
        }
        if (ready_count == ap_count) break;
        pause();
    }

    online_cpus += ready_count;
    console::printf("[smp] parallel bring-up complete: %u CPU(s) online (target %u)\n",
                    online_cpus, ap_count + 1);
}

u32 smp_online_count() { return online_cpus; }

// One past the highest cpu_id handed out. Ids are never reused, so after an AP
// failure the id space can have a hole; per-CPU loops must use this bound.
u32 smp_cpu_id_limit() { return next_cpu_id; }

// ── Panic support (spec 2.10) ─────────────────────────────────────────────
static void panic_delay_ms(u64 ms) {
    u64 hz = apic::tsc_hz();
    if (!hz) {                       // TSC not calibrated yet: crude bounded spin
        for (u64 i = 0; i < ms * 100000ULL; i++) pause();
        return;
    }
    u64 t0 = rdtsc(), span = (hz / 1000) * ms;
    while (rdtsc() - t0 < span) pause();
}

void smp_panic_stop_others() {
    // next_cpu_id is 1 until the first AP has been started: only the BSP exists.
    if (__atomic_load_n(&next_cpu_id, __ATOMIC_RELAXED) <= 1) return;

    apic::broadcast_ipi_others(SMP_PANIC_STOP_VECTOR);
    panic_delay_ms(100);            // CPUs with interrupts enabled stop right away
    apic::broadcast_nmi_others();   // the rest (IF=0) are stopped by the NMI handler
    panic_delay_ms(10);
}

[[noreturn]] void smp_panic_halt() {
    for (;;) __asm__ volatile("cli; hlt");
}
