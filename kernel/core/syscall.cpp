// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — syscall dispatch (§6.3, §7.2)
// Only 4 syscalls; everything else is ring opcodes.
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include <aero/pmm.h>
#include "syscall.h"
#include "ring.h"
#include "process.h"
#include "caps.h"
#include "apic.h"
#include "smp.h"
#include "vm.h"

// SyscallFrame matches what syscall_entry pushes on the stack
struct SyscallFrame {
    u64 rax;   // syscall number
    u64 rdi, rsi, rdx, r10, r8, r9;
    u64 r15, r14, r13, r12, rbx, rbp;
    u64 rip;   // user RIP (from RCX)
    u64 cs;
    u64 rflags;  // user RFLAGS (from R11)
    u64 rsp;
    u64 ss;
};

// Syscall numbers (§6.3)
static constexpr u64 SYS_RING_ENTER = 0;
static constexpr u64 SYS_FUTEX      = 1;
static constexpr u64 SYS_THREAD_EXIT= 2;
static constexpr u64 SYS_PROC_EXIT  = 3;

// Futex operations (subset for pthreads)
static constexpr u32 FUTEX_WAIT = 0;
static constexpr u32 FUTEX_WAKE = 1;

extern "C" u64 syscall_dispatch(SyscallFrame *f) {
    // Reject unknown syscall numbers first; array_index_nospec() maps an
    // out-of-range value to 0 (= RING_ENTER), which must never run by accident.
    if (f->rax >= 4) return (u64)(i64)(i32)Err::NOSYS;
    // Spectre v1 on syscall number
    u64 nr = array_index_nospec(f->rax, (u64)4);

    switch (nr) {
    // ── SYS_RING_ENTER(ring_handle, to_submit, min_complete, flags) ───────
    case SYS_RING_ENTER: {
        u64 ring_handle  = f->rdi;
        u32 to_submit    = (u32)f->rsi;
        u32 min_complete = (u32)f->rdx;
        u32 flags        = (u32)f->r10;

        Process *p = current_process();
        if (!p) return (u64)(i64)(i32)Err::INVAL;

        // T1 fast path (§11 empty ring_enter round trip)
        if (__builtin_expect(to_submit == 0 && min_complete == 0, 0)) {
            return 0;
        }

        // Look up ring handle
        auto lr = caps::lookup(p->handles, ring_handle, CapType::RING_PAIR, 0);
        if (!lr) return (u64)(i64)lr.error();

        ring::Ring *r = (ring::Ring *)(*lr)->object;

        // Process submissions
        i32 submitted = ring::process_submissions(r, to_submit);

        // If min_complete > 0, block until enough CQEs or killed
        if (min_complete > 0 && !(flags & RING_ENTER_NO_WAIT)) {
            scheduler_wait_for_cqe(r, min_complete);
        }

        return (u64)(i64)submitted;
    }

    // ── SYS_FUTEX(addr, op, val, timeout_ptr) ────────────────────────────
    case SYS_FUTEX: {
        u64 addr = f->rdi;
        u32 op   = (u32)f->rsi;
        u32 val  = (u32)f->rdx;
        // u64 timeout_ptr = f->r10;  // ignored for M1

        if (addr < PAGE_SIZE || addr >= 0x0000800000000000ULL)
            return (u64)(i64)(i32)Err::FAULT;

        switch (op & 0x7F) {
        case FUTEX_WAIT: {
            // Read user address (through copy_from_user)
            u32 current_val;
            stac();
            __builtin_memcpy(&current_val, (void *)addr, sizeof(u32));
            clac();
            if (current_val != val) return (u64)(i64)(i32)Err::INVAL;
            scheduler_futex_wait(addr);
            return 0;
        }
        case FUTEX_WAKE: {
            u32 woken = scheduler_futex_wake(addr, val);
            return woken;
        }
        default:
            return (u64)(i64)(i32)Err::NOSYS;
        }
    }

    // ── SYS_THREAD_EXIT(code) ────────────────────────────────────────────
    case SYS_THREAD_EXIT:
        scheduler_exit_thread((i32)f->rdi);
        UNREACHABLE();

    // ── SYS_PROC_EXIT(code) ──────────────────────────────────────────────
    case SYS_PROC_EXIT:
        scheduler_exit_process((i32)f->rdi);
        UNREACHABLE();

    default:
        return (u64)(i64)(i32)Err::NOSYS;
    }
}

// ── Exception dispatch ────────────────────────────────────────────────────
struct ExceptionFrame {
    u64 r15,r14,r13,r12,r11,r10,r9,r8;
    u64 rbp,rdi,rsi,rdx,rcx,rbx,rax;
    u64 vector;
    u64 error_code;
    u64 rip, cs, rflags, rsp, ss;
};

extern "C" void exception_dispatch(ExceptionFrame *f) {
    bool from_user = (f->cs & 3) == 3;

    switch (f->vector) {
    case 14: {  // #PF
        u64 fault_addr = read_cr2();
        if (from_user) {
            Process *p = current_process();
            if (p) {
                if (vm::handle_cow_fault(p->pml4_pa, fault_addr, f->error_code)) {
                    return; // Copy-On-Write fault handled successfully (§7.3, §9 M2)
                }
                if (vm::handle_demand_fault(p->pml4_pa, fault_addr, f->error_code)) {
                    return; // Demand-paged PageCache fault handled successfully (§5.4, §9 M2)
                }
            }
            // Send SIGSEGV equivalent — kill the process
            console::printf("[pf] user #PF at 0x%lx, rip=0x%lx\n", fault_addr, f->rip);
            process_deliver_fault(FAULT_SEGV, fault_addr);
            scheduler_exit_thread(-11);  // SIGSEGV = 11
        } else {
            console::printf("[pf] kernel #PF! addr=0x%lx rip=0x%lx err=%lu\n",
                            fault_addr, f->rip, f->error_code);
            KPANIC("kernel page fault");
        }
        break;
    }
    case 13: {  // #GP
        if (from_user) {
            console::printf("[gp] user #GP rip=0x%lx err=%lu (thread killed)\n",
                            f->rip, f->error_code);
            process_deliver_fault(FAULT_SIGILL, f->rip);
            scheduler_exit_thread(-4);  // SIGILL = 4
        } else {
            console::printf("[gp] kernel #GP! rip=0x%lx err=%lu\n", f->rip, f->error_code);
            KPANIC("kernel general protection fault");
        }
        break;
    }
    case 8:    // #DF
        console::printf("[df] double fault! rip=0x%lx\n", f->rip);
        KPANIC("double fault");
        break;
    case 18: { // #MC — Machine Check on IST3 (§2.10, §9 M3)
        u64 mcg_cap = rdmsr(0x179);    // IA32_MCG_CAP
        u64 mcg_sts = rdmsr(0x17A);    // IA32_MCG_STATUS
        u32 banks   = (u32)(mcg_cap & 0xFF);
        bool recoverable = false;
        paddr_t poisoned_pa = 0;
        for (u32 i = 0; i < banks && i < 32; i++) {
            u64 mci_sts = rdmsr(0x401 + 4 * i);
            if ((mci_sts & (1ULL << 63)) && (mci_sts & (1ULL << 61))) { // VAL && UC
                bool addrv = (mci_sts & (1ULL << 58)) != 0;
                bool ar    = (mci_sts & (1ULL << 55)) != 0;
                bool pcc   = (mci_sts & (1ULL << 57)) != 0;
                if (addrv && !pcc && (ar || from_user)) {
                    u64 mci_addr = rdmsr(0x402 + 4 * i);
                    poisoned_pa = mci_addr & ~0xFFFULL;
                    pmm::poison_page(poisoned_pa);
                    recoverable = true;
                }
                wrmsr(0x401 + 4 * i, 0);
            }
        }
        wrmsr(0x17A, 0);
        if (recoverable && from_user) {
            console::printf("[mc] UCR poisoned page 0x%lx isolated; delivering SIGBUS (BUS_MCEERR_AR) rip=0x%lx\n",
                            poisoned_pa, f->rip);
            process_deliver_fault(FAULT_BUS, poisoned_pa);
            scheduler_exit_thread(-7); // SIGBUS = 7
        }
        console::printf("[mc] fatal machine check mcg_sts=0x%lx rip=0x%lx\n", mcg_sts, f->rip);
        KPANIC("uncorrected machine check");
        break;
    }
    case 21: { // #CP — Control Protection Exception (Intel CET, §0.4, §9 M3)
        if (from_user) {
            console::printf("[cet] user #CP violation rip=0x%lx err=0x%lx (thread killed)\n",
                            f->rip, f->error_code);
            process_deliver_fault(FAULT_SEGV, f->rip);
            scheduler_exit_thread(-11);
        } else {
            console::printf("[cet] kernel #CP! rip=0x%lx err=0x%lx\n", f->rip, f->error_code);
            KPANIC("kernel control protection fault");
        }
        break;
    }
    default:
        if (!from_user) {
            console::printf("[exc] kernel exception %lu at rip=0x%lx\n", f->vector, f->rip);
            KPANIC("unexpected kernel exception");
        }
        console::printf("[exc] user exception %lu rip=0x%lx (thread killed)\n",
                        f->vector, f->rip);
        scheduler_exit_thread(-1);
        break;
    }
}

// ── IRQ dispatch ──────────────────────────────────────────────────────────
struct IrqFrame {
    u64 r11,r10,r9,r8,rdi,rsi,rdx,rcx,rax;
    u64 vector, error_code;
    u64 rip, cs, rflags, rsp, ss;
};

extern u64 kernel_taint;

// Forward-declare PS/2 IRQ handler (defined in drivers/ps2.cpp)
namespace ps2 {
    void irq_handler();
    void mouse_irq_handler();
    static constexpr u8 PS2_VECTOR       = 0xE1;
    static constexpr u8 PS2_MOUSE_VECTOR = 0xEC;
}

extern "C" void irq_dispatch(IrqFrame *f) {
    switch (f->vector) {
    case 0xF0:  // LAPIC timer — scheduler tick / Tier 1 watchdog
        // EOI FIRST: the tick may context-switch away from inside this handler and
        // the EOI would not run until this thread is resumed, leaving the timer's
        // ISR bit set and blocking every further tick (no preemption).
        apic::eoi();
        scheduler_timer_tick();
        break;
    case 0xF1:  // IPI wake
        apic::eoi();
        scheduler_ipi_wake();
        break;
    case 0xF2:  // TLB shootdown
        vm::flush_tlb_all();
        apic::eoi();
        break;
    case 0xF4:  // panic stop IPI (no EOI: this CPU never runs again)
        smp_panic_halt();
    case 0xFE:  // LAPIC error
        apic::eoi();
        break;
    case 0xFF:  // Spurious (SVR vector). MUST NOT be EOI'd: no ISR bit was set, so
        break;  // an EOI would retire a different, genuinely in-service interrupt.
    case ps2::PS2_VECTOR:  // PS/2 keyboard (IRQ 1 → 0xE1)
        ps2::irq_handler();
        apic::eoi();
        break;
    case ps2::PS2_MOUSE_VECTOR:  // PS/2 aux mouse (IRQ 12 → 0xEC)
        ps2::mouse_irq_handler();
        apic::eoi();
        break;
    case 0x20 ... 0x2F:
        // Stray / spurious legacy 8259 PIC interrupt
        if (f->vector >= 0x28) outb(0xA0, 0x20);
        outb(0x20, 0x20);
        break;
    default:
        // Unknown — acknowledge and continue
        apic::eoi();
        break;
    }
}

// ── NMI dispatch (paranoid, §2.1) ─────────────────────────────────────────
extern "C" void nmi_dispatch(void *frame, u64 saved_gs_base) {
    (void)saved_gs_base;
    // Panic NMI IPI (spec 2.10): the target was running with interrupts off, so
    // the stop vector never got delivered. Halt here, before touching the console.
    if (console::panic_in_progress()) smp_panic_halt();
    // Check if it's a watchdog NMI (Tier 1 hang)
    // For M1: just print and continue
    // TODO: in M2 check resume_start_tsc on the interrupted CPU
    console::puts("[nmi] NMI received\n");
}
