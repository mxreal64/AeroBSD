// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — process and thread model (§6.4, §7.1)
// M1: preemptive CPL 3 threads, per-CPU run queues, round-robin,
//     4 priority classes, 4 ms timeslice.
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/pmm.h>
#include <aero/console.h>
#include "process.h"
#include "vm.h"
#include "kmalloc.h"
#include "caps.h"
#include "apic.h"
#include "smp.h"
#include "gdt.h"
#include "timepage.h"
#include "kclock.h"
#include "ring.h"

// ── Thread states ──────────────────────────────────────────────────────────
enum class ThreadState : u8 {
    RUNNABLE,
    RUNNING,
    BLOCKED,
    DEAD,
};

// ── Thread ─────────────────────────────────────────────────────────────────
struct Thread {
    u64       rsp;          // saved kernel RSP
    u64       rip;          // for new threads: entry point
    u8       *kstack;       // kernel stack (16 KiB)
    ThreadState state;
    u8        priority;     // 0=highest, 3=lowest
    u32       tid;
    Process  *process;

    Thread   *next;         // run-queue linkage
    Thread   *prev;
    Thread   *proc_next;    // Process::threads linkage

    // FPU/SIMD state (xsave area)
    u8       *xsave_area;
    u64       xsave_size;

    // Futex wait
    u64       futex_addr;

    // Exit code
    i32       exit_code;

    // SMP hand-off (see "Scheduler core"). on_cpu is 1 from the moment a CPU
    // commits to running this thread until that CPU has saved its context after
    // switching away from it; owner_cpu is the CPU that set it. While on_cpu is
    // 1 the saved RSP is stale, so no other CPU may switch to the thread.
    u32       on_cpu;
    u32       owner_cpu;
    u64       fsbase;       // user FS base (MSR 0xC0000100) for TLS
    u32       last_cpu;     // last CPU this thread ran on
};

// ── Per-CPU run queue ──────────────────────────────────────────────────────
struct RunQueue {
    Thread  *head[4];   // priority 0..3
    Thread  *tail[4];
    u32      count;
    Spinlock lock;
};

static RunQueue run_queues[MAX_CPUS];
static u32      next_tid = 1;
static u32      next_pid = 1;

// PID -> Process (never freed in M1, so exit codes stay readable until waited).
static constexpr u32 MAX_PROCS = 256;
static Process *proc_table[MAX_PROCS];

// ── Current thread per CPU ────────────────────────────────────────────────
static Thread *current_threads[MAX_CPUS];  // index by CPU id
static Thread *switching_from[MAX_CPUS];  // set just before context_switch_asm, cleared by finish_switch()

static u32 this_cpu() {
    u32 id;
    __asm__("lsl %1, %0" : "=r"(id) : "r"((u32)0x40));
    return id;
}

Thread *current_thread_ptr() { return current_threads[this_cpu()]; }
Process *current_process() {
    Thread *t = current_thread_ptr();
    return t ? t->process : nullptr;
}

// ── XSAVE size detection ──────────────────────────────────────────────────
static u64 g_xsave_size = 512;  // legacy FXSAVE size fallback

static u64 detect_xsave_size() {
    u32 eax, ebx, ecx, edx;
    __asm__("cpuid" : "=a"(eax),"=b"(ebx),"=c"(ecx),"=d"(edx) : "a"(0xD),"c"(0));
    return ebx;  // XSAVE area size for currently-enabled XCR0 features
}

// ── Run queue operations ──────────────────────────────────────────────────
// A queued thread may still be live on (or mid-switch away from) the CPU that
// queued it: preemption and wakeups enqueue it BEFORE its context is saved.
// Such a thread is skipped by every CPU except its owner (who may simply keep
// running it) and stays queued until finish_switch() clears on_cpu.
static inline bool eligible(Thread *t, u32 cpu) {
    return __atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE) == 0 || t->owner_cpu == cpu;
}

static void rq_unlink(RunQueue *rq, int pri, Thread *t) {
    if (t->prev) t->prev->next = t->next; else rq->head[pri] = t->next;
    if (t->next) t->next->prev = t->prev; else rq->tail[pri] = t->prev;
    rq->count--;
    t->next = t->prev = nullptr;
}

static void enqueue(u32 cpu, Thread *t) {
    RunQueue *rq = &run_queues[cpu];
    rq->lock.lock();
    u8 pri = t->priority & 3;
    t->next = nullptr;
    t->prev = rq->tail[pri];
    if (rq->tail[pri]) rq->tail[pri]->next = t;
    else               rq->head[pri] = t;
    rq->tail[pri] = t;
    rq->count++;
    if (t->state != ThreadState::DEAD)      // never resurrect a thread that was killed
        t->state = ThreadState::RUNNABLE;
    rq->lock.unlock();
}

static Thread *dequeue(u32 cpu) {
    RunQueue *rq = &run_queues[cpu];
    rq->lock.lock();
    for (int pri = 0; pri < 4; pri++) {
        for (Thread *t = rq->head[pri]; t; t = t->next) {
            if (!eligible(t, cpu)) continue;
            rq_unlink(rq, pri, t);
            rq->lock.unlock();
            return t;
        }
    }
    rq->lock.unlock();
    return nullptr;
}

// ── Work-steal from another CPU ────────────────────────────────────────────
static Thread *steal_from_cpu(u32 victim_cpu, u32 thief_cpu) {
    RunQueue *rq = &run_queues[victim_cpu];
    if (!rq->lock.try_lock()) return nullptr;
    for (int pri = 3; pri >= 0; pri--) {  // steal from the low-priority end
        for (Thread *t = rq->tail[pri]; t; t = t->prev) {
            if (!eligible(t, thief_cpu)) continue;
            rq_unlink(rq, pri, t);
            rq->lock.unlock();
            return t;
        }
    }
    rq->lock.unlock();
    return nullptr;
}

// ── Thread creation ────────────────────────────────────────────────────────
static u64 g_tsc_hz = 0;
static constexpr u64 TIMESLICE_NS = 4000000;  // 4 ms

extern "C" void thread_start_trampoline();   // ctx_switch.S

Thread *thread_create(Process *p, u64 entry, u64 user_stack, u8 priority,
                      u64 fsbase, u64 arg_rdi) {
    Thread *t = (Thread *)kmalloc(sizeof(Thread));
    __builtin_memset(t, 0, sizeof(Thread));

    // Kernel stack (16 KiB with guard below)
    paddr_t kstack_pa = pmm::alloc_pages(2);  // 16 KiB
    KASSERT(kstack_pa != 0);
    t->kstack = (u8 *)phys_to_virt(kstack_pa);
    __builtin_memset(t->kstack, 0, KERNEL_STACK_SIZE);

    // XSAVE area (64-byte aligned)
    t->xsave_size = g_xsave_size;
    t->xsave_area = (u8 *)kmalloc(g_xsave_size + 64);
    t->xsave_area = (u8 *)(((uintptr)t->xsave_area + 63) & ~(uintptr)63);
    __builtin_memset(t->xsave_area, 0, g_xsave_size);

    t->priority = priority & 3;
    t->state    = ThreadState::RUNNABLE;
    t->process  = p;
    t->fsbase   = fsbase;
    t->tid      = __atomic_fetch_add(&next_tid, 1, __ATOMIC_RELAXED);

    // Set up initial kernel stack frame for context_switch to resume at
    // thread_start_trampoline, which will SYSRET to user entry.
    u64 *kstack_top = (u64 *)(t->kstack + KERNEL_STACK_SIZE);
    // Layout (high -> low): align pad, user RDI, user RSP, user RIP, trampoline, 6 callee-saved
    *--kstack_top = 0;                                  // 16-byte stack align pad
    *--kstack_top = arg_rdi;                            // initial user RDI
    *--kstack_top = user_stack;                         // user RSP
    *--kstack_top = entry;                              // user RIP
    *--kstack_top = (u64)thread_start_trampoline;       // `ret` target
    for (int i = 0; i < 6; i++) *--kstack_top = 0;      // rbp rbx r12 r13 r14 r15
    t->rsp = (u64)kstack_top;

    // Link into process
    p->lock.lock();
    t->proc_next = p->threads;
    p->threads = t;
    p->thread_count++;
    p->lock.unlock();

    return t;
}

void thread_set_fsbase(Thread *t, u64 fsbase) {
    if (!t) return;
    t->fsbase = fsbase;
    wrmsr(0xC0000100U, fsbase);
}

void process_set_name(Process *p, const char *name) {
    if (!p || !name) return;
    u32 i = 0;
    for (; i + 1 < sizeof(p->name) && name[i]; i++) p->name[i] = name[i];
    p->name[i] = '\0';
}

Process *process_find_exited_child(Process *parent) {
    if (!parent) return nullptr;
    for (u32 i = 1; i < MAX_PROCS; i++) {
        Process *p = proc_table[i];
        if (p && p->parent == parent && p->exited && !p->reaped) return p;
    }
    return nullptr;
}

u32 process_snapshot(void *out_entries, u32 max_entries) {
    struct Snap {
        u32 pid, ppid, uid, thread_count, state;
        i32 exit_code;
        u64 cpu_ticks;
        char name[32];
    } __attribute__((packed));
    Snap *out = (Snap *)out_entries;
    u32 n = 0;
    for (u32 i = 1; i < MAX_PROCS && n < max_entries; i++) {
        Process *p = proc_table[i];
        if (!p) continue;
        Snap s = {};
        s.pid          = p->pid;
        s.ppid         = p->parent ? p->parent->pid : 0;
        s.uid          = p->uid;
        s.thread_count = p->thread_count;
        s.state        = p->exited ? 2u : (p->exiting ? 1u : 0u);
        s.exit_code    = p->exit_code;
        s.cpu_ticks    = p->cpu_ticks;
        for (u32 j = 0; j < sizeof(s.name); j++) s.name[j] = p->name[j];
        out[n++] = s;
    }
    return n;
}

u32 process_snapshot_user(paddr_t dst_pml4, vaddr_t dst_va, u32 max_entries) {
    struct Snap {
        u32 pid, ppid, uid, thread_count, state;
        i32 exit_code;
        u64 cpu_ticks;
        char name[32];
    } __attribute__((packed));
    u32 n = 0;
    for (u32 i = 1; i < MAX_PROCS && n < max_entries; i++) {
        Process *p = proc_table[i];
        if (!p || p->reaped) continue;
        Snap s = {};
        s.pid          = p->pid;
        s.ppid         = p->parent ? p->parent->pid : 0;
        s.uid          = p->uid;
        s.thread_count = p->thread_count;
        s.state        = p->exited ? 2u : (p->exiting ? 1u : 0u);
        s.exit_code    = p->exit_code;
        s.cpu_ticks    = p->cpu_ticks;
        for (u32 j = 0; j < sizeof(s.name); j++) s.name[j] = p->name[j];
        if (!vm::copy_to_user(dst_pml4, dst_va + (u64)n * sizeof(Snap), &s, sizeof(Snap))) break;
        n++;
    }
    return n;
}

// ── Process creation ───────────────────────────────────────────────────────
Process *process_create() {
    Process *p = (Process *)kmalloc(sizeof(Process));
    __builtin_memset(p, 0, sizeof(Process));
    p->pid     = __atomic_fetch_add(&next_pid, 1, __ATOMIC_RELAXED);
    if (p->pid < MAX_PROCS) proc_table[p->pid] = p;
    p->pml4_pa = vm::alloc_user_pml4();
    p->handles = caps::create_table();
    KASSERT(p->pml4_pa != 0);
    return p;
}

Process *process_find(u32 pid) {
    if (pid == 0 || pid >= MAX_PROCS) return nullptr;
    return proc_table[pid];
}

vaddr_t process_map_anon(Process *p, paddr_t pa, u64 size, bool writable, bool exec) {
    // Allocate VA from process VMA (start well above binary load address 0x400000)
    static vaddr_t next_va = 0x20000000ULL;
    vaddr_t va = __atomic_fetch_add((u64 *)&next_va,
                                     (size + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1),
                                     __ATOMIC_RELAXED);
    u64 pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    vm::map_user(p->pml4_pa, va, pa, pages, writable, exec);
    return va;
}

vaddr_t process_map_cow(Process *p, paddr_t pa, u64 size) {
    static vaddr_t next_cow_va = 0x30000000ULL;
    vaddr_t va = __atomic_fetch_add((u64 *)&next_cow_va,
                                     (size + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1),
                                     __ATOMIC_RELAXED);
    u64 pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
    vm::map_user_cow(p->pml4_pa, va, pa, pages);
    return va;
}

// Atomically BLOCKED -> RUNNABLE. Exactly one caller wins, and only the winner
// may enqueue the thread (a thread can be woken by a ring completion and a futex
// wake at the same time, or by a waker racing with the thread backing out of
// its own sleep).
static inline bool try_wake(Thread *t) {
    u8 expect = (u8)ThreadState::BLOCKED;
    return __atomic_compare_exchange_n((u8 *)&t->state, &expect, (u8)ThreadState::RUNNABLE,
                                       false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static u32 best_wake_cpu(Thread *t) {
    u32 ncpus = smp_cpu_id_limit();
    if (ncpus <= 1) return 0;
    // Prefer an idle CPU (starting from last_cpu) or least-loaded online queue
    u32 pref = (t && t->last_cpu < ncpus) ? t->last_cpu : 0;
    if (!current_threads[pref] && run_queues[pref].count == 0) return pref;
    u32 best = pref;
    u32 best_load = run_queues[best].count + (current_threads[best] ? 1u : 0u);
    for (u32 c = 0; c < ncpus; c++) {
        u32 load = run_queues[c].count + (current_threads[c] ? 1u : 0u);
        if (load < best_load) {
            best_load = load;
            best = c;
        }
    }
    return best;
}

void process_wake(Process *p) {
    if (!p || (u64)p < 0xffff800000000000ULL) {
        console::printf("[BUG] process_wake bad p=%p\n", p);
        return;
    }
    // Wake all non-futex blocked threads of this process onto the least-loaded CPUs
    // (a multi-threaded process may wait on multiple RingPairs simultaneously).
    bool need_ipi = false;
    u32 self_cpu = this_cpu();
    p->lock.lock();
    Thread *t = p->threads;
    while (t) {
        if ((u64)t < 0xffff800000000000ULL) {
            console::printf("[BUG] process_wake pid=%u bad t=%p\n", p->pid, t);
            break;
        }
        if (!t->futex_addr && try_wake(t)) {
            u32 wake_cpu = best_wake_cpu(t);
            enqueue(wake_cpu, t);
            if (wake_cpu != self_cpu) need_ipi = true;
        }
        t = t->proc_next;
    }
    p->lock.unlock();
    if (need_ipi && smp_online_count() > 1) {
        apic::broadcast_ipi_others(0xF1);
    }
}

void process_deliver_fault(FaultType ft, u64 addr) {
    (void)ft; (void)addr;
    // M1: just let the calling thread die (handled in exception_dispatch)
}

// ── Scheduler (§6.4) ─────────────────────────────────────────────────────
// Context switch (assembly-assisted)
extern "C" void context_switch_asm(u64 *old_rsp, u64 new_rsp, paddr_t new_cr3);

// Mark a process exited exactly once and complete its pending PROC_WAIT (if any).
// Called with no locks held.
void process_notify_exit(Process *p) {
    p->lock.lock();
    if (p->exited) { p->lock.unlock(); return; }
    p->exited = true;
    void *wr  = p->wait_ring;
    u64   ud  = p->wait_user_data;
    i32 code  = p->exit_code;
    p->wait_ring = nullptr;
    p->lock.unlock();

    if (wr) ring::complete((ring::Ring *)wr, ud, code);
}

void process_oom_kill() {
    Process *victim = nullptr;
    // Walk proc_table from highest to lowest, skipping Tier S (pids 1..6)
    for (int i = (int)MAX_PROCS - 1; i >= 7; i--) {
        Process *p = proc_table[i];
        if (p && !p->exited && !p->exiting) {
            victim = p;
            break;
        }
    }
    if (!victim) return;

    console::printf("[oom] killed process pid=%u (OOM killer §4.5, §9 M2)\n", victim->pid);
    victim->lock.lock();
    victim->exit_code = 137; // 128 + SIGKILL
    victim->exiting = true;
    for (Thread *t = victim->threads; t; t = t->next)
        t->state = ThreadState::DEAD;
    victim->lock.unlock();
    process_notify_exit(victim);
}

void process_send_signal(Process *target, u32 sig) {
    if (!target) return;
    if (sig == 9) { // SIGKILL
        console::printf("[signal] SIGKILL sent to pid=%u\n", target->pid);
        target->lock.lock();
        target->exit_code = 137;
        target->exiting = true;
        for (Thread *t = target->threads; t; t = t->next)
            t->state = ThreadState::DEAD;
        target->lock.unlock();
        process_notify_exit(target);
    } else if (sig == 17 || sig == 18) { // SIGSTOP / SIGTSTP (^Z)
        console::printf("[signal] SIGTSTP (^Z) sent to pid=%u (job control §7.3, §9 M2)\n", target->pid);
        target->lock.lock();
        for (Thread *t = target->threads; t; t = t->next)
            if (t->state == ThreadState::RUNNABLE) t->state = ThreadState::BLOCKED;
        target->lock.unlock();
    } else if (sig == 19) { // SIGCONT
        console::printf("[signal] SIGCONT sent to pid=%u (job control §7.3, §9 M2)\n", target->pid);
        target->lock.lock();
        for (Thread *t = target->threads; t; t = t->next)
            if (t->state == ThreadState::BLOCKED) {
                t->state = ThreadState::RUNNABLE;
                scheduler_enqueue(t);
            }
        target->lock.unlock();
    }
}

// ── Scheduler core ───────────────────────────────────────────────────────
// Invariant: current_threads[cpu] keeps pointing at the outgoing thread until
// schedule_try() switches away, so its kernel RSP is saved and it can resume.
// Only an *exiting* thread sets it to nullptr (nothing to save).
//
// SMP hand-off protocol. A thread can be put on a run queue (preemption, or a
// waker that sees it BLOCKED) while it is still executing on its CPU, before
// context_switch_asm has stored its RSP. Another CPU that switched to it then
// would load a stale RSP. So:
//   * schedule_try() sets next->on_cpu = 1 (owner_cpu = this CPU) once it has
//     taken the thread off a queue, and records the outgoing thread in
//     switching_from[cpu];
//   * finish_switch() runs in the resumed context (after context_switch_asm, or
//     at the top of thread_start_trampoline for a thread's first run). By then
//     the outgoing thread's RSP is saved, so it clears its on_cpu;
//   * dequeue()/steal skip a queued thread whose on_cpu is 1 unless they are
//     its owner. Skipping instead of spinning means two CPUs that are each
//     waiting for the other's outgoing thread cannot deadlock.
// A woken thread therefore becomes runnable elsewhere only after its context
// is safely saved, and the owner can still just carry on with it.

static void finish_switch() {
    u32 cpu = this_cpu();
    Thread *prev = switching_from[cpu];
    if (prev) {
        switching_from[cpu] = nullptr;
        __atomic_store_n(&prev->on_cpu, 0u, __ATOMIC_RELEASE);   // RSP was stored before this
    }
}

// Called from thread_start_trampoline (ctx_switch.S) for a thread's first run.
extern "C" void sched_finish_switch() { finish_switch(); }

static Thread *pick_next(u32 cpu) {
    for (;;) {
        Thread *t = dequeue(cpu);
        if (!t) {
            u32 ncpus = smp_cpu_id_limit();   // ids can have holes after an AP failure
            for (u32 c = 0; c < ncpus; c++) {
                if (c == cpu) continue;
                t = steal_from_cpu(c, cpu);
                if (t) break;
            }
        }
        if (!t) return nullptr;
        if (t->state != ThreadState::DEAD) return t;   // skip threads of exited processes
    }
}

// Switch to the next runnable thread. Returns false at once if nothing is
// runnable (never halts: it is also called from the timer IRQ, and an sti;hlt
// inside a handler would nest interrupts without bound). Returns true if
// next == current, or when a switched-out thread is later resumed.
static bool schedule_try(u32 cpu) {
    Thread *current = current_threads[cpu];
    Thread *next = pick_next(cpu);
    if (!next) return false;

    if (next == current) {
        current->state = ThreadState::RUNNING;
        return true;
    }

    // A still-running outgoing thread that was never queued must be queued now.
    if (current && current->state == ThreadState::RUNNING)
        enqueue(cpu, current);

    // Commit: from here no other CPU may switch to `next` until it has been
    // switched away from again and finish_switch() has run.
    next->owner_cpu = cpu;
    next->last_cpu  = cpu;
    __atomic_store_n(&next->on_cpu, 1u, __ATOMIC_RELEASE);
    next->state = ThreadState::RUNNING;
    current_threads[cpu] = next;

    // Save/restore user FSBase (TLS) across thread switches (M4)
    if (current) current->fsbase = rdmsr(0xC0000100U);
    wrmsr(0xC0000100U, next->fsbase);

    // Kernel stack for syscalls (GS:0) AND for ring3->ring0 interrupts (TSS.RSP0).
    u64 new_rsp0 = (u64)(next->kstack + KERNEL_STACK_SIZE);
    __asm__ volatile("movq %0, %%gs:0" :: "r"(new_rsp0) : "memory");
    tss_set_rsp0(cpu, new_rsp0);

    // Save XSAVE state of outgoing thread
    if (current && current->xsave_area) {
        __asm__ volatile(
            "xsave64 (%0)"
            :: "r"(current->xsave_area), "a"(~0u), "d"(~0u)
            : "memory"
        );
    }
    // Restore XSAVE state of incoming thread
    if (next->xsave_area) {
        __asm__ volatile(
            "xrstor64 (%0)"
            :: "r"(next->xsave_area), "a"(~0u), "d"(~0u)
            : "memory"
        );
    }

    // Switch CR3 if process differs
    paddr_t new_cr3 = next->process ? next->process->pml4_pa : vm::kernel_pml4_phys_addr();

    if (current) {
        switching_from[cpu] = current;      // finish_switch() releases it once its RSP is saved
        context_switch_asm(&current->rsp, next->rsp, new_cr3);
        // We are the resumed thread, possibly on a different CPU than the one we
        // left from (so `cpu` is stale here). Release the thread that switched to us.
        finish_switch();
        return true;
    }

    // No outgoing context to save (boot idle / exited thread): just jump.
    __asm__ volatile(
        "mov %0, %%rsp\n"
        "mov %1, %%cr3\n"
        "pop %%r15\n pop %%r14\n pop %%r13\n pop %%r12\n pop %%rbx\n pop %%rbp\n"
        "ret\n"
        :: "r"(next->rsp), "r"(new_cr3)
        : "memory"
    );
    UNREACHABLE();
}

// For a thread that just marked itself BLOCKED (me != nullptr), or for callers
// with no context worth keeping (me == nullptr: idle loop, exiting thread).
// Idles with interrupts enabled until something is runnable. Returns once `me`
// has been resumed; the me == nullptr callers never return.
static void schedule_blocking(u32 cpu, Thread *me) {
    for (;;) {
        if (me && me->state == ThreadState::RUNNING) return;   // resumed via an IRQ-side switch
        if (schedule_try(cpu)) return;
        sti();
        __asm__ volatile("hlt");
        cli();
    }
}

void scheduler_init() {
    g_xsave_size = detect_xsave_size();
    g_tsc_hz = apic::tsc_hz();
    __builtin_memset(run_queues, 0, sizeof(run_queues));
    __builtin_memset(current_threads, 0, sizeof(current_threads));
    console::printf("[sched] xsave_size=%lu, timeslice=4ms\n", g_xsave_size);
}

// ── Monotonic timer waiters (OP_TIMEOUT, §6.1 op 17) ─────────────────────
struct TimeoutWaiter {
    bool  active;
    void *ring;
    u64   user_data;
    u64   deadline_ns;
};
static constexpr u32 MAX_TIMEOUT_WAITERS = 64;
static TimeoutWaiter g_timeout_waiters[MAX_TIMEOUT_WAITERS];
static IrqSpinlock   g_timeout_lock;

bool scheduler_add_timeout(void *r, u64 user_data, u64 deadline_ns) {
    IrqSpinlockGuard guard(g_timeout_lock);
    for (u32 i = 0; i < MAX_TIMEOUT_WAITERS; i++) {
        if (!g_timeout_waiters[i].active) {
            g_timeout_waiters[i] = { true, r, user_data, deadline_ns };
            return true;
        }
    }
    return false;
}

static void scheduler_check_timeouts() {
    u64 now = kclock::mono_ns();
    // Only CPU 0 runs scheduler_check_timeouts(); keep IRQ stack frame tiny.
    static TimeoutWaiter expired[MAX_TIMEOUT_WAITERS];
    u32 count = 0;
    {
        IrqSpinlockGuard guard(g_timeout_lock);
        for (u32 i = 0; i < MAX_TIMEOUT_WAITERS; i++) {
            if (g_timeout_waiters[i].active && now >= g_timeout_waiters[i].deadline_ns) {
                expired[count++] = g_timeout_waiters[i];
                g_timeout_waiters[i].active = false;
            }
        }
    }
    for (u32 i = 0; i < count; i++) {
        ring::complete((ring::Ring *)expired[i].ring, expired[i].user_data, 0, (i64)now);
    }
}

void scheduler_timer_tick() {
    u32 cpu = this_cpu();
    Thread *t = current_threads[cpu];

    apic::schedule_timer_ns(TIMESLICE_NS);   // re-arm first; one-shot timer

    // Update timepage and dispatch expired OP_TIMEOUT waiters on BSP tick (§3.3, §6.1)
    if (cpu == 0) {
        timepage::update();
        kclock::tick();
        scheduler_check_timeouts();
    }

    // Preempt: requeue the running thread but leave it as `current` so that
    // schedule_try() saves its context when it switches away.
    if (t && t->state == ThreadState::RUNNING) {
        if (t->process) __atomic_fetch_add(&t->process->cpu_ticks, 1, __ATOMIC_RELAXED);
        enqueue(cpu, t);
    }

    // Tier 1 watchdog check
    // (simplified: full impl checks resume_start_tsc per CPU)

    schedule_try(cpu);   // false => nothing runnable; return to whoever was interrupted
}

[[noreturn]] void scheduler_idle_loop() {
    u32 cpu = this_cpu();
    for (;;) {
        cli();
        schedule_blocking(cpu, nullptr);
    }
}

void scheduler_ipi_wake() {
    u32 cpu = this_cpu();
    schedule_try(cpu);
}

void scheduler_exit_thread(i32 code) {
    u32 cpu = this_cpu();
    Thread *t = current_threads[cpu];
    Process *owner = nullptr;
    if (t) {
        t->state = ThreadState::DEAD;
        t->exit_code = code;
        current_threads[cpu] = nullptr;   // nothing to save for a dead thread
        owner = t->process;
    }

    // Last thread out turns the lights off: the process has exited.
    if (owner) {
        owner->lock.lock();
        bool last = owner->thread_count > 0 && --owner->thread_count == 0;
        if (last && !owner->exiting) owner->exit_code = code;
        owner->lock.unlock();
        if (last) process_notify_exit(owner);
    }

    schedule_blocking(cpu, nullptr);     // never returns
    UNREACHABLE();
}

void scheduler_exit_process(i32 code) {
    Process *p = current_process();
    if (p) {
        p->lock.lock();
        p->exit_code = code;
        p->exiting = true;
        // Mark all threads dead
        for (Thread *t = p->threads; t; t = t->proc_next)
            t->state = ThreadState::DEAD;
        p->lock.unlock();
        process_notify_exit(p);
    }
    scheduler_exit_thread(code);
}

void scheduler_enqueue(Thread *t) {
    u32 cpu = best_wake_cpu(t);
    enqueue(cpu, t);
    if (cpu != this_cpu() && smp_online_count() > 1) {
        apic::broadcast_ipi_others(0xF1);
    }
}

// ── Futex (§7.3) ──────────────────────────────────────────────────────────
static constexpr u32 FUTEX_BUCKETS = 256;
struct FutexWaiter {
    u64    addr;
    Thread *thread;
    FutexWaiter *next;
};
static FutexWaiter *futex_table[FUTEX_BUCKETS];
static IrqSpinlock futex_lock;

void scheduler_futex_wait(u64 addr) {
    u32 cpu = this_cpu();
    Thread *t = current_threads[cpu];
    if (!t) return;

    {
        IrqSpinlockGuard guard(futex_lock);
        FutexWaiter *w = (FutexWaiter *)kmalloc(sizeof(FutexWaiter));
        w->addr   = addr;
        w->thread = t;
        u32 idx = (u32)(addr >> 3) % FUTEX_BUCKETS;
        w->next = futex_table[idx];
        futex_table[idx] = w;
        t->state = ThreadState::BLOCKED;
        t->futex_addr = addr;
    }

    // Stay as current_threads[cpu] so our context is saved when we switch away.
    schedule_blocking(cpu, t);
}

u32 scheduler_futex_wake(u64 addr, u32 max_wake) {
    u32 idx = (u32)(addr >> 3) % FUTEX_BUCKETS;
    u32 woken = 0;

    {
        IrqSpinlockGuard guard(futex_lock);
        FutexWaiter **pp = &futex_table[idx];
        while (*pp && woken < max_wake) {
            FutexWaiter *w = *pp;
            if (w->addr == addr) {
                *pp = w->next;
                w->thread->futex_addr = 0;
                if (try_wake(w->thread)) enqueue(best_wake_cpu(w->thread), w->thread);
                kfree(w);
                woken++;
            } else {
                pp = &w->next;
            }
        }
    }
    return woken;
}

void scheduler_wait_for_cqe(void *ringp, u32 min_complete) {
    ring::Ring *r = (ring::Ring *)ringp;
    Thread *t = current_threads[this_cpu()];
    if (!r || !t) return;

    // The CQ can never hold more than cq_capacity entries; clamp so a huge
    // min_complete cannot block forever.
    u32 cap = ring::cq_capacity(r);
    if (min_complete > cap) min_complete = cap;

    for (;;) {
        if (ring::pending(r) >= min_complete) return;

        // Announce that we are going to sleep BEFORE the final re-check. A completion
        // posted on another CPU (a child exiting, say) either happens before the
        // re-check, so we see it, or after the BLOCKED store, so process_wake() sees
        // BLOCKED and wakes us. Checking first and blocking afterwards lost exactly
        // that wakeup and left the waiter asleep with its completion already posted.
        __atomic_store_n((u8 *)&t->state, (u8)ThreadState::BLOCKED, __ATOMIC_SEQ_CST);
        if (ring::pending(r) >= min_complete) {
            u8 expect = (u8)ThreadState::BLOCKED;
            if (__atomic_compare_exchange_n((u8 *)&t->state, &expect, (u8)ThreadState::RUNNING,
                                            false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return;                  // nobody woke us; the condition simply became true
            // A waker already moved us BLOCKED -> RUNNABLE and queued us: go through
            // the scheduler so that queue entry is consumed (we are its owner, so
            // schedule_try() hands us straight back).
        }
        // this_cpu() again: after a wakeup we may be running on another CPU.
        schedule_blocking(this_cpu(), t);   // resumed by process_wake() from ring::complete()
    }
}
