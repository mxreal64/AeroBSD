#pragma once
#include <aero/types.h>
#include "caps.h"

struct Thread;

enum class FaultType : u8 { SEGV, SIGILL, SIGFPE, SIGBUS };
static constexpr FaultType FAULT_SEGV   = FaultType::SEGV;
static constexpr FaultType FAULT_SIGILL = FaultType::SIGILL;

struct Process {
    u32 pid;
    paddr_t pml4_pa;
    caps::HandleTable *handles;
    Thread *threads;
    Spinlock lock;
    u32 thread_count;
    i32 exit_code;
    bool exiting;

    // Lifecycle (OP_PROC_SPAWN / OP_PROC_WAIT)
    Process *parent;          // spawner; only the parent may wait on this process
    bool     exited;          // all threads gone (or exit_process called)
    void    *wait_ring;       // ring::Ring* of the single pending PROC_WAIT, if any
    u64      wait_user_data;  // user_data to complete it with

    // Multi-user credentials (§5.7, §6.7, §9 M2)
    u32 uid;
    u32 gid;
    u32 euid;
    u32 egid;
};

struct Thread;

Process *process_create();
Thread  *thread_create(Process *p, u64 entry, u64 user_stack, u8 priority);
vaddr_t  process_map_anon(Process *p, paddr_t pa, u64 size, bool writable, bool exec);
vaddr_t  process_map_cow(Process *p, paddr_t pa, u64 size);
void     process_wake(Process *p);
void     process_deliver_fault(FaultType ft, u64 addr);
Process *process_find(u32 pid);
void     process_notify_exit(Process *p);   // mark exited, complete a pending PROC_WAIT
void     process_oom_kill();                // OOM killer: terminates victim process (§4.5, §9 M2)
void     process_send_signal(Process *p, u32 sig); // Job control signals (§7.3, §9 M2)

// initrd file lookup (implemented in kernel_main.cpp)
bool     initrd_lookup(const char *name, const u8 **data, u64 *size);

Process *current_process();
Thread  *current_thread_ptr();

// Scheduler
void scheduler_init();
void scheduler_timer_tick();
[[noreturn]] void scheduler_idle_loop();
void scheduler_ipi_wake();
void scheduler_exit_thread(i32 code);
void scheduler_exit_process(i32 code);
void scheduler_enqueue(Thread *t);
void scheduler_futex_wait(u64 addr);
u32  scheduler_futex_wake(u64 addr, u32 max_wake);
void scheduler_wait_for_cqe(void *ring, u32 min_complete);

// Process ELF spawn
struct ElfLoadResult { vaddr_t entry; vaddr_t user_stack; bool ok; };
Process *elf_spawn(const u8 *image, u64 image_size, u8 priority, u32 flags);

// ── Poll waiter (OP_POLL deferred state, §9 M2) ─────────────────────────────
// Max handles watched per poll call (§6.1: count ≤ 64)
static constexpr u32 POLL_MAX_HANDLES = 64;

struct PollWaiter {
    void   *ring;                            // ring::Ring* (void* to avoid circular include)
    u64     user_data;                       // CqEntry.user_data to complete with
    u64     handles[POLL_MAX_HANDLES];       // watched handle numbers
    u16     events[POLL_MAX_HANDLES];        // requested event mask per handle (POLLIN=1,POLLOUT=2)
    u32     count;                           // number of valid entries
    u64     deadline_ns;                     // absolute mono_ns deadline (0 = no timeout)
    PollWaiter *next;                        // intrusive list in g_poll_waiters
};
