// Context switch assembly — saves callee-saved registers, swaps RSP, loads CR3
// void context_switch_asm(u64 *old_rsp, u64 new_rsp, paddr_t new_cr3)
//   rdi = old_rsp ptr, rsi = new_rsp, rdx = new_cr3
.globl context_switch_asm
context_switch_asm:
    // Save callee-saved registers
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    // Save current RSP to *old_rsp
    movq  %rsp, (%rdi)

    // Switch page tables (only if CR3 changes)
    movq  %rdx, %rax
    movq  %cr3, %rcx
    cmpq  %rcx, %rax
    je    .Lno_cr3_switch
    movq  %rax, %cr3
.Lno_cr3_switch:

    // Load new RSP
    movq  %rsi, %rsp

    // Restore callee-saved registers
    popq  %r15
    popq  %r14
    popq  %r13
    popq  %r12
    popq  %rbx
    popq  %rbp

    ret

// ── thread_start_trampoline ───────────────────────────────────────────────
// Entered via `ret` from context_switch_asm / the first-switch path. Stack:
//   [rsp] = user RIP, [rsp+8] = user RSP. Written in asm because a C++ function
// would push a frame first and the pops below would read the wrong slots.
.globl thread_start_trampoline
thread_start_trampoline:
    // First run of a thread: the thread that switched to us (if any) has saved
    // its context by now, so let other CPUs take it. rsp is 16-byte aligned here
    // (kernel stack top - 16), so the call below meets the SysV ABI. The user
    // RIP / RSP slots at [rsp] and [rsp+8] are untouched by the callee.
    call  sched_finish_switch
    popq  %rcx                  // user RIP  (SYSRET target)
    popq  %rdx                  // user RSP
    popq  %rdi                  // user initial RDI argument
    addq  $8, %rsp              // alignment pad
    movl  $0x202, %r11d         // user RFLAGS: IF=1, reserved bit 1
    xorl  %eax, %eax
    xorl  %ebx, %ebx
    xorl  %esi, %esi
    xorl  %ebp, %ebp
    xorl  %r8d, %r8d
    xorl  %r9d, %r9d
    xorl  %r10d, %r10d
    xorl  %r12d, %r12d
    xorl  %r13d, %r13d
    xorl  %r14d, %r14d
    xorl  %r15d, %r15d
    swapgs
    movq  %rdx, %rsp
    xorl  %edx, %edx
    sysretq
