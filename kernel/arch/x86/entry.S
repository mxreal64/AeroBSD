// ──────────────────────────────────────────────────────────────────────────
// AeroBSD kernel entry + AP trampoline (x86_64 assembly)
// Spec §1.6, §1.7, §2.1, §3.1
// ──────────────────────────────────────────────────────────────────────────
.code64
.section .text.kernel_entry, "ax", @progbits

// ── BSP entry point ───────────────────────────────────────────────────────
// Called from the UEFI stub with:
//   RDI = direct-map VA of BootInfo
//   RSP = top of 64 KiB boot stack (zero return address pushed)
//   CR3 = boot PML4
//   RFLAGS.IF = 0
//   GS base = 0
.globl kernel_entry
.type  kernel_entry, @function
kernel_entry:
    // Abandon the stub's boot stack right away (SPEC §1.7 step 4): it is an
    // identity-mapped physical address, valid only until vm::init deletes
    // PML4[0]. Run on a static 16 KiB higher-half bootstrap stack instead.
    leaq  bootstrap_stack_top(%rip), %rsp
    pushq $0            // fake return address (RSP+8 16-byte aligned, as at entry)

    // Establish a safe stack frame immediately
    pushq $0            // dummy RBP for unwinder
    movq  %rsp, %rbp

    // Save BootInfo pointer before calling anything
    movq  %rdi, %rbx

    // Load kernel GDT (static, BSS will be zero at this point since
    // boot stub zeroed the BSS region; the GDT is in .data)
    lgdt  gdt64_ptr(%rip)

    // Reload segment registers with kernel selectors
    // Long-jump to flush CS
    pushq $0x08                  // KERNEL_CS
    leaq  .Lcs_reload(%rip), %rax
    pushq %rax
    lretq
.Lcs_reload:
    movw  $0x10, %ax             // KERNEL_DS
    movw  %ax, %ss
    movw  %ax, %ds
    movw  %ax, %es
    xorw  %ax, %ax
    movw  %ax, %fs
    // GS base will be set per-CPU; zero for now
    movw  %ax, %gs

    // Build and load the early IDT (all vectors → early_panic_handler).
    // setup_early_idt() fills the table AND executes lidt; previously this
    // loaded an all-zero early_idt_ptr, so any early fault triple-faulted
    // silently. RBX (BootInfo*) is callee-saved.
    callq setup_early_idt

    // Call C++ kernel_main(bi*)
    movq  %rbx, %rdi
    callq kernel_main
    // Should never return
1:  cli
    hlt
    jmp 1b

.size kernel_entry, . - kernel_entry

// 16 KiB bootstrap stack in .bss (higher-half, survives PML4[0] deletion)
.pushsection .bss, "aw", @nobits
.balign 4096
.globl bootstrap_stack
bootstrap_stack:
    .skip 16384
.globl bootstrap_stack_top
bootstrap_stack_top:
.popsection

// ── syscall_entry (§2.1, §7.2) ───────────────────────────────────────────
// SYSCALL saves: RCX=user RIP, R11=user RFLAGS. Does NOT switch stack/GS.
// We must: swapgs, save RSP, (with KPTI) switch CR3, load kernel RSP,
//          save user regs, dispatch, then restore and SYSRET.
.globl syscall_entry
.type  syscall_entry, @function
syscall_entry:
    swapgs

    // Save user RSP into per-CPU USER_RSP (GS offset 8)
    movq  %rsp, %gs:8

    // Load kernel RSP from per-CPU KERNEL_RSP0 (GS offset 0)
    movq  %gs:0, %rsp

    // Align stack (already 16-byte aligned at RSP0)
    // Push a synthetic interrupt frame
    pushq $0x23         // user SS  (USER_DS | 3)
    pushq %gs:8         // user RSP
    pushq %r11          // user RFLAGS
    pushq $0x2B         // user CS  (USER_CS | 3)
    pushq %rcx          // user RIP

    // Save callee-saved registers + syscall args
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    // Push argument registers (syscall ABI: rax=nr, rdi,rsi,rdx,r10,r8,r9)
    pushq %r9
    pushq %r8
    pushq %r10
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rax

    movq  %rsp, %rdi    // pointer to SyscallFrame
    callq syscall_dispatch

    // Restore
    addq  $8, %rsp      // skip saved rax (result in rax from C)
    popq  %rdi
    popq  %rsi
    popq  %rdx
    popq  %r10
    popq  %r8
    popq  %r9
    popq  %r15
    popq  %r14
    popq  %r13
    popq  %r12
    popq  %rbx
    popq  %rbp

    // Pop synthetic frame: user RIP → rcx, RFLAGS → r11
    popq  %rcx          // user RIP
    addq  $8, %rsp      // skip user CS
    popq  %r11          // user RFLAGS
    // stack now: [user RSP][user SS]

    // Validate before SYSRET (§7.2): RIP canonical and < 0x0000800000000000.
    // Only rax/rcx/r11 may be clobbered across SYSCALL, so the check must not
    // touch rbx (the old `movq %rcx,%rbx; shrq $47,%rbx` zeroed the user's rbx).
    // rax holds the result: save/restore it around the scratch use (POP keeps flags).
    pushq %rax
    movq  %rcx, %rax
    shrq  $47, %rax
    popq  %rax
    jnz   .Lsyscall_iretq   // non-canonical → use IRETQ

    popq  %rsp          // user RSP (also drops user SS slot)
    swapgs
    sysretq

.Lsyscall_iretq:
    // stack: [user RSP][user SS]; build [RIP][CS][RFLAGS][RSP][SS] for IRETQ
    subq  $24, %rsp
    movq  %rcx, 0(%rsp)
    movq  $0x2B, 8(%rsp)
    movq  %r11, 16(%rsp)
    swapgs
    iretq

.size syscall_entry, . - syscall_entry

// ── Exception entry stubs ─────────────────────────────────────────────────
// For exceptions that arrive from CPL 3, we must swapgs before touching GS.
// For kernel-to-kernel, no swapgs needed. We use the hand-written approach.

.macro EXCEPTION_ENTRY_NOCODE vec
.globl exception_entry_\vec
exception_entry_\vec:
    pushq $0                // fake error code
    pushq $\vec
    jmp   common_exception_entry
.endm

.macro EXCEPTION_ENTRY_CODE vec
.globl exception_entry_\vec
exception_entry_\vec:
    pushq $\vec
    jmp   common_exception_entry
.endm

EXCEPTION_ENTRY_NOCODE 0
EXCEPTION_ENTRY_NOCODE 1
EXCEPTION_ENTRY_NOCODE 2   // NMI — overridden by paranoid handler
EXCEPTION_ENTRY_NOCODE 3
EXCEPTION_ENTRY_NOCODE 4
EXCEPTION_ENTRY_NOCODE 5
EXCEPTION_ENTRY_NOCODE 6
EXCEPTION_ENTRY_NOCODE 7
EXCEPTION_ENTRY_CODE   8
EXCEPTION_ENTRY_NOCODE 9
EXCEPTION_ENTRY_CODE   10
EXCEPTION_ENTRY_CODE   11
EXCEPTION_ENTRY_CODE   12
EXCEPTION_ENTRY_CODE   13
EXCEPTION_ENTRY_CODE   14
EXCEPTION_ENTRY_NOCODE 15
EXCEPTION_ENTRY_NOCODE 16
EXCEPTION_ENTRY_CODE   17
EXCEPTION_ENTRY_NOCODE 18
EXCEPTION_ENTRY_NOCODE 19
EXCEPTION_ENTRY_NOCODE 20
EXCEPTION_ENTRY_CODE   21  // #CP Control Protection (Intel CET, §0.4, §9 M3)

// IRQ stubs 32-255
.macro IRQ_ENTRY vec
.globl irq_entry_\vec
irq_entry_\vec:
    pushq $0
    pushq $\vec
    jmp   common_irq_entry
.endm

// Vector map follows spec section 3.2
// Legacy 8259 PIC vectors (0x20-0x2F)
IRQ_ENTRY 0x20
IRQ_ENTRY 0x21
IRQ_ENTRY 0x22
IRQ_ENTRY 0x23
IRQ_ENTRY 0x24
IRQ_ENTRY 0x25
IRQ_ENTRY 0x26
IRQ_ENTRY 0x27
IRQ_ENTRY 0x28
IRQ_ENTRY 0x29
IRQ_ENTRY 0x2A
IRQ_ENTRY 0x2B
IRQ_ENTRY 0x2C
IRQ_ENTRY 0x2D
IRQ_ENTRY 0x2E
IRQ_ENTRY 0x2F

IRQ_ENTRY 0xF0 // LAPIC timer
IRQ_ENTRY 0xF1 // IPI_WAKE
IRQ_ENTRY 0xF2 // IPI_TLB
IRQ_ENTRY 0xF3 // IPI_NMI_WATCHDOG (sent as NMI IPI, so not here)
IRQ_ENTRY 0xE1 // PS/2 keyboard (IRQ 1 via I/O APIC, see drivers/ps2.cpp)
IRQ_ENTRY 0xEC // PS/2 mouse (IRQ 12 via I/O APIC, see drivers/ps2.cpp)
IRQ_ENTRY 0xF4 // panic: stop this CPU (spec 2.10, smp_panic_stop_others)
IRQ_ENTRY 0xFE // LAPIC error
IRQ_ENTRY 0xFF // LAPIC spurious (SVR vector): never EOI'd

common_exception_entry:
    // Check if coming from CPL 3 (CS on stack has RPL bits)
    testb $3, 24(%rsp)   // [rsp]=vec [+8]=errcode [+16]=RIP [+24]=CS
    jz    .Lexc_from_kernel
    swapgs
.Lexc_from_kernel:
    // Save all registers
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movq  %rsp, %rdi    // pointer to ExceptionFrame
    callq exception_dispatch

    popq  %r15
    popq  %r14
    popq  %r13
    popq  %r12
    popq  %r11
    popq  %r10
    popq  %r9
    popq  %r8
    popq  %rbp
    popq  %rdi
    popq  %rsi
    popq  %rdx
    popq  %rcx
    popq  %rbx
    popq  %rax
    addq  $16, %rsp     // vec + errcode
    // Check CS before iretq
    testb $3, 8(%rsp)
    jz    .Lexc_ret_kernel
    swapgs
.Lexc_ret_kernel:
    iretq

common_irq_entry:
    testb $3, 24(%rsp)   // [rsp]=vec [+8]=0 [+16]=RIP [+24]=CS
    jz    .Lirq_from_kernel
    swapgs
.Lirq_from_kernel:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11

    movq  %rsp, %rdi
    callq irq_dispatch

    popq  %r11
    popq  %r10
    popq  %r9
    popq  %r8
    popq  %rdi
    popq  %rsi
    popq  %rdx
    popq  %rcx
    popq  %rax
    addq  $16, %rsp
    testb $3, 8(%rsp)
    jz    .Lirq_ret_kernel
    swapgs
.Lirq_ret_kernel:
    iretq

// ── Paranoid NMI entry (§2.1) ─────────────────────────────────────────────
// Cannot trust GS; cannot trust CS to tell us if GS is swapped.
// Use LSL on CPUNODE selector (0x40) to get CPU index → percpu_base[].
.globl paranoid_nmi_entry
paranoid_nmi_entry:
    pushq $0
    pushq $2            // NMI vector

    // Save all
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    // Save current GS base
    rdgsbase %r12       // if FSGSBASE available; otherwise rdmsr path
    // (runtime-patched at boot based on CPUID)

    // Read CPU index via LSL selector 0x40
    movl   $0x40, %eax
    lsl    %eax, %eax
    // eax = CPU index (encoded in segment limit)
    // Load percpu_base[eax] into GS
    leaq   percpu_base(%rip), %rbx
    movq   (%rbx, %rax, 8), %rbx
    wrgsbase %rbx

    movq   %rsp, %rdi
    movq   %r12, %rsi   // saved GS base
    callq  nmi_dispatch

    // Restore GS base
    wrgsbase %r12

    popq  %r15
    popq  %r14
    popq  %r13
    popq  %r12
    popq  %r11
    popq  %r10
    popq  %r9
    popq  %r8
    popq  %rbp
    popq  %rdi
    popq  %rsi
    popq  %rdx
    popq  %rcx
    popq  %rbx
    popq  %rax
    addq  $16, %rsp
    iretq

// ── Retpoline thunks (§0.4, §2.8) ────────────────────────────────────────
// These bodies are patched to plain `jmp *%reg` when eIBRS is active.
.macro RETPOLINE_THUNK reg
.globl __x86_indirect_thunk_\reg
__x86_indirect_thunk_\reg:
    callq 2f
1:  pause
    lfence
    jmp 1b
2:  movq %\reg, (%rsp)
    ret
.endm

RETPOLINE_THUNK rax
RETPOLINE_THUNK rbx
RETPOLINE_THUNK rcx
RETPOLINE_THUNK rdx
RETPOLINE_THUNK rsi
RETPOLINE_THUNK rdi
RETPOLINE_THUNK rbp
RETPOLINE_THUNK r8
RETPOLINE_THUNK r9
RETPOLINE_THUNK r10
RETPOLINE_THUNK r11
RETPOLINE_THUNK r12
RETPOLINE_THUNK r13
RETPOLINE_THUNK r14
RETPOLINE_THUNK r15

// ── AP trampoline (§3.1) — 16-bit real-mode entry ─────────────────────────
// Copied by smp_bringup() into a low physical page (< 0xA0000) chosen at
// boot, so this image MUST be fully position-independent: no absolute
// relocations. All data references are either assembler-resolved
// (label - trampoline_start), %ebx-relative (32-bit), or %rip-relative (64-bit).
//   %ebx = physical base of the trampoline page, computed from CS in real mode.
// Layout: +0x000 SIPI entry (<0x80 bytes), +0x080 S3 entry (M2),
//         +0x100 GDT pointer, +0x110 temp GDT, +0x200 32-bit code,
//         +0xE00 TrampolineData. The stack grows down from +0xE00.
.section .trampoline, "ax", @progbits
.code16
.org 0x000
trampoline_start:
    cli
    cld
    movw  %cs, %ax              // CS = page_phys >> 4 (SIPI vector << 8)
    movw  %ax, %ds              // DS/ES/SS base = trampoline page, so the
    movw  %ax, %es              // page-relative offsets below address it
    movw  %ax, %ss
    movw  $0x0E00, %sp
    movzwl %ax, %ebx
    shll  $4, %ebx              // ebx = physical base of this page

    // GDT pointer base was filled in by the BSP with an absolute address.
    lgdtl tramp_gdt_ptr - trampoline_start

    movl  %cr0, %eax
    orb   $1, %al
    movl  %eax, %cr0

    // "Far jump" to 32-bit code at (page_base + offset) via far return,
    // because the target's absolute address is only known at run time.
    leal  (trampoline_32 - trampoline_start)(%ebx), %eax
    pushl $0x08                 // 32-bit code selector in temp GDT
    pushl %eax
    lretl

.org 0x080
trampoline_s3_entry:
    // S3 resume entry — mirrors the above, sets resume flag [M2]
    jmp trampoline_start

// ── Trampoline GDT pointer ────────────────────────────────────────────────
.org 0x100
tramp_gdt_ptr:
    .word  tramp_gdt_end - tramp_gdt - 1
    .long  0                    // filled in by BSP: absolute phys of tramp_gdt

.org 0x110
tramp_gdt:
    .quad  0                         // null
    .quad  0x00CF9A000000FFFF        // 0x08: 32-bit code DPL0
    .quad  0x00CF92000000FFFF        // 0x10: 32-bit data DPL0
    .quad  0x00AF9A000000FFFF        // 0x18: 64-bit code DPL0 (L=1)
tramp_gdt_end:

.code32
.org 0x200
trampoline_32:
    movw  $0x10, %ax
    movw  %ax, %ss
    movw  %ax, %ds
    movw  %ax, %es

.Ltramp_spin:
    movl  $1, %eax
    xchgl %eax, (tramp_data_lock - trampoline_start)(%ebx)
    testl %eax, %eax
    jz    .Ltramp_locked
    pause
    jmp   .Ltramp_spin
.Ltramp_locked:

    leal  0x0E00(%ebx), %esp    // flat stack just below TrampolineData

    // Enable PAE
    movl  %cr4, %eax
    orl   $0x20, %eax
    movl  %eax, %cr4

    // Load low PML4 (identity map + kernel upper half) from TrampolineData
    movl  (tramp_data_low_pml4 - trampoline_start)(%ebx), %eax
    movl  %eax, %cr3

    // Enable long mode
    movl  $0xC0000080, %ecx     // EFER MSR
    rdmsr
    orl   $0x900, %eax          // LME | NXE (kernel PTEs use bit 63 = NX)
    wrmsr

    // Enable paging
    movl  %cr0, %eax
    orl   $0x80000001, %eax
    movl  %eax, %cr0

    // Far return into 64-bit code (selector 0x18)
    leal  (trampoline_64_start - trampoline_start)(%ebx), %eax
    pushl $0x18
    pushl %eax
    lretl

.code64
trampoline_64_start:
    xorl  %eax, %eax
    movw  %ax, %ss
    movw  %ax, %ds
    movw  %ax, %es
    movw  %ax, %fs
    movw  %ax, %gs

    // Parallel AP slot lookup (§3.1 M2):
    // Atomically claim our slot from tramp_data_slot_counter
    movl  tramp_data_slot_counter(%rip), %eax
    incl  tramp_data_slot_counter(%rip)

    // Lookup ap_slot: rsi = slot_table_va + eax * 16
    movq  tramp_data_slot_table(%rip), %rsi
    shlq  $4, %rax
    addq  %rax, %rsi

    movq  0(%rsi), %rsp               // private stack_top
    movl  8(%rsi), %edi               // arg0: cpu_index for ap_entry_64

    // Release trampoline lock for the next AP
    movl  $0, tramp_data_lock(%rip)

    movq  tramp_data_entry(%rip), %rax
    jmpq  *%rax                       // into higher-half kernel

// ── TrampolineData layout at offset 0xE00 ────────────────────────────────
.org 0xE00
tramp_data_low_pml4:     .long  0     // u32 low_pml4_phys
tramp_data_lock:         .long  0     // u32 atomic lock (0 = free, 1 = locked)
tramp_data_entry:        .quad  0     // u64 ap_entry_va
tramp_data_slot_table:   .quad  0     // u64 pointer to ApSlot array
tramp_data_slot_counter: .long  0     // u32 current slot index
tramp_data_pad:          .long  0     // padding
