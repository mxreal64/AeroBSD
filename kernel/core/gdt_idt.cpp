// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — GDT and IDT setup (§2.1)
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include "gdt.h"
#include "idt.h"

// ── GDT ───────────────────────────────────────────────────────────────────
// Per-CPU GDT. We statically declare one per CPU; the per-CPU init copies it.
// Selectors per spec §2.1:
//   0x00 null
//   0x08 KERNEL_CS
//   0x10 KERNEL_DS
//   0x18 USER_CS32   (placeholder for SYSRET layout)
//   0x20 USER_DS
//   0x28 USER_CS
//   0x30 TSS (16-byte / two slots)
//   0x40 CPUNODE

struct GdtEntry {
    u16 limit_low;
    u16 base_low;
    u8  base_mid;
    u8  access;
    u8  gran_limit_hi;  // [7:4] flags, [3:0] limit[19:16]
    u8  base_hi;
} PACKED;

struct TssEntry {
    GdtEntry lo;
    u32 base_upper;
    u32 reserved;
} PACKED;

struct GdtFull {
    GdtEntry null_seg;          // 0x00
    GdtEntry kernel_cs;         // 0x08
    GdtEntry kernel_ds;         // 0x10
    GdtEntry user_cs32;         // 0x18
    GdtEntry user_ds;           // 0x20
    GdtEntry user_cs;           // 0x28
    TssEntry tss;               // 0x30 (occupies 0x30 and 0x38)
    GdtEntry cpunode;           // 0x40
} PACKED;

struct GdtPtr {
    u16 limit;
    u64 base;
} PACKED;

// Template GDT (copied per-CPU)
static constexpr GdtEntry make_seg(u8 access, u8 flags) {
    return { 0xFFFF, 0, 0, access, (u8)((flags << 4) | 0xF), 0 };
}
static constexpr GdtEntry NULL_SEG     = {};
static constexpr GdtEntry KERNEL_CS_E  = make_seg(0x9A, 0xA); // P DPL0 S Code Read Exec; L=1 G=1
static constexpr GdtEntry KERNEL_DS_E  = make_seg(0x92, 0xC); // P DPL0 S Data Read Write; D=1 G=1
static constexpr GdtEntry USER_CS32_E  = make_seg(0xFA, 0xC); // P DPL3 32-bit code
static constexpr GdtEntry USER_DS_E    = make_seg(0xF2, 0xC); // P DPL3 data
static constexpr GdtEntry USER_CS_E    = make_seg(0xFA, 0xA); // P DPL3 64-bit code (L=1)

static GdtFull per_cpu_gdt[MAX_CPUS];
static GdtPtr  per_cpu_gdt_ptr[MAX_CPUS];

// TSS per CPU — holds RSP0 and IST stacks
struct Tss {
    u32 reserved0;
    u64 rsp[3];          // rsp0, rsp1, rsp2
    u64 reserved1;
    u64 ist[7];          // IST1-IST7
    u64 reserved2;
    u16 reserved3;
    u16 iopb_offset;
} PACKED __attribute__((aligned(16)));

// TSS plus a minimal I/O permission bitmap.
// DEV BOOTSTRAP ONLY: lets every CPL3 task use COM1 (0x3F8-0x3FF) so init and
// storaged can print before a console service exists. Ports >= 0x400 lie beyond
// the TSS limit and are therefore denied. Remove once console output is a ring op.
struct TssFull {
    Tss tss;
    u8  iopb[129];      // 0x400 ports / 8 = 128 bytes + mandatory 0xFF terminator
} __attribute__((aligned(16)));

static TssFull per_cpu_tss_full[MAX_CPUS];

static void set_tss_base(GdtFull *gdt, u64 base, u16 limit) {
    gdt->tss.lo.limit_low    = limit & 0xFFFF;
    gdt->tss.lo.base_low     = (u16)(base & 0xFFFF);
    gdt->tss.lo.base_mid     = (u8)((base >> 16) & 0xFF);
    gdt->tss.lo.access       = 0x89;  // Present, Type=TSS
    gdt->tss.lo.gran_limit_hi= (u8)((limit >> 16) & 0x0F);
    gdt->tss.lo.base_hi      = (u8)((base >> 24) & 0xFF);
    gdt->tss.base_upper      = (u32)(base >> 32);
    gdt->tss.reserved        = 0;
}

static void set_cpunode(GdtFull *gdt, u32 cpu_index) {
    // Encode CPU index in segment limit (§2.1 "limit encodes the CPU index")
    u32 limit = cpu_index;
    gdt->cpunode.limit_low    = (u16)(limit & 0xFFFF);
    gdt->cpunode.base_low     = 0;
    gdt->cpunode.base_mid     = 0;
    gdt->cpunode.access       = 0x92;  // P DPL0 data
    gdt->cpunode.gran_limit_hi= (u8)((limit >> 16) & 0x0F);
    gdt->cpunode.base_hi      = 0;
}

void gdt_init(u32 cpu_id, u64 kernel_rsp0, u64 ist1, u64 ist2, u64 ist3, u64 ist4) {
    KASSERT(cpu_id < MAX_CPUS);
    GdtFull *g = &per_cpu_gdt[cpu_id];

    g->null_seg  = NULL_SEG;
    g->kernel_cs = KERNEL_CS_E;
    g->kernel_ds = KERNEL_DS_E;
    g->user_cs32 = USER_CS32_E;
    g->user_ds   = USER_DS_E;
    g->user_cs   = USER_CS_E;

    // TSS
    TssFull *tf = &per_cpu_tss_full[cpu_id];
    Tss *tss = &tf->tss;
    __builtin_memset(tf->iopb, 0xFF, sizeof(tf->iopb));
    tf->iopb[0x3F8 / 8] = 0x00;     // allow COM1 only
    tss->rsp[0]   = kernel_rsp0;
    tss->ist[0]   = ist1;   // IST1 #DF
    tss->ist[1]   = ist2;   // IST2 NMI
    tss->ist[2]   = ist3;   // IST3 #MC
    tss->ist[3]   = ist4;   // IST4 #DB
    tss->iopb_offset = (u16)__builtin_offsetof(TssFull, iopb);
    set_tss_base(g, (u64)tss,
                 (u16)(__builtin_offsetof(TssFull, iopb) + sizeof(tf->iopb) - 1));

    set_cpunode(g, cpu_id);

    // Build and load GDT pointer
    GdtPtr *gp = &per_cpu_gdt_ptr[cpu_id];
    gp->limit = sizeof(GdtFull) - 1;
    gp->base  = (u64)g;
    __asm__ volatile("lgdt %0" :: "m"(*gp) : "memory");

    // Reload CS to SEL_KERNEL_CS (0x08) and data segments to SEL_KERNEL_DS (0x10)
    __asm__ volatile(
        "pushq $0x08\n"
        "leaq 1f(%%rip), %%rax\n"
        "pushq %%rax\n"
        "lretq\n"
        "1:\n"
        "movw $0x10, %%ax\n"
        "movw %%ax, %%ds\n"
        "movw %%ax, %%es\n"
        "movw %%ax, %%ss\n"
        : : : "rax", "memory"
    );

    // Load TSS
    __asm__ volatile("ltr %0" :: "r"((u16)0x30) : "memory");
}

// Update TSS.RSP0 for this CPU. Interrupts taken from ring 3 land on RSP0, so it
// must be the *current thread's* kernel stack, not the boot-time one.
void tss_set_rsp0(u32 cpu_id, u64 rsp0) {
    per_cpu_tss_full[cpu_id].tss.rsp[0] = rsp0;
}

// ── IDT ───────────────────────────────────────────────────────────────────
struct IdtEntry {
    u16 offset_lo;
    u16 cs;
    u8  ist;       // bits 2:0 = IST index (0 = use RSP0)
    u8  type_attr; // 0x8E = present, DPL0, interrupt gate; 0xEE = DPL3
    u16 offset_mid;
    u32 offset_hi;
    u32 reserved;
} PACKED;

struct IdtPtr {
    u16 limit;
    u64 base;
} PACKED;

static IdtEntry idt[256];
static IdtPtr   idt_ptr;

// External symbols from entry.S
extern "C" {
    // Exception stubs
    extern void exception_entry_0();
    extern void exception_entry_1();
    extern void exception_entry_2();
    extern void exception_entry_3();
    extern void exception_entry_4();
    extern void exception_entry_5();
    extern void exception_entry_6();
    extern void exception_entry_7();
    extern void exception_entry_8();
    extern void exception_entry_9();
    extern void exception_entry_10();
    extern void exception_entry_11();
    extern void exception_entry_12();
    extern void exception_entry_13();
    extern void exception_entry_14();
    extern void exception_entry_15();
    extern void exception_entry_16();
    extern void exception_entry_17();
    extern void exception_entry_18();
    extern void exception_entry_19();
    extern void exception_entry_20();
    extern void exception_entry_21();
    extern void paranoid_nmi_entry();
    // IRQ stubs
    extern void irq_entry_0x20();
    extern void irq_entry_0x21();
    extern void irq_entry_0x22();
    extern void irq_entry_0x23();
    extern void irq_entry_0x24();
    extern void irq_entry_0x25();
    extern void irq_entry_0x26();
    extern void irq_entry_0x27();
    extern void irq_entry_0x28();
    extern void irq_entry_0x29();
    extern void irq_entry_0x2A();
    extern void irq_entry_0x2B();
    extern void irq_entry_0x2C();
    extern void irq_entry_0x2D();
    extern void irq_entry_0x2E();
    extern void irq_entry_0x2F();
    extern void irq_entry_0xF0();
    extern void irq_entry_0xF1();
    extern void irq_entry_0xF2();
    extern void irq_entry_0xE1();
    extern void irq_entry_0xEC();
    extern void irq_entry_0xF4();
    extern void irq_entry_0xFE();
    extern void irq_entry_0xFF();
}

static void idt_set(int vec, void (*handler)(), u8 ist, u8 dpl) {
    u64 off = (u64)handler;
    IdtEntry &e = idt[vec];
    e.offset_lo  = (u16)(off & 0xFFFF);
    e.cs         = 0x08;  // KERNEL_CS
    e.ist        = ist & 0x7;
    e.type_attr  = 0x8E | ((dpl & 3) << 5);
    e.offset_mid = (u16)((off >> 16) & 0xFFFF);
    e.offset_hi  = (u32)(off >> 32);
    e.reserved   = 0;
}

void idt_init() {
    // CPU exceptions
    idt_set(0,  exception_entry_0,  0, 0);
    idt_set(1,  exception_entry_1,  4, 0); // #DB — IST4
    idt_set(2,  paranoid_nmi_entry, 2, 0); // NMI — IST2, paranoid
    idt_set(3,  exception_entry_3,  0, 3); // breakpoint — DPL3
    idt_set(4,  exception_entry_4,  0, 0);
    idt_set(5,  exception_entry_5,  0, 0);
    idt_set(6,  exception_entry_6,  0, 0);
    idt_set(7,  exception_entry_7,  0, 0);
    idt_set(8,  exception_entry_8,  1, 0); // #DF — IST1
    idt_set(9,  exception_entry_9,  0, 0);
    idt_set(10, exception_entry_10, 0, 0);
    idt_set(11, exception_entry_11, 0, 0);
    idt_set(12, exception_entry_12, 0, 0);
    idt_set(13, exception_entry_13, 0, 0);
    idt_set(14, exception_entry_14, 0, 0);
    idt_set(15, exception_entry_15, 0, 0);
    idt_set(16, exception_entry_16, 0, 0);
    idt_set(17, exception_entry_17, 0, 0);
    idt_set(18, exception_entry_18, 3, 0); // #MC — IST3
    idt_set(19, exception_entry_19, 0, 0);
    idt_set(20, exception_entry_20, 0, 0);
    idt_set(21, exception_entry_21, 0, 0); // #CP — Control Protection (CET, §0.4 M3)

    // Legacy 8259 PIC vectors (0x20 - 0x2F)
    idt_set(0x20, irq_entry_0x20, 0, 0);
    idt_set(0x21, irq_entry_0x21, 0, 0);
    idt_set(0x22, irq_entry_0x22, 0, 0);
    idt_set(0x23, irq_entry_0x23, 0, 0);
    idt_set(0x24, irq_entry_0x24, 0, 0);
    idt_set(0x25, irq_entry_0x25, 0, 0);
    idt_set(0x26, irq_entry_0x26, 0, 0);
    idt_set(0x27, irq_entry_0x27, 0, 0);
    idt_set(0x28, irq_entry_0x28, 0, 0);
    idt_set(0x29, irq_entry_0x29, 0, 0);
    idt_set(0x2A, irq_entry_0x2A, 0, 0);
    idt_set(0x2B, irq_entry_0x2B, 0, 0);
    idt_set(0x2C, irq_entry_0x2C, 0, 0);
    idt_set(0x2D, irq_entry_0x2D, 0, 0);
    idt_set(0x2E, irq_entry_0x2E, 0, 0);
    idt_set(0x2F, irq_entry_0x2F, 0, 0);

    // LAPIC / IPI vectors (spec section 3.2)
    idt_set(0xF0, irq_entry_0xF0, 0, 0);   // LAPIC timer
    idt_set(0xF1, irq_entry_0xF1, 0, 0);   // reschedule / wake IPI
    idt_set(0xF2, irq_entry_0xF2, 0, 0);   // TLB shootdown IPI
    idt_set(0xE1, irq_entry_0xE1, 0, 0);   // PS/2 keyboard (ps2::PS2_VECTOR)
    idt_set(0xEC, irq_entry_0xEC, 0, 0);   // PS/2 aux mouse (ps2::PS2_MOUSE_VECTOR)
    idt_set(0xF4, irq_entry_0xF4, 0, 0);   // panic stop IPI
    idt_set(0xFE, irq_entry_0xFE, 0, 0);   // LAPIC error
    idt_set(0xFF, irq_entry_0xFF, 0, 0);   // LAPIC spurious (SVR vector)

    idt_ptr.limit = sizeof(idt) - 1;
    idt_ptr.base  = (u64)idt;
    __asm__ volatile("lidt %0" :: "m"(idt_ptr) : "memory");
}

// ── Early IDT (all vectors → early_panic, used before idt_init) ──────────
// AP: IDT is shared, just load it (idt_ptr is filled in by idt_init on the BSP)
extern "C" void idt_reload_ap() {
    __asm__ volatile("lidt %0" :: "m"(idt_ptr) : "memory");
}

extern "C" [[noreturn]] void early_panic_handler() {
    KPANIC("exception before IDT fully initialized");
}

struct EarlyIdtEntry {
    u16 off_lo;
    u16 cs;
    u16 flags;  // ist+type
    u16 off_mid;
    u32 off_hi;
    u32 pad;
} PACKED;

static EarlyIdtEntry early_idt[256];
struct EarlyIdtPtr { u16 limit; u64 base; } PACKED;
EarlyIdtPtr early_idt_ptr;

extern "C" void setup_early_idt() {
    u64 off = (u64)early_panic_handler;
    for (int i = 0; i < 256; i++) {
        early_idt[i].off_lo  = (u16)(off & 0xFFFF);
        early_idt[i].cs      = 0x08;
        early_idt[i].flags   = 0x8E00;
        early_idt[i].off_mid = (u16)((off >> 16) & 0xFFFF);
        early_idt[i].off_hi  = (u32)(off >> 32);
        early_idt[i].pad     = 0;
    }
    early_idt_ptr.limit = sizeof(early_idt) - 1;
    early_idt_ptr.base  = (u64)early_idt;
    __asm__ volatile("lidt %0" :: "m"(early_idt_ptr) : "memory");
}

// Symbols referenced from entry.S
extern "C" {
    GdtFull gdt64 = {
        NULL_SEG, KERNEL_CS_E, KERNEL_DS_E, USER_CS32_E,
        USER_DS_E, USER_CS_E, {}, {}
    };
    GdtPtr gdt64_ptr = { sizeof(GdtFull) - 1, (u64)&gdt64 };
}
