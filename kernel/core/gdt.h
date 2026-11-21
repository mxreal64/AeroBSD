#pragma once
#include <aero/types.h>

// GDT initialization for one CPU (called from BSP and AP entry)
// ist1=IST for #DF, ist2=NMI, ist3=#MC, ist4=#DB
void gdt_init(u32 cpu_id, u64 kernel_rsp0, u64 ist1, u64 ist2, u64 ist3, u64 ist4);
void idt_init();
void tss_set_rsp0(u32 cpu_id, u64 rsp0);   // per-thread kernel stack for ring3->ring0 IRQs

// Called from ap_entry_64 to reload the IDT (same pointer, just LIDT)
extern "C" void idt_reload_ap();

// Early IDT (all-panic, installed before idt_init)
extern "C" void setup_early_idt();

static constexpr u16 SEL_KERNEL_CS = 0x08;
static constexpr u16 SEL_KERNEL_DS = 0x10;
static constexpr u16 SEL_USER_CS32 = 0x18;
static constexpr u16 SEL_USER_DS   = 0x20;
static constexpr u16 SEL_USER_CS   = 0x28;
static constexpr u16 SEL_TSS       = 0x30;
static constexpr u16 SEL_CPUNODE   = 0x40;
