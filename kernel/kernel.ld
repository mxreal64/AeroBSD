/* AeroBSD kernel linker script
 * Kernel is linked at 0xFFFFFFFF80000000 (-mcmodel=kernel)
 * Spec §0.4, §1.6, §2.2
 */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(kernel_entry)

KERNEL_VMA = 0xFFFFFFFF80000000;

SECTIONS {
    . = KERNEL_VMA;

    /* ── Kernel text ─────────────────────────────────────────────── */
    .text ALIGN(0x1000) : {
        *(.text.kernel_entry)   /* must be first */
        *(.text .text.*)
    }

    /* ── AP trampoline image (§3.1) ──────────────────────────────────
     * Position-independent; copied by smp_bringup() into the low page. */
    .trampoline ALIGN(0x1000) : {
        __trampoline_start = .;
        *(.trampoline)
        __trampoline_end = .;
    }

    /* ── Tier 1 driver text sections ────────────────────────────── */
    /* Each Tier 1 driver has its own section so the linker exports
     * __t1_<name>_start / __t1_<name>_end for bounds checks (§2.4). */
    .t1.nvme.text ALIGN(0x1000) : {
        __t1_nvme_start = .;
        *(.t1.nvme.text)
        __t1_nvme_end = .;
    }
    .t1.ps2.text ALIGN(0x1000) : {
        __t1_ps2_start = .;
        *(.t1.ps2.text)
        __t1_ps2_end = .;
    }
    .t1.virtio.text ALIGN(0x1000) : {
        __t1_virtio_start = .;
        *(.t1.virtio.text)
        __t1_virtio_end = .;
    }

    /* ── Read-only data ──────────────────────────────────────────── */
    .rodata ALIGN(0x1000) : {
        *(.rodata .rodata.*)
    }
    .t1.nvme.rodata ALIGN(0x1000) : {
        *(.t1.nvme.rodata)
    }
    .t1.ps2.rodata ALIGN(0x1000) : {
        *(.t1.ps2.rodata)
    }
    .t1.virtio.rodata ALIGN(0x1000) : {
        *(.t1.virtio.rodata)
    }

    /* ── Tier 1 driver registry table ────────────────────────────── */
    .aero.t1drivers ALIGN(8) : {
        __t1drivers_start = .;
        *(.aero.t1drivers)
        __t1drivers_end = .;
    }

    /* ── Exception frames (needed by GCC stack unwinder stubs) ───── */
    .eh_frame ALIGN(8) : { KEEP(*(.eh_frame)) }

    /* ── Read-write data ─────────────────────────────────────────── */
    .data ALIGN(0x1000) : {
        *(.data .data.*)
    }

    /* ── BSS ─────────────────────────────────────────────────────── */
    .bss ALIGN(0x1000) : {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
    }

    /* ── Per-CPU template ────────────────────────────────────────── */
    .percpu ALIGN(0x1000) : {
        __percpu_start = .;
        *(.percpu)
        __percpu_end = .;
    }

    /* ── Kernel end ──────────────────────────────────────────────── */
    . = ALIGN(0x1000);
    __kernel_end = .;

    /DISCARD/ : {
        *(.note.*)
        *(.comment)
        *(.gnu.version*)
    }
}
