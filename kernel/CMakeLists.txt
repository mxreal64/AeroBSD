cmake_minimum_required(VERSION 3.22)

# Collect kernel sources
set(KERNEL_SOURCES
    kernel_main.cpp
    arch/x86/entry.S
    core/ctx_switch.S
    core/console.cpp
    core/kmalloc.cpp
    core/pmm.cpp
    core/vm.cpp
    core/gdt_idt.cpp
    core/apic.cpp
    core/smp.cpp
    core/acpi.cpp
    core/caps.cpp
    core/ring.cpp
    core/syscall.cpp
    core/process.cpp
    core/elf_loader.cpp
    core/tpm.cpp
    drivers/nvme.cpp
    drivers/xhci.cpp
)

# ── Build the kernel ELF ─────────────────────────────────────────────────
set(KERNEL_ELF "kernel.elf")

add_custom_target(kernel ALL
    COMMAND ${CMAKE_COMMAND} -E env
        GPP=${GPP}
        GCC=${GCC}
        LD=${LD}
        OBJCOPY=${OBJCOPY}
        ${CMAKE_SOURCE_DIR}/tools/build_kernel.sh
            "${CMAKE_CURRENT_SOURCE_DIR}"
            "${CMAKE_CURRENT_BINARY_DIR}"
            "${KERNEL_ELF}"
    BYPRODUCTS "${CMAKE_CURRENT_BINARY_DIR}/${KERNEL_ELF}"
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "Building kernel"
    VERBATIM
)
