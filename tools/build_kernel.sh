#!/usr/bin/env bash
# Build the AeroBSD kernel ELF using a bare-metal x86_64-elf toolchain.
# Usage: build_kernel.sh <src_dir> <out_dir> <out_elf>
set -euo pipefail

SRC="$1"
OUT="$2"
ELF="$3"

if command -v x86_64-elf-g++ >/dev/null 2>&1; then
    GPP="${GPP:-x86_64-elf-g++}"
    GCC="${GCC:-x86_64-elf-gcc}"
    LD="${LD:-x86_64-elf-ld}"
    OBJCOPY="${OBJCOPY:-x86_64-elf-objcopy}"
elif command -v clang++ >/dev/null 2>&1; then
    GPP="${GPP:-clang++ --target=x86_64-unknown-none-elf}"
    GCC="${GCC:-clang --target=x86_64-unknown-none-elf}"
    LD="${LD:-ld.lld}"
    OBJCOPY="${OBJCOPY:-llvm-objcopy}"
else
    GPP="${GPP:-g++}"
    GCC="${GCC:-gcc}"
    LD="${LD:-ld}"
    OBJCOPY="${OBJCOPY:-objcopy}"
fi

mkdir -p "$OUT/objs"

CXXFLAGS=(
    -std=c++20
    -ffreestanding
    -fno-exceptions
    -fno-rtti
    -fno-threadsafe-statics
    -fno-pic
    -fno-pie
    -mcmodel=kernel
    -mno-red-zone
    -mgeneral-regs-only
    -fno-omit-frame-pointer
    -Wframe-larger-than=2048
    -fstack-protector-strong
    -mstack-protector-guard=global
    -mindirect-branch=thunk-extern
    -mindirect-branch-register
    -fcf-protection=none
    -Wall
    -Wextra
    -O2
    -g
    -DMAX_CPUS=64
    -I"$SRC"
    -I"$SRC/core"
    -I"$SRC/drivers"
    -I"$SRC/include"
    -I"$SRC/.."
)

ASFLAGS=(
    -I"$SRC"
    -I"$SRC/core"
    -I"$SRC/include"
    -I"$SRC/.."
)

SOURCES=(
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
    drivers/nvme.cpp
    drivers/xhci.cpp
    core/timepage.cpp
    core/kclock.cpp
    core/mitigation_table.cpp
    core/iommu.cpp
    core/tpm.cpp
    drivers/ps2.cpp
)

OBJS=()

for src in "${SOURCES[@]}"; do
    base=$(basename "$src")
    obj="$OUT/objs/${base%.cpp}.o"
    obj="${obj%.S}.o"

    ext="${src##*.}"
    if [[ "$ext" == "S" ]]; then
        echo "  AS  $src"
        $GCC "${ASFLAGS[@]}" -c "$SRC/$src" -o "$obj"
    else
        echo "  CXX $src"
        $GPP "${CXXFLAGS[@]}" -c "$SRC/$src" -o "$obj"
    fi
    OBJS+=("$obj")
done

echo "  LD  $ELF"
$LD \
    -nostdlib \
    -static \
    -z max-page-size=0x1000 \
    -z noexecstack \
    -T "$SRC/kernel.ld" \
    "${OBJS[@]}" \
    -o "$OUT/$ELF"

echo "[kernel] built: $OUT/$ELF"
$OBJCOPY --only-keep-debug "$OUT/$ELF" "$OUT/kernel.dbg" 2>/dev/null || true
