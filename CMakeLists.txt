cmake_minimum_required(VERSION 3.22)
project(AeroBSD NONE)

# ── Toolchain sanity ────────────────────────────────────────────────────────
find_program(GCC     x86_64-elf-gcc     REQUIRED)
find_program(GPP     x86_64-elf-g++     REQUIRED)
find_program(LD      x86_64-elf-ld      REQUIRED)
find_program(AR      x86_64-elf-ar      REQUIRED)
find_program(OBJCOPY x86_64-elf-objcopy REQUIRED)

# We also need a native clang for the boot stub (UEFI PE32+)
find_program(CLANG   clang              REQUIRED)
find_program(LLD     lld                REQUIRED)

option(AERO_DEV_BOOT   "Build insecure dev stub (skips signature checks)" ON)
option(AERO_TESTS      "Build host-side fuzz and unit targets"             OFF)

# Embed the project's Ed25519 public key (32 bytes, hex-encoded)
# Replace this with a real generated key before shipping.
set(AERO_BOOT_PUBKEY
    "0000000000000000000000000000000000000000000000000000000000000000"
    CACHE STRING "Ed25519 public key (64 hex chars)")

# ── Kernel build flags ───────────────────────────────────────────────────────
set(KERNEL_CXXFLAGS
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
    -Werror=implicit-fallthrough
)
set(KERNEL_CFLAGS ${KERNEL_CXXFLAGS} -std=c11)
set(KERNEL_LDFLAGS
    -nostdlib
    -static
    -z max-page-size=0x1000
    -z noexecstack
)

add_subdirectory(boot)
add_subdirectory(kernel)
add_subdirectory(libc)
add_subdirectory(init)
add_subdirectory(storaged)
add_subdirectory(driverd)
add_subdirectory(consoled)
add_subdirectory(spawnd)
add_subdirectory(sh)
add_subdirectory(netd)
add_subdirectory(fatd)
add_subdirectory(inputd)
add_subdirectory(displayd)
add_subdirectory(gui)
add_subdirectory(ldso)

if(AERO_TESTS)
    add_subdirectory(tests)
endif()
