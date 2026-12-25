cmake_minimum_required(VERSION 3.22)

# ── Boot stub: aeroboot.efi ───────────────────────────────────────────────
# Compiled with Clang targeting PE32+ (x86_64-unknown-windows),
# linked with LLD to produce a UEFI application.

find_program(CLANG  clang   REQUIRED)
find_program(LLD_LINK lld-link)
if(NOT LLD_LINK)
    find_program(LLD_LINK ld.lld REQUIRED)
endif()

# Optional: generate pubkey.inc from AERO_BOOT_PUBKEY option
option(AERO_DEV_BOOT "Disable signature verification (dev mode)" ON)
set(AERO_BOOT_PUBKEY "" CACHE STRING "Path to .pem or raw 32-byte public key file")

set(PUBKEY_INC "${CMAKE_CURRENT_BINARY_DIR}/pubkey.inc")
if(AERO_DEV_BOOT)
    # Dev mode: generate a dummy all-zero key; verification disabled by #ifdef
    file(WRITE "${PUBKEY_INC}"
        "/* DEV MODE: signature verification disabled */\n"
        "static const uint8_t BOOT_PUBKEY[32] = {0};\n")
    add_compile_definitions(AERO_DEV_BOOT=1)
else()
    if(NOT AERO_BOOT_PUBKEY OR NOT EXISTS "${AERO_BOOT_PUBKEY}")
        message(FATAL_ERROR "Set AERO_BOOT_PUBKEY to a 32-byte raw Ed25519 public key")
    endif()
    # Generate C array from binary key
    add_custom_command(
        OUTPUT "${PUBKEY_INC}"
        COMMAND ${CMAKE_COMMAND}
            -DINPUT="${AERO_BOOT_PUBKEY}"
            -DOUTPUT="${PUBKEY_INC}"
            -P "${CMAKE_SOURCE_DIR}/cmake/bin_to_c_array.cmake"
        DEPENDS "${AERO_BOOT_PUBKEY}"
        VERBATIM)
endif()

# UEFI compile flags (Clang for PE32+)
set(EFI_CFLAGS
    -target x86_64-unknown-windows
    -ffreestanding
    -fno-stack-protector
    -fno-exceptions
    -mno-red-zone
    -mno-mmx -mno-sse -mno-sse2
    -Wall -Wextra
    -O2
    -I"${CMAKE_CURRENT_SOURCE_DIR}"
    -I"${CMAKE_CURRENT_BINARY_DIR}"
    -DAERO_DEV_BOOT=$<BOOL:${AERO_DEV_BOOT}>
)

# Compile boot stub
add_custom_command(
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/main.o"
    COMMAND ${CLANG} ${EFI_CFLAGS}
        -c "${CMAKE_CURRENT_SOURCE_DIR}/main.c"
        -o "${CMAKE_CURRENT_BINARY_DIR}/main.o"
    DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/main.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/efi.h"
        "${CMAKE_CURRENT_SOURCE_DIR}/boot_info.h"
        "${PUBKEY_INC}"
    VERBATIM
)

# Compile monocypher
add_custom_command(
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/monocypher.o"
    COMMAND ${CLANG} ${EFI_CFLAGS}
        -c "${CMAKE_CURRENT_SOURCE_DIR}/monocypher/monocypher.c"
        -o "${CMAKE_CURRENT_BINARY_DIR}/monocypher.o"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/monocypher/monocypher.c"
            "${CMAKE_CURRENT_SOURCE_DIR}/monocypher/monocypher.h"
    VERBATIM
)

# Link to EFI application
add_custom_command(
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/aeroboot.efi"
    COMMAND ${LLD_LINK}
        /subsystem:efi_application
        /entry:efi_main
        /Brepro
        /out:${CMAKE_CURRENT_BINARY_DIR}/aeroboot.efi
        "${CMAKE_CURRENT_BINARY_DIR}/main.o"
        "${CMAKE_CURRENT_BINARY_DIR}/monocypher.o"
    DEPENDS
        "${CMAKE_CURRENT_BINARY_DIR}/main.o"
        "${CMAKE_CURRENT_BINARY_DIR}/monocypher.o"
    VERBATIM
)

add_custom_target(aeroboot ALL
    DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/aeroboot.efi"
    COMMENT "Linking aeroboot.efi"
)
