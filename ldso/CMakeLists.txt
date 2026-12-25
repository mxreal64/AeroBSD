cmake_minimum_required(VERSION 3.22)

add_custom_command(
    OUTPUT "${CMAKE_BINARY_DIR}/userland/ld.so"
    COMMAND g++ -std=c++20 -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector
        -fPIC -fvisibility=hidden -nostdlib -shared
        -Wl,-e,_dl_start -Wl,-soname,ld.so -Wl,-Bsymbolic -Wl,--hash-style=sysv
        -Wl,-z,max-page-size=0x1000 -Wl,-z,noexecstack -O2 -Wall
        "${CMAKE_SOURCE_DIR}/ldso/ld.cpp"
        -o "${CMAKE_BINARY_DIR}/userland/ld.so"
    DEPENDS "${CMAKE_SOURCE_DIR}/ldso/ld.cpp"
    COMMENT "Building /lib/ld.so dynamic linker"
    VERBATIM
)

add_custom_command(
    OUTPUT "${CMAKE_BINARY_DIR}/userland/dyn_test"
    COMMAND g++ -std=c++20 -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector
        -fPIE -pie -nostdlib
        -Wl,-e,_start -Wl,--dynamic-linker=/lib/ld.so -Wl,--hash-style=sysv
        -Wl,-z,max-page-size=0x1000 -Wl,-z,noexecstack -O2 -Wall
        "${CMAKE_SOURCE_DIR}/ldso/dyn_test.cpp"
        "${CMAKE_BINARY_DIR}/userland/ld.so"
        -o "${CMAKE_BINARY_DIR}/userland/dyn_test"
    DEPENDS "${CMAKE_SOURCE_DIR}/ldso/dyn_test.cpp" "${CMAKE_BINARY_DIR}/userland/ld.so"
    COMMENT "Building dyn_test (PT_INTERP dynamic ELF)"
    VERBATIM
)

add_custom_target(ldso ALL
    DEPENDS "${CMAKE_BINARY_DIR}/userland/ld.so" "${CMAKE_BINARY_DIR}/userland/dyn_test"
)
