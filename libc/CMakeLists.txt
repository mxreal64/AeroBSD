cmake_minimum_required(VERSION 3.22)

set(LIBC_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
set(LIBC_BUILD_DIR "${CMAKE_BINARY_DIR}/libc")
set(LIB_DIR "${CMAKE_BINARY_DIR}/lib")

file(MAKE_DIRECTORY "${LIBC_BUILD_DIR}")
file(MAKE_DIRECTORY "${LIB_DIR}")

add_custom_command(
    OUTPUT "${LIBC_BUILD_DIR}/crt0.o"
    COMMAND ${GCC} -c "${LIBC_DIR}/src/crt0.S" -o "${LIBC_BUILD_DIR}/crt0.o"
    DEPENDS "${LIBC_DIR}/src/crt0.S"
    COMMENT "Compiling crt0.S"
)

add_custom_command(
    OUTPUT "${LIBC_BUILD_DIR}/runtime.o"
    COMMAND ${GPP} -std=c++20 -ffreestanding -fno-exceptions -fno-rtti -fno-pic -nostdlib -O2 -Wall -Wextra
        -I"${LIBC_DIR}/include"
        -I"${CMAKE_SOURCE_DIR}/abi"
        -c "${LIBC_DIR}/src/runtime.cpp" -o "${LIBC_BUILD_DIR}/runtime.o"
    DEPENDS "${LIBC_DIR}/src/runtime.cpp"
    COMMENT "Compiling runtime.cpp"
)

add_custom_command(
    OUTPUT "${LIB_DIR}/libc.a"
    COMMAND ${AR} rcsD "${LIB_DIR}/libc.a" "${LIBC_BUILD_DIR}/crt0.o" "${LIBC_BUILD_DIR}/runtime.o"
    DEPENDS "${LIBC_BUILD_DIR}/crt0.o" "${LIBC_BUILD_DIR}/runtime.o"
    COMMENT "Archiving libc.a"
)

add_custom_target(c ALL
    DEPENDS "${LIB_DIR}/libc.a"
)
