cmake_minimum_required(VERSION 3.22)

# Stub CMakeLists for userland targets (init, storaged, driverd)
# These build as static freestanding ELF64 binaries.

function(add_userland_target name)
    add_custom_target(${name} ALL
        COMMAND ${CMAKE_COMMAND} -E env
            GPP=${GPP}
            ${CMAKE_SOURCE_DIR}/tools/build_userland.sh
                "${CMAKE_SOURCE_DIR}/${name}/main.cpp"
                "${CMAKE_BINARY_DIR}/userland/${name}"
        BYPRODUCTS "${CMAKE_BINARY_DIR}/userland/${name}"
        COMMENT "Building ${name}"
        VERBATIM
    )
endfunction()

# add_userland_target(init)
# add_userland_target(storaged)
add_custom_command(
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/monocypher.o"
    COMMAND gcc -std=c99 -ffreestanding -fno-stack-protector -fno-pic -Wa,--noexecstack -O2 -c
        "${CMAKE_SOURCE_DIR}/boot/monocypher/monocypher.c"
        -o "${CMAKE_CURRENT_BINARY_DIR}/monocypher.o"
    DEPENDS "${CMAKE_SOURCE_DIR}/boot/monocypher/monocypher.c"
    COMMENT "Building monocypher for driverd"
    VERBATIM
)

add_custom_target(driverd ALL
    DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/monocypher.o"
    COMMAND ${CMAKE_COMMAND} -E env
        GPP=${GPP}
        ${CMAKE_SOURCE_DIR}/tools/build_userland.sh
            "${CMAKE_SOURCE_DIR}/driverd/main.cpp"
            "${CMAKE_BINARY_DIR}/userland/driverd"
            "${CMAKE_CURRENT_BINARY_DIR}/monocypher.o"
    BYPRODUCTS "${CMAKE_BINARY_DIR}/userland/driverd"
    COMMENT "Building driverd"
    VERBATIM
)
