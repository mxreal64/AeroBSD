cmake_minimum_required(VERSION 3.22)

# Build sh (userland shell / pipeline demo) as a freestanding ELF64 binary.

add_custom_target(sh ALL
    COMMAND ${CMAKE_COMMAND} -E env
        GPP=${GPP}
        ${CMAKE_SOURCE_DIR}/tools/build_userland.sh
            "${CMAKE_SOURCE_DIR}/sh/main.cpp"
            "${CMAKE_BINARY_DIR}/userland/sh"
    BYPRODUCTS "${CMAKE_BINARY_DIR}/userland/sh"
    COMMENT "Building sh"
    VERBATIM
)
