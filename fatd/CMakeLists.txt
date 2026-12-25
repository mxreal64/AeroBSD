cmake_minimum_required(VERSION 3.22)

# Build fatd (Tier S FAT32 ESP Service) as a freestanding ELF64 binary.

add_custom_target(fatd ALL
    COMMAND ${CMAKE_COMMAND} -E env
        GPP=${GPP}
        ${CMAKE_SOURCE_DIR}/tools/build_userland.sh
            "${CMAKE_SOURCE_DIR}/fatd/main.cpp"
            "${CMAKE_BINARY_DIR}/userland/fatd"
    BYPRODUCTS "${CMAKE_BINARY_DIR}/userland/fatd"
    COMMENT "Building fatd"
    VERBATIM
)
