cmake_minimum_required(VERSION 3.22)

# Build netd (Tier S Network Service) as a freestanding ELF64 binary.

add_custom_target(netd ALL
    COMMAND ${CMAKE_COMMAND} -E env
        GPP=${GPP}
        ${CMAKE_SOURCE_DIR}/tools/build_userland.sh
            "${CMAKE_SOURCE_DIR}/netd/main.cpp"
            "${CMAKE_BINARY_DIR}/userland/netd"
    BYPRODUCTS "${CMAKE_BINARY_DIR}/userland/netd"
    COMMENT "Building netd"
    VERBATIM
)
