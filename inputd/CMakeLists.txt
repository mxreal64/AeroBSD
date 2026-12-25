cmake_minimum_required(VERSION 3.22)

add_custom_target(inputd ALL
    COMMAND ${CMAKE_COMMAND} -E env
        GPP=${GPP}
        ${CMAKE_SOURCE_DIR}/tools/build_userland.sh
            "${CMAKE_SOURCE_DIR}/inputd/main.cpp"
            "${CMAKE_BINARY_DIR}/userland/inputd"
    BYPRODUCTS "${CMAKE_BINARY_DIR}/userland/inputd"
    COMMENT "Building inputd"
    VERBATIM
)
