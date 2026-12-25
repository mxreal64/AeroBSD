cmake_minimum_required(VERSION 3.22)

add_custom_target(displayd ALL
    COMMAND ${CMAKE_COMMAND} -E env
        GPP=${GPP}
        ${CMAKE_SOURCE_DIR}/tools/build_userland.sh
            "${CMAKE_SOURCE_DIR}/displayd/main.cpp"
            "${CMAKE_BINARY_DIR}/userland/displayd"
    BYPRODUCTS "${CMAKE_BINARY_DIR}/userland/displayd"
    COMMENT "Building displayd compositor"
    VERBATIM
)
