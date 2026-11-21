cmake_minimum_required(VERSION 3.22)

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

add_userland_target(consoled)
