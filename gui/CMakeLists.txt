cmake_minimum_required(VERSION 3.22)

macro(add_aero_gui_app NAME SRC)
    add_custom_target(${NAME} ALL
        COMMAND ${CMAKE_COMMAND} -E env
            GPP=${GPP}
            ${CMAKE_SOURCE_DIR}/tools/build_userland.sh
                "${CMAKE_CURRENT_SOURCE_DIR}/${SRC}"
                "${CMAKE_BINARY_DIR}/userland/${NAME}"
        BYPRODUCTS "${CMAKE_BINARY_DIR}/userland/${NAME}"
        COMMENT "Building GUI app ${NAME}"
        VERBATIM
    )
endmacro()

add_aero_gui_app(aero_term  aero_term.cpp)
add_aero_gui_app(aero_files aero_files.cpp)
add_aero_gui_app(aero_edit  aero_edit.cpp)
add_aero_gui_app(aero_mon   aero_mon.cpp)
add_aero_gui_app(aero_calc  aero_calc.cpp)
