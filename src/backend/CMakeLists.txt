qt_add_resources(backend_resources backend.qrc)
find_package(LibXml2 REQUIRED)

find_program(MINGW_CXX_X86 i686-w64-mingw32-g++)
find_program(MINGW_CXX_X64 x86_64-w64-mingw32-g++)
if(NOT MINGW_CXX_X86 OR NOT MINGW_CXX_X64)
    message(FATAL_ERROR "The window probe requires the i686 and x86_64 MinGW C++ compilers.")
endif()
foreach(arch IN ITEMS X86 X64)
    string(TOLOWER "${arch}" name)
    set(probe "${PROJECT_BINARY_DIR}/probes/window-probe-${name}.exe")
    add_custom_command(OUTPUT "${probe}"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${PROJECT_BINARY_DIR}/probes"
        COMMAND "${MINGW_CXX_${arch}}" -std=c++17 -Os -static -municode
                "${CMAKE_CURRENT_SOURCE_DIR}/windowprobe.cpp" -o "${probe}" -lole32 -loleaut32 -luuid -luser32 -lgdi32 -ladvapi32 -lshell32 -lmsi -lversion -lvfw32 -lshlwapi
        DEPENDS windowprobe.cpp vfwprobe.h shellprobe.h
        VERBATIM)
    list(APPEND window_probes "${probe}")
endforeach()
add_custom_target(exeharbor_window_probes ALL DEPENDS ${window_probes})
install(FILES ${window_probes} DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/probes")

add_library(exeharbor_backend STATIC
    common.cpp
    common.h
    appdb.cpp
    appdb.h
    appdbsync.cpp
    appdbsync.h
    analysis.cpp
    analysis.h
    network.cpp
    network.h
    desktop.cpp
    lifecycle.cpp
    lifecycle.h
    diagnostics.cpp
    remote.cpp
    remote.h
    taskstream.cpp
    taskstream.h
    aiprofile.cpp
    aiprofile.h
    wineruntime.cpp
    wineruntime.h
    pluginhost.cpp
    pluginhost.h
    readiness.cpp
    readiness.h
    ${backend_resources}
)
add_dependencies(exeharbor_backend exeharbor_window_probes)
target_compile_features(exeharbor_backend PUBLIC cxx_std_17)
target_include_directories(exeharbor_backend PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(exeharbor_backend PUBLIC EXEHARBOR_VERSION="${PROJECT_VERSION}")
target_link_libraries(exeharbor_backend PUBLIC Qt6::Core Qt6::Network Qt6::Sql PRIVATE ZLIB::ZLIB LibXml2::LibXml2)

add_executable(exe-manager main.cpp)
target_link_libraries(exe-manager PRIVATE exeharbor_backend)
set_target_properties(exe-manager PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

install(TARGETS exe-manager RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
# Preserve the existing CLI path used by generated shortcuts and service units.
install(TARGETS exe-manager RUNTIME DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/scripts")
install(FILES
    "${PROJECT_SOURCE_DIR}/scripts/exeharbor-appdb-sync.service"
    "${PROJECT_SOURCE_DIR}/scripts/exeharbor-appdb-sync.timer"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/systemd/user")
