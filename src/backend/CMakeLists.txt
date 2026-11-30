qt_add_resources(backend_resources backend.qrc)

add_library(exeharbor_backend STATIC
    common.cpp
    common.h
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
    ${backend_resources}
)
target_compile_features(exeharbor_backend PUBLIC cxx_std_17)
target_include_directories(exeharbor_backend PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(exeharbor_backend PUBLIC EXEHARBOR_VERSION="${PROJECT_VERSION}")
target_link_libraries(exeharbor_backend PUBLIC Qt6::Core Qt6::Network Qt6::Sql PRIVATE ZLIB::ZLIB)

add_executable(exe-manager main.cpp)
target_link_libraries(exe-manager PRIVATE exeharbor_backend)
set_target_properties(exe-manager PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

install(TARGETS exe-manager RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
# Preserve the existing CLI path used by generated shortcuts and service units.
install(TARGETS exe-manager RUNTIME DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/scripts")
