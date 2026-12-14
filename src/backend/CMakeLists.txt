qt5_add_resources(backend_resources backend.qrc)
find_package(LibXml2 REQUIRED)

set(EXEHARBOR_PREBUILT_PROBES "" CACHE PATH "Optional directory with prebuilt window-probe-*.exe binaries")
find_program(MINGW_CXX_X86 i686-w64-mingw32-g++)
find_program(MINGW_CXX_X64 x86_64-w64-mingw32-g++)
if(MINGW_CXX_X86 AND MINGW_CXX_X64)
    find_path(VULKAN_HEADERS vulkan/vulkan_core.h REQUIRED)
    # Keep native libc headers out of the MinGW search path.
    set(probe_headers "${PROJECT_BINARY_DIR}/probe-headers")
    file(MAKE_DIRECTORY "${probe_headers}")
    foreach(header_dir IN ITEMS vulkan vk_video)
        if(IS_DIRECTORY "${VULKAN_HEADERS}/${header_dir}")
            file(CREATE_LINK "${VULKAN_HEADERS}/${header_dir}" "${probe_headers}/${header_dir}" SYMBOLIC)
        endif()
    endforeach()
    foreach(arch IN ITEMS X86 X64)
        string(TOLOWER "${arch}" name)
        set(probe "${PROJECT_BINARY_DIR}/probes/window-probe-${name}.exe")
        add_custom_command(OUTPUT "${probe}"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${PROJECT_BINARY_DIR}/probes"
            COMMAND "${MINGW_CXX_${arch}}" -std=c++17 -Os -static -municode "-I${probe_headers}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/windowprobe.cpp" -o "${probe}" -lole32 -loleaut32 -luuid -luser32 -lgdi32 -ladvapi32 -lshell32 -lmsi -lversion -lvfw32 -lshlwapi
            DEPENDS vulkanprobe.h "${VULKAN_HEADERS}/vulkan/vulkan_core.h" windowprobe.cpp vfwprobe.h shellprobe.h
            VERBATIM)
        list(APPEND window_probes "${probe}")
    endforeach()
elseif(EXEHARBOR_PREBUILT_PROBES AND EXISTS "${EXEHARBOR_PREBUILT_PROBES}/window-probe-x86.exe" AND EXISTS "${EXEHARBOR_PREBUILT_PROBES}/window-probe-x64.exe")
    foreach(name IN ITEMS x86 x64)
        set(probe "${PROJECT_BINARY_DIR}/probes/window-probe-${name}.exe")
        add_custom_command(OUTPUT "${probe}"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${PROJECT_BINARY_DIR}/probes"
            COMMAND ${CMAKE_COMMAND} -E copy "${EXEHARBOR_PREBUILT_PROBES}/window-probe-${name}.exe" "${probe}"
            DEPENDS "${EXEHARBOR_PREBUILT_PROBES}/window-probe-${name}.exe"
            VERBATIM)
        list(APPEND window_probes "${probe}")
    endforeach()
else()
    message(FATAL_ERROR "The window probe requires the i686 and x86_64 MinGW C++ compilers.")
endif()
add_custom_target(exeharbor_window_probes ALL DEPENDS ${window_probes})
install(FILES ${window_probes} DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/probes")

set(bundled_winetricks_src "${PROJECT_SOURCE_DIR}/third_party/winetricks/winetricks")
set(bundled_winetricks_bin "${PROJECT_BINARY_DIR}/tools/winetricks")
add_custom_command(OUTPUT "${bundled_winetricks_bin}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${PROJECT_BINARY_DIR}/tools"
    COMMAND ${CMAKE_COMMAND} -E copy "${bundled_winetricks_src}" "${bundled_winetricks_bin}"
    DEPENDS "${bundled_winetricks_src}"
    VERBATIM)
add_custom_target(exeharbor_bundled_winetricks ALL DEPENDS "${bundled_winetricks_bin}")
install(PROGRAMS "${bundled_winetricks_src}" DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/tools")

file(GLOB bundled_font_files CONFIGURE_DEPENDS
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.ttf"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.TTF"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.ttc"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.TTC"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.otf"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.OTF")
if(bundled_font_files)
    set(bundled_fonts_outputs)
    foreach(font_src IN LISTS bundled_font_files)
        get_filename_component(font_name "${font_src}" NAME)
        set(font_dst "${PROJECT_BINARY_DIR}/fonts/${font_name}")
        add_custom_command(OUTPUT "${font_dst}"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${PROJECT_BINARY_DIR}/fonts"
            COMMAND ${CMAKE_COMMAND} -E copy "${font_src}" "${font_dst}"
            DEPENDS "${font_src}"
            VERBATIM)
        list(APPEND bundled_fonts_outputs "${font_dst}")
    endforeach()
    add_custom_target(exeharbor_bundled_fonts ALL DEPENDS ${bundled_fonts_outputs})
    install(FILES ${bundled_font_files} DESTINATION "${CMAKE_INSTALL_DATADIR}/exeharbor/fonts")
endif()

add_library(exeharbor_backend STATIC
    common.cpp
    common.h
    i18n.h
    migrations.cpp
    migrations.h
    failuretaxonomy.cpp
    failuretaxonomy.h
    trialrules.cpp
    trialrules.h
    attempts.cpp
    attempts.h
    installpipeline.cpp
    installpipeline.h
    replay.cpp
    replay.h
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
    wineselfheal.cpp
    wineselfheal.h
    pluginhost.cpp
    pluginhost.h
    readiness.cpp
    readiness.h
    recipe.cpp
    recipe.h
    browserreadiness.cpp
    browserreadiness.h
    packager.cpp
    packager.h
    qt5compat.h
    ${backend_resources}
)
add_dependencies(exeharbor_backend exeharbor_window_probes exeharbor_bundled_winetricks)
if(TARGET exeharbor_bundled_fonts)
    add_dependencies(exeharbor_backend exeharbor_bundled_fonts)
endif()
target_compile_features(exeharbor_backend PUBLIC cxx_std_17)
target_include_directories(exeharbor_backend PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(exeharbor_backend PUBLIC EXEHARBOR_VERSION="${PROJECT_VERSION}")
if(EXEHARBOR_PRIVATE_QT_PLUGINS)
    target_compile_definitions(exeharbor_backend PUBLIC EXEHARBOR_PRIVATE_QT_PLUGINS="${EXEHARBOR_PRIVATE_QT_PLUGINS}")
endif()
if(EXEHARBOR_BUNDLED_ANALYSIS)
    target_compile_definitions(exeharbor_backend PRIVATE EXEHARBOR_BUNDLED_ANALYSIS="${EXEHARBOR_BUNDLED_ANALYSIS}")
endif()
if(EXEHARBOR_BUBBLEWRAP)
    target_compile_definitions(exeharbor_backend PRIVATE EXEHARBOR_BUBBLEWRAP="${EXEHARBOR_BUBBLEWRAP}")
endif()
if(EXEHARBOR_BUNDLED_WINETRICKS)
    target_compile_definitions(exeharbor_backend PRIVATE EXEHARBOR_BUNDLED_WINETRICKS="${EXEHARBOR_BUNDLED_WINETRICKS}")
endif()
if(EXEHARBOR_BUNDLED_FONTS)
    target_compile_definitions(exeharbor_backend PRIVATE EXEHARBOR_BUNDLED_FONTS="${EXEHARBOR_BUNDLED_FONTS}")
endif()
target_link_libraries(exeharbor_backend PUBLIC Qt5::Core Qt5::Network Qt5::Sql PRIVATE ZLIB::ZLIB LibXml2::LibXml2)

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
