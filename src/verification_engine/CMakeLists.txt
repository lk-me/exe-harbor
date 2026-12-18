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
                    "${CMAKE_CURRENT_SOURCE_DIR}/probes/windowprobe.cpp" -o "${probe}"
                    -lole32 -loleaut32 -luuid -luser32 -lgdi32 -ladvapi32 -lshell32 -lmsi -lversion -lvfw32 -lshlwapi
            DEPENDS
                "${VULKAN_HEADERS}/vulkan/vulkan_core.h"
                probes/windowprobe.cpp
                probes/probe_window.h
                probes/probe_wizard.h
                probes/probe_msi.h
                probes/probe_dialogs.h
                probes/vulkanprobe.h
                probes/vfwprobe.h
                probes/shellprobe.h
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

add_library(exeharbor_verification_engine OBJECT
    readiness.h
    readiness_internal.h
    window_readiness.cpp
    component_readiness.cpp
    log_diagnosis.cpp
    registry_records.cpp
    registry_records.h
    suite_discovery.cpp
    suite_discovery.h
    trial_observer.cpp
    trial_observer.h
    browserreadiness.cpp
    browserreadiness.h
    pluginhost.cpp
    pluginhost.h
)
target_link_libraries(exeharbor_verification_engine PUBLIC exeharbor_module_headers)
