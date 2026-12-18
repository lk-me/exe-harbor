add_library(exeharbor_runtime_manager OBJECT
    deb_manifest.cpp
    deb_manifest.h
    loongarch_runtime.cpp
    loongarch_runtime.h
    wineruntime.cpp
    wineruntime.h
    prefix_manager.cpp
    prefix_manager.h
    prefix_process.cpp
    prefix_process.h
    prefix_fonts.cpp
)
target_link_libraries(exeharbor_runtime_manager PUBLIC exeharbor_module_headers)
