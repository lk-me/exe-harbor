add_library(exeharbor_repair_engine OBJECT
    runtime_repairs.cpp
    dependency_installer.cpp
    dependency_installer.h
    wineselfheal.h
    wineselfheal_internal.h
    wine_source_manager.cpp
    wine_patch_builder.cpp
    wine_selfheal_tools.cpp
    wine_selfheal_agent.cpp
)
target_link_libraries(exeharbor_repair_engine PUBLIC exeharbor_module_headers)
