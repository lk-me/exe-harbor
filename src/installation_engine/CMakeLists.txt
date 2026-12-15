add_library(exeharbor_installation_engine OBJECT
    lifecycle.h
    install_internal.h
    install_context.h
    installpipeline.cpp
    installpipeline.h
    installer_runner.cpp
    installer_runner.h
    trial_runner.cpp
    prepare_planner.cpp
    formal_stages_prep.cpp
    formal_stages_exec.cpp
    app_lifecycle.cpp
    desktop.cpp
    packager.cpp
    packager.h
)
target_link_libraries(exeharbor_installation_engine PUBLIC exeharbor_module_headers)
