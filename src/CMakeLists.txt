find_package(LibXml2 REQUIRED)

# Shared compile settings and module include paths for all backend engines.
add_library(exeharbor_module_headers INTERFACE)
target_compile_features(exeharbor_module_headers INTERFACE cxx_std_17)
target_include_directories(exeharbor_module_headers INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/core"
    "${CMAKE_CURRENT_SOURCE_DIR}/runtime_manager"
    "${CMAKE_CURRENT_SOURCE_DIR}/knowledge_engine"
    "${CMAKE_CURRENT_SOURCE_DIR}/analysis_engine"
    "${CMAKE_CURRENT_SOURCE_DIR}/verification_engine"
    "${CMAKE_CURRENT_SOURCE_DIR}/repair_engine"
    "${CMAKE_CURRENT_SOURCE_DIR}/installation_engine"
    "${CMAKE_CURRENT_SOURCE_DIR}/ai_agent"
)
target_compile_definitions(exeharbor_module_headers INTERFACE EXEHARBOR_VERSION="${PROJECT_VERSION}")
if(EXEHARBOR_PRIVATE_QT_PLUGINS)
    target_compile_definitions(exeharbor_module_headers INTERFACE EXEHARBOR_PRIVATE_QT_PLUGINS="${EXEHARBOR_PRIVATE_QT_PLUGINS}")
endif()
if(EXEHARBOR_BUNDLED_ANALYSIS)
    target_compile_definitions(exeharbor_module_headers INTERFACE EXEHARBOR_BUNDLED_ANALYSIS="${EXEHARBOR_BUNDLED_ANALYSIS}")
endif()
if(EXEHARBOR_BUBBLEWRAP)
    target_compile_definitions(exeharbor_module_headers INTERFACE EXEHARBOR_BUBBLEWRAP="${EXEHARBOR_BUBBLEWRAP}")
endif()
if(EXEHARBOR_BUNDLED_WINETRICKS)
    target_compile_definitions(exeharbor_module_headers INTERFACE EXEHARBOR_BUNDLED_WINETRICKS="${EXEHARBOR_BUNDLED_WINETRICKS}")
endif()
if(EXEHARBOR_BUNDLED_FONTS)
    target_compile_definitions(exeharbor_module_headers INTERFACE EXEHARBOR_BUNDLED_FONTS="${EXEHARBOR_BUNDLED_FONTS}")
endif()
target_link_libraries(exeharbor_module_headers INTERFACE Qt5::Core Qt5::Network Qt5::Sql)

# 8 core modules + shared foundation + thin CLI entrypoint
add_subdirectory(core)
add_subdirectory(runtime_manager)
add_subdirectory(knowledge_engine)
add_subdirectory(analysis_engine)
add_subdirectory(verification_engine)
add_subdirectory(repair_engine)
add_subdirectory(installation_engine)
add_subdirectory(ai_agent)

# Umbrella static library aggregating all 7 backend engines for CLI and tests.
add_library(exeharbor_backend STATIC
    $<TARGET_OBJECTS:exeharbor_core>
    $<TARGET_OBJECTS:exeharbor_runtime_manager>
    $<TARGET_OBJECTS:exeharbor_knowledge_engine>
    $<TARGET_OBJECTS:exeharbor_analysis_engine>
    $<TARGET_OBJECTS:exeharbor_verification_engine>
    $<TARGET_OBJECTS:exeharbor_repair_engine>
    $<TARGET_OBJECTS:exeharbor_installation_engine>
    $<TARGET_OBJECTS:exeharbor_ai_agent>
)
add_dependencies(exeharbor_backend exeharbor_window_probes exeharbor_bundled_winetricks exeharbor_loongarch_assets)
if(TARGET exeharbor_bundled_fonts)
    add_dependencies(exeharbor_backend exeharbor_bundled_fonts)
endif()
target_link_libraries(exeharbor_backend
    PUBLIC
        exeharbor_module_headers
    PRIVATE
        ZLIB::ZLIB
        LibXml2::LibXml2
)
target_sources(exeharbor_backend INTERFACE $<TARGET_OBJECTS:exeharbor_backend_resources>)

add_subdirectory(cli)

if(EXEHARBOR_BUILD_GUI)
    add_subdirectory(desktop_ui)
endif()
