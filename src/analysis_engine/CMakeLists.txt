add_library(exeharbor_analysis_engine OBJECT
    analysis.cpp
    analysis.h
    analysis_internal.h
    pe_inspector.cpp
    installer_profiles.cpp
    rea_ghidra.cpp
)
target_link_libraries(exeharbor_analysis_engine PUBLIC exeharbor_module_headers PRIVATE ZLIB::ZLIB)
