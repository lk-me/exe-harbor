file(RELATIVE_PATH backend_from_bin "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_LIBEXECDIR}/exeharbor/scripts/exe-manager")

add_executable(exeharbor main.cpp aitaskdialog.cpp aitaskdialog.h)
target_compile_features(exeharbor PRIVATE cxx_std_17)
target_link_libraries(exeharbor PRIVATE Qt6::Widgets)
target_compile_definitions(exeharbor PRIVATE
    EXEHARBOR_VERSION="${PROJECT_VERSION}"
    EXEHARBOR_BACKEND_FROM_BIN="${backend_from_bin}")
add_dependencies(exeharbor exe-manager)
set_target_properties(exeharbor PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

install(TARGETS exeharbor RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
