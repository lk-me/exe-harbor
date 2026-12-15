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
