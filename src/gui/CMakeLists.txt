file(RELATIVE_PATH backend_from_bin "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_LIBEXECDIR}/exeharbor/scripts/exe-manager")

qt5_add_resources(exeharbor_icons exeharbor.qrc)
add_executable(exeharbor main.cpp aitaskdialog.cpp aitaskdialog.h installprogress.cpp installprogress.h packagedialog.cpp packagedialog.h singleinstance.cpp singleinstance.h theme.h windowutils.h ${exeharbor_icons})
target_compile_features(exeharbor PRIVATE cxx_std_17)
target_link_libraries(exeharbor PRIVATE Qt5::Widgets)
target_compile_definitions(exeharbor PRIVATE
    EXEHARBOR_VERSION="${PROJECT_VERSION}"
    EXEHARBOR_BACKEND_FROM_BIN="${backend_from_bin}")
add_dependencies(exeharbor exe-manager)
set_target_properties(exeharbor PROPERTIES
    AUTOMOC ON
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

install(TARGETS exeharbor RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES "${PROJECT_SOURCE_DIR}/scripts/exe-manager.desktop" DESTINATION "${CMAKE_INSTALL_DATADIR}/applications")
install(FILES "${PROJECT_SOURCE_DIR}/assets/exeharbor.svg" DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps")
install(FILES "${PROJECT_SOURCE_DIR}/assets/exeharbor.png" DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/128x128/apps")
