file(RELATIVE_PATH backend_from_bin "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_LIBEXECDIR}/exeharbor/scripts/exe-manager")

qt5_add_resources(exeharbor_icons exeharbor.qrc)
add_library(exeharbor_resources OBJECT ${exeharbor_icons})
target_link_libraries(exeharbor_resources PRIVATE Qt5::Core)

add_library(exeharbor_gui_lib STATIC
    main.cpp
    mainwindow.h
    uninstalldialog.cpp
    uninstalldialog.h
    aitaskdialog.cpp
    aitaskdialog.h
    installprogress.cpp
    installprogress.h
    packagedialog.cpp
    packagedialog.h
    singleinstance.cpp
    singleinstance.h
    i18n.h
    theme.h
    windowutils.h)
target_compile_features(exeharbor_gui_lib PUBLIC cxx_std_17)
target_include_directories(exeharbor_gui_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(exeharbor_gui_lib PUBLIC Qt5::Widgets)
target_compile_definitions(exeharbor_gui_lib PRIVATE
    EXEHARBOR_VERSION="${PROJECT_VERSION}"
    EXEHARBOR_BACKEND_FROM_BIN="${backend_from_bin}")
set_target_properties(exeharbor_gui_lib PROPERTIES AUTOMOC ON)

add_executable(exeharbor entrypoint.cpp $<TARGET_OBJECTS:exeharbor_resources>)
target_compile_features(exeharbor PRIVATE cxx_std_17)
target_link_libraries(exeharbor PRIVATE exeharbor_gui_lib)
add_dependencies(exeharbor exe-manager)
set_target_properties(exeharbor PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

install(TARGETS exeharbor RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES "${PROJECT_SOURCE_DIR}/scripts/exe-manager.desktop" DESTINATION "${CMAKE_INSTALL_DATADIR}/applications")
install(FILES "${PROJECT_SOURCE_DIR}/assets/exeharbor.svg" DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps")
install(FILES "${PROJECT_SOURCE_DIR}/assets/exeharbor.png" DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/128x128/apps")
