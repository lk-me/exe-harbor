file(RELATIVE_PATH backend_from_bin "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_LIBEXECDIR}/exeharbor/scripts/exe-manager")

qt5_add_resources(exeharbor_icons exeharbor.qrc)
add_library(exeharbor_resources OBJECT ${exeharbor_icons})
target_link_libraries(exeharbor_resources PRIVATE Qt5::Core)

add_library(exeharbor_desktop_ui STATIC
    app_runner.cpp
    backend_client.cpp
    backend_client.h
    mainwindow.cpp
    mainwindow_actions.cpp
    mainwindow.h
    singleinstance.cpp
    singleinstance.h
    i18n.h
    theme.h
    windowutils.h
    dialogs/settings_dialogs.cpp
    dialogs/settings_dialogs.h
    dialogs/wine_dialogs.cpp
    dialogs/wine_dialogs.h
    dialogs/install_dialog.cpp
    dialogs/install_dialog.h
    dialogs/ops_dialogs.cpp
    dialogs/ops_dialogs.h
    dialogs/uninstalldialog.cpp
    dialogs/uninstalldialog.h
    dialogs/aitaskdialog.cpp
    dialogs/aitaskdialog.h
    dialogs/installprogress.cpp
    dialogs/installprogress.h
    dialogs/packagedialog.cpp
    dialogs/packagedialog.h
)
add_library(exeharbor_gui_lib ALIAS exeharbor_desktop_ui)
target_compile_features(exeharbor_desktop_ui PUBLIC cxx_std_17)
target_include_directories(exeharbor_desktop_ui PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/dialogs"
)
target_link_libraries(exeharbor_desktop_ui PUBLIC Qt5::Widgets)
target_compile_definitions(exeharbor_desktop_ui PRIVATE
    EXEHARBOR_VERSION="${PROJECT_VERSION}"
    EXEHARBOR_BACKEND_FROM_BIN="${backend_from_bin}")
set_target_properties(exeharbor_desktop_ui PROPERTIES AUTOMOC ON)

add_executable(exeharbor entrypoint.cpp $<TARGET_OBJECTS:exeharbor_resources>)
target_compile_features(exeharbor PRIVATE cxx_std_17)
target_link_libraries(exeharbor PRIVATE exeharbor_desktop_ui)
add_dependencies(exeharbor exe-manager)
set_target_properties(exeharbor PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

install(TARGETS exeharbor RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES "${PROJECT_SOURCE_DIR}/scripts/exe-manager.desktop" DESTINATION "${CMAKE_INSTALL_DATADIR}/applications")
install(FILES "${PROJECT_SOURCE_DIR}/assets/exeharbor.svg" DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps")
install(FILES "${PROJECT_SOURCE_DIR}/assets/exeharbor.png" DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/128x128/apps")
