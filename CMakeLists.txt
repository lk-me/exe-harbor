cmake_minimum_required(VERSION 3.16)
project(ExeHarbor VERSION 0.1.0 LANGUAGES CXX)

include(GNUInstallDirs)
find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Widgets)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Widgets)

set(backend_dir "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor")
file(RELATIVE_PATH backend_from_bin "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_LIBEXECDIR}/exeharbor/scripts/exe-manager")

add_executable(exeharbor src/gui/main.cpp)
target_compile_features(exeharbor PRIVATE cxx_std_17)
target_link_libraries(exeharbor PRIVATE Qt${QT_VERSION_MAJOR}::Widgets)
target_compile_definitions(exeharbor PRIVATE
    EXEHARBOR_VERSION="${PROJECT_VERSION}"
    EXEHARBOR_SOURCE_BACKEND="${CMAKE_CURRENT_SOURCE_DIR}/scripts/exe-manager"
    EXEHARBOR_BACKEND_FROM_BIN="${backend_from_bin}")

install(TARGETS exeharbor RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(PROGRAMS scripts/exe-manager DESTINATION "${backend_dir}/scripts")
install(DIRECTORY src/exe_manager DESTINATION "${backend_dir}/src"
    PATTERN "__pycache__" EXCLUDE)

include(CTest)
if(BUILD_TESTING)
    add_test(NAME exeharbor_version COMMAND exeharbor --version)
    set_tests_properties(exeharbor_version PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
        PASS_REGULAR_EXPRESSION "ExeHarbor ${PROJECT_VERSION}")
endif()
