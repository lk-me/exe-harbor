cmake_minimum_required(VERSION 3.16)
project(ExeHarbor VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)
set(EXEHARBOR_PRIVATE_QT_PLUGINS "" CACHE PATH "Optional installed directory for private Qt plugins")
set(EXEHARBOR_BUNDLED_ANALYSIS "" CACHE PATH "Installed directory for the bundled analysis tools")
set(EXEHARBOR_BUBBLEWRAP "" CACHE FILEPATH "Optional installed path to a private Bubblewrap executable")
set(EXEHARBOR_BUNDLED_WINETRICKS "" CACHE FILEPATH "Optional installed path to the bundled winetricks script")
set(EXEHARBOR_BUNDLED_FONTS "" CACHE PATH "Optional installed directory for bundled Wine container fonts")
option(EXEHARBOR_BUILD_GUI "Build the Qt 5 desktop frontend" ON)
find_package(Qt6 REQUIRED COMPONENTS Core Network Sql)
find_package(ZLIB REQUIRED)

add_subdirectory(src/backend)
if(EXEHARBOR_BUILD_GUI)
    find_package(Qt5 5.11 REQUIRED COMPONENTS Widgets)
    add_subdirectory(src/gui)
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Qt6 REQUIRED COMPONENTS Test)
    add_subdirectory(tests/backend)
    add_test(NAME exe_manager_version COMMAND exe-manager --version)
    if(EXEHARBOR_BUILD_GUI)
        add_test(NAME exeharbor_version COMMAND exeharbor --version)
        set_tests_properties(exeharbor_version PROPERTIES
            ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
            PASS_REGULAR_EXPRESSION "ExeHarbor ${PROJECT_VERSION}")
    endif()
endif()
