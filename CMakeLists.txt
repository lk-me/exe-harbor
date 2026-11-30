cmake_minimum_required(VERSION 3.16)
project(ExeHarbor VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)
find_package(Qt6 REQUIRED COMPONENTS Core Network Sql Widgets)
find_package(ZLIB REQUIRED)

add_subdirectory(src/backend)
add_subdirectory(src/gui)

include(CTest)
if(BUILD_TESTING)
    find_package(Qt6 REQUIRED COMPONENTS Test)
    add_subdirectory(tests/backend)
    add_test(NAME exeharbor_version COMMAND exeharbor --version)
    add_test(NAME exe_manager_version COMMAND exe-manager --version)
    set_tests_properties(exeharbor_version PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
        PASS_REGULAR_EXPRESSION "ExeHarbor ${PROJECT_VERSION}")
endif()
