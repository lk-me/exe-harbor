add_executable(exeharbor_gui_tests tst_gui.cpp $<TARGET_OBJECTS:exeharbor_resources>)
target_compile_features(exeharbor_gui_tests PRIVATE cxx_std_17)
target_link_libraries(exeharbor_gui_tests PRIVATE exeharbor_gui_lib Qt5::Test)
target_compile_definitions(exeharbor_gui_tests PRIVATE
    EXEHARBOR_BUILD_DIR="${PROJECT_BINARY_DIR}")
add_dependencies(exeharbor_gui_tests exe-manager exeharbor)
set_target_properties(exeharbor_gui_tests PROPERTIES AUTOMOC ON)

add_test(NAME exeharbor_gui_tests COMMAND exeharbor_gui_tests)
set_tests_properties(exeharbor_gui_tests PROPERTIES
    ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
