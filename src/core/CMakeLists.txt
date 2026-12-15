qt5_add_resources(backend_resources resources/backend.qrc)
add_library(exeharbor_backend_resources OBJECT ${backend_resources})
target_link_libraries(exeharbor_backend_resources PRIVATE Qt5::Core)

set(bundled_winetricks_src "${PROJECT_SOURCE_DIR}/third_party/winetricks/winetricks")
set(bundled_winetricks_bin "${PROJECT_BINARY_DIR}/tools/winetricks")
add_custom_command(OUTPUT "${bundled_winetricks_bin}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${PROJECT_BINARY_DIR}/tools"
    COMMAND ${CMAKE_COMMAND} -E copy "${bundled_winetricks_src}" "${bundled_winetricks_bin}"
    DEPENDS "${bundled_winetricks_src}"
    VERBATIM)
add_custom_target(exeharbor_bundled_winetricks ALL DEPENDS "${bundled_winetricks_bin}")
install(PROGRAMS "${bundled_winetricks_src}" DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/tools")

set(loongarch_assets_root "${PROJECT_SOURCE_DIR}/third_party/loongarch")
set(loongarch_asset_relpaths
    "crt/crt0.S"
    "crt/empty.S"
    "wowbox64.cmake-args"
    "build-wowbox64.sh"
    "build-loongarch-wine.sh"
    "start-wine.sh"
    "README.md"
)
set(loongarch_assets_outputs)
foreach(asset_rel IN LISTS loongarch_asset_relpaths)
    set(asset_src "${loongarch_assets_root}/${asset_rel}")
    set(asset_dst "${PROJECT_BINARY_DIR}/tools/loongarch/${asset_rel}")
    get_filename_component(asset_dst_dir "${asset_dst}" DIRECTORY)
    add_custom_command(OUTPUT "${asset_dst}"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${asset_dst_dir}"
        COMMAND ${CMAKE_COMMAND} -E copy "${asset_src}" "${asset_dst}"
        DEPENDS "${asset_src}"
        VERBATIM)
    list(APPEND loongarch_assets_outputs "${asset_dst}")
endforeach()
add_custom_target(exeharbor_loongarch_assets ALL DEPENDS ${loongarch_assets_outputs})
install(FILES
    "${loongarch_assets_root}/crt/crt0.S"
    "${loongarch_assets_root}/crt/empty.S"
    DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/loongarch/crt")
install(FILES
    "${loongarch_assets_root}/wowbox64.cmake-args"
    "${loongarch_assets_root}/README.md"
    DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/loongarch")
install(PROGRAMS
    "${loongarch_assets_root}/build-wowbox64.sh"
    "${loongarch_assets_root}/build-loongarch-wine.sh"
    "${loongarch_assets_root}/start-wine.sh"
    DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/exeharbor/loongarch")

file(GLOB bundled_font_files CONFIGURE_DEPENDS
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.ttf"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.TTF"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.ttc"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.TTC"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.otf"
    "${PROJECT_SOURCE_DIR}/third_party/fonts/*.OTF")
if(bundled_font_files)
    set(bundled_fonts_outputs)
    foreach(font_src IN LISTS bundled_font_files)
        get_filename_component(font_name "${font_src}" NAME)
        set(font_dst "${PROJECT_BINARY_DIR}/fonts/${font_name}")
        add_custom_command(OUTPUT "${font_dst}"
            COMMAND ${CMAKE_COMMAND} -E make_directory "${PROJECT_BINARY_DIR}/fonts"
            COMMAND ${CMAKE_COMMAND} -E copy "${font_src}" "${font_dst}"
            DEPENDS "${font_src}"
            VERBATIM)
        list(APPEND bundled_fonts_outputs "${font_dst}")
    endforeach()
    add_custom_target(exeharbor_bundled_fonts ALL DEPENDS ${bundled_fonts_outputs})
    install(FILES ${bundled_font_files} DESTINATION "${CMAKE_INSTALL_DATADIR}/exeharbor/fonts")
endif()

add_library(exeharbor_core OBJECT
    common.cpp
    common.h
    i18n.h
    qt5compat.h
    migrations.cpp
    migrations.h
    failuretaxonomy.cpp
    failuretaxonomy.h
    network.cpp
    network.h
)
target_link_libraries(exeharbor_core PUBLIC exeharbor_module_headers)
