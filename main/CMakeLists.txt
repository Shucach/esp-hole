idf_component_register(
    SRCS "app_main.c" "config.c" "wifi_mgr.c" "time_sync.c" "storage.c"
         "updater.c" "https.c" "fw_update.c" "monitor.c" "console.c" "web.c"
    INCLUDE_DIRS "."
    REQUIRES eh_core eh_app
    PRIV_REQUIRES nvs_flash esp_wifi esp_netif esp_event esp_http_client esp_http_server
                  esp_partition app_update bootloader_support mbedtls console esp_driver_gpio json lwip esp_timer
                  esp_app_format spi_flash esp_system espcoredump)

# Web UI: gzip the static files at build time and link them into the firmware.
idf_build_get_property(python PYTHON)
set(web_dir "${CMAKE_CURRENT_LIST_DIR}/../web")
set(gz_tool "${CMAKE_CURRENT_LIST_DIR}/../tools/gzip_asset.py")
foreach(asset index.html app.js style.css)
    set(out "${CMAKE_CURRENT_BINARY_DIR}/${asset}.gz")
    add_custom_command(OUTPUT "${out}"
        COMMAND ${python} "${gz_tool}" "${web_dir}/${asset}" "${out}"
        DEPENDS "${web_dir}/${asset}" "${gz_tool}"
        VERBATIM)
    string(MAKE_C_IDENTIFIER "${asset}" asset_id)
    add_custom_target(web_${asset_id} DEPENDS "${out}")
    target_add_binary_data(${COMPONENT_LIB} "${out}" BINARY DEPENDS web_${asset_id})
endforeach()

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wno-unused-parameter)
