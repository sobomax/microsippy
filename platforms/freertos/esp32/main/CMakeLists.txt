idf_component_register(SRCS "guest_main.c"
  INCLUDE_DIRS "."
  "${CMAKE_CURRENT_SOURCE_DIR}/.."
  "${CMAKE_CURRENT_SOURCE_DIR}/../../../../src"
  REQUIRES esp_netif esp_event esp_eth nvs_flash esp_timer lwip)

# The MicroSIP stack itself, straight from the committed src/ tree, linked
# together with this platform's implementation (usipy_platform_esp32.c).
# The core references the global `usipy_platform`, and the platform file
# defines it; keeping them in one archive avoids a libmain.a <->
# libmicrosippy.a ordering dependency at the final link.
add_subdirectory(../../../../src microsippy)
target_sources(microsippy PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/usipy_platform_esp32.c
)
target_include_directories(microsippy PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/..
  $ENV{IDF_PATH}/components/esp_timer/include
  $ENV{IDF_PATH}/components/esp_hw_support/include
  $ENV{IDF_PATH}/components/log/include
  $ENV{IDF_PATH}/components/freertos/FreeRTOS-Kernel/include
  $ENV{IDF_PATH}/components/freertos/FreeRTOS-Kernel/portable/xtensa/include
)
target_link_libraries(${COMPONENT_LIB} PRIVATE microsippy)
set_property(TARGET microsippy PROPERTY C_STANDARD 11)
set_property(TARGET ${COMPONENT_LIB} PROPERTY C_STANDARD 11)
