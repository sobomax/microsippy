#include <stdarg.h>
#include <stdint.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"

#include "public/usipy_platform.h"

static const char *TAG = "usipy";

static uint64_t
esp32_mono_ms(void)
{

    return ((uint64_t)esp_timer_get_time() / 1000);
}

static void
esp32_sleep_until_ms(uint64_t when_ms)
{
    uint64_t now_ms;

    now_ms = esp32_mono_ms();
    if (when_ms > now_ms) {
        vTaskDelay(pdMS_TO_TICKS(when_ms - now_ms));
    }
}

static int
esp32_random_fill(void *buf, size_t len)
{

    esp_fill_random(buf, len);
    return (0);
}

static void
esp32_log_vwrite(int lvl, const char *tag, const char *fmt, va_list ap)
{

    (void)tag;
    esp_log_writev(lvl == 0 ? ESP_LOG_INFO : ESP_LOG_ERROR, TAG, fmt, ap);
}

const struct usipy_platform usipy_platform = {
  .default_udp_port = &DEFAULT_UDP_PORT_s,
  .default_udp_port_i = DEFAULT_UDP_PORT,
  .mono_ms = esp32_mono_ms,
  .sleep_until_ms = esp32_sleep_until_ms,
  .random_fill = esp32_random_fill,
  .log_vwrite = esp32_log_vwrite,
  .get_user_agent = usipy_platform_default_get_user_agent,
  .get_server = usipy_platform_default_get_server,
};
