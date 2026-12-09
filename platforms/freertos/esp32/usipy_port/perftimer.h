#include "esp_timer.h"

/*
 * The esp8266 port measured operations against its 80 MHz timer1 counter,
 * in us; on ESP32 the same role is played by the 64-bit systimer behind
 * esp_timer_get_time() (ns), converted back to us.
 */
struct timer_opduration {
    uint64_t bts;
    uint64_t ets;
    const char *dunit;
};

static inline void
timer_opbegin(struct timer_opduration *odp)
{

    odp->bts = esp_timer_get_time();
}

static inline unsigned int
timer_opend(struct timer_opduration *odp)
{
    uint64_t r;

    odp->ets = esp_timer_get_time();
    r = odp->ets - odp->bts;
    odp->dunit = "us";
    return ((unsigned int)(r / 1000));
}
