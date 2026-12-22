/* Minimal NO_SYS=1 platform clock stub for bare-metal lwIP 2.1.3 builds */
#include "lwip/sys.h"

static u32_t g_lwip_tick_ms = 0;

u32_t sys_now(void) {
    g_lwip_tick_ms += 10u;
    return g_lwip_tick_ms;
}
