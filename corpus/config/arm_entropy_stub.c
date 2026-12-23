/* Minimal deterministic hardware entropy poll stub for bare-metal ARM Cortex-M33
 * cross-compilation of the MbedTLS v3.5.2 corpus (MBEDTLS_ENTROPY_HARDWARE_ALT).
 */
#include <stddef.h>
#include <stdint.h>

#if defined(__ARM_EABI__)
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    uint32_t s = 0xA55A1234u;
    for (size_t i = 0; i < len; i++) {
        s = s * 1664525u + 1013904223u;
        output[i] = (unsigned char)(s >> 24);
    }
    *olen = len;
    return 0;
}
#endif
