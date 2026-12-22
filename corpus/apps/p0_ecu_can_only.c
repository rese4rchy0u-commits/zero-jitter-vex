/* Profile p0: Bare-metal CAN-FD ECU using SHA-256 frame authentication only. */
#include <stdint.h>
#include <stdio.h>
#include "mbedtls/sha256.h"

int main(void) {
    const unsigned char can_frame[8] = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0};
    unsigned char digest[32];
    int rc = mbedtls_sha256(can_frame, sizeof(can_frame), digest, 0);
    if (rc != 0) {
        return 1;
    }
    printf("p0_ecu_can_only sha256[0]=%02x\n", digest[0]);
    return 0;
}
