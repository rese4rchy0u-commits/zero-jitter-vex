/* Profile p3: Encrypted NVM / DTC logger using MbedTLS AES-CBC PKCS#7 cipher API. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "mbedtls/cipher.h"

int main(void) {
    mbedtls_cipher_context_t ctx;
    mbedtls_cipher_init(&ctx);
    const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_CBC);
    if (info == NULL || mbedtls_cipher_setup(&ctx, info) != 0) {
        mbedtls_cipher_free(&ctx);
        return 1;
    }
    unsigned char key[16], iv[16], in[16], out[32];
    size_t olen = 0, flen = 0;
    memset(key, 0x33, sizeof(key));
    memset(iv, 0x44, sizeof(iv));
    memset(in, 0x55, sizeof(in));

    (void)mbedtls_cipher_setkey(&ctx, key, 128, MBEDTLS_ENCRYPT);
    (void)mbedtls_cipher_set_iv(&ctx, iv, sizeof(iv));
    (void)mbedtls_cipher_reset(&ctx);
    (void)mbedtls_cipher_update(&ctx, in, sizeof(in), out, &olen);
    (void)mbedtls_cipher_finish(&ctx, out + olen, &flen);

    printf("p3_ecu_cipher_storage out_bytes=%zu\n", olen + flen);
    mbedtls_cipher_free(&ctx);
    return 0;
}
