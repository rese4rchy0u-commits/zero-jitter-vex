/* Profile p8: OTA Update Client using MbedTLS TLS 1.2/1.3 client handshake & cert verification. */
#include <stdio.h>
#include "mbedtls/ssl.h"

static int dummy_send(void *ctx, const unsigned char *buf, size_t len) {
    (void)ctx;
    (void)buf;
    return (int)len;
}

static int dummy_recv(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    (void)buf;
    (void)len;
    return MBEDTLS_ERR_SSL_WANT_READ;
}

int main(void) {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);

    int rc = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                         MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc == 0) {
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
        (void)mbedtls_ssl_setup(&ssl, &conf);
        (void)mbedtls_ssl_set_hostname(&ssl, "ota.oem.invalid");
        mbedtls_ssl_set_bio(&ssl, NULL, dummy_send, dummy_recv, NULL);
        (void)mbedtls_ssl_handshake(&ssl);
        uint32_t flags = mbedtls_ssl_get_verify_result(&ssl);
        (void)mbedtls_ssl_session_reset(&ssl);
        printf("p8_ota_tls_client verify_flags=0x%x\n", flags);
    }

    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    return 0;
}
