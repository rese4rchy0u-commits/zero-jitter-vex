/* Profile p1: Automotive SecOC ECU using MbedTLS PSA Crypto key import & hash signing. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "psa/crypto.h"

int main(void) {
    psa_status_t st = psa_crypto_init();
    if (st != PSA_SUCCESS) {
        return 1;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);

    uint8_t dummy_priv[32];
    memset(dummy_priv, 0x11, sizeof(dummy_priv));
    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    st = psa_import_key(&attr, dummy_priv, sizeof(dummy_priv), &key_id);
    if (st == PSA_SUCCESS) {
        uint8_t hash[32];
        uint8_t sig[64];
        size_t sig_len = 0;
        memset(hash, 0x22, sizeof(hash));
        (void)psa_sign_hash(key_id, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, sizeof(hash), sig, sizeof(sig), &sig_len);
        (void)psa_destroy_key(key_id);
    }
    printf("p1_ecu_can_secoc status=%d\n", (int)st);
    return 0;
}
