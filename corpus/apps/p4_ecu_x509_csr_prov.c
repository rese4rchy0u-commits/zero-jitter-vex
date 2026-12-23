/* Profile p4: Factory PKI provisioning agent using X.509 DN parsing, ASN.1 named data, and PK DER export. */
#include <stdio.h>
#include "mbedtls/asn1write.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509_csr.h"

int main(void) {
    mbedtls_asn1_named_data *names = NULL;
    int rc_dn = mbedtls_x509_string_to_names(&names, "CN=ecu-zonal-04,O=ZeroJitterVEX");

    const unsigned char oid_val[2] = {0x41, 0x42};
    (void)mbedtls_asn1_store_named_data(&names, "\x55\x04\x03", 3, oid_val, sizeof(oid_val));

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    mbedtls_pk_context *volatile pk_ptr = &pk;
    unsigned char der_buf[128];
    int rc_pk = mbedtls_pk_write_key_der(pk_ptr, der_buf, sizeof(der_buf));

    printf("p4_ecu_x509_csr_prov dn=%d pk=%d\n", rc_dn, rc_pk);
    mbedtls_pk_free(&pk);
    mbedtls_asn1_free_named_data_list(&names);
    return 0;
}
