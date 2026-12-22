/* Profile p2: Secure Boot ECU using MbedTLS RSA / MPI verification primitives. */
#include <stdio.h>
#include "mbedtls/bignum.h"
#include "mbedtls/rsa.h"

int main(void) {
    mbedtls_rsa_context rsa;
    mbedtls_mpi a, b, g;
    mbedtls_rsa_init(&rsa);
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&g);

    (void)mbedtls_mpi_lset(&a, 65537);
    (void)mbedtls_mpi_lset(&b, 17);
    (void)mbedtls_mpi_gcd(&g, &a, &b);
    /* Reference mbedtls_rsa_complete to exercise RSA key completion path */
    int rc = mbedtls_rsa_complete(&rsa);

    printf("p2_ecu_boot_rsa_verify gcd_bitlen=%zu rsa_rc=%d\n", mbedtls_mpi_bitlen(&g), rc);
    mbedtls_mpi_free(&g);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&a);
    mbedtls_rsa_free(&rsa);
    return 0;
}
