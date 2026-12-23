/* Profile p9: Zonal Diagnostic Gateway combining MbedTLS TLS server + lwIP SNMP + mDNS responder. */
#include <stdio.h>
#include <string.h>
#include "lwip/apps/mdns.h"
#include "lwip/apps/snmp.h"
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/netif.h"
#include "mbedtls/ssl.h"
#include "netif/ethernet.h"

static err_t dummy_linkoutput(struct netif *netif, struct pbuf *p) {
    (void)netif;
    (void)p;
    return ERR_OK;
}

static err_t dummy_netif_init(struct netif *netif) {
    netif->name[0] = 'g';
    netif->name[1] = 'w';
    netif->hwaddr_len = ETH_HWADDR_LEN;
    netif->hwaddr[0] = 0x02;
    netif->hwaddr[5] = 0x09;
    netif->output = etharp_output;
    netif->linkoutput = dummy_linkoutput;
    netif->mtu = 1500;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_IGMP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

int main(void) {
    lwip_init();
    struct netif nif;
    memset(&nif, 0, sizeof(nif));
    ip4_addr_t ip, mask, gw;
    IP4_ADDR(&ip, 10, 0, 9, 1);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gw, 10, 0, 9, 254);
    netif_add(&nif, &ip, &mask, &gw, NULL, dummy_netif_init, ethernet_input);
    netif_set_default(&nif);
    netif_set_up(&nif);

    snmp_init();
    mdns_resp_init();
    (void)mdns_resp_add_netif(&nif, "zonal-gw-09", 60);

    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    (void)mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER,
                                      MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
    (void)mbedtls_ssl_setup(&ssl, &conf);
    (void)mbedtls_ssl_handshake(&ssl);
    uint32_t verify_flags = mbedtls_ssl_get_verify_result(&ssl);

    printf("p9_diag_gateway_full ready=1 verify=0x%x\n", (unsigned)verify_flags);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    return 0;
}
