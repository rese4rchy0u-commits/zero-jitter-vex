/* Profile p5: Static-IP Zonal Ethernet ECU using lwIP IPv4/IPv6 core (no DHCP/DNS/SNMP/mDNS/MQTT/TLS). */
#include <stdio.h>
#include <string.h>
#include "lwip/etharp.h"
#include "lwip/ethip6.h"
#include "lwip/init.h"
#include "lwip/ip4_addr.h"
#include "lwip/netif.h"
#include "netif/ethernet.h"

static err_t dummy_linkoutput(struct netif *netif, struct pbuf *p) {
    (void)netif;
    (void)p;
    return ERR_OK;
}

static err_t dummy_netif_init(struct netif *netif) {
    netif->name[0] = 'e';
    netif->name[1] = '0';
    netif->hwaddr_len = ETH_HWADDR_LEN;
    netif->hwaddr[0] = 0x02;
    netif->hwaddr[5] = 0x05;
    netif->output = etharp_output;
    netif->output_ip6 = ethip6_output;
    netif->linkoutput = dummy_linkoutput;
    netif->mtu = 1500;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

int main(void) {
    lwip_init();
    struct netif nif;
    memset(&nif, 0, sizeof(nif));
    ip4_addr_t ip, mask, gw;
    IP4_ADDR(&ip, 10, 0, 1, 10);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gw, 10, 0, 1, 1);
    netif_add(&nif, &ip, &mask, &gw, NULL, dummy_netif_init, ethernet_input);
    netif_create_ip6_linklocal_address(&nif, 1);
    netif_set_default(&nif);
    netif_set_up(&nif);
    printf("p5_zonal_eth_static up=%d\n", netif_is_up(&nif));
    return 0;
}
