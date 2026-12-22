/* Profile p6: Fleet Telemetry Node using lwIP DHCP client + DNS resolver. */
#include <stdio.h>
#include <string.h>
#include "lwip/dhcp.h"
#include "lwip/dns.h"
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/netif.h"
#include "netif/ethernet.h"

static err_t dummy_linkoutput(struct netif *netif, struct pbuf *p) {
    (void)netif;
    (void)p;
    return ERR_OK;
}

static err_t dummy_netif_init(struct netif *netif) {
    netif->name[0] = 'e';
    netif->name[1] = '1';
    netif->hwaddr_len = ETH_HWADDR_LEN;
    netif->hwaddr[0] = 0x02;
    netif->hwaddr[5] = 0x06;
    netif->output = etharp_output;
    netif->linkoutput = dummy_linkoutput;
    netif->mtu = 1500;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

static void dns_cb(const char *name, const ip_addr_t *ipaddr, void *arg) {
    (void)name;
    (void)ipaddr;
    (void)arg;
}

int main(void) {
    lwip_init();
    struct netif nif;
    memset(&nif, 0, sizeof(nif));
    ip4_addr_t ip, mask, gw;
    IP4_ADDR(&ip, 0, 0, 0, 0);
    IP4_ADDR(&mask, 0, 0, 0, 0);
    IP4_ADDR(&gw, 0, 0, 0, 0);
    netif_add(&nif, &ip, &mask, &gw, NULL, dummy_netif_init, ethernet_input);
    netif_set_default(&nif);
    netif_set_up(&nif);

    err_t d_err = dhcp_start(&nif);
    ip_addr_t resolved;
    err_t n_err = dns_gethostbyname("telemetry.oem.invalid", &resolved, dns_cb, NULL);
    printf("p6_zonal_dhcp_dns dhcp=%d dns=%d\n", (int)d_err, (int)n_err);
    return 0;
}
