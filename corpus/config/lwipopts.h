#ifndef ZERO_JITTER_VEX_LWIPOPTS_H
#define ZERO_JITTER_VEX_LWIPOPTS_H

/* Bare-metal NO_SYS=1 embedded automotive/CPS lwIP 2.1.3 configuration.
 * Optional ZJVEX_LWIP_* overrides allow compiler-in-the-loop profile specialization.
 */
#ifndef ZJVEX_LWIP_DHCP
#define ZJVEX_LWIP_DHCP                 1
#endif
#ifndef ZJVEX_LWIP_DNS
#define ZJVEX_LWIP_DNS                  1
#endif
#ifndef ZJVEX_LWIP_SNMP
#define ZJVEX_LWIP_SNMP                 1
#endif
#ifndef ZJVEX_LWIP_MDNS
#define ZJVEX_LWIP_MDNS                 1
#endif

#define NO_SYS                          1
#define SYS_LIGHTWEIGHT_PROT            0
#if defined(__ARM_EABI__)
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 0
#else
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1
#endif
#define LWIP_SOCKET                     0
#define LWIP_NETCONN                    0

#define MEM_ALIGNMENT                   4
#define MEM_SIZE                        (32 * 1024)
#define MEMP_NUM_PBUF                   32
#define MEMP_NUM_UDP_PCB                16
#define MEMP_NUM_TCP_PCB                16
#define MEMP_NUM_SYS_TIMEOUT            32

/* Core IPv4 + IPv6 + DHCP + DNS + IGMP */
#define LWIP_IPV4                       1
#define LWIP_IPV6                       1
#define LWIP_ICMP                       1
#define LWIP_ICMP6                      1
#define LWIP_IGMP                       1
#define LWIP_DHCP                       ZJVEX_LWIP_DHCP
#define LWIP_DNS                        ZJVEX_LWIP_DNS
#define LWIP_UDP                        1
#define LWIP_TCP                        1
#define IP_REASSEMBLY                   1
#define IP_FRAG                         1
#define LWIP_NETIF_API                  0
#define LWIP_NETIF_HOSTNAME             1
#define LWIP_NETIF_STATUS_CALLBACK      1
#define LWIP_NUM_NETIF_CLIENT_DATA      4

/* Bundled lwIP 2.1.3 applications compiled into liblwip.a */
#define LWIP_SNMP                       ZJVEX_LWIP_SNMP
#define SNMP_LWIP_MIB2                  ZJVEX_LWIP_SNMP
#define LWIP_MIB2_CALLBACKS             0
#define LWIP_MDNS_RESPONDER             ZJVEX_LWIP_MDNS
#define MDNS_MAX_SERVICES               4

/* Deterministic bare-metal timers */
#define LWIP_TIMERS                     1
#define LWIP_STATS                      1
#define MIB2_STATS                      1

#endif /* ZERO_JITTER_VEX_LWIPOPTS_H */
