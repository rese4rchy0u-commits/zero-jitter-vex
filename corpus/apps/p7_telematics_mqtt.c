/* Profile p7: Connected Telematics ECU using lwIP MQTT client + DNS resolver. */
#include <stdio.h>
#include <string.h>
#include "lwip/apps/mqtt.h"
#include "lwip/dns.h"
#include "lwip/init.h"
#include "lwip/ip_addr.h"

static void mqtt_conn_cb(mqtt_client_t *client, void *arg, mqtt_connection_status_t status) {
    (void)client;
    (void)arg;
    (void)status;
}

static void dns_cb(const char *name, const ip_addr_t *ipaddr, void *arg) {
    (void)name;
    (void)ipaddr;
    (void)arg;
}

int main(void) {
    lwip_init();
    mqtt_client_t *client = mqtt_client_new();
    ip_addr_t broker;
    IP_ADDR4(&broker, 10, 0, 2, 50);

    struct mqtt_connect_client_info_t ci;
    memset(&ci, 0, sizeof(ci));
    ci.client_id = "ecu-telematics-07";

    err_t m_err = ERR_MEM;
    if (client != NULL) {
        m_err = mqtt_client_connect(client, &broker, 1883, mqtt_conn_cb, NULL, &ci);
    }
    ip_addr_t resolved;
    err_t n_err = dns_gethostbyname("broker.oem.invalid", &resolved, dns_cb, NULL);
    printf("p7_telematics_mqtt mqtt=%d dns=%d\n", (int)m_err, (int)n_err);
    return 0;
}
