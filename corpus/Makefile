# Phase 1 Real Open-Source Embedded Firmware Corpus Build System
# Compiles pinned MbedTLS v3.5.2 + lwIP STABLE-2_1_3_RELEASE into real .a static
# archives and links 10 authentic automotive/CPS firmware profiles in two modes:
#   - baseline: standard -O2 static archive link (no function-section GC)
#   - pruned:   compiler-in-the-loop -ffunction-sections -fdata-sections + linker GC
#
# Works cleanly offline on both Linux GCC (--gc-sections) and macOS Clang (-dead_strip).

CC ?= cc
AR ?= ar
UNAME_S := $(shell uname -s)

ROOT := ..
MBEDTLS_DIR := $(ROOT)/third_party/mbedtls
LWIP_DIR := $(ROOT)/third_party/lwip
BUILD_DIR := $(ROOT)/build/corpus
OBJ_DIR := $(BUILD_DIR)/obj
LIB_DIR := $(BUILD_DIR)/lib
BIN_DIR := $(BUILD_DIR)/bin

CFLAGS_BASE := -O2 -ffunction-sections -fdata-sections -Wall
MBEDTLS_CFLAGS := $(CFLAGS_BASE) \
  -I$(MBEDTLS_DIR)/include \
  -I$(MBEDTLS_DIR)/library \
  -DMBEDTLS_USER_CONFIG_FILE=\"$(CURDIR)/config/mbedtls_user_config.h\"

LWIP_CFLAGS := $(CFLAGS_BASE) \
  -I$(CURDIR)/config \
  -I$(LWIP_DIR)/src/include \
  -Wno-address -Wno-unused-function -Wno-deprecated-declarations

ifeq ($(UNAME_S),Darwin)
  LDFLAGS_PRUNED := -Wl,-dead_strip
else
  LDFLAGS_PRUNED := -Wl,--gc-sections
endif

# Real MbedTLS v3.5.2 library source sets (crypto, x509, tls)
MBEDTLS_X509_SRCS := $(wildcard $(MBEDTLS_DIR)/library/x509*.c) $(MBEDTLS_DIR)/library/pkcs7.c
MBEDTLS_TLS_SRCS := $(wildcard $(MBEDTLS_DIR)/library/ssl_*.c) $(MBEDTLS_DIR)/library/debug.c $(MBEDTLS_DIR)/library/net_sockets.c
MBEDTLS_ALL_SRCS := $(wildcard $(MBEDTLS_DIR)/library/*.c)
MBEDTLS_CRYPTO_SRCS := $(filter-out $(MBEDTLS_X509_SRCS) $(MBEDTLS_TLS_SRCS),$(MBEDTLS_ALL_SRCS))

MBEDTLS_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedcrypto/%.o,$(MBEDTLS_CRYPTO_SRCS))
MBEDTLS_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedx509/%.o,$(MBEDTLS_X509_SRCS))
MBEDTLS_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedtls/%.o,$(MBEDTLS_TLS_SRCS))

# Real lwIP STABLE-2_1_3_RELEASE core + IPv4 + IPv6 + SNMP + mDNS + MQTT sources
LWIP_SRCS := \
  $(LWIP_DIR)/src/core/init.c \
  $(LWIP_DIR)/src/core/def.c \
  $(LWIP_DIR)/src/core/dns.c \
  $(LWIP_DIR)/src/core/inet_chksum.c \
  $(LWIP_DIR)/src/core/ip.c \
  $(LWIP_DIR)/src/core/mem.c \
  $(LWIP_DIR)/src/core/memp.c \
  $(LWIP_DIR)/src/core/netif.c \
  $(LWIP_DIR)/src/core/pbuf.c \
  $(LWIP_DIR)/src/core/raw.c \
  $(LWIP_DIR)/src/core/stats.c \
  $(LWIP_DIR)/src/core/sys.c \
  $(LWIP_DIR)/src/core/tcp.c \
  $(LWIP_DIR)/src/core/tcp_in.c \
  $(LWIP_DIR)/src/core/tcp_out.c \
  $(LWIP_DIR)/src/core/timeouts.c \
  $(LWIP_DIR)/src/core/udp.c \
  $(LWIP_DIR)/src/core/ipv4/autoip.c \
  $(LWIP_DIR)/src/core/ipv4/dhcp.c \
  $(LWIP_DIR)/src/core/ipv4/etharp.c \
  $(LWIP_DIR)/src/core/ipv4/icmp.c \
  $(LWIP_DIR)/src/core/ipv4/igmp.c \
  $(LWIP_DIR)/src/core/ipv4/ip4.c \
  $(LWIP_DIR)/src/core/ipv4/ip4_addr.c \
  $(LWIP_DIR)/src/core/ipv4/ip4_frag.c \
  $(LWIP_DIR)/src/core/ipv6/dhcp6.c \
  $(LWIP_DIR)/src/core/ipv6/ethip6.c \
  $(LWIP_DIR)/src/core/ipv6/icmp6.c \
  $(LWIP_DIR)/src/core/ipv6/inet6.c \
  $(LWIP_DIR)/src/core/ipv6/ip6.c \
  $(LWIP_DIR)/src/core/ipv6/ip6_addr.c \
  $(LWIP_DIR)/src/core/ipv6/ip6_frag.c \
  $(LWIP_DIR)/src/core/ipv6/mld6.c \
  $(LWIP_DIR)/src/core/ipv6/nd6.c \
  $(LWIP_DIR)/src/netif/ethernet.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_asn1.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_core.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_mib2.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_mib2_icmp.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_mib2_interfaces.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_mib2_ip.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_mib2_snmp.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_mib2_system.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_mib2_tcp.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_mib2_udp.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_msg.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_pbuf_stream.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_raw.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_scalar.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_table.c \
  $(LWIP_DIR)/src/apps/snmp/snmp_traps.c \
  $(LWIP_DIR)/src/apps/mdns/mdns.c \
  $(LWIP_DIR)/src/apps/mqtt/mqtt.c

LWIP_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/lwip/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/lwip/lwip_sys_stub.o

ARCHIVES := \
  $(LIB_DIR)/libmbedtls.a \
  $(LIB_DIR)/libmbedx509.a \
  $(LIB_DIR)/libmbedcrypto.a \
  $(LIB_DIR)/liblwip.a

PROFILES := \
  p0_ecu_can_only \
  p1_ecu_can_secoc \
  p2_ecu_boot_rsa_verify \
  p3_ecu_cipher_storage \
  p4_ecu_x509_csr_prov \
  p5_zonal_eth_static \
  p6_zonal_dhcp_dns \
  p7_telematics_mqtt \
  p8_ota_tls_client \
  p9_diag_gateway_full

ALL_BINS := \
  $(foreach p,$(PROFILES),$(BIN_DIR)/$(p)_baseline $(BIN_DIR)/$(p)_pruned)

APP_CFLAGS := $(CFLAGS_BASE) \
  -I$(MBEDTLS_DIR)/include \
  -I$(CURDIR)/config \
  -I$(LWIP_DIR)/src/include \
  -DMBEDTLS_USER_CONFIG_FILE=\"$(CURDIR)/config/mbedtls_user_config.h\"

.PHONY: all archives apps clean

all: archives apps

archives: $(ARCHIVES)

apps: $(ALL_BINS)

$(OBJ_DIR)/mbedcrypto/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/mbedx509/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/mbedtls/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/lwip/%.o: $(LWIP_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/lwip/lwip_sys_stub.o: config/lwip_sys_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_CFLAGS) -c -o $@ $<

$(LIB_DIR)/libmbedcrypto.a: $(MBEDTLS_CRYPTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(LIB_DIR)/libmbedx509.a: $(MBEDTLS_X509_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(LIB_DIR)/libmbedtls.a: $(MBEDTLS_TLS_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(LIB_DIR)/liblwip.a: $(LWIP_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(OBJ_DIR)/apps/%.o: apps/%.c
	@mkdir -p $(dir $@)
	$(CC) $(APP_CFLAGS) -c -o $@ $<

# Standard -O2 static archive link (baseline_sota: archive member granularity, no function GC)
$(BIN_DIR)/%_baseline: $(OBJ_DIR)/apps/%.o $(ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) -O2 -o $@ $< $(LIB_DIR)/libmbedtls.a $(LIB_DIR)/libmbedx509.a $(LIB_DIR)/libmbedcrypto.a $(LIB_DIR)/liblwip.a

# Compiler-in-the-loop whole-program function-section pruning (treatment)
$(BIN_DIR)/%_pruned: $(OBJ_DIR)/apps/%.o $(ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) -O2 $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls.a $(LIB_DIR)/libmbedx509.a $(LIB_DIR)/libmbedcrypto.a $(LIB_DIR)/liblwip.a

clean:
	rm -rf $(BUILD_DIR)
