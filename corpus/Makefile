# Phase 1 + Phase 3 Real Open-Source Embedded Firmware Corpus Build System
# Compiles pinned MbedTLS v3.5.2 + lwIP STABLE-2_1_3_RELEASE into real .a static
# archives and links 10 authentic automotive/CPS firmware profiles in four modes:
#   - baseline:    standard -O2 static archive link (baseline_sota, archive-member granularity)
#   - pruned:      -ffunction-sections -fdata-sections + linker GC (treatment_gc)
#   - lto:         whole-program -flto + function-section GC over monolithic libs (treatment_lto)
#   - specialized: capability-driven profile specialization + -flto + linker GC (treatment_specialized)
#
# Works cleanly offline on both Linux GCC (--gc-sections, gcc-ar) and macOS Clang (-dead_strip).

CC ?= cc
AR ?= ar
UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  LDFLAGS_PRUNED := -Wl,-dead_strip
  AR_LTO ?= $(AR)
else
  LDFLAGS_PRUNED := -Wl,--gc-sections
  AR_LTO ?= gcc-ar
endif

ROOT := ..
MBEDTLS_DIR := $(ROOT)/third_party/mbedtls
LWIP_DIR := $(ROOT)/third_party/lwip
BUILD_DIR := $(ROOT)/build/corpus
OBJ_DIR := $(BUILD_DIR)/obj
LIB_DIR := $(BUILD_DIR)/lib
BIN_DIR := $(BUILD_DIR)/bin

CFLAGS_BASE := -O2 -ffunction-sections -fdata-sections -Wall
CFLAGS_LTO := $(CFLAGS_BASE) -flto

MBEDTLS_INC := \
  -I$(MBEDTLS_DIR)/include \
  -I$(MBEDTLS_DIR)/library \
  -DMBEDTLS_USER_CONFIG_FILE=\"$(CURDIR)/config/mbedtls_user_config.h\"

LWIP_INC := \
  -I$(CURDIR)/config \
  -I$(LWIP_DIR)/src/include \
  -Wno-address -Wno-unused-function -Wno-deprecated-declarations

MBEDTLS_CFLAGS := $(CFLAGS_BASE) $(MBEDTLS_INC)
MBEDTLS_LTO_CFLAGS := $(CFLAGS_LTO) $(MBEDTLS_INC)
LWIP_CFLAGS := $(CFLAGS_BASE) $(LWIP_INC)
LWIP_LTO_CFLAGS := $(CFLAGS_LTO) $(LWIP_INC)

# Real MbedTLS v3.5.2 library source sets (crypto, x509, tls)
MBEDTLS_X509_SRCS := $(wildcard $(MBEDTLS_DIR)/library/x509*.c) $(MBEDTLS_DIR)/library/pkcs7.c
MBEDTLS_TLS_SRCS := $(wildcard $(MBEDTLS_DIR)/library/ssl_*.c) $(MBEDTLS_DIR)/library/debug.c $(MBEDTLS_DIR)/library/net_sockets.c
MBEDTLS_ALL_SRCS := $(wildcard $(MBEDTLS_DIR)/library/*.c)
MBEDTLS_CRYPTO_SRCS := $(filter-out $(MBEDTLS_X509_SRCS) $(MBEDTLS_TLS_SRCS),$(MBEDTLS_ALL_SRCS))

MBEDTLS_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedcrypto/%.o,$(MBEDTLS_CRYPTO_SRCS))
MBEDTLS_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedx509/%.o,$(MBEDTLS_X509_SRCS))
MBEDTLS_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedtls/%.o,$(MBEDTLS_TLS_SRCS))

MBEDTLS_CRYPTO_LTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/lto/mbedcrypto/%.o,$(MBEDTLS_CRYPTO_SRCS))
MBEDTLS_X509_LTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/lto/mbedx509/%.o,$(MBEDTLS_X509_SRCS))
MBEDTLS_TLS_LTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/lto/mbedtls/%.o,$(MBEDTLS_TLS_SRCS))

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
LWIP_LTO_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/lto/lwip/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/lto/lwip/lwip_sys_stub.o

# Specialized LTO archive object sets (for profiles with monolithic dispatch FPs)
SPEC_ECDSA_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/ecdsa/%.o,$(MBEDTLS_CRYPTO_SRCS))
SPEC_TLSCLI_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/tlscli/crypto/%.o,$(MBEDTLS_CRYPTO_SRCS))
SPEC_TLSCLI_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/tlscli/x509/%.o,$(MBEDTLS_X509_SRCS))
SPEC_TLSCLI_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/tlscli/tls/%.o,$(MBEDTLS_TLS_SRCS))
SPEC_NOPK_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/nopk/crypto/%.o,$(MBEDTLS_CRYPTO_SRCS))
SPEC_NOPK_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/nopk/x509/%.o,$(MBEDTLS_X509_SRCS))
SPEC_NOPK_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/nopk/tls/%.o,$(MBEDTLS_TLS_SRCS))

SPEC_LWIP_STATIC_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/spec/lwip_static/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/spec/lwip_static/lwip_sys_stub.o
SPEC_LWIP_MQTT_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/spec/lwip_mqtt/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/spec/lwip_mqtt/lwip_sys_stub.o
SPEC_LWIP_DIAG_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/spec/lwip_diag/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/spec/lwip_diag/lwip_sys_stub.o

ARCHIVES := \
  $(LIB_DIR)/libmbedtls.a \
  $(LIB_DIR)/libmbedx509.a \
  $(LIB_DIR)/libmbedcrypto.a \
  $(LIB_DIR)/liblwip.a

LTO_ARCHIVES := \
  $(LIB_DIR)/libmbedtls_lto.a \
  $(LIB_DIR)/libmbedx509_lto.a \
  $(LIB_DIR)/libmbedcrypto_lto.a \
  $(LIB_DIR)/liblwip_lto.a

SPEC_ARCHIVES := \
  $(LIB_DIR)/libmbedcrypto_ecdsa.a \
  $(LIB_DIR)/libmbedtls_tlscli.a \
  $(LIB_DIR)/libmbedx509_tlscli.a \
  $(LIB_DIR)/libmbedcrypto_tlscli.a \
  $(LIB_DIR)/libmbedtls_nopk.a \
  $(LIB_DIR)/libmbedx509_nopk.a \
  $(LIB_DIR)/libmbedcrypto_nopk.a \
  $(LIB_DIR)/liblwip_static.a \
  $(LIB_DIR)/liblwip_mqtt.a \
  $(LIB_DIR)/liblwip_diag.a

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

PROFILES_LTO_ONLY_SPEC := \
  p0_ecu_can_only \
  p2_ecu_boot_rsa_verify \
  p3_ecu_cipher_storage \
  p4_ecu_x509_csr_prov \
  p6_zonal_dhcp_dns

ALL_BINS := \
  $(foreach p,$(PROFILES),$(BIN_DIR)/$(p)_baseline $(BIN_DIR)/$(p)_pruned $(BIN_DIR)/$(p)_lto $(BIN_DIR)/$(p)_specialized)

APP_INC := \
  -I$(MBEDTLS_DIR)/include \
  -I$(CURDIR)/config \
  -I$(LWIP_DIR)/src/include \
  -DMBEDTLS_USER_CONFIG_FILE=\"$(CURDIR)/config/mbedtls_user_config.h\"

APP_CFLAGS := $(CFLAGS_BASE) $(APP_INC)
APP_LTO_CFLAGS := $(CFLAGS_LTO) $(APP_INC)

SPEC_ECDSA_FLAGS := -DZJVEX_SPEC_ECDSA_ONLY
SPEC_TLSCLI_FLAGS := -DZJVEX_SPEC_NO_TLS_SRV -DZJVEX_SPEC_NO_PK_WRITE
SPEC_NOPK_FLAGS := -DZJVEX_SPEC_NO_PK_WRITE
SPEC_LWIP_STATIC_FLAGS := -DZJVEX_LWIP_DHCP=0 -DZJVEX_LWIP_DNS=0 -DZJVEX_LWIP_SNMP=0 -DZJVEX_LWIP_MDNS=0
SPEC_LWIP_MQTT_FLAGS := -DZJVEX_LWIP_DHCP=0 -DZJVEX_LWIP_SNMP=0 -DZJVEX_LWIP_MDNS=0
SPEC_LWIP_DIAG_FLAGS := -DZJVEX_LWIP_DHCP=0 -DZJVEX_LWIP_DNS=0

.PHONY: all archives lto_archives spec_archives apps clean

all: archives lto_archives spec_archives apps

archives: $(ARCHIVES)

lto_archives: $(LTO_ARCHIVES)

spec_archives: $(SPEC_ARCHIVES)

apps: $(ALL_BINS)

# --- Standard (-O2 -ffunction-sections) library object rules ---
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

# --- Monolithic LTO (-O2 -flto -ffunction-sections) library object rules ---
$(OBJ_DIR)/lto/mbedcrypto/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/lto/mbedx509/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/lto/mbedtls/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/lto/lwip/%.o: $(LWIP_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_LTO_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/lto/lwip/lwip_sys_stub.o: config/lwip_sys_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_LTO_CFLAGS) -c -o $@ $<

$(LIB_DIR)/libmbedcrypto_lto.a: $(MBEDTLS_CRYPTO_LTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

$(LIB_DIR)/libmbedx509_lto.a: $(MBEDTLS_X509_LTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

$(LIB_DIR)/libmbedtls_lto.a: $(MBEDTLS_TLS_LTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

$(LIB_DIR)/liblwip_lto.a: $(LWIP_LTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

# --- Capability-Specialized (-O2 -ffunction-sections, pre-LTO symbol preservation) rules ---
$(OBJ_DIR)/spec/ecdsa/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) $(SPEC_ECDSA_FLAGS) -c -o $@ $<

$(LIB_DIR)/libmbedcrypto_ecdsa.a: $(SPEC_ECDSA_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(OBJ_DIR)/spec/tlscli/crypto/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) $(SPEC_TLSCLI_FLAGS) -c -o $@ $<

$(OBJ_DIR)/spec/tlscli/x509/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) $(SPEC_TLSCLI_FLAGS) -c -o $@ $<

$(OBJ_DIR)/spec/tlscli/tls/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) $(SPEC_TLSCLI_FLAGS) -c -o $@ $<

$(LIB_DIR)/libmbedcrypto_tlscli.a: $(SPEC_TLSCLI_CRYPTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(LIB_DIR)/libmbedx509_tlscli.a: $(SPEC_TLSCLI_X509_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(LIB_DIR)/libmbedtls_tlscli.a: $(SPEC_TLSCLI_TLS_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(OBJ_DIR)/spec/nopk/crypto/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) $(SPEC_NOPK_FLAGS) -c -o $@ $<

$(OBJ_DIR)/spec/nopk/x509/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) $(SPEC_NOPK_FLAGS) -c -o $@ $<

$(OBJ_DIR)/spec/nopk/tls/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_CFLAGS) $(SPEC_NOPK_FLAGS) -c -o $@ $<

$(LIB_DIR)/libmbedcrypto_nopk.a: $(SPEC_NOPK_CRYPTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(LIB_DIR)/libmbedx509_nopk.a: $(SPEC_NOPK_X509_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(LIB_DIR)/libmbedtls_nopk.a: $(SPEC_NOPK_TLS_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(OBJ_DIR)/spec/lwip_static/%.o: $(LWIP_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_CFLAGS) $(SPEC_LWIP_STATIC_FLAGS) -c -o $@ $<

$(OBJ_DIR)/spec/lwip_static/lwip_sys_stub.o: config/lwip_sys_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_CFLAGS) $(SPEC_LWIP_STATIC_FLAGS) -c -o $@ $<

$(LIB_DIR)/liblwip_static.a: $(SPEC_LWIP_STATIC_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(OBJ_DIR)/spec/lwip_mqtt/%.o: $(LWIP_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_CFLAGS) $(SPEC_LWIP_MQTT_FLAGS) -c -o $@ $<

$(OBJ_DIR)/spec/lwip_mqtt/lwip_sys_stub.o: config/lwip_sys_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_CFLAGS) $(SPEC_LWIP_MQTT_FLAGS) -c -o $@ $<

$(LIB_DIR)/liblwip_mqtt.a: $(SPEC_LWIP_MQTT_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

$(OBJ_DIR)/spec/lwip_diag/%.o: $(LWIP_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_CFLAGS) $(SPEC_LWIP_DIAG_FLAGS) -c -o $@ $<

$(OBJ_DIR)/spec/lwip_diag/lwip_sys_stub.o: config/lwip_sys_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_CFLAGS) $(SPEC_LWIP_DIAG_FLAGS) -c -o $@ $<

$(LIB_DIR)/liblwip_diag.a: $(SPEC_LWIP_DIAG_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR) rcs $@ $^

# --- Application compilation rules ---
$(OBJ_DIR)/apps/%.o: apps/%.c
	@mkdir -p $(dir $@)
	$(CC) $(APP_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/lto/apps/%.o: apps/%.c
	@mkdir -p $(dir $@)
	$(CC) $(APP_LTO_CFLAGS) -c -o $@ $<

# Arm 1 (baseline_sota): Standard -O2 static archive link (no function GC)
$(BIN_DIR)/%_baseline: $(OBJ_DIR)/apps/%.o $(ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) -O2 -o $@ $< $(LIB_DIR)/libmbedtls.a $(LIB_DIR)/libmbedx509.a $(LIB_DIR)/libmbedcrypto.a $(LIB_DIR)/liblwip.a

# Arm 2 (treatment_gc): Function-section linker GC
$(BIN_DIR)/%_pruned: $(OBJ_DIR)/apps/%.o $(ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) -O2 $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls.a $(LIB_DIR)/libmbedx509.a $(LIB_DIR)/libmbedcrypto.a $(LIB_DIR)/liblwip.a

# Arm 3 (treatment_lto): Monolithic LTO + linker GC
$(BIN_DIR)/%_lto: $(OBJ_DIR)/lto/apps/%.o $(LTO_ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) -O2 -flto $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls_lto.a $(LIB_DIR)/libmbedx509_lto.a $(LIB_DIR)/libmbedcrypto_lto.a $(LIB_DIR)/liblwip_lto.a

# Arm 4 (treatment_specialized): Capability-specialized compile + function-section GC (zero LTO symbol erasure)
$(foreach p,$(PROFILES_LTO_ONLY_SPEC),$(BIN_DIR)/$(p)_specialized): $(BIN_DIR)/%_specialized: $(OBJ_DIR)/apps/%.o $(ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) -O2 $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls.a $(LIB_DIR)/libmbedx509.a $(LIB_DIR)/libmbedcrypto.a $(LIB_DIR)/liblwip.a

$(BIN_DIR)/p1_ecu_can_secoc_specialized: apps/p1_ecu_can_secoc.c $(LIB_DIR)/libmbedcrypto_ecdsa.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(SPEC_ECDSA_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedcrypto_ecdsa.a

$(BIN_DIR)/p5_zonal_eth_static_specialized: apps/p5_zonal_eth_static.c $(LIB_DIR)/liblwip_static.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(SPEC_LWIP_STATIC_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/liblwip_static.a

$(BIN_DIR)/p7_telematics_mqtt_specialized: apps/p7_telematics_mqtt.c $(LIB_DIR)/liblwip_mqtt.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(SPEC_LWIP_MQTT_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/liblwip_mqtt.a

$(BIN_DIR)/p8_ota_tls_client_specialized: apps/p8_ota_tls_client.c $(LIB_DIR)/libmbedtls_tlscli.a $(LIB_DIR)/libmbedx509_tlscli.a $(LIB_DIR)/libmbedcrypto_tlscli.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(SPEC_TLSCLI_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls_tlscli.a $(LIB_DIR)/libmbedx509_tlscli.a $(LIB_DIR)/libmbedcrypto_tlscli.a

$(BIN_DIR)/p9_diag_gateway_full_specialized: apps/p9_diag_gateway_full.c $(LIB_DIR)/libmbedtls_nopk.a $(LIB_DIR)/libmbedx509_nopk.a $(LIB_DIR)/libmbedcrypto_nopk.a $(LIB_DIR)/liblwip_diag.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(SPEC_NOPK_FLAGS) $(SPEC_LWIP_DIAG_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls_nopk.a $(LIB_DIR)/libmbedx509_nopk.a $(LIB_DIR)/libmbedcrypto_nopk.a $(LIB_DIR)/liblwip_diag.a

clean:
	rm -rf $(BUILD_DIR)
