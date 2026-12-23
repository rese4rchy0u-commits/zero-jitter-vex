# Phase 1 + Phase 3 + Rev2 Real Open-Source Embedded Firmware Corpus Build System
# Compiles pinned MbedTLS v3.5.2 + lwIP STABLE-2_1_3_RELEASE into real .a static
# archives and links 10 authentic automotive/CPS firmware profiles in five link modes:
#   - baseline:        standard -O2 static archive link (baseline_sota)
#   - pruned:          -ffunction-sections -fdata-sections + linker GC (treatment_gc)
#   - lto:             whole-program -flto + linker GC over monolithic libs (ablation_lto_naive_nm)
#   - specialized:     capability-specialized + function-section GC (treatment_specialized)
#   - specialized_lto: capability-specialized + -flto + -g DWARF + linker GC (treatment_specialized_lto_dwarf)
#
# Supports BOTH:
#   TARGET=host     (default: native Linux GCC or macOS Clang)
#   TARGET=arm-cm33 (cross-compiled 32-bit Thumb-2 ARM Cortex-M33 ELF via arm-none-eabi-gcc)

TARGET ?= host
UNAME_S := $(shell uname -s)

ROOT := ..
MBEDTLS_DIR := $(ROOT)/third_party/mbedtls
LWIP_DIR := $(ROOT)/third_party/lwip

ifeq ($(TARGET),arm-cm33)
  CC := arm-none-eabi-gcc
  AR := arm-none-eabi-ar
  AR_LTO := arm-none-eabi-gcc-ar
  ARCH_FLAGS := -mcpu=cortex-m33 -mthumb -mfloat-abi=soft
  LINK_SPECS := --specs=nosys.specs
  LDFLAGS_PRUNED := -Wl,--gc-sections
  BUILD_DIR := $(ROOT)/build/corpus-arm-cm33
  EXTRA_CRYPTO_OBJ := $(BUILD_DIR)/obj/mbedcrypto/arm_entropy_stub.o
  EXTRA_CRYPTO_LTO_OBJ := $(BUILD_DIR)/obj/lto/mbedcrypto/arm_entropy_stub.o
  EXTRA_SPEC_ECDSA_OBJ := $(BUILD_DIR)/obj/spec/ecdsa/arm_entropy_stub.o
  EXTRA_SPEC_TLSCLI_OBJ := $(BUILD_DIR)/obj/spec/tlscli/crypto/arm_entropy_stub.o
  EXTRA_SPEC_NOPK_OBJ := $(BUILD_DIR)/obj/spec/nopk/crypto/arm_entropy_stub.o
  EXTRA_SPEC_LTO_ECDSA_OBJ := $(BUILD_DIR)/obj/speclto/ecdsa/arm_entropy_stub.o
  EXTRA_SPEC_LTO_TLSCLI_OBJ := $(BUILD_DIR)/obj/speclto/tlscli/crypto/arm_entropy_stub.o
  EXTRA_SPEC_LTO_NOPK_OBJ := $(BUILD_DIR)/obj/speclto/nopk/crypto/arm_entropy_stub.o
else
  CC ?= cc
  AR ?= ar
  ARCH_FLAGS :=
  LINK_SPECS :=
  ifeq ($(UNAME_S),Darwin)
    LDFLAGS_PRUNED := -Wl,-dead_strip
    LDFLAGS_LTO_DWARF = -Wl,-object_path_lto,$@.lto.o
    POST_LINK_DWARF = && dsymutil $@ -o $@.dSYM >/dev/null 2>&1
    AR_LTO ?= $(AR)
  else
    LDFLAGS_PRUNED := -Wl,--gc-sections
    LDFLAGS_LTO_DWARF =
    POST_LINK_DWARF =
    AR_LTO ?= gcc-ar
  endif
  BUILD_DIR := $(ROOT)/build/corpus
  EXTRA_CRYPTO_OBJ :=
  EXTRA_CRYPTO_LTO_OBJ :=
  EXTRA_SPEC_ECDSA_OBJ :=
  EXTRA_SPEC_TLSCLI_OBJ :=
  EXTRA_SPEC_NOPK_OBJ :=
  EXTRA_SPEC_LTO_ECDSA_OBJ :=
  EXTRA_SPEC_LTO_TLSCLI_OBJ :=
  EXTRA_SPEC_LTO_NOPK_OBJ :=
endif

OBJ_DIR := $(BUILD_DIR)/obj
LIB_DIR := $(BUILD_DIR)/lib
BIN_DIR := $(BUILD_DIR)/bin

CFLAGS_BASE := $(ARCH_FLAGS) -O2 -g -ffunction-sections -fdata-sections -Wall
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

MBEDTLS_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedcrypto/%.o,$(MBEDTLS_CRYPTO_SRCS)) $(EXTRA_CRYPTO_OBJ)
MBEDTLS_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedx509/%.o,$(MBEDTLS_X509_SRCS))
MBEDTLS_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/mbedtls/%.o,$(MBEDTLS_TLS_SRCS))

MBEDTLS_CRYPTO_LTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/lto/mbedcrypto/%.o,$(MBEDTLS_CRYPTO_SRCS)) $(EXTRA_CRYPTO_LTO_OBJ)
MBEDTLS_X509_LTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/lto/mbedx509/%.o,$(MBEDTLS_X509_SRCS))
MBEDTLS_TLS_LTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/lto/mbedtls/%.o,$(MBEDTLS_TLS_SRCS))

# Real lwIP STABLE-2_1_3_RELEASE core + IPv4 + IPv6 + 6LoWPAN + SNMP + mDNS + MQTT sources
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
  $(LWIP_DIR)/src/netif/lowpan6.c \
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

# Specialized non-LTO object sets
SPEC_ECDSA_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/ecdsa/%.o,$(MBEDTLS_CRYPTO_SRCS)) $(EXTRA_SPEC_ECDSA_OBJ)
SPEC_TLSCLI_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/tlscli/crypto/%.o,$(MBEDTLS_CRYPTO_SRCS)) $(EXTRA_SPEC_TLSCLI_OBJ)
SPEC_TLSCLI_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/tlscli/x509/%.o,$(MBEDTLS_X509_SRCS))
SPEC_TLSCLI_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/tlscli/tls/%.o,$(MBEDTLS_TLS_SRCS))
SPEC_NOPK_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/nopk/crypto/%.o,$(MBEDTLS_CRYPTO_SRCS)) $(EXTRA_SPEC_NOPK_OBJ)
SPEC_NOPK_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/nopk/x509/%.o,$(MBEDTLS_X509_SRCS))
SPEC_NOPK_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/spec/nopk/tls/%.o,$(MBEDTLS_TLS_SRCS))
SPEC_LWIP_STATIC_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/spec/lwip_static/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/spec/lwip_static/lwip_sys_stub.o
SPEC_LWIP_MQTT_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/spec/lwip_mqtt/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/spec/lwip_mqtt/lwip_sys_stub.o
SPEC_LWIP_DIAG_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/spec/lwip_diag/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/spec/lwip_diag/lwip_sys_stub.o

# Specialized LTO+DWARF object sets (Arm 6: treatment_specialized_lto_dwarf)
SPECLTO_ECDSA_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/speclto/ecdsa/%.o,$(MBEDTLS_CRYPTO_SRCS)) $(EXTRA_SPEC_LTO_ECDSA_OBJ)
SPECLTO_TLSCLI_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/speclto/tlscli/crypto/%.o,$(MBEDTLS_CRYPTO_SRCS)) $(EXTRA_SPEC_LTO_TLSCLI_OBJ)
SPECLTO_TLSCLI_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/speclto/tlscli/x509/%.o,$(MBEDTLS_X509_SRCS))
SPECLTO_TLSCLI_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/speclto/tlscli/tls/%.o,$(MBEDTLS_TLS_SRCS))
SPECLTO_NOPK_CRYPTO_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/speclto/nopk/crypto/%.o,$(MBEDTLS_CRYPTO_SRCS)) $(EXTRA_SPEC_LTO_NOPK_OBJ)
SPECLTO_NOPK_X509_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/speclto/nopk/x509/%.o,$(MBEDTLS_X509_SRCS))
SPECLTO_NOPK_TLS_OBJS := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(OBJ_DIR)/speclto/nopk/tls/%.o,$(MBEDTLS_TLS_SRCS))
SPECLTO_LWIP_STATIC_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/speclto/lwip_static/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/speclto/lwip_static/lwip_sys_stub.o
SPECLTO_LWIP_MQTT_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/speclto/lwip_mqtt/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/speclto/lwip_mqtt/lwip_sys_stub.o
SPECLTO_LWIP_DIAG_OBJS := $(patsubst $(LWIP_DIR)/src/%.c,$(OBJ_DIR)/speclto/lwip_diag/%.o,$(LWIP_SRCS)) $(OBJ_DIR)/speclto/lwip_diag/lwip_sys_stub.o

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

SPECLTO_ARCHIVES := \
  $(LIB_DIR)/libmbedcrypto_ecdsa_lto.a \
  $(LIB_DIR)/libmbedtls_tlscli_lto.a \
  $(LIB_DIR)/libmbedx509_tlscli_lto.a \
  $(LIB_DIR)/libmbedcrypto_tlscli_lto.a \
  $(LIB_DIR)/libmbedtls_nopk_lto.a \
  $(LIB_DIR)/libmbedx509_nopk_lto.a \
  $(LIB_DIR)/libmbedcrypto_nopk_lto.a \
  $(LIB_DIR)/liblwip_static_lto.a \
  $(LIB_DIR)/liblwip_mqtt_lto.a \
  $(LIB_DIR)/liblwip_diag_lto.a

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

PROFILES_STD_SPEC := \
  p0_ecu_can_only \
  p2_ecu_boot_rsa_verify \
  p3_ecu_cipher_storage \
  p4_ecu_x509_csr_prov \
  p6_zonal_dhcp_dns

ALL_BINS := \
  $(foreach p,$(PROFILES),$(BIN_DIR)/$(p)_baseline $(BIN_DIR)/$(p)_pruned $(BIN_DIR)/$(p)_lto $(BIN_DIR)/$(p)_specialized $(BIN_DIR)/$(p)_specialized_lto)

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

.PHONY: all archives lto_archives spec_archives speclto_archives apps clean

all: archives lto_archives spec_archives speclto_archives apps

archives: $(ARCHIVES)
lto_archives: $(LTO_ARCHIVES)
spec_archives: $(SPEC_ARCHIVES)
speclto_archives: $(SPECLTO_ARCHIVES)
apps: $(ALL_BINS)

# --- Entropy stubs for bare-metal ARM Cortex-M33 ---
$(OBJ_DIR)/mbedcrypto/arm_entropy_stub.o: config/arm_entropy_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_BASE) -c -o $@ $<

$(OBJ_DIR)/lto/mbedcrypto/arm_entropy_stub.o: config/arm_entropy_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_LTO) -c -o $@ $<

$(OBJ_DIR)/spec/ecdsa/arm_entropy_stub.o $(OBJ_DIR)/spec/tlscli/crypto/arm_entropy_stub.o $(OBJ_DIR)/spec/nopk/crypto/arm_entropy_stub.o: config/arm_entropy_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_BASE) -c -o $@ $<

$(OBJ_DIR)/speclto/ecdsa/arm_entropy_stub.o $(OBJ_DIR)/speclto/tlscli/crypto/arm_entropy_stub.o $(OBJ_DIR)/speclto/nopk/crypto/arm_entropy_stub.o: config/arm_entropy_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_LTO) -c -o $@ $<

# --- Standard (-O2 -g -ffunction-sections) library object rules ---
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

# --- Monolithic LTO (-O2 -g -flto -ffunction-sections) library object rules ---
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

# --- Capability-Specialized non-LTO rules ---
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

# --- Capability-Specialized LTO+DWARF rules (Arm 6) ---
$(OBJ_DIR)/speclto/ecdsa/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) $(SPEC_ECDSA_FLAGS) -c -o $@ $<
$(LIB_DIR)/libmbedcrypto_ecdsa_lto.a: $(SPECLTO_ECDSA_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

$(OBJ_DIR)/speclto/tlscli/crypto/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) $(SPEC_TLSCLI_FLAGS) -c -o $@ $<
$(OBJ_DIR)/speclto/tlscli/x509/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) $(SPEC_TLSCLI_FLAGS) -c -o $@ $<
$(OBJ_DIR)/speclto/tlscli/tls/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) $(SPEC_TLSCLI_FLAGS) -c -o $@ $<
$(LIB_DIR)/libmbedcrypto_tlscli_lto.a: $(SPECLTO_TLSCLI_CRYPTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^
$(LIB_DIR)/libmbedx509_tlscli_lto.a: $(SPECLTO_TLSCLI_X509_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^
$(LIB_DIR)/libmbedtls_tlscli_lto.a: $(SPECLTO_TLSCLI_TLS_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

$(OBJ_DIR)/speclto/nopk/crypto/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) $(SPEC_NOPK_FLAGS) -c -o $@ $<
$(OBJ_DIR)/speclto/nopk/x509/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) $(SPEC_NOPK_FLAGS) -c -o $@ $<
$(OBJ_DIR)/speclto/nopk/tls/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(dir $@)
	$(CC) $(MBEDTLS_LTO_CFLAGS) $(SPEC_NOPK_FLAGS) -c -o $@ $<
$(LIB_DIR)/libmbedcrypto_nopk_lto.a: $(SPECLTO_NOPK_CRYPTO_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^
$(LIB_DIR)/libmbedx509_nopk_lto.a: $(SPECLTO_NOPK_X509_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^
$(LIB_DIR)/libmbedtls_nopk_lto.a: $(SPECLTO_NOPK_TLS_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

$(OBJ_DIR)/speclto/lwip_static/%.o: $(LWIP_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_LTO_CFLAGS) $(SPEC_LWIP_STATIC_FLAGS) -c -o $@ $<
$(OBJ_DIR)/speclto/lwip_static/lwip_sys_stub.o: config/lwip_sys_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_LTO_CFLAGS) $(SPEC_LWIP_STATIC_FLAGS) -c -o $@ $<
$(LIB_DIR)/liblwip_static_lto.a: $(SPECLTO_LWIP_STATIC_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

$(OBJ_DIR)/speclto/lwip_mqtt/%.o: $(LWIP_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_LTO_CFLAGS) $(SPEC_LWIP_MQTT_FLAGS) -c -o $@ $<
$(OBJ_DIR)/speclto/lwip_mqtt/lwip_sys_stub.o: config/lwip_sys_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_LTO_CFLAGS) $(SPEC_LWIP_MQTT_FLAGS) -c -o $@ $<
$(LIB_DIR)/liblwip_mqtt_lto.a: $(SPECLTO_LWIP_MQTT_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

$(OBJ_DIR)/speclto/lwip_diag/%.o: $(LWIP_DIR)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_LTO_CFLAGS) $(SPEC_LWIP_DIAG_FLAGS) -c -o $@ $<
$(OBJ_DIR)/speclto/lwip_diag/lwip_sys_stub.o: config/lwip_sys_stub.c
	@mkdir -p $(dir $@)
	$(CC) $(LWIP_LTO_CFLAGS) $(SPEC_LWIP_DIAG_FLAGS) -c -o $@ $<
$(LIB_DIR)/liblwip_diag_lto.a: $(SPECLTO_LWIP_DIAG_OBJS)
	@mkdir -p $(LIB_DIR)
	$(AR_LTO) rcs $@ $^

# --- Application compilation rules ---
$(OBJ_DIR)/apps/%.o: apps/%.c
	@mkdir -p $(dir $@)
	$(CC) $(APP_CFLAGS) -c -o $@ $<

$(OBJ_DIR)/lto/apps/%.o: apps/%.c
	@mkdir -p $(dir $@)
	$(CC) $(APP_LTO_CFLAGS) -c -o $@ $<

# Arm 1 (baseline_sota): Standard -O2 static archive link
$(BIN_DIR)/%_baseline: $(OBJ_DIR)/apps/%.o $(ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) $(ARCH_FLAGS) $(LINK_SPECS) -O2 -g -o $@ $< $(LIB_DIR)/libmbedtls.a $(LIB_DIR)/libmbedx509.a $(LIB_DIR)/libmbedcrypto.a $(LIB_DIR)/liblwip.a

# Arm 2 (treatment_gc): Function-section linker GC
$(BIN_DIR)/%_pruned: $(OBJ_DIR)/apps/%.o $(ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) $(ARCH_FLAGS) $(LINK_SPECS) -O2 -g $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls.a $(LIB_DIR)/libmbedx509.a $(LIB_DIR)/libmbedcrypto.a $(LIB_DIR)/liblwip.a

# Arm 3 (ablation_lto_naive_nm): Monolithic LTO + linker GC
$(BIN_DIR)/%_lto: $(OBJ_DIR)/lto/apps/%.o $(LTO_ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) $(ARCH_FLAGS) $(LINK_SPECS) -O2 -g -flto $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls_lto.a $(LIB_DIR)/libmbedx509_lto.a $(LIB_DIR)/libmbedcrypto_lto.a $(LIB_DIR)/liblwip_lto.a

# Arm 4 (treatment_specialized): Capability-specialized + function-section GC
$(foreach p,$(PROFILES_STD_SPEC),$(BIN_DIR)/$(p)_specialized): $(BIN_DIR)/%_specialized: $(OBJ_DIR)/apps/%.o $(ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) $(ARCH_FLAGS) $(LINK_SPECS) -O2 -g $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls.a $(LIB_DIR)/libmbedx509.a $(LIB_DIR)/libmbedcrypto.a $(LIB_DIR)/liblwip.a

$(BIN_DIR)/p1_ecu_can_secoc_specialized: apps/p1_ecu_can_secoc.c $(LIB_DIR)/libmbedcrypto_ecdsa.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(LINK_SPECS) $(SPEC_ECDSA_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedcrypto_ecdsa.a

$(BIN_DIR)/p5_zonal_eth_static_specialized: apps/p5_zonal_eth_static.c $(LIB_DIR)/liblwip_static.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(LINK_SPECS) $(SPEC_LWIP_STATIC_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/liblwip_static.a

$(BIN_DIR)/p7_telematics_mqtt_specialized: apps/p7_telematics_mqtt.c $(LIB_DIR)/liblwip_mqtt.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(LINK_SPECS) $(SPEC_LWIP_MQTT_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/liblwip_mqtt.a

$(BIN_DIR)/p8_ota_tls_client_specialized: apps/p8_ota_tls_client.c $(LIB_DIR)/libmbedtls_tlscli.a $(LIB_DIR)/libmbedx509_tlscli.a $(LIB_DIR)/libmbedcrypto_tlscli.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(LINK_SPECS) $(SPEC_TLSCLI_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls_tlscli.a $(LIB_DIR)/libmbedx509_tlscli.a $(LIB_DIR)/libmbedcrypto_tlscli.a

$(BIN_DIR)/p9_diag_gateway_full_specialized: apps/p9_diag_gateway_full.c $(LIB_DIR)/libmbedtls_nopk.a $(LIB_DIR)/libmbedx509_nopk.a $(LIB_DIR)/libmbedcrypto_nopk.a $(LIB_DIR)/liblwip_diag.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_CFLAGS) $(LINK_SPECS) $(SPEC_NOPK_FLAGS) $(SPEC_LWIP_DIAG_FLAGS) $(LDFLAGS_PRUNED) -o $@ $< $(LIB_DIR)/libmbedtls_nopk.a $(LIB_DIR)/libmbedx509_nopk.a $(LIB_DIR)/libmbedcrypto_nopk.a $(LIB_DIR)/liblwip_diag.a

# Arm 5 (treatment_specialized_lto_dwarf): Capability-specialized + -flto + -g DWARF + GC
$(foreach p,$(PROFILES_STD_SPEC),$(BIN_DIR)/$(p)_specialized_lto): $(BIN_DIR)/%_specialized_lto: $(OBJ_DIR)/lto/apps/%.o $(LTO_ARCHIVES)
	@mkdir -p $(BIN_DIR)
	$(CC) $(ARCH_FLAGS) $(LINK_SPECS) -O2 -g -flto $(LDFLAGS_PRUNED) $(LDFLAGS_LTO_DWARF) -o $@ $< $(LIB_DIR)/libmbedtls_lto.a $(LIB_DIR)/libmbedx509_lto.a $(LIB_DIR)/libmbedcrypto_lto.a $(LIB_DIR)/liblwip_lto.a $(POST_LINK_DWARF)

$(BIN_DIR)/p1_ecu_can_secoc_specialized_lto: apps/p1_ecu_can_secoc.c $(LIB_DIR)/libmbedcrypto_ecdsa_lto.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_LTO_CFLAGS) $(LINK_SPECS) $(SPEC_ECDSA_FLAGS) $(LDFLAGS_PRUNED) $(LDFLAGS_LTO_DWARF) -o $@ $< $(LIB_DIR)/libmbedcrypto_ecdsa_lto.a $(POST_LINK_DWARF)

$(BIN_DIR)/p5_zonal_eth_static_specialized_lto: apps/p5_zonal_eth_static.c $(LIB_DIR)/liblwip_static_lto.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_LTO_CFLAGS) $(LINK_SPECS) $(SPEC_LWIP_STATIC_FLAGS) $(LDFLAGS_PRUNED) $(LDFLAGS_LTO_DWARF) -o $@ $< $(LIB_DIR)/liblwip_static_lto.a $(POST_LINK_DWARF)

$(BIN_DIR)/p7_telematics_mqtt_specialized_lto: apps/p7_telematics_mqtt.c $(LIB_DIR)/liblwip_mqtt_lto.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_LTO_CFLAGS) $(LINK_SPECS) $(SPEC_LWIP_MQTT_FLAGS) $(LDFLAGS_PRUNED) $(LDFLAGS_LTO_DWARF) -o $@ $< $(LIB_DIR)/liblwip_mqtt_lto.a $(POST_LINK_DWARF)

$(BIN_DIR)/p8_ota_tls_client_specialized_lto: apps/p8_ota_tls_client.c $(LIB_DIR)/libmbedtls_tlscli_lto.a $(LIB_DIR)/libmbedx509_tlscli_lto.a $(LIB_DIR)/libmbedcrypto_tlscli_lto.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_LTO_CFLAGS) $(LINK_SPECS) $(SPEC_TLSCLI_FLAGS) $(LDFLAGS_PRUNED) $(LDFLAGS_LTO_DWARF) -o $@ $< $(LIB_DIR)/libmbedtls_tlscli_lto.a $(LIB_DIR)/libmbedx509_tlscli_lto.a $(LIB_DIR)/libmbedcrypto_tlscli_lto.a $(POST_LINK_DWARF)

$(BIN_DIR)/p9_diag_gateway_full_specialized_lto: apps/p9_diag_gateway_full.c $(LIB_DIR)/libmbedtls_nopk_lto.a $(LIB_DIR)/libmbedx509_nopk_lto.a $(LIB_DIR)/libmbedcrypto_nopk_lto.a $(LIB_DIR)/liblwip_diag_lto.a
	@mkdir -p $(BIN_DIR)
	$(CC) $(APP_LTO_CFLAGS) $(LINK_SPECS) $(SPEC_NOPK_FLAGS) $(SPEC_LWIP_DIAG_FLAGS) $(LDFLAGS_PRUNED) $(LDFLAGS_LTO_DWARF) -o $@ $< $(LIB_DIR)/libmbedtls_nopk_lto.a $(LIB_DIR)/libmbedx509_nopk_lto.a $(LIB_DIR)/libmbedcrypto_nopk_lto.a $(LIB_DIR)/liblwip_diag_lto.a $(POST_LINK_DWARF)

clean:
	rm -rf $(BUILD_DIR)
