# Phase 2 Bare-Metal ARM Cortex-M3 (mps2-an385) QEMU -icount Jitter Benchmark

ARM_CC ?= arm-none-eabi-gcc
ARM_SIZE ?= arm-none-eabi-size

ROOT := ../..
MBEDTLS_DIR := $(ROOT)/third_party/mbedtls
BUILD_DIR := $(ROOT)/build/qemu_jitter
ELF := $(BUILD_DIR)/jitter_bench.elf

CFLAGS := \
  -mcpu=cortex-m3 -mthumb -mfloat-abi=soft -O2 -ffreestanding -nostdlib \
  -ffunction-sections -fdata-sections -Wall -Wextra \
  -I$(CURDIR) \
  -I$(CURDIR)/freestanding_inc \
  -I$(MBEDTLS_DIR)/include \
  -I$(MBEDTLS_DIR)/library \
  -DMBEDTLS_CONFIG_FILE=\"mbedtls_config_cm3.h\"

LDFLAGS := \
  -mcpu=cortex-m3 -mthumb -mfloat-abi=soft -nostdlib \
  -Wl,--gc-sections -T$(CURDIR)/linker.ld

OBJS := \
  $(BUILD_DIR)/startup.o \
  $(BUILD_DIR)/main.o \
  $(BUILD_DIR)/sha256.o \
  $(BUILD_DIR)/asn1parse.o \
  $(BUILD_DIR)/platform_util.o

.PHONY: all clean

all: $(ELF)

$(BUILD_DIR)/startup.o: startup.c
	@mkdir -p $(BUILD_DIR)
	$(ARM_CC) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/main.o: main.c stage1_parsers.h
	@mkdir -p $(BUILD_DIR)
	$(ARM_CC) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/sha256.o: $(MBEDTLS_DIR)/library/sha256.c
	@mkdir -p $(BUILD_DIR)
	$(ARM_CC) $(CFLAGS) -Wno-unused-parameter -c -o $@ $<

$(BUILD_DIR)/asn1parse.o: $(MBEDTLS_DIR)/library/asn1parse.c
	@mkdir -p $(BUILD_DIR)
	$(ARM_CC) $(CFLAGS) -Wno-unused-parameter -c -o $@ $<

$(BUILD_DIR)/platform_util.o: $(MBEDTLS_DIR)/library/platform_util.c
	@mkdir -p $(BUILD_DIR)
	$(ARM_CC) $(CFLAGS) -Wno-unused-parameter -c -o $@ $<

$(ELF): $(OBJS) linker.ld
	$(ARM_CC) $(LDFLAGS) -o $@ $(OBJS) -lgcc
	$(ARM_SIZE) $@

clean:
	rm -rf $(BUILD_DIR)
