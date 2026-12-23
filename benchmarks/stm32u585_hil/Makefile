# Phase 4 Physical Silicon HIL Firmware: Arduino Uno Q (STM32U585, ARM Cortex-M33 r0p4)

ARM_CC ?= arm-none-eabi-gcc
ARM_OBJCOPY ?= arm-none-eabi-objcopy
ARM_SIZE ?= arm-none-eabi-size

ROOT := ../..
MBEDTLS_DIR := $(ROOT)/third_party/mbedtls
FREESTANDING_INC := $(ROOT)/benchmarks/qemu_jitter/freestanding_inc
BUILD_DIR := $(ROOT)/build/stm32u585_hil
ELF := $(BUILD_DIR)/unoq_m33_bench.elf
BIN := $(BUILD_DIR)/unoq_m33_bench.bin

CFLAGS := \
  -mcpu=cortex-m33 -mthumb -mfloat-abi=soft -O2 -ffreestanding -nostdlib \
  -ffunction-sections -fdata-sections -Wall -Wextra \
  -I$(CURDIR) \
  -I$(ROOT)/benchmarks/qemu_jitter \
  -I$(FREESTANDING_INC) \
  -I$(MBEDTLS_DIR)/include \
  -I$(MBEDTLS_DIR)/library \
  -DMBEDTLS_CONFIG_FILE=\"mbedtls_config_cm3.h\"

LDFLAGS := \
  -mcpu=cortex-m33 -mthumb -mfloat-abi=soft -nostdlib \
  -Wl,--gc-sections -T$(CURDIR)/linker.ld

OBJS := \
  $(BUILD_DIR)/startup.o \
  $(BUILD_DIR)/main.o \
  $(BUILD_DIR)/sha256.o \
  $(BUILD_DIR)/asn1parse.o \
  $(BUILD_DIR)/platform_util.o

.PHONY: all clean

all: $(ELF) $(BIN)

$(BUILD_DIR)/startup.o: startup.c
	@mkdir -p $(BUILD_DIR)
	$(ARM_CC) $(CFLAGS) -c -o $@ $<

$(BUILD_DIR)/main.o: main.c $(ROOT)/benchmarks/qemu_jitter/stage1_parsers.h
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

$(BIN): $(ELF)
	$(ARM_OBJCOPY) -O binary $< $@

clean:
	rm -rf $(BUILD_DIR)
