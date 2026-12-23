#ifndef ZERO_JITTER_VEX_LWIP_ARCH_CC_H
#define ZERO_JITTER_VEX_LWIP_ARCH_CC_H

#if !defined(__ARM_EABI__)
#include <arpa/inet.h>
#endif
#if defined(__linux__)
#include <endian.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define LWIP_NO_STDINT_H 0
#define LWIP_NO_INTTYPES_H 0
#define LWIP_NO_LIMITS_H 0

#ifndef BYTE_ORDER
#define BYTE_ORDER LITTLE_ENDIAN
#endif

#define LWIP_PLATFORM_DIAG(x)   do { printf x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { fprintf(stderr, "lwIP assert: %s\n", (x)); abort(); } while (0)

#define LWIP_RAND() ((u32_t)0x12345678u)

#endif /* ZERO_JITTER_VEX_LWIP_ARCH_CC_H */
