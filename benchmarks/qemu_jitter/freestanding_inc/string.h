#ifndef ZERO_JITTER_VEX_FREESTANDING_STRING_H
#define ZERO_JITTER_VEX_FREESTANDING_STRING_H

#include <stddef.h>

void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);

#endif /* ZERO_JITTER_VEX_FREESTANDING_STRING_H */
