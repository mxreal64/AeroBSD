#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define O_RDONLY    0x0000
#define O_WRONLY    0x0001
#define O_RDWR      0x0002
#define O_CREAT     0x0200
#define O_TRUNC     0x0400
#define O_APPEND    0x0008

int open(const char *pathname, int flags, ...);

#ifdef __cplusplus
}
#endif
