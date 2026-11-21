#pragma once
#include <stddef.h>
#include <stdint.h>
#include "time.h"

#define FD_SETSIZE 64

typedef struct {
    unsigned long fds_bits[1];
} fd_set;

#define FD_ZERO(set) do { (set)->fds_bits[0] = 0; } while(0)
#define FD_SET(fd, set) do { (set)->fds_bits[0] |= (1ULL << (fd)); } while(0)
#define FD_CLR(fd, set) do { (set)->fds_bits[0] &= ~(1ULL << (fd)); } while(0)
#define FD_ISSET(fd, set) (((set)->fds_bits[0] & (1ULL << (fd))) != 0)

#ifdef __cplusplus
extern "C" {
#endif

int select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, struct timeval *timeout);

#ifdef __cplusplus
}
#endif
