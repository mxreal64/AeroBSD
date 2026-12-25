#pragma once
// sys/epoll.h — AeroBSD epoll surface (§7.3, §9 M2)
// Delegates to OP_POLL ring operation; thin libc shim.
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EPOLL_CTL_ADD   1
#define EPOLL_CTL_DEL   2
#define EPOLL_CTL_MOD   3

#define EPOLLIN         0x0001u
#define EPOLLPRI        0x0002u
#define EPOLLOUT        0x0004u
#define EPOLLERR        0x0008u
#define EPOLLHUP        0x0010u
#define EPOLLRDHUP      0x2000u
#define EPOLLET         (1u << 31)
#define EPOLLONESHOT    (1u << 30)

typedef union epoll_data {
    void     *ptr;
    int       fd;
    uint32_t  u32;
    uint64_t  u64;
} epoll_data_t;

struct epoll_event {
    uint32_t    events;
    epoll_data_t data;
} __attribute__((packed));

int epoll_create(int size);
int epoll_create1(int flags);
int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout);

#ifdef __cplusplus
}
#endif
