#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include "../include/errno.h"
#include "../include/string.h"
#include "../include/stdlib.h"
#include "../include/unistd.h"
#include "../include/stdio.h"
#include "../include/time.h"
#include "../include/poll.h"
#include "../include/sys/socket.h"
#include "../include/sys/select.h"
#include "../include/sys/mman.h"
#include "../../abi/aero_abi.h"

using namespace aero_abi;

// ── Global errno ──────────────────────────────────────────────────────────
extern "C" {
int errno = 0;
}

// ── Low-level syscalls ────────────────────────────────────────────────────
static inline int64_t sys_ring_enter(uint64_t handle, uint32_t to_submit, uint32_t min_complete, uint32_t flags) {
    int64_t ret;
    register uint64_t r10 __asm__("r10") = flags;
    __asm__ volatile("syscall"
        : "=a"(ret)
        : "0"(0ULL), "D"(handle), "S"((uint64_t)to_submit), "d"((uint64_t)min_complete), "r"(r10)
        : "rcx", "r11", "memory");
    return ret;
}

static inline void sys_proc_exit(int code) {
    __asm__ volatile("syscall" :: "a"(3ULL), "D"((uint64_t)code) : "rcx", "r11", "memory");
    __builtin_unreachable();
}

static inline uint8_t inb(uint16_t port) {
    uint8_t v; __asm__ volatile("inb %1,%0":"=a"(v):"Nd"(port)); return v;
}
static inline void outb(uint16_t port, uint8_t v) {
    __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port));
}
static void com1_write(const char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        while (!(inb(0x3F8 + 5) & 0x20)) {}
        outb(0x3F8, (uint8_t)buf[i]);
    }
}

// ── Ring runtime client ───────────────────────────────────────────────────
struct LibcRing {
    uint64_t handle = 0;
    RingHeader *hdr = nullptr;
    SqEntry *sq = nullptr;
    const CqEntry *cq = nullptr;
    uint32_t sq_mask = 0;
    uint32_t cq_mask = 0;
    uint32_t cq_head = 0;
};
static LibcRing g_ring;

static bool ring_init(LibcRing *r, uint64_t handle, uint64_t base) {
    if (!handle || !base) return false;
    r->handle = handle;
    r->hdr = (RingHeader *)base;
    if (!r->hdr->sq_entries || (r->hdr->sq_entries & (r->hdr->sq_entries - 1))) return false;
    r->sq_mask = r->hdr->sq_entries - 1;
    r->cq_mask = r->hdr->cq_entries - 1;
    r->sq = (SqEntry *)(base + 0x1000);
    r->cq = (const CqEntry *)(base + 0x1000 + (uint64_t)r->hdr->sq_entries * sizeof(SqEntry));
    r->cq_head = 0;
    return true;
}

static int ring_sync_call(const SqEntry &e, CqEntry *out) {
    if (!g_ring.handle) return -EBADF;
    uint32_t tail = g_ring.hdr->sq_tail;
    g_ring.sq[tail & g_ring.sq_mask] = e;
    __atomic_store_n(&g_ring.hdr->sq_tail, tail + 1, __ATOMIC_RELEASE);

    sys_ring_enter(g_ring.handle, 1, 1, 0);

    for (;;) {
        uint32_t cq_tail = __atomic_load_n(&g_ring.hdr->cq_tail, __ATOMIC_ACQUIRE);
        if (g_ring.cq_head != cq_tail) {
            CqEntry c = g_ring.cq[g_ring.cq_head & g_ring.cq_mask];
            g_ring.cq_head++;
            __atomic_store_n(&g_ring.hdr->cq_head, g_ring.cq_head, __ATOMIC_RELEASE);
            if (out) *out = c;
            return c.result;
        }
        __asm__ volatile("pause");
    }
}

// ── File Descriptor Table ─────────────────────────────────────────────────
static constexpr int MAX_FD = 64;
struct FdEntry {
    bool used;
    uint64_t handle;
    bool is_console;
};
static FdEntry g_fd_table[MAX_FD];

// ── TimePage (§3.3) ───────────────────────────────────────────────────────
struct TimePageView {
    volatile uint32_t seq;
    volatile uint32_t flags;
    volatile uint64_t tsc_base;
    volatile uint64_t ns_base;
    volatile uint32_t mult;
    volatile uint32_t shift;
    volatile uint64_t wall_ns_base;
};
static const TimePageView *g_timepage = nullptr;

static inline uint64_t rdtsc_ordered() {
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

// ── Allocator (§4.4) ──────────────────────────────────────────────────────
static uint64_t g_heap_ptr  = 0x30000000;
static uint64_t g_heap_end  = 0x30000000;

extern "C" void *mmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset) {
    (void)addr; (void)flags; (void)fd; (void)offset;
    if (!length) { errno = EINVAL; return MAP_FAILED; }
    size_t sz = (length + 4095) & ~4095ULL;

    SqEntry e = {};
    e.opcode    = OP_MEM_MAP;
    e.user_data = 0xAA01;
    e.arg0      = 0;
    e.arg1      = sz;
    e.arg2      = (prot & PROT_WRITE ? 2 : 0) | (prot & PROT_EXEC ? 4 : 0);
    CqEntry cq;
    int r = ring_sync_call(e, &cq);
    if (r != 0) {
        errno = (r < 0) ? -r : ENOMEM;
        return MAP_FAILED;
    }
    return (void *)cq.value;
}

extern "C" int munmap(void *addr, size_t length) {
    (void)addr; (void)length;
    return 0; // M1: non-freeing munmap stub
}

extern "C" void *malloc(size_t size) {
    if (!size) return nullptr;
    size = (size + 15) & ~15ULL; // 16-byte align
    if (g_heap_ptr + size > g_heap_end) {
        size_t map_sz = (size + 0x1FFFFFULL) & ~0x1FFFFFULL; // 2 MiB chunks
        if (map_sz < 0x200000) map_sz = 0x200000;
        void *p = mmap((void *)g_heap_end, map_sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
        if (p == MAP_FAILED) return nullptr;
        g_heap_ptr = (uint64_t)p;
        g_heap_end = g_heap_ptr + map_sz;
    }
    void *res = (void *)g_heap_ptr;
    g_heap_ptr += size;
    return res;
}

extern "C" void free(void *ptr) {
    (void)ptr; // bump allocator in M1
}

extern "C" void *calloc(size_t nmemb, size_t size) {
    size_t total = nmemb * size;
    void *p = malloc(total);
    if (p) memset(p, 0, total);
    return p;
}

extern "C" void *realloc(void *ptr, size_t size) {
    if (!ptr) return malloc(size);
    if (!size) { free(ptr); return nullptr; }
    void *new_p = malloc(size);
    if (new_p) memcpy(new_p, ptr, size);
    return new_p;
}

// ── POSIX I/O ─────────────────────────────────────────────────────────────
extern "C" ssize_t write(int fd, const void *buf, size_t count) {
    if (fd < 0 || fd >= MAX_FD || !g_fd_table[fd].used) { errno = EBADF; return -1; }
    if (g_fd_table[fd].is_console) {
        com1_write((const char *)buf, count);
        return (ssize_t)count;
    }
    // General write via ring OP_WRITE
    SqEntry e = {};
    e.opcode    = OP_WRITE;
    e.handle    = g_fd_table[fd].handle;
    e.arg0      = (uint64_t)buf;
    e.arg1      = count;
    CqEntry cq;
    int r = ring_sync_call(e, &cq);
    if (r < 0) { errno = -r; return -1; }
    return cq.result;
}

extern "C" ssize_t read(int fd, void *buf, size_t count) {
    if (fd < 0 || fd >= MAX_FD || !g_fd_table[fd].used) { errno = EBADF; return -1; }
    if (g_fd_table[fd].is_console) {
        return 0; // EOF on COM1 input stub
    }
    SqEntry e = {};
    e.opcode    = OP_READ;
    e.handle    = g_fd_table[fd].handle;
    e.arg0      = (uint64_t)buf;
    e.arg1      = count;
    CqEntry cq;
    int r = ring_sync_call(e, &cq);
    if (r < 0) { errno = -r; return -1; }
    return cq.result;
}

extern "C" int close(int fd) {
    if (fd < 0 || fd >= MAX_FD || !g_fd_table[fd].used) { errno = EBADF; return -1; }
    if (g_fd_table[fd].handle) {
        SqEntry e = {};
        e.opcode = OP_CAP_CLOSE;
        e.handle = g_fd_table[fd].handle;
        ring_sync_call(e, nullptr);
    }
    g_fd_table[fd].used = false;
    return 0;
}

extern "C" int dup(int oldfd) {
    if (oldfd < 0 || oldfd >= MAX_FD || !g_fd_table[oldfd].used) { errno = EBADF; return -1; }
    for (int i = 0; i < MAX_FD; i++) {
        if (!g_fd_table[i].used) {
            g_fd_table[i] = g_fd_table[oldfd];
            return i;
        }
    }
    errno = EMFILE;
    return -1;
}

extern "C" int dup2(int oldfd, int newfd) {
    if (oldfd < 0 || oldfd >= MAX_FD || !g_fd_table[oldfd].used ||
        newfd < 0 || newfd >= MAX_FD) { errno = EBADF; return -1; }
    if (oldfd == newfd) return newfd;
    if (g_fd_table[newfd].used) close(newfd);
    g_fd_table[newfd] = g_fd_table[oldfd];
    return newfd;
}

extern "C" int pipe(int pipefd[2]) {
    // Allocate pseudo pipe via ring memory
    for (int i = 0; i < MAX_FD; i++) {
        if (!g_fd_table[i].used) {
            for (int j = i + 1; j < MAX_FD; j++) {
                if (!g_fd_table[j].used) {
                    g_fd_table[i].used = true;
                    g_fd_table[i].handle = 0x1000 + i;
                    g_fd_table[j].used = true;
                    g_fd_table[j].handle = 0x1000 + j;
                    pipefd[0] = i;
                    pipefd[1] = j;
                    return 0;
                }
            }
        }
    }
    errno = EMFILE;
    return -1;
}

extern "C" pid_t getpid(void) {
    return 1;
}

extern "C" int isatty(int fd) {
    if (fd < 0 || fd >= MAX_FD || !g_fd_table[fd].used) { errno = EBADF; return 0; }
    return g_fd_table[fd].is_console ? 1 : 0;
}

// ── Time (§3.3) ───────────────────────────────────────────────────────────
extern "C" int clock_gettime(int clk_id, struct timespec *tp) {
    if (!tp) { errno = EFAULT; return -1; }
    if (!g_timepage) {
        // Fallback to TIME_NOW
        SqEntry e = {};
        e.opcode    = OP_TIME_NOW;
        e.arg0      = (clk_id == CLOCK_REALTIME) ? 1 : 0;
        CqEntry cq;
        int r = ring_sync_call(e, &cq);
        if (r != 0) { errno = (r < 0) ? -r : EINVAL; return -1; }
        uint64_t ns = (uint64_t)cq.value;
        tp->tv_sec  = (time_t)(ns / 1000000000ULL);
        tp->tv_nsec = (long)(ns % 1000000000ULL);
        return 0;
    }

    for (int tries = 0; tries < 100000; tries++) {
        uint32_t s1 = __atomic_load_n(&g_timepage->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1) continue;
        uint64_t tsc_base = g_timepage->tsc_base;
        uint64_t ns_base  = (clk_id == CLOCK_REALTIME) ? g_timepage->wall_ns_base : g_timepage->ns_base;
        uint32_t mult = g_timepage->mult, shift = g_timepage->shift;
        uint64_t now = rdtsc_ordered();
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_timepage->seq, __ATOMIC_RELAXED) != s1) continue;

        uint64_t d = now > tsc_base ? now - tsc_base : 0;
        uint64_t ns = ns_base + (uint64_t)(((unsigned __int128)d * mult) >> shift);
        tp->tv_sec  = (time_t)(ns / 1000000000ULL);
        tp->tv_nsec = (long)(ns % 1000000000ULL);
        return 0;
    }
    errno = EAGAIN;
    return -1;
}

// ── String & Stdio ────────────────────────────────────────────────────────
extern "C" void *memset(void *s, int c, size_t n) {
    unsigned char *p = (unsigned char *)s;
    while (n--) *p++ = (unsigned char)c;
    return s;
}

extern "C" void *memcpy(void *dest, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dest;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
    return dest;
}

extern "C" void *memmove(void *dest, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dest;
    const unsigned char *s = (const unsigned char *)src;
    if (d < s) {
        while (n--) *d++ = *s++;
    } else {
        d += n; s += n;
        while (n--) *--d = *--s;
    }
    return dest;
}

extern "C" int memcmp(const void *s1, const void *s2, size_t n) {
    const unsigned char *p1 = (const unsigned char *)s1;
    const unsigned char *p2 = (const unsigned char *)s2;
    while (n--) {
        if (*p1 != *p2) return *p1 - *p2;
        p1++; p2++;
    }
    return 0;
}

extern "C" size_t strlen(const char *s) {
    size_t n = 0;
    while (*s++) n++;
    return n;
}

extern "C" int strcmp(const char *s1, const char *s2) {
    while (*s1 && (*s1 == *s2)) { s1++; s2++; }
    return *(const unsigned char *)s1 - *(const unsigned char *)s2;
}

extern "C" int strncmp(const char *s1, const char *s2, size_t n) {
    while (n && *s1 && (*s1 == *s2)) { s1++; s2++; n--; }
    if (!n) return 0;
    return *(const unsigned char *)s1 - *(const unsigned char *)s2;
}

extern "C" char *strcpy(char *dest, const char *src) {
    char *d = dest;
    while ((*d++ = *src++)) {}
    return dest;
}

extern "C" char *strncpy(char *dest, const char *src, size_t n) {
    char *d = dest;
    while (n && (*d++ = *src++)) n--;
    while (n--) *d++ = '\0';
    return dest;
}

extern "C" int putchar(int c) {
    char ch = (char)c;
    write(STDOUT_FILENO, &ch, 1);
    return c;
}

extern "C" int puts(const char *s) {
    write(STDOUT_FILENO, s, strlen(s));
    putchar('\n');
    return 0;
}

extern "C" int vsnprintf(char *str, size_t size, const char *fmt, va_list ap) {
    size_t written = 0;
    auto emit = [&](char c) {
        if (written + 1 < size && str) str[written] = c;
        written++;
    };

    for (; *fmt; fmt++) {
        if (*fmt != '%') { emit(*fmt); continue; }
        fmt++;
        if (*fmt == '%') { emit('%'); continue; }
        if (*fmt == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            while (*s) emit(*s++);
        } else if (*fmt == 'd' || *fmt == 'i') {
            int64_t v = va_arg(ap, int64_t);
            if (v < 0) { emit('-'); v = -v; }
            char buf[24]; int bi = 0;
            uint64_t u = (uint64_t)v;
            do { buf[bi++] = '0' + (u % 10); u /= 10; } while (u);
            while (bi) emit(buf[--bi]);
        } else if (*fmt == 'u') {
            uint64_t u = va_arg(ap, uint64_t);
            char buf[24]; int bi = 0;
            do { buf[bi++] = '0' + (u % 10); u /= 10; } while (u);
            while (bi) emit(buf[--bi]);
        } else if (*fmt == 'x' || *fmt == 'p') {
            uint64_t u = va_arg(ap, uint64_t);
            char buf[24]; int bi = 0;
            do {
                uint8_t h = u & 0xF;
                buf[bi++] = h < 10 ? '0' + h : 'a' + (h - 10);
                u >>= 4;
            } while (u);
            while (bi) emit(buf[--bi]);
        } else if (*fmt == 'c') {
            emit((char)va_arg(ap, int));
        }
    }
    if (size && str) {
        if (written < size) str[written] = '\0';
        else str[size - 1] = '\0';
    }
    return (int)written;
}

extern "C" int snprintf(char *str, size_t size, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vsnprintf(str, size, format, ap);
    va_end(ap);
    return r;
}

extern "C" int printf(const char *format, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, format);
    int r = vsnprintf(buf, sizeof(buf), format, ap);
    va_end(ap);
    if (r > 0) write(STDOUT_FILENO, buf, (size_t)r);
    return r;
}

extern "C" void exit(int status) {
    sys_proc_exit(status);
    __builtin_unreachable();
}

extern "C" void abort(void) {
    sys_proc_exit(134);
    __builtin_unreachable();
}

// ── Unix Sockets (§7.3, §9 M2) ───────────────────────────────────────────
extern "C" int socket(int domain, int type, int protocol) {
    (void)protocol;
    if (domain != AF_UNIX && domain != AF_LOCAL) { errno = EAFNOSUPPORT; return -1; }
    if (type != SOCK_STREAM && type != SOCK_DGRAM) { errno = EINVAL; return -1; }

    for (int i = 0; i < MAX_FD; i++) {
        if (!g_fd_table[i].used) {
            g_fd_table[i].used = true;
            g_fd_table[i].handle = 0;
            g_fd_table[i].is_console = false;
            return i;
        }
    }
    errno = EMFILE;
    return -1;
}

extern "C" int socketpair(int domain, int type, int protocol, int sv[2]) {
    (void)protocol;
    if (domain != AF_UNIX && domain != AF_LOCAL) { errno = EAFNOSUPPORT; return -1; }
    if (type != SOCK_STREAM && type != SOCK_DGRAM) { errno = EINVAL; return -1; }

    // Request in-kernel bidirectional stream pipe via OP_PIPE_CREATE
    uint64_t handles[2] = {0, 0};
    SqEntry e = {};
    e.opcode    = OP_PIPE_CREATE;
    e.arg0      = (uint64_t)handles;
    CqEntry cq;
    int r = ring_sync_call(e, &cq);
    if (r != 0) {
        errno = (r < 0) ? -r : EIO;
        return -1;
    }

    int found[2] = {-1, -1};
    int count = 0;
    for (int i = 0; i < MAX_FD && count < 2; i++) {
        if (!g_fd_table[i].used) {
            found[count++] = i;
        }
    }
    if (count < 2) { errno = EMFILE; return -1; }

    g_fd_table[found[0]] = { true, handles[0], false };
    g_fd_table[found[1]] = { true, handles[1], false };
    sv[0] = found[0];
    sv[1] = found[1];
    return 0;
}

extern "C" int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    (void)addr; (void)addrlen;
    if (sockfd < 0 || sockfd >= MAX_FD || !g_fd_table[sockfd].used) { errno = EBADF; return -1; }
    return 0;
}

extern "C" int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    (void)addrlen;
    if (sockfd < 0 || sockfd >= MAX_FD || !g_fd_table[sockfd].used) { errno = EBADF; return -1; }
    if (!addr) { errno = EFAULT; return -1; }
    const struct sockaddr_un *un = (const struct sockaddr_un *)addr;

    SqEntry e = {};
    e.opcode    = OP_SVC_CONNECT;
    e.arg0      = (uint64_t)un->sun_path;
    e.arg1      = strlen(un->sun_path);
    CqEntry cq;
    int r = ring_sync_call(e, &cq);
    if (r != 0) {
        errno = (r < 0) ? -r : ECONNREFUSED;
        return -1;
    }
    g_fd_table[sockfd].handle = (uint64_t)cq.value;
    return 0;
}

extern "C" int listen(int sockfd, int backlog) {
    (void)backlog;
    if (sockfd < 0 || sockfd >= MAX_FD || !g_fd_table[sockfd].used) { errno = EBADF; return -1; }
    return 0;
}

extern "C" int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    (void)addr; (void)addrlen;
    if (sockfd < 0 || sockfd >= MAX_FD || !g_fd_table[sockfd].used) { errno = EBADF; return -1; }
    return socket(AF_UNIX, SOCK_STREAM, 0);
}

extern "C" long send(int sockfd, const void *buf, size_t len, int flags) {
    (void)flags;
    return (long)write(sockfd, buf, len);
}

extern "C" long recv(int sockfd, void *buf, size_t len, int flags) {
    (void)flags;
    return (long)read(sockfd, buf, len);
}

// ── Poll & Select (§6.1 OP_POLL, §7.3, §9 M2) ─────────────────────────────
struct KernelPollFd {
    uint64_t handle;
    uint16_t events;
    uint16_t revents;
    uint32_t _pad;
};

extern "C" int poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    if (!fds && nfds > 0) { errno = EFAULT; return -1; }
    if (nfds > 64) { errno = EINVAL; return -1; }

    KernelPollFd kfds[64];
    for (nfds_t i = 0; i < nfds; i++) {
        kfds[i].handle  = (fds[i].fd >= 0 && fds[i].fd < MAX_FD && g_fd_table[fds[i].fd].used)
                           ? g_fd_table[fds[i].fd].handle : 0;
        kfds[i].events  = (uint16_t)fds[i].events;
        kfds[i].revents = 0;
        kfds[i]._pad    = 0;
    }

    SqEntry e = {};
    e.opcode    = OP_POLL;
    e.arg0      = (uint64_t)kfds;
    e.arg1      = nfds;
    e.arg2      = (timeout >= 0) ? (uint64_t)timeout * 1000000ULL : 0;
    CqEntry cq;
    int r = ring_sync_call(e, &cq);
    if (r < 0) { errno = -r; return -1; }

    for (nfds_t i = 0; i < nfds; i++) {
        fds[i].revents = (short)kfds[i].revents;
    }
    return (int)cq.value;
}

extern "C" int select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, struct timeval *timeout) {
    (void)exceptfds;
    struct pollfd pfds[64];
    nfds_t pcount = 0;
    int fd_map[64];

    for (int fd = 0; fd < nfds && fd < 64; fd++) {
        short ev = 0;
        if (readfds && FD_ISSET(fd, readfds)) ev |= POLLIN;
        if (writefds && FD_ISSET(fd, writefds)) ev |= POLLOUT;
        if (ev != 0) {
            pfds[pcount].fd = fd;
            pfds[pcount].events = ev;
            pfds[pcount].revents = 0;
            fd_map[pcount] = fd;
            pcount++;
        }
    }

    int to_ms = timeout ? (int)(timeout->tv_sec * 1000 + timeout->tv_usec / 1000) : -1;
    int r = poll(pfds, pcount, to_ms);
    if (r < 0) return -1;

    if (readfds) FD_ZERO(readfds);
    if (writefds) FD_ZERO(writefds);

    int ready = 0;
    for (nfds_t i = 0; i < pcount; i++) {
        int fd = fd_map[i];
        if (readfds && (pfds[i].revents & POLLIN)) {
            FD_SET(fd, readfds);
            ready++;
        }
        if (writefds && (pfds[i].revents & POLLOUT)) {
            FD_SET(fd, writefds);
            ready++;
        }
    }
    return ready;
}

// ── Startup & auxv ────────────────────────────────────────────────────────
extern "C" int main(int argc, char **argv, char **envp);

extern "C" void __libc_start(const uint64_t *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;

    // Scan auxv
    const uint64_t *p = (const uint64_t *)envp;
    while (*p) p++;
    p++; // past NULL

    uint64_t ring_handle = 0, ring_base = 0;
    for (; p[0] != 0; p += 2) {
        if (p[0] == 0x7001) ring_handle = p[1];
        if (p[0] == 0x7002) ring_base   = p[1];
        if (p[0] == 0x7004) g_timepage  = (const TimePageView *)p[1];
    }

    if (ring_handle && ring_base) {
        ring_init(&g_ring, ring_handle, ring_base);
    }

    // Default descriptors 0, 1, 2 to console
    g_fd_table[0] = { true, 0, true };
    g_fd_table[1] = { true, 0, true };
    g_fd_table[2] = { true, 0, true };

    int ret = main(argc, argv, envp);
    exit(ret);
}
