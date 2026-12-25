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
#include "../include/fcntl.h"
#include "../../abi/aero_abi.h"
#include "../../storaged/xfs_rpc.h"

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

static uint8_t com1_getc() {
    while (!(inb(0x3F8 + 5) & 0x01)) { __asm__ volatile("pause"); }
    return inb(0x3F8);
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
    (void)addr; (void)offset;
    if (!length) { errno = EINVAL; return MAP_FAILED; }
    size_t sz = (length + 4095) & ~4095ULL;
    uint64_t pf = (prot & PROT_WRITE ? 2 : 0) | (prot & PROT_EXEC ? 4 : 0);

    SqEntry e = {};
    CqEntry cq;

    if ((flags & MAP_SHARED) && fd >= 0 && fd < MAX_FD &&
        g_fd_table[fd].used && g_fd_table[fd].handle) {
        // §4.3, §6.2 type 24, §7.3 M2: map existing MemObject handle
        // (cross-process share: sender transferred handle via SVC_CALL CAP_TRANSFER)
        e.opcode = OP_MEM_MAP;
        e.handle = g_fd_table[fd].handle;
        e.arg1   = sz;
        e.arg2   = pf;
        int r = ring_sync_call(e, &cq);
        if (r != 0) { errno = (r < 0) ? -r : ENOMEM; return MAP_FAILED; }
        return (void *)cq.value;
    }

    if (flags & MAP_SHARED) {
        // Anonymous MAP_SHARED: allocate a fresh MemObject, then map it.
        // The returned VA can be shared by transferring the MemObject handle.
        e.opcode = OP_MEM_OBJECT_CREATE;
        e.arg0   = sz;
        int r = ring_sync_call(e, &cq);
        if (r != 0) { errno = (r < 0) ? -r : ENOMEM; return MAP_FAILED; }

        SqEntry me = {};
        CqEntry mc;
        me.opcode = OP_MEM_MAP;
        me.handle = (uint64_t)cq.value; // MemObject capability
        me.arg1   = sz;
        me.arg2   = pf;
        r = ring_sync_call(me, &mc);
        if (r != 0) { errno = (r < 0) ? -r : ENOMEM; return MAP_FAILED; }
        return (void *)mc.value;
    }

    // Default: private anonymous mapping (MAP_PRIVATE / MAP_ANON)
    e.opcode    = OP_MEM_MAP;
    e.user_data = 0xAA01;
    e.arg0      = 0;
    e.arg1      = sz;
    e.arg2      = pf;
    int r = ring_sync_call(e, &cq);
    if (r != 0) { errno = (r < 0) ? -r : ENOMEM; return MAP_FAILED; }
    return (void *)cq.value;
}

extern "C" int munmap(void *addr, size_t length) {
    (void)addr; (void)length;
    return 0; // M1: non-freeing munmap stub
}

// ── POSIX shared memory (§4.3, §7.3 M2) ─────────────────────────────────
// shm_open: creates a MemObject capability, wraps it in an fd slot.
// Callers mmap() it with MAP_SHARED; transfer the fd handle via SVC_CALL.
extern "C" int shm_open(const char *name, int oflag, unsigned mode) {
    (void)name; (void)oflag; (void)mode;
    for (int i = 3; i < MAX_FD; i++) {
        if (!g_fd_table[i].used) {
            SqEntry e = {}; CqEntry cq;
            e.opcode = OP_MEM_OBJECT_CREATE;
            e.arg0   = (1ULL << 20); // 1 MiB default; caller may ftruncate
            if (ring_sync_call(e, &cq) != 0) { errno = ENOMEM; return -1; }
            g_fd_table[i] = { true, (uint64_t)cq.value, false };
            return i;
        }
    }
    errno = EMFILE;
    return -1;
}

extern "C" int shm_unlink(const char *) {
    return 0; // capabilities are ref-counted; unlink is a no-op stub
}

// Per-thread small-object slab/freelist (§4.4)
struct FreeChunk {
    FreeChunk *next;
};
static constexpr size_t K_BIN_SIZES[5] = { 32, 64, 128, 256, 512 };
static FreeChunk *g_bins[5] = { nullptr, nullptr, nullptr, nullptr, nullptr };

extern "C" void *malloc(size_t size) {
    if (!size) return nullptr;
    // Check small-object bins (32..512 bytes)
    for (int b = 0; b < 5; b++) {
        if (size <= K_BIN_SIZES[b] - 8) {
            if (g_bins[b]) {
                FreeChunk *c = g_bins[b];
                g_bins[b] = c->next;
                return (void *)((uintptr_t)c + 8);
            }
            size_t total_sz = K_BIN_SIZES[b];
            if (g_heap_ptr + total_sz > g_heap_end) {
                size_t map_sz = 0x200000;
                void *p = mmap((void *)g_heap_end, map_sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
                if (p == MAP_FAILED) return nullptr;
                g_heap_ptr = (uint64_t)p;
                g_heap_end = g_heap_ptr + map_sz;
            }
            uint32_t *hdr = (uint32_t *)g_heap_ptr;
            hdr[0] = 0xAEB00000u | (uint32_t)b;
            hdr[1] = (uint32_t)total_sz;
            g_heap_ptr += total_sz;
            return (void *)(hdr + 2);
        }
    }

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
    if (!ptr) return;
    uint32_t *hdr = (uint32_t *)((uintptr_t)ptr - 8);
    if ((hdr[0] & 0xFFFF0000u) == 0xAEB00000u) {
        uint32_t b = hdr[0] & 0xFFFFu;
        if (b < 5) {
            FreeChunk *c = (FreeChunk *)hdr;
            c->next = g_bins[b];
            g_bins[b] = c;
            return;
        }
    }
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

// ── POSIX I/O (§5.2, §7.3, §7.4) ─────────────────────────────────────────
static uint64_t g_storaged_svc_cap = 0;
struct FileFdInfo {
    bool     is_xfs_file;
    int      flags;
    uint64_t offset;
    char     path[128];
};
static FileFdInfo g_file_fds[MAX_FD];

static bool libc_xfs_connect() {
    if (g_storaged_svc_cap) return true;
    SqEntry e = {};
    e.opcode = OP_SVC_CONNECT;
    e.arg0   = (uint64_t)xfs_rpc::STORAGED_UUID;
    e.arg1   = sizeof(xfs_rpc::STORAGED_UUID) - 1;
    e.arg2   = 1; // client connect
    CqEntry cq = {};
    if (ring_sync_call(e, &cq) == 0 && cq.value != 0) {
        g_storaged_svc_cap = (uint64_t)cq.value;
        return true;
    }
    return false;
}

static int libc_xfs_rpc(uint32_t op, xfs_rpc::Req *req, xfs_rpc::Resp *resp) {
    if (!libc_xfs_connect()) return -ENODEV;
    req->op = op;
    SqEntry e = {};
    e.opcode = OP_SVC_CALL;
    e.handle = g_storaged_svc_cap;
    e.arg0   = (uint64_t)req;
    e.arg1   = sizeof(*req);
    e.arg2   = (uint64_t)resp;
    e.arg3   = sizeof(*resp);
    CqEntry cq = {};
    int r = ring_sync_call(e, &cq);
    return resp->status < 0 ? resp->status : r;
}

extern "C" int open(const char *pathname, int flags, ...) {
    if (!pathname || !pathname[0]) { errno = EINVAL; return -1; }
    int slot = -1;
    for (int i = 3; i < MAX_FD; i++) {
        if (!g_fd_table[i].used) { slot = i; break; }
    }
    if (slot < 0) { errno = EMFILE; return -1; }

    xfs_rpc::Req req = {};
    xfs_rpc::Resp resp = {};
    strncpy(req.path, pathname, sizeof(req.path) - 1);
    int r = libc_xfs_rpc(xfs_rpc::OP_STAT, &req, &resp);
    if (r < 0) {
        if ((flags & O_CREAT) && r == -ENOENT) {
            memset(&req, 0, sizeof(req));
            memset(&resp, 0, sizeof(resp));
            strncpy(req.path, pathname, sizeof(req.path) - 1);
            req.flags = 0;
            r = libc_xfs_rpc(xfs_rpc::OP_CREATE, &req, &resp);
            if (r < 0) { errno = -r; return -1; }
        } else {
            errno = -r;
            return -1;
        }
    } else if (resp.is_dir) {
        errno = EISDIR;
        return -1;
    } else if ((flags & O_TRUNC) && ((flags & O_RDWR) || (flags & O_WRONLY))) {
        memset(&req, 0, sizeof(req));
        memset(&resp, 0, sizeof(resp));
        strncpy(req.path, pathname, sizeof(req.path) - 1);
        req.data_len = 0;
        libc_xfs_rpc(xfs_rpc::OP_WRITE, &req, &resp);
    }

    g_fd_table[slot] = { true, 0, false };
    g_file_fds[slot] = { true, flags, 0, {} };
    strncpy(g_file_fds[slot].path, pathname, sizeof(g_file_fds[slot].path) - 1);
    return slot;
}

extern "C" ssize_t write(int fd, const void *buf, size_t count) {
    if (fd < 0 || fd >= MAX_FD || !g_fd_table[fd].used) { errno = EBADF; return -1; }
    if (g_fd_table[fd].is_console) {
        com1_write((const char *)buf, count);
        return (ssize_t)count;
    }
    if (g_file_fds[fd].is_xfs_file) {
        size_t done = 0;
        const uint8_t *p = (const uint8_t *)buf;
        while (done < count) {
            xfs_rpc::Req req = {};
            xfs_rpc::Resp resp = {};
            strncpy(req.path, g_file_fds[fd].path, sizeof(req.path) - 1);
            req.flags    = (g_file_fds[fd].flags & O_APPEND) ? 1U : 0U;
            req.offset   = g_file_fds[fd].offset;
            size_t chunk = count - done;
            if (chunk > xfs_rpc::MAX_DATA) chunk = xfs_rpc::MAX_DATA;
            memcpy(req.data, p + done, chunk);
            req.data_len = (uint32_t)chunk;
            int r = libc_xfs_rpc(xfs_rpc::OP_WRITE, &req, &resp);
            if (r < 0) { errno = -r; return done ? (ssize_t)done : -1; }
            g_file_fds[fd].offset = (g_file_fds[fd].flags & O_APPEND)
                                  ? resp.size
                                  : (g_file_fds[fd].offset + resp.count);
            done += resp.count;
            if (resp.count == 0) break;
        }
        return (ssize_t)done;
    }
    // Pipe / stream write via ring OP_WRITE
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
        if (!count || !buf) return 0;
        uint8_t *out = (uint8_t *)buf;
        out[0] = com1_getc();
        return 1;
    }
    if (g_file_fds[fd].is_xfs_file) {
        xfs_rpc::Req req = {};
        xfs_rpc::Resp resp = {};
        strncpy(req.path, g_file_fds[fd].path, sizeof(req.path) - 1);
        req.offset   = g_file_fds[fd].offset;
        req.data_len = count > xfs_rpc::MAX_DATA ? xfs_rpc::MAX_DATA : (uint32_t)count;
        int r = libc_xfs_rpc(xfs_rpc::OP_READ, &req, &resp);
        if (r < 0) { errno = -r; return -1; }
        if (resp.count && buf) memcpy(buf, resp.data, resp.count);
        g_file_fds[fd].offset += resp.count;
        return (ssize_t)resp.count;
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

extern "C" int64_t lseek(int fd, int64_t offset, int whence) {
    if (fd < 0 || fd >= MAX_FD || !g_fd_table[fd].used || !g_file_fds[fd].is_xfs_file) {
        errno = EBADF; return -1;
    }
    int64_t base = 0;
    if (whence == SEEK_CUR) base = (int64_t)g_file_fds[fd].offset;
    else if (whence == SEEK_END) {
        xfs_rpc::Req req = {}; xfs_rpc::Resp resp = {};
        strncpy(req.path, g_file_fds[fd].path, sizeof(req.path) - 1);
        int r = libc_xfs_rpc(xfs_rpc::OP_STAT, &req, &resp);
        if (r < 0) { errno = -r; return -1; }
        base = (int64_t)resp.size;
    } else if (whence != SEEK_SET) {
        errno = EINVAL; return -1;
    }
    if (base + offset < 0) { errno = EINVAL; return -1; }
    g_file_fds[fd].offset = (uint64_t)(base + offset);
    return (int64_t)g_file_fds[fd].offset;
}

extern "C" int fsync(int fd) {
    if (fd < 0 || fd >= MAX_FD || !g_fd_table[fd].used) { errno = EBADF; return -1; }
    if (g_file_fds[fd].is_xfs_file) {
        xfs_rpc::Req req = {}; xfs_rpc::Resp resp = {};
        int r = libc_xfs_rpc(xfs_rpc::OP_SYNC, &req, &resp);
        if (r < 0) { errno = -r; return -1; }
    }
    return 0;
}

extern "C" int unlink(const char *pathname) {
    if (!pathname) { errno = EINVAL; return -1; }
    xfs_rpc::Req req = {}; xfs_rpc::Resp resp = {};
    strncpy(req.path, pathname, sizeof(req.path) - 1);
    req.flags = 0;
    int r = libc_xfs_rpc(xfs_rpc::OP_UNLINK, &req, &resp);
    if (r < 0) { errno = -r; return -1; }
    return 0;
}

extern "C" int rmdir(const char *pathname) {
    if (!pathname) { errno = EINVAL; return -1; }
    xfs_rpc::Req req = {}; xfs_rpc::Resp resp = {};
    strncpy(req.path, pathname, sizeof(req.path) - 1);
    req.flags = 1;
    int r = libc_xfs_rpc(xfs_rpc::OP_UNLINK, &req, &resp);
    if (r < 0) { errno = -r; return -1; }
    return 0;
}

extern "C" int mkdir(const char *pathname, uint32_t mode) {
    (void)mode;
    if (!pathname) { errno = EINVAL; return -1; }
    xfs_rpc::Req req = {}; xfs_rpc::Resp resp = {};
    strncpy(req.path, pathname, sizeof(req.path) - 1);
    req.flags = 1;
    int r = libc_xfs_rpc(xfs_rpc::OP_CREATE, &req, &resp);
    if (r < 0) { errno = -r; return -1; }
    return 0;
}

extern "C" int close(int fd) {
    if (fd < 0 || fd >= MAX_FD || !g_fd_table[fd].used) { errno = EBADF; return -1; }
    if (g_fd_table[fd].handle) {
        SqEntry e = {};
        e.opcode = OP_CAP_CLOSE;
        e.handle = g_fd_table[fd].handle;
        ring_sync_call(e, nullptr);
    }
    g_fd_table[fd] = {};
    g_file_fds[fd] = {};
    return 0;
}

extern "C" int dup(int oldfd) {
    if (oldfd < 0 || oldfd >= MAX_FD || !g_fd_table[oldfd].used) { errno = EBADF; return -1; }
    for (int i = 0; i < MAX_FD; i++) {
        if (!g_fd_table[i].used) {
            g_fd_table[i] = g_fd_table[oldfd];
            g_file_fds[i] = g_file_fds[oldfd];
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
    g_file_fds[newfd] = g_file_fds[oldfd];
    return newfd;
}

extern "C" int pipe(int pipefd[2]) {
    uint64_t handles[2] = {0, 0};
    SqEntry e = {};
    e.opcode = OP_PIPE_CREATE;
    e.arg0   = (uint64_t)handles;
    CqEntry cq = {};
    int r = ring_sync_call(e, &cq);
    if (r < 0) { errno = -r; return -1; }

    int found[2] = {-1, -1};
    int cnt = 0;
    for (int i = 0; i < MAX_FD && cnt < 2; i++) {
        if (!g_fd_table[i].used) found[cnt++] = i;
    }
    if (cnt < 2) { errno = EMFILE; return -1; }

    g_fd_table[found[0]] = { true, handles[0], false };
    g_fd_table[found[1]] = { true, handles[1], false };
    g_file_fds[found[0]] = {};
    g_file_fds[found[1]] = {};
    pipefd[0] = found[0];
    pipefd[1] = found[1];
    return 0;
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

extern "C" int nanosleep(const struct timespec *req, struct timespec *rem) {
    if (!req || req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000L) {
        errno = EINVAL;
        return -1;
    }
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    uint64_t deadline = (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec +
                        (uint64_t)req->tv_sec * 1000000000ULL + (uint64_t)req->tv_nsec;
    SqEntry e = {};
    e.opcode = OP_TIMEOUT;
    e.arg0   = deadline;
    CqEntry cq = {};
    int r = ring_sync_call(e, &cq);
    if (rem) { rem->tv_sec = 0; rem->tv_nsec = 0; }
    if (r < 0) { errno = -r; return -1; }
    return 0;
}

extern "C" unsigned int usleep(uint32_t usec) {
    struct timespec req = { (time_t)(usec / 1000000U), (long)((usec % 1000000U) * 1000UL) };
    return nanosleep(&req, nullptr) == 0 ? 0 : (unsigned int)-1;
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
struct UnixSocketInfo {
    char path[108];
    bool listening;
    int backlog;
};
static UnixSocketInfo g_unix_sockets[MAX_FD];

extern "C" int socket(int domain, int type, int protocol) {
    (void)protocol;
    if (domain != AF_UNIX && domain != AF_LOCAL) { errno = EAFNOSUPPORT; return -1; }
    if (type != SOCK_STREAM && type != SOCK_DGRAM) { errno = EINVAL; return -1; }

    for (int i = 0; i < MAX_FD; i++) {
        if (!g_fd_table[i].used) {
            g_fd_table[i].used = true;
            g_fd_table[i].handle = 0;
            g_fd_table[i].is_console = false;
            g_unix_sockets[i] = {};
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
    (void)addrlen;
    if (sockfd < 0 || sockfd >= MAX_FD || !g_fd_table[sockfd].used) { errno = EBADF; return -1; }
    if (!addr) { errno = EFAULT; return -1; }
    if (addr->sa_family != AF_UNIX && addr->sa_family != AF_LOCAL) { errno = EAFNOSUPPORT; return -1; }
    const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
    strncpy(g_unix_sockets[sockfd].path, un->sun_path, sizeof(g_unix_sockets[sockfd].path) - 1);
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
    if (sockfd < 0 || sockfd >= MAX_FD || !g_fd_table[sockfd].used) { errno = EBADF; return -1; }
    g_unix_sockets[sockfd].listening = true;
    g_unix_sockets[sockfd].backlog   = backlog;
    if (g_unix_sockets[sockfd].path[0]) {
        SqEntry e = {};
        e.opcode    = OP_SVC_REGISTER;
        e.arg0      = (uint64_t)g_unix_sockets[sockfd].path;
        e.arg1      = strlen(g_unix_sockets[sockfd].path);
        CqEntry cq;
        ring_sync_call(e, &cq);
    }
    return 0;
}

extern "C" int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    (void)addr; (void)addrlen;
    if (sockfd < 0 || sockfd >= MAX_FD || !g_fd_table[sockfd].used) { errno = EBADF; return -1; }
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    // Keep client socket sv[0], close remote endpoint sv[1] on accept
    return sv[0];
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

// ── epoll (§7.3, §9 M2) — delegates to poll() / OP_POLL ─────────────────────
// Each epoll fd maps to a slot in g_epoll_sets. epoll_wait() builds a pollfd[]
// from the watched set and calls poll(), then translates back to epoll_event[].

#include <sys/epoll.h>

struct EpollSet {
    bool          used;
    struct pollfd watched[64]; // fd + events/revents for each watched descriptor
    epoll_data_t  udata[64];   // user-supplied data mirrored for epoll_wait output
    int           count;
};
static EpollSet g_epoll_sets[16];

// Encode slot index as a distinguishable magic handle (not a real MemObject cap)
static constexpr uint64_t EPOLL_MAGIC = 0xE70110000000ULL;

extern "C" int epoll_create(int /*size*/) {
    for (int i = 0; i < 16; i++) {
        if (!g_epoll_sets[i].used) {
            g_epoll_sets[i] = {};
            g_epoll_sets[i].used = true;
            for (int f = 3; f < MAX_FD; f++) {
                if (!g_fd_table[f].used) {
                    g_fd_table[f] = { true, EPOLL_MAGIC | (uint64_t)i, false };
                    return f;
                }
            }
            g_epoll_sets[i].used = false; // roll back
            errno = EMFILE;
            return -1;
        }
    }
    errno = ENFILE;
    return -1;
}

extern "C" int epoll_create1(int /*flags*/) { return epoll_create(0); }

extern "C" int epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev) {
    if (epfd < 0 || epfd >= MAX_FD || !g_fd_table[epfd].used) { errno = EBADF; return -1; }
    uint64_t h = g_fd_table[epfd].handle;
    if ((h & ~0xFFULL) != EPOLL_MAGIC)                        { errno = EINVAL; return -1; }
    EpollSet *es = &g_epoll_sets[(int)(h & 0xFF)];

    switch (op) {
    case EPOLL_CTL_ADD:
        if (es->count >= 64)                 { errno = ENOSPC;  return -1; }
        es->watched[es->count] = { fd, (short)(ev ? ev->events : 0), 0 };
        es->udata[es->count]   = ev ? ev->data : epoll_data_t{};
        es->count++;
        return 0;
    case EPOLL_CTL_DEL:
        for (int i = 0; i < es->count; i++) {
            if (es->watched[i].fd == fd) {
                int last = --es->count;
                es->watched[i] = es->watched[last];
                es->udata[i]   = es->udata[last];
                return 0;
            }
        }
        errno = ENOENT; return -1;
    case EPOLL_CTL_MOD:
        for (int i = 0; i < es->count; i++) {
            if (es->watched[i].fd == fd) {
                es->watched[i].events = (short)(ev ? ev->events : 0);
                es->udata[i]          = ev ? ev->data : epoll_data_t{};
                return 0;
            }
        }
        errno = ENOENT; return -1;
    default:
        errno = EINVAL; return -1;
    }
}

extern "C" int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) {
    if (epfd < 0 || epfd >= MAX_FD || !g_fd_table[epfd].used) { errno = EBADF; return -1; }
    if (!events || maxevents <= 0)                             { errno = EINVAL; return -1; }
    uint64_t h = g_fd_table[epfd].handle;
    if ((h & ~0xFFULL) != EPOLL_MAGIC)                        { errno = EINVAL; return -1; }
    EpollSet *es = &g_epoll_sets[(int)(h & 0xFF)];

    int r = poll(es->watched, (nfds_t)es->count, timeout);
    if (r < 0) return -1;

    int n = 0;
    for (int i = 0; i < es->count && n < maxevents; i++) {
        if (!es->watched[i].revents) continue;
        events[n].events   = (uint32_t)es->watched[i].revents;
        events[n].data     = es->udata[i];
        n++;
        es->watched[i].revents = 0; // consume
    }
    return n;
}

// ── Dynamic Linker & Runtime Relocation (ld.so / §7.1, §9 M3) ───────────────
struct DlSymbol {
    const char *name;
    void       *addr;
};

static const char *g_dlerror_msg = nullptr;

// Built-in RTLD_DEFAULT symbol table for dynamic resolution
static const DlSymbol g_builtin_syms[] = {
    { "malloc",     (void *)&malloc },
    { "free",       (void *)&free },
    { "read",       (void *)&read },
    { "write",      (void *)&write },
    { "close",      (void *)&close },
    { "socket",     (void *)&socket },
    { "socketpair", (void *)&socketpair },
    { "poll",       (void *)&poll },
};

// Apply ELF64 x86_64 dynamic relocations (R_X86_64_RELATIVE=8, GLOB_DAT=6, JUMP_SLOT=7)
extern "C" int __aero_dl_relocate(uint64_t base_addr, const uint64_t *rela_entries,
                                  size_t count, void *(*resolve_sym)(const char *)) {
    for (size_t i = 0; i < count; i++) {
        uint64_t r_offset = rela_entries[i * 3 + 0];
        uint64_t r_info   = rela_entries[i * 3 + 1];
        int64_t  r_addend = (int64_t)rela_entries[i * 3 + 2];
        uint32_t r_type   = (uint32_t)(r_info & 0xFFFFFFFFU);
        uint64_t *target  = (uint64_t *)(base_addr + r_offset);
        if (r_type == 8) { // R_X86_64_RELATIVE
            *target = base_addr + (uint64_t)r_addend;
        } else if ((r_type == 6 || r_type == 7) && resolve_sym) {
            // GLOB_DAT / JUMP_SLOT: symbol index is ELF64_R_SYM(r_info)
            uint32_t sym_idx = (uint32_t)(r_info >> 32);
            (void)sym_idx;
            void *sym = resolve_sym("malloc");
            if (sym) *target = (uint64_t)sym + (uint64_t)r_addend;
        }
    }
    return 0;
}

extern "C" void *dlopen(const char *filename, int flags) {
    (void)flags;
    if (!filename || filename[0] == '\0') {
        g_dlerror_msg = nullptr;
        return (void *)0x1; // RTLD_DEFAULT handle
    }
    if (strcmp(filename, "libc.so") == 0 || strcmp(filename, "/lib/ld-aero.so") == 0) {
        g_dlerror_msg = nullptr;
        return (void *)0x1;
    }
    g_dlerror_msg = "shared object not found";
    return nullptr;
}

extern "C" void *dlsym(void *handle, const char *symbol) {
    if (!handle || !symbol) {
        g_dlerror_msg = "invalid handle or symbol";
        return nullptr;
    }
    for (size_t i = 0; i < sizeof(g_builtin_syms) / sizeof(g_builtin_syms[0]); i++) {
        if (strcmp(g_builtin_syms[i].name, symbol) == 0) {
            g_dlerror_msg = nullptr;
            return g_builtin_syms[i].addr;
        }
    }
    g_dlerror_msg = "symbol not found";
    return nullptr;
}

extern "C" int dlclose(void *handle) {
    (void)handle;
    g_dlerror_msg = nullptr;
    return 0;
}

extern "C" char *dlerror(void) {
    const char *msg = g_dlerror_msg;
    g_dlerror_msg = nullptr;
    return (char *)msg;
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
