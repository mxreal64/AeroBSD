// ──────────────────────────────────────────────────────────────────────────
// AeroBSD kernel — core type definitions
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

// ── Primitive types ───────────────────────────────────────────────────────
using u8  = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i8  = int8_t;
using i16 = int16_t;
using i32 = int32_t;
using i64 = int64_t;
using usize  = size_t;
using isize  = ptrdiff_t;
using uintptr = uintptr_t;
using paddr_t = u64;   // physical address
using vaddr_t = u64;   // virtual address

// ── Physical/virtual address constants ───────────────────────────────────
static constexpr vaddr_t DIRECT_MAP_BASE    = 0xFFFF800000000000ULL;
static constexpr vaddr_t MMIO_BASE          = 0xFFFFC00000000000ULL;
static constexpr vaddr_t KSTACK_BASE        = 0xFFFFC80000000000ULL;
static constexpr vaddr_t PERCPU_BASE        = 0xFFFFD00000000000ULL;
static constexpr vaddr_t FRAMETABLE_BASE    = 0xFFFFD80000000000ULL;
static constexpr vaddr_t KVMALLOC_BASE      = 0xFFFFE00000000000ULL;
static constexpr vaddr_t CPU_ENTRY_BASE     = 0xFFFFFE0000000000ULL;
static constexpr vaddr_t KERNEL_IMAGE_BASE  = 0xFFFFFFFF80000000ULL;

static constexpr usize PAGE_SIZE = 4096;
static constexpr usize HUGE_PAGE = 2 * 1024 * 1024;
static constexpr usize GIGA_PAGE = 1024 * 1024 * 1024;
static constexpr usize KERNEL_STACK_SIZE = 16 * 1024;

// ── Physical address helpers ──────────────────────────────────────────────
[[nodiscard]] static inline vaddr_t phys_to_virt(paddr_t pa) {
    return pa + DIRECT_MAP_BASE;
}
[[nodiscard]] static inline paddr_t virt_to_phys(vaddr_t va) {
    return va - DIRECT_MAP_BASE;
}

// ── Compiler helpers ──────────────────────────────────────────────────────
#define LIKELY(x)    __builtin_expect(!!(x), 1)
#define UNLIKELY(x)  __builtin_expect(!!(x), 0)
#define UNREACHABLE() __builtin_unreachable()
#define BARRIER()    __asm__ volatile("" ::: "memory")
#define PACKED       __attribute__((packed))
#define NOINLINE     __attribute__((noinline))
#define ALWAYS_INLINE __attribute__((always_inline)) inline

// ── Spectre v1 barrier (§2.8) ─────────────────────────────────────────────
template<typename T>
[[nodiscard]] ALWAYS_INLINE T array_index_nospec(T index, T bound) {
    // Branch-free clamp: returns `index` if index < bound, else 0.
    // mask is all-ones when index < bound and 0 otherwise. The previous form,
    // ~(index - bound) >> 63, was inverted (0 for every in-range index), which made
    // every in-range lookup return slot 0. Callers must still reject index >= bound
    // architecturally; this only stops speculative out-of-bounds use.
    unsigned long long i = (unsigned long long)index;
    unsigned long long b = (unsigned long long)bound;
    unsigned long long mask = (unsigned long long)(~(long long)(i | (b - 1 - i)) >> 63);
    return (T)(i & mask);
}

// ── I/O port access ───────────────────────────────────────────────────────
ALWAYS_INLINE u8  inb(u16 port) { u8  v; __asm__ volatile("inb %1,%0":"=a"(v):"Nd"(port)); return v; }
ALWAYS_INLINE u16 inw(u16 port) { u16 v; __asm__ volatile("inw %1,%0":"=a"(v):"Nd"(port)); return v; }
ALWAYS_INLINE u32 inl(u16 port) { u32 v; __asm__ volatile("inl %1,%0":"=a"(v):"Nd"(port)); return v; }
ALWAYS_INLINE void outb(u16 port, u8  v) { __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port)); }
ALWAYS_INLINE void outw(u16 port, u16 v) { __asm__ volatile("outw %0,%1"::"a"(v),"Nd"(port)); }
ALWAYS_INLINE void outl(u16 port, u32 v) { __asm__ volatile("outl %0,%1"::"a"(v),"Nd"(port)); }
ALWAYS_INLINE void io_wait() { outb(0x80, 0); }

// ── MSR access ───────────────────────────────────────────────────────────
ALWAYS_INLINE u64 rdmsr(u32 msr) {
    u32 lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((u64)hi << 32) | lo;
}
ALWAYS_INLINE void wrmsr(u32 msr, u64 val) {
    __asm__ volatile("wrmsr" :: "c"(msr), "a"((u32)val), "d"((u32)(val >> 32)));
}
ALWAYS_INLINE u64 rdtsc() {
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}
ALWAYS_INLINE void lfence()  { __asm__ volatile("lfence" ::: "memory"); }
ALWAYS_INLINE void sfence()  { __asm__ volatile("sfence" ::: "memory"); }
ALWAYS_INLINE void mfence()  { __asm__ volatile("mfence" ::: "memory"); }
ALWAYS_INLINE void pause()   { __asm__ volatile("pause" ::: "memory"); }
ALWAYS_INLINE void stac()    { __asm__ volatile("stac" ::: "memory"); }
ALWAYS_INLINE void clac()    { __asm__ volatile("clac" ::: "memory"); }
ALWAYS_INLINE void cli()     { __asm__ volatile("cli"); }
ALWAYS_INLINE void sti()     { __asm__ volatile("sti"); }

// ── CR read/write ────────────────────────────────────────────────────────
ALWAYS_INLINE u64 read_cr0()  { u64 v; __asm__("mov %%cr0,%0":"=r"(v)); return v; }
ALWAYS_INLINE u64 read_cr2()  { u64 v; __asm__("mov %%cr2,%0":"=r"(v)); return v; }
ALWAYS_INLINE u64 read_cr3()  { u64 v; __asm__("mov %%cr3,%0":"=r"(v)); return v; }
ALWAYS_INLINE u64 read_cr4()  { u64 v; __asm__("mov %%cr4,%0":"=r"(v)); return v; }
ALWAYS_INLINE void write_cr0(u64 v) { __asm__("mov %0,%%cr0"::"r"(v)); }
ALWAYS_INLINE void write_cr3(u64 v) { __asm__("mov %0,%%cr3"::"r"(v)); }
ALWAYS_INLINE void write_cr4(u64 v) { __asm__("mov %0,%%cr4"::"r"(v)); }
ALWAYS_INLINE void write_gsbase(u64 v) { wrmsr(0xC0000101, v); }
ALWAYS_INLINE void write_kernelgsbase(u64 v) { wrmsr(0xC0000102, v); }
ALWAYS_INLINE u64 read_gsbase()  { return rdmsr(0xC0000101); }
ALWAYS_INLINE void wrgsbase(u64 v) {
    __asm__ volatile("wrgsbase %0" :: "r"(v) : "memory");
}

// ── Spinlock ──────────────────────────────────────────────────────────────
struct Spinlock {
    unsigned char flag = 0;
    void lock()   { while (__atomic_test_and_set(&flag, __ATOMIC_ACQUIRE)) pause(); }
    void unlock() { __atomic_clear(&flag, __ATOMIC_RELEASE); }
    [[nodiscard]] bool try_lock() {
        return !__atomic_test_and_set(&flag, __ATOMIC_ACQUIRE);
    }
};

struct IrqSpinlock {
    Spinlock inner;
    [[nodiscard]] ALWAYS_INLINE u64 lock() {
        u64 f;
        __asm__ volatile("pushfq; popq %0; cli" : "=r"(f) :: "memory");
        inner.lock();
        return f;
    }
    ALWAYS_INLINE void unlock(u64 f) {
        inner.unlock();
        if (f & (1ULL << 9)) __asm__ volatile("sti" ::: "memory");
    }
};

struct IrqSpinlockGuard {
    IrqSpinlock &lock;
    u64 flags;
    explicit IrqSpinlockGuard(IrqSpinlock &l) : lock(l), flags(l.lock()) {}
    ~IrqSpinlockGuard() { lock.unlock(flags); }
};

// ── Minimal result type ───────────────────────────────────────────────────
enum class Err : i32 {
    OK       =  0,
    PERM     = -1,
    NOENT    = -2,
    NOMEM    = -12,
    FAULT    = -14,
    BUSY     = -16,
    EXIST    = -17,
    INVAL    = -22,
    RANGE    = -34,
    NOTSUP   = -45,
    PIPE     = -32,
    IO       = -5,
    BADF     = -9,
    NOSYS    = -78,   // FreeBSD ENOSYS
    TIMEDOUT = -60,
    EBUSY    = -16,
};

template<typename T>
struct Result {
    union { T val; i32 err; };
    bool ok;
    static Result Ok(T v)  { Result r; r.val = v; r.ok = true; return r; }
    static Result Fail(Err e) { Result r; r.err = (i32)e; r.ok = false; return r; }
    explicit operator bool() const { return ok; }
    T& operator*() { return val; }
    i32 error() const { return err; }
};

template<>
struct Result<void> {
    i32 err;
    bool ok;
    static Result Ok() { Result r; r.err = 0; r.ok = true; return r; }
    static Result Fail(Err e) { Result r; r.err = (i32)e; r.ok = false; return r; }
    explicit operator bool() const { return ok; }
    i32 error() const { return err; }
};

// ── Slices (§2.4 RuntimeSlice analogue for internal kernel use) ───────────
template<typename T>
struct Span {
    T* ptr;
    usize len;
    Span() : ptr(nullptr), len(0) {}
    Span(T* p, usize n) : ptr(p), len(n) {}
    T& operator[](usize i) { return ptr[i]; }  // no bounds check — internal
    T* begin() { return ptr; }
    T* end()   { return ptr + len; }
    usize size() const { return len; }
    bool empty() const { return len == 0; }
};
