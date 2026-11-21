// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — kernel clocks (spec 3.3, 3.5). See kclock.h.
// ──────────────────────────────────────────────────────────────────────────
#include <aero/types.h>
#include <aero/console.h>
#include "kclock.h"
#include "timepage.h"
#include "acpi.h"

namespace kclock {

// ── ACPI PM timer ─────────────────────────────────────────────────────────
// A 3.579545 MHz counter, 24 bits wide (32 with FADT TMR_VAL_EXT). Extended to
// 64 bits by accumulating the modular difference of successive reads, which is
// correct as long as it is read at least once per wrap (4.7 s for 24 bits):
// tick() reads it every scheduler tick.
static constexpr u64 PM_TIMER_HZ = 3579545;

static bool s_pm_active = false;    // the monotonic clock is the PM timer
static u16  s_pm_port   = 0;
static u32  s_pm_mask   = 0xFFFFFF;
static u32  s_pm_last   = 0;        // last raw counter value seen
static u64  s_pm_total  = 0;        // ticks since the origin
static u64  s_pm_mult   = 0;        // ns = ticks * s_pm_mult >> 32
static u32  s_pm_lock   = 0;

// Some chipsets return a wrong value on an occasional read. Take three reads
// and keep the middle one (the standard workaround).
static u32 pm_read_raw() {
    u32 v1 = 0, v2 = 0, v3 = 0;
    for (int i = 0; i < 8; i++) {
        v1 = inl(s_pm_port) & s_pm_mask;
        v2 = inl(s_pm_port) & s_pm_mask;
        v3 = inl(s_pm_port) & s_pm_mask;
        bool glitch = (v1 > v2 && v1 < v3) || (v2 > v3 && v2 < v1) || (v3 > v1 && v3 < v2);
        if (!glitch) break;
    }
    return v2;
}

// Ticks since the origin. IRQ-safe: the scheduler tick and TIME_NOW both call it.
static u64 pm_total_now() {
    u64 flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    while (__atomic_exchange_n(&s_pm_lock, 1u, __ATOMIC_ACQUIRE)) pause();
    u32 raw = pm_read_raw();
    s_pm_total += (u32)(raw - s_pm_last) & s_pm_mask;
    s_pm_last = raw;
    u64 t = s_pm_total;
    __atomic_store_n(&s_pm_lock, 0u, __ATOMIC_RELEASE);
    if (flags & (1ULL << 9)) __asm__ volatile("sti" ::: "memory");
    return t;
}

// ── CMOS RTC (spec 3.5) ───────────────────────────────────────────────────
static u8 cmos_read(u8 reg) {
    outb(0x70, reg);            // bit 7 (NMI disable) deliberately left clear
    return inb(0x71);
}

struct RtcRaw { u8 sec, min, hour, day, mon, year, century, regb; };

static bool rtc_update_in_progress_wait() {
    for (u32 n = 0; n < 1000000; n++)
        if (!(cmos_read(0x0A) & 0x80)) return true;
    return false;
}

static RtcRaw rtc_sample(u8 century_reg) {
    RtcRaw r;
    r.sec  = cmos_read(0x00);  r.min = cmos_read(0x02);  r.hour = cmos_read(0x04);
    r.day  = cmos_read(0x07);  r.mon = cmos_read(0x08);  r.year = cmos_read(0x09);
    r.century = century_reg ? cmos_read(century_reg) : 0;
    r.regb = cmos_read(0x0B);
    return r;
}

// Wait for update-in-progress to clear, read, and repeat until two reads match
// (an update can start between the wait and the reads).
static bool rtc_read_raw(u8 century_reg, RtcRaw &out) {
    for (int attempt = 0; attempt < 10; attempt++) {
        if (!rtc_update_in_progress_wait()) return false;
        RtcRaw a = rtc_sample(century_reg);
        if (!rtc_update_in_progress_wait()) return false;
        RtcRaw b = rtc_sample(century_reg);
        if (__builtin_memcmp(&a, &b, sizeof(a)) == 0) { out = b; return true; }
    }
    return false;
}

// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
static i64 days_from_civil(i64 y, i64 m, i64 d) {
    y -= (m <= 2);
    i64 era = (y >= 0 ? y : y - 399) / 400;
    i64 yoe = y - era * 400;
    i64 doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    i64 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

struct WallTime { u32 year, mon, day, hour, min, sec; u64 unix_s; };

static bool rtc_read(u8 century_reg, WallTime &wt) {
    RtcRaw r;
    if (!rtc_read_raw(century_reg, r)) return false;

    bool binary = r.regb & 0x04;        // status register B bit 2: binary, else BCD
    bool h24    = r.regb & 0x02;        // bit 1: 24-hour mode, else 12-hour
    auto dec = [&](u8 v) -> u32 { return binary ? v : (u32)((v & 0x0F) + (v >> 4) * 10); };

    bool pm = !h24 && (r.hour & 0x80);  // in 12-hour mode the top bit of the hour is PM
    u32 hour = dec(r.hour & 0x7F);
    if (!h24) { hour %= 12; if (pm) hour += 12; }

    u32 century = 20;                   // spec: century from the FADT register, else 20xx
    if (century_reg && r.century) {
        u32 c = dec(r.century);
        if (c >= 19 && c <= 21) century = c;   // ignore a register that holds junk
    }
    u32 year = century * 100 + dec(r.year);
    u32 mon = dec(r.mon), day = dec(r.day), min = dec(r.min), sec = dec(r.sec);

    if (mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 60 ||
        year < 1970 || year > 2199)
        return false;

    wt.year = year; wt.mon = mon; wt.day = day; wt.hour = hour; wt.min = min; wt.sec = sec;
    i64 days = days_from_civil(year, mon, day);
    wt.unix_s = (u64)days * 86400 + hour * 3600 + min * 60 + sec;
    return true;
}

// ── Public state ──────────────────────────────────────────────────────────
static u64 s_wall_origin_ns = 0;

static void put2(char *&p, u32 v) { *p++ = (char)('0' + (v / 10) % 10); *p++ = (char)('0' + v % 10); }

void init(u64 tsc_hz, bool tsc_unstable) {
    const FadtInfo &fa = acpi::fadt();

    // ── Monotonic clock source ────────────────────────────────────────────
    bool pm_ok = false;
    if (fa.pm_tmr_port) {
        s_pm_port = fa.pm_tmr_port;
        s_pm_mask = fa.pm_tmr_32bit ? 0xFFFFFFFFu : 0xFFFFFFu;
        // Sanity check: the counter must be advancing.
        u32 a = pm_read_raw();
        u64 t0 = rdtsc(), span = tsc_hz ? tsc_hz / 1000 : 1000000;   // ~1 ms
        while (rdtsc() - t0 < span) pause();
        u32 b = pm_read_raw();
        u32 delta = (b - a) & s_pm_mask;
        pm_ok = (delta != 0) && (delta < (s_pm_mask >> 1));
        if (!pm_ok)
            console::printf("[clock] WARNING: ACPI PM timer at port 0x%x is not advancing\n", s_pm_port);
    }

    if (tsc_unstable) {
        if (pm_ok) {
            s_pm_last   = pm_read_raw();
            s_pm_total  = 0;
            s_pm_mult   = (1000000000ULL << 32) / PM_TIMER_HZ;   // fits in a u64
            s_pm_active = true;
            console::printf("[clock] TSC unstable: monotonic clock is the ACPI PM timer "
                            "(port 0x%x, %u-bit)\n", s_pm_port, fa.pm_tmr_32bit ? 32u : 24u);
        } else {
            console::puts("[clock] WARNING: TSC unstable and no usable ACPI PM timer; "
                          "monotonic clock falls back to the TSC (HPET fallback not implemented)\n");
        }
    } else {
        console::puts("[clock] monotonic clock: TSC\n");
    }

    // ── Wall clock origin from the RTC ────────────────────────────────────
    s_wall_origin_ns = 0;
    if (fa.no_cmos_rtc) {
        console::puts("[clock] FADT reports no CMOS RTC; wall clock counts from boot\n");
        return;
    }
    WallTime wt;
    if (rtc_read(fa.century_reg, wt)) {
        s_wall_origin_ns = wt.unix_s * 1000000000ULL;
        char buf[24], *p = buf;
        put2(p, wt.year / 100); put2(p, wt.year % 100); *p++ = '-'; put2(p, wt.mon); *p++ = '-';
        put2(p, wt.day); *p++ = ' '; put2(p, wt.hour); *p++ = ':'; put2(p, wt.min); *p++ = ':';
        put2(p, wt.sec); *p = 0;
        console::printf("[clock] RTC %s (assumed UTC)\n", buf);
    } else {
        console::puts("[clock] WARNING: could not read a valid RTC time; wall clock counts from boot\n");
    }
}

u64 wall_origin_ns() { return s_wall_origin_ns; }

void tick() {
    if (s_pm_active) (void)pm_total_now();
}

u64 mono_ns() {
    if (s_pm_active)
        return (u64)(((unsigned __int128)pm_total_now() * s_pm_mult) >> 32);
    return timepage::mono_ns();
}

u64 wall_ns() { return s_wall_origin_ns + mono_ns(); }

} // namespace kclock
