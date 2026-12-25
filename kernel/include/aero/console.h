// ──────────────────────────────────────────────────────────────────────────
// AeroBSD — early console (serial + framebuffer)
// Spec §1.7
// ──────────────────────────────────────────────────────────────────────────
#pragma once
#include <aero/types.h>

namespace console {

void init_serial();
void init_framebuffer(u64 phys, u32 w, u32 h, u32 stride_px, u32 format);
bool fb_info(u64 *phys, u64 *bytes, u32 *w, u32 *h, u32 *stride_px, u32 *format);
void fb_handoff_to_user();

void putc(char c);
void puts(const char *s);
void printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void hex64(u64 v);
void hex32(u32 v);

// Panic output goes to both serial and framebuffer
[[noreturn]] void panic(const char *msg, const char *file, int line);

// True once some CPU has entered panic(). Stop-IPI and NMI handlers use it to
// halt instead of printing.
bool panic_in_progress();

} // namespace console

#define KPANIC(msg)  console::panic(msg, __FILE__, __LINE__)
#define KASSERT(cond) do { if (UNLIKELY(!(cond))) KPANIC("assertion failed: " #cond); } while(0)
