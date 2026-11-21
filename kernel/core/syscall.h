#pragma once
// syscall.h — dispatch declarations referenced from entry.S extern symbols
#include <aero/types.h>
struct SyscallFrame;
struct ExceptionFrame;
struct IrqFrame;
extern "C" u64 syscall_dispatch(SyscallFrame *f);
extern "C" void exception_dispatch(ExceptionFrame *f);
extern "C" void irq_dispatch(IrqFrame *f);
extern "C" void nmi_dispatch(void *frame, u64 saved_gs_base);
