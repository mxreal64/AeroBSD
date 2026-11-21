.text
.globl _start
_start:
    xorl  %ebp, %ebp
    movq  %rsp, %rdi
    andq  $-16, %rsp
    call  __libc_start
    ud2
