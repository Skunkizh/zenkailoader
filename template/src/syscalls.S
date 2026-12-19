# Copyright 2026 MalDev Academy (converted from MASM to GAS for mingw)
# WhisperLoader - Licensed under the Apache License, Version 2.0

    .data
    .globl wSystemCallNumber
    .align 4
wSystemCallNumber:
    .long 0

    .globl qSyscallInsAdress
    .align 8
qSyscallInsAdress:
    .quad 0

    .text
    .globl SetSSn
SetSSn:
    movl %ecx, wSystemCallNumber(%rip)
    movq %rdx, qSyscallInsAdress(%rip)
    ret

    .globl RunSyscall
RunSyscall:
    movq %rcx, %r10
    movl wSystemCallNumber(%rip), %eax
    jmp *qSyscallInsAdress(%rip)
    ret
