// Copyright 2026 MalDev Academy
// WhisperLoader - Licensed under the Apache License, Version 2.0 (the "License")
// https://github.com/Maldev-Academy/WhisperLoader

#ifndef INDIRECT_SYSCALLING_H
#define INDIRECT_SYSCALLING_H

#include <windows.h>

typedef struct _NT_SYSCALL
{
    DWORD dwSSn;                            // Syscall number
    PVOID pSyscallAddress;                  // Syscall address
    PVOID pSyscallInstAddress;              // Address of a 'syscall' instruction in ntdll.dll/win32u.dll

} NT_SYSCALL, * PNT_SYSCALL;

// ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++

// Located in InitializeSyscalls.asm
extern VOID SetSSn(IN DWORD dwSSn, IN PVOID pSyscallInstAddress);
extern NTSTATUS RunSyscall(ULONG_PTR uArg0, ...);
extern NTSTATUS RunSyscallLocal(ULONG_PTR uArg0, ...);

// ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++

#define INITIALIZE_SYSCALL(SyscallEntry)    (SetSSn((DWORD)SyscallEntry.dwSSn, (PVOID)SyscallEntry.pSyscallInstAddress))
#define INVOKE_SYSCALL(a0, ...)             (RunSyscall((ULONG_PTR)(a0), ##__VA_ARGS__))
#define INVOKE_SYSCALL_LOCAL(a0, ...)       (RunSyscallLocal((ULONG_PTR)(a0), ##__VA_ARGS__))

// ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++


#ifdef __cplusplus
extern "C" {
#endif

    BOOL InitializeIndirectSyscall(IN DWORD64 dwSyscallNameHash, OUT PNT_SYSCALL pInitializedSyscall);

#ifdef __cplusplus
}
#endif


#endif // !INDIRECT_SYSCALLING_H
