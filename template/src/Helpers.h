#ifndef ZENKAI_HELPERS_H
#define ZENKAI_HELPERS_H

#include <windows.h>

void  SecureZero(void* p, size_t n);
void  ZenkaiSleep(void);
BOOL  ZenkaiRunHelpers(void);
BOOL  ZenkaiUnhookNtdll(void);
BOOL  ZenkaiGetImagePath(PWSTR pwszOut, SIZE_T sOutChars);
BOOL  ZenkaiGetModulePath(HMODULE hModule, PWSTR pwszOut, SIZE_T sOutChars);

#endif
