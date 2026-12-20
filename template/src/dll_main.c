// DLL entry point. DllMain stays inert (no loader-lock work); each export runs
// the full Grandparent -> Writer -> Flipper pipeline once against loader.exe.
#include "Common.h"

static HMODULE g_hSelfModule = NULL;

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    (VOID)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH)
        g_hSelfModule = (HMODULE)hinstDLL;
    return TRUE;
}

// "C:\dir\loader.dll" -> "C:\dir\loader.exe"
static void DeriveExePath(LPCWSTR pwszDllPath, PWSTR pwszOut, SIZE_T sOutChars)
{
    WCHAR wszTmp[MAX_PATH + 4] = { 0 };
    int   i = 0, iDot = -1;

    wcscpy(wszTmp, pwszDllPath);
    for (i = (int)wcslen(wszTmp) - 1; i >= 0; i--)
    {
        if (wszTmp[i] == L'\\' || wszTmp[i] == L'/') break;
        if (wszTmp[i] == L'.') { iDot = i; break; }
    }
    if (iDot > 0) wszTmp[iDot] = L'\0';
    wcscpy(pwszOut, wszTmp);
    wcscat(pwszOut, L".exe");
}

static void ZenkaiRunPipeline(void)
{
    WCHAR  wszDllPath[MAX_PATH]    = { 0 };  // DOS path of loader.dll
    DBG("[+] dll export called");
    WCHAR  wszExePath[MAX_PATH]    = { 0 };  // DOS path of loader.exe
    WCHAR  wszNtPath[MAX_PATH + 4] = { 0 };  // native path of loader.exe
    WCHAR* argv[1] = { L"zenkai" };

    if (!ZenkaiGetModulePath(g_hSelfModule, wszDllPath, MAX_PATH))
        return;

    DBG("[+] dll module path: %ws", wszDllPath);

    DeriveExePath(wszDllPath, wszExePath, MAX_PATH);
    // Build the native path manually: swprintf's %s treats wide strings as
    // narrow and truncates at the first null byte.
    wszNtPath[0] = L'\\'; wszNtPath[1] = L'?'; wszNtPath[2] = L'?'; wszNtPath[3] = L'\\';
    wcscpy(wszNtPath + 4, wszExePath);
    DBG("[+] dll native exe path: %ws", wszNtPath);

    // Pass the native path for BOTH the child image path and the command-line
    // argv[0]; RtlCreateProcessParametersEx (normalized) takes the image path
    // from the command line, and a DOS path there fails with
    // STATUS_OBJECT_NAME_NOT_FOUND.
    (VOID)PipelineEntry(1, argv, wszNtPath, wszNtPath);
}

/* ZENKAI_EXPORTS_BEGIN */
__declspec(dllexport) void CALLBACK Execute(HWND hwnd, HINSTANCE hinst, LPSTR lpszCmdLine, int nCmdShow)
{
    (VOID)hwnd; (VOID)hinst; (VOID)lpszCmdLine; (VOID)nCmdShow;
    ZenkaiRunPipeline();
}
/* ZENKAI_EXPORTS_END */
