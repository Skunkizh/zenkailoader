// Console EXE entry point. Role dispatches on argv[1] (grandparent / writer /
// flipper). With no args it runs the Grandparent role. Compiled with -municode.
#include "Common.h"

int wmain(int argc, WCHAR* argv[])
{
    WCHAR wszWin32Path[MAX_PATH]    = { 0 };
    WCHAR wszNtPath[MAX_PATH + 4]   = { 0 };

    if (!GetModuleInfoFromHandle(NULL, NULL, wszWin32Path))
        return -1;

    swprintf(wszNtPath, MAX_PATH + 4, L"\\??\\%s", wszWin32Path);

    return PipelineEntry(argc, argv, wszNtPath, wszWin32Path);
}
