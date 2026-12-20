// Console EXE entry point. Role dispatches on argv[1] (grandparent / writer /
// flipper). With no args it runs the Grandparent role. Compiled with -municode.
#include "Common.h"

int wmain(int argc, WCHAR* argv[])
{
    // PEB->ProcessParameters->ImagePathName is already a native path
    // (e.g. \??\C:\dir\loader.exe); use it verbatim for child spawning.
    WCHAR wszImagePath[MAX_PATH + 4] = { 0 };

    if (!ZenkaiGetImagePath(wszImagePath, MAX_PATH + 4))
        return -1;

    DBG("[+] exe image path: %ws", wszImagePath);

    return PipelineEntry(argc, argv, wszImagePath, wszImagePath);
}
