#!/usr/bin/env bash
# ZenkaiLoader build script (mingw64 cross-compile on Linux).
# Usage: ./build.sh [dll|exe]    (run from the generated project root)
set -euo pipefail

FMT="${1:-dll}"
CC="${CROSS:-x86_64-w64-mingw32-gcc}"
SRC="ApiStringHashing.c Crypto.c Helpers.c IndirectSyscalling.c Main.c ReadThroughGadgets.c ResolveAPIs.c TppVFuncsResolver.c payload.c"
ASM="syscalls.S gadgets.S"
CFLAGS="-I. -m64 -O1 -s -mrdrnd -DNDEBUG -DUNICODE -D_UNICODE -Wall -Wl,--no-insert-timestamp"

cd "$(dirname "$0")/src"

case "$FMT" in
  dll)
    $CC -shared -o ../loader.dll $SRC dll_main.c $ASM $CFLAGS
    $CC -municode -o ../loader.exe $SRC exe_main.c $ASM $CFLAGS
    echo "[+] built loader.dll and loader.exe"
    ;;
  exe)
    $CC -municode -o ../loader.exe $SRC exe_main.c $ASM $CFLAGS
    echo "[+] built loader.exe"
    ;;
  *)
    echo "unknown format: $FMT (use dll|exe)" >&2
    exit 1
    ;;
esac
