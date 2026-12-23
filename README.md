# ZenkaiLoader

Generate a configurable Windows x64 shellcode loader from a raw `.bin`.

ZenkaiLoader reads a raw **x64 shellcode `.bin`**, encrypts it, and generates a
complete, compilable C project: a 3-process loader pipeline (Grandparent → Writer →
Flipper, Thread Name-Calling delivery + `TP_DIRECT.Callback` hijack, indirect
syscalls, CRC-32B API hashing). Every property of the generated
loader is controlled through `argparse` flags.

**Python 3 stdlib only — no `pip install` needed.**

---

## Requirements

| What | Why |
|------|-----|
| Python 3.8+ | runs the generator (stdlib only) |
| `x86_64-w64-mingw32-gcc` | cross-compiles the generated C to a Windows `.dll`/`.exe` |

```bash
# Debian / Ubuntu
sudo apt install gcc-mingw-w64-x86-64
```

---

## Usage

```bash
python3 zenkailoader.py shellcode.bin                 # -> ./out/loader.dll + loader.exe
python3 zenkailoader.py shellcode.bin --format exe    # -> ./out/loader.exe only
python3 zenkailoader.py shellcode.bin --exports Execute,Init --antivm --unhook-ntdll
python3 zenkailoader.py shellcode.bin --sleep 5000 --target explorer.exe --no-build
```

Run `python3 zenkailoader.py --help` to see the full flag list (with the banner).

### Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `payload` (positional) | — | path to the raw x64 shellcode `.bin` |
| `--format {dll,exe}` | `dll` | `.dll` (inert `DllMain`, exports run the pipeline) or console `.exe` |
| `--exports LIST` | `Execute` | comma-separated DLL export names |
| `--out DIR` | `./out` | output directory |
| `--build` / `--no-build` | build | cross-compile with mingw64 (default) or just emit source |
| `--section {text,data}` | `text` | where the encrypted blob lives in the PE |
| `--sleep MS` | `0` | pre-execution delay (jitter) in Grandparent + Writer |
| `--antivm` | off | CPUID hypervisor-bit VM check |
| `--parent-check` | off | parent-process sanity check |
| `--unhook-ntdll` | off | fresh-ntdll `.text` unhooking (RW→copy→RX) |
| `--antisandbox` | off | sandbox-DLL artifact check (registry-free) |
| `--hardened-children {on,off}` | `on` | mitigation policy on spawned children |
| `--target auto\|PID\|NAME` | `auto` | which process to inject into |
| `--console {show,hide}` | `show` | `hide` builds the exe as GUI subsystem (`-mwindows`): no console window for loader/children |
| `--debug` | off | verbose progress logging (console + DebugView + `C:\zenkai_debug.log`) |
| `--no-color` | off | disable colored terminal output (also honors `NO_COLOR`) |

Always on (not toggleable): AES-256-CBC with a fresh random key per build,
CRC-32B API hashing (no plaintext API names / no crypto imports), **RW→RX only
(no `PAGE_EXECUTE_READWRITE` anywhere)**, just-in-time decrypt + wipe of key and
plaintext, and a critical-process blocklist (never targets winlogon/csrss/…).
Debug output is compiled out unless `--debug` is passed.

---

## What the generated project is

```
out/
  loader.dll        # exports run the pipeline (dll format)
  loader.exe        # role dispatcher: grandparent / writer / flipper
  src/              # portable C (no Win32 convenience calls; syscalls + hashed resolution only)
  build.sh          # manual mingw rebuild: ./build.sh [dll|exe]
  LICENSE, NOTICE   # Apache-2.0 attribution (see the files)
```

The 3-process pipeline (with the RWX-reuse logic **deleted**):

1. **Grandparent** — discovers a target (64-bit, parked TPP worker, duplicatable
   `TpWorkerFactory` + `IoCompletion` handles, a `TP_IO`/`TP_ALPC`/`TP_JOB` pool
   object), then spawns the Writer.
2. **Writer** — decrypts the embedded payload just-in-time, wraps it
   `[restore stub][payload][callback patch ptr]`, allocates the region
   `PAGE_READWRITE` in the target, delivers it via Thread Name-Calling, and
   spawns the Flipper.
3. **Flipper** — patches `TP_DIRECT.Callback`, flips the region from
   `PAGE_READWRITE` to `PAGE_EXECUTE_READ` (**RW → RX, standard OS loader
   behaviour**), and fires one `NtSetIoCompletion` packet so the hijacked pool
   worker dispatches the payload.

---

## Vault 7 compliance notes

Based on the AED *"Development Tradecraft DOs and DON'Ts"* document:

- **Encrypt strings/config** → payload AES-256-CBC, API names hashed (CRC-32B).
- **Deployment-unique key** → fresh random key material per generation.
- **No suspicious imports** → `VirtualAlloc`/`CreateRemoteThread`/`Crypt*` are
  never imported; everything is resolved by hash or direct `Nt*` syscall.
- **No debug output** → `printf`/debug strings compiled out.
- **JIT decrypt + wipe** → payload decrypted right before delivery, key and
  plaintext wiped after use.
- **RW→RX, never RWX** → the payload region is written `RW`, flipped to `RX`.
- **Minimal size** → `-O1 -s`; the DLL/EXE are ~62 KB.
- **No build artifacts** → symbols stripped (`-s`), no PDB/debug directory, and
  the PE timestamp is zeroed (`--no-insert-timestamp`, epoch 0).

---

## Known limitations

- **Payload must be x64 and return cleanly.** The hijack runs the payload in
  the target's pool worker thread. Use a spawn-and-return shellcode (e.g.
  `CreateProcessA` + `ret`); a payload that calls `ExitProcess`/`ExitThread`
  will kill the injected target process. ZenkaiLoader warns when the payload
  has no `ret` near its end.
- **mingw runtime imports.** The loader's own code is import-clean, but mingw's
  CRT startup still links a handful of `KERNEL32` helpers (`GetModuleHandleA`,
  `VirtualProtect`, …). Removing those requires a custom `nostdlib` CRT, out of
  scope.
- **Windows x64 only.** The generated loader is a Windows x64 PE built on
  ntdll syscalls; it cannot run anywhere else. Verified working on a Windows VM
  (both the EXE and the DLL inject a payload and flip the region RW→RX).
