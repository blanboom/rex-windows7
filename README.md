# rex-windows7

**中文说明请见 [README.zh-CN.md](README.zh-CN.md)**

A compatibility layer and patch pipeline that makes the Windows build of [Rex](https://superlogical.com) (terminal / SSH tool) run on Windows 7 SP1.

---

## Important notice

- **The Windows build of Rex is currently in private beta. This repository does NOT contain or distribute any Rex binaries or download links. You must legally obtain the rex-win32 installer yourself and comply with Rex's own license terms.**
- This repo only contains: patch scripts (byte-level patches applied to *your own copy* of rex), original compatibility shim sources and prebuilt DLLs, and the single-file launcher source plus build scripts.
- The patched output contains Rex's code — do not redistribute it; personal use on your own machines only.

## Tested version

- **rex-win32 `0.1.1-preview.53`** — the rebase pipeline is mechanical (patch sites are located by byte patterns, not hardcoded offsets), so adjacent preview versions will likely work too; just re-run `rebase_latest.py` after an update.
- Verified on Windows 7 SP1 x64 in both QEMU and a physical Intel-iGPU machine.
- Test targets: OpenSSH sshd on Windows and Linux.

## Verified feature matrix

| Feature | Status | Verified in |
|---|---|---|
| GUI startup, DXGI/D3D11 rendering | Pass | Physical machine (Intel iGPU) + QEMU |
| rex-server named-pipe service chain | Pass | QEMU + physical machine |
| ssh connection (password auth) | Pass | QEMU + physical machine + Server 2022 |
| **Native "Enter Password" dialog** (rendered by rex itself) | Pass | Server 2022, sshd log confirms Accepted |
| **Native "Trust This Host?" host-key dialog** (button-based) | Pass | Server 2022, known_hosts written automatically |
| Password memory cache (new terminals in same session need no re-entry) | Pass | QEMU Win7 — entered once, 4 terminals auto-authenticated (sshd log evidence) |
| GBK/Chinese output (CP936→UTF-8 transcoding) | Pass | QEMU |
| winpty interactive input | Pass | QEMU |
| Interactive terminal creation (full pseudo-console chain) | Pass | QEMU (rex-server new → interactive powershell I/O) |
| Complex TUI / OSC sequences | Pass | QEMU |

## What this does

Rex targets Windows 10+. Three gaps are closed for Windows 7 (similar in spirit to vxkex):

1. **Missing APIs** — PE import redirection rewrites rex.exe (and rex-server.exe/OpenConsole.exe inside its embedded zip) to a set of shim DLLs (`k32w7.dll`, `ntw7.dll`, `u32w7.dll`, `uiaw7.dll`, `k32w7xxx.dll`, `w7bcryptprimitiv.dll`); missing functions are implemented with Win7 equivalents, existing ones forwarded.
2. **Missing ConPTY** — `k32w7.dll` implements a fake ConPTY (`CreatePseudoConsole` & friends) on top of the open-source **winpty** agent, with CP936(GBK)→UTF-8 transcoding.
3. **Single-file package, stock-shaped install** — `launcher/rex_onefile.c` only unpacks the runtime and starts the installed entry point. The installed root `rex.exe` is the real patched Rex binary itself, not a proxy; there is no `rex-core.exe` or second launcher process. `bin/` holds the server runtime and OpenSSH. At process load time `k32w7.dll` injects its own directory and the adjacent `bin` directory into that process's PATH, so direct launches by Explorer, shortcuts, and third-party software can resolve `ssh.exe` without persistent PATH pollution. While Rex is running it also watches the install location written by Rex's own setup and copies the private shims beside custom installs, replacing the old proxy's repair pass without another process.

Password and host-key handling is 100% Rex's native chain (ssh → `SSH_ASKPASS=rex-server.exe` → native rex GUI dialogs), and the in-memory password cache is Rex's native `rememberedAnswer` mechanism — this project provides no replacement implementation, so the experience matches upstream exactly. In QEMU Windows 7 the chain was verified end-to-end: password entered once in the native dialog, then multiple independent terminal connections auto-authenticated with zero additional prompts (sshd Accepted-password log entries as evidence).

## Building

Prerequisites:

- Windows 10+ build machine, Python 3 + `pip install pefile`
- [w64devkit](https://github.com/skeeto/w64devkit) (or any mingw-w64 GCC)
- Your own legally obtained rex-win32 beta binary (`rex.exe`)
- Microsoft Win32-OpenSSH ([official releases](https://github.com/PowerShell/Win32-OpenSSH/releases))

Steps:

```bat
rem 1. Patch the rex main binary and its embedded zip (server/OpenConsole)
python patcher\rebase_latest.py rex.exe rex-patched.exe

rem 2. Build the launcher (prebuilt shim DLLs are in shims\prebuilt)
cd launcher
windres rexicon.rc rexicon.o
gcc -Os -ffreestanding -nostdlib -mno-stack-arg-probe -mwindows -o rexonefile.exe rex_onefile.c rexicon.o -lkernel32 -Wl,--no-insert-timestamp

rem 3. Assemble the single-file package (see the comment at the top of build_onefile.py for payload layout)
python build\build_onefile.py launcher\rexonefile.exe Rex-Win7-onefile.exe
```

## Open-source credits

- [winpty](https://github.com/rprichard/winpty) (MIT) — pseudo-terminal used as the ConPTY replacement
- [Win32-OpenSSH](https://github.com/PowerShell/Win32-OpenSSH) (BSD-style) — ssh/scp/sftp client suite
- [w64devkit](https://github.com/skeeto/w64devkit) (Unlicense) — mingw-w64 build toolchain
- [pefile](https://github.com/erocarrera/pefile) (MIT) — PE parsing for the patch pipeline
- [QEMU](https://www.qemu.org) (GPLv2) — Windows 7 verification VM

Code under `shims/` and `launcher/` is original to this project and MIT-licensed. Binaries in `third_party/winpty/` belong to the winpty project (MIT); copyright belongs to their respective owners.
