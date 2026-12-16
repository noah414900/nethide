# NetHide

<p align="center">
  <img src="https://raw.githubusercontent.com/bmax121/KernelPatch/main/doc/logo.png" width="90" alt="KernelPatch Logo"/>
</p>

<p align="center">
  <b>High-Performance Ring-0 TCP/TCP6 Port & UNIX Domain Socket Cloaker for APatch</b><br>
  <i>Eliminate reverse-engineering and root-framework network signatures without compiling a custom kernel.</i>
</p>

---

## Overview

Modern commercial anti-tamper engines and banking applications bypass userspace root-hiding frameworks by directly parsing kernel `/proc/net/` synthetic files. By scanning `/proc/net/tcp`, `/proc/net/tcp6`, and `/proc/net/unix`, detection engines spot open debugger listeners (Frida, IDA Pro), ADB over Wi-Fi, local proxy redirections, and IPC sockets left behind by root injection frameworks.

**NetHide** is a native **KernelPatch Module (KPM)** that executes directly in **Kernel Space (ARM64 EL1 / Ring 0)**. It hooks Linux network sequence operations, sanitizing output lines in real time before data leaves kernel memory.

- **For everyday users:** It makes Frida, debuggers, ADB Wi-Fi, and root sockets completely invisible to banking apps and games, preventing detection and bans.
- **For developers:** It provides a lightweight, zero-overhead seq_file filtering engine with dynamic SuperCall (`KPM_CTL0`) runtime management, bypassing userspace ptrace/libc hooks entirely.

---

## Features

- **Automated TCP/TCP6 Port Cloaking:** Automatically purges listening socket lines for:
  - Port `27042` (`:69A2` - Frida Default Server)
  - Port `23946` (`:5D8A` - IDA Pro Debugger)
  - Port `5555` (`:13BA` - ADB over Wi-Fi)
  - Port `8080` (`:1F90` - HTTP Proxy)
  - Port `8888` (`:22B8` - Burp / Fiddler / Charles)
- **UNIX Domain Socket Cloaking:** Strips blacklisted IPC socket nodes matching `frida`, `magisk`, `zygisk`, `lspd`, `riru`, and `xposed`.
- **Selective Ring-0 UID Isolation:** 
  - Untrusted application UIDs (`uid >= 10000`) receive completely sanitized socket tables.
  - Root processes (`uid 0`) and system daemons retain 100% full visibility.
- **Zero Kernel Recompilation:** Injected at runtime as a standalone `.kpm` module into stock OEM boot images.
- **Dynamic SuperCall Control:** Add, list, or flush custom hex port patterns at runtime without rebooting.

---

## Compatibility

| Environment | Supported | Notes |
| :--- | :---: | :--- |
| **Root Solution** | APatch / KernelPatch | Standalone KPM execution |
| **Architecture** | ARM64 (`aarch64`) | Direct assembly hook wrapping |
| **Kernel Versions** | 4.14, 4.19, 5.4, 5.10, 5.15, 6.1+ | Tested live on 4.19.157-perf+ & GKI |
| **SELinux State** | Permissive & Enforcing | Operates below SELinux VFS layer |

---

## Installation

### 1. Load into Active Kernel
```bash
adb push nethide.kpm /data/local/tmp/
adb shell 'truncate "<your_superkey>" module load /data/local/tmp/nethide.kpm "load"'
