# NetHide

<p align="center">
  <img src="https://i.imgur.com/XylalSZ.png" width="160"/>
</p>

<p align="center">
  <b>High-Performance Ring-0 TCP/TCP6 Port & UNIX Domain Socket Cloaker for APatch</b><br>
  <i>Eliminate reverse-engineering, debugger, and root-framework network signatures without compiling a custom kernel.</i>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Arch-ARM64-blue?style=flat-square" alt="ARM64"/>
  <img src="https://img.shields.io/badge/Privilege-Ring%200%20(EL1)-red?style=flat-square" alt="Ring 0"/>
  <img src="https://img.shields.io/badge/Target-APatch%20%2F%20KernelPatch-green?style=flat-square" alt="APatch"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-orange?style=flat-square" alt="License"/>
</p>

---

## Overview

Modern commercial anti-tamper engines (DexGuard, Promon, Irdeto, NetEase, Tencent ACE) and banking applications routinely bypass userspace root-hiding frameworks by directly inspecting the kernel's virtual procfs network files: `/proc/net/tcp`, `/proc/net/tcp6`, and `/proc/net/unix`. By scanning these files, detection engines spot:
- Active reverse-engineering servers and debuggers (Frida, IDA Pro).
- Wireless debugging listeners (ADB over Wi-Fi).
- Local proxy redirections used for network traffic analysis (Charles, Burp Suite, Fiddler).
- IPC sockets registered by root and module injection frameworks (Magisk, Zygisk, LSPosed).

**NetHide** is a native **KernelPatch Module (KPM)** that executes directly in **Kernel Space (ARM64 EL1 / Ring 0)**. It hooks into the Linux kernel's sequential procfs display handlers (`tcp4_seq_show`, `tcp6_seq_show`, `unix_seq_show`). When an untrusted application attempts to read these files, NetHide dynamically strips matching lines from the output buffer before it ever leaves kernel memory.

- **For everyday users:** Makes Frida, debuggers, ADB Wi-Fi, and root sockets completely invisible to banking apps and games, preventing detection and bans.
- **For developers:** Provides a zero-overhead, non-intrusive procfs seq_file filter with dynamic SuperCall (`KPM_CTL0`) runtime management without kernel rebuilds or dirty flags.

---

## Features

- **Automated TCP / TCP6 / UDP / UDP6 Port Cloaking:** Structurally parses `local_address` and `rem_address` columns (matching local ports and loopback remote ports only, without breaking outbound connections to public `:8080` servers) to purge:
  - Port `27042` (`:69A2` - Frida Server default)
  - Port `23946` (`:5D8A` - IDA Pro Debugger default)
  - Port `5555` (`:15B3` - ADB over Wi-Fi)
  - Port `8080` (`:1F90` - Local HTTP Proxy)
  - Port `8888` (`:22B8` - Local Burp / Charles Proxy)
- **UNIX Domain Socket Cloaking:** Strips blacklisted IPC socket `Path` entries (case-insensitive) matching `frida`, `magisk`, `zygisk`, `zn_zygote`, `lspd`, `riru`, `xposed`, and `/data/adb/`.
- **Selective Ring-0 UID Isolation:** 
  - Untrusted application UIDs (`uid >= 10000`) receive completely sanitized socket tables.
  - Root processes (`uid 0`) and core system daemons retain 100% full visibility.
- **Zero Kernel Recompilation:** Injected at runtime as a standalone `.kpm` module into stock OEM boot images.
- **Dynamic SuperCall Control:** Add, list, or flush custom hex port patterns at runtime without rebooting.

---

## Technical Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    UNTRUSTED APPLICATION                    │
│            cat /proc/net/tcp  or  cat /proc/net/unix        │
└──────────────────────────────┬──────────────────────────────┘
                               │ sys_read / VFS seq_file read
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                     ARM64 EL1 (RING 0)                      │
│                                                             │
│   [tcp4_seq_show] / [tcp6_seq_show] / [unix_seq_show]       │
│                               │                             │
│   ┌───────────────────────────┴─────────────────────────┐  │
│   │               NetHide (after_net_show)              │  │
│   │  1. Check caller UID (pass if root / uid < 10000)    │  │
│   │  2. Inspect seq_file buffer for blacklisted patterns │  │
│   │  3. Decrement m->count to purge matching line bytes  │  │
│   └───────────────────────────┬─────────────────────────┘  │
│                               │                             │
│                               ▼                             │
│                 Sanitized Buffer Return                     │
└──────────────────────────────┬──────────────────────────────┘
                               ▼
               Clean Output (Zero Suspicious Ports)
```

---

## Comparison: Userspace vs. Ring-0 NetHide

| Detection Vector | Userspace Hooks (Zygisk / Frida) | NetHide KPM (Ring 0) |
| :--- | :---: | :---: |
| **Direct Assembly Syscall (`svc #0`)** | ❌ Bypassed easily | ✅ **100% Protected (Kernel-level)** |
| **`/proc/net/tcp` Inspections** | ❌ Leaks real ports | ✅ **Sanitized in kernel buffer** |
| **`/proc/net/unix` Socket Scans** | ❌ Visible | ✅ **Sanitized in kernel buffer** |
| **Performance Overhead** | High (Context switching) | **Near Zero (In-memory pointer shift)** |
| **Kernel Recompilation** | Not required | **Not required** |

---

## Compatibility

| Parameter | Specification |
| :--- | :--- |
| **Root Solution** | APatch / KernelPatch |
| **CPU Architecture** | ARM64 (`aarch64`) |
| **Kernel Versions** | Linux 4.14, 4.19, 5.4, 5.10, 5.15, 6.1+ (GKI & Non-GKI) |
| **Tested Devices** | OnePlus 8T (KB2005, Kernel `4.19.157-perf+`) |
| **SELinux Mode** | Fully compatible with both Enforcing and Permissive |

---

## Installation

### 1. Load into Active Kernel
Push the compiled module and load it dynamically:
```bash
adb push nethide.kpm /data/local/tmp/
adb shell 'truncate "<your_superkey>" module load /data/local/tmp/nethide.kpm "load"'
```

### 2. Make Persistent Across Reboots
Install directly into the APatch KPM directory:
```bash
adb shell 'truncate "<your_superkey>" -c "mkdir -p /data/adb/ap/kpm/nethide && cp /data/local/tmp/nethide.kpm /data/adb/ap/kpm/nethide/nethide.kpm && chmod 644 /data/adb/ap/kpm/nethide/nethide.kpm"'
```

---

## Runtime Configuration (SuperCall CTL0)

You can modify filtering patterns live without rebooting:

```bash
# Add a custom port (decimal or hex, e.g. 28000 / :6D60 / 0x270F):
truncate "<your_superkey>" module ctl0 nethide "add 28000"
truncate "<your_superkey>" module ctl0 nethide "add :270F"

# Add a custom domain socket pattern:
truncate "<your_superkey>" module ctl0 nethide "add my_custom_socket"

# List all active custom patterns:
truncate "<your_superkey>" module ctl0 nethide "list"

# Clear custom patterns back to default list:
truncate "<your_superkey>" module ctl0 nethide "clear"
```

---

## Building from Source

### Prerequisites
- Bare-metal ARM64 cross-compiler (`aarch64-linux-gnu-gcc`)
- KernelPatch source repository cloned to `~/KernelPatch`

### Build Command
```bash
git clone https://github.com/noah414900/nethide.git
cd nethide
make
```

Output binary: `nethide.kpm`

---

## License
Distributed under the **GPL-2.0 License**.
