# ACO-LaunchFix

> **[Русская версия (README_RU.md)](README_RU.md)**

Drop-in `wtsapi32.dll` fix for the **5+ minute launch freeze and black-screen loading stalls** in **Assassin's Creed Odyssey** on hybrid Intel CPUs (12th–14th gen Alder Lake / Raptor Lake) with **Hyper-Threading ON** after the 2025 Intel microcode updates (`0x437` / `0x12F` / `INTEL-SA-01244`).

- **No need to disable Hyper-Threading in BIOS**
- **No executable patching** (does not modify `ACOdyssey.exe` or trigger anti-tamper)
- **Mod-friendly** — proxies `wtsapi32.dll`, so it never conflicts with `dinput8.dll` (XeSS / mods), `dxgi.dll` / `d3d11.dll` (DXVK / Special K), or ReShade
- **Zero overhead in gameplay & zero disk writes by default** — writes no logs unless enabled in `ACO_LaunchFix.ini`, and its watcher thread exits completely as soon as world loading begins
- **Universal & self-disabling** — auto-detects CPU topology via Windows API; stays completely passive on AMD CPUs, non-hybrid CPUs, or systems with Hyper-Threading OFF

> [!NOTE]
> **Note on AI-Assisted Development:** This project was developed with the assistance of AI coding tools under human direction, with hardware ETW/PMC profiling, Windows AppCompat shim analysis, iterative debugging, and full live verification performed on real Intel hybrid CPU hardware (Core i7-12700H, microcode `0x437`) using the included `aco-diag.exe` diagnostic suite and automated smoke tests.

---

## Results (Tested on Core i7-12700H, Microcode `0x437`, Windows 11 26H2, HT ON)

| Startup Stage | Broken (HT ON, Stock) | Fixed (HT ON + `wtsapi32.dll`) | Reference (HT OFF in BIOS) |
|---|---|---|---|
| **Stage 1: Splash screen** | **5+ minutes** (`CPI = 15.38`) | **~32–34 sec** (`CPI = 1.17`) | 32.15 sec |
| **Stage 2: Post-splash black screen** | **~20–25 sec** | **~5 sec** | ~5 sec |
| **Stage 3: Black screen before campfire (first save load)** | **~18–20 sec** | **~2 sec** | ~2 sec |
| **Campfire world streaming (first load)** | ~35–40 sec *(if left on E-cores)* | **~20–25 sec** *(restored to P-cores at `800 MB/s`)* | ~20–25 sec |
| **Fast travel & in-game FPS** | Normal P-cores | **~10 sec / 100% P-core FPS** (`CPI = 0.85`) | ~10 sec / 100% P-core FPS |

*\* **CPI** = Cycles Per Instruction (CPU cycles spent per instruction — **lower is better**; `15.38` means severe CPU stalling on hardware split locks, while `~0.85–1.17` is normal execution speed).*

---

## Root Cause (Hardware-Verified via ETW + Hardware PMC)

1. **Intel Microcode Split-Lock Penalty (`INTEL-SA-01244` / `CVE-2025-20103`, IPU 2025.2):**
   On hybrid Intel CPUs (`0x437` Alder Lake / `0x12F` Raptor Lake) with **Hyper-Threading enabled**, unaligned atomic operations crossing a 64-byte cache line (**split locks**) suffer a massive hardware serialization penalty on P-cores (even if the sibling HT thread is idle):
   - **P-core (HT ON):** ~**108–126 µs** (~291,000 ref cycles) per split lock (`XCHG [mem], reg`)
   - **E-core (HT ON):** ~**3.5–4.6 µs** — **~30× faster**
2. **Denuvo `.tls` Unaligned Atomics:**
   `ACOdyssey.exe` executes hundreds of thousands of unaligned `XCHG [mem], reg` instructions across three startup phases: Splash (Stage 1), post-splash initialization (Stage 2), and first save-load check (Stage 3).
3. **Windows AppCompat Shim Trap (`ProcessorCountLieForHybridCPU`):**
   Windows (`C:\Windows\apppatch\sysmain.sdb` → `AcGenral.dll`) automatically pins `ACOdyssey.exe` exclusively to **P-cores** (e.g., `0xFFF`), blocking it from ever touching the 30× faster E-cores. Simply overriding process affinity externally causes a freeze/deadlock inside the engine's affinity validation (`requestedMask & ~procMask`).

---

## Installation

### Option 1: Download Prebuilt Release (Recommended)
1. Download `ACO-LaunchFix-vX.Y.Z-win64.zip` from **[Releases](../../releases)**.
2. Extract **`wtsapi32.dll`** into your game directory next to `ACOdyssey.exe`:
   ```text
   ...\Steam\steamapps\common\Assassins Creed Odyssey\wtsapi32.dll
   ```
   *(You do **not** need to copy `ACO_LaunchFix.ini.example` unless you want custom settings or logging.)*
3. Launch the game normally through Steam or Ubisoft Connect with **Hyper-Threading ON**.

### Option 2: Build From Source
Requires **Visual Studio 2022+** (Desktop development with C++, x64 MSVC + MASM `ml64.exe`). Python 3 is optional (pre-generated proxy stubs are included).

```bat
build_fix.bat
```
Output: `build\wtsapi32.dll`.

### Uninstall
Simply delete `wtsapi32.dll` (and `ACO_LaunchFix.ini` / `ACO_LaunchFix.log` if you created them) from the game folder. No registry keys or system files are ever modified.

---

## How `wtsapi32.dll` Works

1. **Loader-lock-safe proxy:** Forwards all 78 `wtsapi32.dll` exports lazily to `C:\Windows\System32\wtsapi32.dll`.
2. **Bypasses `AcGenral.dll` cleanly:** Resolves `GetLogicalProcessorInformationEx` and affinity APIs directly from `kernel32.dll` / `kernelbase.dll` PE export tables (with Windows 10/11 forwarder & thunk support), keeps the real process on E-cores during startup while spoofing the game's expected P-core mask, disables EcoQoS for full E-core turbo, and protects trampoline memory as `RX` (no persistent `RWX` pages).
3. **Automatic 3-Stage Handoff → Instant P-Core Restore:**
   - **Stage 1 (Splash):** Runs Denuvo splash init on E-cores (~32s instead of 5+ min).
   - **Stage 2 (Post-splash):** Holds E-cores for `8.0s` after the main window opens (~5s black screen instead of 25s).
   - **Stage 3 (First save load → Campfire):** Stays on E-cores through the Main Menu, Save List, and the 2s Stage 3 Denuvo black screen (avoiding false triggers). The exact second 3D world streaming begins (detected via Private Commit burst `>= +350 MB` and/or `.forge` disk read burst `>= 120 MB/s`), it **restores every thread to P-cores** (`0xFFF` / original mask) and **exits its watcher thread completely** — 0% CPU overhead for the rest of your gaming session.

---

## Optional Configuration (`ACO_LaunchFix.ini`)

No `.ini` file is required, and **no log files are written to disk by default**.

To enable logging, change which cores are restored, or tweak timings, copy [`ACO_LaunchFix.ini.example`](ACO_LaunchFix.ini.example) next to `wtsapi32.dll`, rename it to **`ACO_LaunchFix.ini`**, and edit the options you need:

```ini
[LaunchFix]
Log=0
VerboseLog=0
RestoreMask=auto
PostSplashDelaySec=8
WaitForWorldLoad=1
WorldReadTriggerMBs=120
WorldPrivDeltaMB=350
SafetyTimeoutSec=150
```

| Key | Default | Description |
|---|---|---|
| `Log` | `0` | Set to `1` to write `ACO_LaunchFix.log` next to the DLL (useful for verifying hook status and P-core restore timing). `0` = no disk writes at all. |
| `VerboseLog` | `0` | Set to `1` to log 1-second telemetry (`Cores`, `Disk Read MB/s`, `WS`, `Priv`, `PF/s`) for debugging. Automatically enables `Log=1`. |
| `RestoreMask` | `auto` | `auto` restores the original game/shim mask (**P-cores only**, best 1% low FPS on hybrid Intel). Set to `all` to unlock **all cores (P+E)** after startup. |
| `PostSplashDelaySec` | `8` | Seconds to stay on E-cores after the splash closes (Stage 2 black screen). |
| `WaitForWorldLoad` | `1` | `1` = wait on E-cores through Stage 3 first-save black screen until campfire streaming starts. `0` = restore P-cores immediately in Main Menu after `PostSplashDelaySec`. |
| `WorldReadTriggerMBs` | `120` | Stage 3 disk streaming trigger (MB/s). Works on NVMe, SATA SSD, OS file cache, and HDD (via fallback signals). |
| `WorldPrivDeltaMB` | `350` | Stage 3 world heap Private Commit jump threshold (MB). |
| `SafetyTimeoutSec` | `150` | Hard fallback timeout (seconds) to restore P-cores if the splash window never closes. |

---

## Game Support

- **Assassin's Creed Odyssey (`ACOdyssey.exe`)** — fully tested and verified.
- **Experimental (community testing welcome):** `ACOrigins.exe`, `FarCry5.exe`, `FarCryNewDawn.exe` are whitelisted in `IsTargetGameProcess()`, as they share the same Denuvo + Windows `ProcessorCountLieForHybridCPU` shim behavior, but have not been extensively live-tested yet.

---

## Extra Tips for Even Faster Startup & Better Performance

- **Steam Offline Mode Warning:** Launching via Steam in Offline Mode causes Ubisoft Connect's `game_starter` to stall for **60 seconds** waiting on Steam API (`k_EResultNoConnection`) before `ACOdyssey.exe` even starts. Keep Steam online for a ~5s handoff.
- **Windows Defender Exclusion:** Adding the game folder to Defender exclusions prevents real-time scanning during `800 MB/s` `.forge` streaming on the campfire screen.
- **Ubisoft Connect Overlay:** Disabling the in-game overlay saves 2–4 seconds on launch and reduces menu/in-game micro-stutters.
- **DXVK (`d3d11.dll` + `dxgi.dll`):** Especially recommended on **Intel Arc** GPUs — translates DX11 to Vulkan for higher FPS and smoother frame pacing, and is **100% compatible** with `wtsapi32.dll`.

---

## Troubleshooting & Antivirus Note

- **Antivirus false positives:** Because `wtsapi32.dll` is an unsigned DLL that applies 3 in-memory API detours on `kernel32`/`kernelbase`, heuristic scanners may occasionally flag it. The entire source code is open and readable in [`fix/dllmain.cpp`](fix/dllmain.cpp), and official release binaries are built directly from this repository via GitHub Actions with published `SHA256SUMS.txt`.
- **Verifying it works:** Create `ACO_LaunchFix.ini` with `Log=1`, launch the game, load a save, and inspect `ACO_LaunchFix.log`. You should see `Hooks installed: SetProc=1, GetProc=1, SetThd=1` and `RESTORED P-cores ... Stage 3 campfire detected`. Remember to delete `ACO_LaunchFix.ini` (or set `Log=0`) afterward if you want zero logging.

---

## Diagnostic Tool (`aco-diag.exe`)

This repository also includes the standalone 4-stage diagnostic utility (`src\`) used to prove the split-lock root cause (live process telemetry, Job Object early affinity control, ETW + 7 hardware PMC counters via `wpr.exe`, CPUID/microcode/mitigation snapshot, and automated A/B run diffing):

```bat
build.bat
build\aco-diag.exe info
build\aco-diag.exe run --tag my_run --mask all --etw --launch steam --baseline runs\<baseline>
build\aco-diag.exe diff runs\<runA> runs\<runB> --out diff.md
```

---

## License & Legal Disclaimer

### License
This project is licensed under the **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)**.

- You are free to download, use, share, and modify both `wtsapi32.dll` and `aco-diag.exe`.
- Any derivative work, fork, or software that incorporates source code from this repository **must also be distributed under GPLv3** with full source code and attribution. Incorporating this code into closed-source or proprietary software is prohibited.

### Disclaimer of Warranty & Liability
This software is provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to merchantability, fitness for a particular purpose, or non-infringement. You use it entirely at your own risk. The author and contributors shall not be held liable for any direct, indirect, incidental, or consequential damages, including system instability, game crashes, save corruption, or account restrictions.

### Important Legal & Safety Notices
- **Legitimate Copies Only — Not a Crack or DRM Bypass:** This project **does NOT crack, bypass, disable, or circumvent DRM/Denuvo**, licensing checks, or anti-tamper protections, and **never modifies `ACOdyssey.exe`** or any game files on disk. A legally purchased copy of the game is required. The fix solely adjusts OS-level Windows CPU affinity scheduling to work around a hardware split-lock performance regression on hybrid Intel CPUs.
- **Single-Player Only / Anti-Cheat Warning:** Designed exclusively for single-player use in supported titles. Do **not** place `wtsapi32.dll` in games protected by online/kernel anti-cheat systems (Easy Anti-Cheat, BattlEye, Riot Vanguard, etc.).
- **No Affiliation & Trademarks:** This is an independent, unofficial open-source project and is **not affiliated with, endorsed by, or sponsored by** Ubisoft Entertainment, Intel Corporation, Microsoft Corporation, Irdeto/Denuvo, or Valve Corporation. All product names, logos, and trademarks belong to their respective owners.
- **Diagnostic Traces Privacy (`aco-diag.exe`):** When running `aco-diag.exe` with `--etw`, Windows Performance Recorder (`wpr.exe`) captures system-wide kernel trace data (`.etl`) that may include local process names, usernames, or file paths. Review or avoid sharing raw `.etl` files publicly.
