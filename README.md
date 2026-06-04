# 🔰 Aegis Antivirus - System Security Suite

Aegis is an offline-first, lightweight Windows antivirus engine featuring a 7-layer defense system built on Rust and C. 

## 7-Layer Architecture Overview

1. **Layer 1: Traditional Signatures** — Fast scan via xxHash64 checking against a community signature library.
2. **Layer 2: Real-Time Behavioral Heuristics** — C-based Kernel-Mode Minifilter Driver monitoring process, registry, and filesystem creation triggers.
3. **Layer 3: Deception Engine (Malware Deception)** — System decoy traps monitoring access to fake registry tokens, critical system mutexes, and honey LSASS processes.
4. **Layer 4: Local Heuristic Machine Learning** — High-speed PE file parsing using `goblin` to evaluate binary characteristics, packers (UPX), and process memory-injection APIs in <5ms.
5. **Layer 5: Automated Sandbox** — Low-integrity execution container restricting resource limits inside Windows Job Objects and collecting API detours log metrics.
6. **Layer 6: Ransomware Shield** — Monitors modifications to public user folders using USN monitors, terminating suspicious actors and triggering Volume Shadow Copy recovery.
7. **Layer 7: Behavioral Network Firewall** — Network traffic geofencing filter using the WinDivert package.

---

## Workspace Structure

The project is structured as a Cargo workspace:

* [`aegis_service/`](file:///d:/AEGIS/aegis_service/) — Core orchestrator service running under `SYSTEM` privileges.
* [`aegis_tray/`](file:///d:/AEGIS/aegis_tray/) — Premium, dark-themed GPU-accelerated GUI dashboard built using `egui` and `eframe`.
* [`aegis_scanner/`](file:///d:/AEGIS/aegis_scanner/) — Static signatures parser and heuristical analyzer.
* [`aegis_sandbox/`](file:///d:/AEGIS/aegis_sandbox/) — Job object isolation tool for running untrusted files.
* [`aegis_hook/`](file:///d:/AEGIS/aegis_hook/) — API detours DLL injected inside sandboxed targets.
* [`aegis_driver/`](file:///d:/AEGIS/aegis_driver/) — Minifilter filesystem driver (C code).

---

## How to Build the Suite

### Step 1: Build the Rust Binaries
Compile all Rust modules using the provided build automation script:

```powershell
.\build.ps1
```

This compiles all members in release mode and packages them under:
`.\target\release_distribution\`

### Step 2: Build the Kernel Driver
The driver is written in C and requires the **Windows Driver Kit (WDK)**. Open a Visual Studio Developer PowerShell and run:

```powershell
cd .\aegis_driver
msbuild aegis_driver.vcxproj /p:Configuration=Release /p:Platform=x64
```

---

## Running Aegis

1. **For developer testing/passive execution:**
   Run the service in standalone console mode (bypasses Windows Service Registration):
   ```powershell
   .\target\release_distribution\aegis_service.exe --console
   ```

2. **Run Dashboard UI:**
   Launch the user interface utility:
   ```powershell
   .\target\release_distribution\aegis_tray.exe
   ```

3. **Install and Load the Driver:**
   Enable Windows test signing, open an Administrator PowerShell, and execute:
   ```powershell
   .\install_driver.ps1
   ```
