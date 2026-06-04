# Aegis Kernel Driver Build Guide

The Aegis kernel driver (`aegis_driver.sys`) is a Microsoft Minifilter driver. Due to kernel requirements, it must be compiled using the official **Windows Driver Kit (WDK)** and **MSVC compiler**, as compiling kernel-mode drivers with LLVM-MinGW requires specialized and fragile setups.

## Prerequisites

1. **Visual Studio 2022** (with C++ Desktop development workload).
2. **Windows 11 SDK** (matching your build target).
3. **Windows 11 Driver Kit (WDK)**.

## How to Build

We have provided a Visual Studio project configuration layout. To build it via command-line using an MSBuild Developer Command Prompt:

```powershell
# 1. Open Visual Studio Developer PowerShell/CMD
# 2. Run MSBuild to compile the driver in Release mode
msbuild aegis_driver.vcxproj /p:Configuration=Release /p:Platform=x64
```

This will produce:
- `x64\Release\aegis_driver.sys`
- `x64\Release\aegis_driver.inf`

## Installing the Driver

For testing, you must enable test-signing on Windows, as driver packages require digital signatures:

```powershell
# Run in Administrator PowerShell:
bcdedit /set testsigning on
# Restart your computer to apply the test-signing environment.
```

Use the `install_driver.ps1` script in the root directory to sign and load the driver.
