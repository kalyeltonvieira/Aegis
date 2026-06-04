# Aegis Antivirus - Kernel Driver Installation & Setup

# Ensure script runs as Administrator
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
if (-not ($Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))) {
    Write-Error "This script must be run as an Administrator."
    exit 1
}

Write-Output "=========================================================="
Write-Output "🔰 Aegis Driver - Installation Automator"
Write-Output "=========================================================="

$DriverName = "aegis_driver"
$DriverSys = "$DriverName.sys"
$DriverInf = "$DriverName.inf"

# Assumes driver binary and INF are in the current folder, or target path
if (-not (Test-Path $DriverSys)) {
    Write-Error "Could not find $DriverSys. Please build the driver with MSVC/WDK first."
    exit 1
}

# 1. Register the Minifilter Inf
Write-Output "Registering Minifilter INF..."
& PnPutil.exe /add-driver $DriverInf /install
if ($LASTEXITCODE -ne 0) {
    Write-Warning "PnPutil install failed. Attempting legacy sc.exe service registration..."
    
    # Fallback to manual registration
    & sc.exe create AegisDriver binPath= (Resolve-Path $DriverSys).Path type= filesys start= demand group= "FSFilter Activity Monitor"
}

# 2. Configure FltMgr settings
Write-Output "Configuring Filter Manager Altitudes..."
& reg.exe add "HKLM\System\CurrentControlSet\Services\AegisDriver" /v "SupportedFeatures" /t REG_DWORD /d 3 /f | Out-Null
& reg.exe add "HKLM\System\CurrentControlSet\Services\AegisDriver\Instances" /v "DefaultInstance" /t REG_SZ /d "Aegis Instance" /f | Out-Null
& reg.exe add "HKLM\System\CurrentControlSet\Services\AegisDriver\Instances\Aegis Instance" /v "Altitude" /t REG_SZ /d "320785" /f | Out-Null
& reg.exe add "HKLM\System\CurrentControlSet\Services\AegisDriver\Instances\Aegis Instance" /v "Flags" /t REG_DWORD /d 0 /f | Out-Null

# 3. Start the driver
Write-Output "Starting AegisDriver..."
& sc.exe start AegisDriver

if ($LASTEXITCODE -eq 0) {
    Write-Output "[SUCCESS] Aegis Kernel Minifilter Driver is active and running."
} else {
    Write-Error "Failed to start AegisDriver service."
}
Write-Output "=========================================================="
