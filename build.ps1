# Aegis Antivirus - Workspace Build Script

Write-Output "=========================================================="
Write-Output "Aegis Antivirus - Build Automator Script"
Write-Output "=========================================================="

$TargetDir = ".\target\release_distribution"
if (Test-Path $TargetDir) {
    Remove-Item -Recurve -Force $TargetDir
}
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

# 1. Compile Rust workspace
Write-Output "Compiling Cargo workspace members..."
cargo build --release
if ($LASTEXITCODE -ne 0) {
    Write-Error "Cargo workspace compilation failed."
    exit 1
}

# 2. Package Compiled Binaries
Write-Output "Packaging binaries for installation..."
$Binaries = @(
    "aegis_service.exe",
    "aegis_tray.exe",
    "aegis_scanner.exe",
    "aegis_sandbox.exe",
    "aegis_hook.dll"
)

foreach ($Bin in $Binaries) {
    $SourcePath = ".\target\release\$Bin"
    if (Test-Path $SourcePath) {
        Copy-Item $SourcePath -Destination $TargetDir
        Write-Output "  [OK] Packaged $Bin"
    } else {
        Write-Warning "  [MISSING] $Bin not found in release folder."
    }
}

# Copy default config file
Copy-Item ".\config.toml" -Destination $TargetDir
Write-Output "  [OK] Packaged config.toml"

Write-Output "=========================================================="
Write-Output "Successfully packaged Aegis Suite inside: $TargetDir"
Write-Output "=========================================================="
