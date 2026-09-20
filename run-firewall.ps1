# Starts the DPI Firewall with the privileges and working directory it needs.
#
# WinDivert installs a kernel driver, so the process must be elevated, and it loads
# WinDivert.dll / WinDivert64.sys from the project root, so the working directory
# must be the project root. Launching the jar any other way is what produces the
# "WINDIVERT FAILED TO OPEN" error and leaves the firewall unable to block anything.

param(
    [switch]$OpenDashboard
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$jar = Join-Path $projectRoot 'dpi-service\build\libs\dpi-firewall-all.jar'

# --- Re-launch elevated if we are not already an Administrator ---
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Not elevated - requesting Administrator...' -ForegroundColor Yellow
    $argList = @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File', "`"$($MyInvocation.MyCommand.Path)`"")
    if ($OpenDashboard) { $argList += '-OpenDashboard' }
    Start-Process powershell -Verb RunAs -ArgumentList $argList
    return
}

# --- Sanity-check the native files before starting ---
foreach ($file in @('WinDivert.dll', 'WinDivert64.sys')) {
    $path = Join-Path $projectRoot $file
    if (-not (Test-Path $path)) {
        Write-Host "Missing $file in $projectRoot" -ForegroundColor Red
        Write-Host 'Both WinDivert.dll and WinDivert64.sys must sit in the project root.' -ForegroundColor Red
        return
    }
}

if (-not (Test-Path $jar)) {
    Write-Host "Jar not found: $jar" -ForegroundColor Red
    Write-Host 'Build it first:  cd dpi-service; .\gradlew shadowJar' -ForegroundColor Yellow
    return
}

# WinDivert.dll is resolved relative to the working directory, so start from the root
Set-Location $projectRoot

Write-Host 'Starting DPI Firewall (elevated)...' -ForegroundColor Green
Write-Host "  Project root: $projectRoot"
Write-Host '  Dashboard:    http://localhost:9876'
Write-Host ''

if ($OpenDashboard) {
    java -jar $jar --open-dashboard
} else {
    java -jar $jar
}
