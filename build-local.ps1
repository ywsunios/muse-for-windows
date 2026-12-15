# Muse for Windows - local build (no GitHub needed)
# Double-click build-local.bat, or run: powershell -ExecutionPolicy Bypass -File .\build-local.ps1
$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

Set-Location $PSScriptRoot
$log = Join-Path $PSScriptRoot "build-log.txt"
Start-Transcript -Path $log -Force | Out-Null

function Step($msg) {
    Write-Host ""
    Write-Host "== $msg ==" -ForegroundColor Cyan
}

function Fail($msg) {
    Write-Host ""
    Write-Host "FAILED: $msg" -ForegroundColor Red
    Write-Host "Send build-log.txt (in this folder) to Muse for troubleshooting."
    try { Stop-Transcript | Out-Null } catch {}
    Read-Host "Press Enter to close"
    exit 1
}

function Refresh-Path {
    $machinePath = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
    $userPath = [System.Environment]::GetEnvironmentVariable("Path", "User")
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    $parts = @()
    if (Test-Path $cargoBin) { $parts += $cargoBin }
    if ($machinePath) { $parts += $machinePath }
    if ($userPath) { $parts += $userPath }
    $env:Path = ($parts -join ";")
}

function Test-VcAndSdk {
    param([bool]$IsArm64)
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vcComp = if ($IsArm64) { "Microsoft.VisualStudio.Component.VC.Tools.ARM64" } else { "Microsoft.VisualStudio.Component.VC.Tools.x86.x64" }
    $hasVC = $false
    $vsPath = $null
    if (Test-Path $vswhere) {
        $vsPath = & $vswhere -products * -requires $vcComp -property installationPath 2>$null
        if ($vsPath) { $hasVC = $true }
    }
    $sdkArch = if ($IsArm64) { "arm64" } else { "x64" }
    $sdkRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\Lib"
    $hasSdk = $false
    $sdkLib = $null
    if (Test-Path $sdkRoot) {
        $sdkMatch = Get-ChildItem -Path $sdkRoot -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName "um\$sdkArch\kernel32.lib" } |
            Where-Object { Test-Path $_ } |
            Select-Object -First 1
        if ($sdkMatch) {
            $hasSdk = $true
            $sdkLib = $sdkMatch
        }
    }
    return [PSCustomObject]@{
        HasVC  = $hasVC
        VsPath = $vsPath
        HasSdk = $hasSdk
        SdkLib = $sdkLib
    }
}

$isArm64 = ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") -or ($env:PROCESSOR_ARCHITEW6432 -eq "ARM64")
Write-Host "Workspace: $PSScriptRoot"
Write-Host "Host arch: $(if ($isArm64) { 'ARM64' } else { 'x64' })"

if ($PSScriptRoot -match '[^\x00-\x7F]') {
    Write-Host "WARNING: Project path contains non-ASCII characters. If Cargo/NSIS fails, move the folder to an ASCII path (e.g. D:\muse-for-windows)." -ForegroundColor Yellow
}

Refresh-Path
$preVc = Test-VcAndSdk -IsArm64 $isArm64
$preRust = [bool]((Get-Command cargo -ErrorAction SilentlyContinue) -and (Get-Command rustup -ErrorAction SilentlyContinue))

Step "1/6 Check winget"
$hasWinget = [bool](Get-Command winget -ErrorAction SilentlyContinue)
if ($hasWinget) {
    winget --version
} elseif ($preVc.HasVC -and $preVc.HasSdk -and $preRust) {
    Write-Host "winget not found, but C++ Build Tools, Windows SDK, and Rust are already installed. Continuing." -ForegroundColor Yellow
} else {
    Fail "winget not found and required build tools are missing. Install 'App Installer' from Microsoft Store first, then run build-local.bat again."
}

Step "2/6 Check Visual Studio C++ Build Tools and Windows SDK"
$vcState = Test-VcAndSdk -IsArm64 $isArm64
if ($vcState.HasVC -and $vcState.HasSdk) {
    Write-Host "Found VC Tools: $($vcState.VsPath)"
    Write-Host "Found Windows SDK: $($vcState.SdkLib)"
} else {
    $sysDriveLetter = $env:SystemDrive.TrimEnd(':')
    $driveInfo = Get-PSDrive -Name $sysDriveLetter -ErrorAction SilentlyContinue
    if ($driveInfo -and $driveInfo.Free -lt 12GB) {
        $freeGb = [Math]::Round($driveInfo.Free / 1GB, 1)
        Write-Host "WARNING: Only $freeGb GB free on $env:SystemDrive. Installing VS Build Tools + Rust + Cargo cache typically requires 12-16 GB." -ForegroundColor Yellow
    }

    Write-Host "Missing MSVC C++ Build Tools or Windows SDK. Installing via winget..."
    Write-Host "A Visual Studio progress window (--passive) and UAC elevation prompt may appear; this can take 10-20 minutes."
    $overrideArgs = if ($isArm64) {
        "--wait --passive --norestart --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Tools.ARM64 --includeRecommended"
    } else {
        "--wait --passive --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    }
    winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-source-agreements --accept-package-agreements --override $overrideArgs
    $wingetExit = $LASTEXITCODE
    if ($wingetExit -eq 3010 -or $wingetExit -eq 1641) {
        Fail "Visual Studio Build Tools requested a Windows restart (exit code $wingetExit). Restart Windows, then run build-local.bat again."
    }

    Refresh-Path
    $vcState = Test-VcAndSdk -IsArm64 $isArm64
    if (-not ($vcState.HasVC -and $vcState.HasSdk)) {
        if ($wingetExit -ne 0) {
            Fail "Visual Studio Build Tools install failed (exit code $wingetExit). VC=$($vcState.HasVC), WinSDK=$($vcState.HasSdk)."
        }
        Fail "VC Tools or Windows SDK still not detected after install (VC=$($vcState.HasVC), WinSDK=$($vcState.HasSdk)). Open Visual Studio Installer -> Desktop development with C++ and ensure Windows 10/11 SDK is checked, or restart Windows and retry."
    }
    Write-Host "Installed VC Tools: $($vcState.VsPath)"
    Write-Host "Installed Windows SDK: $($vcState.SdkLib)"
}

Step "3/6 Check Rust (cargo & rustup)"
Refresh-Path
if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -or -not (Get-Command rustup -ErrorAction SilentlyContinue)) {
    Write-Host "Rust not found, installing via winget..."
    winget install --id Rustlang.Rustup -e --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) {
        Write-Host "winget Rustup returned exit code $LASTEXITCODE; verifying PATH..." -ForegroundColor Yellow
    }
    Refresh-Path
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -or -not (Get-Command rustup -ErrorAction SilentlyContinue)) {
    Fail "cargo or rustup still not found after install. Close this window, reopen, and run build-local.bat again."
}
rustup default stable-msvc
if ($LASTEXITCODE -ne 0) {
    Fail "rustup default stable-msvc failed (exit code $LASTEXITCODE). Check network/TUN connection and retry."
}
rustc --version
if ($LASTEXITCODE -ne 0) { Fail "rustc check failed." }
cargo --version
if ($LASTEXITCODE -ne 0) { Fail "cargo check failed." }

Step "4/6 Check Tauri CLI"
cargo tauri --version 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing tauri-cli v2 from crates.io (first time compiles from source, ~5-15 minutes)..."
    cargo install tauri-cli --locked --version "^2.0"
    if ($LASTEXITCODE -ne 0) { Fail "tauri-cli install failed (exit code $LASTEXITCODE)." }
    cargo tauri --version
    if ($LASTEXITCODE -ne 0) { Fail "cargo tauri still unavailable after install." }
}

Step "5/6 Check Windows runtime & agent tools (informational)"
$wv2Keys = @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    "HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
)
$wv2Ver = $null
foreach ($k in $wv2Keys) {
    if (Test-Path $k) {
        $v = (Get-ItemProperty -Path $k -Name pv -ErrorAction SilentlyContinue).pv
        if ($v) { $wv2Ver = $v; break }
    }
}
if ($wv2Ver) {
    Write-Host "[OK] WebView2 Runtime version: $wv2Ver"
} else {
    Write-Host "[INFO] WebView2 Runtime not detected in registry (NSIS installer uses downloadBootstrapper if needed)." -ForegroundColor Yellow
}
Write-Host "[OK] Native Win32 control agent is built-in (no external Python/uv runtime required on Windows)."

Step "6/6 Build installer (first build downloads crates + NSIS cache, do not close)"
cargo tauri build --bundles nsis
if ($LASTEXITCODE -ne 0) {
    Fail "Build failed (exit code $LASTEXITCODE). Check build-log.txt in this folder."
}

$nsisDir = Join-Path $PSScriptRoot "src-tauri\target\release\bundle\nsis"
$portableExe = Join-Path $PSScriptRoot "src-tauri\target\release\muse-for-windows.exe"
Write-Host ""
Write-Host "SUCCESS." -ForegroundColor Green
if (Test-Path $nsisDir) {
    Write-Host "NSIS installer folder: $nsisDir"
    Get-ChildItem -Path $nsisDir -Filter "*.exe" -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host "  - $($_.FullName)"
    }
    explorer.exe $nsisDir
}
if (Test-Path $portableExe) {
    Write-Host "Standalone exe: $portableExe"
}

try { Stop-Transcript | Out-Null } catch {}
Read-Host "Press Enter to close"
