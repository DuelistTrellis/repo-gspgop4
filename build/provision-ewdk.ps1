<#
    provision-ewdk.ps1 - resolve an Enterprise WDK (EWDK) build environment so the
    ring-0 driver can be built without installing Visual Studio / SDK / WDK.

    The EWDK is a self-contained, no-install command-line toolchain (VS Build
    Tools + SDK + WDK + all MSBuild props) shipped as an ISO. This script makes
    one available and prints its root (the folder that contains LaunchBuildEnv.cmd)
    to `%TEMP%\meru_ewdk_root.txt`; build-ring0.cmd then builds inside that env.

    Resolution order (first that works wins):
      1. MERU_EWDK_ROOT  - path to an already-extracted / already-mounted EWDK.
      2. MERU_EWDK_ISO   - path to a local EWDK .iso; mounted read-only.
      3. MERU_EWDK_URL   - URL of an EWDK .iso; downloaded to the cache, then
                           mounted. (Microsoft does not publish a stable public
                           direct link, so there is no baked-in default URL - set
                           this, or MERU_EWDK_ISO, to use EWDK.)

    Cache: %LOCALAPPDATA%\MeruDevTools\ewdk

    Exit codes: 0 = EWDK root resolved (path written), 2 = could not provision.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$cache = Join-Path $env:LOCALAPPDATA "MeruDevTools\ewdk"
$rootFile = Join-Path $env:TEMP "meru_ewdk_root.txt"
Remove-Item $rootFile -ErrorAction SilentlyContinue

function Is-EwdkRoot([string]$p) {
    $p -and (Test-Path (Join-Path $p "LaunchBuildEnv.cmd"))
}

function Emit-Root([string]$p) {
    $full = (Resolve-Path $p).Path
    Set-Content -Path $rootFile -Value $full -Encoding ASCII
    Write-Host "  provision-ewdk: EWDK root = $full" -ForegroundColor Green
    exit 0
}

function Mount-And-Find([string]$iso) {
    Write-Host "  provision-ewdk: mounting $iso ..."
    $before = (Get-Volume).DriveLetter
    $img = Mount-DiskImage -ImagePath $iso -PassThru
    Start-Sleep -Seconds 2
    $vol = $img | Get-DiskImage | Get-Volume
    $drive = "$($vol.DriveLetter):\"
    if (Is-EwdkRoot $drive) { return $drive }
    # Fallback: scan any new drive letter for the EWDK marker.
    foreach ($v in Get-Volume) {
        if ($v.DriveLetter -and ($before -notcontains $v.DriveLetter)) {
            $d = "$($v.DriveLetter):\"
            if (Is-EwdkRoot $d) { return $d }
        }
    }
    return $null
}

# --- 1. pre-extracted / pre-mounted EWDK -----------------------------------
if ($env:MERU_EWDK_ROOT) {
    if (Is-EwdkRoot $env:MERU_EWDK_ROOT) { Emit-Root $env:MERU_EWDK_ROOT }
    Write-Host "  provision-ewdk: MERU_EWDK_ROOT='$($env:MERU_EWDK_ROOT)' has no LaunchBuildEnv.cmd." -ForegroundColor Yellow
    exit 2
}

# --- 2. local ISO ----------------------------------------------------------
$iso = $null
if ($env:MERU_EWDK_ISO) {
    if (-not (Test-Path $env:MERU_EWDK_ISO)) {
        Write-Host "  provision-ewdk: MERU_EWDK_ISO='$($env:MERU_EWDK_ISO)' not found." -ForegroundColor Yellow
        exit 2
    }
    $iso = (Resolve-Path $env:MERU_EWDK_ISO).Path
}

# --- 3. download ISO -------------------------------------------------------
if (-not $iso -and $env:MERU_EWDK_URL) {
    if (-not (Test-Path $cache)) { New-Item -ItemType Directory -Force $cache | Out-Null }
    $name = [IO.Path]::GetFileName(([Uri]$env:MERU_EWDK_URL).AbsolutePath)
    if (-not $name -or -not $name.EndsWith(".iso")) { $name = "ewdk.iso" }
    $iso = Join-Path $cache $name
    if (Test-Path $iso) {
        Write-Host "  provision-ewdk: using cached ISO $iso"
    } else {
        Write-Host "  provision-ewdk: downloading EWDK ISO (multi-GB, one time) from $($env:MERU_EWDK_URL) ..."
        $part = "$iso.part"
        try {
            $old = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
            Invoke-WebRequest -Uri $env:MERU_EWDK_URL -OutFile $part -UseBasicParsing -MaximumRedirection 10
            $ProgressPreference = $old
            Move-Item -Force $part $iso
        } catch {
            Remove-Item $part -ErrorAction SilentlyContinue
            Write-Host "  provision-ewdk: download failed: $($_.Exception.Message)" -ForegroundColor Yellow
            exit 2
        }
    }
}

if (-not $iso) {
    Write-Host "  provision-ewdk: no EWDK source. Set MERU_EWDK_ISO (local .iso), MERU_EWDK_ROOT" -ForegroundColor Yellow
    Write-Host "                  (extracted folder), or MERU_EWDK_URL (.iso link)." -ForegroundColor Yellow
    exit 2
}

# --- mount + resolve -------------------------------------------------------
try {
    $root = Mount-And-Find $iso
} catch {
    Write-Host "  provision-ewdk: mount failed: $($_.Exception.Message)" -ForegroundColor Yellow
    exit 2
}
if ($root) { Emit-Root $root }

Write-Host "  provision-ewdk: mounted ISO but no LaunchBuildEnv.cmd found - not a valid EWDK ISO?" -ForegroundColor Yellow
exit 2
