<#
    install-wdk.ps1 - make the ring-0 driver buildable by ensuring a *buildable*
    Windows SDK + Windows Driver Kit pair is present, then integrating the WDK
    MSBuild toolset (`WindowsKernelModeDriver10.0`) into the local VS/Build Tools.

    "Buildable" (for a Windows Kit version <ver>) means ALL of:
      - kernel headers    Include\<ver>\km\ntddk.h                    (WDK)
      - WDK MSBuild props  build\<ver>\WindowsDriver.common.targets    (WDK)
      - user-mode SDK libs Lib\<ver>\um\x64\kernel32.lib              (SDK)
                           Lib\<ver>\ucrt\x64\libucrt.lib             (SDK)
    A version that only has km headers/props but no SDK libs (e.g. VS 2026 with
    just the SDK, or a WDK installed without its matching SDK) is NOT buildable:
    C1083 ntddk.h (no props) or MSB8036 "SDK ... not found" (no SDK libs).

    The SDK+WDK build number must match the VS major so the right DriverKit
    MSBuild tasks assembly loads (VS 2026/v18 -> ...Tasks.18.0.dll shipped by
    kit 28000; VS 2022/v17 -> ...Tasks.17.0.dll shipped by kit 26100). Mismatch
    -> MSB4062 "could not load Microsoft.DriverKit.Build.Tasks.NN.0.dll". So the
    installed pair is chosen from the detected VS major version.

    Provisioning order (each skipped if already satisfied):
      0. If a buildable kit already exists -> integrate toolset if missing, done.
      1. EWDK (opt-in): if MERU_EWDK_ROOT / MERU_EWDK_ISO / MERU_EWDK_URL is set,
         hand off to provision-ewdk.ps1 (build happens in the EWDK environment).
         Signalled back to the caller with exit code 3.
      2. Download + silently install the SDK, then the WDK, for the pair matching
         the local VS major. Small (~1.4 MB) bootstrappers pull the payloads.
         Auto-elevates via UAC.
      3. As a last resort, integrate any WDK.vsix already on disk (toolset only).

    Exit codes:
      0 = buildable kit present (caller builds with the system VS + kit)
      2 = could not provision (caller treats ring-0 as a non-fatal skip)
      3 = provisioned via EWDK (caller must build in the EWDK environment)

    Overrides:
      MERU_SDK_URL / MERU_WDK_URL   custom SDK / WDK bootstrapper URLs
      MERU_NO_WDK_INSTALL=1         disable the SDK/WDK installer download
      MERU_EWDK_ROOT/ISO/URL        use the Enterprise WDK instead (provision-ewdk.ps1)
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$pfx86 = ${env:ProgramFiles(x86)}; if (-not $pfx86) { $pfx86 = $env:ProgramFiles }
$kitRoot = Join-Path $pfx86 "Windows Kits\10"

# Official "Download the latest ..." bootstrappers (stable go.microsoft.com
# fwlinks). Two pairs; the one matching the VS major is used.
$PAIRS = @{
    # VS 2026 (v18): SDK+WDK 28000, ships DriverKit tasks 18.0.
    18 = @{ Sdk = "https://go.microsoft.com/fwlink/?linkid=2361309";
            Wdk = "https://go.microsoft.com/fwlink/?LinkId=2362091"; Name = "28000" }
    # VS 2022 (v17): SDK+WDK 26100 (stable), ships DriverKit tasks 17.0.
    17 = @{ Sdk = "https://go.microsoft.com/fwlink/?linkid=2338977";
            Wdk = "https://go.microsoft.com/fwlink/?linkid=2335869"; Name = "26100" }
}

function Get-BuildableKits {
    # Kit versions that can actually build+link a driver: WDK headers + WDK props
    # + user-mode SDK libs (the last is what MSB8036 checks for).
    $inc = Join-Path $kitRoot "Include"
    if (-not (Test-Path $inc)) { return @() }
    Get-ChildItem $inc -Directory -ErrorAction SilentlyContinue | Where-Object {
        $v = $_.Name
        (Test-Path (Join-Path $_.FullName "km\ntddk.h")) -and
        (Test-Path (Join-Path $kitRoot ("build\{0}\WindowsDriver.common.targets" -f $v))) -and
        (Test-Path (Join-Path $kitRoot ("Lib\{0}\um\x64\kernel32.lib"  -f $v))) -and
        (Test-Path (Join-Path $kitRoot ("Lib\{0}\ucrt\x64\libucrt.lib" -f $v)))
    } | Select-Object -Expand Name
}

function Find-Toolset([string]$vsInstall) {
    Join-Path $vsInstall "MSBuild\Microsoft\VC\v170\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0"
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# --- locate ALL VS / Build Tools installs ---------------------------------
# Each installed VS major needs a matching kit (its DriverKit tasks DLL major
# must equal the VS major), so enumerate every install, not just -latest.
$vswhere = Join-Path $pfx86 "Microsoft Visual Studio\Installer\vswhere.exe"
$vsList = @()
if (Test-Path $vswhere) {
    $paths = @(& $vswhere -all -prerelease -products * -property installationPath)
    $vers  = @(& $vswhere -all -prerelease -products * -property installationVersion)
    for ($i = 0; $i -lt $paths.Count; $i++) {
        if (-not $paths[$i]) { continue }
        $vsList += [pscustomobject]@{ Path = $paths[$i]; Major = [int]($vers[$i].Split('.')[0]) }
    }
}
foreach ($vs in $vsList) { Write-Host ("  install-wdk: VS major {0} at {1}" -f $vs.Major, $vs.Path) }
$vsMajors = @($vsList | Select-Object -Expand Major -Unique)
if (-not $vsMajors) { $vsMajors = @(17) }

function Integrate-Vsix([string]$vsix, [string]$vsInstall) {
    Write-Host "  install-wdk: integrating $vsix"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($vsix)
    try {
        $copied = 0
        foreach ($e in $zip.Entries) {
            if ($e.Length -eq 0 -and $e.FullName.EndsWith("/")) { continue }
            $name = $e.FullName -replace '\\', '/'
            if (-not $name.StartsWith('$MSBuild/')) { continue }
            $rel = $name.Substring('$MSBuild/'.Length) -replace '/', '\'
            $dest = Join-Path (Join-Path $vsInstall "MSBuild") $rel
            $ddir = Split-Path $dest
            if (-not (Test-Path $ddir)) { New-Item -ItemType Directory -Force $ddir | Out-Null }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $dest, $true)
            $copied++
        }
        Write-Host "  install-wdk: copied $copied toolset file(s)."
    } finally { $zip.Dispose() }
}

function Find-WdkVsix {
    $roots = @(
        (Join-Path $pfx86 "Windows Kits\10\Vsix"),
        (Join-Path $env:ProgramFiles "Windows Kits\10\Vsix")
    ) | Where-Object { Test-Path $_ }
    foreach ($r in $roots) {
        $v = Get-ChildItem $r -Recurse -Filter "WDK.vsix" -ErrorAction SilentlyContinue |
             Sort-Object FullName -Descending | Select-Object -First 1
        if ($v) { return $v.FullName }
    }
    return $null
}

function Copy-ToolsetFrom([string]$srcVs, [string]$dstVs) {
    # The WDK PlatformToolset props are self-contained (they resolve the kit via
    # the KitsRoot10 registry value), so cloning the toolset folders from a VS
    # that already has them into one that lacks them is enough - and does not
    # depend on a WDK.vsix still being on disk.
    $names = @('WindowsKernelModeDriver10.0','WindowsUserModeDriver10.0','WindowsApplicationForDrivers10.0')
    $copied = 0
    foreach ($plat in @('x64','ARM64','Win32','ARM')) {
        $srcBase = Join-Path $srcVs ("MSBuild\Microsoft\VC\v170\Platforms\{0}\PlatformToolsets" -f $plat)
        if (-not (Test-Path $srcBase)) { continue }
        foreach ($n in $names) {
            $s = Join-Path $srcBase $n
            if (-not (Test-Path $s)) { continue }
            $d = Join-Path $dstVs ("MSBuild\Microsoft\VC\v170\Platforms\{0}\PlatformToolsets\{1}" -f $plat, $n)
            if (Test-Path $d) { continue }
            $dparent = Split-Path $d
            if (-not (Test-Path $dparent)) { New-Item -ItemType Directory -Force $dparent | Out-Null }
            try { Copy-Item $s $d -Recurse -Force; $copied++ }
            catch { Write-Host "  install-wdk: copy toolset -> $d failed: $($_.Exception.Message)" -ForegroundColor Yellow }
        }
    }
    return $copied
}

function Ensure-Toolset {
    # Integrate the WDK MSBuild toolset into every VS install that lacks it.
    $vsix = $null
    foreach ($vs in $vsList) {
        if (Test-Path (Find-Toolset $vs.Path)) { continue }
        Write-Host ("  install-wdk: WDK toolset missing in VS major {0} - integrating..." -f $vs.Major)
        if (-not $vsix) { $vsix = Find-WdkVsix }
        if ($vsix) { Integrate-Vsix $vsix $vs.Path }
        # Fallback: clone the toolset from any VS that already has it.
        if (-not (Test-Path (Find-Toolset $vs.Path))) {
            $src = $vsList | Where-Object { $_.Path -ne $vs.Path -and (Test-Path (Find-Toolset $_.Path)) } | Select-Object -First 1
            if ($src) {
                $n = Copy-ToolsetFrom $src.Path $vs.Path
                Write-Host ("  install-wdk: cloned WDK toolset from VS major {0} ({1} folder(s))." -f $src.Major, $n)
            }
        }
        if (Test-Path (Find-Toolset $vs.Path)) { Write-Host ("  install-wdk: WDK toolset present in VS major {0}." -f $vs.Major) -ForegroundColor Green }
        else { Write-Host ("  install-wdk: could not integrate WDK toolset into VS major {0}." -f $vs.Major) -ForegroundColor Yellow }
    }
}

function Kit-TasksMajor([string]$ver) {
    # The DriverKit MSBuild tasks DLL major must match the VS major used to build.
    $bin = Join-Path $kitRoot ("build\{0}\bin" -f $ver)
    if (-not (Test-Path $bin)) { return 0 }
    $dll = Get-ChildItem $bin -Filter "Microsoft.DriverKit.Build.Tasks.*.dll" -ErrorAction SilentlyContinue |
           Select-Object -First 1
    if (-not $dll) { return 0 }
    if ($dll.Name -match 'Tasks\.(\d+)\.') { return [int]$Matches[1] }
    return 0
}

function Major-Satisfied([int]$major) {
    # True if some buildable kit ships DriverKit tasks for this VS major.
    foreach ($v in (Get-BuildableKits)) { if ((Kit-TasksMajor $v) -eq $major) { return $true } }
    return $false
}

function Install-Bootstrapper([string]$label, [string]$url) {
    Write-Host "  install-wdk: downloading $label bootstrapper from $url ..."
    $tmp = Join-Path $env:TEMP ("{0}-{1}.exe" -f $label, ([guid]::NewGuid().ToString('N')))
    try {
        $old = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing -MaximumRedirection 10
        $ProgressPreference = $old
    } catch {
        Write-Host "  install-wdk: $label download failed: $($_.Exception.Message)" -ForegroundColor Yellow
        return $false
    }
    Write-Host "  install-wdk: installing $label silently (downloads payload, several minutes)..."
    $a = @("/features","+","/q","/norestart","/ceip","off")
    # 1618 = ERROR_INSTALL_ALREADY_RUNNING: another MSI (VS Installer, Windows
    # Update, a pending install) holds the installer mutex. Wait + retry.
    $maxTries = 6
    for ($try = 1; $try -le $maxTries; $try++) {
        try {
            if (Test-Admin) { $p = Start-Process -FilePath $tmp -ArgumentList $a -Wait -PassThru }
            else {
                if ($try -eq 1) { Write-Host "  install-wdk: not elevated - requesting admin (UAC) for $label..." }
                $p = Start-Process -FilePath $tmp -ArgumentList $a -Verb RunAs -Wait -PassThru
            }
        } catch {
            Write-Host "  install-wdk: could not launch $label installer: $($_.Exception.Message)" -ForegroundColor Yellow
            Remove-Item $tmp -ErrorAction SilentlyContinue
            return $false
        }
        if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) { Remove-Item $tmp -ErrorAction SilentlyContinue; return $true }
        if ($p.ExitCode -eq 1618 -and $try -lt $maxTries) {
            Write-Host "  install-wdk: $label - another installation is in progress (1618); waiting 30s and retrying ($try/$($maxTries-1))..." -ForegroundColor Yellow
            Start-Sleep -Seconds 30
            continue
        }
        Remove-Item $tmp -ErrorAction SilentlyContinue
        if ($p.ExitCode -eq 1618) {
            Write-Host "  install-wdk: $label still blocked (1618). Close other installers (Visual Studio Installer, Windows Update, or reboot a pending update), then re-run." -ForegroundColor Yellow
        } else {
            Write-Host "  install-wdk: $label installer exit $($p.ExitCode)." -ForegroundColor Yellow
        }
        return $false
    }
    Remove-Item $tmp -ErrorAction SilentlyContinue
    return $false
}

# --- 0. already satisfied for every installed VS major? --------------------
# A kit that only matches VS 2026 (28000) does NOT help a VS 2022 build and
# vice-versa; require a matching-major buildable kit for each VS present.
$need = @($vsMajors | Where-Object { $PAIRS.ContainsKey($_) -and -not (Major-Satisfied $_) })
if ($need.Count -eq 0) {
    Write-Host ("  install-wdk: buildable WDK already present: {0}" -f ((Get-BuildableKits) -join ', ')) -ForegroundColor Green
    Ensure-Toolset
    exit 0
}
Write-Host ("  install-wdk: VS major(s) needing a matching kit: {0}" -f ($need -join ', '))

# --- 1. EWDK opt-in --------------------------------------------------------
if ($env:MERU_EWDK_ROOT -or $env:MERU_EWDK_ISO -or $env:MERU_EWDK_URL -or $env:MERU_USE_EWDK -eq "1") {
    Write-Host "  install-wdk: no buildable local WDK; EWDK requested -> provision-ewdk.ps1" -ForegroundColor Cyan
    $ewdk = Join-Path $PSScriptRoot "provision-ewdk.ps1"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $ewdk
    if ($LASTEXITCODE -eq 0) { exit 3 }
    Write-Host "  install-wdk: EWDK provisioning failed (exit $LASTEXITCODE); falling back to SDK+WDK installer." -ForegroundColor Yellow
}

if ($env:MERU_NO_WDK_INSTALL -eq "1") {
    Write-Host "  install-wdk: MERU_NO_WDK_INSTALL=1 - skipping SDK/WDK installer." -ForegroundColor Yellow
    exit 2
}

# --- 2. install the SDK+WDK pair for each VS major still missing a kit ------
$anyOk = $false
foreach ($m in $need) {
    $pair = $PAIRS[$m]
    $sdkUrl = if ($env:MERU_SDK_URL) { $env:MERU_SDK_URL } else { $pair.Sdk }
    $wdkUrl = if ($env:MERU_WDK_URL) { $env:MERU_WDK_URL } else { $pair.Wdk }
    Write-Host ("  install-wdk: installing SDK+WDK {0} (for VS major {1})..." -f $pair.Name, $m)
    $okSdk = Install-Bootstrapper "winsdk" $sdkUrl
    $okWdk = Install-Bootstrapper "wdk"    $wdkUrl
    if ($okSdk -and $okWdk) { $anyOk = $true }
    else { Write-Host ("  install-wdk: SDK+WDK {0} did not complete." -f $pair.Name) -ForegroundColor Yellow }
}
if (-not $anyOk) {
    Write-Host "  install-wdk: no SDK/WDK pair installed. Set MERU_SDK_URL/MERU_WDK_URL or MERU_EWDK_ISO." -ForegroundColor Yellow
    exit 2
}

# --- 3. integrate toolset + verify -----------------------------------------
Ensure-Toolset
$kits = Get-BuildableKits
if ($kits.Count -gt 0) {
    Write-Host ("  install-wdk: SDK+WDK installed OK; buildable kit(s): {0}" -f ($kits -join ', ')) -ForegroundColor Green
    exit 0
}

Write-Host "  install-wdk: installers ran but no buildable kit detected - manual step may be required." -ForegroundColor Yellow
exit 2
