<#
  deploy-ring0.ps1 - automated test-sign + (re)install of the MeruKmon ring-0
  driver. Idempotent: safe to re-run after every code/driver update - it stops
  and removes any prior instance, re-signs the fresh .sys, reinstalls and
  reloads. Zero-prompt (self-elevates once for the UAC consent).

  Pipeline (what a manual dev box would do by hand - see native\ring0_driver\README.md):
    1. ensure a test code-signing certificate exists (LocalMachine\My) and is
       trusted (Root + TrustedPublisher) so the OS accepts the test-signed image;
    2. Inf2Cat -> MeruKmon.cat (if the INF + Inf2Cat are present);
    3. signtool sign /fd sha256 the .sys (and .cat);
    4. ensure test-signing is on (bcdedit) - if it had to be turned on, a reboot
       is required before the driver can load (reported, never auto-rebooted);
    5. (re)install the service and load it (fltmc for the minifilter, sc as
       fallback).

  Usage:
    powershell -ExecutionPolicy Bypass -File deploy-ring0.ps1            # sign+install+load
    ... -NoLoad                                                         # sign+install only
    ... -Sys <path\MeruKmon.sys> -Inf <path\MeruKmon.inf>               # explicit inputs
    ... -Uninstall                                                      # stop+remove+delete cert

  Exit: 0 = done (may report "reboot required"), 3 = reboot required before load,
        non-zero = failure.
#>
[CmdletBinding()]
param(
    [string]$Sys,
    [string]$Inf,
    [string]$Service   = 'MeruKmon',
    [string]$CertName  = 'MeruDevTools Test Signing',
    [double]$Altitude  = 421000,
    [switch]$NoLoad,
    [switch]$NoTestSigning,
    [switch]$Uninstall,
    [switch]$Auto,
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'
function info($m){ Write-Host "  deploy-ring0: $m" }
function warn($m){ Write-Host "  deploy-ring0: WARNING: $m" -ForegroundColor Yellow }
function die ($m){ Write-Host "  deploy-ring0: ERROR: $m" -ForegroundColor Red; exit 1 }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$Root      = (Resolve-Path (Join-Path $ScriptDir '..')).Path

# --- self-elevate (signing certs into LocalMachine + sc/fltmc need admin) -----
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) {
    if ($Elevated) { die 'elevation failed (still not admin).' }
    info 'requesting administrator elevation (UAC)...'
    $argl = @('-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$($MyInvocation.MyCommand.Definition)`"",'-Elevated')
    if ($Sys)          { $argl += @('-Sys',"`"$Sys`"") }
    if ($Inf)          { $argl += @('-Inf',"`"$Inf`"") }
    if ($Service)      { $argl += @('-Service',$Service) }
    if ($CertName)     { $argl += @('-CertName',"`"$CertName`"") }
    if ($NoLoad)       { $argl += '-NoLoad' }
    if ($NoTestSigning){ $argl += '-NoTestSigning' }
    if ($Uninstall)    { $argl += '-Uninstall' }
    if ($Auto)         { $argl += '-Auto' }
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $argl -Verb RunAs -PassThru -Wait
    exit $p.ExitCode
}

# --- uninstall path (does not need a built .sys) ------------------------------
function Stop-And-Remove {
    & fltmc unload $Service 2>$null | Out-Null
    & sc.exe stop   $Service 2>$null | Out-Null
    & sc.exe delete $Service 2>$null | Out-Null
}
if ($Uninstall) {
    info "uninstalling service '$Service'..."
    Stop-And-Remove
    Get-ChildItem 'Cert:\LocalMachine\My','Cert:\LocalMachine\Root','Cert:\LocalMachine\TrustedPublisher' -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq "CN=$CertName" } | ForEach-Object { Remove-Item $_.PSPath -Force -ErrorAction SilentlyContinue }
    $drv = Join-Path $env:SystemRoot "System32\drivers\$Service.sys"
    Remove-Item $drv -Force -ErrorAction SilentlyContinue
    info 'uninstalled.'; exit 0
}

# --- locate the freshly built driver ------------------------------------------
if (-not $Sys) {
    $cands = @(
        (Join-Path $Root 'native\ring0_driver\x64\Release\MeruKmon.sys'),
        (Join-Path $Root 'native\ring0_driver\x64\Debug\MeruKmon.sys'),
        (Join-Path $Root 'dist\native\MeruKmon.sys')
    )
    $Sys = $cands | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $Sys) {
        # Fallback: OutDir can vary by WDK/VS; find the freshest MeruKmon.sys anywhere in the repo.
        $Sys = Get-ChildItem -Path $Root -Filter 'MeruKmon.sys' -Recurse -File -ErrorAction SilentlyContinue |
               Sort-Object LastWriteTime -Descending | Select-Object -First 1 | ForEach-Object FullName
    }
}
if (-not $Sys -or -not (Test-Path $Sys)) { die 'MeruKmon.sys not found - build it first (build-ring0.cmd).' }
info "driver image: $Sys"
$Sys = (Resolve-Path $Sys).Path
if (-not $Inf) {
    $c = Join-Path (Split-Path $Sys) 'MeruKmon.inf'
    if (-not (Test-Path $c)) { $c = Join-Path $Root 'native\ring0_driver\MeruKmon.inf' }
    if (Test-Path $c) { $Inf = (Resolve-Path $c).Path }
}

# --- locate SDK tools (newest signtool / Inf2Cat) -----------------------------
function Find-KitTool([string]$leaf) {
    $bins = @()
    foreach ($pf in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($pf) { $bins += (Join-Path $pf 'Windows Kits\10\bin') }
    }
    foreach ($b in $bins) {
        if (Test-Path $b) {
            Get-ChildItem $b -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
                $p = Join-Path $_.FullName $leaf
                if (Test-Path $p) { return (Resolve-Path $p).Path }
            } | Select-Object -First 1
        }
    }
}
$SignTool = Find-KitTool 'x64\signtool.exe'; if (-not $SignTool) { $SignTool = Find-KitTool 'x86\signtool.exe' }
$Inf2Cat  = Find-KitTool 'x86\Inf2Cat.exe'
if (-not $SignTool) { die 'signtool.exe not found (install a Windows SDK).' }

# --- 1. ensure a trusted test code-signing certificate ------------------------
$cert = Get-ChildItem 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq "CN=$CertName" -and $_.NotAfter -gt (Get-Date) } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    info "creating test code-signing certificate 'CN=$CertName'..."
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$CertName" `
        -CertStoreLocation 'Cert:\LocalMachine\My' -KeyUsage DigitalSignature `
        -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(10) `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3')
}
# trust it: a test-signed kernel image is only accepted if the signer is in the
# machine Root (chain trust) and TrustedPublisher (silent load) stores.
foreach ($store in 'Root','TrustedPublisher') {
    $s = New-Object Security.Cryptography.X509Certificates.X509Store($store,'LocalMachine')
    $s.Open('ReadWrite')
    if (-not ($s.Certificates | Where-Object Thumbprint -eq $cert.Thumbprint)) { $s.Add($cert) }
    $s.Close()
}
info "using certificate $($cert.Thumbprint)"

# --- 2. Inf2Cat -> catalog ----------------------------------------------------
$Cat = $null
if ($Inf -and $Inf2Cat) {
    $stage = Join-Path $env:TEMP ("meru_drv_" + [IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    Copy-Item $Sys $stage -Force
    Copy-Item $Inf $stage -Force
    info 'generating catalog (Inf2Cat)...'
    & $Inf2Cat "/driver:$stage" '/os:10_X64,Server10_X64' /uselocaltime 2>&1 | Out-Null
    $Cat = Get-ChildItem $stage -Filter *.cat -ErrorAction SilentlyContinue | Select-Object -First 1 | ForEach-Object FullName
    if ($Cat) { Copy-Item $Cat (Split-Path $Sys) -Force; $Cat = Join-Path (Split-Path $Sys) (Split-Path $Cat -Leaf) }
}

# --- 3. sign the image (+ catalog) --------------------------------------------
function Sign-Image([string]$path) {
    if (-not $path -or -not (Test-Path $path)) { return }
    & $SignTool sign /v /fd sha256 /sm /s My /sha1 $cert.Thumbprint `
        /tr http://timestamp.digicert.com /td sha256 $path 2>&1 |
        ForEach-Object { Write-Host "    $_" }
    if ($LASTEXITCODE -ne 0) {
        # timestamping needs network; retry without a timestamp (test-signing is
        # fine unsigned-by-time as long as test-signing mode is on).
        warn 'timestamped sign failed - retrying without timestamp...'
        & $SignTool sign /v /fd sha256 /sm /s My /sha1 $cert.Thumbprint $path 2>&1 |
            ForEach-Object { Write-Host "    $_" }
        if ($LASTEXITCODE -ne 0) { die "signtool failed on $path" }
    }
}
info "signing $(Split-Path $Sys -Leaf)..."
Sign-Image $Sys
if ($Cat) { info "signing $(Split-Path $Cat -Leaf)..."; Sign-Image $Cat }

# --- 4. ensure test-signing is on ---------------------------------------------
$RebootNeeded = $false
if (-not $NoTestSigning) {
    $bcd = (& bcdedit /enum '{current}') 2>$null | Out-String
    if ($bcd -match '(?im)^\s*testsigning\s+Yes\s*$') {
        info 'test-signing already ON.'
    } else {
        info 'enabling test-signing (bcdedit /set testsigning on)...'
        & bcdedit /set testsigning on | Out-Null
        if ($LASTEXITCODE -eq 0) { $RebootNeeded = $true; warn 'test-signing enabled - a REBOOT is required before the driver can load.' }
        else { warn 'could not enable test-signing (Secure Boot must be OFF in firmware).' }
    }
}

# --- 5. (re)install + load ----------------------------------------------------
$target = Join-Path $env:SystemRoot "System32\drivers\$Service.sys"
info "installing driver image -> $target"
Stop-And-Remove
Copy-Item $Sys $target -Force

# Minifilter service: FileSystem/Recognizer + FSFilter class + Instances so
# `fltmc load` can attach it. Values mirror MeruKmon.inf (altitude/flags).
$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$Service"
& sc.exe create $Service type= filesys start= demand binPath= $target group= "FSFilter Activity Monitor" 2>&1 | Out-Null
New-Item -Path $svcKey -Force | Out-Null
New-ItemProperty -Path $svcKey -Name 'DependOnService' -PropertyType MultiString -Value @('FltMgr') -Force | Out-Null
$inst = Join-Path $svcKey 'Instances'
New-Item -Path $inst -Force | Out-Null
New-ItemProperty -Path $inst -Name 'DefaultInstance' -Value "$Service Instance" -Force | Out-Null
$def = Join-Path $inst "$Service Instance"
New-Item -Path $def -Force | Out-Null
New-ItemProperty -Path $def -Name 'Altitude' -Value ([string]$Altitude) -Force | Out-Null
New-ItemProperty -Path $def -Name 'Flags' -PropertyType DWord -Value 0 -Force | Out-Null

if ($NoLoad) { info 'installed (-NoLoad: not starting).'; exit 0 }
if ($RebootNeeded) {
    if ($Auto) {
        # Fully automatic: schedule ourselves to run once after the reboot to
        # load the (already signed + installed) driver, then reboot now.
        $self = $MyInvocation.MyCommand.Definition
        $cmd  = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$self`" -NoTestSigning"
        Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' `
            -Name 'MeruKmonLoad' -Value $cmd -Force
        warn 'test-signing enabled - rebooting now; the driver will auto-load after restart.'
        Start-Process shutdown -ArgumentList '/r','/t','8','/c','MeruDevTools: enabling test-signing to load MeruKmon' -NoNewWindow
        exit 3
    }
    warn 'installed, but reboot required (test-signing) before it can load. Reboot, then re-run with no args to load (or use -Auto / "meru autodeploy" to reboot automatically).'
    exit 3
}

info 'loading driver (fltmc load)...'
& fltmc load $Service 2>&1 | ForEach-Object { Write-Host "    $_" }
if ($LASTEXITCODE -ne 0) {
    warn 'fltmc load failed - trying sc start...'
    & sc.exe start $Service 2>&1 | ForEach-Object { Write-Host "    $_" }
    if ($LASTEXITCODE -ne 0) {
        warn 'driver did not load. Common causes: test-signing not active yet (reboot), or Secure Boot ON. See native\ring0_driver\README.md.'
        exit 1
    }
}
info "driver '$Service' loaded."
exit 0
