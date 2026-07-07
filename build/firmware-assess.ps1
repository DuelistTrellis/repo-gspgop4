<#
  firmware-assess.ps1 - ring -2 / ring -3 firmware security assessment.

  Purpose: find the ring -2 (SMM) attack surface on the local machine - on an
  older board such as the ASUS P8Z77-V LX this is where an unlocked SMRAM /
  writable BIOS flash is the realistic entry point. This is DEFENSIVE: it only
  *reads* firmware status, it never executes code in SMM.

  Two layers:
    * me_detect (built by 'meru install') - our own ring -2/-3 probes;
    * CHIPSEC   - the industry framework (github.com/chipsec/chipsec). We drive
      chipsec_main for the SMM/BIOS modules and summarise the verdicts.

  CHIPSEC loads its own kernel helper driver, so it needs: admin, test-signing
  ON (Secure Boot OFF), and Python. We auto-provision what we can (pip install)
  and report clearly what the box still needs.

  Usage:
    powershell -ExecutionPolicy Bypass -File firmware-assess.ps1
    ... -Modules common.bios_wp,common.smm,common.smm_dma,common.spi_lock
    ... -Full          # run the whole chipsec_main module set
    ... -NoInstall     # do not attempt 'pip install chipsec'
#>
[CmdletBinding()]
param(
    [string[]]$Modules = @('common.bios_wp','common.smm','common.smm_dma','common.spi_lock','common.spi_desc','common.bios_ts'),
    [switch]$Full,
    [switch]$NoInstall,
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'
function info($m){ Write-Host "  firmware: $m" }
function warn($m){ Write-Host "  firmware: WARNING: $m" -ForegroundColor Yellow }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$Root      = (Resolve-Path (Join-Path $ScriptDir '..')).Path
$LogDir    = Join-Path $Root 'logs'
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
$Stamp     = Get-Date -Format 'yyyyMMdd-HHmmss'
$Log       = Join-Path $LogDir "firmware-assess-$Stamp.log"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) {
    if ($Elevated) { warn 'not elevated; CHIPSEC needs admin.'; }
    else {
        info 'requesting administrator elevation (UAC)...'
        $argl = @('-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$($MyInvocation.MyCommand.Definition)`"",'-Elevated')
        if ($Full)      { $argl += '-Full' }
        if ($NoInstall) { $argl += '-NoInstall' }
        if ($Modules)   { $argl += @('-Modules', ($Modules -join ',')) }
        $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $argl -Verb RunAs -PassThru -Wait
        exit $p.ExitCode
    }
}

# --- our own detector (me_detect via a tiny runner if present) ----------------
info "log: $Log"
"===== MeruDevTools firmware assessment $Stamp =====" | Out-File $Log

# --- locate Python ------------------------------------------------------------
$PyExe = $null; $PyPre = @()
foreach ($c in 'py','python','python3') {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd) { $PyExe = $cmd.Source; if ($c -eq 'py') { $PyPre = @('-3') }; break }
}
if (-not $PyExe) {
    warn 'Python not found. Install it (winget install Python.Python.3.12), then re-run "meru firmware".'
    warn 'Skipping CHIPSEC; the me_detect module (built by "meru install") still covers basic probes.'
    exit 2
}
function Py {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$a)
    # Native stderr must not become a terminating error under EAP=Stop.
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $PyExe @PyPre @a } finally { $ErrorActionPreference = $old }
}
info "python: $PyExe $($PyPre -join ' ')"

# --- ensure CHIPSEC -----------------------------------------------------------
$haveChipsec = $false
Py -c 'import chipsec' 2>$null ; if ($LASTEXITCODE -eq 0) { $haveChipsec = $true }
if (-not $haveChipsec -and -not $NoInstall) {
    info 'installing CHIPSEC (pip install chipsec)...'
    Py -m pip install --disable-pip-version-check chipsec 2>&1 | Tee-Object -FilePath $Log -Append | Out-Null
    Py -c 'import chipsec' 2>$null ; if ($LASTEXITCODE -eq 0) { $haveChipsec = $true }
}
if (-not $haveChipsec) {
    warn 'CHIPSEC not available. It needs a C compiler/driver for Windows; see https://chipsec.github.io.'
    warn "You can install manually:  $PyExe $($PyPre -join ' ') -m pip install chipsec   (admin, test-signing ON)."
    exit 2
}

# --- test-signing must be on for CHIPSEC's driver to load ---------------------
$bcd = (& bcdedit /enum '{current}') 2>$null | Out-String
if ($bcd -notmatch '(?im)^\s*testsigning\s+Yes\s*$') {
    warn 'test-signing is OFF - CHIPSEC''s helper driver will not load.'
    warn 'Run "meru deploy" (enables test-signing) then REBOOT (Secure Boot must be OFF), then "meru firmware".'
}

# --- run CHIPSEC --------------------------------------------------------------
$modArgs = @()
if (-not $Full) { foreach ($m in $Modules) { $modArgs += @('-m', $m) } }
$desc = if ($Full) { '(full module set)' } else { ($Modules -join ', ') }
info "running chipsec_main $desc ..."
$out = Py -m chipsec_main @modArgs 2>&1
$out | Tee-Object -FilePath $Log -Append | Out-Null

# --- summarise the ring -2 verdicts -------------------------------------------
$passed  = ($out | Select-String -Pattern 'PASSED').Count
$failed  = ($out | Select-String -Pattern 'FAILED').Count
$warned  = ($out | Select-String -Pattern 'WARNING').Count
Write-Host ''
Write-Host '  ================ ring -2 / SMM assessment ================'
$out | Select-String -Pattern '^\s*\[.\]\s|PASSED|FAILED|WARNING|ERROR' |
    ForEach-Object { Write-Host ("  " + $_.Line.Trim()) }
Write-Host '  ----------------------------------------------------------'
Write-Host "  PASSED=$passed  FAILED=$failed  WARNING=$warned"
Write-Host "  full log: $Log"
Write-Host '  Key ring -2 checks: SMRAM D_LCK (common.smm), BIOS write-protect'
Write-Host '  BLE/SMM_BWP (common.bios_wp), SPI protected ranges (common.spi_lock).'
Write-Host '  A FAILED here is the realistic ring -2 entry point on this board.'
Write-Host '  =========================================================='
if ($failed -gt 0) { exit 1 }
exit 0
