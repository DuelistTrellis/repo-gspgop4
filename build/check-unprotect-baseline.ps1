<#
  check-unprotect-baseline.ps1 — regression gate for the `unprotect` engine.

  Reproduces the MBLinkCluster.exe VM-devirtualization baseline and asserts the
  invariant "569/569 VERIFIED" that the master plan (§12, §16, §18) requires to
  stay green across the platform restructure. Uses the committed runtime image
  dump in vm-analysis/ (no execution of the protected target is needed).

  Prereqs (installed once in the session/blueprint):
    - .NET 10 SDK + runtime, `ilverify` global tool
    - .NET Framework 4.8 reference assemblies (VM_REFDIR default)
    - the sample target MBLinkCluster.exe (pass -Target)

  Usage:
    pwsh build/check-unprotect-baseline.ps1 -Target "C:\path\MBLinkCluster.exe"
#>
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [int]$Expected = 569
)
$ErrorActionPreference = "Stop"
$root   = Split-Path -Parent $PSScriptRoot
$ana    = Join-Path $root "vm-analysis"
$work   = Join-Path $root "repro"
$deps   = Join-Path $work "deps"
New-Item -ItemType Directory -Force $work, $deps | Out-Null

# Locate the unprotect VM engine (pre- or post-migration path).
$vaCandidates = @(
    (Join-Path $root "engines\unprotect\Vmanalyzer\bin\Release\net10.0\vmanalyzer.dll"),
    (Join-Path $root "Modules\Vmanalyzer\bin\Release\net10.0\vmanalyzer.dll")
)
$va = $vaCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $va) { throw "vmanalyzer.dll not found; build the unprotect engine first ($($vaCandidates -join ', '))." }

$ceCandidates = @(
    (Join-Path $root "engines\unprotect\costura-extract\bin\Release\net10.0\costura-extract.dll"),
    (Join-Path $root "Modules\costura-extract\bin\Release\net10.0\costura-extract.dll")
)
$ce = $ceCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

$src = Join-Path $work "MBLinkCluster.exe"
Copy-Item $Target $src -Force
if ($ce) { dotnet $ce $src $deps | Out-Null }   # extract Costura deps for ilverify refs

$env:VM_SEMANTICS  = Join-Path $ana "handler_semantics.tsv"
$env:VM_DELTAS     = Join-Path $ana "handler_deltas.tsv"
$env:VM_EXTRA_REFS = $deps
$env:VM_EH = "1"; $env:VM_EH_REGIONS = "1"
$env:VM_CLEAN_ARGS = "1"; $env:VM_COPYPROP = "1"; $env:VM_ALGEBRA = "1"
$env:VM_REBIND = "1"; $env:VM_SCCP = "1"; $env:VM_CLEAN_NONVM = "1"

$out = Join-Path $work "out.exe"
$log = & dotnet $va devirt `
    (Join-Path $ana "opcode_table_new.tsv.image.bin") (Join-Path $ana "opcode_table.tsv") `
    (Join-Path $ana "handlers.tsv") (Join-Path $ana "methodids.tsv") $src $out 2>&1
$log | Write-Host

$m = ($log | Select-String -Pattern "verified=(\d+) written=(\d+)" | Select-Object -Last 1).Matches
if (-not $m) { throw "REGRESSION: no verified/written line in devirt output." }
$verified = [int]$m[0].Groups[1].Value
$written  = [int]$m[0].Groups[2].Value
Write-Host "`nBaseline: verified=$verified written=$written (expected $Expected)"
if ($verified -lt $Expected -or $written -lt $Expected) {
    throw "REGRESSION: unprotect baseline dropped below $Expected (verified=$verified written=$written)."
}
Write-Host "OK: unprotect baseline holds $Expected/$Expected." -ForegroundColor Green
