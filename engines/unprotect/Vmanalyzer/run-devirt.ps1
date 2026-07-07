<#
  run-devirt.ps1 - end-to-end runtime devirtualization of a .NET Reactor 7.5
  "437E017E" VM-protected target.

  The VM bytecode is NOT present on disk: .NET Reactor (and, for this sample,
  an additional VMProtect native layer) only materializes it in memory at
  runtime. So devirt needs a *live* image dump - this script automates the
  whole flow:

     1. build vmtrace (net48/x86) + vmanalyzer (net10)
     2. vmtrace: run the target, dump the live mapped image + opcode table
     3. vmtrace --costura: extract the Costura.Fody-embedded dependencies
        (MetroFramework, ...) so ilverify can resolve them
     4. vmanalyzer devirt: lower the VM bytecode back to CIL, verify each
        recompiled method with ilverify and write back only the ones that pass

  SAFETY: step 2 EXECUTES the (still-protected) target. Only run inside a
  disposable, isolated VM.

  Usage:
     ./run-devirt.ps1 -Target "C:\path\MBLinkCluster.exe" [-Work .\work] [-BudgetSec 30]
     # if a plain run yields lowered<569 (target aborts its own startup before all
     # method bodies decrypt), force every methodId through the dispatcher pre-dump:
     ./run-devirt.ps1 -Target "C:\path\MBLinkCluster.exe" -ForceDecrypt

  By default the devirt step runs the proven minimum-goto cleanup configuration
  (VM_EH + VM_COPYPROP + VM_ALGEBRA + VM_REBIND + VM_SCCP + VM_CLEAN_ARGS +
  VM_CLEAN_NONVM), which decompiles to ~840 goto while holding 569/569 VERIFIED.
  Pass -RawLower to skip all cleanup and emit the unoptimized lowering instead.
#>
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [string]$Work = "work",
    [int]$BudgetSec = 30,
    # -ForceDecrypt: don't rely on the target surviving its own startup. Instead of letting natural
    # execution decrypt method bodies lazily (which on some machines aborts early in a
    # TypeInitializationException after only a handful of methods), construct the VM directly and drive
    # every methodId in vm-analysis/methodids.tsv through the dispatcher to force-decrypt all bodies
    # before the image dump. Use this when a plain run yields lowered<569.
    [switch]$ForceDecrypt,
    # -RawLower: emit the bare VM->CIL lowering without the goto-minimizing cleanup pipeline.
    # The default (this switch absent) enables the verified minimum-goto configuration below.
    [switch]$RawLower
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)   # repo root
$va   = Join-Path $PSScriptRoot "vmanalyzer.csproj"
$vt   = Join-Path $root "tools\necrobit-vmtrace\vmtrace.csproj"
$ana  = Join-Path $root "vm-analysis"

New-Item -ItemType Directory -Force -Path $Work | Out-Null
$img    = Join-Path $Work "optable.tsv.image.bin"
$optab  = Join-Path $Work "optable.tsv"
$deps   = Join-Path $Work "deps"
$outAsm = Join-Path $Work ("{0}_devirt{1}" -f [IO.Path]::GetFileNameWithoutExtension($Target), [IO.Path]::GetExtension($Target))

Write-Host "== build ==" -ForegroundColor Cyan
dotnet build -c Release $vt | Select-Object -Last 2
dotnet build -c Release $va | Select-Object -Last 2

$vtExe   = Join-Path $root "bin\Release\net48\vmtrace.exe"
$vaDll   = Join-Path $PSScriptRoot "bin\Release\net10.0\vmanalyzer.dll"

if ($ForceDecrypt) {
    Write-Host "== runtime image + opcode-table dump (FORCE-DECRYPT: drives all methodIds) ==" -ForegroundColor Cyan
    & $vtExe $Target $optab --force-decrypt (Join-Path $ana "methodids.tsv")
} else {
    Write-Host "== runtime image + opcode-table dump (executes target) ==" -ForegroundColor Cyan
    & $vtExe $Target $optab $BudgetSec
}

Write-Host "== extract Costura-embedded deps (ilverify refs) ==" -ForegroundColor Cyan
& $vtExe $Target $optab --costura $deps

Write-Host "== devirt ==" -ForegroundColor Cyan
$env:VM_SEMANTICS = Join-Path $ana "handler_semantics.tsv"
$env:VM_DELTAS    = Join-Path $ana "handler_deltas.tsv"
$env:VM_EXTRA_REFS = $deps
if (-not $RawLower) {
    # Proven minimum-goto configuration: ~840 goto in the ILSpy decompile while every one of the
    # 569 VM methods stays 569/569 VERIFIED (each pass is independently ilverify/trace-gated, with
    # per-method fallback to the verified baseline, so the verified count can never drop). Measured
    # against the committed devirt-output result; the aggressive structural passes
    # (VM_UNFLATTEN / VM_DEFLATTEN / VM_COALESCE / VM_FOLD / VM_STRUCTURE) all REGRESS goto here, so
    # they are explicitly cleared to guarantee 840 regardless of any ambient environment variables.
    Remove-Item Env:VM_UNFLATTEN,Env:VM_DEFLATTEN,Env:VM_COALESCE,Env:VM_FOLD,Env:VM_STRUCTURE -ErrorAction SilentlyContinue
    $env:VM_EH = "1"; $env:VM_EH_REGIONS = "1"
    $env:VM_CLEAN_ARGS = "1"; $env:VM_COPYPROP = "1"; $env:VM_ALGEBRA = "1"
    $env:VM_REBIND = "1"; $env:VM_SCCP = "1"; $env:VM_CLEAN_NONVM = "1"
    Write-Host "   cleanup: VM_EH+COPYPROP+ALGEBRA+REBIND+SCCP+CLEAN_ARGS+CLEAN_NONVM (min-goto, 569/569)" -ForegroundColor DarkGray
}
dotnet $vaDll devirt $img (Join-Path $ana "opcode_table.tsv") (Join-Path $ana "handlers.tsv") (Join-Path $ana "methodids.tsv") $Target $outAsm

Write-Host "`nReport: $outAsm.devirt-report.tsv" -ForegroundColor Green
Write-Host "Output: $outAsm"
