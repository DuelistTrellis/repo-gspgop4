<#
  build.ps1 — unified build for MeruDevTools (plan §D32, §18.5).

  Builds everything in order:
    [1] Rust workspace (all crates, release; includes static_triage + meru-scan CLI)
    [2] ring -1 VMM (nightly, x86_64-unknown-none) — if nightly toolchain present
    [3] .NET solution (C# bridge + unprotect engine + GUI)
    [4] .NET agent (IlDumper publish)
    [5] Assemble dist/ (native + include + unprotect + agent + gui)

  ring 0 (WDK driver, MeruKmon.sys) is built after ring -1 when the WDK
  toolchain is present (auto-detected; non-fatal / skipped otherwise). Signing +
  .cat generation are left for the deployment/test box. Pass -SkipRing0 to skip.

  Usage:
    pwsh build/build.ps1                              # build everything
    pwsh build/build.ps1 -Test                        # build + run all tests
    pwsh build/build.ps1 -Hardening                   # build + hardening suite
    pwsh build/build.ps1 -Baseline "C:\path\file.exe" # + regression gate
    pwsh build/build.ps1 -SkipDotnet                  # Rust-only build
    pwsh build/build.ps1 -SkipRing1                   # skip VMM build
    pwsh build/build.ps1 -SkipRing0                   # skip ring 0 WDK driver
    pwsh build/build.ps1 -Debug                       # debug profile
#>
param(
    [switch]$Test,
    [switch]$Hardening,
    [switch]$SkipDotnet,
    [switch]$SkipRing1,
    [switch]$SkipRing0,
    [switch]$Debug,
    [switch]$Bundle,
    [string]$Baseline,
    [string]$Configuration = "Release"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "dist"
$ring1Dir = Join-Path $root "engines\sandbox\crates\ring_minus1"
$profile = if ($Debug) { "" } else { "--release" }
$stepNum = 0
$totalSteps = if ($Bundle) { 6 } else { 5 }

function Step {
    param([string]$msg)
    $script:stepNum++
    Write-Host "`n== [$stepNum/$totalSteps] $msg ==" -ForegroundColor Cyan
}

function Bail {
    param([string]$msg)
    Write-Host "`nFAILED: $msg (exit code $LASTEXITCODE)" -ForegroundColor Red
    exit $LASTEXITCODE
}

Push-Location $root
try {
    # ── [1] Rust workspace ─────────────────────────────────────────────────
    Step "Rust platform (cargo build $profile)"
    $cargoArgs = @("build") + $(if ($profile) { @($profile) } else { @() })
    & cargo @cargoArgs
    if ($LASTEXITCODE) { Bail "cargo build" }

    if ($Test) {
        Write-Host "  >> cargo test $profile" -ForegroundColor DarkCyan
        $testArgs = @("test") + $(if ($profile) { @($profile) } else { @() })
        & cargo @testArgs
        if ($LASTEXITCODE) { Bail "cargo test" }
    }

    if ($Test -or $Hardening) {
        Write-Host "  >> cargo test -p meru_hardening (anti-detect + security audit)" -ForegroundColor DarkCyan
        & cargo test -p meru_hardening
        if ($LASTEXITCODE) { Bail "hardening tests" }

        Write-Host "  >> cargo clippy" -ForegroundColor DarkCyan
        & cargo clippy 2>&1 | Write-Host
    }

    # ── [2] ring -1 VMM ────────────────────────────────────────────────────
    if (-not $SkipRing1) {
        Step "ring -1 VMM (nightly, x86_64-unknown-none)"
        $hasNightly = $false
        try {
            $nightlyCheck = & rustup toolchain list 2>&1
            if ($nightlyCheck -match "nightly") { $hasNightly = $true }
        } catch {}

        if ($hasNightly -and (Test-Path $ring1Dir)) {
            Push-Location $ring1Dir
            try {
                & cargo +nightly build --target x86_64-unknown-none
                if ($LASTEXITCODE) {
                    Write-Host "  WARNING: ring -1 build failed (non-fatal, VT-x stend only)" -ForegroundColor Yellow
                }
            } finally { Pop-Location }
        } else {
            Write-Host "  SKIP: nightly toolchain or ring_minus1 dir not found" -ForegroundColor Yellow
        }
    } else {
        Step "ring -1 VMM — SKIPPED (-SkipRing1)"
    }

    # ── ring 0 driver (optional; needs the WDK) ────────────────────────────
    if (-not $SkipRing0) {
        Write-Host "`n== ring 0 MeruKmon driver (optional; needs WDK) ==" -ForegroundColor Cyan
        $ring0Cmd = Join-Path $PSScriptRoot "build-ring0.cmd"
        if ((Test-Path $ring0Cmd) -and ($IsWindows -or $env:OS -eq "Windows_NT")) {
            & cmd.exe /c "`"$ring0Cmd`""
            switch ($LASTEXITCODE) {
                0 { Write-Host "  ring 0 driver built OK: native\ring0_driver\x64\Release\MeruKmon.sys" -ForegroundColor Green }
                2 { Write-Host "  ring 0 driver SKIPPED (WDK toolchain not installed) — non-fatal" -ForegroundColor Yellow }
                default { Write-Host "  WARNING: ring 0 driver build failed (exit $LASTEXITCODE) — non-fatal" -ForegroundColor Yellow }
            }
        } else {
            Write-Host "  SKIP: build-ring0.cmd not found or non-Windows host" -ForegroundColor Yellow
        }
    }

    # ── [3] .NET solution ──────────────────────────────────────────────────
    if (-not $SkipDotnet) {
        Step ".NET solution (bridge + unprotect engine + GUI)"
        $slnx = Join-Path $root "MeruDevTools.slnx"
        if (Test-Path $slnx) {
            dotnet build $slnx -c $Configuration -m:1 -p:UseSharedCompilation=false
            if ($LASTEXITCODE) { Bail "dotnet build" }

            if ($Test) {
                Write-Host "  >> dotnet test (C# bridge)" -ForegroundColor DarkCyan
                $testProj = Join-Path $root "dotnet\Sandbox.Tests\MeruHost.Tests.csproj"
                if (Test-Path $testProj) {
                    dotnet test $testProj -c $Configuration --no-build
                    if ($LASTEXITCODE) { Bail "MeruHost.Tests" }
                }
                $ilTestProj = Join-Path $root "dotnet\IlDumper.Tests\IlDumper.Tests.csproj"
                if (Test-Path $ilTestProj) {
                    dotnet test $ilTestProj -c $Configuration --no-build
                    if ($LASTEXITCODE) { Bail "IlDumper.Tests" }
                }
            }
        } else {
            Write-Host "  SKIP: MeruDevTools.slnx not found" -ForegroundColor Yellow
        }
    } else {
        Step ".NET solution — SKIPPED (-SkipDotnet)"
    }

    # ── [4] .NET agent publish ─────────────────────────────────────────────
    Step ".NET agent (IlDumper publish)"
    $agentPub = Join-Path $dist "agent"
    $ilDumperProj = Join-Path $root "dotnet\IlDumper\IlDumper.csproj"
    if ((-not $SkipDotnet) -and (Test-Path $ilDumperProj)) {
        dotnet publish $ilDumperProj -c $Configuration -o $agentPub
        if ($LASTEXITCODE) { Bail "IlDumper publish" }
    } else {
        Write-Host "  SKIP: IlDumper not available or -SkipDotnet" -ForegroundColor Yellow
    }

    # ── [5] Assemble dist/ ─────────────────────────────────────────────────
    Step "Assemble dist/"
    if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
    New-Item -ItemType Directory -Force $dist | Out-Null
    New-Item -ItemType Directory -Force (Join-Path $dist "native") | Out-Null
    New-Item -ItemType Directory -Force (Join-Path $dist "include") | Out-Null

    # Rust cdylib
    $releaseDir = if ($Debug) { "debug" } else { "release" }
    foreach ($n in @("meru_host.dll", "libmeru_host.so", "libmeru_host.dylib",
                     "meru_host.dll.lib", "meru_host.pdb")) {
        $p = Join-Path $root "target\$releaseDir\$n"
        if (Test-Path $p) { Copy-Item $p (Join-Path $dist "native") -Force }
    }

    # C header
    $hdr = Join-Path $root "include\meru_host.h"
    if (Test-Path $hdr) { Copy-Item $hdr (Join-Path $dist "include") -Force }

    # Headless CLI (one-button static scan): meru-scan
    New-Item -ItemType Directory -Force (Join-Path $dist "cli") | Out-Null
    $exeSuffix = if ($IsWindows -or $env:OS -eq "Windows_NT") { ".exe" } else { "" }
    $scanBin = Join-Path $root "target\$releaseDir\meru-scan$exeSuffix"
    if (Test-Path $scanBin) { Copy-Item $scanBin (Join-Path $dist "cli") -Force }

    # ring -1 VMM binary
    $vmmBin = Join-Path $ring1Dir "target\x86_64-unknown-none\$releaseDir\ring_minus1"
    $vmmBinDbg = Join-Path $ring1Dir "target\x86_64-unknown-none\debug\ring_minus1"
    foreach ($v in @($vmmBin, $vmmBinDbg)) {
        if (Test-Path $v) {
            Copy-Item $v (Join-Path $dist "native\meru_vmm.bin") -Force
            break
        }
    }

    # ring 0 driver (if the WDK build produced it)
    $drvSys = Join-Path $root "native\ring0_driver\x64\Release\MeruKmon.sys"
    if (Test-Path $drvSys) {
        Copy-Item $drvSys (Join-Path $dist "native") -Force
        $drvInf = Join-Path $root "native\ring0_driver\x64\Release\MeruKmon.inf"
        if (Test-Path $drvInf) { Copy-Item $drvInf (Join-Path $dist "native") -Force }
    }

    # Managed bridge + unprotect binaries
    $bin = Join-Path $root "bin\$Configuration"
    if (Test-Path $bin) {
        Copy-Item $bin (Join-Path $dist "unprotect") -Recurse -Force
    }

    # .NET agent
    if (Test-Path $agentPub) {
        # Already published there
    }

    # WPF GUI
    $guiOut = Join-Path $bin "gui-wpf"
    if (Test-Path $guiOut) {
        Copy-Item $guiOut (Join-Path $dist "gui") -Recurse -Force
        foreach ($n in @("meru_host.dll", "libmeru_host.so")) {
            $p = Join-Path $root "target\$releaseDir\$n"
            if (Test-Path $p) { Copy-Item $p (Join-Path $dist "gui") -Force }
        }
        if (Test-Path $agentPub) {
            Copy-Item $agentPub (Join-Path $dist "gui\agent") -Recurse -Force
        }
    }

    # GUI resources (XAML themes, localization, redesign)
    $guiRes = Join-Path $root "apps\gui-wpf"
    if (Test-Path $guiRes) {
        $guiResDist = Join-Path $dist "gui-wpf-resources"
        New-Item -ItemType Directory -Force $guiResDist | Out-Null
        Copy-Item (Join-Path $guiRes "Resources") $guiResDist -Recurse -Force -ErrorAction SilentlyContinue
        Copy-Item (Join-Path $guiRes "*.cs") $guiResDist -Force -ErrorAction SilentlyContinue
        Copy-Item (Join-Path $guiRes "*.xaml") $guiResDist -Force -ErrorAction SilentlyContinue
    }

    # Docs
    foreach ($doc in @("README.md", "LICENSE", "NOTICE", "THIRD_PARTY.md")) {
        $p = Join-Path $root $doc
        if (Test-Path $p) { Copy-Item $p $dist -Force }
    }

    # ── [6] Single-exe bundle (optional) ───────────────────────────────────
    # Fold the entire assembled dist/ tree (GUI + native host + ring -1 image +
    # data assets + agent) into ONE self-extracting MeruDevTools.exe using the
    # in-repo custom bundler (tools/meru_bundler). The launcher stub self-
    # extracts to %LOCALAPPDATA%\MeruDevTools\runtime on first run, wires up
    # MERU_HOME / PATH / PYTHONPATH / MERU_DATA_DIR, and execs the GUI.
    if ($Bundle) {
        Step "Single-exe bundle (custom bundler -> MeruDevTools.exe)"
        & cargo build --release -p meru_bundler --bins
        if ($LASTEXITCODE) { Bail "meru_bundler build" }
        $exe = if ($IsWindows -or $env:OS -eq "Windows_NT") { ".exe" } else { "" }
        $pack = Join-Path $root "target\release\meru-pack$exe"
        $stub = Join-Path $root "target\release\meru-launcher$exe"
        # Preferred entry: the published WPF GUI; fall back to the CLI.
        $entry = $null
        foreach ($cand in @("gui/MeruDevTools$exe", "gui/MeruDevTools.exe", "unprotect/MeruDevTools.Cli$exe")) {
            if (Test-Path (Join-Path $dist ($cand -replace '/', [IO.Path]::DirectorySeparatorChar))) { $entry = $cand; break }
        }
        if (-not $entry) {
            Write-Host "  WARNING: no GUI/CLI entry found in dist/; skipping single-exe bundle" -ForegroundColor Yellow
        } else {
            $bundleOut = Join-Path $dist "MeruDevTools$exe"
            & $pack --stub $stub --payload $dist --entry $entry --out $bundleOut
            if ($LASTEXITCODE) { Bail "meru-pack" }
            Write-Host "  single-exe -> $bundleOut (entry: $entry)" -ForegroundColor Green
        }
    }

    Write-Host "`n== BUILD COMPLETE -> $dist ==" -ForegroundColor Green
    Write-Host "Contents:" -ForegroundColor DarkGray
    Get-ChildItem $dist -Recurse -File | ForEach-Object {
        Write-Host "  $($_.FullName.Replace($dist, ''))" -ForegroundColor DarkGray
    }

    # ── Regression gate ────────────────────────────────────────────────────
    if ($Baseline) {
        Write-Host "`n== regression gate: unprotect ==" -ForegroundColor Cyan
        & (Join-Path $PSScriptRoot "check-unprotect-baseline.ps1") -Target $Baseline
    }
}
finally {
    Pop-Location
}
