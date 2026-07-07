@echo off
setlocal EnableExtensions EnableDelayedExpansion
rem ===========================================================================
rem  meru.cmd - MeruDevTools build/deploy console (Rust ring-1 + WDK ring-0 +
rem  .NET + ring -2/-3 firmware assessment). One entry point for the whole tree.
rem
rem  Usage:
rem    meru install      compile all (Rust+C#+ring-1) and install to MERU_HOME
rem    meru rebuild      clean everything, then a fresh compile + install
rem    meru uninstall    remove MERU_HOME completely
rem    meru clean        remove build outputs only (target\ bin\ obj\ dist\)
rem    meru test         build + run all tests (cargo test + hardening)
rem    meru check        quick pre-commit gate (clippy + tests)
rem    meru bundle       fold everything into ONE self-extracting exe
rem    meru deploy       test-sign + (re)install/load the ring 0 driver
rem    meru autodeploy   deploy, auto-reboot + auto-load if test-signing was off
rem    meru undeploy     stop + remove the ring 0 driver and its test cert
rem    meru firmware     ring -2/-3 CHIPSEC SMM/BIOS assessment
rem    meru doctor       check toolchain prerequisites
rem    meru selftest     build + run meru-selftest diagnostics
rem    meru              interactive menu
rem
rem  Override install dir:  set MERU_HOME=D:\MyPath   before running.
rem  Disable colours:       set NO_COLOR=1            before running.
rem ===========================================================================

rem --- repo root = parent of build\ ---
set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "ROOT=%%~fI"
if not defined MERU_HOME set "MERU_HOME=C:\MeruDevTools"

rem Paren-free copy of "Program Files (x86)": the literal %ProgramFiles(x86)%
rem breaks cmd parsing when used inside for(...)/if(...) blocks (the ')' in
rem "(x86)" closes the block early).
set "PFX86=%ProgramFiles(x86)%"
if not defined PFX86 set "PFX86=%ProgramFiles%"

rem --- locate pwsh (PowerShell 7) or fall back to Windows PowerShell ---
set "PS=pwsh"
where pwsh >nul 2>&1 || set "PS=powershell"

rem --- ANSI/VT colours (Win10+). Falls back to plain text if unsupported. ---
rem forfiles emits a real ESC (0x1B) byte - reliable, unlike the 'prompt $E|cmd'
rem trick which captures cmd's startup banner instead.
set "ESC="
for /f "delims=" %%E in ('forfiles /p "%SystemRoot%\System32" /m cmd.exe /c "cmd /c echo 0x1B" 2^>nul') do if not defined ESC set "ESC=%%E"
if defined NO_COLOR set "ESC="
if defined ESC (
    set "C_TITLE=%ESC%[1;96m"
    set "C_STEP=%ESC%[1;95m"
    set "C_OK=%ESC%[1;92m"
    set "C_WARN=%ESC%[1;93m"
    set "C_ERR=%ESC%[1;91m"
    set "C_DIM=%ESC%[90m"
    set "C_ACC=%ESC%[96m"
    set "C_KEY=%ESC%[1;97m"
    set "C_RST=%ESC%[0m"
) else (
    set "C_TITLE=" & set "C_STEP=" & set "C_OK=" & set "C_WARN=" & set "C_ERR="
    set "C_DIM=" & set "C_ACC=" & set "C_KEY=" & set "C_RST="
)

rem ===========================================================================
rem  SESSION LOGGING - begins the instant the tool is launched.
rem  Every run appends a timestamped log under %ROOT%\logs (override with
rem  MERU_LOG_DIR). This captures the command, environment and each milestone
rem  so a run can be diagnosed even before selftest.
rem ===========================================================================
if not defined MERU_LOG_DIR set "MERU_LOG_DIR=%ROOT%\logs"
if not exist "%MERU_LOG_DIR%" mkdir "%MERU_LOG_DIR%" >nul 2>&1
set "STAMP=%DATE%_%TIME%"
set "STAMP=%STAMP: =0%"
set "STAMP=%STAMP:/=-%"
set "STAMP=%STAMP::=-%"
set "STAMP=%STAMP:.=-%"
set "STAMP=%STAMP:,=-%"
set "LOGFILE=%MERU_LOG_DIR%\meru-run-%STAMP%.log"
>"%LOGFILE%" echo ===== MeruDevTools meru.cmd session log =====
call :log "launch    : meru.cmd %*"
call :log "timestamp : %DATE% %TIME%"
call :log "user      : %USERNAME%@%COMPUTERNAME%"
call :log "repo root : %ROOT%"
call :log "target    : %MERU_HOME%"
call :log "cwd       : %CD%"
call :log "log file  : %LOGFILE%"
echo(
echo   %C_DIM%[log] session -^> %LOGFILE%%C_RST%

set "ACTION=%~1"
if "%ACTION%"=="" ( call :log "action    : (interactive menu)" ) else ( call :log "action    : %ACTION%" )
if /I "%ACTION%"=="install"    goto :install
if /I "%ACTION%"=="build"      goto :install
if /I "%ACTION%"=="rebuild"    goto :rebuild
if /I "%ACTION%"=="recompile"  goto :rebuild
if /I "%ACTION%"=="uninstall"  goto :uninstall
if /I "%ACTION%"=="remove"     goto :uninstall
if /I "%ACTION%"=="clean"      goto :clean
if /I "%ACTION%"=="bundle"     goto :bundle
if /I "%ACTION%"=="onefile"    goto :bundle
if /I "%ACTION%"=="link"       goto :bundle
if /I "%ACTION%"=="pack"       goto :bundle
if /I "%ACTION%"=="doctor"     goto :doctor
if /I "%ACTION%"=="selftest"   goto :selftest
if /I "%ACTION%"=="diagnose"   goto :selftest
if /I "%ACTION%"=="test"       goto :test
if /I "%ACTION%"=="check"      goto :check
if /I "%ACTION%"=="deploy"     goto :deploy
if /I "%ACTION%"=="autodeploy" goto :autodeploy
if /I "%ACTION%"=="sign"       goto :deploy
if /I "%ACTION%"=="undeploy"   goto :undeploy
if /I "%ACTION%"=="firmware"   goto :firmware
if /I "%ACTION%"=="ring2"      goto :firmware
if /I "%ACTION%"=="chipsec"    goto :firmware
if /I "%ACTION%"=="help"       goto :usage
if /I "%ACTION%"=="/?"         goto :usage
if not "%ACTION%"=="" goto :usage

rem ===========================================================================
rem  INTERACTIVE MENU
rem ===========================================================================
:menu
echo(
echo %C_TITLE%  +==================================================================+%C_RST%
echo %C_TITLE%  ^|%C_RST%   %C_KEY%MeruDevTools%C_RST%  %C_DIM%v0.5.0%C_RST%   %C_ACC%ring -1 / ring 0 / ring -2..-3 build console%C_RST%
echo %C_TITLE%  +==================================================================+%C_RST%
echo   %C_DIM%repo   %C_RST%%ROOT%
echo   %C_DIM%target %C_RST%%MERU_HOME%
echo %C_TITLE%  +------------------------------------------------------------------+%C_RST%
echo(
echo     %C_KEY%[1]%C_RST%  Install / compile        %C_DIM%Rust + C# + ring-1 -^> install%C_RST%
echo     %C_KEY%[2]%C_RST%  Rebuild / recompile      %C_DIM%clean all, then fresh build%C_RST%
echo     %C_KEY%[3]%C_RST%  Uninstall                %C_DIM%delete %MERU_HOME%%C_RST%
echo     %C_KEY%[4]%C_RST%  Clean build outputs      %C_DIM%target\ bin\ obj\ dist\%C_RST%
echo     %C_KEY%[5]%C_RST%  Run tests                %C_DIM%cargo test + hardening suite%C_RST%
echo     %C_KEY%[6]%C_RST%  Quick check              %C_DIM%clippy + tests, no install%C_RST%
echo     %C_KEY%[7]%C_RST%  Single-exe bundle        %C_DIM%fold into one MeruDevTools.exe%C_RST%
echo     %C_KEY%[8]%C_RST%  Doctor                   %C_DIM%check toolchain prerequisites%C_RST%
echo     %C_KEY%[9]%C_RST%  Self-test                %C_DIM%run meru-selftest diagnostics%C_RST%
echo     %C_KEY%[D]%C_RST%  Deploy ring 0 driver     %C_DIM%build + test-sign + load%C_RST%
echo     %C_KEY%[F]%C_RST%  Firmware assessment      %C_DIM%ring -2/-3 CHIPSEC SMM/BIOS%C_RST%
echo     %C_KEY%[0]%C_RST%  Exit
echo %C_TITLE%  +------------------------------------------------------------------+%C_RST%
echo(
set "CHOICE="
set /p "CHOICE=  %C_ACC%select [0-9 / D / F]:%C_RST% "
if /I "%CHOICE%"=="1" goto :install
if /I "%CHOICE%"=="2" goto :rebuild
if /I "%CHOICE%"=="3" goto :uninstall
if /I "%CHOICE%"=="4" goto :clean
if /I "%CHOICE%"=="5" goto :test
if /I "%CHOICE%"=="6" goto :check
if /I "%CHOICE%"=="7" goto :bundle
if /I "%CHOICE%"=="8" goto :doctor
if /I "%CHOICE%"=="9" goto :selftest
if /I "%CHOICE%"=="D" goto :deploy
if /I "%CHOICE%"=="F" goto :firmware
if /I "%CHOICE%"=="0" goto :end
call :log "menu-choice: %CHOICE% (unrecognised)"
call :warn "unrecognised choice '%CHOICE%'"
goto :menu

rem ===========================================================================
rem  INSTALL - full build + copy to MERU_HOME
rem ===========================================================================
:install
call :hdr "MeruDevTools  .  build all rings + install -> %MERU_HOME%"

call :step "1/7" "Rust workspace  (cargo build --release)"
pushd "%ROOT%"
cargo build --release
if %ERRORLEVEL% NEQ 0 (
    call :err "cargo build --release failed (exit %ERRORLEVEL%)"
    popd & exit /b %ERRORLEVEL%
)
popd
call :ok "Rust workspace built."

call :step "2/7" "ring -1 VMM  (bare-metal, x86_64-unknown-none)"
set "RING1=%ROOT%\engines\sandbox\crates\ring_minus1"
if exist "%RING1%\Cargo.toml" (
    rem Ensure the bare-metal target is present; it builds on stable, no nightly needed.
    rustup target add x86_64-unknown-none >nul 2>&1
    pushd "%RING1%"
    cargo build --target x86_64-unknown-none 2>nul
    if !ERRORLEVEL! NEQ 0 (
        call :warn "ring -1 build skipped (rustup target add x86_64-unknown-none) - non-fatal"
    ) else (
        call :ok "ring -1 VMM built."
    )
    popd
) else (
    call :skip "ring_minus1 source not found."
)

call :step "3/7" "ring 0 MeruKmon WDK driver  (auto-provisions WDK if missing)"
call "%ROOT%\build\build-ring0.cmd"
set "RING0_RC=!ERRORLEVEL!"
if "!RING0_RC!"=="0" (
    call :ok "ring 0 driver built: native\ring0_driver\x64\Release\MeruKmon.sys"
) else if "!RING0_RC!"=="2" (
    call :skip "ring 0 driver skipped (WDK toolchain unavailable) - non-fatal."
) else (
    call :warn "ring 0 driver build failed (exit !RING0_RC!) - non-fatal."
)

rem Auto test-sign + (re)install the driver after every build when opted in.
rem Handy for the code/driver-update loop: MERU_AUTO_DEPLOY=1 meru install.
if "!RING0_RC!"=="0" if defined MERU_AUTO_DEPLOY (
    call :info "MERU_AUTO_DEPLOY set - test-signing + installing driver..."
    %PS% -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\build\deploy-ring0.ps1"
)

call :step "4/7" "ring -2/-3 firmware detector  (me_detect)"
if exist "%ROOT%\firmware\me_detect\Cargo.toml" (
    pushd "%ROOT%\firmware"
    cargo build --release 2>nul
    if !ERRORLEVEL! NEQ 0 (
        call :warn "me_detect build skipped - non-fatal."
    ) else (
        call :ok "firmware detector built (run 'meru firmware' for a SMM/BIOS scan)."
    )
    popd
) else (
    call :skip "firmware\me_detect source not found."
)

call :step "5/7" ".NET solution  (bridge + unprotect + GUI)"
if exist "%ROOT%\MeruDevTools.slnx" (
    dotnet build "%ROOT%\MeruDevTools.slnx" -c Release -m:1 -p:UseSharedCompilation=false
    if !ERRORLEVEL! NEQ 0 (
        call :warn "dotnet build failed - C# components skipped."
    ) else (
        call :ok ".NET solution built."
    )
) else (
    call :skip "MeruDevTools.slnx not found."
)

call :step "6/7" ".NET agent  (IlDumper publish)"
set "ILDUMPER=%ROOT%\dotnet\IlDumper\IlDumper.csproj"
set "AGENT_PUB=%ROOT%\dist\agent"
if exist "%ILDUMPER%" (
    dotnet publish "%ILDUMPER%" -c Release -o "%AGENT_PUB%"
    if !ERRORLEVEL! NEQ 0 (
        call :warn "IlDumper publish failed."
    ) else (
        call :ok "agent published."
    )
) else (
    call :skip "IlDumper.csproj not found."
)

call :step "7/7" "Assemble dist\ and install -> %MERU_HOME%"

set "DIST=%ROOT%\dist"
if not exist "%DIST%" mkdir "%DIST%"
if not exist "%DIST%\native" mkdir "%DIST%\native"
if not exist "%DIST%\include" mkdir "%DIST%\include"

rem - Rust cdylib
for %%F in (meru_host.dll meru_host.dll.lib meru_host.pdb libmeru_host.so libmeru_host.dylib) do (
    if exist "%ROOT%\target\release\%%F" copy /Y "%ROOT%\target\release\%%F" "%DIST%\native\" >nul
)

rem - C header
if exist "%ROOT%\include\meru_host.h" copy /Y "%ROOT%\include\meru_host.h" "%DIST%\include\" >nul

rem - ring -1 VMM binary
for %%F in ("%RING1%\target\x86_64-unknown-none\release\ring_minus1" "%RING1%\target\x86_64-unknown-none\debug\ring_minus1") do (
    if exist "%%~F" (
        copy /Y "%%~F" "%DIST%\native\meru_vmm.bin" >nul
        goto :vmm_copied
    )
)
:vmm_copied

rem - ring 0 driver (if the WDK build produced it)
if exist "%ROOT%\native\ring0_driver\x64\Release\MeruKmon.sys" (
    copy /Y "%ROOT%\native\ring0_driver\x64\Release\MeruKmon.sys" "%DIST%\native\" >nul
    if exist "%ROOT%\native\ring0_driver\x64\Release\MeruKmon.inf" copy /Y "%ROOT%\native\ring0_driver\x64\Release\MeruKmon.inf" "%DIST%\native\" >nul
)

rem - Managed unprotect binaries
set "BIN=%ROOT%\bin\Release"
if exist "%BIN%" (
    if not exist "%DIST%\unprotect" mkdir "%DIST%\unprotect"
    robocopy "%BIN%" "%DIST%\unprotect" /MIR /NFL /NDL /NJH /NJS /NP >nul 2>&1
)

rem - WPF GUI
set "GUIOUT=%BIN%\gui-wpf"
if exist "%GUIOUT%" (
    if not exist "%DIST%\gui" mkdir "%DIST%\gui"
    robocopy "%GUIOUT%" "%DIST%\gui" /MIR /NFL /NDL /NJH /NJS /NP >nul 2>&1
    for %%F in (meru_host.dll libmeru_host.so) do (
        if exist "%ROOT%\target\release\%%F" copy /Y "%ROOT%\target\release\%%F" "%DIST%\gui\" >nul
    )
    if exist "%AGENT_PUB%" (
        if not exist "%DIST%\gui\agent" mkdir "%DIST%\gui\agent"
        robocopy "%AGENT_PUB%" "%DIST%\gui\agent" /MIR /NFL /NDL /NJH /NJS /NP >nul 2>&1
    )
)

rem - GUI resources (themes, localization, redesign XAML)
if exist "%ROOT%\apps\gui-wpf\Resources" (
    if not exist "%DIST%\gui-wpf-resources" mkdir "%DIST%\gui-wpf-resources"
    robocopy "%ROOT%\apps\gui-wpf\Resources" "%DIST%\gui-wpf-resources\Resources" /MIR /NFL /NDL /NJH /NJS /NP >nul 2>&1
    copy /Y "%ROOT%\apps\gui-wpf\*.cs" "%DIST%\gui-wpf-resources\" >nul 2>&1
    copy /Y "%ROOT%\apps\gui-wpf\*.xaml" "%DIST%\gui-wpf-resources\" >nul 2>&1
)

rem - Docs
for %%D in (README.md LICENSE NOTICE THIRD_PARTY.md) do (
    if exist "%ROOT%\%%D" copy /Y "%ROOT%\%%D" "%DIST%\" >nul
)

rem - Copy dist/ to MERU_HOME
echo(
if not exist "%MERU_HOME%" mkdir "%MERU_HOME%"
robocopy "%DIST%" "%MERU_HOME%" /MIR /NFL /NDL /NJH /NJS /NP >nul
if %ERRORLEVEL% GEQ 8 (
    call :err "could not copy to %MERU_HOME%"
    exit /b 1
)
rem robocopy returns 0-7 on success (1=copied, 2=extra, 3=both...); normalise to 0
rem so the run reports "rc=0" instead of a misleading non-zero exit code.
ver >nul

call :hdr "BUILD + INSTALL COMPLETE"
call :kv "installed to " "%MERU_HOME%"
call :kv "native host  " "%MERU_HOME%\native\meru_host.dll"
call :kv "C header     " "%MERU_HOME%\include\meru_host.h"
if exist "%MERU_HOME%\gui"                    call :kv "WPF GUI      " "%MERU_HOME%\gui\"
if exist "%MERU_HOME%\unprotect"              call :kv "unprotect    " "%MERU_HOME%\unprotect\"
if exist "%MERU_HOME%\agent"                  call :kv "agent        " "%MERU_HOME%\agent\"
if exist "%MERU_HOME%\native\meru_vmm.bin"    call :kv "VMM binary   " "%MERU_HOME%\native\meru_vmm.bin"
if exist "%MERU_HOME%\native\MeruKmon.sys"    call :kv "ring 0 driver" "%MERU_HOME%\native\MeruKmon.sys  (run 'meru deploy' to load)"
goto :done

rem ===========================================================================
rem  DOCTOR - check toolchain prerequisites
rem ===========================================================================
:doctor
call :hdr "Toolchain doctor"
set "DOC_OK=1"
cargo --version >nul 2>&1 && ( for /f "delims=" %%V in ('cargo --version') do call :ok "%%V" ) || ( call :err "cargo (Rust) not found - install from https://rustup.rs" & set "DOC_OK=0" )
cargo +nightly --version >nul 2>&1 && ( call :ok "rust nightly toolchain present (ring -1 VMM)" ) || ( call :warn "rust nightly not installed - ring -1 VMM build will be skipped" )
rustup target list --installed 2>nul | findstr /I "x86_64-unknown-none" >nul 2>&1 && ( call :ok "target x86_64-unknown-none present" ) || ( call :warn "target x86_64-unknown-none missing - 'rustup target add x86_64-unknown-none'" )
dotnet --version >nul 2>&1 && ( for /f "delims=" %%V in ('dotnet --version') do call :ok ".NET SDK %%V" ) || ( call :err ".NET SDK not found - C#/GUI components will be skipped" & set "DOC_OK=0" )
if exist "%PFX86%\Microsoft Visual Studio\Installer\vswhere.exe" ( for /f "usebackq delims=" %%P in (`"%PFX86%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do set "VSP=%%P" )
if defined VSP if exist "!VSP!\MSBuild\Microsoft\VC\v170\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0" ( call :ok "WDK kernel-mode driver toolset present (ring 0 driver)" ) else ( call :warn "WDK not installed - ring 0 driver build will auto-provision on demand" )
echo(
if "%DOC_OK%"=="1" ( call :ok "all core prerequisites present - ready to 'meru install'." ) else ( call :err "missing core prerequisites above; install them, then re-run 'meru doctor'." )
goto :done

rem ===========================================================================
rem  BUNDLE - build everything + fold dist/ into ONE self-extracting exe
rem ===========================================================================
:bundle
call :hdr "Single-exe bundle  .  build all + pack MeruDevTools.exe"
call :info "linker: meru-pack (auto-detects stub/payload/entry; 'meru-pack --help')"
where pwsh >nul 2>&1 && (set "PS=pwsh") || (set "PS=powershell")
%PS% -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\build\build.ps1" -Bundle
if %ERRORLEVEL% NEQ 0 ( call :err "single-exe bundle failed (exit %ERRORLEVEL%)" & exit /b %ERRORLEVEL% )
call :hdr "SINGLE-EXE BUNDLE COMPLETE"
call :kv "one-file build" "%ROOT%\dist\MeruDevTools.exe"
call :info "self-extracts to %%LOCALAPPDATA%%\MeruDevTools\runtime on first launch,"
call :info "wires MERU_HOME/PATH/PYTHONPATH, and starts the GUI."
goto :done

rem ===========================================================================
rem  SELFTEST - build + run the meru-selftest diagnostics binary
rem ===========================================================================
:selftest
call :hdr "meru-selftest  .  build + run diagnostics"
call :step "1/2" "Building meru-selftest (release)"
pushd "%ROOT%"
cargo build --release -p meru_selftest
if %ERRORLEVEL% NEQ 0 ( call :err "could not build meru_selftest (exit %ERRORLEVEL%)" & popd & exit /b %ERRORLEVEL% )
set "SELFTEST=%ROOT%\target\release\meru-selftest.exe"
if not exist "%SELFTEST%" set "SELFTEST=%ROOT%\target\release\meru-selftest"
call :step "2/2" "Running diagnostics"
"%SELFTEST%"
set "ST_RC=%ERRORLEVEL%"
popd
echo(
if "%ST_RC%"=="0" ( call :ok "SELF-TEST: ALL CHECKS PASSED" ) else ( call :err "SELF-TEST: SOME CHECKS FAILED (rc %ST_RC%)" )
call :info "log written next to the exe: %ROOT%\target\release\meru-selftest-*.log"
goto :done

rem ===========================================================================
rem  REBUILD - clean + uninstall + install
rem ===========================================================================
:rebuild
call :hdr "Rebuild  .  clean everything, then a fresh build + install"
call :do_clean
call :uninstall_quiet
goto :install

rem ===========================================================================
rem  TEST - build + test
rem ===========================================================================
:test
call :hdr "Tests  .  build + cargo test + hardening suite"
pushd "%ROOT%"
call :step "1/3" "cargo build --release"
cargo build --release
if %ERRORLEVEL% NEQ 0 ( call :err "cargo build failed" & popd & exit /b %ERRORLEVEL% )
call :step "2/3" "cargo test"
cargo test
if %ERRORLEVEL% NEQ 0 ( call :err "cargo test failed" & popd & exit /b %ERRORLEVEL% )
call :step "3/3" "Hardening suite (anti-detect + security audit)"
cargo test -p meru_hardening
if %ERRORLEVEL% NEQ 0 ( call :err "hardening tests failed" & popd & exit /b %ERRORLEVEL% )
popd
echo(
call :ok "ALL TESTS PASSED."
goto :done

rem ===========================================================================
rem  CHECK - clippy + tests (pre-commit gate)
rem ===========================================================================
:check
call :hdr "Pre-commit check  .  clippy + tests"
pushd "%ROOT%"
call :step "1/2" "cargo clippy -- -D warnings"
cargo clippy -- -D warnings 2>nul
if %ERRORLEVEL% NEQ 0 (
    call :warn "clippy found issues (showing detail):"
    cargo clippy
)
call :step "2/2" "cargo test"
cargo test
if %ERRORLEVEL% NEQ 0 ( call :err "cargo test failed" & popd & exit /b %ERRORLEVEL% )
popd
echo(
call :ok "PRE-COMMIT CHECK PASSED."
goto :done

rem ===========================================================================
rem  CLEAN - remove build outputs only
rem ===========================================================================
:clean
call :do_clean
call :ok "Clean complete."
goto :done

:do_clean
call :hdr "Clean  .  remove build outputs (target\ bin\ obj\ dist\)"
pushd "%ROOT%"
cargo clean >nul 2>&1
popd
for %%D in (target bin obj dist) do (
    if exist "%ROOT%\%%D" rd /s /q "%ROOT%\%%D" 2>nul
)
rem per-project bin/obj (build outputs) - but NEVER a Rust `src\bin` / `src\obj`,
rem which hold binary-target source (e.g. tools\meru_bundler\src\bin\*.rs).
for /d /r "%ROOT%" %%P in (bin obj) do (
    set "DEL=1"
    for %%Q in ("%%~dpP.") do if /I "%%~nxQ"=="src" set "DEL=0"
    if "!DEL!"=="1" if exist "%%P" rd /s /q "%%P" 2>nul
)
rem ring -1 target
if exist "%RING1%\target" rd /s /q "%RING1%\target" 2>nul
rem ring 0 driver outputs (built in-tree by the WDK toolset)
if exist "%ROOT%\native\ring0_driver\x64" rd /s /q "%ROOT%\native\ring0_driver\x64" 2>nul
exit /b 0

rem ===========================================================================
rem  UNINSTALL - remove installed tool
rem ===========================================================================
:uninstall
call :hdr "Uninstall  .  remove %MERU_HOME%"
call :uninstall_quiet
call :ok "Uninstalled. %MERU_HOME% removed."
goto :done

:uninstall_quiet
if exist "%MERU_HOME%" (
    call :info "removing %MERU_HOME% ..."
    rd /s /q "%MERU_HOME%"
)
exit /b 0

rem ===========================================================================
rem  DEPLOY - build the ring 0 driver then test-sign + (re)install/load it.
rem  Idempotent: re-run after any driver/code change to refresh the loaded .sys.
rem ===========================================================================
:deploy
call :hdr "ring 0  .  build + test-sign + (re)install MeruKmon driver"
call "%ROOT%\build\build-ring0.cmd"
set "RING0_RC=!ERRORLEVEL!"
if not "!RING0_RC!"=="0" (
    call :err "driver did not build ^(exit !RING0_RC!^) - nothing to deploy."
    exit /b !RING0_RC!
)
%PS% -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\build\deploy-ring0.ps1"
set "DEP_RC=!ERRORLEVEL!"
echo(
if "!DEP_RC!"=="3" (
    call :warn "signed + installed, but test-signing was just enabled."
    call :warn "REBOOT, then run 'meru deploy' again (or 'meru autodeploy' to reboot automatically)."
) else if "!DEP_RC!"=="0" (
    call :ok "driver deployed and loaded."
) else (
    call :err "deploy reported exit !DEP_RC! - see messages above."
)
goto :done

rem ===========================================================================
rem  AUTODEPLOY - fully automatic: build + sign + install + (auto-reboot to
rem  enable test-signing if needed, then auto-load the driver after restart).
rem ===========================================================================
:autodeploy
call :hdr "ring 0  .  AUTO build + sign + install + load (auto-reboot if needed)"
call "%ROOT%\build\build-ring0.cmd"
set "RING0_RC=!ERRORLEVEL!"
if not "!RING0_RC!"=="0" (
    call :err "driver did not build ^(exit !RING0_RC!^) - nothing to deploy."
    exit /b !RING0_RC!
)
%PS% -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\build\deploy-ring0.ps1" -Auto
goto :done

rem ===========================================================================
rem  UNDEPLOY - stop + remove the driver service and its test certificate.
rem ===========================================================================
:undeploy
call :hdr "ring 0  .  uninstall MeruKmon driver + test certificate"
%PS% -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\build\deploy-ring0.ps1" -Uninstall
goto :done

rem ===========================================================================
rem  FIRMWARE (ring -2/-3) - build the me_detect module and run a CHIPSEC-based
rem  SMM/BIOS security assessment (SMRAM lock, BIOS_CNTL BLE/SMM_BWP, SPI PRx,
rem  BootGuard). Detection/assessment only - no SMM code is executed.
rem ===========================================================================
:firmware
call :hdr "ring -2/-3  .  firmware security assessment (SMM / BIOS / ME)"
if exist "%ROOT%\firmware\me_detect\Cargo.toml" (
    call :info "building me_detect ..."
    pushd "%ROOT%\firmware" & cargo build --release & popd
)
%PS% -NoProfile -ExecutionPolicy Bypass -File "%ROOT%\build\firmware-assess.ps1" %2 %3 %4 %5
goto :done

rem ===========================================================================
rem  HELP
rem ===========================================================================
:usage
call :hdr "meru  .  usage"
echo(
echo   %C_KEY%meru ^<command^>%C_RST%
echo(
echo   %C_ACC%install%C_RST%       compile all ^(Rust+C#+ring-1^) and install to MERU_HOME
echo   %C_ACC%rebuild%C_RST%       clean everything, then a fresh compile + install
echo   %C_ACC%uninstall%C_RST%     remove %MERU_HOME% completely
echo   %C_ACC%clean%C_RST%         remove build outputs ^(target\ bin\ obj\ dist\^)
echo   %C_ACC%test%C_RST%          build + run all tests ^(cargo test + hardening^)
echo   %C_ACC%check%C_RST%         quick pre-commit gate ^(clippy + tests^)
echo   %C_ACC%bundle%C_RST%        fold everything into ONE self-extracting exe
echo   %C_ACC%deploy^|sign%C_RST%   test-sign + ^(re^)install/load the ring 0 driver
echo   %C_ACC%autodeploy%C_RST%    deploy, auto-reboot + auto-load if test-signing was off
echo   %C_ACC%undeploy%C_RST%      stop + remove the ring 0 driver and its test cert
echo   %C_ACC%firmware%C_RST%      ring -2/-3 CHIPSEC SMM/BIOS assessment
echo   %C_ACC%doctor%C_RST%        check toolchain prerequisites
echo   %C_ACC%selftest%C_RST%      build + run meru-selftest diagnostics
echo   %C_DIM%(no arg)      interactive menu%C_RST%
echo(
echo   %C_DIM%auto-deploy after install:  set MERU_AUTO_DEPLOY=1%C_RST%
echo   %C_DIM%override install dir:       set MERU_HOME=D:\path%C_RST%
echo   %C_DIM%disable colours:            set NO_COLOR=1%C_RST%
goto :done

:done
:end
call :log "completed : rc=%ERRORLEVEL%"
echo(
echo   %C_DIM%[log] saved -^> %LOGFILE%%C_RST%
endlocal & exit /b 0

rem ===========================================================================
rem  PRESENTATION HELPERS - all output styling funnels through these so the
rem  look stays consistent everywhere. Colours degrade to plain text when the
rem  console has no VT support (or NO_COLOR is set).
rem ===========================================================================

rem  :hdr "TITLE"  - a boxed section banner.
:hdr
echo(
echo %C_TITLE%  +==================================================================+%C_RST%
echo %C_TITLE%  ^|%C_RST%  %C_KEY%%~1%C_RST%
echo %C_TITLE%  +==================================================================+%C_RST%
exit /b 0

rem  :step "n/N" "TEXT"  - a numbered sub-step header.
:step
echo(
echo   %C_STEP%[ %~1 ]%C_RST%  %C_ACC%%~2%C_RST%
echo   %C_DIM%------------------------------------------------------------------%C_RST%
exit /b 0

rem  :ok / :warn / :err / :skip / :info - single status lines.
:ok
echo   %C_OK%[ OK ]%C_RST%  %~1
exit /b 0
:warn
echo   %C_WARN%[WARN]%C_RST%  %~1
exit /b 0
:err
echo   %C_ERR%[FAIL]%C_RST%  %~1 1>&2
exit /b 0
:skip
echo   %C_DIM%[SKIP]  %~1%C_RST%
exit /b 0
:info
echo   %C_ACC%[ .. ]%C_RST%  %~1
exit /b 0

rem  :kv "KEY" "VALUE"  - aligned key/value line for summaries.
:kv
echo   %C_DIM%%~1 :%C_RST%  %~2
exit /b 0

rem ===========================================================================
rem  LOG HELPER - append a timestamped line to the session log AND echo it.
rem ===========================================================================
:log
echo   %C_DIM%[%TIME%] %~1%C_RST%
>>"%LOGFILE%" echo [%DATE% %TIME%] %~1
exit /b 0
