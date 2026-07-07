@echo off
setlocal EnableExtensions EnableDelayedExpansion
rem ===========================================================================
rem  build-ring0.cmd - build the MeruKmon ring-0 WDK driver.
rem
rem  Produces:  native\ring0_driver\x64\Release\MeruKmon.sys  (unsigned)
rem
rem  Needs a *buildable* Windows Driver Kit: a Windows Kit version that ships
rem  BOTH km\ntddk.h AND the WDK MSBuild props (build\<ver>\WindowsDriver.common.
rem  targets). If none is present the script auto-provisions one:
rem     - default: downloads + silently installs the official WDK (install-wdk.ps1)
rem     - EWDK opt-in: MERU_EWDK_ROOT / MERU_EWDK_ISO / MERU_EWDK_URL -> builds
rem       inside the self-contained EWDK environment (provision-ewdk.ps1)
rem  Provisioning is best-effort: if it fails the step is NON-FATAL (exit 2).
rem
rem  Exit codes: 0 = built, 2 = toolchain absent/skipped, other = build failure.
rem
rem  Signing + .cat generation are off (SignMode=Off, EnableInf2Cat=false): the
rem  .sys is test-signed on the deployment box - see native\ring0_driver\README.md.
rem ===========================================================================

rem %ProgramFiles(x86)% -> paren-free var (the literal breaks for/if parsing).
set "PFX86=%ProgramFiles(x86)%"
if not defined PFX86 set "PFX86=%ProgramFiles%"

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "ROOT=%%~fI"
set "DRVDIR=%ROOT%\native\ring0_driver"
set "DRV=%DRVDIR%\MeruKmon.vcxproj"
if not exist "%DRV%" ( echo   SKIP: ring0_driver project not found. & exit /b 2 )

set "KITROOT=%PFX86%\Windows Kits\10"
set "KITINC=%KITROOT%\Include"

rem --- scan for candidate kits (PREF = buildable, REST = km-headers only) -----
call :scan_kits
if defined MERU_WDK_KMVER ( set "PREF=%MERU_WDK_KMVER%" & set "REST=" & goto have_cands )

rem --- ensure the WDK toolchain (install-wdk) -------------------------------
rem  Always run install-wdk: it installs a matching kit for every installed VS
rem  major that lacks one (e.g. the stable 26100 for VS 2022) AND integrates the
rem  WDK MSBuild toolset into each VS. It is cheap when nothing is missing.
rem  Best-effort: whatever it returns, we still try any kit already on disk.
echo   ensuring WDK toolchain (install-wdk)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%install-wdk.ps1"
set "PROV_RC=!ERRORLEVEL!"
if "!PROV_RC!"=="3" goto build_ewdk
rem re-scan to pick up anything just installed
call :scan_kits

:have_cands
set "CANDS=!PREF! !REST!"
set "HAVE="
for %%V in (%CANDS%) do set "HAVE=1"
if not defined HAVE ( echo   SKIP: no WDK kernel headers ^(km\ntddk.h^) found after provisioning. & exit /b 2 )

set "VSWHERE=%PFX86%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" ( echo   SKIP: Visual Studio locator not found. & exit /b 2 )

rem --- build: for each candidate kit, use the VS whose major matches the kit's
rem     DriverKit MSBuild tasks DLL (28000 -> VS 18 / 2026, 26100/22621 -> VS 17
rem     / 2022). A mismatch gives MSB4062; the wrong SDK gives C1083/MSB8036.
rem     Try candidates newest-first, keep the first combo that actually builds.
pushd "%DRVDIR%"
set "RC=2"
for %%V in (%CANDS%) do (
    if not "!RC!"=="0" call :try_kit %%V
)
popd
exit /b %RC%

rem ---------------------------------------------------------------------------
:try_kit
set "VER=%~1"
rem Determine the required VS major from the versioned DriverKit tasks DLL
rem (Microsoft.DriverKit.Build.Tasks.<major>.0.dll). Newest major wins.
set "REQMAJ="
if exist "%KITROOT%\build\%VER%\bin\Microsoft.DriverKit.Build.Tasks.17.0.dll" set "REQMAJ=17"
if exist "%KITROOT%\build\%VER%\bin\Microsoft.DriverKit.Build.Tasks.18.0.dll" set "REQMAJ=18"
if exist "%KITROOT%\build\%VER%\bin\Microsoft.DriverKit.Build.Tasks.19.0.dll" set "REQMAJ=19"
if not defined REQMAJ (
    rem No versioned tasks DLL: assume the newest toolchain (VS 18).
    set "REQMAJ=18"
)
set /a REQNEXT=REQMAJ+1
rem Locate a VS install of exactly that major. Redirect to a temp file: a
rem `for /f` backtick strips the quotes around the spaced vswhere.exe path.
set "VSINSTALL="
set "VSTMP=%TEMP%\meru_vs_%RANDOM%%RANDOM%.txt"
"%VSWHERE%" -latest -prerelease -products * -version "[!REQMAJ!.0,!REQNEXT!.0)" -property installationPath > "!VSTMP!" 2>nul
for /f "usebackq delims=" %%P in ("!VSTMP!") do set "VSINSTALL=%%P"
del "!VSTMP!" 2>nul
if not defined VSINSTALL (
    echo   kit %VER% needs VS !REQMAJ!.x but no such VS is installed - skipping.
    exit /b 0
)
set "VCVARS=!VSINSTALL!\VC\Auxiliary\Build\vcvars64.bat"
if not exist "!VCVARS!" ( echo   kit %VER%: vcvars64 not found under "!VSINSTALL!" - skipping. & exit /b 0 )
if not exist "!VSINSTALL!\MSBuild\Microsoft\VC\v170\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0" (
    echo   kit %VER%: WDK toolset not integrated into VS !REQMAJ!.x - skipping.
    exit /b 0
)
echo   trying WDK kernel headers %VER% with VS !REQMAJ!.x ...
rem Build via a generated temp batch (isolated env). We explicitly PREPEND this
rem kit's include/lib dirs to INCLUDE/LIB after vcvars: on some boxes the WDK
rem MSBuild props fail to add the km include path (C1083 ntddk.h) even though
rem the headers exist on disk - forcing them here is environment-independent.
set "BB=%TEMP%\meru_build_%RANDOM%%RANDOM%.cmd"
> "!BB!" echo @echo off
>> "!BB!" echo call "!VCVARS!" ^>nul 2^>^&1
>> "!BB!" echo set "INCLUDE=!KITROOT!\Include\!VER!\km\crt;!KITROOT!\Include\!VER!\km;!KITROOT!\Include\!VER!\shared;%%INCLUDE%%"
>> "!BB!" echo set "LIB=!KITROOT!\Lib\!VER!\km\x64;%%LIB%%"
>> "!BB!" echo msbuild "%DRV%" /nologo /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=!VER! /p:SignMode=Off /p:EnableInf2Cat=false /p:MeruKmInc="!KITROOT!\Include\!VER!\km\crt;!KITROOT!\Include\!VER!\km;!KITROOT!\Include\!VER!\shared" /p:MeruKmLib="!KITROOT!\Lib\!VER!\km\x64" /p:MeruKmDefs="_WIN64;_AMD64_;AMD64;_WIN32_WINNT=0x0A00;WINVER=0x0A00;WINNT=1;NTDDI_VERSION=0x0A000010" /p:MeruKmOpts="/kernel" /p:ForceImportAfterCppTargets="!SCRIPT_DIR!meru-force-includes.props" /v:m
call "!BB!"
set "RC=!ERRORLEVEL!"
del "!BB!" 2>nul
if "!RC!"=="0" echo   built with WDK kernel headers %VER% (VS !REQMAJ!.x).
exit /b 0

rem ===========================================================================
:build_ewdk
rem  Build inside the self-contained EWDK environment (no local VS/SDK/WDK).
set "ROOTFILE=%TEMP%\meru_ewdk_root.txt"
if not exist "%ROOTFILE%" ( echo   SKIP: EWDK root marker not produced. & exit /b 2 )
set "EWDK_ROOT="
for /f "usebackq delims=" %%R in ("%ROOTFILE%") do set "EWDK_ROOT=%%R"
if not defined EWDK_ROOT ( echo   SKIP: empty EWDK root. & exit /b 2 )
set "EWDK_ENV=%EWDK_ROOT%\BuildEnv\SetupBuildEnv.cmd"
if not exist "%EWDK_ENV%" set "EWDK_ENV=%EWDK_ROOT%\LaunchBuildEnv.cmd"
if not exist "%EWDK_ENV%" ( echo   SKIP: EWDK env script not found under "%EWDK_ROOT%". & exit /b 2 )
echo   building with EWDK at %EWDK_ROOT% ...
call "%EWDK_ENV%" >nul 2>&1
pushd "%DRVDIR%"
set "WTPV="
if defined Version_Number set "WTPV=/p:WindowsTargetPlatformVersion=%Version_Number%"
msbuild "%DRV%" /nologo /t:Rebuild /p:Configuration=Release /p:Platform=x64 %WTPV% /p:SignMode=Off /p:EnableInf2Cat=false /v:m
set "RC=!ERRORLEVEL!"
popd
if "!RC!"=="0" echo   built with EWDK.
exit /b %RC%

rem ===========================================================================
:scan_kits
rem  Populate PREF (fully buildable) and REST (has km headers but not buildable),
rem  each newest-first. Reset both on entry so a rescan reflects new installs.
rem  "Buildable" = km headers + WDK MSBuild props + user-mode SDK libs; a kit
rem  missing the SDK libs fails with MSB8036, so it must NOT count as buildable
rem  (otherwise auto-provisioning of the matching SDK never triggers).
set "PREF="
set "REST="
for /f "delims=" %%V in ('dir /b /ad "%KITINC%" 2^>nul ^| sort /r') do (
    if exist "%KITINC%\%%V\km\ntddk.h" (
        set "OK=1"
        if not exist "%KITROOT%\build\%%V\WindowsDriver.common.targets" set "OK="
        if not exist "%KITROOT%\Lib\%%V\um\x64\kernel32.lib" set "OK="
        if not exist "%KITROOT%\Lib\%%V\ucrt\x64\libucrt.lib" set "OK="
        if defined OK ( set "PREF=!PREF! %%V" ) else ( set "REST=!REST! %%V" )
    )
)
exit /b 0
