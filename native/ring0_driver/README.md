# MeruKmon — ring-0 activity monitor (WDK driver)

`MeruKmon` is the kernel anchor of MeruDevTools (plan §6, D17). It provides the
`KernelMonitor` sandbox provider with real telemetry and shields the analyzer
process. It is delivered as **source + project**: it is compiled by the main toolchain
(`meru install` / `build-ring0.cmd`), which **auto-provisions the WDK if it is
missing** (see below), then **test-signed + loaded** on a Windows **WDK stend**
(plan §15). Signing / `.cat` generation and loading still require a test-signing
environment.

## What it does

| Area | Mechanism |
|------|-----------|
| Process create/exit | `PsSetCreateProcessNotifyRoutineEx` (+ optional child-spawn deny under `MERU_POL_ISOLATE`) |
| Thread create/exit | `PsSetCreateThreadNotifyRoutine` |
| Image (module) load | `PsSetLoadImageNotifyRoutine` (reports image base) |
| File I/O | Filter Manager minifilter (`IRP_MJ_CREATE/WRITE/SET_INFORMATION`) |
| Analyzer protection | `ObRegisterCallbacks` strips `PROCESS_TERMINATE/VM_WRITE/CREATE_THREAD/…` from handles other processes open to the analyzer pid |
| Transport | fixed-size `MERU_EVENT` ring (`events.c`), drained by `IOCTL_MERU_PULL_EVENTS`, overflow-counted |

IOCTL surface (`src/meru_ioctl.h`, shared verbatim with the Rust bridge):
`0x800 START · 0x801 STOP · 0x802 PULL_EVENTS · 0x803 SET_POLICY · 0x804 PROTECT_PROC`.

## Build

Prerequisites: Visual Studio / Build Tools + the **Windows Driver Kit** (the
`WindowsKernelModeDriver10.0` toolset) + Spectre-mitigated libs + a Windows SDK
that ships kernel-mode headers (`km\ntddk.h`).

The main toolchain builds it automatically. When no *buildable* WDK is found
(i.e. no Windows Kit version has BOTH `km\ntddk.h` AND the WDK MSBuild props
`build\<ver>\WindowsDriver.common.targets`), it **auto-provisions one** — this is
why a bare box (e.g. VS 2026 with only the SDK) still builds the driver:

```
meru install                 :: builds it as the [ring 0] step, installs the .sys
build\build-ring0.cmd        :: build just the driver (auto-provisions the WDK)
```

Auto-provision (`build\install-wdk.ps1`, invoked automatically):

* **Default** — downloads + silently installs the matching **Windows SDK + WDK
  pair** for the local Visual Studio major version (VS 2026 → build 28000, VS
  2022 → build 26100). Both the SDK *and* the WDK are needed: WDK alone gives
  `MSB8036 "SDK ... not found"`, and a mismatched build gives `MSB4062` (wrong
  `Microsoft.DriverKit.Build.Tasks.<vs>.0.dll`). One UAC elevation prompt.
  Override URLs with `MERU_SDK_URL` / `MERU_WDK_URL`; disable with
  `MERU_NO_WDK_INSTALL=1`.
* **EWDK (opt-in)** — the self-contained Enterprise WDK, no install needed. Set
  one of: `MERU_EWDK_ISO` (path to a local EWDK `.iso`), `MERU_EWDK_ROOT` (an
  already-extracted/mounted EWDK folder that contains `LaunchBuildEnv.cmd`), or
  `MERU_EWDK_URL` (an EWDK `.iso` link — Microsoft publishes no stable public
  direct link, so you must supply it). The driver is then built inside the EWDK
  environment (`build\provision-ewdk.ps1`); the ISO is cached under
  `%LOCALAPPDATA%\MeruDevTools\ewdk`.

Provisioning is best-effort: if it fails, the `[ring 0]` step is skipped
(non-fatal) and the rest of `meru install` continues.

Or invoke msbuild directly (signing + `.cat` disabled so the raw `.sys` is
produced; `<KMVER>` is a WDK Windows-kernel SDK version, e.g. `10.0.28000.0`):

```
msbuild native\ring0_driver\MeruKmon.vcxproj /p:Configuration=Release /p:Platform=x64 ^
    /p:WindowsTargetPlatformVersion=<KMVER> /p:SignMode=Off /p:EnableInf2Cat=false
```

Output: `native\ring0_driver\x64\Release\MeruKmon.sys` (+ `MeruKmon.inf`), unsigned.

## Test-sign + load (automated)

This is now automated end-to-end — one command, idempotent, safe to re-run
after every driver/code change (it stops + removes the old instance, re-signs
the fresh `.sys`, reinstalls and reloads):

```
meru deploy                :: build-ring0 + test-sign + (re)install + load
meru undeploy              :: stop + remove the service and the test cert
build\deploy-ring0.ps1     :: the deploy step alone (self-elevates via one UAC)
```

`deploy-ring0.ps1` (invoked by `meru deploy`):
1. creates a test code-signing cert (`CN=MeruDevTools Test Signing`) in
   `LocalMachine\My` and trusts it (Root + TrustedPublisher);
2. `Inf2Cat` → `MeruKmon.cat` (if the INF + Inf2Cat are present);
3. `signtool sign /fd sha256` the `.sys` (and `.cat`);
4. ensures **test-signing** is on (`bcdedit /set testsigning on`) — if it had to
   turn it on, a **reboot** is required first (reported as exit code 3, never
   auto-rebooted; Secure Boot must be OFF);
5. (re)installs the minifilter service (Altitude/Instances from the INF) and
   loads it (`fltmc load`, `sc start` fallback).

To sign+install after every `meru install` automatically: `set MERU_AUTO_DEPLOY=1`.

The manual equivalent (for reference):

```
bcdedit /set testsigning on   :: one-time, requires reboot
signtool sign /v /fd sha256 /a /s My /n "MeruDevTools Test Signing" ^
    /tr http://timestamp.digicert.com /td sha256 MeruKmon.sys
sc create MeruKmon type= filesys binPath= C:\path\to\MeruKmon.sys
fltmc load MeruKmon           :: or: sc start MeruKmon
```

Stop / remove: `meru undeploy` (or `fltmc unload MeruKmon && sc delete MeruKmon`).

For production, replace the test cert with an EV cert + Microsoft attestation
signing (plan §411).

## Notes

* `ObRegisterCallbacks` requires the driver image to be signed (or the box to be
  test-signed). Registration failure is reported through `IOCTL_MERU_PROTECT_PROC`.
* The minifilter altitude `421000` is a development value; request a real
  altitude from Microsoft for production.
