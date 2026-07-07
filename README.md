# MeruDevTools

> **Developer / Разработчик:** `meru_ii`

**A platform for researching protected software** — devirtualization, unpacking,
dynamic sandboxing and behavioural analysis behind one core, one C-ABI and (soon)
one GUI.

It grew out of a mature .NET Reactor 7.5 VM devirtualizer (now the `unprotect`
engine, holding a **569/569 verified** regression baseline) and is being rebuilt
around a language-appropriate, multi-ring architecture: **Rust** for the platform
core and the ring -1 VMM, **C/C++ (WDK)** for the ring 0 driver, and **C#** for the
GUI and CLR agent. Guiding principle: *port-and-improve, not invent*.

> **Status: Phases 0–12 delivered (v0.5.0).** All phases implemented and green:
> platform core, C-ABI host, Process engine, C# bridge, **WPF GUI** (dark theme,
> ANY.RUN-inspired design, i18n en/ru/de), sandbox providers (WSB/Sandboxie),
> .NET agent (ClrMD/AsmResolver), analytics (YARA-X/Sigma/ATT&CK), ring 0 driver
> (`MeruKmon`), **ring -1 VMM** (VT-x/AMD-V, EPT/NPT, altp2m, IPT, VMI, snapshots),
> **snapshot-fuzzing/TTD**, **CIL emulation** (39 opcodes), **cloud providers**
> (CAPEv2/ANY.RUN), **hardening** (anti-detect + security audit), **i18n** (en/ru/de).
> 96 tests, 0 warnings, clippy clean. Unprotect baseline **569/569 holds**.

## Architecture (rings)

| Ring | Component | Language |
|------|-----------|----------|
| -1 | Hardware VMM (VT-x/AMD-V, EPT/NPT, altp2m, Intel-PT, VMI, snapshots) | Rust (`no_std`) |
| 0 | Kernel driver (minifilter, ETW-TI, kernel callbacks, isolation, VMM loader) | C/C++ + WDK |
| 3 | **Platform**: `meru_core` orchestrator + engines (unprotect / sandbox / dotnet_agent / analysis) | Rust |
| GUI / agent | WPF GUI (Simple / Expert), CLR-profiler agent, REST clients | C# |

The GUI and CLI talk to the platform through **exactly one boundary**: the
`meru_host` C-ABI (`include/meru_host.h`), exchanging JSON that matches the serde
contracts in `meru_abi`. Everything else is a plugin behind that line.

```
GUI / CLI  ──JSON──▶  meru_host (cdylib, C-ABI)  ──▶  meru_core  ──▶  engines
                                                          │
                                    Case · Pipeline · ArtifactStore · EventBus
```

## Repository layout

```
platform/crates/        meru_abi · meru_core · meru_host (C-ABI cdylib) · meru_hardening · meru_i18n
engines/unprotect/      devirt / il-opt / decompile core (+ vm-analysis data)
engines/sandbox/crates/ sandbox_core · ring0_bridge · ring_minus1 (VMM) · hypervisor · snapshot_fuzz · cloud_providers
engines/agent/crates/   agent_core (drives the .NET IL dumper)
engines/analysis/       analysis_core (YARA-X + Sigma + ATT&CK) · die/ (Detect It Easy)
engines/emu/crates/     emu_core (CIL micro-emu, 39 opcodes)
native/ring0_driver/    WDK driver source (MeruKmon, assembled on Windows stend)
include/                meru_host.h (the C-ABI)
apps/gui-wpf/           WPF GUI (Simple / Expert, dark theme, i18n en/ru/de)
apps/gui/ apps/cli/     legacy WinForms GUI · CLI thin clients
dotnet/                 Sandbox (C# bridge) · IlDumper (ClrMD agent) · DotNetAgent · tests
third_party/            upstream deps (de4dot libs)
ported/ patches/ rules/ our forks, patch-sets, YARA/Sigma rules
build/                  build.ps1 · meru.cmd · matrix.sh · check-unprotect-baseline.ps1
docs/                   MERUDEVTOOLS-PLAN.md (single source of truth) · status docs
dist/                   single build output (generated)
```

## Requirements

- **Rust** stable ≥ 1.85 (rustup)
- **.NET 10 SDK** (+ runtime)
- Windows: VS2022 Build Tools (MSVC), Windows 11 SDK; for ring 0/-1: WDK + a VT-x host

## Quickstart

```powershell
# build the whole platform into dist/ (Rust -> C# -> dist)
pwsh build/build.ps1 -Test

# reproduce the unprotect regression baseline (569/569)
pwsh build/check-unprotect-baseline.ps1 -Target "path\to\MBLinkCluster.exe"
```

Install the built tool onto the PC (into `C:\MeruDevTools`, override with `MERU_HOME`):

```bat
build\meru.cmd install      :: build (Rust + C#) and copy to C:\MeruDevTools
build\meru.cmd rebuild      :: wipe outputs, then fresh build + install
build\meru.cmd uninstall    :: remove C:\MeruDevTools
build\meru.cmd              :: interactive menu
```

Rust only:

```bash
cargo build --release      # meru_abi / meru_core / meru_host + sandbox_core / agent_core / analysis_core
cargo test  --release
```

The default "one-click" pipeline is `identify → run → analyze → report`; the
Process provider is always available as the weak-isolation fallback, and the
orchestrator auto-selects the strongest available provider
(`Hypervisor > KernelMonitor > WindowsSandbox > SandboxiePlus > Process`).

## Engines

Every engine is a plugin behind the `meru_host` C-ABI and is listed (with its
ring + availability) in the GUI Expert tab.

| Engine | Ring | What it does | Availability |
|--------|------|--------------|--------------|
| `identify` | user | file/format triage (identify stage) | always |
| `process` | user | run target as a plain child process (weak-isolation fallback) | always |
| `windows_sandbox` | user | one-shot `.wsb` run (RO-in / RW-out, `done.marker`, drop collection) | if Windows Sandbox installed |
| `sandboxie` | user | `Start.exe /box:<box> /wait` run, exit-code + output capture | if Sandboxie installed |
| `kernel_monitor` | **kernel** | drives the `MeruKmon` WDK driver (`\\.\MeruKmon`): process/thread/image/file telemetry + analyzer self-protection, folded into the `BehaviorTrace` | if `MeruKmon` driver built/signed/loaded (WDK stend §15) |
| `dotnet_agent` | user | ClrMD snapshot-attach → in-memory (decrypted) managed images → AsmResolver reconstruction into the case store for `unprotect` | if `IlDumper` built (`MERU_ILDUMPER`) |
| `analysis` | user | folds **YARA-X** (target + artifacts), **Sigma-style** behaviour matching over the `BehaviorTrace`, and **ATT&CK** technique mapping into one scored verdict + `report.json` | always (bundled rules; extend via `MERU_YARA_RULES`) |
| `unprotect` | user | the .NET Reactor 7.5 VM devirtualizer / il-opt / decompile core (**569/569 verified**) | always |

## Safety / disclaimer

MeruDevTools is for **defensive research and interoperability** on software you
are authorised to analyse. Network is **off by default**; dangerous targets are
meant to run under isolation (one-shot / copy-on-write / hypervisor). It does
**not** bypass licensing or authentication and does not spoof licensed hardware.
Run untrusted samples only inside a proper sandbox provider — the Process
fallback does **not** isolate the host.

## License

GPLv3. See `LICENSE`, and `NOTICE` / `THIRD_PARTY.md` for borrowed components and
their licenses.

## Credits

Developed by **meru_ii**. Borrowed components (port-and-improve):

- [dnlib](https://github.com/0xd4d/dnlib)
- [de4dot.blocks](https://github.com/de4dot/de4dot/tree/master/de4dot.blocks)
- [Harmony](https://github.com/pardeike/Harmony)
- [AsmResolver](https://github.com/Washi1337/AsmResolver) — assembly reconstruction in the .NET agent
- [ClrMD](https://github.com/microsoft/clrmd) — snapshot-attach in the .NET agent
- [YARA-X](https://github.com/VirusTotal/yara-x) — rule engine in the analysis engine
