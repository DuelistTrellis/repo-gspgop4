# MeruDevTools — integration status

Goal: a universal .NET deobfuscator / unpacker / VM-devirtualizer, "like de4dot but better".

## Unified core

- `Modules/Core/Engine/UniversalEngine.cs` — single entrypoint (`Process`) used by the GUI and CLI.
- `ProtectorDetector` — lightweight dnlib fingerprint that routes to the right handler.
- CLI universal mode: `meru-dev_tools.CLI.exe <file> --auto` (detect + route).
- GUI: home screen with five blocks — **Deobfuscator & Unpacker**, **NecroBit**, **VM**, **Jit**, **NecroBit Studio**.

## Fully integrated and wired into the build

| Engine | Source | Module | Role |
|---|---|---|---|
| de4dotEx (~27 obfuscators) | GDATAAdvancedAnalytics/de4dotEx | `Modules/De4dot*` | universal static deobfuscation (Confuser/ConfuserEx, Babel, Eazfuscator, SmartAssembly, Dotfuscator, dotNET_Reactor v3/v4, ILProtector, MaxtoCode, …) |
| Our VMProtect devirtualizer | in-house | `Modules/Vmanalyzer` | **primary** VMProtect (.NET) static devirt |
| de4vmp | chramiq/de4vmp | `Modules/Vm` | VMProtect (.NET) static devirt — fallback |
| EazyDevirt + Echo | puff/EazyDevirt | `Modules/Eaz` | Eazfuscator.NET VM static devirt (isolated net8 output; auto-routed: EazyDevirt → de4dotEx) |
| VMAttack | void-stack/VMAttack | `Modules/VMAttack` | research devirt for managed VMs (Eziriz .NET Reactor VM / Eazfuscator / autodetect); modernized to net8 + AsmResolver 6, reuses `Modules/Eaz/deps/Echo`; isolated `bin/Release/vmattack` |
| Venturi | AxDSan/Venturi77CallHijacker | `Modules/Venturi` | static KoiVM / EazVM / AgileVM call-handler hijacker/patcher; modernized to net8 + dnlib 4.5; isolated `bin/Release/venturi` |
| NecroBit pipeline / JIT dump | in-house | `Modules/Core`, `Modules/Jit`, `Modules/Bake` | .NET Reactor NecroBit unpacking |

Routing (`UniversalEngine`):
- VMProtect (.vmp section or VM dispatcher) → our Vmanalyzer, then de4vmp fallback, then VMAttack
  (autodetect) when a managed VM dispatcher is present.
- NecroBit / .NET Reactor → staged Reactor pipeline.
- Eazfuscator.NET (detected by de4dotEx) → EazyDevirt, then de4dotEx cleanup.
- Everything else → de4dotEx engine (its own per-obfuscator detection).

Both modernized engines are invoked as isolated helper processes (each carries its own AsmResolver/
dnlib) via `VmRunner`: `DevirtualizeWithVmAttack(input, vmType)` (VMAttack) and
`HijackVmCalls(input, mode)` (Venturi). Each helper now has a non-interactive CLI:
`VMAttack.exe <in> [out] [Eziriz|Eazfuscator|VmProtect|Autodetect]` and
`Venturi77Hijacker.exe <in> [koivm|eazvm|agilevm|detect]`.

## Modernization details

- `Modules/VMAttack` — retargeted `netcoreapp3.1`/`netstandard2.1` → **net8.0**, AsmResolver
  `4.11.2` → **6.0.0-beta.4**, Serilog `2.10`→`4.2` / Serilog.Sinks.Console `4.1`→`6.0`. Replaced the
  vendored Echo submodule with a ProjectReference to the single `Modules/Eaz/deps/Echo`. API fixes for
  the 4→6 jump: `Echo.Core.Graphing.*` → `Echo.Graphing.*`, `cfg.GetNodeByOffset` → `cfg.Nodes.GetByOffset`,
  `new CilMethodBody(method)` → parameterless ctor + assign to the method (Owner set on assignment),
  `MethodDefinition.Module` → `DeclaringModule`. Added a non-interactive CLI entrypoint.
- `Modules/Venturi` — converted both legacy non-SDK projects to **SDK-style net8.0**, swapped broken
  local `HintPath` references for NuGet **dnlib 4.5.0** + **Newtonsoft.Json 13.0.3**. Added a
  non-interactive CLI entrypoint that drives the existing static KoiVM/EazVM/AgileVM patchers.

## Not embeddable (architecture lessons only)

Native VMProtect x86/x64 tools from the `topics/vmprotect` set (NoVmp, titan, vmpfix, vmp2, covirt,
VMP3-Disasm, …) operate on machine code, not CIL, so they cannot be compiled into this managed tool.
The shared lesson (vmp2/NoVmp/VTIL) — prefer generic lifting + CFG recovery + DCE/constant-prop over
brittle per-handler identification — is applied to our devirtualizer.
