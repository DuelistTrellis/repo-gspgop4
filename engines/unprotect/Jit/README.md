# NecroBit dynamic JIT dumper

A standalone helper that recovers the cleartext IL of methods protected by
**.NET Reactor NecroBit** (native IL-method encryption, decrypted at JIT time).

It installs a `compileMethod` hook in `clrjit.dll`, so Reactor's own JIT wrapper
hands us each method body **already decrypted**. Every method is then force-JITed
(`RuntimeHelpers.PrepareMethod`) and the decrypted IL (+ locals signature, maxStack
and exception-handler count) is recorded keyed by metadata token.

> When does a target actually need this?
> Only if its method bodies are encrypted by NecroBit. Many Reactor builds use
> string/resource encryption + control-flow but leave method bodies as plain IL —
> in that case this tool is unnecessary and the main deobfuscator already handles
> everything. To check, dump and compare a few bodies against the on-disk IL; if
> they are byte-identical, the assembly is not NecroBit-method-encrypted.
>
> For runtime-decrypted **embedded assemblies / resources** (the common Reactor 7.x
> case), use the integrated mode instead:
> `NETReactorSlayer.CLI <target> --dynamic true`

## Why a separate process / relaunch loop

The .NET Framework JIT is **not** safe to drive concurrently, so methods are JITed
one at a time. Some methods are anti-tamper traps whose JIT never returns. A watchdog
detects the stall, records the offending token to `<out>.bad`, persists progress and
exits with code `7`; the launcher then restarts a fresh process that skips that token.
State is keyed by token and merged across runs, so the dump converges after a handful
of relaunches.

## Build & run

```bash
# x86 target -> x86 dumper (must match the target bitness and the loaded clrjit.dll)
dotnet build jithook.csproj -c Release

# relaunch-until-complete launcher (bash):
./run.sh <target.exe> captured.bin 60 6000
```

Output is `captured.bin` (binary: magic `0x324B4F48`, version `2`, then per-token
records of IL/locals/maxStack/EH). Feed it to a dnlib rebuilder that replaces each
method body with the captured IL to produce a static, decrypted assembly.

## Files

- `Program.cs`    – the dumper (clrjit hook + force-JIT + watchdog/relaunch).
- `app.config`    – enables `legacyCorruptedStateExceptionsPolicy` so AV while reading
                    the locals signature is catchable.
- `run.sh`        – relaunch-on-hang launcher.
- `jithook.csproj`– net48, x86.

## Safety

This **executes the target binary** so Reactor's runtime can decrypt it. Only run it
inside a disposable, isolated VM.
