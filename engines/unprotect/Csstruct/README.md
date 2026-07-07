# csstruct — post-decompile C# structurer

Reduces `goto`/label residue in ILSpy-decompiled `.cs` by applying local,
meaning-preserving syntax rewrites (Roslyn). It does **not** touch the binary or
the devirtualized image — only restructures the human-readable decompile.

Measured on the canonical devirt decompile (R4clean.cs, ILSpy v10.1):
**840 -> 563 label-goto (-33.0%)**, 569/569 methods intact, 0 reverts,
idempotent (re-run yields 563 -> 563), parser-verified.

## Run (no .NET install needed — self-contained)
The `publish/` folder is a self-contained win-x64 build with the .NET runtime and
all dependencies bundled:

    publish\csstruct.exe  <ilspy-output.cs>  <restructured.cs>

It prints `gotos: A -> B (methods changed / reverted)` and a `verify: OK/FAIL`
line (every goto target must resolve to a unique label in the same method).

## Build from source
Requires the .NET 10 SDK. Dependencies (Microsoft.CodeAnalysis.CSharp 4.10) are
restored from nuget.org via the bundled `NuGet.Config`.

    dotnet build  -c Release  csstruct.csproj
    # or a fresh self-contained package:
    dotnet publish -c Release -r win-x64 --self-contained true -o publish

## Files
- `Program.cs`     — entire tool (single file).
- `csstruct.csproj`, `NuGet.Config` — project + package source.
- `publish/`       — self-contained, ready-to-run build (all deps + runtime).
- `bin/`, `obj/`   — incremental build output.

## Transforms (each sound, local, gated)
- Segment relocation (A/B/B'/C): reorder label-delimited top-level segments for
  fall-through; drop the predecessor's `goto`; handle closed if/else diamonds.
- Forward-skip -> if/else (D): `if(c){A; goto L;} B; L:` -> `if(c){A;} else {B;} L:`
  when `B` is label-free.
- Common-suffix sink (F): `if(c){P;S} else {Q;S}` -> `if(c){P} else {Q} S` —
  collapses .NET Reactor `dynamic` CallSite init-diamonds back to lazy-init.
- Drop-goto-to-next-label (G): recursively removes a `goto L;` immediately
  followed by `L:`.

## Safety
A method's rewrite is accepted only if it does not raise, does not increase that
method's goto count, and keeps every goto target defined exactly once; otherwise
the original method is kept verbatim. A whole-file parser pass re-verifies goto/
label consistency. `TidyLabels` is a cosmetic-only text pass (label on own line).
