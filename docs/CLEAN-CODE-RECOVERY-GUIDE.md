# MeruDevTools — Clean-Code Recovery Guide

How to take a protected .NET application and get back **clean, readable,
recompilable code** — automatically where possible, manually where the
protector fights back. The philosophy is the same as VMDragonSlayer: we do
**not** patch or crack anything, we **recover semantics** and re-emit an
equivalent, un-protected assembly that you can read, diff and analyse.

> Scope: this is a code-analysis / deobfuscation workflow. It removes
> *obfuscation* (control-flow, strings, proxies, renaming, anti-tamper,
> virtualization) to restore the original program logic. It is not a license
> bypass; where a virtualized method is a license check, we surface it honestly
> and stop — recovering its semantics is your call on your own binaries.

---

## 0. Mental model — the recovery ladder

A protected .NET binary is usually a stack of layers. Peel from the outside in;
each rung produces a cleaner artifact for the next:

```
[ installer / packer ]     Inno Setup, NSIS, self-extractor      → unwrap
[ embedded-dep packer ]    Costura.Fody, .NETZ, single-file       → extract
[ metadata obfuscation ]   renaming, junk types, SuppressIldasm   → de4dot/de4dotEx
[ code obfuscation ]       string enc, proxy calls, CF flatten,   → our Reactor/NecroBit
                           anti-tamper, anti-debug                  + de4dotEx pipeline
[ virtualization ]         managed CIL VM (KoiVM/Eaz/Agile)       → generic_devirt (static)
                           native VM (VMProtect/Themida)          → runtime unpack (stend)
[ re-emit ]                write clean assembly + certificate     → IlDumper / Context.Save
```

Rule of thumb: **never** start at virtualization. 90% of "protected" binaries
are just obfuscated; the automatic pass handles them and leaves only the truly
virtualized methods for the hard path.

---

## 1. Prerequisites

- Windows x64 with the .NET runtime the tools target (the shipped `dist/unprotect`
  build targets `net10.0`; satellite engines target `net8.0`/`net48`).
- The assembled tool tree `dist/unprotect/` containing, side by side:
  - `net10.0/meru-dev_tools.CLI.(exe|dll)` — the orchestrator (`--auto`).
  - `net10.0/VMProtectDevirtualizer.*` — static VMProtect VM analysis (de4vmp).
  - `vmattack/ManagedVmDevirtualizer.*` — managed-VM (KoiVM/Eaz/Agile) devirt.
  - `die/DieScan.*` — Detect-It-Easy signature scan.
  - `necrobitstudio/`, `eaz/`, `venturi/` — protector-specific helpers.
  - `gui-wpf/MeruDevTools.exe` — the GUI (manual workflow + Runtime Unpack tab).
- If the runtime version on disk differs from what an engine's
  `*.runtimeconfig.json` requests, either install that runtime or set the
  framework version / `rollForward` in the runtimeconfig, and point apphosts at
  your runtime with `DOTNET_ROOT` (see Appendix A — this is exactly what we hit
  on the test box).

---

## 2. Step 1 — Identify the target (triage)

Do not guess. Fingerprint first.

1. **PE type & bitness.** Read the COFF header. If the COM (data-dir 14) RVA is
   non-zero → it's a .NET assembly. If zero → native (an installer or a
   native-compiled app). Note x86 vs x64.
2. **Section names** are a giveaway:
   - `.vmp0/.vmp1` → **VMProtect**. `.themida/.winlice` → **Themida/WinLicense**.
   - `.itext/.didata` on a native PE → **Delphi** (often an **Inno Setup**
     installer).
   - `.text` with **raw size 0** but large virtual size → code is unpacked at
     runtime (packer/virtualizer).
3. **Strings / signatures.** Grep for `.NET Reactor`, `Eziriz`, `ConfusedBy`,
   `VMProtect.SDK`, `costura.*.compressed`, `mscoree.dll`, `Inno Setup`.
4. **DIE scan** — `DieScan.exe <file>` for a second opinion.
5. **Our detector** — `meru-dev_tools.CLI --auto <file>` prints the verdict
   (protector, VM dispatcher, virtualized-method count) before doing any work.

Write down: is it packed? which protector? is anything virtualized, and how many
methods?

---

## 3. Step 2 — Unwrap installers & embedded-dependency packers

**Installer (native).** If triage says Inno Setup / NSIS, extract the payload —
the real app is inside:

```powershell
# Inno Setup (innounp). Lists without password; extracts encrypted content with -p.
innounp -v  Installer.exe                 # list contents + detect version
innounp -x -a [-p<password>] Installer.exe "*Main*"   # extract the app files
```

For NSIS use `7z x Installer.exe`. The output directory contains the managed
`*.exe/*.dll` — those are your real targets.

**Costura.Fody / single-file.** Many .NET apps embed their dependencies as
compressed managed resources named `costura.<name>.dll.compressed`. Our engine
enumerates and inflates these automatically; if you need them standalone, dump
the resources and `deflate`-decompress each `*.compressed` entry. Keep them next
to the main assembly so references resolve during re-analysis.

---

## 4. Step 3 — Automatic recovery pass

This is the one command that does the most:

```powershell
cd dist\unprotect\net10.0
$env:DOTNET_ROOT = "C:\path\to\dotnet"      # so satellite apphosts find the runtime
meru-dev_tools.CLI.exe --auto ".\Target.exe" --no-pause
```

`--auto` (`UniversalEngine.Process`) auto-detects and routes:

- **.NET Reactor / NecroBit** → Reactor/NecroBit pipeline (below).
- **VMProtect (.NET)** → `VMProtectDevirtualizer` (de4vmp) static VM analysis,
  with `Vmanalyzer` / `ManagedVmDevirtualizer` fallbacks.
- **Unknown / generic** → **de4dotEx** engine, which itself identifies the
  family and applies the right cleaners.

The Reactor/de4dotEx pipeline performs, in order:
control-flow deobfuscation → **anti-tamper removal** → **anti-debug removal** →
native init/stub neutralization → **string decryption** → **proxy-call fixing**
→ **resource decryption** → metadata-token deobfuscation → removal of calls to
obfuscator types → `SuppressIldasmAttribute` removal → leftover-stub removal →
**symbol renaming** → **method inlining** → **save** as `Target_Slayed.exe`.

Output: a cleaned assembly `*_Slayed.exe` next to the input.

---

## 5. Step 4 — Verify the clean output

A "clean" file that doesn't load is worthless. Always verify:

1. **Metadata sanity** — it must have a valid metadata root and readable tables.
   Compare type/method counts before vs after (a drop is expected: junk types
   removed, methods inlined):
   ```
   original : Types=649  Methods=3249
   slayed   : Types=646  Methods=2964   ← stubs gone, 338 methods inlined
   ```
2. **Decompile** — open `*_Slayed.exe` in **dnSpyEx / ILSpy**. You should see
   real names, plaintext string literals, linear control flow, and no
   `<Module>{GUID}` junk.
3. **Run it** — if you have a safe sandbox, launch it; a correctly recovered
   assembly runs identically to the protected one.
4. **Certificate** — for methods we re-emit through the verified path, export the
   equivalence certificate (`EquivCertificate`) and check `is_proved()` — this is
   machine-checkable proof the clean method ≡ the original semantics.

---

## 6. Step 5 — Manual workflow (GUI) for stubborn targets

When `--auto` leaves residue (a family it half-handles, custom tweaks), drive the
stages by hand in `MeruDevTools.exe`:

1. **Home / Open** the target; the **AI** tab shows the protector verdict and the
   honest **ring-coverage** badge.
2. Toggle individual stages (string decryptor, control-flow, proxy fixer,
   resource decryptor, anti-tamper, renamer, inliner) and re-run one at a time,
   checking the decompiler after each — this isolates the stage that breaks a
   given sample.
3. Use **StringDecryptor** / **AsmRenamer** / **Csstruct** standalone tools for
   surgical fixes (decrypt one string table, rename with a supplied map,
   reconstruct value types).
4. Re-emit via **IlDumper** (`--reemit`) to write the rewritten method bodies back
   through AsmResolver into a valid assembly.

---

## 7. Step 6 — Virtualized methods (the hard rung)

`--auto` reports how many methods are virtualized and by which VM. Two very
different cases:

### 7a. Managed CIL VM (KoiVM, Eazfuscator, Agile, custom self-written)
These interpret a **custom bytecode over the CLR**. Fully recoverable **statically**
with our protector-agnostic pipeline (`meru_ai::generic_devirt`):

```
trace/import → TraceVmDiscovery (find dispatcher) → handler synthesis (verified
sexpr, proven against I/O — LLM only proposes, sampling/Z3 decides) → VTIL lift
→ CFF unflatten (verified) → clean CIL regeneration (verified) → re-emit
```

Everything passes a **soundness gate** (`emit_verified`, `unflatten_verified`); a
handler we cannot prove is reported as `unresolved`, never guessed. New engines
that raise coverage here: **CEGIS** (counter-example-guided re-synthesis),
**differential devirt** (drops opaque predicates / bogus flow), **persistent
rule-mining** (learns proven rewrites across sessions), **LLM ensemble** (voting
cuts hallucinated candidates).

### 7b. Native VM (VMProtect, Themida)
These virtualize **native x86/x64**, not CIL — even on a .NET binary the VM body
is native and unpacked only at runtime. Static CIL devirt **cannot** reach it
(by design). Use the **runtime path** (GUI → **Runtime Unpack** tab):

- **A · Autonomous harvest (emu)** — materialises lazily-decrypted *managed*
  bodies in the IL micro-emulator to a fixpoint (great for Reactor-style JIT
  decrypt; not for native VMProtect handlers).
- **B · Ring −1 forced unpack** — on a VT-x **stend** with `MeruKmon.sys`: let the
  protector self-unpack under the hypervisor, snapshot, and lift the clean pages
  via EPT / W^X page-capture. This is what recovers VMProtect/Themida native code.
  Feed the dumped pages back into analysis. Requires the hardware stend; it
  degrades gracefully (honest "VMM unavailable") on a box without VT-x.

Honest boundary: VMProtect native VM is **not** statically devirtualizable here;
it is a runtime/stend job. `--auto` will still clean everything *around* the
virtualized methods and tell you exactly which methods remain.

---

## 8. Step 7 — Re-emit the clean assembly

- **Metadata/obfuscation layers** are re-emitted by the pipeline itself
  (`Context.Save` via dnlib / IlDumper via AsmResolver) → `*_Slayed.exe`.
- **Devirtualized methods** are rewritten body-by-body from the verified CIL
  (`CleanMethodResult` → `IlDumper --reemit`), each carrying an equivalence
  certificate.
- Keep the certificate JSON alongside the output so any reviewer can re-check
  `clean ≡ original` without rerunning the pipeline.

---

## Appendix A — Runtime/version gotchas (seen on the test box)

- Satellite engine apphosts (`DieScan.exe`, `VMProtectDevirtualizer.exe`,
  `ManagedVmDevirtualizer.exe`) launch as **their own processes** and look for the
  runtime in default locations. If your runtime lives elsewhere (e.g. `C:\dotnet`)
  set `DOTNET_ROOT` / `DOTNET_ROOT_X64` before running `--auto`.
- If only a different (e.g. prerelease) patch of the framework is installed, edit
  each engine's `*.runtimeconfig.json` `framework.version` (or add
  `"rollForward": "LatestMajor"` + env `DOTNET_ROLL_FORWARD_TO_PRERELEASE=1`).
- These are environment issues, not tool failures — the detector and cleaners
  work regardless once the runtime resolves.

---

## Appendix B — Worked examples (the two samples tested)

**MBLinkTools V2.51.exe** → native **Inno Setup 6** installer (password-protected).
`innounp -x -a -p<pw>` extracted `MBLinkCluster.exe`, a .NET WinForms app packed
with **Costura** and protected with **VMProtect (.NET)** (`.vmp0/.vmp1`,
`VMProtect.SDK`). `--auto` correctly detected VMProtect and **3 virtualized
methods**; `VMProtectDevirtualizer` attempted handler resolution but couldn't
resolve all subsequences (native VM → runtime/stend path 7b). Everything else in
the assembly is standard readable .NET.

**ZenZefi_Coding.exe** and **MBTools - Launcher v2.exe** → both .NET (WinForms +
Costura), **.NET Reactor with NecroBit** (native method-body encryption;
identified by de4dotEx). `--auto` produced `*_Slayed.exe` and successfully removed
the *outer* layers: anti-tamper & anti-debug, native init stubs (619 / 174 sites),
obfuscator-type calls (1272 / 330), Anti-ILDASM, junk/sequential types, symbol
renaming, method inlining, NecroBit leftover resources. The output loads with
valid metadata and decompiles to real namespaces (`ZenZefiFramework`,
`MBTools___Launcher`), real class names and plaintext strings.

**BUT — the NecroBit method-body decryption FAILED statically** (log:
`decrypting methods … capacity`). Consequence: the real IL of most methods is
**not** recovered — those bodies are emitted **empty** in the `*_Slayed.exe`.
Evidence: methods with ≤2-byte bodies jumped 14 → 846 (ZenZefi) and 14 → 384
(MBTools); total IL fell ~4×; async `MoveNext()` and logic methods like
`ConfigUtils.smethod_0` decompile to `{ }` / `return null;`. This is **hidden
runtime code**, the same category as MBLinkCluster's VMProtect — different
technique (NecroBit native body-encryption vs VMProtect VM), same problem: the
real bytes only exist after the native decryptor runs at JIT time.

Recovery path for NecroBit bodies = the **runtime/dynamic route**, not static
`--auto`: run the target so the CLR JITs each method (triggering NecroBit's native
decryptor), then dump the now-plaintext IL via `DynamicDumper` / `IlDumper`
(ClrMD) or the GUI **Runtime Unpack → Autonomous harvest** tab, and re-emit. Do
this on a stend where the app actually runs (correct bitness/runtime). Static
de4dot mdecrypt can also succeed when it can load and invoke the decryptor
in-process; it errored here on the analysis box.
