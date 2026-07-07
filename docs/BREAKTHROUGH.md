# Breakthrough procedure — Recursive Provenance Unwrapping + Multi-Signal Fingerprinting

*(In the spirit of the `dragon` engine, but cross-platform and headless: it runs
everywhere the workspace builds — Linux/macOS/Windows/CI — with no external
tools and never executing the sample.)*

## The problem it solves

The old static pass answered **one verdict per file**. On real samples that is
both wrong and useless:

* `MBTools-portable.exe` is not "one file" — it is an NSIS wrapper around a
  .NET app that itself carries ~18 dependencies bundled by Costura/Fody.
* Every managed file scored an identical blanket `suspicious (low)` (score 2.0),
  whether it was a clean library or a packed protector.

A single verdict hides *where the protection actually lives* and *what the
artifact is made of*.

## The idea

**Treat a binary as a tree of provenance, not a single blob.** The tool
recursively unwraps a file into the artifacts it is composed of and triages
**every node**:

```
root file
 └ container (NSIS / SFX / Inno)        ← what wraps it
    └ inner PE (native or managed)      ← the real payload
       └ embedded assembly [0]          ← Costura/Fody dependency (carved + inflated)
       └ embedded assembly [1]
       └ …
```

Each node gets its own multi-signal score, so you can see the protection is on,
say, the inner .NET module and that the 18 leaves are ordinary framework DLLs —
instead of a flat "suspicious" on the outer `.exe`.

### 1. Recursive Provenance Unwrapping

`static_triage::triage_bytes` is now recursive (`triage_inner`, depth-bounded to
3, ≤256 children per node). For each node it:

1. parses the PE (bounds-checked),
2. detects protectors/packers/obfuscators and containers,
3. **carves embedded payloads** and recurses into each.

The first real, cross-platform unwrapper is for **Costura/Fody**
(`unwrap::carve_dotnet_resources`). Costura embeds each managed dependency as
its own .NET manifest resource inside the COR20 *managed-resources* directory,
stored as a length-prefixed blob that is either raw or **raw-DEFLATE**
(`System.IO.Compression`, RFC-1951 — the `*.compressed` resources). We recover
them **without the metadata name tables**:

* expose the COR20 Resources directory `(file_offset, size)` in the PE parser
  (`pe::parse_dotnet_resources`, reads `IMAGE_COR20_HEADER.Resources` at +24/+28),
* walk the length-prefixed region,
* for each blob: if it starts with `MZ` keep it; else try raw-inflate and keep
  the result **iff** it decodes to a PE (`MZ`).

Everything is hard-bounded (≤512 payloads, ≤96 MiB per inflate, ≤256 MiB total)
so a hostile/malformed sample can never exhaust memory or time. Nothing is
executed.

### 2. Multi-Signal Protection Fingerprinting

Instead of a single signature (or the old blanket verdict), each node fuses
several **weak** signals into one calibrated **0–100 score** plus a human tier
(`minimal` / `notable` / `elevated` / `high`):

| Signal | Contribution |
|---|---|
| Protection kind × confidence | Protector 60, Packer 55, Obfuscator 40, Bundler 20, Installer 15 (× conf) |
| File/section entropy | +25 (≥7.9), +15 (≥7.5), +8 (≥7.0) |
| Container present (NSIS/SFX/…) | +10 |
| Has embedded payloads | +8 |

This is *analysis-worthiness*, explicitly **not** a maliciousness verdict — the
doc and CLI say so. It replaces the "score 2.0 on all .NET" behaviour: a clean
managed library now scores `minimal`, an obfuscated/packed one scores
`elevated`/`high`, and the reasons are listed.

## How it differs from a single-file scan

* **Provenance graph, not a verdict.** Output is a tree — parent → children with
  the SHA-256 and score of each — so lineage of every artifact is explicit.
* **Automatic extraction.** `meru-scan --extract <dir>` carves and inflates the
  embedded assemblies straight to disk; no Windows, no runtime, no external
  unpacker.
* **Calibrated, explainable scoring.** Many corroborating signals → one number
  with listed reasons, rather than one brittle signature deciding everything.
* **The "brain" of the one button.** Detect → unwrap → score, recursively, with
  no human step beyond choosing the file.

## Honest limitations

* Static carving recovers **standard** Costura (raw / raw-DEFLATE). If an
  obfuscator **encrypts** the embedded resources (as the real `MBTools.exe`
  sample does — see the `encrypted/compressed managed body` signal), the bytes
  cannot be recovered without the runtime decryption key. The tool reports this
  honestly rather than emitting garbage.
* Full dynamic unwrapping/devirtualization (taint + symbolic on ring-1) remains
  the Windows-only next layer.

## Where it lives

* `engines/analysis/crates/static_triage/src/unwrap.rs` — carve + inflate.
* `engines/analysis/crates/static_triage/src/pe.rs` — `parse_dotnet_resources`.
* `engines/analysis/crates/static_triage/src/lib.rs` — recursion + scoring.
* `engines/analysis/crates/static_triage/tests/costura_carve.rs` — end-to-end proof.
* `tools/meru_scan/src/main.rs` — `--extract`, provenance-tree output, score column.
