# P2 — Recursive Provenance Unwrapping + real Costura extraction + triage scoring

This report covers the **breakthrough procedure** (see `docs/BREAKTHROUGH.md`)
and the **P2** deliverables, all cross-platform and verified here on Linux.

## What was built

| Item | Where |
|---|---|
| Expose COR20 managed-resources directory `(offset,size)` in PE parser | `static_triage/src/pe.rs` — `parse_dotnet_resources` |
| Real Costura/Fody extraction — carve + raw-DEFLATE inflate embedded assemblies | `static_triage/src/unwrap.rs` — `carve_dotnet_resources` |
| Recursive auto-unwrap tree (container → inner PE → embedded), depth-bounded | `static_triage/src/lib.rs` — `triage_inner` (depth ≤3, ≤256 children) |
| Multi-signal triage scoring (0–100 + tier), replaces blanket "suspicious low" | `static_triage/src/lib.rs` — `score()` |
| CLI `--extract <dir>` + provenance-tree output + score column | `tools/meru_scan/src/main.rs` |
| End-to-end carve proof | `static_triage/tests/costura_carve.rs` |

## Scoring model

Weak signals fused into one calibrated score (analysis-worthiness, **not**
maliciousness): protection kind × confidence (Protector 60 … Installer 15),
entropy (+8/+15/+25), container (+10), embedded payloads (+8). Tiers:
`minimal` 0–14, `notable` 15–39, `elevated` 40–69, `high` 70–100.

## Verification

* `cargo build --workspace --release` — OK
* `cargo test --workspace` — **126 passed** (was 121; +5: 2 unwrap, 2 lib scoring, 1 costura_carve integration), 0 failed
* `cargo clippy --workspace --all-targets` — **0 warnings**
* `pytest tests/python` — 6 passed, 1 skipped
* `ring_minus1` (`x86_64-unknown-none`) — builds

## Real-sample runs (batch summary)

```
FILE                     KIND                  PROTECTION              CONTAINER  EMB  SCORE
MBTools-portable.exe     native PE             Nullsoft NSIS (installer) Nsis       0   50/100
ZenZefi_Coding.exe       managed .NET assembly Costura.Fody (.NET bundler) None      0   43/100
```

`ZenZefi_Coding.exe` — managed, `.text` entropy 7.94, flagged Costura.Fody +
`obfuscated .NET` + **`encrypted/compressed managed body`**. Its embedded
resources are encrypted by the obfuscator, so `EMB=0`: **static carving cannot
recover them without the runtime key** — reported honestly, no garbage emitted.
Same is true of the inner `MBTools.exe` unpacked from the NSIS wrapper.

This is the important honest result: the tool now *tells you* where the
protection sits (encrypted managed body) instead of pretending to unpack it.

## End-to-end carve proof (controlled standard-Costura image)

The carve/inflate/recurse/extract path is proven on a hand-built PE32 .NET image
whose COR20 resources hold `[u32 len][raw-DEFLATE(inner PE)]` (exactly how
standard Costura stores a compressed dependency):

`meru-scan <image> --extract <dir>`:

```
extracted    : <dir>/fake_costura.000.<sha12>.bin <- costura/deflate resource[0] (… bytes, inflated)
--- assessment ---
protection score : 8/100
assessment       : [minimal] managed .NET assembly; 1 embedded payload(s)
--- provenance tree (1 embedded, 2 nodes total) ---
  └ costura/deflate resource[0] | … | prot: - | score 0/100 | sha256:d596af53…
```

and the integration test `unwraps_and_carves_embedded_costura_assembly` asserts
the recovered bytes equal the original inner PE, `report.embedded.len() == 1`,
and `node_count() == 2`.

## Honest limitations

* Static carving handles **standard** Costura (raw / raw-DEFLATE). Encrypted
  embedded resources (the two provided real samples) need the runtime key —
  out of scope for static analysis; reported as `encrypted/compressed managed
  body` rather than silently failing.
* Dynamic unwrapping/devirtualization (taint + symbolic on ring-1) is the
  Windows-only next layer.
