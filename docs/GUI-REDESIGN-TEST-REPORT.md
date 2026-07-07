# MeruDevTools — GUI redesign + Test button: test report

**Date:** 2026-07-02
**Build:** `meru.cmd install` → `C:\MeruDevTools\gui\MeruDevTools.exe` (host 0.5.0)
**Result:** ALL PASS. `cargo test --workspace` green, 0 firmware warnings, GUI verified end-to-end on the desktop.

---

## What changed

1. **Readable tabs** — added a `TabItem` style (`App.xaml`): dark tabs, light labels,
   accent highlight on the active tab. Previously the labels were white-on-light and
   invisible.
2. **Expert tab is now fully selectable** (was read-only):
   - `Engine` dropdown (available engines first) — selecting an engine auto-populates
     the `Op` dropdown from that engine's capabilities.
   - `Provider` dropdown (`(auto)` + every provider) replacing the old free-text box.
   - Engines / Providers grids are interactive (checkboxes; double-click an engine row
     to add it as a pipeline stage).
   - `Add stage` / `Remove` / `Default` / `Clear` buttons drive the pipeline.
3. **New Test tab** — load a target app → **Run all tests** exercises every registered
   module against it and reports **PASS / SKIP / FAIL** with time + artifact count +
   detail. Selecting a row shows that module's output tail. A full log is written to
   `gui\logs\meru-gui-test-*.log`.
4. **`dotnet_agent` reclassified** — it is a runtime-attach agent needing a live PID, so
   in a static file self-test it is now reported **SKIP** (with reason) instead of FAIL.
5. **Firmware warnings removed** (`me_detect/src/smm.rs`, `psp.rs`).

---

## Verification

### 1. Tabs are readable and intuitive
`Simple / Expert / Provenance / MBA / Test` — active tab highlighted in accent blue.

### 2. Expert: engine selection auto-populates Op and adds a stage
Selecting `clr_unwrap` set `Op = unwrap`; **Add stage** appended `clr_unwrap | unwrap`
to the pipeline table.

### 3. Expert: provider is selectable
`Provider` dropdown lists `(auto)`, `Process`, `Hypervisor`, `KernelMonitor`,
`WindowsSandbox`, `SandboxiePlus`.

### 4. Test tab runs every module and logs the result
Ran against `MeruDevTools.exe`:
**15 modules — 6 PASS · 9 SKIP · 0 FAIL.**
Execution/sandbox engines (process, hypervisor, sandboxes, cape, anyrun,
snapshot_fuzz, dotnet_agent) correctly report SKIP — the sample is never launched.
Selecting the `identify` row shows its output tail: `target classified as: native PE`.

Log file `gui\logs\meru-gui-test-20260702-151854.log` (4267 bytes) contains full
per-module detail for all 15 modules.

---

## Test matrix

| Check | Result |
|---|---|
| GUI launches from `C:\MeruDevTools\gui\MeruDevTools.exe` | PASS |
| Tab labels readable / active tab highlighted | PASS |
| Expert: engine dropdown populated, selection sets Op | PASS |
| Expert: Add stage appends to pipeline | PASS |
| Expert: provider dropdown selectable | PASS |
| Test: run all modules against a target | PASS (6/9/0) |
| Test: per-module row detail + output tail | PASS |
| Test: full log written to `gui\logs\` | PASS |
| `cargo test --workspace` | PASS (0 failed) |
| `meru_firmware` build warnings | 0 |

---

## How to reproduce on your machine
```
build\meru.cmd install
C:\MeruDevTools\gui\MeruDevTools.exe
```
Open the **Test** tab → **Browse…** a target `.exe`/`.dll` → **Run all tests**.
Send back `gui\logs\meru-gui-test-*.log`.
