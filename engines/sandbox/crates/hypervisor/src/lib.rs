//! `hypervisor` — ring-3 engine wrapper for the MeruDevTools ring -1 VMM (Phase 7).
//!
//! This crate lives in the host workspace (it builds for the normal host triple)
//! and implements `meru_core::Engine` so the orchestrator can drive hypervisor-
//! backed analysis through the same pipeline as every other provider. Under the
//! hood it talks to the ring-0 anchor driver (via `ring0_bridge`) which loads and
//! manages the ring -1 VMM.
//!
//! The VMM binary itself (`ring_minus1`) is built separately (D33, nightly +
//! `x86_64-unknown-none`) and loaded by the driver at runtime.

use std::sync::Arc;

use meru_abi::{EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};

// Phase D0 host-testable models of the ring -1 VMM primitives. The hardware
// paths live in the no_std `ring_minus1` crate; these mirror the policy so it is
// covered by tests on any host.
//   v6.0: `wx` (W^X generic unpacker), `ttd` (Intel-PT time-travel buffer).
//   v8.0: `split_tlb` (Innovation IX read/exec isolation),
//         `tsc` (Innovation X RDTSC anti-timing paravirtualization),
//         `oep` (Phase D0 OEP heuristics + execution-density phase detector),
//         `hwid` (Innovation XII generative hardware-identity synthesizer).
//   v7.0: `clr_bridge` (Innovation V Ring-1↔CLR shared-ring + EPT write-guard),
//         `forcing` (Innovation VI/XI snapshot execution forcing / concolic),
//         `harvest` (Innovation VII L1/L2 cache key harvester),
//         `snapshot` (Ring-1 checkpoint + soft-restart on guest crash).
pub mod clr_bridge;
pub mod forcing;
pub mod harvest;
pub mod hwid;
pub mod oep;
pub mod snapshot;
pub mod split_tlb;
pub mod tsc;
pub mod ttd;
pub mod wx;

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/// Check whether the VMM is available: the ring-0 driver is loaded and reports
/// that the VMM image has been hyperjacked. Works on both Windows and Linux.
pub fn is_available() -> bool {
    if !ring0_bridge::KernelMonitor::available() {
        return false;
    }
    vmcall_ping()
}

/// Send a VMCALL_PING through the driver and check for the magic response.
/// Returns `true` only when the VMM echoes back the expected cookie, which
/// requires VT-x enabled and the VMM hyperjacked. Any error (no driver, no
/// VT-x) degrades gracefully to `false`.
fn vmcall_ping() -> bool {
    use ring0_bridge::{vmcall_cmd, KernelMonitor};
    let Ok(mon) = KernelMonitor::open() else {
        return false;
    };
    match mon.vmcall(vmcall_cmd::PING, 0, 0) {
        Ok((status, payload)) => status == 0 && payload == vmcall_cmd::PING_MAGIC,
        Err(_) => false,
    }
}

/// Query the runtime CPU capabilities from the VMM. Returns a bitmask:
/// bit0=PT, bit1=VMFUNC, bit2=#VE, bit3=BTS, bit4=SGX.
/// Returns 0 if the VMM is not loaded.
fn query_vmm_caps() -> u64 {
    use ring0_bridge::KernelMonitor;
    let Ok(mon) = KernelMonitor::open() else {
        return 0;
    };
    mon.query_caps().unwrap_or(0)
}

/// Build a capability list based on runtime detection from the VMM.
fn detect_capabilities() -> Vec<String> {
    let mut caps = vec!["ept".into(), "altp2m".into(), "vmi".into(), "snapshot".into()];
    let hw_caps = query_vmm_caps();
    if hw_caps & (1 << 0) != 0 {
        caps.push("intel_pt".into());
    }
    if hw_caps & (1 << 1) != 0 {
        caps.push("vmfunc".into());
    }
    if hw_caps & (1 << 2) != 0 {
        caps.push("ve".into());
    }
    if hw_caps & (1 << 3) != 0 {
        caps.push("bts".into());
    }
    if hw_caps & (1 << 4) != 0 {
        caps.push("sgx".into());
    }
    // If no PT but BTS available, indicate fallback tracing.
    if hw_caps & (1 << 0) == 0 && hw_caps & (1 << 3) != 0 {
        caps.push("bts_fallback_trace".into());
    }
    caps
}

// ---------------------------------------------------------------------------
// Engine implementation
// ---------------------------------------------------------------------------

/// The hypervisor-backed sandbox engine (strongest provider, D07).
pub struct HypervisorEngine;

impl Engine for HypervisorEngine {
    fn name(&self) -> &str {
        "hypervisor"
    }

    fn info(&self) -> EngineInfo {
        let avail = is_available();
        EngineInfo {
            name: "hypervisor".into(),
            ring: Ring::Hypervisor,
            capabilities: if avail {
                detect_capabilities()
            } else {
                vec!["ept".into(), "altp2m".into(), "vmi".into(), "snapshot".into()]
            },
            available: avail,
            detail: if avail {
                "ring -1 VMM active (capabilities detected at runtime)".into()
            } else {
                "VMM not loaded — ring-0 driver or VT-x unavailable".into()
            },
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        if !is_available() {
            return Err("hypervisor VMM is not loaded".into());
        }

        ctx.log(
            Ring::Hypervisor,
            "hypervisor",
            &format!("stage '{}'/op '{}': starting VMM-backed analysis", stage.engine, stage.op),
        );

        drive_vmm_flow(ctx, stage)
    }
}

/// The full VMCALL-driven analysis flow, run against a live driver + hyperjacked
/// VMM. Each step is gated on the VMM being responsive; a failing step is logged
/// and the flow continues with partial results rather than aborting the case.
///
/// Works on both Windows (via `\\.\MeruKmon`) and Linux (via `/dev/meru_kmon`).
///
/// 1. open the ring-0 device and begin a monitoring session on the target;
/// 2. snapshot the guest and start Intel-PT coverage tracing (or BTS fallback);
/// 3. resume + drain kernel events (process/image/file/registry + W^X dumps),
///    persisting any denied-write / unpacked regions as artifacts;
/// 4. stop tracing (payload = bytes captured) and enumerate guest modules via VMI;
/// 5. stop the session and record a structured report artifact.
fn drive_vmm_flow(ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
    use meru_abi::ArtifactKind;
    use ring0_bridge::{vmcall_cmd as cmd, EventKind, KernelMonitor, Policy, Target};

    let target_path = ctx.case.target_path.clone();
    let mon = KernelMonitor::open().map_err(|e| format!("open MeruKmon: {e}"))?;

    // Match the sample by image-name suffix so a not-yet-launched target is
    // caught at process-create; fall back to the full path.
    let image_name = std::path::Path::new(&target_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&target_path)
        .to_string();
    mon.start(&Target::ImageName(image_name.clone()), Policy::default_trace())
        .map_err(|e| format!("start session: {e}"))?;
    ctx.log(Ring::Hypervisor, "hypervisor", &format!("session started on '{image_name}'"));

    // Checkpoint + coverage tracing with graceful degradation.
    if let Err(e) = mon.vmcall(cmd::SNAPSHOT_SAVE, 0, 0) {
        ctx.log(Ring::Hypervisor, "hypervisor", &format!("snapshot save failed: {e}"));
    }
    // Try Intel PT first; fall back to BTS if unsupported.
    let trace_method = match mon.vmcall(cmd::IPT_START, 0, 0) {
        Ok((status, _)) if status == cmd::STATUS_OK => "intel_pt",
        _ => {
            // PT unavailable or failed — try BTS.
            match mon.vmcall(cmd::BTS_START, 0, 0) {
                Ok((status, _)) if status == cmd::STATUS_OK => "bts",
                _ => {
                    ctx.log(Ring::Hypervisor, "hypervisor", "no tracing available (PT+BTS both failed)");
                    "none"
                }
            }
        }
    };
    ctx.log(Ring::Hypervisor, "hypervisor", &format!("tracing method: {trace_method}"));

    // Drain events until the guest exits or we hit the poll budget. The VMM
    // auto-dumps W^X transitions; here we surface the kernel-side event stream
    // and persist regions the driver flagged (denied writes to executable code).
    let mut dumped_regions = 0usize;
    let mut total_events = 0usize;
    let mut total_dropped = 0u32;
    let mut exited = false;
    for _ in 0..MAX_POLL_ITERS {
        let pull = match mon.pull_events(EVENT_BATCH) {
            Ok(p) => p,
            Err(e) => {
                ctx.log(Ring::Hypervisor, "hypervisor", &format!("pull_events: {e}"));
                break;
            }
        };
        total_dropped = total_dropped.saturating_add(pull.dropped);
        for ev in &pull.events {
            total_events += 1;
            match ev.kind {
                EventKind::ProcessExit if ev.path.ends_with(&image_name) => exited = true,
                EventKind::ImageLoad => {
                    ctx.result.trace.loaded_modules.push(ev.path.clone());
                }
                EventKind::FileOp => ctx.result.trace.files_written.push(ev.path.clone()),
                EventKind::RegistryOp => ctx.result.trace.registry_keys.push(ev.path.clone()),
                EventKind::ProtectDenied => {
                    // A write to a guarded executable page: the VMM parked the
                    // pre-write bytes. Pull the page via DUMP_PAGE (extra = GPA),
                    // then lift the parked bytes out of the shared dump frame and
                    // archive the real memory snapshot (not just its metadata).
                    if let Ok((status, _)) = mon.vmcall(cmd::DUMP_PAGE, ev.extra, 0) {
                        if status == cmd::STATUS_OK {
                            match mon.read_dump_page() {
                                Ok(page) if !page.bytes.is_empty() => {
                                    dumped_regions += 1;
                                    if let Ok(a) = ctx.store.put_bytes(
                                        &page.bytes,
                                        ArtifactKind::MemoryRegion,
                                        "hypervisor",
                                        None,
                                        page.gpa,
                                    ) {
                                        ctx.result.artifacts.push(a);
                                    }
                                }
                                Ok(_) => ctx.log(
                                    Ring::Hypervisor,
                                    "hypervisor",
                                    &format!("W^X dump gpa=0x{:x} returned an empty page", ev.extra),
                                ),
                                Err(e) => ctx.log(
                                    Ring::Hypervisor,
                                    "hypervisor",
                                    &format!("read W^X dump frame (gpa=0x{:x}): {e}", ev.extra),
                                ),
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if exited && pull.events.is_empty() {
            break;
        }
    }

    // Stop tracing; payload carries the captured byte/record count.
    let ipt_bytes = match trace_method {
        "intel_pt" => mon.vmcall(cmd::IPT_STOP, 0, 0).map(|(_, p)| p).unwrap_or(0),
        "bts" => mon.vmcall(cmd::BTS_STOP, 0, 0).map(|(_, p)| p).unwrap_or(0),
        _ => 0,
    };
    let modules = mon.vmcall(cmd::LIST_MODULES, 0, 0).map(|(_, p)| p).unwrap_or(0);
    if let Err(e) = mon.stop() {
        ctx.log(Ring::Hypervisor, "hypervisor", &format!("stop session: {e}"));
    }

    let report = serde_json::json!({
        "engine": stage.engine,
        "op": stage.op,
        "target": target_path,
        "events_observed": total_events,
        "events_dropped": total_dropped,
        "wx_regions_dumped": dumped_regions,
        "ipt_bytes": ipt_bytes,
        "guest_modules": modules,
        "guest_exited": exited,
    })
    .to_string();
    if let Ok(a) =
        ctx.store
            .put_bytes(report.as_bytes(), ArtifactKind::Report, "hypervisor", None, 0)
    {
        ctx.result.artifacts.push(a);
    }

    ctx.log(
        Ring::Hypervisor,
        "hypervisor",
        &format!(
            "VMM analysis complete: {total_events} events, {dumped_regions} W^X dump(s), \
             {ipt_bytes} IPT bytes, {modules} module(s)"
        ),
    );
    Ok(())
}

/// Poll budget for the event-drain loop (each iteration drains up to
/// [`EVENT_BATCH`] records). Bounds wall-clock for a hung/idle guest.
const MAX_POLL_ITERS: usize = 4096;
/// Events pulled per `IOCTL_MERU_PULL_EVENTS` round-trip.
const EVENT_BATCH: usize = 256;

/// Register the hypervisor engine on a core instance.
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(HypervisorEngine));
}

/// Build the provider descriptor for the Hypervisor provider.
pub fn descriptor() -> meru_abi::ProviderInfo {
    meru_abi::ProviderInfo {
        kind: "Hypervisor".into(),
        ring: Ring::Hypervisor,
        available: is_available(),
        detail: if is_available() {
            "ring -1 VMM active (Phase 7)".into()
        } else {
            "VMM not loaded — install ring-0 driver and enable VT-x".into()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_reports_unavailable_off_windows() {
        // On the Linux CI box, the hypervisor engine must report unavailable.
        let e = HypervisorEngine;
        let info = e.info();
        assert_eq!(info.name, "hypervisor");
        assert_eq!(info.ring, Ring::Hypervisor);
        assert!(!info.available);
    }

    #[test]
    fn descriptor_kind_is_hypervisor() {
        let d = descriptor();
        assert_eq!(d.kind, "Hypervisor");
        assert_eq!(d.ring, Ring::Hypervisor);
    }
}
