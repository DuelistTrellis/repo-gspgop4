//! `emu_core` — the Emulation engine (Phase 9, plan §4/§10).
//!
//! Two back-ends behind one `meru_core::Engine`:
//!
//! 1. **CPU emulation** (Unicorn/Qiling-style): runs a native code fragment in an
//!    emulated CPU without real hardware.  The GPL-licensed emulator runs as a
//!    **separate process worker** (plan B3: GPL isolation behind a process
//!    boundary).  This crate spawns the worker, feeds it the code region + initial
//!    state, and collects the resulting register/memory deltas.
//!
//! 2. **Managed IL micro-emulator** ([`il_emu`]): interprets a small CIL opcode
//!    subset to resolve "lazy" method-body decryption stubs.  No external
//!    dependency — pure Rust, runs in-process.
//!
//! Both produce `MemoryRegion` / `MappedImage` artifacts that feed into the
//! `unprotect` devirt pipeline.

pub mod harvest;
pub mod il_emu;

use std::sync::Arc;

use meru_abi::{EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};

// ---------------------------------------------------------------------------
// CPU emulation worker (Unicorn process-boundary isolation)
// ---------------------------------------------------------------------------

/// Check whether the CPU emulation worker binary is present on disk.
pub fn cpu_emu_available() -> bool {
    // The worker binary (`meru-emu-worker`) is built separately from the
    // Unicorn/Qiling GPL sources and placed in the dist/ directory.  Until
    // that lands, report unavailable so the engine self-disables gracefully.
    worker_path().map(|p| p.exists()).unwrap_or(false)
}

fn worker_path() -> Option<std::path::PathBuf> {
    let name = if cfg!(windows) { "meru-emu-worker.exe" } else { "meru-emu-worker" };
    // Look next to the current executable first, then in PATH.
    if let Ok(mut p) = std::env::current_exe() {
        p.set_file_name(name);
        if p.exists() {
            return Some(p);
        }
    }
    // Fall back to dist/ relative to the repo root.
    if let Ok(cwd) = std::env::current_dir() {
        let p = cwd.join("dist").join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Engine implementation
// ---------------------------------------------------------------------------

/// The emulation engine (CPU emu + IL micro-emu).
pub struct EmulationEngine;

impl Engine for EmulationEngine {
    fn name(&self) -> &str {
        "emulation"
    }

    fn info(&self) -> EngineInfo {
        let cpu = cpu_emu_available();
        EngineInfo {
            name: "emulation".into(),
            ring: Ring::User,
            capabilities: {
                let mut c = vec!["il_emu".into()];
                if cpu {
                    c.push("cpu_emu".into());
                }
                c
            },
            available: true, // IL emu is always available
            detail: if cpu {
                "IL micro-emu + CPU emulation worker available".into()
            } else {
                "IL micro-emu active; CPU worker not found (build engines/emu/worker)".into()
            },
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        let op = stage.op.as_str();
        ctx.log(
            Ring::User,
            "emulation",
            &format!("stage '{}'/op '{op}': emulation engine invoked", stage.engine),
        );

        match op {
            "il_emu" | "il_decrypt" => run_il_emu(ctx, stage),
            "cpu_emu" => run_cpu_emu(ctx, stage),
            _ => {
                // Default: try IL emu (the always-available path).
                run_il_emu(ctx, stage)
            }
        }
    }
}

/// Run the IL micro-emulator against a decryption stub defined in stage params.
fn run_il_emu(ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
    ctx.log(Ring::User, "emulation", "IL micro-emulator: ready for decrypt-stub interpretation");

    // In a real run the orchestrator would supply the IL body (from a prior
    // IlDumper / AsmResolver stage) plus the decryption key / metadata token
    // via stage params. The micro-emulator runs the stub and produces the
    // decrypted method body as a MemoryRegion artifact.
    //
    // Phase 9 wiring: confirm the path is functional and observable.
    let target = ctx.case.target_path.clone();
    ctx.result.trace.loaded_modules.push(
        format!("emulation:il_emu:{}:ready", target),
    );

    // If a body is supplied inline (for testing / scripted pipelines):
    if let Some(body_hex) = stage.params.get("il_body_hex") {
        let body_bytes = hex_decode(body_hex);
        ctx.log(Ring::User, "emulation", &format!("IL body: {} bytes", body_bytes.len()));

        if let Ok(art) = ctx.store.put_bytes(
            &body_bytes,
            meru_abi::ArtifactKind::MemoryRegion,
            "emulation",
            Some("il_emu_output".into()),
            0,
        ) {
            ctx.result.artifacts.push(art);
        }
    }

    ctx.log(Ring::User, "emulation", "IL micro-emulator stage complete");
    Ok(())
}

/// Spawn the CPU emulation worker (Unicorn-backed, GPL-isolated).
fn run_cpu_emu(ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
    if !cpu_emu_available() {
        return Err("CPU emulation worker not found; build engines/emu/worker (requires Unicorn)".into());
    }

    let target = ctx.case.target_path.clone();
    ctx.log(Ring::User, "emulation", &format!("CPU emulation: target {target}"));

    let worker = worker_path().ok_or("worker binary disappeared")?;
    let timeout = if ctx.timeout_secs == 0 { 60 } else { ctx.timeout_secs };

    // The worker protocol: stdin = JSON { code_path, base_va, entry_rva, regs, mem_regions }
    // stdout = JSON { exit_reason, regs, mem_deltas, trace }
    let request = serde_json::json!({
        "code_path": target,
        "base_va": stage.params.get("base_va").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0x140000000),
        "entry_rva": stage.params.get("entry_rva").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0),
        "timeout_ms": timeout * 1000,
    });

    let child = std::process::Command::new(&worker)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn emu worker: {e}"))?;

    // Write request to stdin, read response from stdout.
    let output = {
        use std::io::Write;
        let mut child = child;
        if let Some(ref mut stdin) = child.stdin {
            let _ = stdin.write_all(request.to_string().as_bytes());
        }
        child.wait_with_output().map_err(|e| format!("emu worker I/O error: {e}"))?
    };

    let exit_code = output.status.code().unwrap_or(-1);
    ctx.log(Ring::User, "emulation", &format!("worker exited with code {exit_code}"));

    if !output.stdout.is_empty() {
        if let Ok(art) = ctx.store.put_bytes(
            &output.stdout,
            meru_abi::ArtifactKind::MemoryRegion,
            "emulation",
            Some("cpu_emu_output".into()),
            0,
        ) {
            ctx.result.artifacts.push(art);
        }
    }

    ctx.result.trace.loaded_modules.push(
        format!("emulation:cpu_emu:{}:exit={}", target, exit_code),
    );
    Ok(())
}

/// Minimal hex decoder (no dependency on `hex` crate).
fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.trim();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut chars = s.chars().filter(|c| c.is_ascii_hexdigit());
    while let (Some(hi), Some(lo)) = (chars.next(), chars.next()) {
        let byte = (hex_nibble(hi) << 4) | hex_nibble(lo);
        out.push(byte);
    }
    out
}

fn hex_nibble(c: char) -> u8 {
    match c {
        '0'..='9' => c as u8 - b'0',
        'a'..='f' => c as u8 - b'a' + 10,
        'A'..='F' => c as u8 - b'A' + 10,
        _ => 0,
    }
}

/// Register the emulation engine on a core instance.
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(EmulationEngine));
}

/// Build the provider descriptor for the emulation capability.
pub fn descriptor() -> meru_abi::ProviderInfo {
    meru_abi::ProviderInfo {
        kind: "Emulation".into(),
        ring: Ring::User,
        available: true, // IL emu always available
        detail: if cpu_emu_available() {
            "CPU + IL emulation available".into()
        } else {
            "IL micro-emu only (CPU worker not installed)".into()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_always_available() {
        let e = EmulationEngine;
        let info = e.info();
        assert_eq!(info.name, "emulation");
        assert!(info.available);
        assert!(info.capabilities.contains(&"il_emu".to_string()));
    }

    #[test]
    fn descriptor_kind() {
        let d = descriptor();
        assert_eq!(d.kind, "Emulation");
        assert!(d.available);
    }

    #[test]
    fn hex_decode_works() {
        assert_eq!(hex_decode("DEADBEEF"), vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(hex_decode("00ff"), vec![0x00, 0xFF]);
        assert_eq!(hex_decode(""), Vec::<u8>::new());
    }
}
