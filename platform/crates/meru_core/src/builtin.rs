//! Built-in engines available in every build (plan Phase 0). These are the
//! always-present, ring-3 fallbacks; richer plugins (`unprotect`, `sandbox`,
//! `analysis`) register under the same `Engine` trait.

use crate::engine::{Engine, StageCtx};
use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// identify — lightweight file classification (plan: `identify` stage, D-Detect).
// ---------------------------------------------------------------------------

pub struct IdentifyEngine;

impl Engine for IdentifyEngine {
    fn name(&self) -> &str {
        "identify"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "identify".into(),
            ring: Ring::User,
            capabilities: vec!["scan".into()],
            available: true,
            detail: "PE / .NET managed-assembly classifier (Phase 0 heuristic)".into(),
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, _stage: &Stage) -> Result<(), String> {
        let path = ctx.case.target_path.clone();
        let mut bytes = Vec::new();
        match std::fs::File::open(&path).and_then(|mut f| f.read_to_end(&mut bytes)) {
            Ok(_) => {}
            Err(e) => {
                ctx.log(Ring::User, "identify", &format!("cannot read target '{path}': {e}"));
                return Ok(()); // identify is best-effort; never aborts the pipeline
            }
        }
        let is_pe = bytes.len() > 0x40 && &bytes[0..2] == b"MZ";
        let is_dotnet = is_pe && detect_clr(&bytes);
        let kind = if is_dotnet {
            "managed .NET assembly"
        } else if is_pe {
            "native PE"
        } else {
            "unknown/non-PE"
        };
        ctx.case.config.insert("identify.kind".into(), kind.into());
        ctx.case.config.insert("identify.is_dotnet".into(), is_dotnet.to_string());
        ctx.log(Ring::User, "identify", &format!("target classified as: {kind}"));
        Ok(())
    }
}

/// Heuristic: is there a non-zero CLR (COM descriptor) data directory entry?
fn detect_clr(bytes: &[u8]) -> bool {
    // e_lfanew at 0x3C → PE header; optional header magic decides PE32/PE32+.
    if bytes.len() < 0x40 {
        return false;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if pe_off + 0x18 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return false;
    }
    let opt_magic_off = pe_off + 0x18;
    if opt_magic_off + 2 > bytes.len() {
        return false;
    }
    let magic = u16::from_le_bytes([bytes[opt_magic_off], bytes[opt_magic_off + 1]]);
    // COM descriptor is data directory index 14; its offset within the optional
    // header differs for PE32 (0x60 + 14*8) vs PE32+ (0x70 + 14*8).
    let dd_base = match magic {
        0x10b => opt_magic_off + 0x60, // PE32
        0x20b => opt_magic_off + 0x70, // PE32+
        _ => return false,
    };
    let com_off = dd_base + 14 * 8;
    if com_off + 8 > bytes.len() {
        return false;
    }
    let rva = u32::from_le_bytes([bytes[com_off], bytes[com_off + 1], bytes[com_off + 2], bytes[com_off + 3]]);
    let size = u32::from_le_bytes([bytes[com_off + 4], bytes[com_off + 5], bytes[com_off + 6], bytes[com_off + 7]]);
    rva != 0 && size != 0
}

// ---------------------------------------------------------------------------
// process — weakest sandbox provider: just launch with a timeout (plan D07,
// Appendix A: Process is the last-resort fallback, with an isolation warning).
// ---------------------------------------------------------------------------

pub struct ProcessEngine;

impl Engine for ProcessEngine {
    fn name(&self) -> &str {
        "process"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "process".into(),
            ring: Ring::User,
            capabilities: vec!["run".into()],
            available: true,
            detail: "ring-3 process launch with timeout (weak isolation)".into(),
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        // `cmd` overrides the target (used by the echo smoke test); otherwise the
        // case target is launched. `args` are newline-separated.
        let program = stage
            .params
            .get("cmd")
            .cloned()
            .unwrap_or_else(|| ctx.case.target_path.clone());
        if program.is_empty() {
            return Err("process.run: no command (empty cmd and target_path)".into());
        }
        let args: Vec<String> = stage
            .params
            .get("args")
            .map(|a| a.split('\n').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect())
            .unwrap_or_default();

        if ctx.block_network {
            ctx.log(
                Ring::User,
                "process",
                "note: network blocking requested but Process provider cannot enforce it (weak isolation)",
            );
        }
        ctx.log(Ring::User, "process", &format!("launching: {program} {}", args.join(" ")));

        let mut child = Command::new(&program)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("process.run: spawn '{program}' failed: {e}"))?;

        // Drain stdout/stderr on their own threads so a chatty child cannot block
        // on a full pipe while we are waiting on the timeout.
        let mut out_h = child.stdout.take();
        let mut err_h = child.stderr.take();
        let out_t = thread::spawn(move || {
            let mut s = String::new();
            if let Some(h) = out_h.as_mut() {
                let _ = h.read_to_string(&mut s);
            }
            s
        });
        let err_t = thread::spawn(move || {
            let mut s = String::new();
            if let Some(h) = err_h.as_mut() {
                let _ = h.read_to_string(&mut s);
            }
            s
        });

        let timeout = Duration::from_secs(if ctx.timeout_secs == 0 { 30 } else { ctx.timeout_secs });
        let start = Instant::now();
        let mut timed_out = false;
        let status = loop {
            match child.try_wait().map_err(|e| format!("process.run: wait failed: {e}"))? {
                Some(s) => break Some(s),
                None => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        timed_out = true;
                        break None;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        };

        let stdout = out_t.join().unwrap_or_default();
        let stderr = err_t.join().unwrap_or_default();
        let exit_code = status.as_ref().and_then(|s| s.code()).unwrap_or(-1);

        ctx.result.trace.processes_spawned.push(format!("{program} (exit={exit_code})"));
        ctx.case.config.insert("process.exit_code".into(), exit_code.to_string());
        ctx.case.config.insert("process.timed_out".into(), timed_out.to_string());

        // Persist captured stdout as an artifact for reproducibility.
        if !stdout.is_empty() {
            if let Ok(a) = ctx.store.put_bytes(stdout.as_bytes(), ArtifactKind::File, "process", None, 0) {
                ctx.result.artifacts.push(a);
            }
        }
        if !stdout.trim().is_empty() {
            ctx.log(Ring::User, "process", &format!("stdout: {}", stdout.trim()));
        }
        if !stderr.trim().is_empty() {
            ctx.log(Ring::User, "process", &format!("stderr: {}", stderr.trim()));
        }
        ctx.log(
            Ring::User,
            "process",
            &format!("exited code={exit_code} timed_out={timed_out}"),
        );

        if timed_out {
            return Err(format!("process.run: '{program}' timed out after {}s", timeout.as_secs()));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// analysis — Phase 0 report stub: fold the behaviour trace into a verdict.
// The real yara-x/Sigma/ATT&CK engine (Phase 4) registers under this same name.
// ---------------------------------------------------------------------------

pub struct AnalysisEngine;

impl Engine for AnalysisEngine {
    fn name(&self) -> &str {
        "analysis"
    }

    fn info(&self) -> EngineInfo {
        EngineInfo {
            name: "analysis".into(),
            ring: Ring::User,
            capabilities: vec!["report".into()],
            available: true,
            detail: "Phase 0 report stub (yara-x/Sigma/ATT&CK land in Phase 4)".into(),
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, _stage: &Stage) -> Result<(), String> {
        let t = &ctx.result.trace;
        let signals = t.files_written.len()
            + t.registry_keys.len()
            + t.network_endpoints.len()
            + t.processes_spawned.len();
        let verdict = if signals == 0 {
            "clean/no-observed-behavior".to_string()
        } else {
            format!("{signals} behavioral signal(s) observed")
        };
        ctx.result.report.score = signals as f32;
        ctx.result.report.verdict = verdict.clone();
        ctx.case.report = ctx.result.report.clone();
        ctx.log(Ring::User, "analysis", &format!("verdict: {verdict}"));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clr_detection_on_non_pe() {
        assert!(!detect_clr(b"not a pe file"));
        assert!(!detect_clr(&[]));
    }
}
