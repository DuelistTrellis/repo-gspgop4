//! Phase 2 sandbox providers (plan roadmap Ф2): concrete ring-3 isolation
//! back-ends surfaced as `meru_core::Engine` plugins.
//!
//! * [`WindowsSandboxEngine`] (`windows_sandbox`) — a one-shot Windows Sandbox
//!   (`.wsb`) run: the target is mapped into a throwaway VM, executed, and its
//!   dropped files are collected back out of a RW-mapped host folder ("artifacts
//!   outside", the Ф2 DoD).
//! * [`SandboxieEngine`] (`sandboxie`) — a Sandboxie-Plus boxed run via
//!   `Start.exe /box:<box> /wait`, capturing the child's exit code and output.
//!
//! Both engines *self-detect* their back-end and report `available=false` with an
//! actionable `detail` when it is absent, so the GUI can grey them out and the
//! auto-selector (D07) skips them. The isolated execution itself is exercised on
//! the Windows WDK/VT-x stend (plan §15); the pure command/config builders below
//! are unit-tested here so the wiring is verified regardless of host.

use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Register the Phase 2 sandbox providers on a core. Called by the composition
/// root (`meru_host`) after the built-ins are in place.
pub fn register(core: &meru_core::Core) {
    core.register_engine(std::sync::Arc::new(WindowsSandboxEngine));
    core.register_engine(std::sync::Arc::new(SandboxieEngine));
    core.register_engine(std::sync::Arc::new(KernelMonitorEngine));
    // Level-1 containment (Singularity Sandbox v11 §1): Windows Job Object.
    core.register_engine(std::sync::Arc::new(crate::job_object::JobObjectEngine));
}

// ===========================================================================
// Detection
// ===========================================================================

/// Locate `WindowsSandbox.exe` (present only when the optional Windows Sandbox
/// feature is installed). Returns `None` off-Windows or when absent.
pub fn windows_sandbox_exe() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let root = std::env::var_os("SystemRoot").map(PathBuf::from)?;
    let exe = root.join("System32").join("WindowsSandbox.exe");
    exe.exists().then_some(exe)
}

/// Locate the Sandboxie / Sandboxie-Plus `Start.exe`. Honours `%SBIE_HOME%` and
/// the default install directories.
pub fn sandboxie_start_exe() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("SBIE_HOME") {
        candidates.push(PathBuf::from(home).join("Start.exe"));
    }
    for base in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(pf) = std::env::var_os(base) {
            let pf = PathBuf::from(pf);
            candidates.push(pf.join("Sandboxie-Plus").join("Start.exe"));
            candidates.push(pf.join("Sandboxie").join("Start.exe"));
        }
    }
    candidates.into_iter().find(|p| p.exists())
}

// ===========================================================================
// Pure builders (unit-tested)
// ===========================================================================

/// Build a `.wsb` configuration that maps a read-only input folder and a
/// read-write output folder into the sandbox, optionally disables networking,
/// and runs the target via a logon command that signals completion by writing a
/// `done.marker` into the (host-visible) output folder.
///
/// `in_folder`/`out_folder` are absolute host paths. Inside the sandbox they
/// appear on the default account's Desktop under their final path component.
pub fn wsb_config_xml(target_name: &str, in_folder: &str, out_folder: &str, block_network: bool) -> String {
    let in_name = Path::new(in_folder).file_name().and_then(|s| s.to_str()).unwrap_or("in");
    let out_name = Path::new(out_folder).file_name().and_then(|s| s.to_str()).unwrap_or("out");
    let desktop = r"C:\Users\WDAGUtilityAccount\Desktop";
    let sbx_in = format!("{desktop}\\{in_name}");
    let sbx_out = format!("{desktop}\\{out_name}");
    let networking = if block_network { "Disable" } else { "Default" };
    // The logon command runs the target with its working directory set to the
    // output folder (so relative drops land where we can collect them), captures
    // stdout/stderr, then writes the completion marker last.
    let logon = format!(
        "cmd /c \"cd /d \"{sbx_out}\" & \"{sbx_in}\\{target_name}\" > \"{sbx_out}\\stdout.txt\" 2> \"{sbx_out}\\stderr.txt\" & echo done> \"{sbx_out}\\done.marker\"\""
    );
    format!(
        "<Configuration>\n\
         \x20 <VGpu>Disable</VGpu>\n\
         \x20 <Networking>{networking}</Networking>\n\
         \x20 <MappedFolders>\n\
         \x20   <MappedFolder>\n\
         \x20     <HostFolder>{in_folder}</HostFolder>\n\
         \x20     <ReadOnly>true</ReadOnly>\n\
         \x20   </MappedFolder>\n\
         \x20   <MappedFolder>\n\
         \x20     <HostFolder>{out_folder}</HostFolder>\n\
         \x20     <ReadOnly>false</ReadOnly>\n\
         \x20   </MappedFolder>\n\
         \x20 </MappedFolders>\n\
         \x20 <LogonCommand>\n\
         \x20   <Command>{logon}</Command>\n\
         \x20 </LogonCommand>\n\
         </Configuration>\n"
    )
}

/// Build the `Start.exe` argument vector for a Sandboxie boxed run.
pub fn sandboxie_args(box_name: &str, target: &str, args: &[String], block_network: bool, wait: bool) -> Vec<String> {
    let mut v = vec![format!("/box:{box_name}"), "/silent".into()];
    if wait {
        v.push("/wait".into());
    }
    if block_network {
        // Advisory only: real per-box network isolation is set in Sandboxie.ini
        // (`BlockNetParam`/`ClosedFilePath`); recorded here so the run is explicit.
        v.push("/hide_window".into());
    }
    v.push(target.to_string());
    v.extend(args.iter().cloned());
    v
}

// ===========================================================================
// WindowsSandbox engine
// ===========================================================================

pub struct WindowsSandboxEngine;

impl Engine for WindowsSandboxEngine {
    fn name(&self) -> &str {
        "windows_sandbox"
    }

    fn info(&self) -> EngineInfo {
        let exe = windows_sandbox_exe();
        EngineInfo {
            name: "windows_sandbox".into(),
            ring: Ring::User,
            capabilities: vec!["run".into()],
            available: exe.is_some(),
            detail: match exe {
                Some(p) => format!("one-shot .wsb via {}", p.display()),
                None => "Windows Sandbox feature not installed".into(),
            },
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, _stage: &Stage) -> Result<(), String> {
        let Some(exe) = windows_sandbox_exe() else {
            return Err("windows_sandbox: WindowsSandbox.exe not found (enable the 'Windows Sandbox' feature)".into());
        };
        let target = PathBuf::from(ctx.case.target_path.clone());
        if !target.exists() {
            return Err(format!("windows_sandbox: target '{}' does not exist", target.display()));
        }
        let target_name = target
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("windows_sandbox: target has no file name")?
            .to_string();

        // Per-run scratch: in/ (RO, holds the target) and out/ (RW, drops + markers).
        let work = std::env::temp_dir().join(format!("meru-wsb-{}", unique()));
        let in_dir = work.join("in");
        let out_dir = work.join("out");
        std::fs::create_dir_all(&in_dir).map_err(|e| format!("windows_sandbox: mkdir in: {e}"))?;
        std::fs::create_dir_all(&out_dir).map_err(|e| format!("windows_sandbox: mkdir out: {e}"))?;
        std::fs::copy(&target, in_dir.join(&target_name)).map_err(|e| format!("windows_sandbox: stage target: {e}"))?;

        let xml = wsb_config_xml(
            &target_name,
            &in_dir.to_string_lossy(),
            &out_dir.to_string_lossy(),
            ctx.block_network,
        );
        let cfg = work.join("run.wsb");
        std::fs::write(&cfg, &xml).map_err(|e| format!("windows_sandbox: write .wsb: {e}"))?;

        ctx.log(
            Ring::User,
            "windows_sandbox",
            &format!("launching Windows Sandbox for '{target_name}' (network={})", if ctx.block_network { "disabled" } else { "default" }),
        );
        Command::new(&exe)
            .arg(&cfg)
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| format!("windows_sandbox: launch failed: {e}"))?;

        // WindowsSandbox.exe returns immediately; wait for the in-guest logon
        // command to drop the completion marker in the RW-mapped folder.
        let timeout = Duration::from_secs(if ctx.timeout_secs == 0 { 180 } else { ctx.timeout_secs });
        let marker = out_dir.join("done.marker");
        let start = Instant::now();
        let mut completed = false;
        while start.elapsed() < timeout {
            if marker.exists() {
                completed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }

        if !completed {
            ctx.log(Ring::User, "windows_sandbox", "timed out waiting for the guest to finish; collecting whatever was dropped");
        }
        let collected = collect_artifacts(ctx, &out_dir, "windows_sandbox", &target_name);
        ctx.log(
            Ring::User,
            "windows_sandbox",
            &format!("collected {collected} artifact(s) from the mapped output folder"),
        );
        ctx.case.config.insert("windows_sandbox.completed".into(), completed.to_string());
        if !completed {
            return Err(format!("windows_sandbox: '{target_name}' did not signal completion within {}s", timeout.as_secs()));
        }
        Ok(())
    }
}

// ===========================================================================
// Sandboxie engine
// ===========================================================================

pub struct SandboxieEngine;

impl Engine for SandboxieEngine {
    fn name(&self) -> &str {
        "sandboxie"
    }

    fn info(&self) -> EngineInfo {
        let exe = sandboxie_start_exe();
        EngineInfo {
            name: "sandboxie".into(),
            ring: Ring::User,
            capabilities: vec!["run".into()],
            available: exe.is_some(),
            detail: match exe {
                Some(p) => format!("boxed run via {}", p.display()),
                None => "Sandboxie / Sandboxie-Plus not installed".into(),
            },
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        let Some(exe) = sandboxie_start_exe() else {
            return Err("sandboxie: Start.exe not found (install Sandboxie-Plus)".into());
        };
        let target = ctx.case.target_path.clone();
        if target.is_empty() {
            return Err("sandboxie: empty target_path".into());
        }
        let box_name = stage.params.get("box").cloned().unwrap_or_else(|| "DefaultBox".into());
        let args: Vec<String> = stage
            .params
            .get("args")
            .map(|a| a.split('\n').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect())
            .unwrap_or_default();
        let start_args = sandboxie_args(&box_name, &target, &args, ctx.block_network, true);

        if ctx.block_network {
            ctx.log(
                Ring::User,
                "sandboxie",
                "note: per-box network isolation must be configured in Sandboxie.ini (BlockNetParam); requested here for the record",
            );
        }
        ctx.log(Ring::User, "sandboxie", &format!("Start.exe {}", start_args.join(" ")));

        let out = Command::new(&exe)
            .args(&start_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("sandboxie: launch failed: {e}"))?;

        let exit_code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        ctx.result.trace.processes_spawned.push(format!("{target} in [{box_name}] (exit={exit_code})"));
        ctx.case.config.insert("sandboxie.exit_code".into(), exit_code.to_string());
        ctx.case.config.insert("sandboxie.box".into(), box_name.clone());

        if !stdout.is_empty() {
            if let Ok(a) = ctx.store.put_bytes(stdout.as_bytes(), ArtifactKind::File, "sandboxie", None, 0) {
                ctx.result.artifacts.push(a);
            }
            ctx.log(Ring::User, "sandboxie", &format!("stdout: {}", stdout.trim()));
        }
        if !stderr.trim().is_empty() {
            ctx.log(Ring::User, "sandboxie", &format!("stderr: {}", stderr.trim()));
        }
        ctx.log(Ring::User, "sandboxie", &format!("box '{box_name}' finished; exit={exit_code}. Inspect drops under the box file root."));
        Ok(())
    }
}

// ===========================================================================
// KernelMonitor engine (ring 0, plan §6)
// ===========================================================================

/// Drives the `MeruKmon` ring-0 driver: starts a monitoring session for the
/// target, drains process/thread/image/file events over the run window, and
/// folds them into the case `BehaviorTrace` for the analysis engine. Self-detects
/// the driver device and reports `available=false` when it is not loaded (the
/// state on any box without the signed driver, including this VM).
pub struct KernelMonitorEngine;

impl Engine for KernelMonitorEngine {
    fn name(&self) -> &str {
        "kernel_monitor"
    }

    fn info(&self) -> EngineInfo {
        #[cfg(windows)]
        let available = ring0_bridge::KernelMonitor::available();
        #[cfg(not(windows))]
        let available = false;

        EngineInfo {
            name: "kernel_monitor".into(),
            ring: Ring::Kernel,
            capabilities: vec!["run".into(), "trace".into(), "protect".into()],
            available,
            detail: if available {
                r"MeruKmon driver loaded (\\.\MeruKmon)".into()
            } else {
                "MeruKmon ring-0 driver not loaded (build+sign, then `sc start MeruKmon` on the WDK stend §15)".into()
            },
        }
    }

    #[cfg(windows)]
    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        use ring0_bridge::{KernelMonitor, Policy, Target};

        let mon = KernelMonitor::open().map_err(|e| format!("kernel_monitor: {e}"))?;

        // Target selection: explicit pid param wins, else match the target image
        // by file name (the driver binds the pid on the first matching create).
        let target = match stage.params.get("pid").and_then(|s| s.parse::<u32>().ok()) {
            Some(pid) => Target::Pid(pid),
            None => {
                let name = Path::new(&ctx.case.target_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or("kernel_monitor: target has no file name")?
                    .to_string();
                Target::ImageName(name)
            }
        };

        mon.start(&target, Policy::default_trace())
            .map_err(|e| format!("kernel_monitor: start: {e}"))?;
        ctx.log(Ring::Kernel, "kernel_monitor", &format!("session started for {target:?}"));

        let timeout = Duration::from_secs(if ctx.timeout_secs == 0 { 60 } else { ctx.timeout_secs });
        let start = Instant::now();
        let mut total = 0usize;
        let mut dropped_total = 0u32;
        while start.elapsed() < timeout {
            match mon.pull_events(512) {
                Ok(pull) => {
                    dropped_total += pull.dropped;
                    total += pull.events.len();
                    for ev in &pull.events {
                        fold_event(ctx, ev);
                    }
                }
                Err(e) => {
                    ctx.log(Ring::Kernel, "kernel_monitor", &format!("pull error: {e}"));
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        let _ = mon.stop();
        if dropped_total > 0 {
            ctx.log(Ring::Kernel, "kernel_monitor", &format!("WARNING: kernel dropped {dropped_total} events (ring overflow) — trace is lossy"));
        }
        ctx.log(Ring::Kernel, "kernel_monitor", &format!("collected {total} kernel event(s)"));
        ctx.case.config.insert("kernel_monitor.events".into(), total.to_string());
        Ok(())
    }

    #[cfg(not(windows))]
    fn run_stage(&self, _ctx: &mut StageCtx, _stage: &Stage) -> Result<(), String> {
        Err("kernel_monitor: the MeruKmon driver is Windows-only".into())
    }
}

/// Fold one kernel event into the running behaviour trace.
#[cfg(windows)]
fn fold_event(ctx: &mut StageCtx, ev: &ring0_bridge::MonitorEvent) {
    use ring0_bridge::EventKind;
    let t = &mut ctx.result.trace;
    match ev.kind {
        EventKind::ProcessCreate => t
            .processes_spawned
            .push(format!("{} (pid={}, ppid={})", ev.path, ev.pid, ev.parent_pid)),
        EventKind::ProcessExit => t
            .api_calls
            .push(format!("ProcessExit pid={}", ev.pid)),
        EventKind::ThreadCreate => t
            .api_calls
            .push(format!("ThreadCreate pid={} tid={}", ev.pid, ev.tid)),
        EventKind::ThreadExit => t
            .api_calls
            .push(format!("ThreadExit pid={} tid={}", ev.pid, ev.tid)),
        EventKind::ImageLoad => t
            .loaded_modules
            .push(format!("{} @ {:#x}", ev.path, ev.extra)),
        EventKind::FileOp => t.files_written.push(ev.path.clone()),
        EventKind::RegistryOp => t.registry_keys.push(ev.path.clone()),
        EventKind::ProtectDenied => t.api_calls.push(format!(
            "ProtectDenied: pid={} tried access={:#x} on protected process",
            ev.parent_pid, ev.extra
        )),
        EventKind::Unknown(v) => t.api_calls.push(format!("UnknownKernelEvent({v})")),
    }
}

// ===========================================================================
// Shared helpers
// ===========================================================================

/// Copy every file under `dir` into the artifact store, returning the count.
fn collect_artifacts(ctx: &mut StageCtx, dir: &Path, engine: &str, module: &str) -> usize {
    let mut stack = vec![dir.to_path_buf()];
    let mut n = 0usize;
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path) {
                if let Ok(a) = ctx.store.put_bytes(&bytes, ArtifactKind::File, engine, Some(module.to_string()), 0) {
                    ctx.result.artifacts.push(a);
                    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file").to_string();
                    ctx.result.trace.files_written.push(name);
                    n += 1;
                }
            }
        }
    }
    n
}

/// A short, monotonically-unique token for scratch directory names.
fn unique() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    nanos ^ ((std::process::id() as u64) << 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsb_xml_disables_network_and_maps_folders() {
        let xml = wsb_config_xml("target.exe", r"C:\work\in", r"C:\work\out", true);
        assert!(xml.contains("<Networking>Disable</Networking>"));
        assert!(xml.contains(r"<HostFolder>C:\work\in</HostFolder>"));
        assert!(xml.contains(r"<HostFolder>C:\work\out</HostFolder>"));
        assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
        assert!(xml.contains("done.marker"));
        assert!(xml.contains("target.exe"));
    }

    #[test]
    fn wsb_xml_default_network_when_not_blocked() {
        let xml = wsb_config_xml("t.exe", r"C:\i", r"C:\o", false);
        assert!(xml.contains("<Networking>Default</Networking>"));
    }

    #[test]
    fn sandboxie_args_include_box_and_wait() {
        let a = sandboxie_args("DefaultBox", r"C:\t.exe", &["--flag".into()], false, true);
        assert_eq!(a[0], "/box:DefaultBox");
        assert!(a.contains(&"/wait".to_string()));
        assert!(a.contains(&r"C:\t.exe".to_string()));
        assert!(a.contains(&"--flag".to_string()));
    }

    #[test]
    fn sandboxie_args_no_wait() {
        let a = sandboxie_args("Box1", "t.exe", &[], false, false);
        assert!(!a.contains(&"/wait".to_string()));
        assert_eq!(a[0], "/box:Box1");
    }
}
