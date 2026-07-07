//! `agent_core` — the Phase 3 .NET-agent engine (plan §9.2 Ф3).
//!
//! It orchestrates the managed [`IlDumper`](../../../dotnet/IlDumper) tool
//! (ClrMD snapshot-attach + AsmResolver reconstruction) against a running .NET
//! process, then ingests the reconstructed assemblies and raw decrypted images
//! into the case's artifact store as `ManagedAssembly` / `MemoryRegion`
//! artifacts — the decrypted IL that the `unprotect` engine then devirtualizes.
//!
//! The engine self-detects the dumper (`MERU_ILDUMPER` or well-known paths) and
//! reports `available=false` when it is absent. The real capture runs on the
//! Windows stend (§15) against a NecroBit target; the pure argument/manifest
//! logic below is unit-tested here.

use meru_abi::{ArtifactKind, EngineInfo, Ring, Stage};
use meru_core::engine::{Engine, StageCtx};
use serde::Deserialize;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// Register the Phase 3 agent engine on a core (called by `meru_host`).
pub fn register(core: &meru_core::Core) {
    core.register_engine(Arc::new(DotNetAgentEngine));
}

/// Locate the built IL dumper. Honours `MERU_ILDUMPER` (path to the .dll or
/// .exe) and falls back to well-known output locations next to the host.
pub fn locate_dumper() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("MERU_ILDUMPER").map(PathBuf::from) {
        if p.exists() {
            return Some(p);
        }
    }
    let names = ["MeruDevTools.IlDumper.dll", "MeruDevTools.IlDumper.exe"];
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            roots.push(dir.to_path_buf());
            roots.push(dir.join("agent"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join("dist").join("agent"));
        roots.push(cwd.join("bin").join("Release").join("agent"));
    }
    for root in roots {
        for name in names {
            let cand = root.join(name);
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    None
}

/// Build the process invocation (program + args) for the dumper. `.dll` payloads
/// run under `dotnet`; a native `.exe` runs directly.
pub fn dumper_command(dumper: &std::path::Path, pid: &str, out_dir: &str) -> (String, Vec<String>) {
    let dumper_s = dumper.to_string_lossy().into_owned();
    let tail = vec![
        "--pid".to_string(),
        pid.to_string(),
        "--out".to_string(),
        out_dir.to_string(),
    ];
    if dumper.extension().and_then(|e| e.to_str()) == Some("dll") {
        let mut args = vec![dumper_s];
        args.extend(tail);
        ("dotnet".to_string(), args)
    } else {
        (dumper_s, tail)
    }
}

/// Map a dumped file name to the artifact kind we record it under.
pub fn artifact_kind(rel: &str) -> ArtifactKind {
    if rel.ends_with(".dll") {
        ArtifactKind::ManagedAssembly
    } else if rel.ends_with(".bin") {
        ArtifactKind::MemoryRegion
    } else {
        ArtifactKind::File
    }
}

// --- Manifest emitted by IlDumper (System.Text.Json default PascalCase). -----

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Manifest {
    pub pid: i32,
    pub runtime: String,
    pub out_dir: String,
    pub modules: Vec<ModuleEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ModuleEntry {
    pub name: String,
    #[serde(default)]
    pub assembly: String,
    #[serde(default)]
    pub raw_image: Option<String>,
    #[serde(default)]
    pub reconstructed: Option<String>,
    #[serde(default)]
    pub methods_with_il: i32,
    #[serde(default)]
    pub note: Option<String>,
}

impl Manifest {
    pub fn parse(json: &str) -> Result<Manifest, String> {
        serde_json::from_str(json).map_err(|e| format!("bad IlDumper manifest: {e}"))
    }
    pub fn reconstructed_count(&self) -> usize {
        self.modules.iter().filter(|m| m.reconstructed.is_some()).count()
    }
    pub fn total_methods_with_il(&self) -> i32 {
        self.modules.iter().map(|m| m.methods_with_il).sum()
    }
}

pub struct DotNetAgentEngine;

impl Engine for DotNetAgentEngine {
    fn name(&self) -> &str {
        "dotnet_agent"
    }

    fn info(&self) -> EngineInfo {
        let d = locate_dumper();
        EngineInfo {
            name: "dotnet_agent".into(),
            ring: Ring::User,
            capabilities: vec!["capture".into()],
            available: d.is_some(),
            detail: match d {
                Some(p) => format!("ClrMD/AsmResolver IL dumper at {}", p.display()),
                None => "IlDumper not built (set MERU_ILDUMPER or build dotnet/IlDumper)".into(),
            },
        }
    }

    fn run_stage(&self, ctx: &mut StageCtx, stage: &Stage) -> Result<(), String> {
        let Some(dumper) = locate_dumper() else {
            return Err("dotnet_agent: IlDumper not found (set MERU_ILDUMPER or build dotnet/IlDumper)".into());
        };
        // PID of the (already running, decrypted) .NET target: from the stage
        // params or carried over from a prior sandbox run on the case.
        let pid = stage
            .params
            .get("pid")
            .cloned()
            .or_else(|| ctx.case.config.get("agent.pid").cloned())
            .or_else(|| ctx.case.config.get("sandbox.pid").cloned())
            .ok_or("dotnet_agent: no target pid (set stage param 'pid' or case config 'agent.pid')")?;

        let out_dir = std::env::temp_dir().join(format!("meru-agent-{}-{}", std::process::id(), pid));
        std::fs::create_dir_all(&out_dir).map_err(|e| format!("dotnet_agent: mkdir: {e}"))?;
        let out_s = out_dir.to_string_lossy().into_owned();

        let (program, args) = dumper_command(&dumper, &pid, &out_s);
        ctx.log(Ring::User, "dotnet_agent", &format!("{program} {}", args.join(" ")));

        let output = Command::new(&program)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("dotnet_agent: launch failed: {e}"))?;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !stderr.trim().is_empty() {
            ctx.log(Ring::User, "dotnet_agent", stderr.trim());
        }
        if !output.status.success() {
            return Err(format!("dotnet_agent: dumper exited {}: {}", output.status.code().unwrap_or(-1), stdout.trim()));
        }

        let manifest = Manifest::parse(&stdout)?;
        ctx.log(
            Ring::User,
            "dotnet_agent",
            &format!(
                "captured {} module(s), reconstructed {}, {} IL method bodies (runtime {})",
                manifest.modules.len(),
                manifest.reconstructed_count(),
                manifest.total_methods_with_il(),
                manifest.runtime,
            ),
        );

        // Ingest reconstructed assemblies + raw decrypted images into the store.
        for m in &manifest.modules {
            for rel in [m.reconstructed.as_ref(), m.raw_image.as_ref()].into_iter().flatten() {
                let path = out_dir.join(rel);
                if let Ok(bytes) = std::fs::read(&path) {
                    if let Ok(a) = ctx.store.put_bytes(&bytes, artifact_kind(rel), "dotnet_agent", Some(m.name.clone()), 0) {
                        ctx.result.artifacts.push(a);
                    }
                }
            }
            if let Some(note) = &m.note {
                ctx.log(Ring::User, "dotnet_agent", &format!("{}: {}", m.name, note));
            }
        }
        ctx.case.config.insert("agent.modules".into(), manifest.modules.len().to_string());
        ctx.case.config.insert("agent.reconstructed".into(), manifest.reconstructed_count().to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn dll_runs_under_dotnet() {
        let (prog, args) = dumper_command(Path::new(r"C:\x\MeruDevTools.IlDumper.dll"), "1234", r"C:\out");
        assert_eq!(prog, "dotnet");
        assert_eq!(args[0], r"C:\x\MeruDevTools.IlDumper.dll");
        assert!(args.contains(&"--pid".to_string()));
        assert!(args.contains(&"1234".to_string()));
        assert!(args.contains(&r"C:\out".to_string()));
    }

    #[test]
    fn exe_runs_directly() {
        let (prog, args) = dumper_command(Path::new(r"C:\x\MeruDevTools.IlDumper.exe"), "7", "/tmp/o");
        assert_eq!(prog, r"C:\x\MeruDevTools.IlDumper.exe");
        assert_eq!(args[0], "--pid");
    }

    #[test]
    fn kinds_by_extension() {
        assert!(matches!(artifact_kind("Foo_140000000.dll"), ArtifactKind::ManagedAssembly));
        assert!(matches!(artifact_kind("Foo_140000000.bin"), ArtifactKind::MemoryRegion));
        assert!(matches!(artifact_kind("manifest.json"), ArtifactKind::File));
    }

    #[test]
    fn parses_manifest() {
        let json = r#"{
            "Pid": 42, "Runtime": "8.0.0", "OutDir": "C:\\o",
            "Modules": [
                {"Name":"A.dll","Assembly":"A","RawImage":"A_1000.bin","Reconstructed":"A_1000.dll","MethodsWithIl":12,"Note":null},
                {"Name":"B","Assembly":"B","RawImage":"B_2000.bin","Reconstructed":null,"MethodsWithIl":0,"Note":"dynamic"}
            ],
            "ReconstructedCount": 1, "TotalMethodsWithIl": 12
        }"#;
        let m = Manifest::parse(json).unwrap();
        assert_eq!(m.pid, 42);
        assert_eq!(m.modules.len(), 2);
        assert_eq!(m.reconstructed_count(), 1);
        assert_eq!(m.total_methods_with_il(), 12);
    }
}
