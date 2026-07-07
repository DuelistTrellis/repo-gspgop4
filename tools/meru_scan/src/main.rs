//! `meru-scan` — headless one-button static scan (the CLI twin of the GUI's
//! "Analyze" button). It drives the real orchestrator with a static pipeline
//! (`identify → triage → analysis`) so nothing is executed, then prints a human
//! report or machine-readable JSON. Supports a single file, many files, or a
//! directory (with `--recursive`) and emits a summary table for batches.
//!
//! Usage:
//!   meru-scan [--json] [--recursive|-r] [--extract <dir>] <file-or-dir> [more...]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use meru_abi::{CaseConfig, Pipeline, RunFeatures, RunRequest, Stage};
use static_triage::TriageReport;

struct Args {
    json: bool,
    recursive: bool,
    extract: Option<String>,
    paths: Vec<String>,
}

fn parse_args() -> Args {
    let mut a = Args { json: false, recursive: false, extract: None, paths: Vec::new() };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--json" => a.json = true,
            "-r" | "--recursive" => a.recursive = true,
            "--extract" => {
                a.extract = it.next().or_else(|| {
                    eprintln!("meru-scan: --extract needs a directory argument");
                    std::process::exit(2);
                });
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            _ => a.paths.push(arg),
        }
    }
    a
}

fn print_help() {
    eprintln!(
        "meru-scan — MeruDevTools headless static scan\n\n\
         USAGE:\n  meru-scan [--json] [--recursive|-r] [--extract <dir>] <file-or-dir> [more...]\n\n\
         Runs the orchestrator pipeline identify -> triage -> analysis (no execution).\n\
         --extract <dir>  carve embedded payloads (Costura/Fody assemblies) into <dir>."
    );
}

fn main() {
    let args = parse_args();
    if args.paths.is_empty() {
        print_help();
        std::process::exit(2);
    }

    // one shared core+engine set for the whole run.
    let root = std::env::temp_dir().join(format!("meru-scan-{}", std::process::id()));
    let core = meru_core::Core::new(&root);
    static_triage::register(&core); // adds `triage`
    analysis_core::register(&core); // Phase 4 analysis overrides the stub

    let files = collect_files(&args.paths, args.recursive);
    if files.is_empty() {
        eprintln!("meru-scan: no readable files in {:?}", args.paths);
        std::process::exit(1);
    }

    let mut rows: Vec<(TriageReport, String, f32)> = Vec::new();
    for f in &files {
        let (report, verdict, score) = scan_one(&core, f);
        if let Some(dir) = &args.extract {
            extract_payloads(f, dir);
        }
        rows.push((report, verdict, score));
    }

    if args.json {
        let items: Vec<_> = rows
            .iter()
            .map(|(r, v, s)| {
                serde_json::json!({ "triage": r, "verdict": v, "score": s })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items).unwrap());
        return;
    }

    if rows.len() == 1 {
        print_detailed(&rows[0].0, &rows[0].1, rows[0].2);
    } else {
        print_summary(&rows);
    }
}

fn scan_one(core: &meru_core::Core, path: &str) -> (TriageReport, String, f32) {
    let report = static_triage::triage_file(path).unwrap_or_else(|_| static_triage::triage_bytes(path, &[]));

    let case = core.open_case(CaseConfig { target_path: path.to_string(), config: Default::default() });
    let pipeline = Pipeline {
        stages: vec![
            Stage { engine: "identify".into(), op: "scan".into(), params: BTreeMap::new() },
            Stage { engine: "triage".into(), op: "scan".into(), params: BTreeMap::new() },
            Stage { engine: "analysis".into(), op: "report".into(), params: BTreeMap::new() },
        ],
    };
    let req = RunRequest {
        case_id: case.id.clone(),
        pipeline: Some(pipeline),
        features: RunFeatures::default(),
        timeout_secs: 30,
        block_network: true,
        provider: None,
    };
    let res = core.run_pipeline(req);
    (report, res.report.verdict, res.report.score)
}

fn print_detailed(r: &TriageReport, verdict: &str, score: f32) {
    println!("================ meru-scan: {} ================", r.path);
    println!("size         : {} bytes", r.size);
    println!("sha256       : {}", r.sha256);
    println!("kind         : {}", r.kind);
    println!("file entropy : {:.2}", r.file_entropy);
    println!("--- protection ---");
    println!("verdict      : {} (score {:.1})", verdict, score);
    println!(
        "protection   : {} [{:?}] confidence {:.0}%",
        r.protection.name, r.protection.kind, r.protection.confidence * 100.0
    );
    for reason in &r.protection.reasons {
        println!("               - {reason}");
    }
    if r.all_detections.len() > 1 {
        println!("other signals:");
        for d in r.all_detections.iter().skip(1) {
            println!("               - {} [{:?}] {:.0}%", d.name, d.kind, d.confidence * 100.0);
        }
    }
    println!("--- container ---");
    println!("container    : {:?}", r.container.kind);
    if !r.container.note.is_empty() {
        println!("note         : {}", r.container.note);
    }
    for e in &r.container.embedded {
        println!("               embedded: {e}");
    }
    if let Some(pe) = &r.pe {
        println!("--- PE ({}) ---", if pe.is_pe32_plus { "PE32+" } else { "PE32" });
        println!("machine=0x{:04x} sections={} dotnet={}", pe.machine, pe.number_of_sections, pe.is_dotnet);
        for s in &pe.sections {
            println!("  {:<10} raw={:>9} entropy={:.2}", s.name, s.raw_size, s.entropy);
        }
        if !pe.dotnet_streams.is_empty() {
            println!("  .NET streams: {:?}", pe.dotnet_streams);
        }
        if !pe.imports.is_empty() {
            println!("  imports ({}): {}", pe.imports.len(), pe.imports.join(", "));
        }
    }
    println!("--- assessment ---");
    println!("protection score : {}/100", r.protection_score);
    println!("assessment       : {}", r.assessment);
    if !r.embedded.is_empty() {
        println!("--- provenance tree ({} embedded, {} nodes total) ---", r.embedded.len(), r.node_count());
        for child in &r.embedded {
            print_tree(child, 1);
        }
    }
}

fn print_tree(r: &TriageReport, depth: usize) {
    let indent = "  ".repeat(depth);
    let prot = if r.protection.kind == static_triage::protector::ProtectionKind::None {
        "-".to_string()
    } else {
        format!("{} {:.0}%", r.protection.name, r.protection.confidence * 100.0)
    };
    println!(
        "{indent}└ {} | {} | {} bytes | prot: {} | score {}/100 | sha256:{}…",
        r.origin,
        r.kind,
        r.size,
        prot,
        r.protection_score,
        &r.sha256[..16.min(r.sha256.len())]
    );
    for c in &r.embedded {
        print_tree(c, depth + 1);
    }
}

fn extract_payloads(path: &str, outdir: &str) {
    let Ok(data) = std::fs::read(path) else {
        eprintln!("meru-scan: --extract: cannot read {path}");
        return;
    };
    let carved = static_triage::carve_payloads(&data);
    if carved.is_empty() {
        return;
    }
    if let Err(e) = std::fs::create_dir_all(outdir) {
        eprintln!("meru-scan: --extract: cannot create {outdir}: {e}");
        return;
    }
    let stem = Path::new(path).file_stem().and_then(|s| s.to_str()).unwrap_or("payload");
    for (i, c) in carved.iter().enumerate() {
        let sub = static_triage::triage_bytes("carved", &c.data);
        let ext = if sub.pe.as_ref().map(|p| p.is_dll).unwrap_or(false) {
            "dll"
        } else if sub.pe.is_some() {
            "exe"
        } else {
            "bin"
        };
        let name = format!("{stem}.{i:03}.{}.{ext}", &sub.sha256[..12.min(sub.sha256.len())]);
        let out = Path::new(outdir).join(&name);
        match std::fs::write(&out, &c.data) {
            Ok(_) => println!(
                "extracted    : {} <- {} ({} bytes, {}{})",
                out.display(),
                c.source,
                c.data.len(),
                sub.kind,
                if c.compressed { ", inflated" } else { "" }
            ),
            Err(e) => eprintln!("meru-scan: --extract: cannot write {}: {e}", out.display()),
        }
    }
}

fn print_summary(rows: &[(TriageReport, String, f32)]) {
    println!(
        "{:<38} {:<20} {:<24} {:<10} {:>4} {:>6}",
        "FILE", "KIND", "PROTECTION", "CONTAINER", "EMB", "SCORE"
    );
    println!("{}", "-".repeat(108));
    for (r, verdict, score) in rows {
        let fname = Path::new(&r.path).file_name().and_then(|s| s.to_str()).unwrap_or(&r.path);
        let prot = if r.protection.kind == static_triage::protector::ProtectionKind::None {
            "-".to_string()
        } else {
            format!("{} {:.0}%", r.protection.name, r.protection.confidence * 100.0)
        };
        let cont = format!("{:?}", r.container.kind);
        println!(
            "{:<38} {:<20} {:<24} {:<10} {:>4} {:>5}/100",
            truncate(fname, 38),
            truncate(&r.kind, 20),
            truncate(&prot, 24),
            truncate(&cont, 10),
            r.embedded.len(),
            r.protection_score
        );
        let _ = (verdict, score);
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn collect_files(paths: &[String], recursive: bool) -> Vec<String> {
    let mut out = Vec::new();
    for p in paths {
        let path = PathBuf::from(p);
        if path.is_dir() {
            walk_dir(&path, recursive, &mut out);
        } else if path.is_file() {
            out.push(p.clone());
        }
    }
    out
}

fn walk_dir(dir: &Path, recursive: bool, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if recursive {
                walk_dir(&p, recursive, out);
            }
        } else if p.is_file() {
            if let Some(s) = p.to_str() {
                out.push(s.to_string());
            }
        }
    }
}
