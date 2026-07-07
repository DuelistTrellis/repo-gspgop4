//! `meru-pack` — the MeruDevTools single-exe *linker*: fold an assembled runtime
//! tree (native host, ring -1 image, GUI, agent, data assets) into ONE
//! self-extracting executable.
//!
//! # Intuitive interface
//!
//! Every argument is optional — run it with no flags from the repo root (after a
//! build) and it figures the rest out:
//!
//! ```text
//! meru-pack                         # auto: stub, payload=dist/, entry, out
//! meru-pack --out MyTool.exe        # override just the output name
//! meru-pack --list MeruDevTools.exe # inspect what a packed exe carries
//! ```
//!
//! Auto-detection:
//!   * `--payload`  → first existing of `./dist`, `../dist`, `<exe>/../../dist`.
//!   * `--stub`     → `meru-launcher[.exe]` next to this binary or under `target/`.
//!   * `--entry`    → first present of the well-known GUI/CLI entry points.
//!   * `--out`      → `<payload>/MeruDevTools[.exe]`.
//!
//! Explicit flags (`--stub/--payload/--entry/--out`) always override detection,
//! so the historical fully-specified invocation keeps working unchanged.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use meru_bundler::{collect_dir, locate, pack, Bundle};

const EXE_SUFFIX: &str = if cfg!(windows) { ".exe" } else { "" };

/// Well-known entry points, most-preferred first (GUI, then CLI fallbacks).
const ENTRY_CANDIDATES: &[&str] = &[
    "gui/MeruDevTools.exe",
    "gui/MeruDevTools",
    "unprotect/MeruDevTools.Cli.exe",
    "unprotect/MeruDevTools.Cli",
    "cli/meru-scan.exe",
    "cli/meru-scan",
];

struct Args {
    stub: Option<PathBuf>,
    payload: Option<PathBuf>,
    entry: Option<String>,
    out: Option<PathBuf>,
    list: Option<PathBuf>,
}

fn parse() -> Result<Args, String> {
    let mut a = Args { stub: None, payload: None, entry: None, out: None, list: None };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut want = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match flag.as_str() {
            "--stub" => a.stub = Some(PathBuf::from(want("--stub")?)),
            "--payload" => a.payload = Some(PathBuf::from(want("--payload")?)),
            "--entry" => a.entry = Some(want("--entry")?),
            "--out" => a.out = Some(PathBuf::from(want("--out")?)),
            "--list" | "--inspect" => a.list = Some(PathBuf::from(want("--list")?)),
            "-h" | "--help" => return Err(usage()),
            other => return Err(format!("unknown argument '{other}'\n\n{}", usage())),
        }
    }
    Ok(a)
}

fn usage() -> String {
    "meru-pack — MeruDevTools single-exe linker\n\
     \n\
     USAGE:\n\
     \x20 meru-pack [--stub <launcher>] [--payload <dir>] [--entry <rel>] [--out <exe>]\n\
     \x20 meru-pack --list <packed.exe>\n\
     \n\
     All flags are optional; sensible defaults are auto-detected from the build\n\
     tree. Run with no arguments from the repo root after `meru build`."
        .into()
}

/// Human-readable byte size.
fn human(n: u64) -> String {
    const U: &[&str] = &["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// First existing candidate directory for the assembled payload tree.
fn detect_payload() -> Option<PathBuf> {
    let mut cands = vec![PathBuf::from("dist"), PathBuf::from("..").join("dist")];
    if let Ok(exe) = std::env::current_exe() {
        // target/release/meru-pack.exe → ../../../dist
        if let Some(rel) = exe.ancestors().nth(3) {
            cands.push(rel.join("dist"));
        }
    }
    cands.into_iter().find(|p| p.is_dir())
}

/// Locate the launcher stub next to this binary or under a `target/` tree.
fn detect_stub() -> Option<PathBuf> {
    let name = format!("meru-launcher{EXE_SUFFIX}");
    let mut cands = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            cands.push(dir.join(&name));
        }
    }
    for profile in ["release", "debug"] {
        cands.push(Path::new("target").join(profile).join(&name));
    }
    cands.into_iter().find(|p| p.is_file())
}

/// Pick the strongest available entry point present in the payload file list.
fn detect_entry(files: &[meru_bundler::BundledFile]) -> Option<String> {
    ENTRY_CANDIDATES
        .iter()
        .find(|c| files.iter().any(|f| f.path == **c))
        .map(|s| s.to_string())
}

fn do_list(path: &Path) -> Result<(), String> {
    let image = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    match locate(&image).map_err(|e| format!("parse {}: {e}", path.display()))? {
        None => {
            println!("{} carries no MeruDevTools bundle (bare stub).", path.display());
        }
        Some(b) => {
            let total: u64 = b.files.iter().map(|f| f.data.len() as u64).sum();
            println!("Bundle in {}", path.display());
            println!("  entry : {}", b.entry);
            println!("  files : {}  ({})", b.files.len(), human(total));
            for f in &b.files {
                let mark = if f.path == b.entry { "*" } else { " " };
                println!("   {mark} {:>10}  {}", human(f.data.len() as u64), f.path);
            }
        }
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args = parse()?;

    if let Some(list) = args.list {
        return do_list(&list);
    }

    // ── resolve payload ────────────────────────────────────────────────────
    let payload = match args.payload {
        Some(p) => p,
        None => detect_payload().ok_or(
            "could not find a payload dir (looked for ./dist, ../dist). \
             Build first (`meru build`) or pass --payload <dir>.",
        )?,
    };
    if !payload.is_dir() {
        return Err(format!("payload '{}' is not a directory", payload.display()));
    }
    println!("payload : {}", payload.display());

    let files = collect_dir(&payload).map_err(|e| format!("collect {}: {e}", payload.display()))?;
    if files.is_empty() {
        return Err(format!("payload {} is empty", payload.display()));
    }

    // ── resolve stub ───────────────────────────────────────────────────────
    let stub_path = match args.stub {
        Some(p) => p,
        None => detect_stub().ok_or(
            "could not find the launcher stub (meru-launcher). \
             Build it (`cargo build --release -p meru_bundler`) or pass --stub <file>.",
        )?,
    };
    println!("stub    : {}", stub_path.display());
    let stub = std::fs::read(&stub_path).map_err(|e| format!("read stub {}: {e}", stub_path.display()))?;

    // ── resolve entry ──────────────────────────────────────────────────────
    let entry = match args.entry {
        Some(e) => e,
        None => detect_entry(&files).ok_or_else(|| {
            format!(
                "could not auto-detect an entry point among {} payload files; \
                 pass --entry <rel/path>. Tried: {}",
                files.len(),
                ENTRY_CANDIDATES.join(", ")
            )
        })?,
    };
    if !files.iter().any(|f| f.path == entry) {
        return Err(format!("entry '{entry}' not found among {} payload files", files.len()));
    }
    println!("entry   : {entry}");

    // ── resolve output ─────────────────────────────────────────────────────
    let out = args
        .out
        .unwrap_or_else(|| payload.join(format!("MeruDevTools{EXE_SUFFIX}")));
    println!("out     : {}", out.display());

    // ── link ───────────────────────────────────────────────────────────────
    let bundle = Bundle { entry: entry.clone(), files };
    let image = pack(&stub, &bundle);
    std::fs::write(&out, &image).map_err(|e| format!("write {}: {e}", out.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&out).map_err(|e| e.to_string())?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&out, perms).map_err(|e| e.to_string())?;
    }

    // ── verify the freshly written image re-parses ──────────────────────────
    match locate(&image) {
        Ok(Some(_)) => {}
        Ok(None) => return Err("internal error: packed image did not carry a bundle".into()),
        Err(e) => return Err(format!("verification failed: {e}")),
    }

    println!(
        "\nlinked {} files -> {} ({})",
        bundle.files.len(),
        out.display(),
        human(image.len() as u64)
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("meru-pack: {e}");
            ExitCode::FAILURE
        }
    }
}
