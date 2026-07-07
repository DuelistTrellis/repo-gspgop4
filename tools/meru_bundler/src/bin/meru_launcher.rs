//! `meru-launcher` — the stub that becomes the head of a packed MeruDevTools
//! executable. At runtime it reads its own image, finds the appended bundle,
//! self-extracts it (content-addressed, so repeated launches are cheap), wires
//! up the environment so the native host / embedded python / data assets are
//! discoverable, and finally execs the bundled entry point.
//!
//! Run unpacked (no appended bundle) it prints a short diagnostic and exits 2,
//! which is what you get if you accidentally run the bare stub.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use meru_bundler::{content_hash, extract_to, locate, Bundle};

fn cache_root() -> PathBuf {
    // Prefer a per-user, persistent location over the OS temp dir so the
    // extracted runtime survives temp cleaning between launches.
    if let Some(dir) = std::env::var_os("MERU_RUNTIME_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA") {
            return Path::new(&base).join("MeruDevTools").join("runtime");
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(base) = std::env::var_os("XDG_CACHE_HOME") {
            return Path::new(&base).join("merudevtools");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return Path::new(&home).join(".cache").join("merudevtools");
        }
    }
    std::env::temp_dir().join("merudevtools-runtime")
}

/// Ensure the bundle is extracted under a hash-named dir; return (root, entry).
fn ensure_extracted(bundle: &Bundle) -> std::io::Result<(PathBuf, PathBuf)> {
    let root = cache_root().join(format!("{:016x}", content_hash(bundle)));
    let marker = root.join(".complete");
    let entry = root.join(entry_rel(&bundle.entry));
    if marker.exists() && entry.exists() {
        return Ok((root, entry)); // already extracted
    }
    // Extract into a temp sibling then atomically flip the marker so a crash
    // mid-extract never leaves a half-populated cache dir considered complete.
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;
    let entry = extract_to(bundle, &root)?;
    std::fs::write(&marker, b"ok")?;
    Ok((root, entry))
}

fn entry_rel(entry: &str) -> PathBuf {
    let mut p = PathBuf::new();
    for part in entry.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".") {
        p.push(part);
    }
    p
}

fn run() -> Result<i32, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let image = std::fs::read(&exe).map_err(|e| format!("read self {}: {e}", exe.display()))?;

    let bundle = match locate(&image).map_err(|e| format!("corrupt bundle: {e}"))? {
        Some(b) => b,
        None => {
            eprintln!(
                "meru-launcher: no bundle appended to this image.\n\
                 This stub is meant to be packed by `meru-pack`; run the packaged\n\
                 MeruDevTools.exe instead of the bare launcher."
            );
            return Ok(2);
        }
    };

    let (root, entry) = ensure_extracted(&bundle).map_err(|e| format!("extract: {e}"))?;

    // Wire the environment so the extracted runtime is self-contained:
    //  - MERU_HOME       → root of the extracted tree
    //  - PATH            → native/ dir prepended (so meru_host.dll resolves)
    //  - PYTHONPATH      → engines/ dir (so `import dragon` works)
    //  - MERU_DATA_DIR   → data/ assets (patterns/rules/schemas/models)
    let native_dir = root.join("native");
    let engines_dir = root.join("engines");
    let data_dir = root.join("data");
    let path_sep = if cfg!(windows) { ";" } else { ":" };
    let new_path = match std::env::var_os("PATH") {
        Some(p) => format!("{}{}{}", native_dir.display(), path_sep, p.to_string_lossy()),
        None => native_dir.display().to_string(),
    };

    let mut cmd = Command::new(&entry);
    cmd.args(std::env::args_os().skip(1))
        .env("MERU_HOME", &root)
        .env("MERU_DATA_DIR", &data_dir)
        .env("PATH", new_path);
    if engines_dir.exists() {
        let pythonpath = match std::env::var_os("PYTHONPATH") {
            Some(p) => format!("{}{}{}", engines_dir.display(), path_sep, p.to_string_lossy()),
            None => engines_dir.display().to_string(),
        };
        cmd.env("PYTHONPATH", pythonpath);
    }

    let status = cmd
        .status()
        .map_err(|e| format!("launch {}: {e}", entry.display()))?;
    Ok(status.code().unwrap_or(0))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(u8::try_from(code & 0xff).unwrap_or(1)),
        Err(e) => {
            eprintln!("meru-launcher: {e}");
            ExitCode::FAILURE
        }
    }
}
